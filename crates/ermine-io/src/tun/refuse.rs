//! Refuses an IPv6 packet in the name of its destination. The kernel's own refusals are ICMP and
//! rate-limited per host: a page that opens many connections would wait for most of them.
use super::offload::{VNET_LEN, checksum};
use crate::packet::{Packet, ipv6_next};
use std::net::IpAddr;
use std::time::{Duration, Instant};

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;
// The minimum MTU less the IPv6 and ICMP headers (RFC 4443, 2.4 c).
const QUOTE: usize = 1280 - 48;
// Answers in a window, resets apart: RFC 4443, 2.4 f, asks for a limit, and a flood would take the
// time of all other traffic.
const ANSWERS: [u32; 2] = [65, 260];
// Retransmits come whole seconds later, and must not meet the same part of a window.
const WINDOW: Duration = Duration::from_millis(130);

#[derive(Default)]
pub struct Limit {
    since: Option<Instant>,
    sent: [u32; 2],
}
impl Limit {
    /// [`refuse`] within the limit.
    #[cold]
    pub fn answer(&mut self, packet: &Packet, bytes: &[u8], now: Instant) -> Option<Vec<u8>> {
        let old = |at| now.saturating_duration_since(at) >= WINDOW;
        if self.since.is_none_or(old) {
            (self.since, self.sent) = (Some(now), [0; 2]);
        }
        let kind = usize::from(packet.proto == 6);
        let sent = &mut self.sent[kind];
        if *sent >= ANSWERS[kind] {
            return None;
        }
        *sent += 1;
        refuse(bytes)
    }
}

/// Whether `packet` is a TCP reset over IPv6.
pub fn resets(packet: &[u8]) -> bool {
    tcp_flags(packet).is_some_and(|flags| flags & RST != 0)
}

/// Whether `packet` accepts a TCP connection over IPv6.
pub fn accepts(packet: &[u8]) -> bool {
    tcp_flags(packet).is_some_and(|flags| flags & (SYN | ACK | RST) == SYN | ACK)
}

/// Whether `packet` resets a new TCP connection over IPv6, and comes from two hops behind the exit
/// or more: a nearer one may be of the exit, or of the router that keeps it from IPv6.
pub fn rejects_from_afar(packet: &[u8]) -> bool {
    let Some((6, at)) = ipv6_next(packet) else {
        return false;
    };
    // The answer to a SYN has no sequence number (RFC 9293, 3.10.7.1).
    packet.get(at + 4..at + 8) == Some(&[0; 4])
        && packet[at..]
            .get(13)
            .is_some_and(|flags| flags & (SYN | ACK | RST) == ACK | RST)
        && !matches!(packet[7], 63 | 64 | 127 | 128 | 254 | 255)
}

fn tcp_flags(packet: &[u8]) -> Option<u8> {
    match ipv6_next(packet)? {
        (6, at) => packet.get(at + 13).copied(),
        _ => None,
    }
}

/// The frame to answer with, vnet header included: a reset for TCP (RFC 9293, 3.10.7.1), else
/// `ICMPv6` unreachable. None for what must not be answered.
#[cold]
pub fn refuse(packet: &[u8]) -> Option<Vec<u8>> {
    let (proto, at) = ipv6_next(packet)?;
    let addresses = packet.get(8..40)?;
    let (next, body) = if proto == 6 {
        (6, reset(packet.get(at..)?)?)
    } else {
        // Every system reports an unreachable port to a UDP socket, but not every other code.
        let code = match proto {
            17 => 4,
            // An ICMP error.
            58 if *packet.get(at)? < 128 => return None,
            _ => 1,
        };
        let mut body = vec![1, code, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&packet[..packet.len().min(QUOTE)]);
        (58, body)
    };
    let mut frame = vec![0; VNET_LEN];
    // The pseudo-header first, in place of the header's own first 8 bytes and addresses.
    let len = u16::try_from(body.len()).ok()?;
    frame.extend_from_slice(&[0, 0, 0, next, 0, 0]);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&addresses[16..]);
    frame.extend_from_slice(&addresses[..16]);
    frame.extend_from_slice(&body);
    let sum = checksum(&frame[VNET_LEN..]);
    let field = VNET_LEN + 40 + if next == 6 { 16 } else { 2 };
    frame[field..field + 2].copy_from_slice(&sum.to_be_bytes());
    let [a, b] = len.to_be_bytes();
    frame[VNET_LEN..VNET_LEN + 8].copy_from_slice(&[0x60, 0, 0, 0, a, b, next, 64]);
    Some(frame)
}

/// Turns an ICMP unreachable for an open TCP connection into the reset of it, and returns its
/// length: TCP keeps an open connection after such an error (RFC 5461).
#[cold]
pub fn reset_open(error: &mut [u8]) -> Option<usize> {
    let v6 = *error.first()? >> 4 == 6;
    let (quoted, to) = if v6 {
        (error.get(48..)?, error.get(24..40)?)
    } else {
        (error.get(28..)?, error.get(16..20)?)
    };
    let (from, flags) = if v6 {
        (quoted.get(8..24)?, tcp_flags(quoted)?)
    } else {
        (quoted.get(12..16)?, *tcp4(quoted)?.get(13)?)
    };
    if from != to || flags & (SYN | RST | ACK) != ACK {
        return None;
    }
    let reset = if v6 {
        refuse(quoted)?.split_off(VNET_LEN)
    } else {
        reset4(quoted)?
    };
    error.get_mut(..reset.len())?.copy_from_slice(&reset);
    Some(reset.len())
}

/// The sender of an ICMP error for want of a route, and the destination that it had none to.
#[inline]
pub fn unreachable(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let v4 = |at: usize| Some(IpAddr::from(*packet.get(at..)?.first_chunk::<4>()?));
    let v6 = |at: usize| Some(IpAddr::from(*packet.get(at..)?.first_chunk::<16>()?));
    match *packet.first()? {
        0x45 if packet.get(9) == Some(&1) && matches!(packet.get(20..22)?, [3, 0 | 1]) => {
            Some((v4(12)?, v4(44)?))
        }
        0x60..=0x6f if packet.get(6) == Some(&58) && packet.get(40) == Some(&1) => {
            Some((v6(8)?, v6(72)?))
        }
        _ => None,
    }
}

fn tcp4(packet: &[u8]) -> Option<&[u8]> {
    let offset = u16::from_be_bytes(*packet.get(6..)?.first_chunk()?) & 0x1fff;
    let header = usize::from(packet[0] & 15) * 4;
    (offset == 0 && packet.get(9) == Some(&6))
        .then(|| packet.get(header..))
        .flatten()
}

fn reset4(packet: &[u8]) -> Option<Vec<u8>> {
    let tcp = reset(tcp4(packet)?)?;
    let addresses = [packet.get(16..20)?, packet.get(12..16)?].concat();
    let pseudo = [&addresses[..], &[0, 6, 0, 20], &tcp].concat();
    let mut out = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0];
    out.extend_from_slice(&addresses);
    let sum = checksum(&out);
    out[10..12].copy_from_slice(&sum.to_be_bytes());
    out.extend_from_slice(&tcp);
    out[36..38].copy_from_slice(&checksum(&pseudo).to_be_bytes());
    Some(out)
}

fn reset(tcp: &[u8]) -> Option<Vec<u8>> {
    let word = |at: usize| Some(u32::from_be_bytes(*tcp.get(at..)?.first_chunk()?));
    let flags = *tcp.get(13)?;
    if flags & RST != 0 {
        return None;
    }
    let (seq, ack, answer) = if flags & ACK != 0 {
        (word(8)?, 0, RST)
    } else {
        let data = tcp.len().checked_sub(usize::from(tcp[12] >> 4) * 4)?;
        let len = u32::try_from(data).ok()? + u32::from(flags & SYN != 0);
        let len = len + u32::from(flags & FIN != 0);
        (0, word(4)?.wrapping_add(len), RST | ACK)
    };
    let mut out = [&tcp[2..4], &tcp[..2]].concat();
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ack.to_be_bytes());
    out.extend_from_slice(&[0x50, answer, 0, 0, 0, 0, 0, 0]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEAR: [u8; 16] = [0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const FAR: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    fn packet(proto: u8, body: &[u8]) -> Vec<u8> {
        let [a, b] = u16::try_from(body.len()).unwrap_or(0).to_be_bytes();
        let head = [0x60, 0, 0, 0, a, b, proto, 64];
        [&head[..], &NEAR, &FAR, body].concat()
    }
    fn tcp(flags: u8, data: &[u8]) -> Vec<u8> {
        let head = [
            0x9c, 0x40, 1, 187, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 9, 0x50, flags, 1, 0, 0, 0, 0, 0,
        ];
        packet(6, &[&head[..], data].concat())
    }
    // The answer without its vnet header, if its addresses and checksum are right.
    fn answer(packet: &[u8]) -> Option<Vec<u8>> {
        let frame = refuse(packet)?;
        assert_eq!(frame[..VNET_LEN], [0; VNET_LEN]);
        let answer = frame[VNET_LEN..].to_vec();
        assert!(Packet::parse(&answer).is_some());
        assert_eq!((&answer[8..24], &answer[24..40]), (&FAR[..], &NEAR[..]));
        let body = &answer[40..];
        let len = u32::try_from(body.len()).unwrap_or(0);
        let pseudo = u32::from(crate::tun::exit_nat::tests::ones(&answer[8..40], 0));
        let seed = pseudo + len + u32::from(answer[6]);
        assert_eq!(crate::tun::exit_nat::tests::ones(body, seed), 0xffff);
        Some(answer)
    }

    #[test]
    fn an_error_for_an_open_connection_becomes_its_reset() -> Result<(), &'static str> {
        const NODE: [u8; 16] = [0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
        let error = |quoted: &[u8]| {
            let mut error = [&[0x60, 0, 0, 0, 0, 0, 58, 64][..], &NODE, &NEAR].concat();
            error.extend_from_slice(&[1, 3, 0, 0, 0, 0, 0, 0]);
            error.extend_from_slice(quoted);
            error
        };
        let open = tcp(ACK | 8, b"data");
        let mut bytes = error(&open);
        assert_eq!(unreachable(&bytes), Some((NODE.into(), FAR.into())));
        let len = reset_open(&mut bytes).ok_or("open")?;
        // As the refusal of the packet itself: from its destination, with its ACK as the sequence.
        assert_eq!(Some(bytes[..len].to_vec()), answer(&open));
        assert_eq!((&bytes[44..48], bytes[53]), (&[0, 0, 0, 9][..], RST));

        let mut foreign = open.clone();
        foreign[23] = 9;
        let (syn, reset) = (tcp(SYN, b""), tcp(ACK | RST, b""));
        let udp = packet(17, &[0; 20]);
        for quoted in [&syn[..], &reset, &foreign, &udp, &open[..50]] {
            assert_eq!(reset_open(&mut error(quoted)), None);
        }
        assert_eq!(unreachable(&open), None);
        Ok(())
    }

    #[test]
    fn an_ipv4_error_becomes_a_reset_too() -> Result<(), &'static str> {
        const CLIENT: [u8; 4] = [100, 64, 0, 3];
        const HOST: [u8; 4] = [192, 0, 2, 7];
        let quoted = |flags| {
            let head = [0x45, 0, 0, 40, 0, 0, 0x40, 0, 63, 6, 0, 0];
            let ports = [0x9c, 0x40, 1, 187, 0, 0, 0, 1, 0, 0, 0, 9, 0x50, flags];
            [&head[..], &CLIENT, &HOST, &ports, &[0; 6]].concat()
        };
        let error = |code, quoted: &[u8]| {
            let head = [0x45, 0, 0, 68, 0, 0, 0, 0, 64, 1, 0, 0, 100, 64, 0, 1];
            [&head[..], &CLIENT, &[3, code, 0, 0, 0, 0, 0, 0], quoted].concat()
        };
        let mut bytes = error(0, &quoted(ACK));
        let node = IpAddr::from([100, 64, 0, 1]);
        assert_eq!(unreachable(&bytes), Some((node, HOST.into())));
        let len = reset_open(&mut bytes).ok_or("open")?;
        let reset = &bytes[..len];
        let packet = Packet::parse(reset).ok_or("reset")?;
        assert_eq!((packet.src, packet.dst), (HOST.into(), CLIENT.into()));
        assert_eq!((packet.src_port, packet.dst_port), (443, 40000));
        assert_eq!((&reset[24..28], reset[33]), (&[0, 0, 0, 9][..], RST));
        let ones = crate::tun::exit_nat::tests::ones;
        assert_eq!(ones(&reset[..20], 0), 0xffff);
        assert_eq!(ones(&reset[12..], 6 + 20), 0xffff);

        let mut later = quoted(ACK);
        later[7] = 1;
        for quoted in [
            &quoted(SYN)[..],
            &quoted(ACK | RST),
            &later,
            &quoted(ACK)[..30],
        ] {
            assert_eq!(reset_open(&mut error(0, quoted)), None);
        }
        // Too big, and refused by the port.
        for code in [3, 4] {
            assert_eq!(unreachable(&error(code, &quoted(ACK))), None);
        }
        Ok(())
    }

    #[test]
    fn a_connection_is_reset_and_the_rest_unreachable() -> Result<(), &'static str> {
        let syn = answer(&tcp(SYN, b"")).ok_or("syn")?;
        assert_eq!(syn[40..44], [1, 187, 0x9c, 0x40]);
        // The sequence number after 0xffffffff, and nothing else to take for data.
        assert_eq!(syn[44..52], [0; 8]);
        assert_eq!(syn[53], RST | ACK);
        assert!(resets(&syn));
        // Only one from afar surely comes from an internet host.
        for (hops, afar) in [
            (64, false),
            (63, false),
            (62, true),
            (127, false),
            (118, true),
        ] {
            let mut far = syn.clone();
            far[7] = hops;
            assert_eq!(rejects_from_afar(&far), afar, "{hops}");
            // Of an open connection.
            far[47] = 1;
            assert!(!rejects_from_afar(&far));
        }
        let early = answer(&tcp(SYN, b"data")).ok_or("early data")?;
        assert_eq!(early[48..52], [0, 0, 0, 4]);
        let accepted = answer(&tcp(SYN | ACK, b"")).ok_or("accepted")?;
        assert_eq!((&accepted[44..48], accepted[53]), (&[0, 0, 0, 9][..], RST));
        assert!(accepts(&tcp(SYN | ACK, b"")) && !accepts(&tcp(SYN, b"")));

        let udp = packet(17, &[0x9c, 0x40, 1, 187, 0, 9, 0, 0, 7]);
        let refused = answer(&udp).ok_or("udp")?;
        assert_eq!((refused[6], &refused[40..42]), (58, &[1, 4][..]));
        assert_eq!(refused[48..], udp);
        let ping = packet(58, &[128, 0, 0, 0, 0, 1, 0, 1]);
        assert_eq!(answer(&ping).ok_or("ping")?[40..42], [1, 1]);
        let long = packet(17, &[&[0, 1, 0, 2, 5, 120, 0, 0][..], &[0; 1392]].concat());
        assert_eq!(answer(&long).ok_or("long")?.len(), 1280);
        Ok(())
    }

    #[test]
    fn answers_have_a_limit() -> Result<(), &'static str> {
        let udp = packet(17, &[0x9c, 0x40, 1, 187, 0, 8, 0, 0]);
        let syn = tcp(SYN, b"");
        let start = Instant::now();
        let mut limit = Limit::default();
        // A flood of one takes none from the other.
        for (bytes, ms, sent) in [
            (&udp, 0, 65),
            (&syn, 10, 260),
            (&udp, 129, 0),
            (&syn, 129, 0),
            (&syn, 130, 260),
            (&udp, 250, 65),
        ] {
            let packet = Packet::parse(bytes).ok_or("packet")?;
            let now = start + Duration::from_millis(ms);
            let answers = (0..600).filter(|_| limit.answer(&packet, bytes, now).is_some());
            assert_eq!(answers.count(), sent, "{}, {ms}", packet.proto);
        }
        Ok(())
    }

    #[test]
    fn a_flood_leaves_answers_to_others() -> Result<(), &'static str> {
        let syn = tcp(SYN, b"");
        let packet = Packet::parse(&syn).ok_or("packet")?;
        let start = Instant::now();
        // A flood of 3000 a second, and 100 clients that each retry after 1, 3, 7 and 15 s.
        let mut tries: Vec<(u64, usize)> = (0..150_000).map(|i| (i * 333, 0)).collect();
        for client in 1..=100 {
            let first = client as u64 * 250_617;
            tries.extend([0, 1, 3, 7, 15].map(|late| (first + late * 1_000_300, client)));
        }
        tries.sort_unstable();
        let mut limit = Limit::default();
        let mut answered = [false; 101];
        for (us, client) in tries {
            let now = start + Duration::from_micros(us);
            answered[client] |= limit.answer(&packet, &syn, now).is_some();
        }
        let never = answered.iter().filter(|a| !**a).count();
        assert!(never <= 5, "{never}");
        Ok(())
    }

    #[test]
    fn what_must_not_be_answered_is_not() {
        assert_eq!(refuse(&tcp(RST, b"")), None);
        assert_eq!(refuse(&packet(58, &[1, 4, 0, 0, 0, 0, 0, 0])), None);
        let later = [17, 0, 0, 0x50, 0, 0, 0, 7, 1, 2, 3, 4];
        assert_eq!(refuse(&packet(44, &later)), None);
        assert_eq!(refuse(&tcp(SYN, b"")[..50]), None);
        assert_eq!(refuse(&[]), None);
    }
}
