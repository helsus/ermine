//! Stateless translation for a peer that knows this node by another address: `native` here,
//! `alias` on the wire. Checksums are adjusted, never recomputed.
use super::exit_nat::{ExitMap, settle};
use super::offload::word;
use crate::packet::ipv6_next;
use std::net::{Ipv4Addr, Ipv6Addr};

const SOURCE: usize = 8;
const DESTINATION: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Map6 {
    native: [u8; 16],
    alias: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alias {
    v4: Option<ExitMap>,
    v6: Option<Map6>,
}

impl Alias {
    /// Each pair is native and alias; none when no family needs translation.
    pub fn new(v4: Option<(Ipv4Addr, Ipv4Addr)>, v6: Option<(Ipv6Addr, Ipv6Addr)>) -> Option<Self> {
        let alias = Self {
            v4: v4
                .filter(|(native, alias)| native != alias)
                .map(|(native, alias)| ExitMap::new(native, alias)),
            v6: v6
                .filter(|(native, alias)| native != alias)
                .map(|(native, alias)| Map6 {
                    native: native.octets(),
                    alias: alias.octets(),
                }),
        };
        (alias.v4.is_some() || alias.v6.is_some()).then_some(alias)
    }

    /// A packet to the peer, with complete checksums. Sources of subnets stay as they are.
    pub fn outbound(&self, packet: &mut [u8]) {
        match (packet.first().map(|b| b >> 4), &self.v4, &self.v6) {
            (Some(4), Some(map), _) => map.packet_out(packet),
            (Some(6), _, Some(m)) => rewrite(packet, SOURCE, &m.native, &m.alias),
            _ => {}
        }
    }

    pub fn inbound(&self, packet: &mut [u8]) {
        match (packet.first().map(|b| b >> 4), &self.v4, &self.v6) {
            (Some(4), Some(map), _) => map.inbound(packet),
            (Some(6), _, Some(m)) => rewrite(packet, DESTINATION, &m.alias, &m.native),
            _ => {}
        }
    }
}

fn change(from: &[u8; 16], to: &[u8; 16]) -> u32 {
    let words = |a: &[u8; 16], flip: u16| -> u32 {
        let words = a.as_chunks::<2>().0.iter();
        words
            .map(|w| u32::from(u16::from_be_bytes(*w) ^ flip))
            .sum()
    };
    words(from, 0xffff) + words(to, 0)
}

fn replace(packet: &mut [u8], at: usize, from: &[u8; 16], to: &[u8; 16]) -> bool {
    let found = packet.len() >= 40 && packet[0] >> 4 == 6 && packet[at..at + 16] == *from;
    if found {
        packet[at..at + 16].copy_from_slice(to);
    }
    found
}

// The transport protocol and the offset of a checksum that covers the addresses; none in a
// later fragment.
fn checksum(packet: &[u8]) -> Option<(u8, usize, u16)> {
    let (proto, start) = ipv6_next(packet)?;
    let field = start
        + match proto {
            6 => 16,
            17 => 6,
            58 => 2,
            _ => return None,
        };
    let sum = word(packet, field)?;
    // A zero is a UDP packet without a checksum.
    (proto != 17 || sum != 0).then_some((proto, field, sum))
}

fn rewrite(packet: &mut [u8], at: usize, from: &[u8; 16], to: &[u8; 16]) {
    if !replace(packet, at, from, to) {
        return;
    }
    let Some((proto, field, old)) = checksum(packet) else {
        return;
    };
    let d = change(from, to);
    let mut total = d;
    // An ICMP error quotes a packet that went the other way.
    if proto == 58
        && packet[field - 2] < 128
        && let Some(inner) = packet.get_mut(field + 6..)
        && replace(inner, SOURCE + DESTINATION - at, from, to)
    {
        total += d;
        if let Some((proto, field, old)) = checksum(inner) {
            total += settle(inner, field, proto == 17, old, d);
        }
    }
    settle(packet, field, proto == 17, old, total);
}

#[cfg(test)]
mod tests {
    use super::super::exit_nat::tests::ones;
    use super::*;

    const NATIVE: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
    const ALIAS: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0x99, 0xfe07);
    const PEER: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2);

    fn alias() -> Alias {
        Alias::new(None, Some((NATIVE, ALIAS))).expect("alias")
    }

    fn sum_ok(p: &[u8]) -> bool {
        let (proto, at) = ipv6_next(p).expect("transport");
        let body = &p[at..];
        let seed = u32::from(ones(&p[8..40], 0))
            + u32::try_from(body.len()).expect("length")
            + u32::from(proto);
        ones(body, seed) == 0xffff
    }

    fn packet(proto: u8, src: Ipv6Addr, dst: Ipv6Addr, body: &[u8], options: bool) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 0, proto, 64];
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        if options {
            p[6] = 60;
            p.extend_from_slice(&[proto, 0, 1, 4, 0, 0, 0, 0]);
        }
        let at = p.len();
        p.extend_from_slice(body);
        let len = u16::try_from(p.len() - 40).expect("length");
        p[4..6].copy_from_slice(&len.to_be_bytes());
        let field = at
            + [(6, 16), (17, 6), (58, 2)]
                .iter()
                .find(|f| f.0 == proto)
                .expect("p")
                .1;
        p[field..field + 2].fill(0);
        let seed = u32::from(ones(&p[8..40], 0))
            + u32::try_from(body.len()).expect("length")
            + u32::from(proto);
        let sum = !ones(&p[at..], seed);
        p[field..field + 2].copy_from_slice(&sum.to_be_bytes());
        assert!(sum_ok(&p));
        p
    }

    #[test]
    fn ipv6_addresses_change_both_ways_with_valid_checksums() {
        let body: Vec<u8> = (0..43)
            .map(|i| if (4..=17).contains(&i) { 0 } else { i })
            .collect();
        for proto in [6, 17, 58] {
            for options in [false, true] {
                let mut body = body.clone();
                if proto == 58 {
                    body[0] = 128;
                }
                let sent = packet(proto, NATIVE, PEER, &body, options);
                let mut p = sent.clone();
                alias().outbound(&mut p);
                assert_eq!(p[8..24], ALIAS.octets());
                assert!(sum_ok(&p), "{proto}");
                let back = packet(proto, PEER, ALIAS, &body, options);
                let mut p = back.clone();
                alias().inbound(&mut p);
                assert_eq!(p, packet(proto, PEER, NATIVE, &body, options));
                // Another host's packet, and one to another address of ours.
                for mut p in [
                    packet(proto, PEER, NATIVE, &body, options),
                    packet(proto, ALIAS, PEER, &body, options),
                ] {
                    let before = p.clone();
                    alias().outbound(&mut p);
                    alias().inbound(&mut p);
                    assert_eq!(p, before);
                }
            }
        }
    }

    #[test]
    fn an_icmpv6_error_quotes_the_address_its_reader_knows() {
        let udp = [0x9c, 0x40, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4];
        for cut in [0, 5, 60] {
            let error = |dst, src| {
                let quoted = packet(17, src, PEER, &udp, false);
                let mut body = vec![1, 4, 0, 0, 0, 0, 0, 0];
                body.extend_from_slice(&quoted[..quoted.len() - cut.min(12)]);
                if cut == 60 {
                    body.truncate(8 + 39);
                }
                packet(58, PEER, dst, &body, false)
            };
            let mut p = error(ALIAS, ALIAS);
            alias().inbound(&mut p);
            assert!(sum_ok(&p), "{cut}");
            // A cut quote has no whole checksum to compare.
            if cut == 0 {
                assert_eq!(p, error(NATIVE, NATIVE), "{cut}");
            }
        }
    }

    #[test]
    fn fragments_short_packets_and_missing_checksums_keep_their_bytes() {
        let mut p = packet(17, NATIVE, PEER, &[0; 16], false);
        p[46..48].fill(0);
        alias().outbound(&mut p);
        assert_eq!((&p[8..24], &p[46..48]), (&ALIAS.octets()[..], &[0, 0][..]));
        // A later fragment has no transport header.
        let mut p = packet(17, NATIVE, PEER, &[7; 24], false);
        p[6] = 44;
        p[40..48].copy_from_slice(&[17, 0, 0x10, 0, 0, 0, 0, 1]);
        let rest = p[24..].to_vec();
        alias().outbound(&mut p);
        assert_eq!((&p[8..24], &p[24..]), (&ALIAS.octets()[..], &rest[..]));
        for n in 0..40 {
            let mut p = packet(17, NATIVE, PEER, &[0; 8], false);
            p.truncate(n);
            let before = p.clone();
            alias().outbound(&mut p);
            assert_eq!(p, before);
        }
    }

    #[test]
    fn the_same_address_needs_no_translation() {
        let v4 = Ipv4Addr::new(100, 64, 0, 1);
        assert_eq!(Alias::new(Some((v4, v4)), Some((NATIVE, NATIVE))), None);
        assert_eq!(Alias::new(None, None), None);
    }
}
