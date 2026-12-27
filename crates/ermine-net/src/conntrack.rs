//! Removing conntrack entries by their reply tuple, over ctnetlink.
use crate::netlink::{
    self, AF_INET, AF_INET6, NLM_F_ACK, NLM_F_REQUEST, NLMSG_HDRLEN, attr, finish, nest, nf_header,
};
use ermine_io::tun::exit_nat::Flow;
use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

const CT_GET: u16 = 1 << 8 | 1;
const CT_DELETE: u16 = 1 << 8 | 2;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_ID: u16 = 12;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTO_ICMP_ID: u16 = 4;
const CTA_PROTO_ICMP_TYPE: u16 = 5;
const CTA_PROTO_ICMP_CODE: u16 = 6;
const CTA_PROTO_ICMPV6_ID: u16 = 7;
const CTA_PROTO_ICMPV6_TYPE: u16 = 8;
const CTA_PROTO_ICMPV6_CODE: u16 = 9;
const SEEN_REPLY: u32 = 1 << 1;
const NAT: u32 = 1 << 4 | 1 << 5;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_FLOWS: usize = 16;
const ECHO_REPLY6: u16 = 129 << 8;

pub fn valid(flow: &Flow) -> bool {
    let v4 = flow.src.is_ipv4();
    let echo = if v4 { (ICMP, 0) } else { (ICMPV6, ECHO_REPLY6) };
    v4 == flow.dst.is_ipv4() && (matches!(flow.proto, 6 | 17) || (flow.proto, flow.b) == echo)
}

fn family(flow: &Flow) -> u8 {
    if flow.src.is_ipv4() {
        AF_INET
    } else {
        AF_INET6
    }
}

// On Linux 4.9, a delete with no tuple flushes the whole table, so one can't be encoded without a
// flow.
fn delete(flow: Flow, id: Option<[u8; 4]>, seq: u32, out: &mut Vec<u8>) {
    let flags = NLM_F_REQUEST | NLM_F_ACK;
    let start = nf_header(out, CT_DELETE, flags, seq, family(&flow), 0);
    reply_tuple(flow, out);
    if let Some(id) = id {
        attr(out, CTA_ID, &id);
    }
    finish(out, start);
    debug_assert!(out.len() - start > NLMSG_HDRLEN + 4);
}

fn reply_tuple(flow: Flow, out: &mut Vec<u8>) {
    nest(out, CTA_TUPLE_REPLY, &mut |out| {
        nest(out, CTA_TUPLE_IP, &mut |out| {
            for (ip, v4, v6) in [
                (flow.src, CTA_IP_V4_SRC, CTA_IP_V6_SRC),
                (flow.dst, CTA_IP_V4_DST, CTA_IP_V6_DST),
            ] {
                match ip {
                    IpAddr::V4(ip) => attr(out, v4, &ip.octets()),
                    IpAddr::V6(ip) => attr(out, v6, &ip.octets()),
                }
            }
        });
        nest(out, CTA_TUPLE_PROTO, &mut |out| {
            attr(out, CTA_PROTO_NUM, &[flow.proto]);
            let icmp = match flow.proto {
                ICMP => Some((CTA_PROTO_ICMP_CODE, CTA_PROTO_ICMP_TYPE, CTA_PROTO_ICMP_ID)),
                ICMPV6 => Some((
                    CTA_PROTO_ICMPV6_CODE,
                    CTA_PROTO_ICMPV6_TYPE,
                    CTA_PROTO_ICMPV6_ID,
                )),
                _ => None,
            };
            if let Some((code_at, kind_at, id_at)) = icmp {
                let [kind, code] = flow.b.to_be_bytes();
                attr(out, code_at, &[code]);
                attr(out, kind_at, &[kind]);
                attr(out, id_at, &flow.a.to_be_bytes());
            } else {
                attr(out, CTA_PROTO_SRC_PORT, &flow.a.to_be_bytes());
                attr(out, CTA_PROTO_DST_PORT, &flow.b.to_be_bytes());
            }
        });
    });
}

// A LAN host can show us the connection of any other: conntrack passes an invalid packet on
// untranslated, and only IPv4 has one address per exit. So a translated entry in use stays. An
// untranslated one may be older than the rule: the next packet makes it anew.
fn removable(status: u32) -> bool {
    status & SEEN_REPLY == 0 || status & NAT == 0
}

fn removable_id(entry: &[u8]) -> Option<[u8; 4]> {
    let (mut status, mut id) = (None, None);
    for (kind, data) in netlink::attrs(entry) {
        match kind {
            CTA_STATUS => status = data.first_chunk().map(|s| u32::from_be_bytes(*s)),
            CTA_ID => id = data.first_chunk().copied(),
            _ => (),
        }
    }
    id.filter(|_| status.is_some_and(removable))
}

fn find_removable(socket: &OwnedFd, flow: Flow) -> io::Result<Option<[u8; 4]>> {
    let mut request = vec![family(&flow), 0, 0, 0];
    reply_tuple(flow, &mut request);
    let never = AtomicBool::new(false);
    let limits = (TIMEOUT, 8192);
    let found = match netlink::transact(socket, CT_GET, &request, 1, &never, false, limits) {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
        found => found?,
    };
    let entry = found.first().and_then(|(_, body)| body.get(4..));
    Ok(entry.and_then(removable_id))
}

// Ok(false): no ctnetlink delete in this kernel.
fn classify(errno: i32) -> Result<bool, i32> {
    match errno {
        0 | libc::ENOENT => Ok(true),
        libc::EINVAL | libc::EOPNOTSUPP => Ok(false),
        errno => Err(errno),
    }
}

fn deletes(socket: &OwnedFd, flows: &[Flow]) -> io::Result<Vec<i32>> {
    let (_keep, cancel) = crate::firewall::cancel_pair()?;
    let mut errnos = Vec::with_capacity(flows.len());
    let mut out = Vec::new();
    for chunk in flows.chunks(MAX_FLOWS) {
        out.clear();
        let mut seq = 1;
        for flow in chunk {
            let mut id = None;
            if flow.src.is_ipv6() {
                id = match find_removable(socket, *flow) {
                    Ok(None) => continue,
                    Ok(id) => id,
                    Err(e) => match e.raw_os_error() {
                        Some(errno) => {
                            errnos.push(errno);
                            continue;
                        }
                        None => return Err(e),
                    },
                };
            }
            delete(*flow, id, seq, &mut out);
            seq += 1;
        }
        if out.is_empty() {
            continue;
        }
        errnos.extend(
            netlink::acks(socket, &out, 1..seq, &cancel, TIMEOUT).map_err(io::Error::other)?,
        );
    }
    Ok(errnos)
}

/// Removes the conntrack entry whose reply tuple is each of `flows`; an IPv6 one only without a
/// reply or without a translation. False: no ctnetlink in this kernel.
pub fn forget(flows: &[Flow]) -> io::Result<bool> {
    if !flows.iter().all(valid) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if flows.is_empty() {
        return Ok(true);
    }
    let socket = match netlink::socket(libc::NETLINK_NETFILTER) {
        Ok(socket) => socket,
        Err(e) if e.raw_os_error() == Some(libc::EPROTONOSUPPORT) => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut failed = None;
    for errno in deletes(&socket, flows)? {
        match classify(errno) {
            Ok(true) => (),
            Ok(false) => return Ok(false),
            Err(errno) => failed = failed.or(Some(errno)),
        }
    }
    failed.map_or(Ok(true), |errno| Err(io::Error::from_raw_os_error(errno)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const LO6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    fn udp() -> Flow {
        Flow {
            proto: 17,
            src: LO,
            dst: LO,
            a: 53,
            b: 40000,
        }
    }
    fn echo() -> Flow {
        Flow {
            proto: 1,
            src: LO,
            dst: LO,
            a: 0x521a,
            b: 0,
        }
    }
    fn v6(flow: Flow) -> Flow {
        Flow {
            src: LO6,
            dst: LO6,
            ..flow
        }
    }
    fn echo6() -> Flow {
        Flow {
            proto: 58,
            b: ECHO_REPLY6,
            ..v6(echo())
        }
    }
    fn encoded(flow: Flow, seq: u32) -> Vec<u8> {
        let mut out = Vec::new();
        delete(flow, None, seq, &mut out);
        out
    }

    // The CTA_TUPLE_REPLY attributes that `conntrack -D` sent for these entries under strace
    // (conntrack-tools 1.4.9, Linux 7.2, x86-64).
    #[test]
    #[cfg(target_endian = "little")]
    fn deletes_encode_to_what_conntrack_sends() {
        let header = |len: u8, seq: u8| {
            [
                [len, 0, 0, 0, 2, 1, 5, 0, seq, 0, 0, 0, 0, 0, 0, 0],
                [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ]
            .concat()[..20]
                .to_vec()
        };
        let ip =
            b"\x14\x00\x01\x80\x08\x00\x01\x00\x7f\x00\x00\x01\x08\x00\x02\x00\x7f\x00\x00\x01";
        let mut wanted = header(72, 7);
        wanted.extend_from_slice(b"\x34\x00\x02\x80");
        wanted.extend_from_slice(ip);
        wanted.extend_from_slice(
            b"\x1c\x00\x02\x80\x05\x00\x01\x00\x11\x00\x00\x00\x06\x00\x02\x00\x00\x35\x00\x00\
              \x06\x00\x03\x00\x9c\x40\x00\x00",
        );
        assert_eq!(encoded(udp(), 7), wanted);
        let mut wanted = header(80, 9);
        wanted.extend_from_slice(b"\x3c\x00\x02\x80");
        wanted.extend_from_slice(ip);
        wanted.extend_from_slice(
            b"\x24\x00\x02\x80\x05\x00\x01\x00\x01\x00\x00\x00\x05\x00\x06\x00\x00\x00\x00\x00\
              \x05\x00\x05\x00\x00\x00\x00\x00\x06\x00\x04\x00\x52\x1a\x00\x00",
        );
        assert_eq!(encoded(echo(), 9), wanted);
        // As linux/netfilter/nfnetlink_conntrack.h numbers them.
        let one = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
        let mut wanted = header(112, 3);
        wanted[16] = 10;
        wanted.extend_from_slice(b"\x54\x00\x02\x80\x2c\x00\x01\x80\x14\x00\x03\x00");
        wanted.extend_from_slice(one);
        wanted.extend_from_slice(b"\x14\x00\x04\x00");
        wanted.extend_from_slice(one);
        wanted.extend_from_slice(
            b"\x24\x00\x02\x80\x05\x00\x01\x00\x3a\x00\x00\x00\x05\x00\x09\x00\x00\x00\x00\x00\
              \x05\x00\x08\x00\x81\x00\x00\x00\x06\x00\x07\x00\x52\x1a\x00\x00\x08\x00\x0c\x00\
              \x01\x02\x03\x04",
        );
        let mut out = Vec::new();
        delete(echo6(), Some([1, 2, 3, 4]), 3, &mut out);
        wanted[0] = u8::try_from(out.len()).unwrap_or(0);
        assert_eq!(out, wanted);
    }

    fn tuple(message: &[u8]) -> Option<(u16, Vec<u16>)> {
        let (kind, data) = netlink::attrs(message.get(NLMSG_HDRLEN + 4..)?).next()?;
        Some((kind, netlink::attrs(data).map(|(kind, _)| kind).collect()))
    }

    #[test]
    fn every_delete_carries_a_whole_reply_tuple() -> Result<()> {
        let tcp = Flow { proto: 6, ..udp() };
        let empty = Flow {
            proto: 17,
            src: Ipv4Addr::UNSPECIFIED.into(),
            dst: Ipv4Addr::UNSPECIFIED.into(),
            a: 0,
            b: 0,
        };
        let mut out = Vec::new();
        let flows = [udp(), tcp, echo(), empty, v6(udp()), echo6()];
        for (seq, flow) in (1..).zip(flows) {
            delete(flow, None, seq, &mut out);
        }
        let mut seen = 0;
        let mut rest = &out[..];
        while !rest.is_empty() {
            let len = usize::try_from(netlink::read_u32(rest, 0).ok_or("length")?)?;
            let message = rest.get(..len).ok_or("short")?;
            assert_eq!(
                message[4..8],
                [CT_DELETE.to_ne_bytes(), 5u16.to_ne_bytes()].concat()
            );
            assert_eq!(message[16..20], [family(&flows[seen]), 0, 0, 0]);
            let (kind, inner) = tuple(message).ok_or("no attribute")?;
            assert_eq!(kind, CTA_TUPLE_REPLY);
            assert_eq!(inner, [CTA_TUPLE_IP, CTA_TUPLE_PROTO]);
            let flagged = (CTA_TUPLE_REPLY | netlink::NLA_F_NESTED).to_ne_bytes();
            assert_eq!(message[22..24], flagged);
            let attr_len = usize::from(u16::from_ne_bytes([message[20], message[21]]));
            assert_eq!(NLMSG_HDRLEN + 4 + attr_len, len);
            seen += 1;
            rest = &rest[len..];
        }
        assert_eq!(seen, flows.len());
        Ok(())
    }

    #[test]
    fn acks_tell_done_from_unsupported_and_failed() {
        assert_eq!(classify(0), Ok(true));
        assert_eq!(classify(libc::ENOENT), Ok(true));
        assert_eq!(classify(libc::EINVAL), Ok(false));
        assert_eq!(classify(libc::EOPNOTSUPP), Ok(false));
        assert_eq!(classify(libc::EPERM), Err(libc::EPERM));
        assert_eq!(classify(libc::EBUSY), Err(libc::EBUSY));
    }

    #[test]
    fn only_tuples_the_kernel_parses_are_sent() {
        assert!(valid(&udp()) && valid(&echo()) && valid(&Flow { proto: 6, ..udp() }));
        assert!(valid(&v6(udp())) && valid(&echo6()));
        assert!(!valid(&v6(echo())) && !valid(&Flow { b: 0, ..echo6() }));
        assert!(!valid(&Flow { dst: LO6, ..udp() }));
        assert!(!valid(&Flow { proto: 47, ..udp() }));
        assert!(!valid(&Flow {
            b: 0x0800,
            ..echo()
        }));
        let error = forget(&[udp(), Flow { proto: 0, ..udp() }]).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(matches!(forget(&[]), Ok(true)));
    }

    #[test]
    fn deletes_collect_every_ack_in_order() -> Result<()> {
        let (tx, rx) = std::os::unix::net::UnixDatagram::pair()?;
        let rx = OwnedFd::from(rx);
        let ack = |seq: u32, errno: i32| {
            let mut out = Vec::new();
            out.extend_from_slice(&20u32.to_ne_bytes());
            out.extend_from_slice(&2_u16.to_ne_bytes());
            out.extend_from_slice(&[0; 2]);
            out.extend_from_slice(&seq.to_ne_bytes());
            out.extend_from_slice(&0u32.to_ne_bytes());
            out.extend_from_slice(&(-errno).to_ne_bytes());
            out
        };
        let mut both = ack(2, libc::ENOENT);
        both.extend(ack(3, libc::EPERM));
        tx.send(&both)?;
        tx.send(&ack(9, libc::EIO))?;
        tx.send(&ack(1, 0))?;
        let flows = [udp(), echo(), Flow { proto: 6, ..udp() }];
        assert_eq!(deletes(&rx, &flows)?, [0, libc::ENOENT, libc::EPERM]);
        Ok(())
    }

    #[test]
    fn only_a_translated_entry_in_use_stays() {
        let (expected, confirmed, done, ndm) = (1, 1 << 3, 3 << 7, 0x1f << 20);
        for other in [0, expected | confirmed | done | ndm | 1 << 2 | 1 << 6] {
            for nat in [1 << 4, 1 << 5, 3 << 4] {
                assert!(removable(other | nat));
                assert!(!removable(other | nat | SEEN_REPLY));
            }
            assert!(removable(other) && removable(other | SEEN_REPLY));
        }
        // SEEN_REPLY, CONFIRMED and both DONE bits, then SRC_NAT too.
        let entry = |status: &[u8], id: &[u8]| {
            let mut out = Vec::new();
            nest(&mut out, CTA_TUPLE_REPLY, &mut |out| attr(out, 1, &[0; 9]));
            attr(&mut out, CTA_STATUS, status);
            attr(&mut out, CTA_ID, id);
            out
        };
        let id = [1, 2, 3, 4];
        assert_eq!(removable_id(&entry(&[0, 0, 1, 0x8a], &id)), Some(id));
        assert_eq!(removable_id(&entry(&[0, 0, 1, 0x9a], &id)), None);
        assert_eq!(removable_id(&entry(&[0, 0, 1], &id)), None);
        assert_eq!(removable_id(&entry(&[0, 0, 1, 0x8a], &id[..3])), None);
        assert_eq!(removable_id(&[]), None);
    }

    const INNER: &str = "ERMINE_CONNTRACK_NETNS_TEST";

    #[test]
    fn a_real_entry_goes_by_its_reply_tuple() -> Result<()> {
        if std::env::var_os(INNER).is_some() {
            return inside_namespace();
        }
        Ok(ermine_core::testing::in_user_namespace(
            "conntrack::tests::a_real_entry_goes_by_its_reply_tuple",
            INNER,
            "1",
            "conntrack namespace test",
        )?)
    }

    fn inside_namespace() -> Result<()> {
        use crate::netlink::{Op, apply, ifindex};
        let nft = |args: &[&str]| {
            std::process::Command::new("nft")
                .args(args)
                .status()
                .is_ok_and(|s| s.success())
        };
        // Conntrack is on in a namespace only once a rule needs it.
        let chain = "{ type filter hook output priority 0; }";
        if !nft(&["add", "table", "ip", "t"])
            || !nft(&["add", "chain", "ip", "t", "o", chain])
            || !nft(&[
                "add", "rule", "ip", "t", "o", "ct", "state", "new", "counter",
            ])
        {
            eprintln!("skipping conntrack namespace test: no nft with conntrack");
            return Ok(());
        }
        let (_keep, cancel) = crate::firewall::cancel_pair()?;
        let lo = ifindex("lo")?;
        apply(&[Op::LinkUp { ifindex: lo }], &cancel, TIMEOUT)?;
        let socket = std::net::UdpSocket::bind((LO, 40000))?;
        socket.send_to(b"x", (LO, 53))?;
        let netfilter = netlink::socket(libc::NETLINK_NETFILTER)?;
        let tcp = Flow { proto: 6, ..udp() };
        let first = deletes(&netfilter, &[echo(), udp(), tcp])?;
        if first.contains(&libc::EINVAL) {
            eprintln!("skipping conntrack namespace test: no conntrack netlink");
            return Ok(());
        }
        assert_eq!(first, [libc::ENOENT, 0, libc::ENOENT]);
        assert_eq!(deletes(&netfilter, &[udp()])?, [libc::ENOENT]);
        socket.send_to(b"x", (LO, 53))?;
        assert!(forget(&[udp(), echo()])?);
        assert_eq!(deletes(&netfilter, &[udp()])?, [libc::ENOENT]);

        for args in [
            &["add", "table", "ip6", "t"][..],
            &["add", "chain", "ip6", "t", "o", chain],
            &["add", "rule", "ip6", "t", "o", "ct", "state", "new"],
        ] {
            assert!(nft(args), "{args:?}");
        }
        let open = |flow| Ok::<_, io::Error>(find_removable(&netfilter, flow)?.is_some());
        let server = std::net::UdpSocket::bind((LO6, 53))?;
        let socket = std::net::UdpSocket::bind((LO6, 40000))?;
        let (dns, tcp) = (
            v6(udp()),
            Flow {
                proto: 6,
                ..v6(udp())
            },
        );
        assert!(!open(dns)?);
        socket.send_to(b"x", (LO6, 53))?;
        assert!(open(dns)? && !open(tcp)?);
        assert!(forget(&[tcp, dns, echo6(), udp()])? && !open(dns)?);
        server.recv_from(&mut [0; 1])?;
        let raw = |flow| {
            let mut out = Vec::new();
            delete(flow, None, 1, &mut out);
            netlink::acks(&netfilter, &out, 1..2, &cancel, TIMEOUT).map_err(io::Error::other)
        };
        // The kernel knows the ping by the tuple we name.
        let ping = std::process::Command::new("ping")
            .args(["-6", "-c1", "-e21018", "::1"])
            .status();
        if ping.is_ok_and(|status| status.success()) {
            assert_eq!(raw(echo6())?, [0]);
        }
        // An answered connection of before the rule is translated only once it is forgotten.
        for socket in [&server, &socket] {
            socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        }
        let mut buffer = [0; 1];
        let mut ask = || {
            socket.send_to(b"x", (LO6, 53))?;
            let (_, from) = server.recv_from(&mut buffer)?;
            server.send_to(b"y", from)?;
            socket.recv_from(&mut buffer)?;
            Ok::<_, io::Error>(from.port())
        };
        assert_eq!((ask()?, ask()?), (40000, 40000));
        let snat = "udp dport 53 snat to [::1]:41000";
        let chain = "{ type nat hook postrouting priority 100; }";
        if !nft(&["add", "chain", "ip6", "t", "p", chain])
            || !nft(&["add", "rule", "ip6", "t", "p", snat])
        {
            eprintln!("skipping the translation in the conntrack namespace test: no nft nat");
            return Ok(());
        }
        assert_eq!(ask()?, 40000);
        assert!(open(dns)? && forget(&[dns])?);
        assert_eq!(ask()?, 41000);
        // Now it stays, whoever showed us its packet.
        let translated = Flow { b: 41000, ..dns };
        assert!(!open(translated)? && forget(&[translated])?);
        assert_eq!(
            (raw(translated)?, raw(translated)?),
            (vec![0], vec![libc::ENOENT])
        );
        Ok(())
    }
}
