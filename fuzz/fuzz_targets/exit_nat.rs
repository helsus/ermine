#![no_main]
#![forbid(unsafe_code)]
use ermine_io::tun::exit_nat::{ExitMap, Outbound, reply_flow};
use ermine_io::tun::offload::{Header, Segments, VNET_LEN};
use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;

// Independent RFC 1071 oracle.
fn fold(bytes: &[u8], mut sum: u32) -> u16 {
    for chunk in bytes.chunks(2) {
        sum += u32::from(chunk[0]) << 8 | u32::from(*chunk.get(1).unwrap_or(&0));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}
fn ihl(p: &[u8]) -> usize {
    usize::from(p[0] & 15) * 4
}
fn pseudo(p: &[u8]) -> u32 {
    u32::from(fold(&p[12..20], 0)) + (p.len() - ihl(p)) as u32 + u32::from(p[9])
}
fn field(p: &[u8]) -> usize {
    ihl(p)
        + match p[9] {
            6 => 16,
            17 => 6,
            _ => 2,
        }
}
// An unfragmented IPv4 TCP, UDP or ICMP packet that fills the slice.
fn whole(p: &[u8]) -> bool {
    p.len() >= 20
        && p[0] >> 4 == 4
        && ihl(p) >= 20
        && usize::from(u16::from_be_bytes([p[2], p[3]])) == p.len()
        && u16::from_be_bytes([p[6], p[7]]) & 0x3fff == 0
        && match p[9] {
            6 => p.len() >= ihl(p) + 20,
            17 | 1 => p.len() >= ihl(p) + 8,
            _ => false,
        }
}
fn header_ok(p: &[u8]) -> bool {
    fold(&p[..ihl(p)], 0) == 0xffff
}
fn valid(p: &[u8]) -> bool {
    let ip = ihl(p);
    header_ok(p)
        && match p[9] {
            17 if p[ip + 6..ip + 8] == [0, 0] => true,
            1 => fold(&p[ip..], 0) == 0xffff,
            _ => fold(&p[ip..], pseudo(p)) == 0xffff,
        }
}
fn fix(p: &mut [u8]) {
    let ip = ihl(p);
    p[10..12].fill(0);
    let sum = !fold(&p[..ip], 0);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    let at = field(p);
    p[at..at + 2].fill(0);
    let seed = if p[9] == 1 { 0 } else { pseudo(p) };
    let mut sum = !fold(&p[ip..], seed);
    if p[9] == 17 && sum == 0 {
        sum = 0xffff;
    }
    p[at..at + 2].copy_from_slice(&sum.to_be_bytes());
}
fn packet(proto: u8, options: usize, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let ip = 20 + options;
    let transport = if proto == 6 { 20 } else { 8 };
    let mut p = vec![0; ip + transport + payload.len()];
    p[0] = 0x40 | (ip / 4) as u8;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[4..10].copy_from_slice(&[0xff, 0xfe, 0x40, 0, 64, proto]);
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..ip].fill(1);
    match proto {
        6 => {
            p[ip..ip + 4].copy_from_slice(&[0x9c, 0x40, 0, 80]);
            p[ip + 12..ip + 16].copy_from_slice(&[0x50, 0x18, 0x20, 0]);
        }
        17 => {
            p[ip..ip + 4].copy_from_slice(&[0x9c, 0x40, 0, 53]);
            p[ip + 4..ip + 6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        }
        _ => p[ip..ip + 8].copy_from_slice(&[8, 0, 0, 0, 0x77, 1, 0, 9]),
    }
    p[ip + transport..].copy_from_slice(payload);
    fix(&mut p);
    p
}
fn error(kind: u8, src: [u8; 4], dst: [u8; 4], quote: &[u8]) -> Vec<u8> {
    let mut p = packet(1, 0, src, dst, quote);
    p[20..28].copy_from_slice(&[kind, 1, 0, 0, 0, 0, 0, 0]);
    fix(&mut p);
    p
}
fn frame(header: Header, p: &[u8]) -> Vec<u8> {
    let mut f = vec![0; VNET_LEN];
    header.encode(&mut f);
    f.extend_from_slice(p);
    f
}
fn split(header: Header, packet: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let mut segments = Segments::new(header, packet, mtu).expect("segments");
    let mut out = [0; 2048];
    let mut all = Vec::new();
    while let Some(n) = segments.next(&mut out) {
        all.push(out[..n].to_vec());
        assert!(all.len() <= 65_536);
    }
    assert!(segments.finished());
    all
}

// A valid device packet, in each form the TUN delivers, through translation and segmentation, then
// a reply and both kinds of ICMP error.
fn structured(data: &[u8]) {
    let [
        mode,
        i0,
        i1,
        i2,
        i3,
        o0,
        o1,
        o2,
        o3,
        f0,
        f1,
        f2,
        f3,
        opts,
        s0,
        l0,
        l1,
        q0,
        rest @ ..,
    ] = data
    else {
        return;
    };
    let (inside, outside, far) = (
        [*i0, *i1, *i2, *i3],
        [*o0, *o1, *o2, *o3],
        [*f0, *f1, *f2, *f3],
    );
    let map = ExitMap::new(inside.into(), outside.into());
    let proto = [6, 17, 1][usize::from(mode % 3)];
    let form = mode / 3 % 3;
    let gso = form == 2 && proto != 1;
    let options = if gso { 0 } else { usize::from(opts % 11) * 4 };
    let len = usize::from(u16::from_le_bytes([*l0, *l1])) % if gso { 9000 } else { 1200 };
    let payload: Vec<u8> = (0..len)
        .map(|i| {
            if rest.is_empty() {
                i as u8
            } else {
                rest[i % rest.len()]
            }
        })
        .collect();
    // Sometimes to the node itself.
    let dst = if mode & 0x80 == 0 { far } else { outside };
    let mut p = packet(proto, options, inside, dst, &payload);
    assert!(valid(&p));
    // Its conntrack entry: the other direction, by ports or echo ID.
    let flow = reply_flow(&p).expect("flow");
    assert_eq!(
        (flow.proto, flow.src, flow.dst),
        (proto, dst.into(), inside.into())
    );
    let ip = ihl(&p);
    let ports = match proto {
        1 => (u16::from_be_bytes([p[ip + 4], p[ip + 5]]), 0),
        _ => (
            u16::from_be_bytes([p[ip + 2], p[ip + 3]]),
            u16::from_be_bytes([p[ip], p[ip + 1]]),
        ),
    };
    assert_eq!((flow.a, flow.b), ports);
    let (ip, at) = (ihl(&p), field(&p));
    let mtu = 1500;
    let header = if form == 0 {
        Header::default()
    } else {
        // CHECKSUM_PARTIAL: the pseudo-header sum, or nothing for ICMP.
        let seed = if proto == 1 { 0 } else { fold(&[], pseudo(&p)) };
        p[at..at + 2].copy_from_slice(&seed.to_be_bytes());
        Header {
            flags: 1,
            kind: match (gso, proto) {
                (false, _) => 0,
                (true, 6) => 1,
                (true, _) => 5,
            },
            header_len: if gso {
                (ip + if proto == 6 { 20 } else { 8 }) as u16
            } else {
                0
            },
            segment_size: if gso { 1 + u16::from(*s0) * 5 } else { 0 },
            checksum_start: ip as u16,
            checksum_offset: (at - ip) as u16,
        }
    };
    let mut f = frame(header, &p);
    assert_eq!(map.outbound(&mut f), Outbound::Translated);
    assert_eq!(f[..VNET_LEN], frame(header, &[])[..]);
    let sent = &f[VNET_LEN..];
    assert_eq!(sent[12..16], outside);
    if form == 0 {
        assert!(valid(sent), "complete checksum");
    }
    let mut joined = Vec::new();
    let segments = split(header, sent, if gso { mtu } else { 65_535 });
    for s in &segments {
        assert!(whole(s) && valid(s), "segment checksum");
        assert_eq!(s[12..20], [outside, dst].concat());
        joined.extend_from_slice(&s[p.len() - len..]);
    }
    if gso {
        assert_eq!(joined, payload);
    } else {
        assert_eq!(segments.len(), 1);
        // The way back, when it was to the node itself.
        let mut back = segments[0].clone();
        map.inbound(&mut back);
        assert!(valid(&back), "there and back");
        assert_eq!(back[16..20], if dst == outside { inside } else { dst });
    }
    // A reply, and an error from a router on the path that quotes part of the packet.
    let mut reply = packet(proto, options, far, outside, &payload);
    map.inbound(&mut reply);
    assert!(valid(&reply), "reply checksum");
    assert_eq!(reply[16..20], inside);
    let quoted = &segments[0][..segments[0].len().min(usize::from(*q0) * 2)];
    let mut e = error([3, 11, 12][usize::from(q0 % 3)], far, outside, quoted);
    map.inbound(&mut e);
    assert!(valid(&e), "error in");
    assert_eq!(e[16..20], inside);
    if quoted.len() >= ip {
        assert_eq!(e[28 + 12..28 + 16], inside);
        assert!(header_ok(&e[28..]), "quote in");
        if quoted.len() == segments[0].len() {
            assert!(valid(&e[28..]), "whole quote in");
        }
    }
    // The router's own error about the reply.
    let quoted = &reply[..reply.len().min(usize::from(*q0) * 2)];
    let e = error([3, 11, 12][usize::from(q0 % 3)], inside, far, quoted);
    let mut f = frame(Header::default(), &e);
    assert_eq!(map.outbound(&mut f), Outbound::Translated);
    let e = &f[VNET_LEN..];
    assert!(valid(e), "error out");
    if quoted.len() >= ip {
        assert_eq!(e[28 + 16..28 + 20], outside);
        assert!(header_ok(&e[28..]), "quote out");
        if quoted.len() == reply.len() {
            assert!(valid(&e[28..]), "whole quote out");
        }
    }
}

// Any bytes: no panic, only a translated packet changes, and a valid packet stays valid.
fn arbitrary(data: &[u8]) {
    let [i0, i1, i2, i3, o0, o1, o2, o3, rest @ ..] = data else {
        return;
    };
    let (inside, outside) = ([*i0, *i1, *i2, *i3], [*o0, *o1, *o2, *o3]);
    let map = ExitMap::new(inside.into(), outside.into());
    // Any bytes name no connection or one conntrack can hold, at the packet's other end.
    for p in [Some(rest), rest.get(VNET_LEN..)].into_iter().flatten() {
        if let Some(flow) = reply_flow(p) {
            let (src, dst) = match (flow.src, flow.dst) {
                (IpAddr::V4(src), IpAddr::V4(dst)) => {
                    assert!(matches!(flow.proto, 1 | 6 | 17));
                    assert!(flow.proto != 1 || flow.b == 0);
                    assert!(p[0] >> 4 == 4 && p.len() >= ihl(p) + 8 && ihl(p) >= 20);
                    (src.octets().to_vec(), dst.octets().to_vec())
                }
                (IpAddr::V6(src), IpAddr::V6(dst)) => {
                    assert!(matches!(flow.proto, 58 | 6 | 17));
                    assert!(flow.proto != 58 || flow.b == 129 << 8);
                    assert!(p[0] >> 4 == 6 && p.len() >= 48);
                    (src.octets().to_vec(), dst.octets().to_vec())
                }
                _ => panic!("mixed families"),
            };
            let (at, len) = if src.len() == 4 { (12, 4) } else { (8, 16) };
            assert_eq!(dst, p[at..at + len]);
            assert_eq!(src, p[at + len..at + 2 * len]);
        }
    }
    let mut f = rest.to_vec();
    match map.outbound(&mut f) {
        Outbound::Translated => {
            assert_eq!(rest[VNET_LEN + 12..VNET_LEN + 16], inside);
            assert_eq!(f[VNET_LEN + 12..VNET_LEN + 16], outside);
            assert_eq!(f[..VNET_LEN], rest[..VNET_LEN]);
            let header = Header::decode(&f).expect("vnet header");
            let (before, after) = (&rest[VNET_LEN..], &f[VNET_LEN..]);
            if header.kind == 0 && header.flags & 1 == 0 && whole(before) && valid(before) {
                assert!(valid(after), "outbound broke a checksum");
            }
            if let Some(mut segments) = Segments::new(header, after, 65_535) {
                let mut out = vec![0; 65_535];
                for _ in 0..128 {
                    if segments.next(&mut out).is_none() {
                        break;
                    }
                }
            }
        }
        Outbound::Other | Outbound::Refused => assert_eq!(f, rest),
    }
    let mut p = rest.to_vec();
    map.inbound(&mut p);
    if p != rest {
        assert_eq!(rest[16..20], outside);
        assert_eq!(p[16..20], inside);
        if whole(rest) && valid(rest) {
            assert!(valid(&p), "inbound broke a checksum");
        }
    }
    if let Some(sent) = f.get_mut(VNET_LEN..) {
        map.inbound(sent);
    }
}

fuzz_target!(|data: &[u8]| {
    match data.split_first() {
        Some((selector, rest)) if selector & 1 == 0 => structured(rest),
        Some((_, rest)) => arbitrary(rest),
        None => {}
    }
});
