#![no_main]
#![forbid(unsafe_code)]
use ermine_io::tun::offload;
use libfuzzer_sys::fuzz_target;
use offload::{Flows, Gro, Header, MAX_TAILS, Push, Segments, VNET_LEN};
use std::ops::Range;

// The packets end to end, and the range of each.
fn arena(packets: &[&[u8]]) -> (Vec<u8>, Vec<Range<usize>>) {
    let mut at = 0;
    let ranges = packets
        .iter()
        .map(|p| {
            at += p.len();
            at - p.len()..at
        })
        .collect();
    (packets.concat(), ranges)
}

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
fn pseudo(packet: &[u8], ip: usize, proto: u8) -> u32 {
    let addresses = if ip == 40 {
        &packet[8..40]
    } else {
        &packet[12..20]
    };
    u32::from(fold(addresses, 0)) + (packet.len() - ip) as u32 + u32::from(proto)
}
fn checksum_field(ip: usize, tcp: bool) -> usize {
    ip + if tcp { 16 } else { 6 }
}
fn fix(packet: &mut [u8], ip: usize, tcp: bool) {
    if ip == 20 {
        packet[10..12].fill(0);
        let sum = !fold(&packet[..20], 0);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    let field = checksum_field(ip, tcp);
    packet[field..field + 2].fill(0);
    let mut sum = !fold(&packet[ip..], pseudo(packet, ip, if tcp { 6 } else { 17 }));
    if !tcp && sum == 0 {
        sum = 0xffff;
    }
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
}
fn valid(packet: &[u8], ip: usize, tcp: bool) -> bool {
    (ip == 40 || fold(&packet[..20], 0) == 0xffff)
        && fold(&packet[ip..], pseudo(packet, ip, if tcp { 6 } else { 17 })) == 0xffff
}

fn split(header: Header, packet: &[u8], mtu: usize) -> Option<Vec<Vec<u8>>> {
    let mut segments = Segments::new(header, packet, mtu)?;
    let mut out = [0; 2048];
    let mut all = Vec::new();
    while let Some(n) = segments.next(&mut out) {
        all.push(out[..n].to_vec());
        assert!(all.len() <= 65_536);
    }
    assert!(segments.finished());
    Some(all)
}

// Valid TCP/UDP over IPv4/IPv6 with one mutated field: split, coalesce, re-split.
fn structured(data: &[u8]) {
    let [mode, field, value, s0, s1, m0, l0, l1, rest @ ..] = data else {
        return;
    };
    let v6 = mode & 1 != 0;
    let tcp = mode & 2 != 0;
    let options = tcp && mode & 4 != 0;
    let ip = if v6 { 40 } else { 20 };
    let transport = if tcp {
        if options { 32 } else { 20 }
    } else {
        8
    };
    let header_len = ip + transport;
    let mtu = 1280 + usize::from(*m0) % 221;
    let segment = 1 + usize::from(u16::from_le_bytes([*s0, *s1])) % (mtu - header_len);
    let payload = usize::from(u16::from_le_bytes([*l0, *l1])) % 20_000;
    let mut p = vec![0; header_len + payload];
    for (i, b) in p[header_len..].iter_mut().enumerate() {
        *b = if rest.is_empty() {
            i as u8
        } else {
            rest[i % rest.len()]
        };
    }
    let total = p.len() as u16;
    if v6 {
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(total - 40).to_be_bytes());
        p[6] = if tcp { 6 } else { 17 };
        p[7] = 64;
        p[23] = 1;
        p[39] = 2;
    } else {
        p[0] = 0x45;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[4..6].copy_from_slice(&[0xff, 0xfe]);
        p[6] = 0x40;
        p[8] = 64;
        p[9] = if tcp { 6 } else { 17 };
        p[15] = 1;
        p[19] = 2;
    }
    p[ip..ip + 4].copy_from_slice(&[0x9c, 0x40, 0, 80]);
    if tcp {
        p[ip + 4..ip + 8].copy_from_slice(&(u32::MAX - 700).to_be_bytes());
        p[ip + 12] = ((transport / 4) as u8) << 4;
        p[ip + 13] = 0x18;
        p[ip + 14] = 0x20;
        if options {
            p[ip + 20..ip + 32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
        }
    } else {
        p[ip + 4..ip + 6].copy_from_slice(&((total as usize - ip) as u16).to_be_bytes());
    }
    // Mutate one field that keeps the packet well-formed.
    match field % 12 {
        0 => p[1] = *value,
        1 => p[if v6 { 7 } else { 8 }] = *value,
        2 => p[if v6 { 3 } else { 5 }] = *value,
        3 => {
            p[if v6 {
                8 + usize::from(*value) % 16
            } else {
                12 + usize::from(*value) % 4
            }] ^= 0xa5
        }
        4 => {
            p[if v6 {
                24 + usize::from(*value) % 16
            } else {
                16 + usize::from(*value) % 4
            }] ^= 0x5a
        }
        5 => p[ip + usize::from(*value) % 4] = *value,
        6 if tcp => p[ip + 4 + usize::from(*value) % 8] = *value,
        7 if tcp => p[ip + 13] = *value,
        8 if tcp => p[ip + 14 + usize::from(*value) % 4] = *value,
        9 if options => p[ip + 20 + usize::from(*value) % 12] = *value,
        10 if payload > 0 => p[header_len + usize::from(*value) * 97 % payload] ^= 0xff,
        11 if !v6 => p[6] = 0,
        _ => {}
    }
    fix(&mut p, ip, tcp);
    assert!(valid(&p, ip, tcp));
    let header = Header {
        flags: 1,
        kind: match (tcp, v6) {
            (false, _) => 5,
            (true, false) => 1,
            (true, true) => 4,
        },
        header_len: header_len as u16,
        segment_size: segment as u16,
        checksum_start: ip as u16,
        checksum_offset: if tcp { 16 } else { 6 },
    };
    let flags = if tcp { p[ip + 13] } else { 0 };
    let Some(segments) = split(header, &p, mtu) else {
        assert!(tcp && flags & 0x26 != 0, "valid packet rejected");
        return;
    };
    assert!(!(tcp && flags & 0x26 != 0), "SYN/RST/URG segmented");
    let mut joined = Vec::new();
    for s in &segments {
        assert!(s.len() <= mtu && s.len() >= header_len);
        assert!(valid(s, ip, tcp), "bad segment checksum");
        joined.extend_from_slice(&s[header_len..]);
    }
    assert_eq!(joined, p[header_len..]);
    if payload == 0 || tcp && (flags & !0x19 != 0 || flags & 0x10 == 0) {
        return;
    }
    // One head and MAX_TAILS tails fit in a frame, and a USO write takes 64 datagrams.
    let room = if tcp { MAX_TAILS + 1 } else { 64 };
    if (2..=room).contains(&segments.len()) {
        interleaved(&segments, ip, tcp, mtu);
    }
    if !tcp && !v6 && p[6] & 0x40 != 0 && (3..=room + 1).contains(&segments.len()) {
        gapped(&segments, mtu, usize::from(*value));
    }
    let mut gro = Gro::new();
    gro.udp(true);
    let (bytes, ranges) = arena(&segments.iter().map(|s| &s[..]).collect::<Vec<_>>());
    for (i, at) in ranges.into_iter().enumerate() {
        assert_eq!(
            gro.push(&bytes, at),
            i < room,
            "segment {i} of {}",
            segments.len()
        );
    }
    if segments.len() > room {
        return;
    }
    assert_eq!(usize::from(gro.count()), segments.len());
    let merged = gro.finish(&bytes).to_vec();
    let field = checksum_field(ip, tcp);
    let body = &merged[VNET_LEN..];
    if segments.len() == 1 && !tcp {
        assert_eq!(body, &segments[0][..]);
        return;
    }
    if segments.len() == 1 {
        // A lone packet goes out CHECKSUM_PARTIAL: only its checksum field differs.
        assert_eq!(body[..field], segments[0][..field]);
        assert_eq!(body[field + 2..], segments[0][field + 2..]);
        return;
    }
    assert_eq!(body.len(), p.len());
    assert_eq!(body[..field], p[..field]);
    assert_eq!(body[field + 2..], p[field + 2..]);
    let header = Header::decode(&merged).expect("coalesced header");
    let again = split(header, body, mtu).expect("coalesced aggregate re-splits");
    assert_eq!(again, segments);
}

// The flow interleaved with a copy on another port: each lane re-splits to its own flow.
fn interleaved(segments: &[Vec<u8>], ip: usize, tcp: bool, mtu: usize) {
    let other: Vec<Vec<u8>> = segments
        .iter()
        .map(|s| {
            let mut s = s.clone();
            s[ip + 3] ^= 1;
            fix(&mut s, ip, tcp);
            s
        })
        .collect();
    let mut flows = Flows::new(Gro::new());
    flows.udp(true);
    let mixed: Vec<&[u8]> = segments
        .iter()
        .zip(&other)
        .flat_map(|(a, b)| [&a[..], b])
        .collect();
    let (bytes, ranges) = arena(&mixed);
    for at in ranges {
        assert_eq!(flows.push(&bytes, 0, at), Push::Joined);
    }
    assert_eq!(flows.len(), 2);
    for (lane, expected) in [(0, segments), (1, &other[..])] {
        let frame = flows.lane(lane).1.finish(&bytes).to_vec();
        let header = Header::decode(&frame).expect("lane header");
        let again = split(header, &frame[VNET_LEN..], mtu).expect("lane re-splits");
        assert_eq!(again, expected);
    }
}

// DF UDP with a datagram lost: the rest coalesce, only IDs and IP checksums change.
fn gapped(segments: &[Vec<u8>], mtu: usize, value: usize) {
    let kept: Vec<&Vec<u8>> = segments
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 1 + value % (segments.len() - 2))
        .map(|(_, s)| s)
        .collect();
    let mut gro = Gro::new();
    gro.udp(true);
    let (bytes, ranges) = arena(&kept.iter().map(|s| &s[..]).collect::<Vec<_>>());
    for at in ranges {
        assert!(gro.push(&bytes, at), "DF datagram after a gap refused");
    }
    let frame = gro.finish(&bytes).to_vec();
    let header = Header::decode(&frame).expect("gapped header");
    let again = split(header, &frame[VNET_LEN..], mtu).expect("gapped aggregate re-splits");
    assert_eq!(again.len(), kept.len());
    let head = u16::from_be_bytes([kept[0][4], kept[0][5]]);
    for (i, (got, want)) in again.iter().zip(&kept).enumerate() {
        // The kernel numbers segments up from the head's ID.
        let id = u16::from_be_bytes([got[4], got[5]]);
        assert_eq!(id, head.wrapping_add(i as u16));
        assert!(valid(got, 20, false));
        assert_eq!(
            (&got[..4], &got[6..10], &got[12..]),
            (&want[..4], &want[6..10], &want[12..])
        );
    }
}

fn flush(gro: &mut Gro, bytes: &[u8]) {
    if !gro.is_empty() {
        let _ = gro.finish(bytes);
    }
    gro.clear();
}

// Arbitrary header, mtu and resume positions must never panic or overrun.
fn arbitrary(data: &[u8]) {
    let [m0, r0, r1, rest @ ..] = data else {
        return;
    };
    let Some(header) = Header::decode(rest) else {
        return;
    };
    let packet = rest.get(VNET_LEN..).unwrap_or(&[]);
    let mtu = usize::from(u16::from_le_bytes([*m0, *r0]));
    let mut out = [0; 2048];
    let mut gro = Gro::new();
    gro.udp(m0 & 1 != 0);
    if let Some(mut segments) = Segments::new(header, packet, mtu.max(1)) {
        let mut reference = Vec::new();
        let mut bytes = Vec::new();
        for _ in 0..128 {
            let Some(n) = segments.next(&mut out) else {
                break;
            };
            reference.push(out[..n].to_vec());
            // Gro keeps later payloads by range, and `out` is written again.
            let at = bytes.len()..bytes.len() + n;
            bytes.extend_from_slice(&out[..n]);
            if !gro.push(&bytes, at.clone()) {
                flush(&mut gro, &bytes);
                let _ = gro.push(&bytes, at);
            }
        }
        flush(&mut gro, &bytes);
        // Resuming from a saved position replays the remaining segments.
        if let Some(mut first) = Segments::new(header, packet, mtu.max(1)) {
            let skip = usize::from(*r1) % (reference.len() + 1);
            for _ in 0..skip {
                first.next(&mut out);
            }
            let mut resumed = Segments::new(header, packet, mtu.max(1)).expect("same input");
            assert!(resumed.resume(first.position()));
            for expected in reference.iter().skip(skip) {
                let n = resumed.next(&mut out).expect("resumed segment");
                assert_eq!(&out[..n], &expected[..]);
            }
            let position = (usize::from(*r0) * 131 + usize::from(*r1), u16::from(*r1));
            if resumed.resume(position) {
                for _ in 0..128 {
                    if resumed.next(&mut out).is_none() {
                        break;
                    }
                }
            }
        }
    }
    gro.clear();
    let mut flows = Flows::new(gro);
    let size = 97 + usize::from(*m0) * 5;
    for start in (0..data.len()).step_by(size) {
        let device = data[start] & 1;
        let at = start..data.len().min(start + size);
        while let Push::Flush(lane) = flows.push(data, device, at.clone()) {
            let gro = flows.lane(lane).1;
            assert!(!gro.is_empty());
            let _ = gro.finish(data);
            gro.clear();
        }
    }
    for lane in 0..flows.len() {
        let _ = flows.lane(lane).1.finish(data);
    }
    flows.clear();
    assert!(flows.is_empty());
}

fuzz_target!(|data: &[u8]| {
    match data.split_first() {
        Some((selector, rest)) if selector & 1 == 0 => structured(rest),
        Some((_, rest)) => arbitrary(rest),
        None => {}
    }
});
