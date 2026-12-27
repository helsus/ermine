//! Stateless IPv4 translation of an exit device: its own address towards the router, the
//! node's on the wire. Checksums are adjusted, never recomputed.
use super::offload::{NEEDS_CSUM, VNET_LEN, fold, put, word};
use crate::packet::ipv6_next;
use ermine_core::small::lock;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitMap {
    inside: [u8; 4],
    outside: [u8; 4],
    out: u32,
    back: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outbound {
    /// Not IPv4, or shorter than its header: untouched.
    Other,
    Translated,
    /// IPv4 from another source than the device's address: untouched.
    Refused,
}

const NO_FIELD: usize = usize::MAX;

fn words(address: [u8; 4]) -> (u16, u16) {
    (
        u16::from_be_bytes([address[0], address[1]]),
        u16::from_be_bytes([address[2], address[3]]),
    )
}

fn delta(from: [u8; 4], to: [u8; 4]) -> u32 {
    let (from, to) = (words(from), words(to));
    u32::from(!from.0) + u32::from(!from.1) + u32::from(to.0) + u32::from(to.1)
}

fn later_fragment(packet: &[u8]) -> bool {
    u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff != 0
}

// RFC 1624 eq. 3, for a complete checksum.
#[inline]
pub(super) fn adjust(old: u16, d: u32) -> u16 {
    !fold(u32::from(!old) + d)
}

// Writes the checksum that was `old`; returns what it changes in a sum over it.
#[inline]
pub(super) fn settle(packet: &mut [u8], field: usize, udp: bool, old: u16, d: u32) -> u32 {
    let new = match adjust(old, d) {
        // Zero is no checksum, and is never sent as one (RFC 768).
        0 if udp => 0xffff,
        new => new,
    };
    put(packet, field, new);
    u32::from(!old) + u32::from(new)
}

// The checksums over a changed address of a packet of 20 bytes or more. `partial` is the
// field the kernel left a pseudo-header sum in. Returns the header length of an ICMP error.
#[inline]
fn checksums(packet: &mut [u8], d: u32, partial: usize) -> Option<usize> {
    let old = u16::from_be_bytes([packet[10], packet[11]]);
    put(packet, 10, adjust(old, d));
    let ihl = usize::from(packet[0] & 15) * 4;
    if ihl < 20 || later_fragment(packet) {
        return None;
    }
    let udp = match packet[9] {
        6 => false,
        17 => true,
        1 => return matches!(packet.get(ihl), Some(3 | 11 | 12)).then_some(ihl),
        _ => return None,
    };
    let field = ihl + if udp { 6 } else { 16 };
    let old = word(packet, field)?;
    if field == partial {
        put(packet, field, fold(u32::from(old) + d));
    } else if !udp || old != 0 {
        settle(packet, field, udp, old, d);
    }
    None
}

// The packet an ICMP error quotes has the address at the other end: `at` in its header.
// A quote of anything else stays as it is. `partial`: the kernel sums the ICMP message.
#[cold]
#[inline(never)]
fn quoted(
    packet: &mut [u8],
    ihl: usize,
    at: usize,
    (from, to): ([u8; 4], [u8; 4]),
    d: u32,
    partial: bool,
) {
    let inner = ihl + 8;
    let Some(head) = packet.get(inner..inner + 20) else {
        return;
    };
    let header = usize::from(head[0] & 15) * 4;
    if head[0] >> 4 != 4 || header < 20 || packet.len() < inner + header || head[at..at + 4] != from
    {
        return;
    }
    let first = !later_fragment(head);
    let field = match head[9] {
        6 if first => Some((inner + header + 16, false)),
        17 if first => Some((inner + header + 6, true)),
        _ => None,
    };
    packet[inner + at..inner + at + 4].copy_from_slice(&to);
    let mut changed = d;
    let mut replace = |packet: &mut [u8], field: usize, udp: bool| {
        if let Some(old) = word(packet, field).filter(|old| !udp || *old != 0) {
            changed += settle(packet, field, udp, old, d);
        }
    };
    replace(packet, inner + 10, false);
    if let Some((field, udp)) = field {
        replace(packet, field, udp);
    }
    if !partial && let Some(old) = word(packet, ihl + 2) {
        put(packet, ihl + 2, adjust(old, changed));
    }
}

/// The reply direction of a connection, as conntrack keys it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Flow {
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub a: u16,
    /// The destination port. For ICMP, the type and code of an echo reply.
    pub b: u16,
}

/// Reply tuple of the connection `packet` belongs to: TCP, UDP or echo request.
pub fn reply_flow(packet: &[u8]) -> Option<Flow> {
    if packet.len() < 20 {
        return None;
    }
    let (proto, at, src, dst) = if packet[0] >> 4 == 6 {
        let address = |at: usize| Some(Ipv6Addr::from(*packet.get(at..)?.first_chunk::<16>()?));
        let (proto, at) = ipv6_next(packet)?;
        (proto, at, address(24)?.into(), address(8)?.into())
    } else {
        let ihl = usize::from(packet[0] & 15) * 4;
        if packet[0] >> 4 != 4 || ihl < 20 || later_fragment(packet) {
            return None;
        }
        let address =
            |at: usize| IpAddr::from([packet[at], packet[at + 1], packet[at + 2], packet[at + 3]]);
        (packet[9], ihl, address(16), address(12))
    };
    let head = packet.get(at..at + 8)?;
    let pair = |at: usize| u16::from_be_bytes([head[at], head[at + 1]]);
    let (a, b) = match proto {
        6 | 17 => (pair(2), pair(0)),
        1 if src.is_ipv4() && head[..2] == [8, 0] => (pair(4), 0),
        58 if src.is_ipv6() && head[..2] == [128, 0] => (pair(4), 129 << 8),
        _ => return None,
    };
    Some(Flow {
        proto,
        src,
        dst,
        a,
        b,
    })
}

pub const REFUSED_MAX: usize = 16;
static REFUSED: Mutex<Refused> = Mutex::new(Refused {
    flows: Vec::new(),
    left_out: Vec::new(),
    watched: false,
});
static ON_REFUSED: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

struct Refused {
    flows: Vec<Flow>,
    left_out: Vec<Flow>,
    // The hook ran, and `take_refused` found no empty queue since.
    watched: bool,
}

/// Sets the hook for a refused flow that nobody waits for. Only the first call counts.
pub fn on_refused(hook: fn()) {
    let _ = ON_REFUSED.set(hook);
}

fn queue<T: PartialEq>(waiting: &mut Vec<T>, item: T) {
    if waiting.len() < REFUSED_MAX && !waiting.contains(&item) {
        waiting.push(item);
    }
}

/// Queues the connection of a `packet` that an exit device refused, to remove its conntrack entry.
/// Never waits: when the queue is busy or full, forgets the packet.
#[cold]
pub fn note_refused(packet: &[u8]) {
    if let Some(flow) = reply_flow(packet)
        && let Ok(mut waiting) = REFUSED.try_lock()
        && waiting.flows.len() < REFUSED_MAX
        && !waiting.left_out.contains(&flow)
    {
        queue(&mut waiting.flows, flow);
        if !std::mem::replace(&mut waiting.watched, true) {
            drop(waiting);
            if let Some(hook) = ON_REFUSED.get() {
                hook();
            }
        }
    }
}

/// After a call that returns flows, call again: the hook runs again only once none were left.
pub fn take_refused() -> Vec<Flow> {
    let mut waiting = lock(&REFUSED);
    waiting.watched = !waiting.flows.is_empty();
    std::mem::take(&mut waiting.flows)
}

/// `note_refused` ignores these flows from now on, instead of those of the last call.
pub fn leave_out(flows: impl Iterator<Item = Flow>) {
    let mut waiting = lock(&REFUSED);
    waiting.left_out.clear();
    waiting.left_out.extend(flows);
}

// Whether IPv6 works through an exit, by control's node ID, for the status.
static IPV6: Mutex<Vec<(i64, bool)>> = Mutex::new(Vec::new());

/// None: not tried yet.
pub fn set_ipv6(id: i64, works: Option<bool>) {
    let mut exits = lock(&IPV6);
    exits.retain(|&(i, _)| i != id);
    exits.extend(works.map(|works| (id, works)));
}

pub fn ipv6(id: i64) -> Option<bool> {
    let exits = lock(&IPV6);
    exits.iter().find(|&&(i, _)| i == id).map(|&(_, w)| w)
}

impl ExitMap {
    pub fn new(inside: Ipv4Addr, outside: Ipv4Addr) -> Self {
        let (inside, outside) = (inside.octets(), outside.octets());
        Self {
            inside,
            outside,
            out: delta(inside, outside),
            back: delta(outside, inside),
        }
    }

    #[inline]
    pub fn outside(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.outside)
    }

    pub fn from_outside(&self, frame: &[u8]) -> bool {
        frame.get(VNET_LEN + 12..VNET_LEN + 16) == Some(&self.outside[..])
    }

    /// Source of `frame` (vnet header and packet from the TUN) becomes the node's address.
    #[inline]
    pub fn outbound(&self, frame: &mut [u8]) -> Outbound {
        let Some((vnet, packet)) = frame.split_at_mut_checked(VNET_LEN) else {
            return Outbound::Other;
        };
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            return Outbound::Other;
        }
        if packet[12..16] != self.inside {
            return Outbound::Refused;
        }
        // Segmentation writes every checksum of a GSO packet anew.
        if vnet[1] != 0 {
            packet[12..16].copy_from_slice(&self.outside);
            return Outbound::Translated;
        }
        let partial = if vnet[0] & NEEDS_CSUM == 0 {
            NO_FIELD
        } else {
            usize::from(u16::from_ne_bytes([vnet[6], vnet[7]]))
                + usize::from(u16::from_ne_bytes([vnet[8], vnet[9]]))
        };
        self.source(packet, partial);
        Outbound::Translated
    }

    #[inline]
    fn source(&self, packet: &mut [u8], partial: usize) {
        packet[12..16].copy_from_slice(&self.outside);
        if let Some(ihl) = checksums(packet, self.out, partial) {
            let addresses = (self.inside, self.outside);
            quoted(packet, ihl, 16, addresses, self.out, partial == ihl + 2);
        }
    }

    /// `outbound` for a packet with complete checksums and no vnet header.
    pub(super) fn packet_out(&self, packet: &mut [u8]) {
        if packet.len() >= 20 && packet[0] >> 4 == 4 && packet[12..16] == self.inside {
            self.source(packet, NO_FIELD);
        }
    }

    #[inline]
    pub fn inbound(&self, packet: &mut [u8]) {
        if packet.len() < 20 || packet[0] >> 4 != 4 || packet[16..20] != self.outside {
            return;
        }
        packet[16..20].copy_from_slice(&self.inside);
        if let Some(ihl) = checksums(packet, self.back, NO_FIELD) {
            let addresses = (self.outside, self.inside);
            quoted(packet, ihl, 12, addresses, self.back, false);
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod tests {
    #![cfg_attr(not(test), allow(dead_code, unused_imports, clippy::wildcard_imports))]
    use super::super::offload::Header;
    use super::super::offload::tests::split;
    use super::*;

    const IN: [u8; 4] = [192, 0, 2, 3];
    const OUT: [u8; 4] = [100, 64, 0, 1];
    const FAR: [u8; 4] = [8, 8, 8, 8];
    const OPTIONS: [u8; 8] = [0x94, 4, 0, 0, 1, 1, 1, 0];

    fn map() -> ExitMap {
        ExitMap::new(IN.into(), OUT.into())
    }

    // Independent RFC 1071 oracle.
    pub fn ones(bytes: &[u8], mut sum: u32) -> u16 {
        for chunk in bytes.chunks(2) {
            sum += u32::from(chunk[0]) << 8 | u32::from(*chunk.get(1).unwrap_or(&0));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        u16::try_from(sum).unwrap_or(0)
    }
    fn ihl(p: &[u8]) -> usize {
        usize::from(p[0] & 15) * 4
    }
    fn pseudo(p: &[u8]) -> u32 {
        u32::from(ones(&p[12..20], 0))
            + u32::try_from(p.len() - ihl(p)).unwrap_or(0)
            + u32::from(p[9])
    }
    fn field(p: &[u8]) -> usize {
        ihl(p)
            + match p[9] {
                6 => 16,
                17 => 6,
                _ => 2,
            }
    }
    fn header_ok(p: &[u8]) -> bool {
        ones(&p[..ihl(p)], 0) == 0xffff
    }
    fn fix(p: &mut [u8]) {
        let ip = ihl(p);
        p[10..12].fill(0);
        let sum = !ones(&p[..ip], 0);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        let at = field(p);
        p[at..at + 2].fill(0);
        let seed = if p[9] == 1 { 0 } else { pseudo(p) };
        let mut sum = !ones(&p[ip..], seed);
        if p[9] == 17 && sum == 0 {
            sum = 0xffff;
        }
        p[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    }
    fn valid(p: &[u8]) -> bool {
        let ip = ihl(p);
        header_ok(p)
            && match p[9] {
                17 if p[ip + 6..ip + 8] == [0, 0] => true,
                6 | 17 => ones(&p[ip..], pseudo(p)) == 0xffff,
                _ => ones(&p[ip..], 0) == 0xffff,
            }
    }
    fn packet(proto: u8, options: bool, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let ip = if options { 28 } else { 20 };
        let transport = if proto == 6 { 20 } else { 8 };
        let mut p = vec![0; ip + transport + payload.len()];
        p[0] = 0x40 | u8::try_from(ip / 4).unwrap_or(0);
        let total = u16::try_from(p.len()).unwrap_or(0);
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[4..10].copy_from_slice(&[0x12, 0x34, 0x40, 0, 64, proto]);
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        if options {
            p[20..28].copy_from_slice(&OPTIONS);
        }
        match proto {
            6 => {
                p[ip..ip + 4].copy_from_slice(&[0x9c, 0x40, 1, 187]);
                p[ip + 4..ip + 8].copy_from_slice(&[1, 2, 3, 4]);
                p[ip + 12..ip + 16].copy_from_slice(&[0x50, 0x18, 0x20, 0]);
            }
            17 => {
                p[ip..ip + 4].copy_from_slice(&[0x9c, 0x40, 0, 53]);
                let len = u16::try_from(8 + payload.len()).unwrap_or(0);
                p[ip + 4..ip + 6].copy_from_slice(&len.to_be_bytes());
            }
            _ => p[ip..ip + 8].copy_from_slice(&[8, 0, 0, 0, 0x77, 1, 0, 9]),
        }
        p[ip + transport..].copy_from_slice(payload);
        fix(&mut p);
        p
    }
    fn frame(header: Header, p: &[u8]) -> Vec<u8> {
        let mut f = vec![0; VNET_LEN];
        header.encode(&mut f);
        f.extend_from_slice(p);
        f
    }
    fn sent(map: &ExitMap, p: &[u8]) -> Vec<u8> {
        let mut f = frame(Header::default(), p);
        assert_eq!(map.outbound(&mut f), Outbound::Translated);
        assert_eq!(f[..VNET_LEN], [0; VNET_LEN]);
        f.split_off(VNET_LEN)
    }
    fn received(map: &ExitMap, p: &[u8]) -> Vec<u8> {
        let mut p = p.to_vec();
        map.inbound(&mut p);
        p
    }
    fn changed(a: &[u8], b: &[u8]) -> Vec<usize> {
        assert_eq!(a.len(), b.len());
        (0..a.len()).filter(|&i| a[i] != b[i]).collect()
    }
    fn error(kind: u8, src: [u8; 4], dst: [u8; 4], inner: &[u8], quote: usize) -> Vec<u8> {
        let mut p = packet(1, false, src, dst, &inner[..quote]);
        p[20..28].copy_from_slice(&[kind, 1, 0, 0, 0, 0, 0, 0]);
        fix(&mut p);
        p
    }

    #[test]
    fn whole_packets_change_only_the_address_and_the_checksums() {
        let map = map();
        assert_eq!(map.outside(), Ipv4Addr::from(OUT));
        let payload: Vec<u8> = (0..37).collect();
        for proto in [6, 17, 1] {
            for options in [false, true] {
                let p = packet(proto, options, IN, FAR, &payload);
                let at = field(&p);
                let out = sent(&map, &p);
                assert!(valid(&out), "out proto {proto} options {options}");
                assert_eq!(out[12..16], OUT);
                let wanted: &[usize] = if proto == 1 { &[] } else { &[at, at + 1] };
                let diff = changed(&p, &out);
                assert!(
                    diff.iter()
                        .all(|i| (10..16).contains(i) || wanted.contains(i))
                );
                assert!(wanted.iter().any(|i| diff.contains(i)) || proto == 1);

                let q = packet(proto, options, FAR, OUT, &payload);
                let back = received(&map, &q);
                assert!(valid(&back), "in proto {proto} options {options}");
                assert_eq!(back[16..20], IN);
                let diff = changed(&q, &back);
                assert!(
                    diff.iter()
                        .all(|i| matches!(i, 10 | 11 | 16..20) || wanted.contains(i))
                );
                let hairpin = packet(proto, options, IN, OUT, &payload);
                let again = received(&map, &sent(&map, &hairpin));
                assert!(valid(&again));
                assert_eq!(again[12..20], [OUT, IN].concat());
            }
        }
    }

    #[test]
    fn udp_without_a_checksum_stays_so_and_zero_is_sent_as_ones() {
        let map = map();
        for (src, dst, inbound) in [(IN, FAR, false), (FAR, OUT, true)] {
            let translate = |p: &[u8]| {
                if inbound {
                    received(&map, p)
                } else {
                    sent(&map, p)
                }
            };
            let mut p = packet(17, false, src, dst, b"none");
            p[26..28].fill(0);
            let out = translate(&p);
            assert_eq!(out[26..28], [0, 0]);
            assert!(valid(&out));
            // A payload word that makes the translated sum zero.
            let (after_src, after_dst) = if inbound { (FAR, IN) } else { (OUT, FAR) };
            let mut after = packet(17, false, after_src, after_dst, &[0, 0, 5, 6]);
            let word = [after[26], after[27]];
            after[28..30].copy_from_slice(&word);
            fix(&mut after);
            assert_eq!(after[26..28], [0xff, 0xff]);
            let before = packet(17, false, src, dst, &[word[0], word[1], 5, 6]);
            assert_ne!(before[26..28], [0xff, 0xff]);
            assert_eq!(translate(&before), after);
        }
    }

    #[test]
    fn a_partial_checksum_is_completed_by_segmentation() {
        let map = map();
        for proto in [6, 17] {
            for options in [false, true] {
                let mut p = packet(proto, options, IN, FAR, &[9; 51]);
                let (ip, at) = (ihl(&p), field(&p));
                let seed = ones(&[], pseudo(&p));
                p[at..at + 2].copy_from_slice(&seed.to_be_bytes());
                let header = Header {
                    flags: NEEDS_CSUM,
                    checksum_start: u16::try_from(ip).unwrap_or(0),
                    checksum_offset: u16::try_from(at - ip).unwrap_or(0),
                    ..Header::default()
                };
                let mut f = frame(header, &p);
                assert_eq!(map.outbound(&mut f), Outbound::Translated);
                let segments = split(header, &f[VNET_LEN..]);
                assert_eq!(segments.len(), 1);
                assert!(valid(&segments[0]), "proto {proto} options {options}");
                assert_eq!(segments[0][12..16], OUT);
                let mut p = packet(proto, options, IN, FAR, &[9; 51]);
                let elsewhere = Header {
                    checksum_start: u16::try_from(ip + 20).unwrap_or(0),
                    ..header
                };
                let mut f = frame(elsewhere, &p);
                assert_eq!(map.outbound(&mut f), Outbound::Translated);
                p.copy_from_slice(&f[VNET_LEN..]);
                assert!(valid(&p));
            }
        }
    }

    #[test]
    fn gso_segments_leave_with_the_node_address() {
        let map = map();
        for (proto, kind) in [(6, 1), (17, 5)] {
            let payload: Vec<u8> = (0..3000_u32)
                .map(|i| u8::try_from(i % 251).unwrap_or(0))
                .collect();
            let mut p = packet(proto, false, IN, FAR, &payload);
            let (ip, at) = (ihl(&p), field(&p));
            let seed = ones(&[], pseudo(&p));
            p[at..at + 2].copy_from_slice(&seed.to_be_bytes());
            let header = Header {
                flags: NEEDS_CSUM,
                kind,
                header_len: u16::try_from(ip + if proto == 6 { 20 } else { 8 }).unwrap_or(0),
                segment_size: 1000,
                checksum_start: u16::try_from(ip).unwrap_or(0),
                checksum_offset: u16::try_from(at - ip).unwrap_or(0),
            };
            let mut f = frame(header, &p);
            assert_eq!(map.outbound(&mut f), Outbound::Translated);
            assert_eq!(changed(&p, &f[VNET_LEN..]), [12, 13, 14, 15]);
            let segments = split(header, &f[VNET_LEN..]);
            assert_eq!(segments.len(), 3);
            for s in &segments {
                assert!(valid(s), "proto {proto}");
                assert_eq!(s[12..16], OUT);
            }
        }
    }

    #[test]
    fn fragments_and_cut_packets_keep_what_they_have() {
        let map = map();
        let payload: Vec<u8> = (0..64).collect();
        for (src, dst, inbound) in [(IN, FAR, false), (FAR, OUT, true)] {
            let translate = |p: &[u8]| {
                if inbound {
                    received(&map, p)
                } else {
                    sent(&map, p)
                }
            };
            let whole = packet(17, false, src, dst, &payload);
            let mut first = whole[..52].to_vec();
            first[2..4].copy_from_slice(&52_u16.to_be_bytes());
            first[6..8].copy_from_slice(&[0x20, 0]);
            let mut later = [&whole[..20], &whole[52..]].concat();
            later[2..4].copy_from_slice(&40_u16.to_be_bytes());
            later[6..8].copy_from_slice(&[0, 4]);
            for p in [&mut first, &mut later] {
                p[10..12].fill(0);
                let sum = !ones(&p[..20], 0);
                p[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            let (a, b) = (translate(&first), translate(&later));
            assert!(header_ok(&a) && header_ok(&b));
            assert!(changed(&later, &b).iter().all(|i| (10..20).contains(i)));
            assert_eq!(a[..10], first[..10]);
            let mut joined = [&a[..], &b[20..]].concat();
            joined[2..4].copy_from_slice(&whole[2..4]);
            joined[6..8].copy_from_slice(&whole[6..8]);
            joined[10..12].copy_from_slice(&translate(&whole)[10..12]);
            assert!(valid(&joined));
            assert_eq!(joined, translate(&whole));
            for proto in [6, 17] {
                let p = packet(proto, true, src, dst, &payload);
                for len in [28, 28 + 5, field(&p) + 1] {
                    let cut = translate(&p[..len]);
                    assert!(header_ok(&cut));
                    assert!(
                        changed(&p[..len], &cut)
                            .iter()
                            .all(|i| (10..20).contains(i))
                    );
                }
            }
            let bare = translate(&whole[..20]);
            assert!(header_ok(&bare));
        }
    }

    #[test]
    fn other_sources_and_other_packets_are_left_alone() {
        let map = map();
        for src in [OUT, [192, 168, 1, 5], [192, 0, 2, 4]] {
            let p = packet(6, false, src, FAR, b"lan");
            let mut f = frame(Header::default(), &p);
            assert_eq!(map.outbound(&mut f), Outbound::Refused);
            assert_eq!(f[VNET_LEN..], p[..]);
            assert_eq!(map.from_outside(&f), src == OUT);
        }
        let mut v6 = vec![0_u8; VNET_LEN + 60];
        v6[VNET_LEN] = 0x60;
        v6[VNET_LEN + 12..VNET_LEN + 16].copy_from_slice(&IN);
        let short = frame(Header::default(), &packet(6, false, IN, FAR, b"")[..19]);
        for bytes in [v6, short, vec![0; 3], Vec::new()] {
            let mut f = bytes.clone();
            assert_eq!(map.outbound(&mut f), Outbound::Other);
            assert_eq!(f, bytes);
            assert!(!map.from_outside(&f));
        }
        let p = packet(17, false, FAR, [100, 64, 0, 2], b"other");
        assert_eq!(received(&map, &p), p);
        let mut six = packet(17, false, FAR, OUT, b"six");
        six[0] = 0x65;
        assert_eq!(received(&map, &six), six);
        assert_eq!(received(&map, &p[..19]), p[..19]);
        let mut odd = packet(17, false, IN, FAR, b"odd");
        odd[0] = 0x44;
        let out = sent(&map, &odd);
        assert!(changed(&odd, &out).iter().all(|i| (10..16).contains(i)));
    }

    #[test]
    fn icmp_errors_carry_the_translation_into_the_quote() {
        let map = map();
        let payload: Vec<u8> = (0..40).collect();
        let ways = [
            (false, (IN, FAR), (FAR, IN), (OUT, FAR), (FAR, OUT)),
            (true, (FAR, OUT), (OUT, FAR), (FAR, IN), (IN, FAR)),
        ];
        for (inbound, outer, inner, outer_after, inner_after) in ways {
            let translate = |p: &[u8]| {
                if inbound {
                    received(&map, p)
                } else {
                    sent(&map, p)
                }
            };
            for kind in [3, 11, 12] {
                for proto in [6, 17, 1] {
                    for options in [false, true] {
                        let quote = packet(proto, options, inner.0, inner.1, &payload);
                        let wanted = packet(proto, options, inner_after.0, inner_after.1, &payload);
                        let head = ihl(&quote);
                        for len in [head + 8, field(&quote) + 2, quote.len()] {
                            let p = error(kind, outer.0, outer.1, &quote, len);
                            let out = translate(&p);
                            let name = format!("{inbound} {kind} {proto} {options} {len}");
                            assert!(valid(&out), "{name}");
                            assert_eq!(out[12..20], [outer_after.0, outer_after.1].concat());
                            assert_eq!(out[28..28 + len], wanted[..len], "{name}");
                            assert_eq!(out[20..22], p[20..22]);
                            assert_eq!(out[24..28], p[24..28]);
                        }
                    }
                }
                // A quote with a wrong header checksum is as wrong afterwards.
                let mut quote = packet(17, false, inner.0, inner.1, &payload);
                quote[10] ^= 0x21;
                let out = translate(&error(kind, outer.0, outer.1, &quote, quote.len()));
                assert!(valid(&out));
                assert_ne!(ones(&quote[..20], 0), 0xffff);
                assert_eq!(ones(&out[28..48], 0), ones(&quote[..20], 0));
                assert_eq!(
                    out[28 + 12..28 + 20],
                    [inner_after.0, inner_after.1].concat()
                );
                let mut bare = packet(17, false, inner.0, inner.1, &payload);
                bare[26..28].fill(0);
                let mut later = packet(17, false, inner.0, inner.1, &payload);
                later[6..8].copy_from_slice(&[0, 9]);
                later[10..12].fill(0);
                let sum = !ones(&later[..20], 0);
                later[10..12].copy_from_slice(&sum.to_be_bytes());
                for quote in [bare, later] {
                    let p = error(kind, outer.0, outer.1, &quote, quote.len());
                    let out = translate(&p);
                    assert!(valid(&out) && header_ok(&out[28..]));
                    assert_eq!(out[48..], p[48..]);
                }
            }
            let quote = packet(17, false, inner.0, inner.1, &payload);
            let foreign = packet(17, false, inner.1, inner.0, &payload);
            let mut six = quote.clone();
            six[0] = 0x65;
            let mut long = quote.clone();
            long[0] = 0x4f;
            let cases = [
                error(5, outer.0, outer.1, &quote, quote.len()),
                error(0, outer.0, outer.1, &quote, quote.len()),
                error(3, outer.0, outer.1, &foreign, foreign.len()),
                error(3, outer.0, outer.1, &six, six.len()),
                error(3, outer.0, outer.1, &long, 28),
                error(3, outer.0, outer.1, &quote, 19),
                error(3, outer.0, outer.1, &quote, 0),
            ];
            for (i, p) in cases.iter().enumerate() {
                let out = translate(p);
                assert!(valid(&out), "case {i}");
                assert_eq!(out[20..], p[20..], "case {i}");
            }
        }
        // The kernel sums the message itself: only the quote changes.
        let quote = packet(17, false, FAR, IN, &payload);
        let mut p = error(3, IN, FAR, &quote, quote.len());
        p[22..24].fill(0);
        let header = Header {
            flags: NEEDS_CSUM,
            checksum_start: 20,
            checksum_offset: 2,
            ..Header::default()
        };
        let mut f = frame(header, &p);
        assert_eq!(map.outbound(&mut f), Outbound::Translated);
        assert_eq!(f[VNET_LEN + 22..VNET_LEN + 24], [0, 0]);
        let segments = split(header, &f[VNET_LEN..]);
        assert!(valid(&segments[0]) && valid(&segments[0][28..]));
    }

    #[test]
    fn a_checksum_can_carry_twice() {
        assert_eq!(adjust(0, 0x1_ffff), 0xfffe);
    }

    #[test]
    fn random_pairs_match_the_oracle() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..2_000 {
            let seed = next().to_le_bytes();
            let pick = next().to_le_bytes();
            let (inside, outside) = (
                [seed[0], seed[1], seed[2], seed[3]],
                [seed[4], seed[5], seed[6], seed[7]],
            );
            let far = [pick[0], pick[1], pick[2], pick[3]];
            let map = ExitMap::new(inside.into(), outside.into());
            let proto = [6, 17, 1][usize::from(pick[4] % 3)];
            let options = pick[5] & 1 != 0;
            let payload: Vec<u8> = (0..usize::from(pick[6] % 80))
                .map(|_| next().to_le_bytes()[0])
                .collect();
            let dst = if pick[7] % 8 == 0 { outside } else { far };
            let out = sent(&map, &packet(proto, options, inside, dst, &payload));
            assert!(valid(&out), "round {round} out");
            let back = received(&map, &packet(proto, options, far, outside, &payload));
            assert!(valid(&back), "round {round} in");
            assert_eq!(back[16..20], inside);
            let both = received(&map, &out);
            assert!(valid(&both), "round {round} both");
            let quote = out.len().min(usize::from(pick[7]));
            let about = error(3, far, outside, &out, quote);
            assert!(valid(&received(&map, &about)), "round {round} error in");
            let quote = back.len().min(usize::from(pick[7]));
            let about = error(11, inside, far, &back, quote);
            assert!(valid(&sent(&map, &about)), "round {round} error out");
        }
    }

    #[test]
    fn a_refused_ipv6_packet_names_the_reply_tuple_of_its_connection() {
        let (from, far) = ([0xfd; 16], [0x20; 16]);
        let packet = |next: u8, body: &[u8]| {
            let head = [0x60, 0, 0, 0, 0, 0, next, 64];
            [&head[..], &from, &far, body].concat()
        };
        let flow = |proto, a, b| {
            let (src, dst) = (IpAddr::from(far), IpAddr::from(from));
            Some(Flow {
                proto,
                src,
                dst,
                a,
                b,
            })
        };
        let ports = [0x9c, 0x40, 1, 187, 0, 0, 0, 0];
        assert_eq!(reply_flow(&packet(6, &ports)), flow(6, 443, 40000));
        assert_eq!(reply_flow(&packet(17, &ports)), flow(17, 443, 40000));
        let options = [&[17, 0, 1, 4, 0, 0, 0, 0][..], &ports].concat();
        assert_eq!(reply_flow(&packet(60, &options)), flow(17, 443, 40000));
        let ping = packet(58, &[128, 0, 9, 9, 0x77, 1, 0, 9]);
        assert_eq!(reply_flow(&ping), flow(58, 0x7701, 0x8100));
        for (next, body) in [
            (58, &[129, 0, 9, 9, 0x77, 1, 0, 9][..]),
            (58, &[1, 4, 9, 9, 0, 0, 0, 0]),
            (1, &[8, 0, 9, 9, 0x77, 1, 0, 9]),
            (44, &[17, 0, 0, 0x50, 0, 0, 0, 7, 1, 2, 3, 4, 5, 6, 7, 8]),
            (17, &ports[..7]),
            (99, &ports),
        ] {
            assert_eq!(reply_flow(&packet(next, body)), None, "{next}");
        }
        assert_eq!(reply_flow(&packet(17, &ports)[..30]), None);
    }

    #[test]
    fn a_refused_packet_names_the_reply_tuple_of_its_connection() {
        let from = IpAddr::from(OUT);
        let far = IpAddr::from(FAR);
        for options in [false, true] {
            let tcp = packet(6, options, OUT, FAR, b"payload");
            let flow = |proto, a, b| Flow {
                proto,
                src: far,
                dst: from,
                a,
                b,
            };
            assert_eq!(reply_flow(&tcp), Some(flow(6, 443, 40000)));
            let udp = packet(17, options, OUT, FAR, b"");
            assert_eq!(reply_flow(&udp), Some(flow(17, 53, 40000)));
            let echo = packet(1, options, OUT, FAR, b"");
            assert_eq!(reply_flow(&echo), Some(flow(1, 0x7701, 0)));
            for p in [&tcp, &udp, &echo] {
                let ip = ihl(p);
                assert!(reply_flow(&p[..ip + 8]).is_some());
                for len in 0..ip + 8 {
                    assert_eq!(reply_flow(&p[..len]), None, "{len}");
                }
            }
            let mut later = udp.clone();
            later[6..8].copy_from_slice(&[0x20, 0x10]);
            assert_eq!(reply_flow(&later), None);
            let mut first = udp.clone();
            first[6] = 0x20;
            assert!(reply_flow(&first).is_some());
            let mut reply = echo.clone();
            reply[ihl(&echo)] = 0;
            assert_eq!(reply_flow(&reply), None);
            let mut coded = echo.clone();
            coded[ihl(&echo) + 1] = 1;
            assert_eq!(reply_flow(&coded), None);
            assert_eq!(reply_flow(&error(3, OUT, FAR, &udp, udp.len())), None);
            let mut other = udp.clone();
            other[9] = 47;
            assert_eq!(reply_flow(&other), None);
        }
        let mut six = packet(17, false, OUT, FAR, &[0; 40]);
        six[0] = 0x60;
        assert_eq!(reply_flow(&six), None);
        let mut short = packet(17, false, OUT, FAR, b"");
        short[0] = 0x44;
        assert_eq!(reply_flow(&short), None);
    }

    #[test]
    fn refused_flows_queue_once_up_to_the_cap() {
        let flow = |a| Flow {
            proto: 17,
            src: FAR.into(),
            dst: OUT.into(),
            a,
            b: 40000,
        };
        let mut waiting = Vec::new();
        queue(&mut waiting, flow(1));
        for a in 1..=17 {
            queue(&mut waiting, flow(a));
        }
        assert_eq!(waiting, (1..=16).map(flow).collect::<Vec<_>>());
        let udp = packet(17, false, OUT, FAR, b"");
        let _ = take_refused();
        note_refused(&udp);
        note_refused(&udp);
        note_refused(&udp[..20]);
        assert_eq!(take_refused(), [reply_flow(&udp).expect("flow")]);
        assert_eq!(take_refused(), []);
        let held = lock(&REFUSED);
        note_refused(&udp);
        drop(held);
        assert_eq!(take_refused(), []);
    }
}
