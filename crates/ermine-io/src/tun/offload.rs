//! Allocation-free Linux virtio segmentation and conservative TCP and UDP coalescing.
use ermine_crypto::fast::{append, copy};
use std::mem::MaybeUninit;

pub const VNET_LEN: usize = 10;
pub const MAX_AGGREGATE: usize = 65_535;
pub(super) const NEEDS_CSUM: u8 = 1;
const TCP4: u8 = 1;
const TCP6: u8 = 4;
const UDP: u8 = 5;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_field_names)] // Names follow the virtio ABI.
pub struct Header {
    pub flags: u8,
    pub kind: u8,
    pub header_len: u16,
    pub segment_size: u16,
    pub checksum_start: u16,
    pub checksum_offset: u16,
}

impl Header {
    pub fn decode(b: &[u8]) -> Option<Self> {
        Some(Self {
            flags: *b.first()?,
            kind: *b.get(1)?,
            header_len: native(b, 2)?,
            segment_size: native(b, 4)?,
            checksum_start: native(b, 6)?,
            checksum_offset: native(b, 8)?,
        })
    }

    pub fn encode(self, b: &mut [u8]) {
        b[0] = self.flags;
        b[1] = self.kind;
        for (offset, value) in [
            (2, self.header_len),
            (4, self.segment_size),
            (6, self.checksum_start),
            (8, self.checksum_offset),
        ] {
            b[offset..offset + 2].copy_from_slice(&value.to_ne_bytes());
        }
    }
}
// Variable-length header bytes: a memcmp call costs more than comparing them in words.
#[inline(always)]
#[allow(clippy::inline_always)] // called per coalesced packet
fn same(a: &[u8], b: &[u8]) -> bool {
    let (aw, at) = a.as_chunks::<4>();
    let (bw, bt) = b.as_chunks::<4>();
    a.len() == b.len()
        && aw.iter().zip(bw).all(|(x, y)| x == y)
        && at.iter().zip(bt).all(|(x, y)| x == y)
}
fn native(b: &[u8], n: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(n..n + 2)?.try_into().ok()?))
}
pub(super) fn word(b: &[u8], n: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(n..n + 2)?.try_into().ok()?))
}
pub(super) fn put(b: &mut [u8], n: usize, value: u16) {
    b[n..n + 2].copy_from_slice(&value.to_be_bytes());
}
fn sum(b: &[u8]) -> u32 {
    #[cfg(target_arch = "aarch64")]
    let words = sum_words64(b);
    #[cfg(all(target_pointer_width = "64", not(target_arch = "aarch64")))]
    let words = sum_words(b);
    #[cfg(not(target_pointer_width = "64"))]
    let words = sum_words32(b);
    sum_tail(words)
}
fn copy_sum(dst: &mut [u8], src: &[u8]) -> u32 {
    if let Some(words) = ermine_crypto::fast::copy_checksum_words(dst, src) {
        return sum_tail(words);
    }
    copy(dst, src);
    sum(src)
}
fn sum_tail((mut value, remainder): (u32, &[u8])) -> u32 {
    let (words, last) = remainder.as_chunks::<2>();
    for word in words {
        value += u32::from(u16::from_ne_bytes(*word));
    }
    if let Some(&byte) = last.first() {
        value += u32::from(u16::from_ne_bytes([byte, 0]));
    }
    u32::from(fold(value).to_be())
}
#[cfg(all(target_pointer_width = "64", not(target_arch = "aarch64")))]
fn sum_words(b: &[u8]) -> (u32, &[u8]) {
    let (blocks, rest) = b.as_chunks::<16>();
    let mut lanes = [0_u128; 2];
    for block in blocks {
        let (words, _) = block.as_chunks::<8>();
        for (lane, word) in lanes.iter_mut().zip(words) {
            *lane += u128::from(u64::from_ne_bytes(*word));
        }
    }
    let (words, remainder) = rest.as_chunks::<8>();
    for word in words {
        lanes[0] += u128::from(u64::from_ne_bytes(*word));
    }
    // The lanes cannot overflow; end-around folds keep a nonzero sum nonzero.
    let total = lanes[0] + lanes[1];
    let low = total & u128::from(u64::MAX);
    let folded = u64::try_from((low & 0xffff_ffff) + (low >> 32) + (total >> 64)).unwrap_or(0);
    let folded = (folded & 0xffff_ffff) + (folded >> 32);
    (
        u32::try_from((folded & 0xffff) + (folded >> 16)).unwrap_or(0),
        remainder,
    )
}
// 32-bit targets avoid u64 pairs; 64 KiB of u16 halves cannot overflow u32 lanes.
#[cfg_attr(target_pointer_width = "64", cfg(any(test, feature = "test-support")))]
#[cfg_attr(not(test), allow(dead_code))]
fn sum_words32(b: &[u8]) -> (u32, &[u8]) {
    if let Some(sum) = ermine_crypto::fast::checksum_words(b) {
        return sum;
    }
    let (chunks, remainder) = b.as_chunks::<4>();
    let mut low = 0_u32;
    let mut high = 0_u32;
    for chunk in chunks {
        let word = u32::from_ne_bytes(*chunk);
        low += word & 0xffff;
        high += word >> 16;
    }
    (u32::from(fold(low)) + u32::from(fold(high)), remainder)
}
// aarch64 sums only headers and short tails; payloads go through the NEON copy_sum.
#[cfg_attr(not(target_arch = "aarch64"), cfg(any(test, feature = "test-support")))]
#[cfg_attr(not(test), allow(dead_code))]
fn sum_words64(b: &[u8]) -> (u32, &[u8]) {
    let (chunks, remainder) = b.as_chunks::<8>();
    let mut wide = 0_u64;
    for chunk in chunks {
        let (sum, carry) = wide.overflowing_add(u64::from_ne_bytes(*chunk));
        wide = sum + u64::from(carry);
    }
    let (words, remainder) = remainder.as_chunks::<4>();
    if let Some(word) = words.first() {
        let (sum, carry) = wide.overflowing_add(u64::from(u32::from_ne_bytes(*word)));
        wide = sum + u64::from(carry);
    }
    let wide = (wide & 0xffff_ffff) + (wide >> 32);
    let wide = (wide & 0xffff) + ((wide >> 16) & 0xffff) + (wide >> 32);
    (u32::try_from(wide).unwrap_or(0), remainder)
}
pub fn checksum(b: &[u8]) -> u16 {
    !fold(sum(b))
}
pub(super) fn fold(mut value: u32) -> u16 {
    while value > 0xffff {
        value = (value & 0xffff) + (value >> 16);
    }
    u16::try_from(value).unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    ip: usize,
    header: usize,
    v6: bool,
    tcp: bool,
}
// Past hop-by-hop, routing and destination options. The caller refuses a fragment header.
#[cold]
fn ipv6_options(b: &[u8]) -> Option<(u8, usize)> {
    let (mut next, mut at) = (*b.get(6)?, 40);
    for _ in 0..8 {
        if !matches!(next, 0 | 43 | 60) {
            return Some((next, at));
        }
        next = *b.get(at)?;
        at += (usize::from(*b.get(at + 1)?) + 1) * 8;
    }
    None
}
impl Layout {
    fn parse(b: &[u8]) -> Option<Self> {
        let v6 = b.first()? >> 4 == 6;
        let (ip, proto, len) = if v6 {
            let len = usize::from(word(b, 4)?) + 40;
            if matches!(*b.get(6)?, 0 | 43 | 60) {
                let (proto, at) = ipv6_options(b)?;
                (at, proto, len)
            } else {
                (40, *b.get(6)?, len)
            }
        } else if b.first()? >> 4 == 4 {
            let ip = usize::from(b[0] & 15) * 4;
            if ip < 20 || word(b, 6)? & 0x3fff != 0 {
                return None;
            }
            (ip, *b.get(9)?, usize::from(word(b, 2)?))
        } else {
            return None;
        };
        if len != b.len() || b.len() < ip {
            return None;
        }
        let tcp = proto == 6;
        let transport = match proto {
            6 => {
                let n = usize::from(*b.get(ip + 12)? >> 4) * 4;
                if n < 20 {
                    return None;
                }
                n
            }
            17 => 8,
            _ => return None,
        };
        let header = ip + transport;
        if header > b.len() {
            return None;
        }
        Some(Self {
            ip,
            header,
            v6,
            tcp,
        })
    }
    fn pseudo(self, b: &[u8]) -> u32 {
        self.pseudo_with(b, b.len())
    }
    fn pseudo_with(self, b: &[u8], len: usize) -> u32 {
        let addresses = if self.v6 { &b[8..40] } else { &b[12..20] };
        sum(addresses) + u32::try_from(len - self.ip).unwrap_or(0) + if self.tcp { 6 } else { 17 }
    }
    fn checksum_offset(self) -> usize {
        self.ip + if self.tcp { 16 } else { 6 }
    }
    #[cfg(any(test, feature = "test-support"))]
    fn fix(self, b: &mut [u8]) {
        let payload = sum(&b[self.header..]);
        self.fix_with(b, payload);
    }
    // The IP and UDP length fields for a packet of `total` bytes, and the IPv4 header checksum.
    fn set_lengths(self, b: &mut [u8], total: usize) {
        if self.v6 {
            put(b, 4, u16::try_from(total - 40).unwrap_or(0));
        } else {
            put(b, 2, u16::try_from(total).unwrap_or(0));
            put(b, 10, 0);
            put(b, 10, !fold(sum(&b[..self.ip])));
        }
        if !self.tcp {
            put(b, self.ip + 4, u16::try_from(total - self.ip).unwrap_or(0));
        }
    }
    fn fix_with(self, b: &mut [u8], payload: u32) {
        self.set_lengths(b, b.len());
        put(b, self.checksum_offset(), 0);
        let checksum = !fold(self.pseudo(b) + sum(&b[self.ip..self.header]) + payload);
        put(
            b,
            self.checksum_offset(),
            if !self.tcp && checksum == 0 {
                0xffff
            } else {
                checksum
            },
        );
    }
    fn valid_checksum(self, b: &[u8]) -> bool {
        (self.v6 || fold(sum(&b[..self.ip])) == 0xffff)
            && fold(self.pseudo(b) + sum(&b[self.ip..])) == 0xffff
    }
}

#[derive(Debug)]
pub struct Segments<'a> {
    packet: &'a [u8],
    header: Header,
    layout: Option<Layout>,
    offset: usize,
    index: u16,
}
impl<'a> Segments<'a> {
    pub fn new(header: Header, packet: &'a [u8], mtu: usize) -> Option<Self> {
        if packet.is_empty() || packet.len() > MAX_AGGREGATE || header.flags & !3 != 0 {
            return None;
        }
        let layout = if header.kind == 0 {
            if packet.len() > mtu {
                return None;
            }
            if header.flags & NEEDS_CSUM != 0 {
                let start = usize::from(header.checksum_start);
                let field = start.checked_add(usize::from(header.checksum_offset))?;
                if start >= packet.len() || field + 2 > packet.len() {
                    return None;
                }
            }
            None
        } else {
            let l = Layout::parse(packet)?;
            let kind = header.kind & !0x80;
            if !matches!(kind, TCP4 | TCP6 | UDP)
                || (kind == TCP4 && (l.v6 || !l.tcp))
                || (kind == TCP6 && (!l.v6 || !l.tcp))
                || (kind == UDP && (l.tcp || header.kind & 0x80 != 0))
                || header.segment_size == 0
                || l.header + usize::from(header.segment_size) > mtu
                || (header.flags & NEEDS_CSUM != 0
                    && (usize::from(header.checksum_start) != l.ip
                        || usize::from(header.checksum_offset) != if l.tcp { 16 } else { 6 }))
                || (l.tcp && packet[l.ip + 13] & 0x26 != 0)
            {
                return None;
            }
            Some(l)
        };
        Some(Self {
            packet,
            header,
            layout,
            offset: 0,
            index: 0,
        })
    }
    #[inline]
    pub fn position(&self) -> (usize, u16) {
        (self.offset, self.index)
    }
    pub fn resume(&mut self, position: (usize, u16)) -> bool {
        let max = self
            .layout
            .map_or(self.packet.len(), |l| self.packet.len() - l.header);
        if position.0 > max && position.0 != self.packet.len() {
            return false;
        }
        self.offset = position.0;
        self.index = position.1;
        true
    }
    #[inline]
    pub fn finished(&self) -> bool {
        self.offset >= self.packet.len()
    }
    #[inline]
    pub fn shares_classification(&self) -> bool {
        self.layout.is_some_and(|layout| layout.tcp)
    }
    pub fn next(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.offset >= self.packet.len() {
            return None;
        }
        let Some(l) = self.layout else {
            if out.len() < self.packet.len() {
                return None;
            }
            let out = &mut out[..self.packet.len()];
            if self.header.flags & NEEDS_CSUM == 0 {
                copy(out, self.packet);
            } else {
                let start = usize::from(self.header.checksum_start);
                copy(&mut out[..start], &self.packet[..start]);
                let mut checksum = !fold(copy_sum(&mut out[start..], &self.packet[start..]));
                // UDP sends a zero checksum as 0xffff (RFC 768). The offset also tells UDP behind
                // IPv6 extension headers.
                let udp = self.header.checksum_offset == 6;
                if udp && checksum == 0 {
                    checksum = 0xffff;
                }
                put(
                    out,
                    start + usize::from(self.header.checksum_offset),
                    checksum,
                );
            }
            self.offset = self.packet.len();
            return Some(out.len());
        };
        let start = l.header + self.offset;
        let end = (start + usize::from(self.header.segment_size)).min(self.packet.len());
        let len = l.header + end - start;
        if out.len() < len {
            return None;
        }
        let out = &mut out[..len];
        out[..l.header].copy_from_slice(&self.packet[..l.header]);
        let payload = copy_sum(&mut out[l.header..], &self.packet[start..end]);
        if !l.v6 {
            put(out, 4, word(self.packet, 4)?.wrapping_add(self.index));
        }
        if l.tcp {
            let sequence = u32::from_be_bytes(self.packet[l.ip + 4..l.ip + 8].try_into().ok()?);
            out[l.ip + 4..l.ip + 8].copy_from_slice(
                &sequence
                    .wrapping_add(u32::try_from(self.offset).ok()?)
                    .to_be_bytes(),
            );
            if end != self.packet.len() {
                out[l.ip + 13] &= !0x09;
            }
            if self.index != 0 {
                out[l.ip + 13] &= !0x80;
            }
        }
        l.fix_with(out, payload);
        self.index = self.index.wrapping_add(1);
        self.offset = if end == self.packet.len() {
            self.packet.len()
        } else {
            end - l.header
        };
        Some(len)
    }
}

#[derive(Clone, Copy, Debug)]
struct Tail {
    // Into the arena of the batch.
    at: u32,
    len: u32,
}
impl Tail {
    fn bytes(self, arena: &[u8]) -> &[u8] {
        &arena[self.at as usize..][..self.len as usize]
    }
}
// With the first payload.
pub const MAX_TAILS: usize = 64;
// Linux's UDP_MAX_SEGMENTS before 6.9 (128 since); a larger USO write is EINVAL.
const UDP_SEGMENTS: u16 = 64;
// A shorter first packet is copied whole: a second iovec would cost more.
const SPLIT_MIN: usize = 512;

#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct Gro {
    bytes: Vec<u8>,
    // Later payloads by reference: valid until `detach`, `finish` or `clear`.
    tails: Vec<Tail>,
    tail_len: usize,
    layout: Option<Layout>,
    size: usize,
    count: u16,
    // IPv4 ID the same in every segment (DF only), not incrementing. DF UDP joins
    // across ID gaps either way.
    fixed_id: bool,
    closed: bool,
    single: bool,
    paused: bool,
    udp: bool,
}
impl Gro {
    pub fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(MAX_AGGREGATE + VNET_LEN),
            tails: Vec::with_capacity(MAX_TAILS),
            ..Self::default()
        }
    }
    fn sibling(&self) -> Self {
        Self {
            single: self.single,
            paused: self.paused,
            udp: self.udp,
            ..Self::default()
        }
    }
    pub fn single(mut self) -> Self {
        self.single = true;
        self
    }
    pub fn pause(&mut self, paused: bool) {
        self.paused = paused;
    }
    pub fn udp(&mut self, on: bool) {
        self.udp = on;
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn idle_buffer(&mut self) -> Option<&mut Vec<u8>> {
        self.bytes.is_empty().then_some(&mut self.bytes)
    }
    fn packet_len(&self) -> usize {
        self.bytes.len() - VNET_LEN + self.tail_len
    }
    fn thin_ack(&mut self, packet: &[u8]) -> bool {
        if self.layout.is_none()
            && self.count == 1
            && self.bytes.len() == VNET_LEN + packet.len()
            && ack_supersedes(&self.bytes[VNET_LEN..], packet)
        {
            self.bytes.truncate(VNET_LEN);
            append(&mut self.bytes, packet);
            return true;
        }
        false
    }
    fn in_sequence(&self, l: Layout, packet: &[u8]) -> bool {
        let Some(seq) = self.bytes[VNET_LEN..]
            .get(l.ip + 4..l.ip + 8)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
        else {
            return false;
        };
        let expected = seq.wrapping_add(u32::try_from(self.packet_len() - l.header).unwrap_or(0));
        packet[l.ip + 4..l.ip + 8] == expected.to_be_bytes()
    }
    // The first packet, which ends at `end` in the arena: `header` bytes by value.
    fn begin(&mut self, packet: &[u8], end: usize, header: usize) {
        let kept = if packet.len() < SPLIT_MIN {
            packet.len()
        } else {
            header
        };
        self.bytes.extend_from_slice(&[0; VNET_LEN]);
        append(&mut self.bytes, &packet[..kept]);
        if kept < packet.len() {
            self.tail_len = packet.len() - kept;
            self.tails.push(Tail {
                at: u32::try_from(end - self.tail_len).unwrap_or(u32::MAX),
                len: u32::try_from(self.tail_len).unwrap_or(0),
            });
        }
    }
    /// Adds `packet`, already authorized, or refuses it: the caller then flushes, retries or writes
    /// it alone.
    /// `packet` must stay unchanged until `finish`, `detach` or `clear`.
    pub fn push(&mut self, arena: &[u8], at: std::ops::Range<usize>) -> bool {
        let end = at.end;
        let packet = &arena[at];
        if packet.len() > MAX_AGGREGATE {
            return false;
        }
        if self.single && self.count > 0 {
            return self.thin_ack(packet);
        }
        let layout = Layout::parse(packet).filter(|l| {
            l.header < packet.len()
                && if l.tcp {
                    !self.paused && packet[l.ip + 13] & !0x19 == 0 && packet[l.ip + 13] & 0x10 != 0
                } else {
                    // As kernel GRO: an exact length, and a checksum to recompute.
                    self.udp
                        && word(packet, l.ip + 4) == u16::try_from(packet.len() - l.ip).ok()
                        && packet[l.ip + 6..l.ip + 8] != [0, 0]
                }
                && (self.single || l.valid_checksum(packet))
        });
        if self.bytes.is_empty() {
            self.begin(packet, end, layout.map_or(0, |l| l.header));
            self.layout = layout;
            self.size = layout.map_or(0, |l| packet.len() - l.header);
            self.count = 1;
            self.fixed_id = false;
            self.closed = layout.is_none_or(|l| l.tcp && packet[l.ip + 13] & 9 != 0);
            return true;
        }
        if self.thin_ack(packet) {
            return true;
        }
        let (Some(l), Some(other)) = (self.layout, layout) else {
            return false;
        };
        let current = &self.bytes[VNET_LEN..];
        if self.closed
            || l.ip != other.ip
            || l.header != other.header
            || l.v6 != other.v6
            || l.tcp != other.tcp
            || self.tails.len() == MAX_TAILS
            || !l.tcp && self.count >= UDP_SEGMENTS
            || self.packet_len() + packet.len() - l.header > MAX_AGGREGATE
            || packet.len() - l.header > self.size
        {
            return false;
        }
        let ip_matches = if l.v6 {
            current[..4] == packet[..4] && same(&current[6..l.ip], &packet[6..l.ip])
        } else {
            current[..2] == packet[..2]
                && current[6..10] == packet[6..10]
                && same(&current[12..l.ip], &packet[12..l.ip])
        };
        let a = &current[l.ip..l.header];
        let b = &packet[l.ip..l.header];
        if !ip_matches
            || a[..4] != b[..4]
            || l.tcp
                && (a[8..13] != b[8..13] || a[14..16] != b[14..16] || !same(&a[18..], &b[18..]))
        {
            return false;
        }
        if l.tcp && !self.in_sequence(l, packet) {
            return false;
        }
        // Linux (4.7+) decides at the second segment: DF allows a fixed ID. The TUN
        // cannot signal FIXEDID on 4.9, so a resegmented output increments the ID,
        // which is harmless with DF (RFC 6864).
        let mut fixed = self.fixed_id;
        if !l.v6 {
            let (Some(first), Some(id)) = (word(current, 4), word(packet, 4)) else {
                return false;
            };
            if self.count == 1 {
                fixed = current[6] & 0x40 != 0 && id == first;
            }
            let want = if fixed {
                first
            } else {
                first.wrapping_add(self.count)
            };
            // A DF datagram is atomic and its ID carries nothing (RFC 6864): loss
            // before here leaves gaps in a UDP flow, which must not end the aggregate.
            let atomic = !l.tcp && current[6] & 0x40 != 0;
            if id != want && !atomic {
                return false;
            }
        }
        self.fixed_id = fixed;
        if l.tcp {
            self.bytes[VNET_LEN + l.ip + 13] = packet[l.ip + 13];
        }
        let payload = &packet[l.header..];
        self.tails.push(Tail {
            at: u32::try_from(end - payload.len()).unwrap_or(u32::MAX),
            len: u32::try_from(payload.len()).unwrap_or(0),
        });
        self.tail_len += payload.len();
        self.count += 1;
        self.closed = packet.len() - l.header < self.size || l.tcp && packet[l.ip + 13] & 9 != 0;
        true
    }
    #[inline]
    pub fn count(&self) -> u16 {
        self.count
    }
    fn open(&self) -> bool {
        self.count > 1
            && !self.closed
            && self.tails.len() < MAX_TAILS
            && (self.count < UDP_SEGMENTS || self.layout.is_some_and(|l| l.tcp))
            && self.packet_len() + self.size <= MAX_AGGREGATE
    }
    pub fn detach(&mut self, arena: &[u8]) {
        for tail in self.tails.drain(..) {
            append(&mut self.bytes, tail.bytes(arena));
        }
        self.tail_len = 0;
    }
    #[inline]
    pub fn finish(&mut self, arena: &[u8]) -> &[u8] {
        self.detach(arena);
        self.prepare();
        &self.bytes
    }
    #[allow(unsafe_code)]
    pub fn write_to(&self, arena: &[u8], out: &mut impl std::io::Write) -> std::io::Result<usize> {
        // Fills only the slices in use.
        let mut slices = [const { MaybeUninit::<std::io::IoSlice<'_>>::uninit() }; MAX_TAILS + 1];
        slices[0].write(std::io::IoSlice::new(&self.bytes));
        let mut count = 1;
        for (slice, tail) in slices[1..].iter_mut().zip(&self.tails) {
            slice.write(std::io::IoSlice::new(tail.bytes(arena)));
            count += 1;
        }
        // SAFETY: the first `count` slices were initialized above.
        out.write_vectored(unsafe { slices[..count].assume_init_ref() })
    }
    #[inline]
    pub fn frame_len(&self) -> usize {
        self.bytes.len() + self.tail_len
    }
    pub fn prepare(&mut self) {
        // A lone TCP packet goes out CHECKSUM_PARTIAL too, as Linux 4.9 tun ignores DATA_VALID; a
        // lone UDP datagram stays as it is.
        if !self.single
            && let Some(l) = self.layout
            && !self.bytes.is_empty()
            && (l.tcp || self.count > 1)
        {
            let total = self.packet_len();
            let aggregate = self.count > 1;
            let packet = &mut self.bytes[VNET_LEN..];
            if aggregate {
                l.set_lengths(packet, total);
            }
            put(
                packet,
                l.checksum_offset(),
                fold(l.pseudo_with(packet, total)),
            );
            Header {
                flags: NEEDS_CSUM,
                kind: match (aggregate, l.tcp, l.v6) {
                    (false, ..) => 0,
                    (true, false, _) => UDP,
                    (true, true, true) => TCP6,
                    (true, true, false) => TCP4,
                },
                header_len: u16::try_from(l.header).unwrap_or(0),
                segment_size: if aggregate {
                    u16::try_from(self.size).unwrap_or(0)
                } else {
                    0
                },
                checksum_start: u16::try_from(l.ip).unwrap_or(0),
                checksum_offset: if l.tcp { 16 } else { 6 },
            }
            .encode(&mut self.bytes[..VNET_LEN]);
        }
    }
    #[inline]
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.tails.clear();
        self.tail_len = 0;
        self.layout = None;
        self.count = 0;
        self.fixed_id = false;
    }
}

// Device, version, protocol and addresses, then ports where present; with `fragments` every
// IPv4 fragment has none, so fragments two hosts exchange stay in one lane.
type Key = [u8; 40];
const FRAGMENT: u8 = 2;
fn flow(device: u8, b: &[u8], fragments: bool) -> Option<Key> {
    let mut key = [0; 40];
    let (ip, proto, addrs) = match b.first()? >> 4 {
        4 => {
            let bits = word(b, 6)?;
            let fragment = fragments && bits & 0x3fff != 0;
            if fragment {
                key[3] = FRAGMENT;
            }
            let first = !fragment && bits.trailing_zeros() >= 13;
            let ip = usize::from(b[0] & 15) * 4;
            (first.then_some(ip), *b.get(9)?, b.get(12..20)?)
        }
        6 => (Some(40), *b.get(6)?, b.get(8..40)?),
        _ => return None,
    };
    key[..3].copy_from_slice(&[device, b[0] >> 4, proto]);
    if let Some(ports) = ip
        .filter(|_| matches!(proto, 6 | 17))
        .and_then(|ip| b.get(ip..ip + 4))
    {
        key[3] = 1;
        key[4..8].copy_from_slice(ports);
    }
    key[8..8 + addrs.len()].copy_from_slice(addrs);
    Some(key)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Push {
    Joined,
    Oversize,
    /// Write and clear this lane, then offer the packet again.
    Flush(usize),
}

/// Aggregates of up to `max` flows, each for one output device, so interleaved flows still
/// coalesce. Keeps the order within a flow, not across flows.
#[derive(Debug)]
pub struct Flows {
    lanes: Vec<(u8, Gro)>,
    keys: Vec<Option<Key>>,
    template: Gro,
    max: usize,
    // Next lane to evict when all are busy with other flows.
    evict: usize,
    last: usize,
    touched: u8,
}
const _: () = assert!(Flows::MAX <= u8::BITS as usize);
impl Flows {
    pub const MAX: usize = 8;
    pub fn new(gro: Gro) -> Self {
        let max = if gro.single { 1 } else { Self::MAX };
        let mut lanes = Vec::with_capacity(max);
        let mut keys = Vec::with_capacity(max);
        let template = gro.sibling();
        lanes.push((0, gro));
        keys.push(None);
        Self {
            lanes,
            keys,
            template,
            max,
            evict: 0,
            last: 0,
            touched: 0,
        }
    }
    pub fn pause(&mut self, paused: bool) {
        self.template.paused = paused;
        for (_, gro) in &mut self.lanes {
            gro.pause(paused);
        }
    }
    pub fn udp(&mut self, on: bool) {
        self.template.udp = on;
        for (_, gro) in &mut self.lanes {
            gro.udp(on);
        }
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.lanes.iter().all(|(_, gro)| gro.is_empty())
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.lanes.len()
    }
    pub fn count(&self) -> u64 {
        self.lanes
            .iter()
            .map(|(_, gro)| u64::from(gro.count()))
            .sum()
    }
    /// Lanes to keep open for the next batch, one bit each: those that took a packet since the last
    /// call, hold coalesced payloads and can take more. So a sparse flow waits one batch at most.
    pub fn hold(&mut self) -> u8 {
        let touched = std::mem::take(&mut self.touched);
        (0..self.lanes.len())
            .filter(|&i| touched & 1 << i != 0 && self.lanes[i].1.open())
            .fold(0, |mask, i| mask | 1 << i)
    }
    pub fn lane(&mut self, index: usize) -> (u8, &mut Gro) {
        let (device, gro) = &mut self.lanes[index];
        (*device, gro)
    }
    pub fn clear(&mut self) {
        for (_, gro) in &mut self.lanes {
            gro.clear();
        }
        self.touched = 0;
    }
    pub fn idle_buffers(&mut self) -> impl Iterator<Item = &mut Vec<u8>> {
        self.lanes
            .iter_mut()
            .filter_map(|(_, gro)| gro.idle_buffer())
    }
    pub fn push(&mut self, arena: &[u8], device: u8, at: std::ops::Range<usize>) -> Push {
        let packet = &arena[at.clone()];
        if packet.len() > MAX_AGGREGATE {
            return Push::Oversize;
        }
        if let Some((lane_device, gro)) = self.lanes.get_mut(self.last)
            && *lane_device == device
            && !gro.is_empty()
            && gro.push(arena, at.clone())
        {
            self.touched |= 1 << self.last;
            return Push::Joined;
        }
        let key = flow(device, packet, true);
        let whole = key
            .filter(|k| k[3] == FRAGMENT)
            .and_then(|_| flow(device, packet, false));
        let mut free = None;
        for (index, (gro, lane)) in self.lanes.iter_mut().zip(&self.keys).enumerate() {
            if gro.1.is_empty() {
                free = free.or(Some(index));
            } else if key.is_some() && *lane == key {
                self.last = index;
                return if gro.1.push(arena, at) {
                    self.touched |= 1 << index;
                    Push::Joined
                } else {
                    Push::Flush(index)
                };
            } else if whole.is_some() && *lane == whole {
                return Push::Flush(index);
            }
        }
        let index = match free {
            Some(index) => index,
            None if self.lanes.len() < self.max => {
                self.lanes.push((device, self.template.sibling()));
                self.keys.push(None);
                self.lanes.len() - 1
            }
            None => {
                for _ in 0..2 {
                    self.evict += 1;
                    if self.evict == self.lanes.len() {
                        self.evict = 0;
                    }
                    if self.evict != self.last {
                        break;
                    }
                }
                return Push::Flush(self.evict);
            }
        };
        self.keys[index] = key;
        self.last = index;
        self.touched |= 1 << index;
        let (lane_device, gro) = &mut self.lanes[index];
        *lane_device = device;
        if gro.push(arena, at.clone()) {
            Push::Joined
        } else {
            Push::Oversize
        }
    }
}

#[inline]
pub fn ack_supersedes(old: &[u8], new: &[u8]) -> bool {
    Layout::parse(old).is_some_and(|l| Layout::parse(new) == Some(l) && supersedes(old, new, l))
}

// Whether pure ACK `new` makes the pending pure ACK `old` redundant. Duplicate ACKs stay for fast
// retransmit.
fn supersedes(old: &[u8], new: &[u8], l: Layout) -> bool {
    let after = |a: &[u8], b: &[u8], strict: bool| {
        let d = u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            .wrapping_sub(u32::from_be_bytes([a[0], a[1], a[2], a[3]]));
        d < 1 << 31 && (d > 0 || !strict)
    };
    let ip_matches = if l.v6 {
        old[..4] == new[..4] && old[6..l.ip] == new[6..l.ip]
    } else {
        old[..2] == new[..2] && old[8..10] == new[8..10] && old[12..l.ip] == new[12..l.ip]
    };
    let (a, b) = (&old[l.ip..], &new[l.ip..]);
    if !l.tcp
        || old.len() != l.header
        || new.len() != l.header
        || !ip_matches
        || a[..8] != b[..8]
        || a[12] & 0x0f != 0
        || a[12..14] != [a[12], 0x10]
        || b[12..14] != a[12..14]
        || !after(&a[8..12], &b[8..12], true)
        || word(b, 14) < word(a, 14)
    {
        return false;
    }
    let mut i = 20;
    while i < a.len() {
        match a[i] {
            1 if b[i] == 1 => i += 1,
            8 if a.len() - i >= 10
                && a[i + 1] == 10
                && b[i..i + 2] == [8, 10]
                && after(&a[i + 2..i + 6], &b[i + 2..i + 6], false)
                && after(&a[i + 6..i + 10], &b[i + 6..i + 10], false) =>
            {
                i += 10;
            }
            0 => return a[i..] == b[i..],
            _ => return false,
        }
    }
    true
}

#[cfg(any(test, feature = "test-support"))]
pub mod tests {
    #![cfg_attr(not(test), allow(dead_code, clippy::wildcard_imports))]
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static KEPT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }
    // `finish`, `detach` and `write_to` over the arena that `add` copies packets into.
    impl Gro {
        fn add(&mut self, packet: &[u8]) -> bool {
            KEPT.with_borrow_mut(|kept| {
                let at = kept.len();
                kept.extend_from_slice(packet);
                self.push(kept, at..kept.len())
            })
        }
        fn fin(&mut self) -> &[u8] {
            KEPT.with_borrow(|kept| self.finish(kept))
        }
        fn det(&mut self) {
            KEPT.with_borrow(|kept| self.detach(kept));
        }
        fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<usize> {
            KEPT.with_borrow(|kept| self.write_to(kept, out))
        }
    }
    impl Flows {
        fn add(&mut self, device: u8, packet: &[u8]) -> Push {
            KEPT.with_borrow_mut(|kept| {
                let at = kept.len();
                kept.extend_from_slice(packet);
                self.push(kept, device, at..kept.len())
            })
        }
    }
    pub fn fixture(v6: bool, options: bool, payload: usize) -> (Header, Vec<u8>) {
        let ip = if v6 {
            40
        } else if options {
            24
        } else {
            20
        };
        let tcp = if options { 32 } else { 20 };
        let mut b = vec![0; ip + tcp + payload];
        if v6 {
            b[0] = 0x60;
            b[6] = 6;
            b[7] = 64;
            b[23] = 1;
            b[39] = 2;
        } else {
            b[0] = 0x40 | u8::try_from(ip / 4).unwrap_or(0);
            b[8] = 64;
            b[9] = 6;
            b[15] = 1;
            b[19] = 2;
            put(&mut b, 4, 65534);
        }
        b[ip..ip + 4].copy_from_slice(&[0, 80, 1, 0]);
        b[ip + 4..ip + 8].copy_from_slice(&(u32::MAX - 500).to_be_bytes());
        b[ip + 12] = u8::try_from(tcp / 4).unwrap_or(0) << 4;
        b[ip + 13] = 0x19;
        if options {
            b[ip + 20..ip + 32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
        }
        for (i, v) in b[ip + tcp..].iter_mut().enumerate() {
            *v = u8::try_from(i % 251).unwrap_or(0);
        }
        let l = Layout {
            ip,
            header: ip + tcp,
            v6,
            tcp: true,
        };
        l.fix(&mut b);
        (
            Header {
                flags: 1,
                kind: if v6 { TCP6 } else { TCP4 },
                header_len: u16::try_from(ip + tcp).unwrap_or(0),
                segment_size: 1000,
                checksum_start: u16::try_from(ip).unwrap_or(0),
                checksum_offset: 16,
            },
            b,
        )
    }

    #[test]
    fn ipv6_options_move_the_transport_header() {
        let mut b = vec![0_u8; 40 + 8 + 20];
        b[0] = 0x60;
        b[5] = 28;
        b[6] = 60;
        b[40] = 6;
        b[48 + 12] = 5 << 4;
        let l = Layout::parse(&b).expect("layout");
        assert_eq!((l.ip, l.header, l.tcp), (48, 68, true));
        b[40] = 44;
        assert!(Layout::parse(&b).is_none());
    }

    #[test]
    fn checksum_matches_word_sum() {
        let bytes: Vec<_> = (0..MAX_AGGREGATE + 8)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        // Miri takes minutes on the long buffers; the short lengths cover every path.
        let long: &[usize] = if cfg!(miri) {
            &[255, 256, 1023, 1280]
        } else {
            &[255, 256, 1023, 1280, 4095, MAX_AGGREGATE]
        };
        for offset in 0..8 {
            for len in (0..130).chain(long.iter().copied()) {
                let b = &bytes[offset..offset + len];
                let expected: u32 = b
                    .chunks(2)
                    .map(|c| u32::from(c[0]) * 256 + u32::from(*c.get(1).unwrap_or(&0)))
                    .sum();
                assert_eq!(fold(sum(b)), fold(expected), "offset={offset} len={len}");
                assert_eq!(
                    fold(sum_tail(sum_words32(b))),
                    fold(expected),
                    "u32 len={len}"
                );
                assert_eq!(
                    fold(sum_tail(sum_words64(b))),
                    fold(expected),
                    "u64 len={len}"
                );
                for at in [0, (offset * 3) % 4] {
                    let mut dst = vec![0xa5; len + 8];
                    let copied = copy_sum(&mut dst[at..at + len], b);
                    assert_eq!(fold(copied), fold(expected), "copy at={at} len={len}");
                    assert_eq!(&dst[at..at + len], b);
                    assert!(dst[..at].iter().chain(&dst[at + len..]).all(|&x| x == 0xa5));
                }
            }
        }
        let ones = vec![255; MAX_AGGREGATE - 1];
        assert_eq!(fold(copy_sum(&mut vec![0; ones.len()], &ones)), 65535);
        assert_eq!(fold(sum(&vec![255; MAX_AGGREGATE - 1])), 65535);
        assert_eq!(
            fold(sum_tail(sum_words32(&vec![255; MAX_AGGREGATE - 1]))),
            65535
        );
        assert_eq!(
            fold(sum_tail(sum_words64(&vec![255; MAX_AGGREGATE - 1]))),
            65535
        );
    }
    #[test]
    fn same_compares_every_byte() {
        let a: Vec<u8> = (0..40).collect();
        for len in 0..40 {
            assert!(same(&a[..len], &a[..len]));
            for i in 0..len {
                let mut b = a[..len].to_vec();
                b[i] ^= 0x80;
                assert!(!same(&a[..len], &b), "len={len} i={i}");
            }
        }
        assert!(!same(&a[..3], &a[..4]));
    }
    #[test]
    fn paused_gro_stops_aggregating_until_resumed() -> Result<(), Box<dyn std::error::Error>> {
        let (h, b) = fixture(false, false, 3000);
        let mut split = Segments::new(h, &b, 1280).ok_or("split")?;
        let mut out = [0; 1500];
        let mut kept = Vec::new();
        while let Some(n) = split.next(&mut out) {
            kept.push(out[..n].to_vec());
        }
        assert_eq!(kept.len(), 3);
        let mut gro = Gro::new();
        gro.pause(true);
        assert!(gro.add(&kept[0]));
        assert!(!gro.add(&kept[1]));
        gro.clear();
        gro.pause(false);
        for packet in &kept {
            assert!(gro.add(packet));
        }
        assert_eq!(gro.count(), 3);
        Ok(())
    }
    #[test]
    fn split_coalesce_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        for v6 in [false, true] {
            for options in [false, true] {
                for payload in [1, 1000, 2000, 2501, 64000] {
                    let (h, b) = fixture(v6, options, payload);
                    let l = Layout::parse(&b).ok_or("layout")?;
                    let mut split = Segments::new(h, &b, 1280).ok_or("split")?;
                    let mut out = [0; 1500];
                    let mut gro = Gro::new();
                    let mut kept = Vec::new();
                    while let Some(n) = split.next(&mut out) {
                        assert!(l.valid_checksum(&out[..n]));
                        kept.push(out[..n].to_vec());
                    }
                    for packet in &kept {
                        assert!(gro.add(packet));
                    }
                    assert_eq!(kept.len(), payload.div_ceil(1000));
                    let mut sink = Vec::new();
                    gro.prepare();
                    assert_eq!(gro.write(&mut sink)?, gro.frame_len());
                    let aggregate = gro.fin();
                    assert_eq!(sink, aggregate);
                    let h2 = Header::decode(aggregate).ok_or("header")?;
                    let mut split2 =
                        Segments::new(h2, &aggregate[VNET_LEN..], 1280).ok_or("resplit")?;
                    let mut original = Segments::new(h, &b, 1280).ok_or("original")?;
                    let mut expected = [0; 1500];
                    while let Some(n) = original.next(&mut expected) {
                        assert_eq!(split2.next(&mut out), Some(n));
                        assert_eq!(out[..n], expected[..n]);
                    }
                    assert_eq!(split2.next(&mut out), None);
                }
            }
        }
        Ok(())
    }
    #[test]
    fn udp_segmentation_and_partial_tail() -> Result<(), Box<dyn std::error::Error>> {
        for v6 in [false, true] {
            let (header, packet) = udp_fixture(v6, 2001);
            let ip = if v6 { 40 } else { 20 };
            let layout = Layout {
                ip,
                header: ip + 8,
                v6,
                tcp: false,
            };
            let mut segments = Segments::new(header, &packet, 1280).ok_or("UDP split")?;
            let mut out = [0; 1500];
            for payload in [1000, 1000, 1] {
                let len = segments.next(&mut out).ok_or("segment")?;
                assert_eq!(len, ip + 8 + payload);
                assert_eq!(word(&out, ip + 4), u16::try_from(payload + 8).ok());
                assert!(layout.valid_checksum(&out[..len]));
            }
            assert_eq!(segments.next(&mut out), None);
        }
        Ok(())
    }
    // The peer may have encrypted what was damaged before.
    #[test]
    fn a_wrong_checksum_is_not_replaced() {
        for v6 in [false, true] {
            for (_, good) in [fixture(v6, !v6, 1200), udp_fixture(v6, 1200)] {
                let mut bad = good.clone();
                *bad.last_mut().unwrap() ^= 1;
                let mut gro = Gro::new();
                gro.udp(true);
                assert!(gro.add(&bad));
                assert!(!gro.add(&good));
                assert_eq!(gro.fin(), [&[0; VNET_LEN][..], &bad].concat());
                gro.clear();
                assert!(gro.add(&good) && !gro.add(&bad));
            }
        }
    }
    fn udp_fixture(v6: bool, payload: usize) -> (Header, Vec<u8>) {
        let (_, tcp) = fixture(v6, false, payload);
        let ip = if v6 { 40 } else { 20 };
        let mut packet = tcp[..ip].to_vec();
        packet.extend_from_slice(&[0, 80, 1, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&tcp[ip + 20..]);
        packet[if v6 { 6 } else { 9 }] = 17;
        let layout = Layout {
            ip,
            header: ip + 8,
            v6,
            tcp: false,
        };
        layout.fix(&mut packet);
        let header = Header {
            flags: 1,
            kind: UDP,
            header_len: u16::try_from(ip + 8).unwrap_or(0),
            segment_size: 1000,
            checksum_start: u16::try_from(ip).unwrap_or(0),
            checksum_offset: 6,
        };
        (header, packet)
    }
    pub(crate) fn split(header: Header, packet: &[u8]) -> Vec<Vec<u8>> {
        let Some(mut segments) = Segments::new(header, packet, 1280) else {
            return Vec::new();
        };
        let mut out = [0; 2048];
        std::iter::from_fn(|| segments.next(&mut out).map(|n| out[..n].to_vec())).collect()
    }
    #[test]
    fn udp_coalesces_into_one_uso_frame() -> Result<(), Box<dyn std::error::Error>> {
        for v6 in [false, true] {
            for payload in [2000, 2501, 63_000] {
                let (h, b) = udp_fixture(v6, payload);
                let kept = split(h, &b);
                assert_eq!(kept.len(), payload.div_ceil(1000));
                let mut gro = Gro::new();
                gro.udp(true);
                for packet in &kept {
                    assert!(gro.add(packet));
                }
                let aggregate = gro.fin().to_vec();
                let h2 = Header::decode(&aggregate).ok_or("header")?;
                assert_eq!(
                    (h2.kind, h2.segment_size, h2.checksum_offset),
                    (UDP, 1000, 6)
                );
                assert_eq!(split(h2, &aggregate[VNET_LEN..]), kept);
            }
        }
        Ok(())
    }
    #[test]
    fn udp_stops_at_the_kernels_segments_across_detach() {
        let (h, b) = udp_fixture(false, 3000);
        let kept = split(h, &b);
        let mut gro = Gro::new();
        gro.udp(true);
        let layout = Layout::parse(&kept[0]).expect("layout");
        let mut small = kept[0][..layout.header + 64].to_vec();
        let len = u16::try_from(small.len()).expect("length");
        put(&mut small, 2, len);
        put(&mut small, 24, len - 20);
        small[6] |= 0x40;
        layout.fix(&mut small);
        for n in 1..=UDP_SEGMENTS {
            assert!(gro.add(&small), "{n}");
            assert_eq!(gro.open(), n > 1 && n < UDP_SEGMENTS, "{n}");
            if n % 20 == 0 {
                gro.det();
            }
        }
        gro.det();
        assert!(!gro.add(&small));
        assert_eq!(gro.count(), UDP_SEGMENTS);
    }
    fn udp_flow(port: u8) -> Vec<Vec<u8>> {
        let (h, mut b) = udp_fixture(false, 2500);
        b[21] = port;
        if let Some(l) = Layout::parse(&b) {
            l.fix(&mut b);
        }
        split(h, &b)
    }
    #[test]
    fn interleaved_flows_coalesce_in_lanes_of_their_own() -> Result<(), Box<dyn std::error::Error>>
    {
        let (a, b) = (udp_flow(80), udp_flow(81));
        let mut flows = Flows::new(Gro::new());
        flows.udp(true);
        let push = |flows: &mut Flows, device, packet: &Vec<u8>| flows.add(device, packet);
        let both = |flows: &mut Flows, range: std::ops::Range<usize>| {
            for (x, y) in a[range.clone()].iter().zip(&b[range]) {
                assert_eq!(push(flows, 0, x), Push::Joined);
                assert_eq!(push(flows, 0, y), Push::Joined);
            }
        };
        both(&mut flows, 0..2);
        assert_eq!(flows.hold(), 0b11);
        assert_eq!(flows.hold(), 0);
        both(&mut flows, 2..3);
        assert_eq!((flows.len(), flows.count()), (2, 6));
        assert_eq!(flows.hold(), 0);
        for (lane, kept) in [(0, &a), (1, &b)] {
            let frame = flows.lane(lane).1.fin().to_vec();
            let header = Header::decode(&frame).ok_or("header")?;
            assert_eq!(&split(header, &frame[VNET_LEN..]), kept);
        }
        flows.clear();
        assert_eq!(push(&mut flows, 0, &a[0]), Push::Joined);
        assert_eq!(push(&mut flows, 0, &a[1]), Push::Joined);
        assert_eq!(push(&mut flows, 0, &b[0]), Push::Joined);
        assert_eq!(flows.hold(), 0b01);
        flows.clear();
        assert_eq!(push(&mut flows, 1, &a[0]), Push::Joined);
        assert_eq!(push(&mut flows, 0, &a[0]), Push::Joined);
        assert_eq!(flows.lane(0).0, 1);
        let more: Vec<_> = (82..90).map(udp_flow).collect();
        for flow in &more[..6] {
            assert_eq!(push(&mut flows, 0, &flow[0]), Push::Joined);
        }
        let Push::Flush(lane) = push(&mut flows, 0, &more[6][0]) else {
            return Err("a full table must flush".into());
        };
        flows.lane(lane).1.clear();
        assert_eq!(push(&mut flows, 0, &more[6][0]), Push::Joined);
        assert_eq!(flows.len(), Flows::MAX);
        flows.clear();
        assert_eq!(push(&mut flows, 0, &a[2]), Push::Joined);
        assert_eq!(push(&mut flows, 0, &b[0]), Push::Joined);
        assert_eq!(push(&mut flows, 0, &a[0]), Push::Flush(0));
        let mut single = Flows::new(Gro::new().single());
        assert_eq!(push(&mut single, 0, &a[0]), Push::Joined);
        assert_eq!(push(&mut single, 0, &b[0]), Push::Flush(0));
        Ok(())
    }
    fn fragments(id: u8) -> Vec<Vec<u8>> {
        (0..3_u16)
            .map(|i| {
                let mut b = vec![0_u8; 20 + 64];
                b[0] = 0x45;
                b[2..4].copy_from_slice(&84_u16.to_be_bytes());
                b[5] = id;
                let more = if i < 2 { 0x2000 } else { 0 };
                b[6..8].copy_from_slice(&(more | (i * 8)).to_be_bytes());
                b[8..10].copy_from_slice(&[64, 17]);
                b[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
                b[20..24].copy_from_slice(&[0x12, 0x34, 0, 53]);
                b
            })
            .collect()
    }
    #[test]
    fn fragments_of_a_datagram_share_a_lane_and_keep_their_order() {
        let (one, two) = (fragments(1), fragments(2));
        let keys: Vec<_> = one.iter().map(|f| flow(0, f, true)).collect();
        assert!(keys[0].is_some() && keys.iter().all(|k| *k == keys[0]));
        assert_eq!(flow(0, &two[0], true), keys[0]);
        let mut elsewhere = two[1].clone();
        elsewhere[19] = 3;
        assert_ne!(flow(0, &elsewhere, true), keys[0]);
        let mut whole = one[0].clone();
        whole[6] = 0;
        assert_ne!(flow(0, &whole, true), keys[0]);
        assert_eq!(flow(0, &whole, true).map(|k| k[3]), Some(1));

        let mut flows = Flows::new(Gro::new());
        let mut written = Vec::new();
        let drain = |flows: &mut Flows, lane: usize, written: &mut Vec<Vec<u8>>| {
            let gro = flows.lane(lane).1;
            if !gro.is_empty() {
                written.push(gro.fin()[VNET_LEN..].to_vec());
                gro.clear();
            }
        };
        // A busy lane 1 and a free lane 0: a later fragment must not land on lane 0.
        let other = [udp_flow(80), udp_flow(81)];
        let push = |flows: &mut Flows, packet: &Vec<u8>| flows.add(0, packet);
        assert_eq!(push(&mut flows, &other[0][0]), Push::Joined);
        assert_eq!(push(&mut flows, &other[1][0]), Push::Joined);
        drain(&mut flows, 0, &mut written);
        written.clear();
        let sent: Vec<&Vec<u8>> = one.iter().chain(&two).collect();
        for packet in &sent {
            loop {
                match push(&mut flows, packet) {
                    Push::Joined => break,
                    Push::Flush(lane) => drain(&mut flows, lane, &mut written),
                    Push::Oversize => panic!("oversize"),
                }
            }
        }
        for lane in 0..flows.len() {
            drain(&mut flows, lane, &mut written);
        }
        let got: Vec<&Vec<u8>> = written.iter().filter(|p| p[12] == 10).collect();
        assert_eq!(got, sent);

        flows.clear();
        assert_eq!(push(&mut flows, &other[0][0]), Push::Joined);
        assert_eq!(push(&mut flows, &whole), Push::Joined);
        assert_eq!(push(&mut flows, &one[0]), Push::Flush(1));
        flows.lane(1).1.clear();
        assert_eq!(push(&mut flows, &one[0]), Push::Joined);
        assert_eq!(push(&mut flows, &whole), Push::Joined);
        assert_eq!(push(&mut flows, &one[1]), Push::Flush(1));
    }
    #[test]
    fn udp_coalescing_keeps_to_one_flow_and_needs_the_switch() {
        let (h, b) = udp_fixture(false, 2500);
        let kept = split(h, &b);
        let mut gro = Gro::new();
        assert_eq!(gro.fin(), [0_u8; 0]);
        let push = |gro: &mut Gro, packet: &[u8]| gro.add(packet);
        assert!(push(&mut gro, &kept[0]));
        assert!(!push(&mut gro, &kept[1]));
        assert_eq!(gro.fin(), [&[0; VNET_LEN][..], &kept[0][..]].concat());
        gro.clear();
        gro.udp(true);
        assert!(push(&mut gro, &kept[0]));
        assert_eq!(gro.fin(), [&[0; VNET_LEN][..], &kept[0][..]].concat());
        gro.clear();
        let mut other = kept[1].clone();
        other[21] = 81;
        let (_, tcp) = fixture(false, false, 1000);
        let mut unchecked = kept[1].clone();
        unchecked[26..28].fill(0);
        let mut padded = kept[1].clone();
        put(&mut padded, 24, 1000);
        assert!(push(&mut gro, &kept[0]));
        assert!(!push(&mut gro, &other));
        assert!(!push(&mut gro, &tcp));
        assert!(!push(&mut gro, &unchecked));
        assert!(!push(&mut gro, &padded));
        assert!(push(&mut gro, &kept[1]));
        assert!(push(&mut gro, &kept[2]));
        assert!(!push(&mut gro, &kept[1]));
        assert_eq!(gro.count(), 3);
        gro.clear();
        // Only TCP pauses.
        gro.pause(true);
        assert!(push(&mut gro, &kept[0]));
        assert!(push(&mut gro, &kept[1]));
    }
    #[test]
    fn udp_with_df_coalesces_across_id_gaps() -> Result<(), Box<dyn std::error::Error>> {
        let (h, b) = udp_fixture(false, 4000);
        for df in [true, false] {
            let mut kept = split(h, &b);
            for (packet, id) in kept.iter_mut().zip([7_u16, 9, 10, 40]) {
                put(packet, 4, id);
                packet[6] = if df { 0x40 } else { 0 };
                Layout::parse(packet).ok_or("layout")?.fix(packet);
            }
            let mut gro = Gro::new();
            gro.udp(true);
            let joined: Vec<bool> = kept.iter().map(|p| gro.add(p)).collect();
            if !df {
                // A fragmentable datagram keeps its ID: only the run in sequence joins.
                assert_eq!(joined, [true, false, false, false]);
                continue;
            }
            assert_eq!(joined, [true; 4]);
            let frame = gro.fin().to_vec();
            let header = Header::decode(&frame).ok_or("header")?;
            let out = split(header, &frame[VNET_LEN..]);
            assert_eq!(out.len(), 4);
            for (i, (got, want)) in out.iter().zip(&kept).enumerate() {
                assert_eq!(got[28..], want[28..], "payload {i}");
                assert_eq!(got[6], 0x40);
            }
        }
        Ok(())
    }
    #[test]
    fn unsegmented_udp_zero_checksum_is_ffff() -> Result<(), Box<dyn std::error::Error>> {
        let mut packet = [0; 28];
        packet[0] = 0x45;
        packet[9] = 17;
        packet[26..28].copy_from_slice(&[0xff, 0xff]);
        let header = Header {
            flags: NEEDS_CSUM,
            kind: 0,
            header_len: 0,
            segment_size: 0,
            checksum_start: 20,
            checksum_offset: 6,
        };
        let mut out = [0; 64];
        let n = Segments::new(header, &packet, 1280)
            .ok_or("UDP")?
            .next(&mut out)
            .ok_or("segment")?;
        assert_eq!(word(&out[..n], 26), Some(0xffff));
        packet[9] = 6;
        let header = Header {
            checksum_offset: 16,
            ..header
        };
        let mut tcp = [0; 40];
        tcp[..28].copy_from_slice(&packet);
        tcp[36..38].copy_from_slice(&[0xff, 0xff]);
        tcp[26..28].fill(0);
        let n = Segments::new(header, &tcp, 1280)
            .ok_or("TCP")?
            .next(&mut out)
            .ok_or("segment")?;
        assert_eq!(word(&out[..n], 36), Some(0));
        let mut v6 = [0; 56];
        v6[0] = 0x60;
        v6[6] = 0;
        v6[40] = 17;
        v6[54..56].copy_from_slice(&[0xff, 0xff]);
        let header = Header {
            checksum_start: 48,
            checksum_offset: 6,
            ..header
        };
        let n = Segments::new(header, &v6, 1280)
            .ok_or("UDPv6")?
            .next(&mut out)
            .ok_or("segment")?;
        assert_eq!(word(&out[..n], 54), Some(0xffff));
        Ok(())
    }
    #[test]
    fn forwarded_aggregate_with_large_header_len() -> Result<(), Box<dyn std::error::Error>> {
        // Linux sets hdr_len from skb_headlen for forwarded GRO packets.
        let (header, packet) = fixture(false, true, 2500);
        let header = Header {
            header_len: header.header_len + 200,
            ..header
        };
        let mut segments = Segments::new(header, &packet, 1280).ok_or("rejected")?;
        let mut out = [0; 1500];
        assert!(segments.next(&mut out).is_some());
        Ok(())
    }
    #[test]
    fn cursor_and_incompatible_headers() -> Result<(), Box<dyn std::error::Error>> {
        let (header, packet) = fixture(false, true, 2500);
        let mut segments = Segments::new(header, &packet, 1280).ok_or("split")?;
        let mut first = [0; 1500];
        let mut second = [0; 1500];
        let len = segments.next(&mut first).ok_or("first")?;
        let position = segments.position();
        let mut resumed = Segments::new(header, &packet, 1280).ok_or("resume")?;
        assert!(resumed.resume(position));
        assert_eq!(segments.next(&mut first), resumed.next(&mut second));
        assert_eq!(first, second);
        assert!(!resumed.resume((usize::MAX, 0)));
        let layout = Layout::parse(&first[..len]).ok_or("layout")?;
        for field in [
            1,
            8,
            layout.ip,
            layout.ip + 8,
            layout.ip + 14,
            layout.ip + 24,
        ] {
            let mut gro = Gro::new();
            assert!(gro.add(&first[..len]));
            let mut modified = second;
            modified[field] ^= 1;
            layout.fix(&mut modified[..len]);
            assert!(!gro.add(&modified[..len]));
        }
        Ok(())
    }
    #[test]
    fn coalescing_checks_all_constant_header_bytes() -> Result<(), Box<dyn std::error::Error>> {
        for v6 in [false, true] {
            let (header, packet) = fixture(v6, true, 2000);
            let mut segments = Segments::new(header, &packet, 1280).ok_or("segments")?;
            let mut first = [0; 1500];
            let mut second = [0; 1500];
            let n = segments.next(&mut first).ok_or("first")?;
            assert_eq!(segments.next(&mut second), Some(n));
            let layout = Layout::parse(&first[..n]).ok_or("layout")?;
            for i in 0..layout.header {
                if (v6 && matches!(i, 4 | 5))
                    || (!v6 && matches!(i, 2 | 3 | 10 | 11))
                    || i == layout.ip + 13
                    || (layout.ip + 16..layout.ip + 18).contains(&i)
                {
                    continue;
                }
                let mut modified = second;
                modified[i] ^= 1;
                layout.fix(&mut modified[..n]);
                let mut gro = Gro::new();
                assert!(gro.add(&first[..n]));
                assert!(!gro.add(&modified[..n]), "v6={v6} field={i}");
            }
        }
        Ok(())
    }
    #[test]
    fn reject_malformed_and_unsafe_coalescing() -> Result<(), Box<dyn std::error::Error>> {
        let (h, b) = fixture(false, false, 2501);
        let full_checksum = Header {
            flags: 0,
            checksum_start: 0,
            checksum_offset: 0,
            ..h
        };
        assert!(Segments::new(full_checksum, &b, 1280).is_some());
        for kind in [2, 3, 6, 255] {
            assert!(Segments::new(Header { kind, ..h }, &b, 1280).is_none());
        }
        assert!(
            Segments::new(
                Header {
                    segment_size: 0,
                    ..h
                },
                &b,
                1280
            )
            .is_none()
        );
        assert!(
            Segments::new(
                Header {
                    checksum_start: 0,
                    ..h
                },
                &b,
                1280
            )
            .is_none()
        );
        for n in 0..40 {
            assert!(Segments::new(h, &b[..n], 1280).is_none());
        }
        let mut splitter = Segments::new(h, &b, 1280).ok_or("split")?;
        let mut out = [0; 1500];
        let n = splitter.next(&mut out).ok_or("first")?;
        let mut gro = Gro::new();
        assert!(gro.add(&out[..n]));
        assert!(!gro.add(&out[..n])); // Duplicate sequence.
        let n = splitter.next(&mut out).ok_or("second")?;
        out[n - 1] ^= 1;
        assert!(!gro.add(&out[..n]));
        out[n - 1] ^= 1;
        assert!(gro.add(&out[..n]));
        Ok(())
    }
    #[test]
    fn lone_tcp_packet_is_partial_with_pseudo_seed() -> Result<(), Box<dyn std::error::Error>> {
        for v6 in [false, true] {
            let (_, b) = fixture(v6, true, 1200);
            let l = Layout::parse(&b).ok_or("layout")?;
            let wire = word(&b, l.checksum_offset()).ok_or("checksum")?;
            let mut gro = Gro::new();
            assert!(gro.add(&b));
            let out = gro.fin().to_vec();
            let header = Header::decode(&out).ok_or("header")?;
            assert_eq!(header.flags, NEEDS_CSUM);
            assert_eq!(header.kind, 0);
            assert_eq!(usize::from(header.checksum_start), l.ip);
            assert_eq!(header.checksum_offset, 16);
            assert_eq!(usize::from(header.header_len), l.header);
            let mut packet = out[VNET_LEN..].to_vec();
            let done = !fold(sum(&packet[l.ip..]));
            assert_eq!(done, wire);
            put(&mut packet, l.checksum_offset(), done);
            assert!(l.valid_checksum(&packet));
            assert_eq!(packet[..l.checksum_offset()], b[..l.checksum_offset()]);
        }
        Ok(())
    }
    #[test]
    fn detach_makes_the_aggregate_independent_of_source_buffers()
    -> Result<(), Box<dyn std::error::Error>> {
        let (h, b) = fixture(false, false, 2000);
        let mut split = Segments::new(h, &b, 1280).ok_or("split")?;
        let mut out = [0; 1500];
        let mut kept = Vec::new();
        while let Some(n) = split.next(&mut out) {
            kept.push(out[..n].to_vec());
        }
        let mut expected = Gro::new();
        let mut gro = Gro::new();
        for packet in &kept {
            assert!(expected.add(packet));
            assert!(gro.add(packet));
        }
        let expected = expected.fin().to_vec();
        gro.det();
        KEPT.with_borrow_mut(|arena| arena.fill(0xaa));
        gro.prepare();
        let mut sink = Vec::new();
        assert_eq!(gro.write(&mut sink)?, gro.frame_len());
        assert_eq!(sink, expected);
        Ok(())
    }
    #[test]
    fn a_long_first_payload_is_referenced_until_detach() -> Result<(), Box<dyn std::error::Error>> {
        for (single, udp, payload) in [
            (false, false, 1000),
            (true, false, 1000),
            (true, true, 1000),
            (false, false, SPLIT_MIN - 41),
        ] {
            let (_, mut b) = fixture(false, false, payload);
            let header = Layout::parse(&b).ok_or("layout")?.header;
            if udp {
                b[9] = 17;
            }
            let kept = match (payload < SPLIT_MIN, udp) {
                (true, _) => b.len(),
                (false, true) => 0,
                (false, false) => header,
            };
            let mut gro = if single {
                Gro::new().single()
            } else {
                Gro::new()
            };
            assert!(gro.add(&b));
            assert_eq!(gro.bytes.len(), VNET_LEN + kept);
            assert_eq!(gro.frame_len(), VNET_LEN + b.len());
            let mut sink = Vec::new();
            gro.write(&mut sink)?;
            assert!(sink[VNET_LEN..] == b);
            gro.det();
            KEPT.with_borrow_mut(|arena| arena.fill(0xaa));
            sink.clear();
            gro.write(&mut sink)?;
            assert!(sink[VNET_LEN..] == b);
        }
        Ok(())
    }
    #[test]
    fn single_mode_and_non_tcp_keep_plain_headers() {
        let (_, b) = fixture(false, false, 100);
        let mut gro = Gro::new().single();
        assert!(gro.add(&b));
        assert!(!gro.add(&b));
        assert_eq!(gro.count(), 1);
        assert_eq!(gro.fin(), [&[0; VNET_LEN][..], &b[..]].concat());
        gro.clear();
        assert!(gro.add(&b));
        let mut udp = b.clone();
        udp[9] = 17;
        let mut gro = Gro::new();
        assert!(gro.add(&udp));
        assert_eq!(gro.fin(), [&[0; VNET_LEN][..], &udp[..]].concat());
    }
    #[test]
    #[allow(clippy::many_single_char_names)] // Packet fixture notation.
    fn partial_checksum_and_cwr() -> Result<(), Box<dyn std::error::Error>> {
        let (mut h, mut b) = fixture(false, false, 2001);
        b[33] |= 0x80;
        h.kind |= 0x80;
        let mut s = Segments::new(h, &b, 1280).ok_or("split")?;
        let mut out = [0; 1500];
        s.next(&mut out).ok_or("first")?;
        assert_eq!(out[33], 0x90);
        s.next(&mut out).ok_or("second")?;
        assert_eq!(out[33], 0x10);
        s.next(&mut out).ok_or("last")?;
        assert_eq!(out[33], 0x19);
        let (mut h, mut b) = fixture(true, true, 51);
        let l = Layout::parse(&b).ok_or("layout")?;
        let seed = fold(l.pseudo(&b));
        put(&mut b, l.checksum_offset(), seed);
        h.kind = 0;
        let mut s = Segments::new(h, &b, 1280).ok_or("partial")?;
        let n = s.next(&mut out).ok_or("packet")?;
        assert!(l.valid_checksum(&out[..n]));
        Ok(())
    }
    fn ack(v6: bool, number: u32, window: u16, tsval: u32) -> Vec<u8> {
        let (_, mut b) = fixture(v6, true, 0);
        let ip = if v6 { 40 } else { 24 };
        b[ip + 8..ip + 12].copy_from_slice(&number.to_be_bytes());
        b[ip + 13] = 0x10;
        put(&mut b, ip + 14, window);
        b[ip + 24..ip + 28].copy_from_slice(&tsval.to_be_bytes());
        b
    }
    #[allow(clippy::unwrap_used)]
    fn segments(df: bool, ids: &[u16]) -> Vec<Vec<u8>> {
        let (_, base) = fixture(false, false, 100);
        let mut seq = u32::MAX - 500;
        ids.iter()
            .map(|id| {
                let mut b = base.clone();
                b[33] = 0x10;
                b[24..28].copy_from_slice(&seq.to_be_bytes());
                seq = seq.wrapping_add(100);
                b[6] = if df { 0x40 } else { 0 };
                put(&mut b, 4, *id);
                Layout::parse(&b).unwrap().fix(&mut b);
                b
            })
            .collect()
    }
    fn coalesced(df: bool, ids: &[u16]) -> Vec<bool> {
        let mut gro = Gro::new();
        segments(df, ids).iter().map(|s| gro.add(s)).collect()
    }
    #[test]
    fn a_fixed_id_needs_df_and_stays_fixed() {
        for (df, ids, coalesce) in [
            (true, &[0, 0, 0][..], &[true, true, true][..]),
            (true, &[7, 7, 7, 7], &[true; 4]),
            (true, &[5, 6, 7], &[true; 3]),
            (false, &[5, 6, 7], &[true; 3]),
            (false, &[0, 0, 0], &[true, false, false]),
            (true, &[5, 6, 6], &[true, true, false]),
            (true, &[0, 0, 2], &[true, true, false]),
            (true, &[0, 0, 1], &[true, true, false]),
        ] {
            assert_eq!(coalesced(df, ids), coalesce, "df {df}, {ids:?}");
        }
    }
    #[test]
    fn a_newer_pure_ack_replaces_the_pending_one() {
        for v6 in [false, true] {
            let ip = if v6 { 40 } else { 24 };
            let mut gro = Gro::new();
            assert!(gro.add(&ack(v6, u32::MAX - 10, 500, 7)));
            let newer = ack(v6, 20, 500, 8);
            assert!(gro.add(&newer));
            assert!(gro.add(&ack(v6, 30, 501, 8)));
            assert_eq!(gro.count(), 1);
            assert_eq!(
                &gro.fin()[VNET_LEN + ip + 8..VNET_LEN + ip + 12],
                &30u32.to_be_bytes()
            );
        }
    }
    #[test]
    fn ack_with_accecn_bits_is_kept() {
        let (old, mut new) = (ack(false, 10, 500, 7), ack(false, 20, 500, 8));
        assert!(ack_supersedes(&old, &new));
        let mut flagged = old.clone();
        flagged[36] |= 1;
        new[36] |= 1;
        assert!(!ack_supersedes(&flagged, &new));
    }
    #[test]
    fn acks_carrying_information_are_never_thinned() {
        for v6 in [false, true] {
            let ip = if v6 { 40 } else { 24 };
            let base = ack(v6, 1000, 500, 7);
            let mut cases = vec![
                ack(v6, 1000, 500, 8),             // duplicate ACK
                ack(v6, 999, 500, 8),              // older ACK
                ack(v6, 2000, 499, 8),             // window shrinks
                ack(v6, 2000, 500, 6),             // TSval goes back
                ack(v6, 1000 + (1 << 31), 500, 8), // out of window
            ];
            for flags in [0x18, 0x11, 0x50, 0x90, 0x14] {
                let mut b = ack(v6, 2000, 500, 8);
                b[ip + 13] = flags;
                cases.push(b);
            }
            let mut sack = ack(v6, 2000, 500, 8);
            sack[ip + 20..ip + 22].copy_from_slice(&[5, 2]);
            cases.push(sack);
            let mut ecn = ack(v6, 2000, 500, 8);
            ecn[1] |= if v6 { 0x30 } else { 3 };
            cases.push(ecn);
            let mut port = ack(v6, 2000, 500, 8);
            port[ip + 1] = 81;
            cases.push(port);
            let (_, data) = fixture(v6, true, 1);
            cases.push(data);
            for (i, case) in cases.iter().enumerate() {
                let mut gro = Gro::new();
                assert!(gro.add(&base));
                assert!(!gro.add(case), "case {i} v6={v6}");
                let mut gro = Gro::new();
                assert!(gro.add(case));
                let thinned = gro.add(&ack(v6, 3000, 500, 9));
                assert_eq!(thinned, i <= 3, "reverse case {i} v6={v6}");
            }
        }
    }
}
