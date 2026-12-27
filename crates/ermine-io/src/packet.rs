//! Conservative IP packet parsing and bounded reply tracking for the packet filter.
use std::collections::{VecDeque, hash_map::RandomState};
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

const MAX_FLOWS: usize = 4096;
const SMALL_FLOWS: usize = 32;
const FLOW_LIFETIME: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Packet {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub echo: Option<bool>,
    // A SYN without ACK, or TCP without SYN, RST and ACK: what the ACL must see, never a reply.
    pub tcp_initial_syn: bool,
}

// No TCP flags, so a SYN, a SYN-ACK and data share one tracked tuple.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
    echo: Option<bool>,
}

impl From<Packet> for FlowKey {
    fn from(packet: Packet) -> Self {
        Self {
            src: packet.src,
            dst: packet.dst,
            proto: packet.proto,
            src_port: packet.src_port,
            dst_port: packet.dst_port,
            echo: packet.echo,
        }
    }
}

/// `proto` of a fragment after the first, which has no transport header. Reserved by IANA,
/// and `parse` refuses a packet that claims it.
pub const LATER_FRAGMENT: u8 = 255;
// A smaller offset could overlap the transport header of the first fragment.
const MIN_FRAGMENT_OFFSET: usize = 80;

// Past IPv6 extension headers: the protocol, its offset, whether this is a first fragment,
// and whether a later one. ESP, AH and the mobility and HIP headers stay refused.
#[cold]
fn ipv6_chain(data: &[u8]) -> Option<(u8, usize, bool, bool)> {
    let (mut next, mut at, mut first) = (*data.get(6)?, 40, false);
    for _ in 0..8 {
        match next {
            // A later fragment could overlap the transport header.
            0 | 43 | 44 | 60 if first => return None,
            0 | 43 | 60 => {
                if next == 43 && *data.get(at + 3)? != 0 {
                    return None;
                }
                next = *data.get(at)?;
                at += (usize::from(*data.get(at + 1)?) + 1) * 8;
            }
            44 => {
                let field = u16::from_be_bytes([*data.get(at + 2)?, *data.get(at + 3)?]);
                let offset = usize::from(field & 0xfff8);
                next = *data.get(at)?;
                data.get(at + 4..at + 8)?;
                at += 8;
                if offset != 0 {
                    return (offset >= MIN_FRAGMENT_OFFSET).then_some((next, at, false, true));
                }
                first = field & 1 != 0;
            }
            50 | 51 | 135 | 139 | 140 => return None,
            _ => return (at <= data.len()).then_some((next, at, first, false)),
        }
    }
    None
}

pub(crate) fn ipv6_next(data: &[u8]) -> Option<(u8, usize)> {
    let next = *data.get(6)?;
    if matches!(next, 0 | 43 | 44 | 60) {
        let (proto, at, _, later) = ipv6_chain(data)?;
        (!later).then_some((proto, at))
    } else {
        Some((next, 40))
    }
}

#[cold]
fn source_routed(mut options: &[u8]) -> bool {
    while let Some(&kind) = options.first() {
        match kind {
            0 => return false,
            1 => options = &options[1..],
            131 | 137 => return true,
            _ => match options.get(1).map(|&len| usize::from(len)) {
                Some(len) if (2..=options.len()).contains(&len) => options = &options[len..],
                _ => return true,
            },
        }
    }
    false
}

#[cold]
fn ipv6_fragmented(data: &[u8]) -> Option<()> {
    let (mut next, mut at) = (*data.get(6)?, 40);
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                next = *data.get(at)?;
                at += (usize::from(*data.get(at + 1)?) + 1) * 8;
            }
            44 => {
                let header = data.get(at..at + 8)?;
                if u16::from_be_bytes([header[2], header[3]]) & 0xfff9 != 0 {
                    return Some(());
                }
                next = header[0];
                at += 8;
            }
            _ => break,
        }
    }
    None
}

// TCP the ACL must see: a SYN without ACK, or a segment with none of SYN, RST and ACK (FIN, NULL
// or Xmas probes), which no open connection sends.
#[inline]
fn opens(flags: u8) -> bool {
    flags & 0x12 == 0x02 || flags & 0x16 == 0
}

// Ports or echo id, whether a reply is due, and a TCP initial SYN. A first fragment's UDP
// length covers what is still to come.
fn transport(proto: u8, payload: &[u8], first: bool) -> Option<(u16, u16, Option<bool>, bool)> {
    let word = |at| u16::from_be_bytes([payload[at], payload[at + 1]]);
    match proto {
        6 if payload.len() >= 20
            && usize::from(payload[12] >> 4) * 4 >= 20
            && usize::from(payload[12] >> 4) * 4 <= payload.len() =>
        {
            Some((word(0), word(2), None, opens(payload[13])))
        }
        17 if payload.len() >= 8 && {
            let length = usize::from(word(4));
            length == payload.len() || (first && length > payload.len())
        } =>
        {
            Some((word(0), word(2), None, false))
        }
        // SCTP
        132 if payload.len() >= 12 => Some((word(0), word(2), None, false)),
        1 | 58 if payload.len() >= 8 => {
            let is_request = (proto == 1 && payload[0] == 8) || (proto == 58 && payload[0] == 128);
            let is_reply = (proto == 1 && payload[0] == 0) || (proto == 58 && payload[0] == 129);
            let id = word(4);
            Some((
                id,
                id,
                (is_request || is_reply).then_some(is_request),
                false,
            ))
        }
        6 | 17 | 132 | 1 | 58 => None,
        _ => Some((0, 0, None, false)),
    }
}

impl Packet {
    #[inline]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let mut packet = None;
        Self::parse_into(data, &mut packet)?;
        packet
    }

    pub fn parse_into(data: &[u8], packet: &mut Option<Self>) -> Option<()> {
        *packet = None;
        let version = *data.first()? >> 4;
        let (src, dst, proto, offset, end, first, later) = match version {
            4 => {
                if data.len() < 20 {
                    return None;
                }
                let header = usize::from(data[0] & 15) * 4;
                let end = usize::from(u16::from_be_bytes([data[2], data[3]]));
                let flags = u16::from_be_bytes([data[6], data[7]]);
                let fragment = usize::from(flags & 0x1fff) * 8;
                if header < 20
                    || header > end
                    || end != data.len()
                    || flags & 0x8000 != 0
                    || (fragment != 0 && fragment < MIN_FRAGMENT_OFFSET)
                    || (header > 20 && source_routed(data.get(20..header)?))
                {
                    return None;
                }
                (
                    IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15])),
                    IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19])),
                    data[9],
                    header,
                    end,
                    fragment == 0 && flags & 0x2000 != 0,
                    fragment != 0,
                )
            }
            6 => {
                if data.len() < 40 {
                    return None;
                }
                let end = 40 + usize::from(u16::from_be_bytes([data[4], data[5]]));
                if end != data.len() {
                    return None;
                }
                let src = Ipv6Addr::from(<[u8; 16]>::try_from(&data[8..24]).ok()?);
                let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&data[24..40]).ok()?);
                let (proto, offset, first, later) =
                    if matches!(data[6], 0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140) {
                        ipv6_chain(data)?
                    } else {
                        (data[6], 40, false, false)
                    };
                (
                    IpAddr::V6(src),
                    IpAddr::V6(dst),
                    proto,
                    offset,
                    end,
                    first,
                    later,
                )
            }
            _ => return None,
        };
        let (proto, (src_port, dst_port, echo, tcp_initial_syn)) = if later {
            (LATER_FRAGMENT, (0, 0, None, false))
        } else if proto == LATER_FRAGMENT {
            return None;
        } else {
            (proto, transport(proto, data.get(offset..end)?, first)?)
        };
        *packet = Some(Self {
            src,
            dst,
            proto,
            src_port,
            dst_port,
            echo,
            tcp_initial_syn,
        });
        Some(())
    }

    #[inline]
    pub fn is_fragment(data: &[u8]) -> bool {
        match data.first().map(|b| b >> 4) {
            Some(4) => data
                .get(6..8)
                .is_some_and(|f| u16::from_be_bytes([f[0], f[1]]) & 0x3fff != 0),
            Some(6) if matches!(data.get(6), Some(0 | 43 | 44 | 60)) => {
                ipv6_fragmented(data).is_some()
            }
            _ => false,
        }
    }

    #[inline]
    pub fn may_be_error(&self) -> bool {
        matches!(self.proto, 1 | 58) && self.echo.is_none()
    }

    #[cold]
    pub fn error_flow(data: &[u8]) -> Option<Self> {
        let v6 = *data.first()? >> 4 == 6;
        let (outer, icmp) = if v6 {
            ipv6_next(data)?
        } else {
            (1, usize::from(data.first()? & 15) * 4)
        };
        let kind = *data.get(icmp)?;
        if !(if v6 {
            outer == 58 && (1..=4).contains(&kind)
        } else {
            matches!(kind, 3 | 11 | 12)
        }) {
            return None;
        }
        let inner = data.get(icmp + 8..)?;
        if *inner.first()? >> 4 != if v6 { 6 } else { 4 } {
            return None;
        }
        let (src, dst, proto, offset) = if v6 {
            let (proto, offset) = ipv6_next(inner)?;
            (
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(inner.get(8..24)?).ok()?,
                )),
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(inner.get(24..40)?).ok()?,
                )),
                proto,
                offset,
            )
        } else {
            let flags = u16::from_be_bytes([*inner.get(6)?, *inner.get(7)?]);
            let header = usize::from(inner[0] & 15) * 4;
            if flags & 0x1fff != 0 || header < 20 {
                return None;
            }
            (
                IpAddr::V4(<[u8; 4]>::try_from(inner.get(12..16)?).ok()?.into()),
                IpAddr::V4(<[u8; 4]>::try_from(inner.get(16..20)?).ok()?.into()),
                *inner.get(9)?,
                header,
            )
        };
        let word = |at: usize| -> Option<u16> {
            Some(u16::from_be_bytes([
                *inner.get(offset + at)?,
                *inner.get(offset + at + 1)?,
            ]))
        };
        let (src_port, dst_port, echo) = match proto {
            6 | 17 | 132 => (word(0)?, word(2)?, None),
            1 | 58 => {
                let request = if proto == 1 { 8 } else { 128 };
                if *inner.get(offset)? != request {
                    return None;
                }
                (word(4)?, word(4)?, Some(true))
            }
            _ => return None,
        };
        let sent = Self {
            src,
            dst,
            proto,
            src_port,
            dst_port,
            echo,
            tcp_initial_syn: false,
        };
        Some(sent.reverse())
    }

    pub fn reverse(self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            proto: self.proto,
            src_port: self.dst_port,
            dst_port: self.src_port,
            echo: self.echo.map(|request| !request),
            tcp_initial_syn: self.tcp_initial_syn,
        }
    }

    /// TCP of an open connection. As in tailscaled, it needs no tracked flow: nothing opens without
    /// a SYN, and an idle connection outlives any table.
    #[inline]
    pub fn tcp_established(&self) -> bool {
        self.proto == 6 && !self.tcp_initial_syn
    }

    fn trackable(&self) -> bool {
        matches!(self.proto, 6 | 17 | 132) || self.echo == Some(true)
    }
}

impl FlowKey {
    // Fixed-width, unambiguous encoding: family tags tell IPv4 from mapped IPv4, one hasher write.
    fn flow_hash_bytes(&self) -> [u8; 40] {
        fn address(out: &mut [u8], ip: &IpAddr) {
            match ip {
                IpAddr::V4(ip) => out[1..5].copy_from_slice(&ip.octets()),
                IpAddr::V6(ip) => {
                    out[0] = 1;
                    out[1..17].copy_from_slice(&ip.octets());
                }
            }
        }
        let mut bytes = [0_u8; 40];
        address(&mut bytes[..17], &self.src);
        address(&mut bytes[17..34], &self.dst);
        bytes[34] = self.proto;
        bytes[35..37].copy_from_slice(&self.src_port.to_be_bytes());
        bytes[37..39].copy_from_slice(&self.dst_port.to_be_bytes());
        bytes[39] = match self.echo {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        };
        bytes
    }
}

// Small tables use a deque, larger ones slot chains. An operation recycles its slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
struct SlotId(NonZeroU16);

impl SlotId {
    fn new(index: usize) -> Self {
        assert!(index < MAX_FLOWS, "flow slot exceeds capacity");
        Self(u16::try_from(index).map_or(NonZeroU16::MAX, |i| NonZeroU16::MIN.saturating_add(i)))
    }

    fn index(self) -> usize {
        usize::from(self.0.get() - 1)
    }
}

const _: () = assert!(std::mem::size_of::<SlotId>() == 2);
const _: () = assert!(std::mem::size_of::<Option<SlotId>>() == 2);

pub struct Flows {
    storage: FlowStorage,
    preallocated: bool,
    lifetime: Duration,
}

impl Default for Flows {
    fn default() -> Self {
        Self {
            storage: FlowStorage::default(),
            preallocated: false,
            lifetime: FLOW_LIFETIME,
        }
    }
}

enum FlowStorage {
    Small(VecDeque<(FlowKey, Instant)>),
    Indexed(IndexedFlows),
}

impl Default for FlowStorage {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

struct IndexedFlows {
    buckets: Vec<Option<SlotId>>,
    hash: RandomState,
    entries: Vec<FlowEntry>,
    free: Vec<SlotId>,
    len: usize,
    oldest: Option<SlotId>,
    newest: Option<SlotId>,
}

struct FlowEntry {
    packet: FlowKey,
    timestamp: Instant,
    previous: Option<SlotId>,
    next: Option<SlotId>,
    bucket_next: Option<SlotId>,
}

impl Flows {
    pub fn preallocated() -> Self {
        let mut indexed = IndexedFlows::new();
        indexed.buckets = vec![None; MAX_FLOWS];
        indexed.entries = Vec::with_capacity(MAX_FLOWS);
        indexed.free = Vec::with_capacity(MAX_FLOWS);
        Self {
            storage: FlowStorage::Indexed(indexed),
            preallocated: true,
            lifetime: FLOW_LIFETIME,
        }
    }

    #[must_use]
    pub fn lasting(self, lifetime: Duration) -> Self {
        Self { lifetime, ..self }
    }

    pub fn clear(&mut self) {
        if let FlowStorage::Indexed(indexed) = &mut self.storage {
            indexed.buckets.fill(None);
            indexed.entries.clear();
            indexed.free.clear();
            indexed.len = 0;
            indexed.oldest = None;
            indexed.newest = None;
        } else if let FlowStorage::Small(small) = &mut self.storage {
            small.clear();
        }
    }

    pub fn record(&mut self, packet: &Packet, now: Instant) {
        if !packet.trackable() {
            return;
        }
        self.expire(now);
        let expected = FlowKey::from(packet.reverse());
        if let FlowStorage::Small(small) = &mut self.storage {
            if let Some((_, timestamp)) = small
                .back_mut()
                .filter(|(existing, _)| *existing == expected)
            {
                *timestamp = now;
                return;
            }
            if let Some(position) = small.iter().position(|(existing, _)| *existing == expected) {
                small.remove(position);
            }
            if small.len() < SMALL_FLOWS {
                small.push_back((expected, now));
                return;
            }
            let mut indexed = IndexedFlows::new();
            for (packet, timestamp) in std::mem::take(small) {
                indexed.insert(packet, timestamp);
            }
            self.storage = FlowStorage::Indexed(indexed);
        }
        if let FlowStorage::Indexed(indexed) = &mut self.storage {
            if let Some(slot) = indexed.find(&expected) {
                indexed.refresh(slot, now);
                return;
            }
            if indexed.len == MAX_FLOWS {
                let Some(oldest) = indexed.oldest else {
                    return;
                };
                indexed.remove(oldest);
            }
            indexed.insert(expected, now);
        }
    }

    pub fn contains(&mut self, packet: Packet, now: Instant) -> bool {
        self.expire(now);
        if packet.tcp_initial_syn {
            return false;
        }
        let packet = FlowKey::from(packet);
        match &mut self.storage {
            FlowStorage::Small(small) => {
                if let Some((_, timestamp)) =
                    small.back_mut().filter(|(existing, _)| *existing == packet)
                {
                    *timestamp = now;
                    return true;
                }
                if let Some(position) = small.iter().position(|(existing, _)| *existing == packet) {
                    small.remove(position);
                    small.push_back((packet, now));
                    return true;
                }
                false
            }
            FlowStorage::Indexed(indexed) => {
                if let Some(slot) = indexed.find(&packet) {
                    indexed.refresh(slot, now);
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn expire(&mut self, now: Instant) {
        match &mut self.storage {
            FlowStorage::Small(small) => {
                while small.front().is_some_and(|(_, timestamp)| {
                    now.saturating_duration_since(*timestamp) > self.lifetime
                }) {
                    small.pop_front();
                }
            }
            FlowStorage::Indexed(indexed) => {
                indexed.expire(now, self.lifetime);
                if indexed.len == 0 && !self.preallocated {
                    self.storage = FlowStorage::default();
                }
            }
        }
    }
}

impl IndexedFlows {
    fn new() -> Self {
        Self {
            buckets: vec![None; 64],
            hash: RandomState::new(),
            entries: Vec::new(),
            free: Vec::new(),
            len: 0,
            oldest: None,
            newest: None,
        }
    }

    #[allow(clippy::cast_possible_truncation)] // Only low bits are used on 32-bit targets.
    fn bucket(&self, packet: &FlowKey) -> usize {
        // Keep the random key per table: attackers can control flow fields.
        (self.hash.hash_one(packet.flow_hash_bytes()) as usize) & (self.buckets.len() - 1)
    }

    fn find(&self, packet: &FlowKey) -> Option<SlotId> {
        if let Some(slot) = self.newest
            && self.entries[slot.index()].packet == *packet
        {
            return Some(slot);
        }
        let mut current = self.buckets[self.bucket(packet)];
        while let Some(slot) = current {
            let entry = &self.entries[slot.index()];
            if entry.packet == *packet {
                return Some(slot);
            }
            current = entry.bucket_next;
        }
        None
    }

    fn insert(&mut self, packet: FlowKey, now: Instant) {
        if self.len == self.buckets.len() {
            self.rehash();
        }
        let bucket = self.bucket(&packet);
        let entry = FlowEntry {
            packet,
            timestamp: now,
            previous: None,
            next: None,
            bucket_next: self.buckets[bucket],
        };
        let slot = if let Some(slot) = self.free.pop() {
            self.entries[slot.index()] = entry;
            slot
        } else {
            let slot = SlotId::new(self.entries.len());
            self.entries.push(entry);
            slot
        };
        self.buckets[bucket] = Some(slot);
        self.len += 1;
        self.append(slot);
    }

    fn rehash(&mut self) {
        self.buckets = vec![None; self.buckets.len() * 2];
        let mut current = self.oldest;
        while let Some(slot) = current {
            let bucket = self.bucket(&self.entries[slot.index()].packet);
            self.entries[slot.index()].bucket_next = self.buckets[bucket];
            self.buckets[bucket] = Some(slot);
            current = self.entries[slot.index()].next;
        }
    }

    fn detach(&mut self, slot: SlotId) {
        let entry = &self.entries[slot.index()];
        let previous = entry.previous;
        let next = entry.next;
        if let Some(previous) = previous {
            self.entries[previous.index()].next = next;
        } else {
            self.oldest = next;
        }
        if let Some(next) = next {
            self.entries[next.index()].previous = previous;
        } else {
            self.newest = previous;
        }
    }

    fn append(&mut self, slot: SlotId) {
        self.entries[slot.index()].previous = self.newest;
        self.entries[slot.index()].next = None;
        if let Some(newest) = self.newest {
            self.entries[newest.index()].next = Some(slot);
        } else {
            self.oldest = Some(slot);
        }
        self.newest = Some(slot);
    }

    fn refresh(&mut self, slot: SlotId, now: Instant) {
        if self.newest != Some(slot) {
            self.detach(slot);
            self.append(slot);
        }
        self.entries[slot.index()].timestamp = now;
    }

    fn remove(&mut self, slot: SlotId) {
        self.detach(slot);
        let bucket = self.bucket(&self.entries[slot.index()].packet);
        let mut current = self.buckets[bucket];
        let mut previous: Option<SlotId> = None;
        while let Some(candidate) = current {
            if candidate == slot {
                break;
            }
            previous = current;
            current = self.entries[candidate.index()].bucket_next;
        }
        assert_eq!(current, Some(slot), "live flow must belong to its bucket");
        let next = self.entries[slot.index()].bucket_next;
        if let Some(previous) = previous {
            self.entries[previous.index()].bucket_next = next;
        } else {
            self.buckets[bucket] = next;
        }
        self.len -= 1;
        self.free.push(slot);
    }

    fn expire(&mut self, now: Instant, lifetime: Duration) {
        while let Some(slot) = self.oldest {
            if now.saturating_duration_since(self.entries[slot.index()].timestamp) <= lifetime {
                break;
            }
            self.remove(slot);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preallocated_churn_retains_all_storage() -> Result<(), Box<dyn std::error::Error>> {
        let (_, bytes) = crate::tun::offload::tests::fixture(false, false, 100);
        let packet = Packet::parse(&bytes).ok_or("fixture")?;
        let mut flows = Flows::preallocated();
        let now = Instant::now();
        ermine_core::profile_memory::count_allocations(true);
        for port in 0..20000 {
            flows.record(
                &Packet {
                    src_port: port,
                    ..packet
                },
                now,
            );
        }
        flows.expire(now + Duration::from_secs(121));
        flows.clear();
        for port in 0..5000 {
            flows.record(
                &Packet {
                    src_port: port,
                    ..packet
                },
                now,
            );
        }
        let allocations = ermine_core::profile_memory::count_allocations(false);
        assert_eq!(allocations, 0);
        Ok(())
    }
    #[test]
    fn parsing_into_reused_storage_clears_rejected_metadata()
    -> Result<(), Box<dyn std::error::Error>> {
        let bytes = udp();
        let mut packet = Packet::parse(&bytes);
        assert!(packet.is_some());
        assert!(Packet::parse_into(&bytes[..bytes.len() - 1], &mut packet).is_none());
        assert!(packet.is_none());
        Packet::parse_into(&bytes, &mut packet).ok_or("valid packet")?;
        assert_eq!(packet, Packet::parse(&bytes));
        assert!(Packet::parse_into(&[], &mut packet).is_none());
        assert!(packet.is_none());
        Ok(())
    }
    fn indexed(flows: &Flows) -> &IndexedFlows {
        match &flows.storage {
            FlowStorage::Indexed(indexed) => indexed,
            FlowStorage::Small(_) => panic!("expected indexed flows"),
        }
    }

    #[test]
    fn probes_without_ack_or_rst_need_the_acl() {
        for flags in [0x02, 0x01, 0x00, 0x29, 0x03] {
            assert!(opens(flags), "{flags:#x}");
        }
        for flags in [0x12, 0x10, 0x18, 0x11, 0x04, 0x14] {
            assert!(!opens(flags), "{flags:#x}");
        }
    }

    #[test]
    fn lasting_flows_outlive_the_default() -> Result<(), Box<dyn std::error::Error>> {
        let outgoing = Packet::parse(&udp()).ok_or("invalid UDP fixture")?;
        let now = Instant::now();
        let lifetime = FLOW_LIFETIME * 10;
        for mut flows in [Flows::default(), Flows::preallocated()] {
            flows = flows.lasting(lifetime);
            flows.record(&outgoing, now);
            assert!(!flows.contains(outgoing, now));
            assert!(flows.contains(outgoing.reverse(), now + FLOW_LIFETIME * 5));
            let later = now + FLOW_LIFETIME * 5 + lifetime + Duration::from_secs(1);
            assert!(!flows.contains(outgoing.reverse(), later));
        }
        Ok(())
    }

    fn udp() -> Vec<u8> {
        vec![
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2, 0x12, 0x34, 0,
            53, 0, 8, 0, 0,
        ]
    }

    #[test]
    fn lengths_must_match_the_headers() {
        let mut bytes = udp();
        for end in 0..bytes.len() {
            assert!(Packet::parse(&bytes[..end]).is_none(), "cut at {end}");
        }
        for ihl in (0..=15).filter(|ihl| *ihl != 5) {
            bytes[0] = 0x40 | ihl;
            assert!(Packet::parse(&bytes).is_none(), "IHL {ihl}");
        }
        bytes[0] = 0x45;
        for length in [0, 7, 9, u16::MAX] {
            bytes[24..26].copy_from_slice(&length.to_be_bytes());
            assert!(Packet::parse(&bytes).is_none(), "UDP length {length}");
        }
        let ipv6 = v6_with(&[17, 0, 80, 0, 81, 0, 8, 0, 0]);
        assert!(Packet::parse(&ipv6).is_some());
        for end in 0..ipv6.len() {
            assert!(Packet::parse(&ipv6[..end]).is_none(), "IPv6 cut at {end}");
        }
        let mut tcp = udp();
        tcp.resize(40, 0);
        tcp[3] = 40;
        tcp[9] = 6;
        for (offset, valid) in [(0, false), (4, false), (5, true), (6, false), (15, false)] {
            tcp[32] = offset << 4;
            assert_eq!(Packet::parse(&tcp).is_some(), valid, "data offset {offset}");
        }
    }

    #[test]
    fn an_echo_request_opens_a_flow_and_an_icmp_error_does_not()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut icmp = udp();
        icmp[9] = 1;
        icmp[20..28].copy_from_slice(&[8, 0, 0, 0, 0x12, 0x34, 0, 0]);
        let now = Instant::now();
        for (kind, echo) in [(8, Some(true)), (3, None)] {
            icmp[20] = kind;
            let packet = Packet::parse(&icmp).ok_or("invalid ICMP fixture")?;
            assert_eq!(packet.echo, echo);
            let mut flows = Flows::default();
            flows.record(&packet, now);
            assert_eq!(flows.contains(packet.reverse(), now), echo.is_some());
        }
        Ok(())
    }

    #[test]
    fn flow_hash_encoding_distinguishes_fields_and_address_families()
    -> Result<(), Box<dyn std::error::Error>> {
        let packet = Packet::parse(&udp()).ok_or("invalid UDP fixture")?;
        let variants = [
            packet,
            Packet {
                src: "::".parse()?,
                ..packet
            },
            Packet {
                dst: "::".parse()?,
                ..packet
            },
            Packet {
                src: "::ffff:100.64.0.1".parse()?,
                ..packet
            },
            Packet {
                dst: "::ffff:100.64.0.2".parse()?,
                ..packet
            },
            Packet {
                src: "0.0.0.0".parse()?,
                ..packet
            },
            Packet {
                dst: "0.0.0.0".parse()?,
                ..packet
            },
            Packet {
                proto: packet.proto ^ 1,
                ..packet
            },
            Packet {
                src_port: packet.src_port ^ 1,
                ..packet
            },
            Packet {
                dst_port: packet.dst_port ^ 1,
                ..packet
            },
            Packet {
                echo: Some(false),
                ..packet
            },
            Packet {
                echo: Some(true),
                ..packet
            },
        ];
        let encodings: std::collections::HashSet<_> = variants
            .into_iter()
            .map(|packet| FlowKey::from(packet).flow_hash_bytes())
            .collect();
        assert_eq!(encodings.len(), variants.len());
        Ok(())
    }

    #[test]
    fn tcp_syn_classification_uses_validated_header_for_ipv4_and_ipv6()
    -> Result<(), Box<dyn std::error::Error>> {
        for ipv6 in [false, true] {
            let offset = if ipv6 { 40 } else { 20 };
            let mut bytes = vec![0_u8; offset + 20];
            if ipv6 {
                bytes[0] = 0x60;
                bytes[5] = 20;
                bytes[6] = 6;
            } else {
                bytes[0] = 0x45;
                bytes[3] = 40;
                bytes[9] = 6;
            }
            bytes[offset + 12] = 0x50;
            for (flags, initial) in [(0x02, true), (0x12, false), (0x10, false), (0x03, true)] {
                bytes[offset + 13] = flags;
                assert_eq!(
                    Packet::parse(&bytes)
                        .ok_or("invalid TCP fixture")?
                        .tcp_initial_syn,
                    initial
                );
            }
            bytes[offset + 12] = 0x40;
            assert!(Packet::parse(&bytes).is_none());
        }
        Ok(())
    }

    #[test]
    fn fresh_tcp_syn_never_matches_or_refreshes_reply_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let udp = Packet::parse(&udp()).ok_or("invalid UDP fixture")?;
        let outgoing = Packet {
            proto: 6,
            tcp_initial_syn: true,
            ..udp
        };
        let reply = Packet {
            tcp_initial_syn: false,
            ..outgoing.reverse()
        };
        let incoming_syn = Packet {
            tcp_initial_syn: true,
            ..reply
        };
        let now = Instant::now();
        for indexed in [false, true] {
            let mut flows = Flows::default();
            flows.record(&outgoing, now);
            if indexed {
                for port in 1..=u16::try_from(SMALL_FLOWS)? {
                    flows.record(
                        &Packet {
                            src_port: port,
                            ..outgoing
                        },
                        now,
                    );
                }
                assert!(matches!(flows.storage, FlowStorage::Indexed(_)));
            }
            assert!(!flows.contains(incoming_syn, now + Duration::from_secs(100)));
            assert!(!flows.contains(reply, now + FLOW_LIFETIME + Duration::from_secs(1)));
            flows.record(&outgoing, now + Duration::from_secs(200));
            assert!(flows.contains(reply, now + Duration::from_secs(201)));
            assert!(flows.contains(reply, now + Duration::from_secs(202)));
        }
        Ok(())
    }

    #[test]
    fn flow_capacity_evicts_oldest() -> Result<(), Box<dyn std::error::Error>> {
        let base = Packet::parse(&udp()).ok_or("invalid UDP fixture")?;
        let now = Instant::now();
        let mut flows = Flows::default();
        for port in 0..=u16::try_from(MAX_FLOWS)? {
            flows.record(
                &Packet {
                    src_port: port,
                    ..base
                },
                now,
            );
        }
        assert_eq!(indexed(&flows).len, MAX_FLOWS);
        assert!(
            !flows.contains(
                Packet {
                    src_port: 0,
                    ..base
                }
                .reverse(),
                now
            )
        );
        assert!(
            flows.contains(
                Packet {
                    src_port: u16::try_from(MAX_FLOWS)?,
                    ..base
                }
                .reverse(),
                now
            )
        );
        Ok(())
    }

    #[test]
    fn active_reply_refreshes_expiry_and_eviction_order() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = Packet::parse(&udp()).ok_or("invalid UDP fixture")?;
        let now = Instant::now();
        let mut flows = Flows::default();
        flows.record(&base, now);
        for step in 1..=4 {
            assert!(flows.contains(base.reverse(), now + Duration::from_secs(step * 100)));
        }
        assert!(!flows.contains(base.reverse(), now + Duration::from_secs(521)));

        let base = Packet {
            src_port: 0,
            ..base
        };
        for port in 0..u16::try_from(MAX_FLOWS)? {
            flows.record(
                &Packet {
                    src_port: port,
                    ..base
                },
                now,
            );
        }
        assert!(flows.contains(base.reverse(), now));
        flows.record(
            &Packet {
                src_port: u16::try_from(MAX_FLOWS)?,
                ..base
            },
            now,
        );
        assert!(flows.contains(base.reverse(), now));
        assert!(
            !flows.contains(
                Packet {
                    src_port: 1,
                    ..base
                }
                .reverse(),
                now
            )
        );
        for _ in 0..(MAX_FLOWS * 2) {
            flows.record(&base, now);
        }
        assert_eq!(indexed(&flows).len, MAX_FLOWS);
        assert_eq!(indexed(&flows).entries.len(), MAX_FLOWS);
        Ok(())
    }

    #[test]
    fn promotion_preserves_flows_and_indexed_expiry() -> Result<(), Box<dyn std::error::Error>> {
        let base = Packet::parse(&udp()).ok_or("invalid UDP fixture")?;
        let now = Instant::now();
        let mut flows = Flows::default();
        for port in 0..=u16::try_from(SMALL_FLOWS)? {
            flows.record(
                &Packet {
                    src_port: port,
                    ..base
                },
                now,
            );
        }
        assert_eq!(indexed(&flows).len, SMALL_FLOWS + 1);
        let first = Packet {
            src_port: 0,
            ..base
        }
        .reverse();
        let second = Packet {
            src_port: 1,
            ..base
        }
        .reverse();
        assert!(flows.contains(first, now + Duration::from_secs(100)));
        assert!(!flows.contains(second, now + Duration::from_secs(121)));
        assert!(flows.contains(first, now + Duration::from_secs(200)));
        assert!(!flows.contains(first, now + Duration::from_secs(321)));
        assert!(
            matches!(&flows.storage, FlowStorage::Small(small) if small.is_empty() && small.capacity() == 0)
        );
        flows.record(&base, now + Duration::from_secs(322));
        assert!(flows.contains(base.reverse(), now + Duration::from_secs(322)));
        assert!(matches!(&flows.storage, FlowStorage::Small(small) if small.len() == 1));
        Ok(())
    }

    #[test]
    fn small_indexed_transition_preserves_order_and_expiry_boundary()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = Packet::parse(&udp()).ok_or("invalid UDP fixture")?;
        let now = Instant::now();
        let mut flows = Flows::default();
        for port in 0..u16::try_from(SMALL_FLOWS)? {
            flows.record(
                &Packet {
                    src_port: port,
                    ..base
                },
                now,
            );
        }
        assert!(matches!(&flows.storage, FlowStorage::Small(small) if small.len() == SMALL_FLOWS));
        let first = Packet {
            src_port: 0,
            ..base
        };
        flows.record(&first, now + Duration::from_secs(1));
        assert!(matches!(&flows.storage, FlowStorage::Small(small) if small.len() == SMALL_FLOWS));
        flows.record(
            &Packet {
                src_port: u16::try_from(SMALL_FLOWS)?,
                ..base
            },
            now + Duration::from_secs(1),
        );
        let table = indexed(&flows);
        assert_eq!(table.len, SMALL_FLOWS + 1);
        assert_eq!(
            table.entries[table.oldest.ok_or("missing oldest flow")?.index()].packet,
            Packet {
                src_port: 1,
                ..base
            }
            .reverse()
            .into()
        );
        flows.expire(now + FLOW_LIFETIME);
        assert_eq!(indexed(&flows).len, SMALL_FLOWS + 1);
        flows.expire(now + FLOW_LIFETIME + Duration::from_secs(1));
        assert_eq!(indexed(&flows).len, 2);
        flows.expire(now + FLOW_LIFETIME + Duration::from_secs(2));
        assert!(
            matches!(&flows.storage, FlowStorage::Small(small) if small.is_empty() && small.capacity() == 0)
        );
        for port in 0..=u16::try_from(SMALL_FLOWS)? {
            flows.record(
                &Packet {
                    src_port: port,
                    ..base
                },
                now + Duration::from_secs(123),
            );
        }
        assert_eq!(indexed(&flows).len, SMALL_FLOWS + 1);
        Ok(())
    }

    #[test]
    fn slot_id_has_compact_niche_and_checks_capacity() {
        assert_eq!(std::mem::size_of::<SlotId>(), 2);
        assert_eq!(std::mem::size_of::<Option<SlotId>>(), 2);
        assert_eq!(SlotId::new(0).index(), 0);
        assert_eq!(SlotId::new(MAX_FLOWS - 1).index(), MAX_FLOWS - 1);
        assert!(std::panic::catch_unwind(|| SlotId::new(MAX_FLOWS)).is_err());
    }

    #[test]
    fn colliding_slots_survive_expiry_and_reuse() -> Result<(), Box<dyn std::error::Error>> {
        let base = Packet::parse(&udp()).ok_or("invalid UDP fixture")?;
        let now = Instant::now();
        let mut flows = Flows::default();
        for port in 0..=u16::try_from(SMALL_FLOWS)? {
            flows.record(
                &Packet {
                    src_port: port,
                    ..base
                },
                now,
            );
        }
        let target = indexed(&flows).bucket(
            &Packet {
                src_port: 0,
                ..base
            }
            .reverse()
            .into(),
        );
        let collisions: Vec<Packet> = (100..u16::MAX)
            .map(|port| Packet {
                src_port: port,
                ..base
            })
            .filter(|packet| indexed(&flows).bucket(&packet.reverse().into()) == target)
            .take(6)
            .collect();
        assert_eq!(collisions.len(), 6);
        for &packet in &collisions[..3] {
            flows.record(&packet, now);
        }
        for &packet in &collisions[3..] {
            flows.record(&packet, now + Duration::from_secs(100));
        }
        for &packet in &collisions[..3] {
            assert!(flows.contains(packet.reverse(), now + Duration::from_secs(110)));
        }
        let later = now + Duration::from_secs(221);
        for &packet in &collisions[3..] {
            assert!(!flows.contains(packet.reverse(), later));
        }
        for &packet in &collisions[..3] {
            assert!(flows.contains(packet.reverse(), later));
        }
        for port in 40_000..40_100 {
            flows.record(
                &Packet {
                    src_port: port,
                    ..base
                },
                later,
            );
        }
        for &packet in &collisions[..3] {
            assert!(flows.contains(packet.reverse(), later));
        }
        Ok(())
    }

    #[test]
    fn mixed_operations_match_lru_reference() -> Result<(), Box<dyn std::error::Error>> {
        use std::collections::{BTreeMap, HashMap};
        let base = Packet::parse(&udp()).ok_or("invalid UDP fixture")?;
        let mut flows = Flows::default();
        // Source ports by the step of their last use, and back.
        let (mut order, mut used) = (BTreeMap::<u32, (u16, Instant)>::new(), HashMap::new());
        let (mut expired, mut evicted) = (0, 0);
        let start = Instant::now();
        let mut random = 7_u32;
        for step in 0..25_000_u32 {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let packet = Packet {
                src_port: u16::try_from((random >> 4) % 5000)?,
                ..base
            };
            let now = start + Duration::from_secs(u64::from(step / 100));
            while let Some(entry) = order.first_entry()
                && now.duration_since(entry.get().1) > FLOW_LIFETIME
            {
                used.remove(&entry.remove().0);
                expired += 1;
            }
            let port = packet.src_port;
            let found = used.get(&port).map(|at| order.remove(at)).is_some();
            if random & 1 == 0 {
                if order.len() == MAX_FLOWS
                    && let Some((_, (oldest, _))) = order.pop_first()
                {
                    used.remove(&oldest);
                    evicted += 1;
                }
                flows.record(&packet, now);
            } else {
                assert_eq!(flows.contains(packet.reverse(), now), found, "step {step}");
                if !found {
                    continue;
                }
            }
            order.insert(step, (port, now));
            used.insert(port, step);
        }
        assert!(expired > 0 && evicted > 0, "{expired}, {evicted}");
        Ok(())
    }

    #[test]
    fn source_routes_are_refused() {
        let mut bytes = vec![0_u8; 32];
        bytes[0] = 0x46;
        bytes[3] = 32;
        bytes[9] = 17;
        bytes[29] = 8;
        bytes[20] = 1;
        assert!(Packet::parse(&bytes).is_some());
        for kind in [131, 137] {
            bytes[20..24].copy_from_slice(&[kind, 3, 4, 0]);
            assert!(Packet::parse(&bytes).is_none());
        }
        let mut chain = vec![43, 17, 0, 0, 0, 0, 0, 0, 0];
        chain.extend_from_slice(&[0, 80, 0, 81, 0, 8, 0, 0]);
        assert_eq!(
            Packet::parse(&v6_with(&chain)).map(|p| p.dst_port),
            Some(81)
        );
        chain[4] = 1;
        assert!(Packet::parse(&v6_with(&chain)).is_none());
    }

    #[test]
    fn fragments_are_told_from_whole_packets() {
        let mut bytes = vec![0_u8; 28];
        bytes[0] = 0x45;
        assert!(!Packet::is_fragment(&bytes));
        bytes[6] = 0x20;
        assert!(Packet::is_fragment(&bytes));
        bytes[6] = 0;
        bytes[7] = 10;
        assert!(Packet::is_fragment(&bytes));
        let mut chain = vec![44, 17, 0, 0, 1, 0, 0, 0, 9];
        chain.extend_from_slice(&[0, 80, 0, 81, 0, 8, 0, 0]);
        assert!(Packet::is_fragment(&v6_with(&chain)));
        chain[4] = 0;
        assert!(!Packet::is_fragment(&v6_with(&chain)));
        chain[3] = 0;
        chain[4] = 80;
        assert!(Packet::is_fragment(&v6_with(&chain)));
        assert!(!Packet::is_fragment(&[]));
        let mut hidden = vec![44, 44, 0, 0, 0, 0, 0, 0, 0, 17, 0, 0, 1, 0, 0, 0, 9];
        hidden.extend_from_slice(&[0, 80, 0, 81, 0, 8, 0, 0]);
        assert!(Packet::is_fragment(&v6_with(&hidden)));
        assert_eq!(ipv6_chain(&v6_with(&[44, 17, 0, 0, 80])[..44]), None);
    }

    #[test]
    fn icmpv6_errors_read_past_extension_headers() {
        let plain = v6_with(&[17, 0, 80, 0, 81, 0, 8, 0, 0]);
        let mut with = vec![60, 17, 0, 0, 0, 0, 0, 0, 0];
        with.extend_from_slice(&[0, 80, 0, 81, 0, 8, 0, 0]);
        let options = v6_with(&with);
        for (outer, quoted) in [(false, &plain), (true, &plain), (false, &options)] {
            let mut chain: Vec<u8> = if outer {
                vec![60, 58, 0, 0, 0, 0, 0, 0, 0]
            } else {
                vec![58]
            };
            chain.extend_from_slice(&[2, 0, 0, 0, 0, 0, 5, 0]);
            chain.extend_from_slice(quoted);
            let flow = Packet::error_flow(&v6_with(&chain));
            assert_eq!(
                flow.map(|f| (f.proto, f.src_port, f.dst_port)),
                Some((17, 81, 80))
            );
        }
    }

    #[test]
    fn ipv6_udp_and_extension_headers() -> Result<(), Box<dyn std::error::Error>> {
        let mut bytes = vec![0_u8; 48];
        bytes[0] = 0x60;
        bytes[5] = 8;
        bytes[6] = 17;
        bytes[8..24].copy_from_slice(&"fd7a:115c:a1e0::1".parse::<Ipv6Addr>()?.octets());
        bytes[24..40].copy_from_slice(&"fd7a:115c:a1e0::2".parse::<Ipv6Addr>()?.octets());
        bytes[40..48].copy_from_slice(&[0, 80, 1, 187, 0, 8, 0, 0]);
        let parsed = Packet::parse(&bytes).ok_or("invalid IPv6 fixture")?;
        assert_eq!(parsed.src, "fd7a:115c:a1e0::1".parse::<IpAddr>()?);
        assert_eq!(parsed.dst_port, 443);
        for refused in [50, 51, 135, 139, 140, 255] {
            bytes[6] = refused;
            assert!(Packet::parse(&bytes).is_none());
        }
        Ok(())
    }

    fn v6_with(chain: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0_u8; 40];
        bytes[0] = 0x60;
        let len = u16::try_from(chain.len()).unwrap_or(0);
        bytes[4..6].copy_from_slice(&len.to_be_bytes());
        bytes[6] = chain[0];
        bytes[8] = 0xfd;
        bytes[24] = 0xfd;
        bytes.extend_from_slice(&chain[1..]);
        let tail = 40 + chain.len() - 1;
        bytes.truncate(tail);
        let len = u16::try_from(tail - 40).unwrap_or(0);
        bytes[4..6].copy_from_slice(&len.to_be_bytes());
        bytes
    }

    #[test]
    fn sctp_has_ports() {
        let mut sctp = vec![132, 0, 80, 1, 187];
        sctp.extend_from_slice(&[0; 8]);
        let p = Packet::parse(&v6_with(&sctp)).unwrap();
        assert_eq!((p.proto, p.src_port, p.dst_port), (132, 80, 443));
        assert!(p.trackable());
        assert!(Packet::parse(&v6_with(&sctp[..9])).is_none());
    }

    #[test]
    fn ipv6_extension_headers_reach_the_ports() {
        let udp = [0, 80, 1, 187, 0, 8, 0, 0];
        let mut chain = vec![60, 17, 0, 1, 4, 0, 0, 0, 0];
        chain.extend_from_slice(&udp);
        let p = Packet::parse(&v6_with(&chain));
        assert_eq!(p.map(|p| (p.proto, p.dst_port)), Some((17, 443)));
        let mut chain = vec![44, 17, 0, 0, 0, 0, 0, 0, 1];
        chain.extend_from_slice(&udp);
        let p = Packet::parse(&v6_with(&chain));
        assert_eq!(p.map(|p| (p.proto, p.dst_port)), Some((17, 443)));
        let mut chain = vec![44, 17, 0, 0, 1, 0, 0, 0, 1];
        chain.extend_from_slice(&[0, 80, 1, 187, 5, 0, 0, 0]);
        let p = Packet::parse(&v6_with(&chain));
        assert_eq!(p.map(|p| (p.proto, p.dst_port)), Some((17, 443)));
        let later = Packet::parse(&v6_with(&[44, 17, 0, 0, 80, 0, 0, 0, 1]));
        assert_eq!(later.map(|p| p.proto), Some(LATER_FRAGMENT));
        assert!(Packet::parse(&v6_with(&[44, 17, 0, 0, 8, 0, 0, 0, 1])).is_none());
        assert!(Packet::parse(&v6_with(&[60, 50, 0, 1, 4, 0, 0, 0, 0])).is_none());
        assert!(Packet::parse(&v6_with(&[60, 17, 200, 1, 4, 0, 0, 0, 0])).is_none());
        let mut endless = vec![60];
        for _ in 0..16 {
            endless.extend_from_slice(&[60, 0, 1, 4, 0, 0, 0, 0]);
        }
        assert!(Packet::parse(&v6_with(&endless)).is_none());
    }

    #[test]
    fn a_first_fragment_has_no_header_before_its_transport() {
        for inner in [0, 43, 44, 60] {
            for more in [0, 1] {
                let mut chain = vec![44, inner, 0, 0, more, 0, 0, 0, 1];
                chain.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]);
                chain.extend_from_slice(&[0, 80, 1, 187, 0, 8, 0, 0]);
                let parsed = Packet::parse(&v6_with(&chain));
                assert_eq!(parsed.is_some(), more == 0, "{inner}");
            }
        }
    }

    #[test]
    fn ipv4_fragments_keep_the_policy_on_the_first() {
        let mut bytes = udp();
        bytes[6] = 0x20;
        let whole = usize::from(u16::from_be_bytes([bytes[24], bytes[25]]));
        bytes[24..26].copy_from_slice(&u16::try_from(whole + 500).unwrap_or(0).to_be_bytes());
        let first = Packet::parse(&bytes);
        assert_eq!(first.map(|p| p.proto), Some(17));
        assert_eq!(
            first.map(|p| p.src_port),
            Packet::parse(&udp()).map(|p| p.src_port)
        );
        bytes[6] = 0;
        assert!(Packet::parse(&bytes).is_none());
        // Offset 10 is 80 bytes; offset 9 could overlap the header.
        bytes[7] = 10;
        assert_eq!(Packet::parse(&bytes).map(|p| p.proto), Some(LATER_FRAGMENT));
        bytes[7] = 9;
        assert!(Packet::parse(&bytes).is_none());
        let mut bytes = udp();
        bytes[6] = 0x80;
        assert!(Packet::parse(&bytes).is_none());
        let mut bytes = udp();
        bytes[9] = LATER_FRAGMENT;
        assert!(Packet::parse(&bytes).is_none());
        let mut bytes = udp();
        bytes.pop();
        assert!(Packet::parse(&bytes).is_none());
    }

    #[test]
    fn an_icmp_error_names_the_flow_it_quotes() -> Result<(), &'static str> {
        let sent = udp();
        let mut error = vec![0_u8; 28];
        error[0] = 0x45;
        error[9] = 1;
        error[20] = 3;
        error[21] = 4;
        error.extend_from_slice(&sent[..28]);
        let quoted = Packet::parse(&sent).ok_or("fixture")?;
        let flow = Packet::error_flow(&error).ok_or("flow")?;
        assert_eq!(FlowKey::from(flow), FlowKey::from(quoted.reverse()));
        let mut sctp = error.clone();
        sctp[37] = 132;
        assert_eq!(Packet::error_flow(&sctp).map(|f| f.proto), Some(132));
        let mut other = error.clone();
        other[20] = 8;
        assert!(Packet::error_flow(&other).is_none());
        assert!(Packet::error_flow(&error[..50]).is_none());
        let mut other = error.clone();
        other[28] = 0x60;
        assert!(Packet::error_flow(&other).is_none());
        let mut error = vec![0_u8; 48];
        error[0] = 0x60;
        error[6] = 58;
        error[40] = 2;
        let mut inner = vec![0_u8; 44];
        inner[0] = 0x60;
        inner[6] = 6;
        inner[23] = 1;
        inner[39] = 2;
        inner[40..44].copy_from_slice(&[0x10, 0, 0, 80]);
        error.extend_from_slice(&inner);
        let flow = Packet::error_flow(&error).ok_or("v6 flow")?;
        assert_eq!((flow.proto, flow.src_port, flow.dst_port), (6, 80, 0x1000));
        Ok(())
    }
}
