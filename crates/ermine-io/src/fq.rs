//! FQ-CoDel (RFC 8290) for packets read from TUN while the send pipeline is full: each flow gets
//! its own queue and `CoDel` state, sparse flows go first, overflow drops from the longest queue.

use crate::sojourn::{Sojourn, Tuning, mark_ce};
use std::collections::VecDeque;

const FLOW_BITS: u32 = 6;
const FLOWS: usize = 1 << FLOW_BITS;
const NONE: u16 = u16::MAX;

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub limit: usize,
    pub stride: usize,
    /// Packets up to this size are never shed: ACKs and pings.
    pub keep: usize,
}

#[derive(Clone, Debug, Default)]
pub struct FqStats {
    pub overflow: u64,
    pub shed: u64,
    pub marked: u64,
    pub thinned: u64,
}

#[derive(Clone, Copy)]
struct Meta {
    stamp: u64,
    len: u16,
    next: u16,
    device: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    Idle,
    New,
    Old,
}

struct Flow {
    head: u16,
    tail: u16,
    packets: u16,
    deficit: i32,
    list: List,
    codel: Sojourn,
}

pub struct FqCodel {
    config: Config,
    arena: Vec<u8>,
    meta: Vec<Meta>,
    free: Vec<u16>,
    flows: Vec<Flow>,
    new: VecDeque<u16>,
    old: VecDeque<u16>,
    quantum: i32,
    seed: u32,
    len: usize,
    pub stats: FqStats,
}

impl FqCodel {
    /// `seed` keys the flow hash so outside hosts cannot aim at one queue.
    pub fn new(config: Config, seed: u32) -> Self {
        let limit = config.limit.clamp(1, usize::from(NONE));
        let config = Config { limit, ..config };
        Self {
            arena: vec![0; limit * config.stride],
            meta: vec![
                Meta {
                    stamp: 0,
                    len: 0,
                    next: NONE,
                    device: 0,
                };
                limit
            ],
            free: (0..limit)
                .rev()
                .filter_map(|i| u16::try_from(i).ok())
                .collect(),
            flows: (0..FLOWS)
                .map(|_| Flow {
                    head: NONE,
                    tail: NONE,
                    packets: 0,
                    deficit: 0,
                    list: List::Idle,
                    codel: Sojourn::new(Tuning::send(true)),
                })
                .collect(),
            new: VecDeque::with_capacity(FLOWS),
            old: VecDeque::with_capacity(FLOWS),
            // A zero quantum would rotate forever.
            quantum: i32::try_from(config.stride.max(1)).unwrap_or(i32::MAX),
            seed,
            len: 0,
            config,
            stats: FqStats::default(),
        }
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn release_idle(&mut self) {
        if self.is_empty() {
            crate::pages::release(&mut self.arena);
        }
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }
    fn slot(&self, slot: u16) -> std::ops::Range<usize> {
        let start = usize::from(slot) * self.config.stride;
        start..start + usize::from(self.meta[usize::from(slot)].len)
    }
    fn flow_of(&self, device: u8, p: &[u8]) -> usize {
        let mix = |h: u32, w: [u8; 4]| {
            (h ^ u32::from_le_bytes(w))
                .wrapping_mul(0x9e37_79b1)
                .rotate_left(13)
        };
        let mut h = self.seed ^ u32::from(device);
        let (addresses, proto, ports) = match p.first().map(|b| b >> 4) {
            Some(4) if p.len() >= 20 => {
                let ihl = usize::from(p[0] & 15) * 4;
                // Fragments hash without ports, so a datagram stays in one queue.
                let whole = (p[6] & 0x3f, p[7]) == (0, 0);
                (
                    &p[12..20],
                    p[9],
                    whole.then(|| p.get(ihl..ihl + 4)).flatten(),
                )
            }
            Some(6) if p.len() >= 40 => (&p[8..40], p[6], p.get(40..44)),
            _ => (&p[..0], 0, None),
        };
        for word in addresses.as_chunks::<4>().0 {
            h = mix(h, *word);
        }
        if matches!(proto, 6 | 17) {
            h = mix(h, ports.and_then(|p| p.try_into().ok()).unwrap_or([0; 4]));
        }
        h = mix(h, [proto, 0, 0, 0]);
        usize::try_from(h >> (32 - FLOW_BITS)).unwrap_or(0)
    }
    pub fn enqueue(&mut self, device: u8, packet: &[u8], now: u64) -> bool {
        if packet.len() > self.config.stride {
            return false;
        }
        self.enqueue_with(device, now, |slot| {
            slot[..packet.len()].copy_from_slice(packet);
            Some(packet.len())
        })
        .is_some()
    }
    /// Queues the packet `fill` writes into a free slot, returning its length; `None`
    /// when `fill` wrote nothing. A full queue first drops the head of its longest flow.
    pub fn enqueue_with(
        &mut self,
        device: u8,
        now: u64,
        fill: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Option<usize> {
        let slot = if let Some(slot) = self.free.pop() {
            slot
        } else {
            let fattest = (0..FLOWS).max_by_key(|&i| self.flows[i].packets)?;
            let slot = self.pop(fattest)?;
            self.stats.overflow += 1;
            slot
        };
        let start = usize::from(slot) * self.config.stride;
        let written = fill(&mut self.arena[start..start + self.config.stride])
            .filter(|&n| n <= self.config.stride)
            .and_then(|n| u16::try_from(n).ok());
        let Some(len) = written else {
            self.free.push(slot);
            return None;
        };
        let end = start + usize::from(len);
        let f = self.flow_of(device, &self.arena[start..end]);
        let tail = self.flows[f].tail;
        if tail != NONE
            && self.meta[usize::from(tail)].len == len
            && self.meta[usize::from(tail)].device == device
        {
            let old = self.slot(tail);
            if crate::tun::offload::ack_supersedes(
                &self.arena[old.clone()],
                &self.arena[start..end],
            ) {
                self.arena.copy_within(start..end, old.start);
                self.free.push(slot);
                self.stats.thinned += 1;
                return Some(usize::from(len));
            }
        }
        self.meta[usize::from(slot)] = Meta {
            stamp: now,
            len,
            next: NONE,
            device,
        };
        let flow = &mut self.flows[f];
        if flow.tail == NONE {
            flow.head = slot;
        } else {
            self.meta[usize::from(flow.tail)].next = slot;
        }
        flow.tail = slot;
        flow.packets += 1;
        self.len += 1;
        if flow.list == List::Idle {
            flow.list = List::New;
            flow.deficit = self.quantum;
            self.new.push_back(u16::try_from(f).unwrap_or(0));
        }
        Some(usize::from(len))
    }
    fn pop(&mut self, f: usize) -> Option<u16> {
        let flow = &mut self.flows[f];
        let slot = flow.head;
        if slot == NONE {
            return None;
        }
        flow.head = self.meta[usize::from(slot)].next;
        if flow.head == NONE {
            flow.tail = NONE;
        }
        flow.packets -= 1;
        self.len -= 1;
        Some(slot)
    }
    /// Copies the next packet into `out`, returns length and device; `now` is `enqueue`'s clock.
    pub fn dequeue(&mut self, now: u64, out: &mut [u8]) -> Option<(usize, u8)> {
        loop {
            let (f, from_new) = match (self.new.front(), self.old.front()) {
                (Some(&f), _) => (usize::from(f), true),
                (None, Some(&f)) => (usize::from(f), false),
                (None, None) => return None,
            };
            if self.flows[f].deficit <= 0 {
                self.flows[f].deficit += self.quantum;
                self.rotate(f, from_new);
                continue;
            }
            if let Some((len, device)) = self.take(f, now, out) {
                self.flows[f].deficit -= i32::try_from(len).unwrap_or(i32::MAX);
                return Some((len, device));
            }
            self.flows[f].codel.drained();
            if from_new {
                self.rotate(f, true);
            } else {
                self.old.pop_front();
                self.flows[f].list = List::Idle;
            }
        }
    }
    fn rotate(&mut self, f: usize, from_new: bool) {
        if from_new {
            self.new.pop_front();
        } else {
            self.old.pop_front();
        }
        self.old.push_back(u16::try_from(f).unwrap_or(0));
        self.flows[f].list = List::Old;
    }
    fn take(&mut self, f: usize, now: u64, out: &mut [u8]) -> Option<(usize, u8)> {
        while let Some(slot) = self.pop(f) {
            self.free.push(slot);
            let meta = self.meta[usize::from(slot)];
            let range = self.slot(slot);
            let flow = &mut self.flows[f];
            if range.len() > self.config.keep && flow.codel.late(now, now, meta.stamp) {
                if !flow.codel.flooded(now, meta.stamp) && mark_ce(&mut self.arena[range.clone()]) {
                    self.stats.marked += 1;
                } else {
                    self.stats.shed += 1;
                    continue;
                }
            }
            let len = range.len();
            let Some(out) = out.get_mut(..len) else {
                self.stats.shed += 1;
                continue;
            };
            out.copy_from_slice(&self.arena[range]);
            return Some((len, meta.device));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MS: u64 = 1_000_000;

    fn config(limit: usize) -> Config {
        Config {
            limit,
            stride: 1500,
            keep: 104,
        }
    }
    fn tcp(port: u16, len: usize, tag: u8, ecn: u8) -> Vec<u8> {
        let mut p = vec![0; len];
        p[0] = 0x45;
        p[1] = ecn;
        p[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        p[20..22].copy_from_slice(&port.to_be_bytes());
        p[22..24].copy_from_slice(&80_u16.to_be_bytes());
        p[32] = 0x50;
        p[33] = 0x18;
        p[len - 1] = tag;
        p
    }
    fn drain(q: &mut FqCodel, now: u64) -> Vec<Vec<u8>> {
        let mut out = [0; 1500];
        std::iter::from_fn(|| q.dequeue(now, &mut out).map(|(n, _)| out[..n].to_vec())).collect()
    }
    fn two_flows(q: &FqCodel) -> (u16, u16) {
        let a = 1000;
        let b = (1001..2000)
            .find(|&b| q.flow_of(0, &tcp(b, 60, 0, 0)) != q.flow_of(0, &tcp(a, 60, 0, 0)))
            .unwrap();
        (a, b)
    }

    #[test]
    fn one_flow_leaves_in_order_with_its_device() {
        let mut q = FqCodel::new(config(8), 1);
        for tag in 0..5 {
            assert!(q.enqueue(2, &tcp(1000, 600, tag, 0), 0));
        }
        let mut out = [0; 1500];
        for tag in 0..5 {
            assert_eq!(q.dequeue(0, &mut out), Some((600, 2)));
            assert_eq!(out[599], tag);
        }
        assert!(q.dequeue(0, &mut out).is_none());
        assert!(q.is_empty());
    }

    #[test]
    fn fragments_of_a_datagram_stay_in_order() {
        for seed in 0..32 {
            let mut q = FqCodel::new(config(8), seed);
            let mut first = tcp(1000, 1276, 1, 0);
            first[6] = 0x20;
            let mut last = tcp(7, 200, 2, 0);
            last[7] = 157;
            for packet in [&first, &first, &first, &last] {
                q.enqueue(0, packet, 0);
            }
            assert_eq!(
                drain(&mut q, 0),
                [first.clone(), first.clone(), first, last]
            );
        }
    }

    #[test]
    fn a_sparse_flow_overtakes_a_bulk_one() {
        let mut q = FqCodel::new(config(64), 7);
        let (bulk, sparse) = two_flows(&q);
        for tag in 0..20 {
            q.enqueue(0, &tcp(bulk, 1400, tag, 0), 0);
        }
        let mut out = [0; 1500];
        q.dequeue(0, &mut out);
        q.dequeue(0, &mut out);
        q.enqueue(0, &tcp(sparse, 100, 99, 0), 0);
        let (n, _) = q.dequeue(0, &mut out).unwrap();
        assert_eq!((n, out[n - 1]), (100, 99));
        assert_eq!(q.dequeue(0, &mut out).map(|(n, _)| n), Some(1400));
    }

    #[test]
    fn overflow_drops_from_the_longest_queue() {
        let mut q = FqCodel::new(config(4), 3);
        let (bulk, other) = two_flows(&q);
        for tag in 0..3 {
            q.enqueue(0, &tcp(bulk, 600, tag, 0), 0);
        }
        q.enqueue(0, &tcp(other, 600, 50, 0), 0);
        assert_eq!(q.len(), q.config.limit);
        assert!(q.enqueue(0, &tcp(other, 600, 51, 0), 0));
        assert_eq!(q.stats.overflow, 1);
        let mut tags: Vec<u8> = drain(&mut q, 0).iter().map(|p| p[599]).collect();
        tags.sort_unstable();
        assert_eq!(tags, [1, 2, 50, 51]);
    }

    #[test]
    fn a_standing_queue_is_shed_or_marked_but_acks_stay() {
        let standing = |ecn: u8| {
            let mut q = FqCodel::new(config(256), 5);
            let mut out = [0; 1500];
            let (mut kept, mut acks) = (0, 0);
            for i in 0..120 {
                q.enqueue(0, &tcp(1000, if i % 2 == 0 { 1400 } else { 60 }, 0, ecn), 0);
            }
            for t in 1..=400 {
                q.enqueue(
                    0,
                    &tcp(1000, if t % 2 == 0 { 1400 } else { 60 }, 0, ecn),
                    t * MS,
                );
                if let Some((n, _)) = q.dequeue(t * MS, &mut out) {
                    kept += 1;
                    acks += usize::from(n == 60);
                    if ecn != 0 {
                        assert_ne!(out[1] & 3, 0);
                    }
                }
            }
            kept += drain(&mut q, 400 * MS).len();
            (q.stats.clone(), kept, acks)
        };
        let (stats, kept, acks) = standing(0);
        assert!(stats.shed > 0);
        assert_eq!(stats.marked, 0);
        assert_eq!(kept + usize::try_from(stats.shed).unwrap(), 520);
        assert!(acks >= 200);
        let (stats, kept, _) = standing(2);
        assert_eq!(stats.shed, 0);
        assert!(stats.marked > 0);
        assert_eq!(kept, 520);
    }

    #[test]
    fn a_newer_ack_replaces_the_queued_one() {
        let mut q = FqCodel::new(config(8), 9);
        let mut ack = tcp(1000, 40, 0, 0);
        ack[33] = 0x10;
        ack[24..28].copy_from_slice(&1_u32.to_be_bytes());
        ack[28..32].copy_from_slice(&100_u32.to_be_bytes());
        q.enqueue(0, &ack, 0);
        let mut newer = ack.clone();
        newer[28..32].copy_from_slice(&200_u32.to_be_bytes());
        q.enqueue(0, &newer, 0);
        assert_eq!((q.len(), q.stats.thinned), (1, 1));
        assert_eq!(drain(&mut q, 0), [newer]);
    }

    #[test]
    fn a_short_output_sheds_and_keeps_the_flow() {
        let mut q = FqCodel::new(config(8), 1);
        q.enqueue(0, &tcp(1000, 600, 1, 0), 0);
        q.enqueue(0, &tcp(1000, 60, 2, 0), 0);
        let mut out = [0; 100];
        assert_eq!(q.dequeue(0, &mut out), Some((60, 0)));
        assert_eq!((q.stats.shed, q.len()), (1, 0));
    }

    #[test]
    fn zero_stride_does_not_spin() {
        let mut q = FqCodel::new(
            Config {
                stride: 0,
                ..config(4)
            },
            1,
        );
        assert!(q.enqueue(0, &[], 0));
        assert_eq!(q.dequeue(0, &mut []), Some((0, 0)));
    }

    #[test]
    fn oversized_packets_are_refused() {
        let mut q = FqCodel::new(config(8), 1);
        assert!(!q.enqueue(0, &vec![0x45; 1501], 0));
        assert!(q.is_empty());
    }
}
