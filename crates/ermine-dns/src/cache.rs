//! Bounded wire cache: a slab under a hash index, evicted by CLOCK within a byte budget.
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::msg::{self, Query, be16 as word};
use ermine_core::resolve::name_end;

const BUDGET: usize = 256 * 1024;
const MAX_ENTRIES: usize = 1024;
/// How long past its TTL an answer may still be served when the upstreams fail (RFC 8767).
const STALE: u32 = 24 * 3600;
const STALE_TTL: u32 = 30;
const STALE_RETRY: Duration = Duration::from_secs(30);
/// A fresh answer hit this often is refreshed in the last tenth of its TTL.
const PREFETCH_HITS: u8 = 2;
const PREFETCH_MIN_TTL: u32 = 10;
const INDEX_COST: usize = 48;
const KEY_PREFIX: usize = 5;

// The scope port, query type, flags and up to 255 wire bytes of name. Lookups borrow the
// initialized prefix, so only keys retained in the cache or a live query need a box.
pub(super) struct Key {
    bytes: [u8; KEY_PREFIX + 255],
    len: usize,
}
impl Key {
    pub(super) fn supported(q: &Query, packet: &[u8]) -> bool {
        if packet[2] & !1 != 0
            || packet[3] & !0x30 != 0
            || word(packet, 6) != Some(0)
            || word(packet, 8) != Some(0)
        {
            return false;
        }
        match word(packet, 10) {
            Some(0) => packet.len() == q.end,
            Some(1) if q.edns && packet.len() == q.end + 11 => {
                let opt = &packet[q.end + 5..];
                opt == [0, 0, opt[2] & 0x80, 0, 0, 0]
            }
            _ => false,
        }
    }

    pub(super) fn new(port: u16, q: &Query, packet: &[u8]) -> Self {
        let mut bytes = [0; KEY_PREFIX + 255];
        let dnssec = q.edns && packet.get(q.end + 7).is_some_and(|b| b & 0x80 != 0);
        bytes[..2].copy_from_slice(&port.to_be_bytes());
        bytes[2..4].copy_from_slice(&q.qtype.to_be_bytes());
        bytes[4] = (packet[3] & 0x30)
            | (u8::from(q.edns) << 2)
            | ((packet[2] & 1) << 1)
            | u8::from(dnssec);
        let name = q.name.as_bytes();
        let len = KEY_PREFIX + name.len();
        bytes[KEY_PREFIX..len].copy_from_slice(name);
        Self { bytes, len }
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

struct Entry {
    key: Box<[u8]>,
    packet: Box<[u8]>,
    at: Instant,
    ttl: u32,
    ttls: Box<[u16]>,
    used: bool,
    positive: bool,
    retry_at: Option<Instant>,
    hits: u8,
    refreshing: bool,
}

pub(super) enum Hit<'a> {
    /// `true`: popular and about to expire, worth a refresh now.
    Fresh(&'a mut [u8], bool),
    /// Past its TTL; `true`: a refresh failed lately, serve it without asking again.
    Stale(&'a mut [u8], bool),
    Miss,
}
impl Entry {
    fn cost(&self) -> usize {
        size_of::<Self>()
            + INDEX_COST
            + self.packet.len()
            + 2 * self.ttls.len()
            + 2 * self.key.len()
    }
    fn expires(&self) -> Instant {
        self.at + Duration::from_secs(self.ttl.into())
    }
}

#[derive(Default)]
pub(super) struct Cache {
    index: HashMap<Box<[u8]>, u32>,
    slab: Vec<Option<Entry>>,
    free: Vec<u32>,
    hand: usize,
    bytes: usize,
    soonest: Option<Instant>,
}

fn long(p: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(p.get(at..at + 4)?.try_into().ok()?))
}
fn lifetime(p: &[u8]) -> Option<(u32, Box<[u16]>, bool)> {
    if p.len() < 12 || p.len() > msg::MAX_UDP || p[2] & 2 != 0 || !matches!(p[3] & 15, 0 | 3) {
        return None;
    }
    let q = msg::parse_query(p)?;
    let answers = usize::from(word(p, 6)?);
    let auth = usize::from(word(p, 8)?);
    let count = answers + auth + usize::from(word(p, 10)?);
    let mut at = q.end;
    let mut ttl = u32::MAX;
    let mut soa = None;
    let mut has_answer = false;
    let mut ttls = Vec::new();
    for i in 0..count {
        at = name_end(p, at)?;
        let ty = word(p, at)?;
        let value = long(p, at + 4)?;
        let start = at + 10;
        let end = start + usize::from(word(p, at + 8)?);
        p.get(start..end)?;
        if ty == msg::OPT {
            // A nonzero extended RCODE is an error: do not cache it.
            if value >> 24 != 0 {
                return None;
            }
        } else {
            has_answer |= i < answers && (ty == q.qtype || q.qtype == 255);
            ttls.push(u16::try_from(at + 4).ok()?);
            if i < answers + auth {
                ttl = ttl.min(value);
            }
            if i >= answers && i < answers + auth && ty == msg::SOA {
                let numbers = name_end(p, name_end(p, start)?)?;
                if numbers + 20 != end {
                    return None;
                }
                let value = value.min(long(p, numbers + 16)?);
                soa = Some(soa.map_or(value, |old: u32| old.min(value)));
            }
        }
        at = end;
    }
    if at != p.len() {
        return None;
    }
    let negative = p[3] & 15 == msg::NXDOMAIN || answers == 0 || (soa.is_some() && !has_answer);
    let ttl = if negative {
        soa?.min(ttl).min(300)
    } else {
        ttl.min(3600)
    };
    (ttl != 0 && !ttls.is_empty()).then(|| (ttl, ttls.into(), !negative))
}

impl Cache {
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    pub(super) fn get<'a>(&mut self, key: &[u8], now: Instant, buf: &'a mut [u8]) -> Hit<'a> {
        let Some(&slot) = self.index.get(key) else {
            return Hit::Miss;
        };
        let Some(e) = self.slab.get_mut(slot as usize).and_then(Option::as_mut) else {
            return Hit::Miss;
        };
        let age = u32::try_from(now.saturating_duration_since(e.at).as_secs()).unwrap_or(u32::MAX);
        let stale = age >= e.ttl;
        if stale && !(e.positive && age - e.ttl < STALE) {
            self.remove(slot as usize);
            return Hit::Miss;
        }
        let Some(p) = buf.get_mut(..e.packet.len()) else {
            return Hit::Miss;
        };
        p.copy_from_slice(&e.packet);
        for &at in &e.ttls {
            let at = usize::from(at);
            let ttl = if stale {
                STALE_TTL
            } else {
                long(p, at).unwrap_or(0).saturating_sub(age)
            };
            p[at..at + 4].copy_from_slice(&ttl.to_be_bytes());
        }
        if stale {
            return Hit::Stale(p, e.retry_at.is_some_and(|t| now < t));
        }
        e.used = true;
        e.hits = e.hits.saturating_add(1);
        let due = !e.refreshing
            && e.hits >= PREFETCH_HITS
            && e.ttl >= PREFETCH_MIN_TTL
            && e.ttl - age <= e.ttl / 10;
        Hit::Fresh(p, due)
    }

    pub(super) fn refreshing(&mut self, key: &[u8]) {
        if let Some(&slot) = self.index.get(key)
            && let Some(e) = self.slab.get_mut(slot as usize).and_then(Option::as_mut)
        {
            e.refreshing = true;
        }
    }

    pub(super) fn failed(&mut self, key: &[u8], now: Instant) {
        if let Some(&slot) = self.index.get(key)
            && let Some(e) = self.slab.get_mut(slot as usize).and_then(Option::as_mut)
        {
            e.retry_at = Some(now + STALE_RETRY);
        }
    }

    pub(super) fn insert(&mut self, key: Box<[u8]>, packet: &[u8], now: Instant) {
        let Some((ttl, ttls, positive)) = lifetime(packet) else {
            // An answer that cannot be kept still ends the old one; an upstream error does not.
            if packet.len() >= 4
                && matches!(packet[3] & 15, 0 | 3)
                && let Some(&at) = self.index.get(&key)
            {
                self.remove(at as usize);
            }
            return;
        };
        if let Some(&at) = self.index.get(&key) {
            self.remove(at as usize);
        }
        let entry = Entry {
            key,
            packet: packet.into(),
            at: now,
            ttl,
            ttls,
            used: false,
            positive,
            retry_at: None,
            hits: 0,
            refreshing: false,
        };
        let cost = entry.cost();
        while self.index.len() >= MAX_ENTRIES || self.bytes + cost > BUDGET {
            if !self.evict(now) {
                return;
            }
        }
        let expires = entry.expires();
        ermine_core::poll::sooner(&mut self.soonest, expires);
        self.bytes += cost;
        let key = entry.key.clone();
        let at = if let Some(at) = self.free.pop() {
            self.slab[at as usize] = Some(entry);
            at
        } else {
            let Ok(at) = u32::try_from(self.slab.len()) else {
                return;
            };
            self.slab.push(Some(entry));
            at
        };
        self.index.insert(key, at);
    }

    fn remove(&mut self, at: usize) {
        if let Some(e) = self.slab[at].take() {
            self.bytes -= e.cost();
            self.index.remove(&e.key);
            self.free.push(u32::try_from(at).unwrap_or(0));
        }
    }

    // Frees room: an expired entry, else the first not hit since the hand's last pass.
    fn evict(&mut self, now: Instant) -> bool {
        let len = self.slab.len();
        if self.index.is_empty() {
            return false;
        }
        if self.soonest.is_none_or(|t| t <= now) {
            let mut soonest = None;
            for step in 0..len {
                let at = (self.hand + step) % len;
                let Some(e) = &self.slab[at] else {
                    continue;
                };
                let expires = e.expires();
                if expires <= now {
                    self.remove(at);
                    self.hand = (at + 1) % len;
                    return true;
                }
                soonest = Some(soonest.map_or(expires, |t: Instant| t.min(expires)));
            }
            self.soonest = soonest;
        }
        for _ in 0..2 * len {
            let at = self.hand;
            self.hand = (at + 1) % len;
            match &mut self.slab[at] {
                Some(e) if e.used => e.used = false,
                Some(_) => {
                    self.remove(at);
                    return true;
                }
                None => {}
            }
        }
        false
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.index.len()
    }
    #[cfg(test)]
    fn audit(&self) -> usize {
        let live: Vec<&Entry> = self.slab.iter().flatten().collect();
        assert_eq!(live.len(), self.index.len());
        assert_eq!(live.len() + self.free.len(), self.slab.len());
        let bytes = live.iter().map(|e| e.cost()).sum();
        assert_eq!(self.bytes, bytes);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn answer(id: u16, ttl: u32) -> Vec<u8> {
        sized(id, ttl, 4)
    }
    fn sized(id: u16, ttl: u32, rdata: u16) -> Vec<u8> {
        let mut p = msg::build_query(id, &format!("a{id}.example"), msg::A, false);
        p[2] |= 0x80;
        p[7] = 1;
        p.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&rdata.to_be_bytes());
        p.resize(p.len() + usize::from(rdata), 7);
        p
    }
    fn key(p: &[u8]) -> Box<[u8]> {
        Key::new(0, &msg::parse_query(p).expect("query"), p)
            .as_bytes()
            .into()
    }
    fn has(cache: &mut Cache, id: u16, now: Instant) -> bool {
        let k = key(&answer(id, 1));
        matches!(cache.get(&k, now, &mut [0; msg::MAX_UDP]), Hit::Fresh(..))
    }

    #[test]
    fn cache_bounds_lifetimes_skips_errors_and_preserves_opt_flags() {
        assert_eq!(lifetime(&answer(1, 7200)).expect("ttl").0, 3600);
        assert!(lifetime(&answer(1, 0)).is_none());
        for code in [msg::SERVFAIL, msg::REFUSED] {
            let mut p = answer(1, 60);
            p[3] = code;
            assert!(lifetime(&p).is_none());
        }
        let mut p = answer(1, 60);
        p[2] |= 2;
        assert!(lifetime(&p).is_none());
        p[2] &= !2;
        p.resize(1233, 0);
        assert!(lifetime(&p).is_none());
        let mut p = answer(1, 60);
        p[11] = 1;
        p.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
        let q = msg::parse_query(&p).expect("query");
        let key: Box<[u8]> = Key::new(0, &q, &p).as_bytes().into();
        let now = Instant::now();
        let mut cache = Cache::default();
        cache.insert(key.clone(), &p, now);
        let mut buf = [0; msg::MAX_UDP];
        let Hit::Fresh(hit, false) = cache.get(&key, now + Duration::from_secs(5), &mut buf) else {
            panic!("hit");
        };
        assert_eq!(&hit[hit.len() - 11..], &p[p.len() - 11..]);
        assert_eq!(long(hit, q.end + 6), Some(55));
    }

    #[test]
    fn expired_entries_go_before_live_ones_and_recent_hits_survive() {
        let now = Instant::now();
        let later = now + Duration::from_secs(2);
        let mut cache = Cache::default();
        let count = u16::try_from(MAX_ENTRIES).expect("count");
        for id in 0..count {
            let p = answer(id, if id == 700 { 1 } else { 60 });
            cache.insert(key(&p), &p, now);
        }
        assert_eq!(cache.len(), MAX_ENTRIES);
        for id in 0..100 {
            assert!(has(&mut cache, id, now));
        }
        let p = answer(count, 60);
        cache.insert(key(&p), &p, later);
        assert_eq!(cache.len(), MAX_ENTRIES);
        assert!(!has(&mut cache, 700, now));
        assert!(has(&mut cache, 101, now) && has(&mut cache, count, later));
        for id in count + 1..count + 500 {
            let p = answer(id, 60);
            cache.insert(key(&p), &p, later);
        }
        assert_eq!(cache.len(), MAX_ENTRIES);
        for id in 0..100 {
            assert!(has(&mut cache, id, later), "{id}");
        }
        assert!(!has(&mut cache, 200, later));
        cache.audit();
        let mut buf = [0; msg::MAX_UDP];
        let k = key(&p);
        let at = |secs| later + Duration::from_secs(secs);
        let Hit::Stale(stale, false) = cache.get(&k, at(60), &mut buf) else {
            panic!("stale");
        };
        assert_eq!(long(stale, stale.len() - 10), Some(STALE_TTL));
        cache.failed(&k, at(60));
        assert!(matches!(
            cache.get(&k, at(89), &mut buf),
            Hit::Stale(_, true)
        ));
        assert!(matches!(
            cache.get(&k, at(90), &mut buf),
            Hit::Stale(_, false)
        ));
        assert!(matches!(
            cache.get(&k, at(60 + 86399), &mut buf),
            Hit::Stale(..)
        ));
        assert!(matches!(cache.get(&k, at(60 + 86400), &mut buf), Hit::Miss));
        assert_eq!(cache.len(), MAX_ENTRIES - 1);
        cache.audit();
    }

    #[test]
    fn a_refresh_is_due_once_for_a_popular_entry_near_its_end() {
        let now = Instant::now();
        let mut cache = Cache::default();
        let mut buf = [0; msg::MAX_UDP];
        let mut due = |cache: &mut Cache, id, secs| {
            let k = key(&answer(id, 1));
            match cache.get(&k, now + Duration::from_secs(secs), &mut buf) {
                Hit::Fresh(_, due) => due,
                _ => panic!("fresh"),
            }
        };
        for (id, ttl) in [(1, 100), (2, 100), (3, 9)] {
            let p = answer(id, ttl);
            cache.insert(key(&p), &p, now);
        }
        assert!(!due(&mut cache, 1, 50) && !due(&mut cache, 1, 89));
        assert!(due(&mut cache, 1, 90) && due(&mut cache, 1, 95));
        assert!(!due(&mut cache, 2, 95) && due(&mut cache, 2, 96));
        assert!(!due(&mut cache, 3, 8) && !due(&mut cache, 3, 8));
        cache.refreshing(&key(&answer(1, 1)));
        assert!(!due(&mut cache, 1, 96));
        let p = answer(1, 100);
        cache.insert(key(&p), &p, now);
        assert!(!due(&mut cache, 1, 95) && due(&mut cache, 1, 95));
    }

    #[test]
    fn large_answers_stay_within_the_byte_budget() {
        let now = Instant::now();
        let mut cache = Cache::default();
        for id in 0..600 {
            let p = sized(id, 60, 1150);
            assert!(p.len() > 1180 && p.len() <= msg::MAX_UDP);
            cache.insert(key(&p), &p, now);
            assert!(cache.bytes <= BUDGET);
        }
        assert!(cache.audit() <= BUDGET);
        assert!(cache.len() > 150 && cache.len() < 220, "{}", cache.len());
        assert!(cache.slab.len() < 220);
        assert!(has(&mut cache, 599, now) && !has(&mut cache, 0, now));
    }

    #[test]
    fn replacing_an_entry_does_not_leak_bytes() {
        let now = Instant::now();
        let mut cache = Cache::default();
        let first = answer(1, 60);
        cache.insert(key(&first), &first, now);
        let one = cache.audit();
        for size in [900, 40, 600, 4] {
            let p = sized(1, 60, size);
            cache.insert(key(&p), &p, now);
            assert_eq!((cache.len(), cache.slab.len()), (1, 1));
            cache.audit();
        }
        assert_eq!(cache.audit(), one);
        let mut bad = answer(1, 60);
        bad[3] = msg::SERVFAIL;
        cache.insert(key(&bad), &bad, now);
        assert_eq!(cache.audit(), one);
        // A good answer that cannot be cached (TTL 0, too large) ends it: nothing to go stale.
        for fresh in [answer(1, 0), sized(1, 60, 1300)] {
            cache.insert(key(&first), &first, now);
            assert_eq!(cache.len(), 1);
            cache.insert(key(&fresh), &fresh, now);
            assert_eq!((cache.len(), cache.audit()), (0, 0));
        }
        cache.clear();
        assert_eq!(cache.audit(), 0);
    }
}
