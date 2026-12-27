//! Handshake DoS protection: mac1/mac2 verification and cookie replies.
use super::wire::{COOKIE_REPLY, COOKIE_REPLY_SZ, HandshakeInit, HandshakeResponse, Packet};
use super::{Clock, TunnResult, WireGuardError, handshake};
use ermine_crypto::{blake2s, ct_eq, random, x25519::PublicKey, xchacha};
use std::net::IpAddr;
use std::time::Duration;
use zeroize::Zeroizing;

const COOKIE_LIFETIME: Duration = Duration::from_secs(120);
const RESET_PERIOD: Duration = Duration::from_secs(1);
// Load lasts this long past a deep handshake queue.
const UNDER_LOAD_AFTER: Duration = Duration::from_secs(1);
// Per-source token bucket for handshakes with a valid cookie; a cookie proves only the address.
const SOURCES: usize = 128;
const BURST_MILLI: u64 = 5_000;
const REFILL_MILLI_PER_MS: u64 = 20;
const COST_MILLI: u64 = 1_000;

/// A UDP source, or for DERP the relay-authenticated node key (the DERP address is shared).
#[derive(Debug, Clone, Copy)]
pub enum Origin {
    Addr(IpAddr),
    Node([u8; 32]),
}

impl Origin {
    // Bucket identity: v4 address, v6 /64, or the node key prefix.
    fn bucket(&self) -> (u8, u64) {
        match self {
            Self::Addr(IpAddr::V4(a)) => (4, u64::from(u32::from(*a))),
            Self::Addr(IpAddr::V6(a)) => {
                let o = a.octets();
                (
                    6,
                    u64::from_be_bytes([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]),
                )
            }
            Self::Node(k) => (
                7,
                u64::from_be_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]),
            ),
        }
    }
}

fn fresh_secret() -> Option<Zeroizing<[u8; 32]>> {
    let mut secret = Zeroizing::new([0; 32]);
    random::fill(&mut *secret).ok().map(|()| secret)
}

#[derive(Clone, Copy)]
struct Source {
    key: (u8, u64),
    tokens: u64,
    at: Clock,
}

/// Handshakes with a valid cookie: the work of this second, and a token bucket per source.
#[derive(Default)]
struct Pool {
    work: u32,
    // Up to SOURCES.
    sources: Vec<Source>,
}

impl Pool {
    /// Spends a token. A new source replaces the stalest entry once that has refilled, so rotating
    /// addresses gives no credit. Only an admitted source holds or renews an entry.
    fn admit(&mut self, now: Clock, origin: &Origin) -> bool {
        let key = origin.bucket();
        let slot = self.sources.iter().position(|s| s.key == key).or_else(|| {
            let full = self.sources.len() >= SOURCES;
            full.then(|| (0..SOURCES).min_by_key(|&i| self.sources[i].at))?
        });
        let old = slot.map(|i| self.sources[i]);
        // A cached clock older than the entry must not refill it twice.
        let now = old.map_or(now, |s| now.max(s.at));
        let idle_ms = old.map_or(u64::MAX, |s| {
            u64::try_from(now.duration_since(s.at).as_millis()).unwrap_or(u64::MAX)
        });
        let refill = idle_ms.saturating_mul(REFILL_MILLI_PER_MS);
        let tokens = match old {
            Some(s) if s.key == key => s.tokens.saturating_add(refill).min(BURST_MILLI),
            // A fully refilled entry equals a free slot; evicting a recent entry gives no credit.
            _ if refill >= BURST_MILLI => BURST_MILLI,
            _ => 0,
        };
        let Some(tokens) = tokens.checked_sub(COST_MILLI) else {
            return false;
        };
        let source = Source {
            key,
            tokens,
            at: now,
        };
        match slot {
            Some(i) => self.sources[i] = source,
            None => self.sources.push(source),
        }
        true
    }
}

/// No locks, no atomics: the engine's lock covers it.
pub struct RateLimiter {
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    // None until entropy worked: a zero secret would make cookies predictable.
    secret: Option<Zeroizing<[u8; 32]>>,
    secret_at: Clock,
    limit: u32,
    count: u32,
    work_limit: u32,
    last_reset: Clock,
    backlog_at: Option<Clock>,
    strangers: Pool,
    // Apart, so that strangers can't lock out the peers.
    peers: Pool,
}

impl RateLimiter {
    pub fn new(public_key: &PublicKey, limit: u32) -> Self {
        let now = Clock::now();
        Self {
            mac1_key: handshake::mac1_key(public_key),
            cookie_key: handshake::cookie_key(public_key),
            secret: fresh_secret(),
            secret_at: now,
            limit,
            count: 0,
            work_limit: limit.saturating_mul(4).max(32),
            last_reset: now,
            backlog_at: None,
            strangers: Pool::default(),
            peers: Pool::default(),
        }
    }

    pub fn reset_count(&mut self, now: Clock) {
        if now.duration_since(self.last_reset) >= RESET_PERIOD {
            self.count = 0;
            self.strangers.work = 0;
            self.peers.work = 0;
            self.last_reset = now;
        }
    }

    /// Notes how many initiations wait for verification: `threshold` or more is load, for a second.
    pub fn backlog(&mut self, now: Clock, waiting: usize, threshold: usize) {
        if waiting >= threshold.max(1) {
            self.backlog_at = Some(now);
        }
    }

    fn under_load(&self, now: Clock) -> bool {
        self.count > self.limit
            || self
                .backlog_at
                .is_some_and(|at| now.duration_since(at) < UNDER_LOAD_AFTER)
    }

    // None without a secret; a failed rotation keeps the old one and retries.
    fn cookie(&mut self, now: Clock, origin: &Origin) -> Option<[u8; 16]> {
        self.cookie_with(now, origin, fresh_secret)
    }

    fn cookie_with(
        &mut self,
        now: Clock,
        origin: &Origin,
        fresh: impl FnOnce() -> Option<Zeroizing<[u8; 32]>>,
    ) -> Option<[u8; 16]> {
        if (self.secret.is_none() || now.duration_since(self.secret_at) >= COOKIE_LIFETIME)
            && let Some(secret) = fresh()
        {
            (self.secret, self.secret_at) = (Some(secret), now);
        }
        let secret = &**self.secret.as_ref()?;
        Some(match origin {
            Origin::Addr(IpAddr::V4(a)) => blake2s::mac16(secret, &[&[4], &a.octets()]),
            Origin::Addr(IpAddr::V6(a)) => blake2s::mac16(secret, &[&[6], &a.octets()]),
            Origin::Node(k) => blake2s::mac16(secret, &[&[7], k]),
        })
    }

    fn cookie_reply<'a>(
        &self,
        idx: u32,
        cookie: &[u8; 16],
        mac1: &[u8],
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        let dst = dst
            .get_mut(..COOKIE_REPLY_SZ)
            .ok_or(WireGuardError::DestinationBufferTooSmall)?;
        dst[..4].copy_from_slice(&COOKIE_REPLY.to_le_bytes());
        dst[4..8].copy_from_slice(&idx.to_le_bytes());
        let mut nonce = [0u8; 24];
        random::fill(&mut nonce).map_err(|_| WireGuardError::Random)?;
        dst[8..32].copy_from_slice(&nonce);
        dst[32..48].copy_from_slice(cookie);
        xchacha::seal_in_place(&self.cookie_key, &nonce, mac1, &mut dst[32..], 16)
            .map_err(|_| WireGuardError::InvalidAeadTag)?;
        Ok(dst)
    }

    /// `Err(WriteToNetwork)` carries a cookie reply to send back. `known` tells, under load,
    /// whether the origin is where a peer is now.
    pub fn verify_from<'a, 'b>(
        &mut self,
        now: Clock,
        origin: Option<Origin>,
        known: impl FnOnce() -> bool,
        src: &'a [u8],
        dst: &'b mut [u8],
    ) -> Result<Packet<'a>, TunnResult<'b>> {
        let packet = super::wire::parse_incoming(src)?;
        self.reset_count(now);
        if let Packet::HandshakeInit(HandshakeInit { sender_idx, .. })
        | Packet::HandshakeResponse(HandshakeResponse { sender_idx, .. }) = packet
        {
            let (msg, trailer) = src.split_at(src.len() - 32);
            let (mac1, mac2) = trailer.split_at(16);
            if !ct_eq(&blake2s::mac16(&self.mac1_key, &[msg]), mac1) {
                return Err(TunnResult::Err(WireGuardError::InvalidMac));
            }
            self.count = self.count.saturating_add(1);
            if self.under_load(now) {
                let Some(origin) = origin else {
                    return Err(TunnResult::Err(WireGuardError::UnderLoad));
                };
                let Some(cookie) = self.cookie(now, &origin) else {
                    return Err(TunnResult::Err(WireGuardError::UnderLoad));
                };
                if !ct_eq(&blake2s::mac16(&cookie, &[msg, mac1]), mac2) {
                    return match self.cookie_reply(sender_idx, &cookie, mac1, dst) {
                        Ok(reply) => Err(TunnResult::WriteToNetwork(reply)),
                        Err(e) => Err(TunnResult::Err(e)),
                    };
                }
                let pool = if known() {
                    &mut self.peers
                } else {
                    &mut self.strangers
                };
                // A spent budget refuses without charging the source.
                if pool.work >= self.work_limit || !pool.admit(now, &origin) {
                    return Err(TunnResult::Err(WireGuardError::UnderLoad));
                }
                pool.work += 1;
            }
        }
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_clocks_do_not_refill_twice() {
        let mut l = Pool::default();
        let origin = Origin::Node([1; 32]);
        let now = Clock::now();
        let later = now.plus(Duration::from_millis(100));
        while l.admit(later, &origin) {}
        assert!(!l.admit(now, &origin));
        assert!(!l.admit(later, &origin));
    }
    #[test]
    fn many_sources_do_not_lock_out_another() {
        let mut l = Pool::default();
        let start = Clock::now();
        let honest = Origin::Node([1; 32]);
        for ms in 0_u32..10_000 {
            let now = start.plus(Duration::from_millis(ms.into()));
            // The budget, from a /56.
            if ms % 5 < 2 {
                l.admit(
                    now,
                    &Origin::Addr(IpAddr::from(
                        [0x2001, 0xdb8, 0, ms % 256, 0, 0, 0, 1].map(|n| n as u16),
                    )),
                );
            }
            if ms % 1000 == 999 {
                assert!(l.admit(now, &honest), "{ms}");
            }
        }
    }
    #[test]
    fn entropy_failure_never_uses_a_zero_secret_or_postpones_rotation() {
        let mut limiter = RateLimiter::new(&PublicKey::from([9; 32]), 0);
        let origin = Origin::Node([1; 32]);
        let now = limiter.secret_at;
        limiter.secret = None;
        assert_eq!(limiter.cookie_with(now, &origin, || None), None);
        let cookie = limiter.cookie_with(now, &origin, || Some(Zeroizing::new([7; 32])));
        assert!(cookie.is_some());
        let expired = now.plus(COOKIE_LIFETIME);
        assert_eq!(limiter.cookie_with(expired, &origin, || None), cookie);
        assert_eq!(limiter.secret_at, now);
        assert_ne!(
            limiter.cookie_with(expired, &origin, || Some(Zeroizing::new([8; 32]))),
            cookie
        );
        assert_eq!(limiter.secret_at, expired);
    }

    #[test]
    fn verification_resets_the_budget_without_a_timer_tick() {
        let mut limiter = RateLimiter::new(&PublicKey::from([9; 32]), 1);
        limiter.count = 20;
        limiter.strangers.work = 20;
        limiter.peers.work = 20;
        let mut packet = [0; 32];
        packet[0] = 4;
        assert!(
            limiter
                .verify_from(
                    limiter.last_reset.plus(RESET_PERIOD),
                    None,
                    || false,
                    &packet,
                    &mut []
                )
                .is_ok()
        );
        let work = (limiter.strangers.work, limiter.peers.work);
        assert_eq!((limiter.count, work), (0, (0, 0)));
    }

    fn with_cookie(l: &mut RateLimiter, now: Clock, origin: &Origin) -> [u8; 148] {
        let mut m = [0; 148];
        m[0] = 1;
        let mac1 = blake2s::mac16(&l.mac1_key, &[&m[..116]]);
        m[116..132].copy_from_slice(&mac1);
        let cookie = l.cookie(now, origin).unwrap();
        let mac2 = blake2s::mac16(&cookie, &[&m[..132]]);
        m[132..].copy_from_slice(&mac2);
        m
    }

    #[test]
    fn strangers_do_not_lock_out_a_peer() {
        // Few addresses that spend the budget, and many that keep the table full.
        for (addresses, rounds) in [(100_u16, 5), (256, 2)] {
            let mut l = RateLimiter::new(&PublicKey::from([9; 32]), 100);
            let start = l.last_reset;
            let peer = Origin::Addr(IpAddr::from([192, 0, 2, 1]));
            let mut out = [0; COOKIE_REPLY_SZ];
            let mut refused = 0;
            for second in 1..60 {
                let now = start.plus(Duration::from_secs(second));
                l.backlog(now, 1, 1);
                for a in (0..addresses).cycle().take(usize::from(addresses) * rounds) {
                    let origin = Origin::Addr(IpAddr::from([0x2001, 0xdb8, 0, a, 0, 0, 0, 1]));
                    let m = with_cookie(&mut l, now, &origin);
                    let result = l.verify_from(now, Some(origin), || false, &m, &mut out);
                    refused += u32::from(result.is_err());
                }
                let m = with_cookie(&mut l, now, &peer);
                assert!(
                    l.verify_from(now, Some(peer), || true, &m, &mut out)
                        .is_ok(),
                    "{addresses} {second}"
                );
            }
            assert!(refused > 0, "{addresses}");
        }
    }
}
