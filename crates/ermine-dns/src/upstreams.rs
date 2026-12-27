//! Upstream latency and health scores.
use std::time::{Duration, Instant};

use super::forward::{TRY_TIMEOUT, socket_mark};
use crate::config::Upstream;
use crate::counters::{self, Count};

const MAX: usize = 32;
/// Targets within one band are equally fast: config order decides.
const BAND_MS: u32 = 32;
const DOWN_AFTER: u32 = 2;
const DOWN_BASE: Duration = Duration::from_secs(2);
const DOWN_MAX: Duration = Duration::from_secs(64);
const HEDGE_MIN: Duration = Duration::from_millis(150);
const HEDGE_UNKNOWN: Duration = Duration::from_millis(400);
/// An older measurement no longer orders targets, so a once-slow one is tried again.
const FRESH: Duration = Duration::from_secs(600);
const RTT_MAX_MS: u32 = 10_000;

struct Score {
    target: Upstream,
    mark: u32,
    // Smoothed round trip and its variance, ms.
    rtt: Option<(u32, u32)>,
    fails: u32,
    down_until: Option<Instant>,
    // The last hedge loss that counted as a failure: one per try time.
    lost: Option<Instant>,
    last_used: Instant,
}

impl Score {
    fn down(&self, now: Instant) -> bool {
        self.down_until.is_some_and(|t| now < t)
    }
    // One failure, counted by reason; one while the upstream is down adds no strike.
    fn strike(&mut self, now: Instant, reason: Count) {
        counters::add(reason, 1);
        if self.down(now) {
            return;
        }
        self.fails = self.fails.saturating_add(1);
        if self.fails >= DOWN_AFTER {
            let shift = (self.fails - DOWN_AFTER).min(5);
            self.down_until = Some(now + (DOWN_BASE * (1 << shift)).min(DOWN_MAX));
        }
    }
    fn band(&self, now: Instant) -> u32 {
        match self.rtt {
            Some((srtt, _)) if now.saturating_duration_since(self.last_used) < FRESH => {
                srtt / BAND_MS
            }
            _ => 0,
        }
    }
}

#[derive(Default)]
pub(super) struct Scores(Vec<Score>);

// Plain targets differ by the route their socket mark selects; a `DoH` target carries its own.
fn key_mark(u: &Upstream, mark: u32) -> u32 {
    match u {
        Upstream::Udp(sa) => socket_mark(sa.ip(), mark),
        _ => 0,
    }
}

impl Scores {
    fn find(&self, u: &Upstream, mark: u32) -> Option<&Score> {
        let mark = key_mark(u, mark);
        self.0.iter().find(|s| s.mark == mark && s.target == *u)
    }

    // The target's entry; a full table gives up the one unused longest.
    fn entry(&mut self, u: &Upstream, mark: u32, now: Instant) -> &mut Score {
        let mark = key_mark(u, mark);
        let at = self
            .0
            .iter()
            .position(|s| s.mark == mark && s.target == *u)
            .unwrap_or_else(|| {
                if self.0.len() == MAX
                    && let Some(old) = (0..MAX).min_by_key(|&i| self.0[i].last_used)
                {
                    self.0.swap_remove(old);
                }
                self.0.push(Score {
                    target: u.clone(),
                    mark,
                    rtt: None,
                    fails: 0,
                    down_until: None,
                    lost: None,
                    last_used: now,
                });
                self.0.len() - 1
            });
        let s = &mut self.0[at];
        s.last_used = now;
        s
    }

    /// The target answered; `rtt` when the answer can be timed (one send only).
    pub(super) fn ok(&mut self, u: &Upstream, mark: u32, rtt: Option<Duration>, now: Instant) {
        let s = self.entry(u, mark, now);
        s.fails = 0;
        s.down_until = None;
        let Some(rtt) = rtt else {
            return;
        };
        let ms = u32::try_from(rtt.as_millis())
            .unwrap_or(RTT_MAX_MS)
            .min(RTT_MAX_MS);
        s.rtt = Some(match s.rtt {
            None => (ms, ms / 2),
            Some((srtt, var)) => (
                (srtt * 7 + ms) / 8,
                (var * 3 + srtt.abs_diff(ms)).div_ceil(4),
            ),
        });
    }

    pub(super) fn fail(&mut self, u: &Upstream, mark: u32, now: Instant, reason: Count) {
        self.entry(u, mark, now).strike(now, reason);
    }

    /// The target was beaten by one asked after it, before its own try ran out: a failure,
    /// but one per try time at most, so a burst of queries counts once.
    pub(super) fn lost(&mut self, u: &Upstream, mark: u32, now: Instant) {
        let s = self.entry(u, mark, now);
        if s.lost.is_none_or(|t| t + TRY_TIMEOUT <= now) {
            s.lost = Some(now);
            s.strike(now, Count::Lost);
        }
    }

    /// Working targets first, faster bands first, config order within a band. A plain target
    /// never moves ahead of a working `DoH` target configured before it.
    pub(super) fn order(&self, hosts: &mut Vec<Upstream>, mark: u32, now: Instant) {
        if self.0.is_empty() || hosts.len() < 2 {
            return;
        }
        let mut floor = 0;
        let mut keyed: Vec<(bool, u32, Upstream)> = Vec::with_capacity(hosts.len());
        for u in hosts.drain(..) {
            let s = self.find(&u, mark);
            let down = s.is_some_and(|s| s.down(now));
            let mut band = s.map_or(0, |s| s.band(now));
            match u {
                Upstream::Https(_) if !down => floor = floor.max(band),
                Upstream::Udp(_) => band = band.max(floor),
                _ => {}
            }
            keyed.push((down, band, u));
        }
        keyed.sort_by_key(|k| (k.0, k.1));
        hosts.extend(keyed.into_iter().map(|k| k.2));
    }

    pub(super) fn hedge(&self, u: &Upstream, mark: u32) -> Duration {
        match self.find(u, mark).and_then(|s| s.rtt) {
            Some((srtt, var)) => {
                Duration::from_millis(u64::from(srtt + 4 * var)).clamp(HEDGE_MIN, TRY_TIMEOUT)
            }
            None => HEDGE_UNKNOWN,
        }
    }

    pub(super) fn all_down(&self, hosts: &[Upstream], mark: u32, now: Instant) -> bool {
        !hosts.is_empty()
            && hosts
                .iter()
                .all(|u| self.find(u, mark).is_some_and(|s| s.down(now)))
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
    #[cfg(test)]
    pub(super) fn down_for(&self, u: &Upstream, mark: u32, now: Instant) -> Option<Duration> {
        let s = self.find(u, mark)?;
        s.down_until
            .map(|t| t.saturating_duration_since(now))
            .filter(|d| !d.is_zero())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp(n: u8) -> Upstream {
        Upstream::Udp(([192, 0, 2, n], 53).into())
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let mut s = Scores::default();
        let mut now = Instant::now();
        let u = udp(1);
        s.fail(&u, 0, now, Count::Timeout);
        assert_eq!(s.down_for(&u, 0, now), None);
        let mut seen = Vec::new();
        for _ in 0..8 {
            s.fail(&u, 0, now, Count::Timeout);
            let d = s.down_for(&u, 0, now).expect("down");
            s.fail(&u, 0, now + d / 2, Count::Timeout);
            assert_eq!(s.down_for(&u, 0, now), Some(d));
            seen.push(d.as_secs());
            now += d;
            assert_eq!(s.down_for(&u, 0, now), None);
        }
        assert_eq!(seen, [2, 4, 8, 16, 32, 64, 64, 64]);
        s.ok(&u, 0, None, now);
        s.fail(&u, 0, now, Count::Timeout);
        assert_eq!(s.down_for(&u, 0, now), None);
    }

    #[test]
    fn the_table_is_bounded_and_forgets_the_least_recent() {
        let mut s = Scores::default();
        let t0 = Instant::now();
        for n in 0..40u8 {
            s.ok(
                &udp(n),
                0,
                Some(Duration::from_millis(5)),
                t0 + Duration::from_secs(n.into()),
            );
        }
        assert_eq!(s.len(), MAX);
        assert!(s.find(&udp(7), 0).is_none());
        assert!(s.find(&udp(8), 0).is_some());
        assert!(s.find(&udp(39), 7).is_none());
    }

    #[test]
    fn hedge_follows_the_measured_round_trip() {
        let mut s = Scores::default();
        let now = Instant::now();
        let u = udp(1);
        assert_eq!(s.hedge(&u, 0), HEDGE_UNKNOWN);
        s.ok(&u, 0, Some(Duration::from_millis(10)), now);
        assert_eq!(s.hedge(&u, 0), HEDGE_MIN);
        for _ in 0..20 {
            s.ok(&u, 0, Some(Duration::from_millis(300)), now);
        }
        let h = s.hedge(&u, 0);
        assert!(h > Duration::from_millis(280) && h < Duration::from_millis(700));
        for _ in 0..20 {
            s.ok(&u, 0, Some(Duration::from_secs(30)), now);
        }
        assert_eq!(s.hedge(&u, 0), TRY_TIMEOUT);
    }

    #[test]
    fn plain_targets_stay_behind_a_working_doh_target() {
        let doh = Upstream::Https(std::sync::Arc::new(
            crate::config::Https::parse("https://dns.example/dq", Vec::new()).expect("url"),
        ));
        let mut s = Scores::default();
        let now = Instant::now();
        s.ok(&doh, 0, Some(Duration::from_millis(80)), now);
        s.ok(&udp(1), 0, Some(Duration::from_millis(5)), now);
        let list = || vec![doh.clone(), udp(1)];
        let mut hosts = list();
        s.order(&mut hosts, 0, now);
        assert_eq!(hosts, list());
        s.fail(&doh, 0, now, Count::DohFailed);
        s.fail(&doh, 0, now, Count::DohFailed);
        let mut hosts = list();
        s.order(&mut hosts, 0, now);
        assert_eq!(hosts, [udp(1), doh.clone()]);
        let mut hosts = list();
        s.order(&mut hosts, 0, now + Duration::from_secs(3));
        assert_eq!(hosts, list());
    }
}
