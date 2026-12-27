//! `CoDel` for the receive queue and the send pipeline: shed datagrams that waited too long, spaced
//! by the control law.

use std::sync::LazyLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    pub enabled: bool,
    /// Lowest standing-queue delay in ns. Slow CPUs raise it unless `fixed`.
    pub target_ns: u64,
    /// Delay above target this long (ns) starts dropping; spacing is interval/sqrt(count).
    pub interval_ns: u64,
    /// Target and interval used as is, without the service-time floor.
    pub fixed: bool,
    /// While dropping, delay above this many targets is shed at once (flood backstop).
    pub limit_k: u64,
}

const SERVICE_K: u64 = 2;
const INTERVAL_K: u64 = 8;

const MEMORY_INTERVALS: u64 = 16;
/// Delays above this (ns) are a clock step, not a queue.
const MAX_NS: u64 = 10_000_000_000;

impl Tuning {
    /// For the send pipeline. A window of data can sit there, so the numbers fit Internet RTTs: a
    /// lower target costs throughput on long paths.
    pub fn send(enabled: bool) -> Self {
        Self {
            enabled,
            target_ns: 25_000_000,
            interval_ns: 100_000_000,
            fixed: true,
            limit_k: 1000,
        }
    }
}
impl Default for Tuning {
    fn default() -> Self {
        Self {
            enabled: true,
            target_ns: 500_000,
            interval_ns: 1_000_000,
            fixed: false,
            limit_k: 8,
        }
    }
}

pub struct Sojourn {
    tune: Tuning,
    first_above: u64,
    drop_next: u64,
    count: u32,
    last_count: u32,
    dropping: bool,
    service: u64,
    target: u64,
    interval: u64,
}
impl Default for Sojourn {
    fn default() -> Self {
        Self::new(Tuning::default())
    }
}
impl Sojourn {
    pub fn new(tune: Tuning) -> Self {
        Self {
            target: tune.target_ns,
            interval: tune.interval_ns,
            tune,
            first_above: 0,
            drop_next: 0,
            count: 0,
            last_count: 0,
            dropping: false,
            service: 0,
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn shed_all() -> Self {
        let mut s = Self::new(Tuning {
            target_ns: 1,
            interval_ns: 1,
            fixed: true,
            limit_k: 1,
            ..Tuning::default()
        });
        s.late(10, 10, 1);
        s.late(100, 100, 1);
        s
    }
    #[inline]
    pub fn observe(&mut self, ns: u64, packets: usize, full: usize) {
        if packets == 0 || !self.tune.enabled {
            return;
        }
        let scaled = if packets == full {
            ns
        } else {
            ns.saturating_mul(full as u64) / packets as u64
        };
        self.service = if self.service == 0 {
            scaled
        } else {
            (self.service - self.service / 8).saturating_add(scaled / 8)
        };
        if !self.tune.fixed {
            self.target = self
                .tune
                .target_ns
                .max(SERVICE_K.saturating_mul(self.service));
            self.interval = self
                .tune
                .interval_ns
                .max(INTERVAL_K.saturating_mul(self.service));
        }
    }
    #[inline]
    fn interval(&self) -> u64 {
        // A zero interval would shed every packet.
        self.interval.max(1)
    }
    fn next(&self, t: u64, count: u32) -> u64 {
        t.saturating_add(self.interval() / u64::from(count).isqrt().max(1))
    }
    #[inline]
    pub fn drained(&mut self) {
        self.first_above = 0;
        self.dropping = false;
    }
    #[inline]
    pub fn enabled(&self) -> bool {
        self.tune.enabled
    }
    /// Past the flood backstop, where a mark would not shrink the queue.
    #[inline]
    pub fn flooded(&self, wall: u64, stamp: u64) -> bool {
        self.dropping && wall.saturating_sub(stamp) >= self.tune.limit_k.saturating_mul(self.target)
    }
    /// True when a datagram stamped `stamp` should be dropped; `wall` (ns, REALTIME) only
    /// measures the delay, `now` (ns, monotonic) drives the schedule.
    pub fn late(&mut self, wall: u64, now: u64, stamp: u64) -> bool {
        if !self.tune.enabled {
            return false;
        }
        let delay = wall.saturating_sub(stamp);
        let over = (self.target..=MAX_NS).contains(&delay);
        if !over {
            self.drained();
            return false;
        }
        let ripe = if self.first_above == 0 {
            self.first_above = now.saturating_add(self.interval());
            false
        } else {
            now >= self.first_above
        };
        if self.dropping {
            if delay >= self.tune.limit_k.saturating_mul(self.target) {
                return true;
            }
            if now < self.drop_next {
                return false;
            }
            self.count = self.count.saturating_add(1);
            self.drop_next = self.next(self.drop_next, self.count);
            return true;
        }
        if !ripe {
            return false;
        }
        self.dropping = true;
        let delta = self.count.wrapping_sub(self.last_count);
        self.count = if delta > 1
            && now.saturating_sub(self.drop_next) < MEMORY_INTERVALS.saturating_mul(self.interval())
        {
            delta
        } else {
            1
        };
        self.last_count = self.count;
        self.drop_next = self.next(now, self.count);
        true
    }
}

/// Marks an ECN-capable IP packet Congestion Experienced, which `CoDel` prefers to a drop. False if
/// the packet isn't ECN-capable: the caller drops it.
pub fn mark_ce(packet: &mut [u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            match packet[1] & 3 {
                0 => return false,
                3 => return true,
                _ => (),
            }
            let old = u16::from_be_bytes([packet[0], packet[1]]);
            packet[1] |= 3;
            let new = u16::from_be_bytes([packet[0], packet[1]]);
            // RFC 1624 incremental update keeps a bad checksum bad.
            let check = u16::from_be_bytes([packet[10], packet[11]]);
            let sum = u32::from(!check) + u32::from(!old) + u32::from(new);
            let sum = (sum & 0xffff) + (sum >> 16);
            let [_, _, hi, lo] = ((sum & 0xffff) + (sum >> 16)).to_be_bytes();
            packet[10..12].copy_from_slice(&(!u16::from_be_bytes([hi, lo])).to_be_bytes());
            true
        }
        Some(6) if packet.len() >= 40 => {
            if packet[1] & 0x30 == 0 {
                return false;
            }
            packet[1] |= 0x30;
            true
        }
        _ => false,
    }
}

/// Not `rustix`: its `clock_gettime` returns garbage on static 32-bit musl.
pub fn mono_ns() -> u64 {
    mono_at(Instant::now())
}

/// `now` on the scale of `mono_ns`.
pub fn mono_at(now: Instant) -> u64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    u64::try_from(now.saturating_duration_since(*START).as_nanos()).unwrap_or(u64::MAX)
}

#[inline]
pub fn wall_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        d.as_secs()
            .saturating_mul(1_000_000_000)
            .saturating_add(u64::from(d.subsec_nanos()))
    })
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)] // Drop lists read better as emptiness.
mod tests {
    use super::*;
    use crate::tun::exit_nat::tests::ones;
    const MS: u64 = 1_000_000;

    #[test]
    fn the_monotonic_clock_counts_nanoseconds() {
        let (from, start) = (mono_ns(), Instant::now());
        std::thread::sleep(std::time::Duration::from_millis(20));
        let passed = mono_ns() - from;
        assert!(passed >= 20 * MS, "{passed}");
        assert!(passed <= u64::try_from(start.elapsed().as_nanos()).unwrap() + 10_000 * MS);
    }

    fn ipv4(tos: u8) -> [u8; 20] {
        let mut h = [
            0x45, tos, 0, 40, 0x12, 0x34, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        let check = !ones(&h, 0);
        h[10..12].copy_from_slice(&check.to_be_bytes());
        h
    }
    #[test]
    fn ecn_capable_packets_are_marked_with_a_valid_checksum() {
        for tos in [0x01, 0x02, 0xb9, 0xba, 0xfe] {
            let mut h = ipv4(tos);
            assert!(mark_ce(&mut h));
            assert_eq!(h[1], tos | 3);
            assert_eq!(ones(&h, 0), 0xffff, "tos {tos:#x}");
        }
        let mut ce = ipv4(0x03);
        assert!(mark_ce(&mut ce));
        assert_eq!(ce, ipv4(0x03));
        let mut plain = ipv4(0xb8);
        assert!(!mark_ce(&mut plain));
        assert_eq!(plain, ipv4(0xb8));
        let mut v6 = [0_u8; 40];
        v6[0] = 0x6b;
        v6[1] = 0x90;
        assert!(mark_ce(&mut v6));
        assert_eq!(v6[..2], [0x6b, 0xb0]);
        v6[1] = 0x80;
        assert!(!mark_ce(&mut v6));
        assert!(!mark_ce(&mut [0x45; 19]));
        assert!(!mark_ce(&mut []));
    }
    #[test]
    fn a_flood_is_dropped_even_when_marking() {
        let mut s = Sojourn::new(Tuning::send(true));
        for t in 1..=200 {
            s.late(60 * MS, t * MS, 0);
        }
        assert!(!s.flooded(60 * MS, 0));
        assert!(s.flooded(30_000 * MS, 0));
        assert!(!Sojourn::new(Tuning::send(true)).flooded(30_000 * MS, 0));
    }
    #[test]
    fn send_tuning_ignores_a_short_queue_and_sheds_a_standing_one() {
        assert!(!Sojourn::new(Tuning::send(false)).late(60 * MS, MS, 0));
        let mut s = Sojourn::new(Tuning::send(true));
        let mut drops = 0;
        for t in 1..=400 {
            drops += u32::from(s.late(20 * MS, t * MS, 0));
        }
        assert_eq!(drops, 0);
        for t in 401..=800 {
            drops += u32::from(s.late(60 * MS, t * MS, 0));
        }
        assert!((2..20).contains(&drops), "{drops}");
        assert!(!s.late(MS, 801 * MS, 0));
    }
    fn run(s: &mut Sojourn, from: u64, to: u64, step: u64, delay: u64) -> Vec<u64> {
        run_skew(s, from, to, step, delay, 0)
    }
    fn run_skew(s: &mut Sojourn, from: u64, to: u64, step: u64, delay: u64, skew: u64) -> Vec<u64> {
        let mut drops = Vec::new();
        let mut now = from;
        while now < to {
            if s.late(now + skew, now, now + skew - delay) {
                drops.push(now);
            }
            now += step;
        }
        drops
    }
    #[test]
    fn burst_below_interval_passes() {
        let mut s = Sojourn::default();
        assert_eq!(
            run(&mut s, 100 * MS, 100 * MS + MS / 2, MS / 10, 3 * MS),
            Vec::<u64>::new()
        );
        assert_eq!(
            run(&mut s, 101 * MS, 200 * MS, MS / 10, MS / 4),
            Vec::<u64>::new()
        );
    }
    #[test]
    fn drops_start_after_interval_and_tighten() {
        let mut s = Sojourn::default();
        let t0 = 100 * MS;
        let drops = run(&mut s, t0, t0 + 20 * MS, MS / 100, 3 * MS);
        assert!(
            drops[0] >= t0 + Tuning::default().interval_ns
                && drops[0] < t0 + Tuning::default().interval_ns + MS
        );
        let gaps: Vec<u64> = drops.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(
            gaps[0] >= Tuning::default().interval_ns * 7 / 10,
            "{gaps:?}"
        );
        assert!(gaps.windows(2).all(|g| g[1] <= g[0] + MS / 10));
        assert!(gaps.last().copied().unwrap_or(u64::MAX) < gaps[0] / 2);
        assert!(drops.len() < 400);
    }
    #[test]
    fn exits_below_target_and_remembers_count() {
        let mut s = Sojourn::default();
        let t0 = 100 * MS;
        let _first = run(&mut s, t0, t0 + 100 * MS, MS / 10, 3 * MS);
        let reached = s.count;
        assert!(reached > 3);
        let calm = t0 + 100 * MS;
        assert_eq!(
            run(&mut s, calm, calm + 2 * MS, MS / 10, MS / 4),
            Vec::<u64>::new()
        );
        assert!(!s.dropping);
        let again = run(&mut s, calm + 2 * MS, calm + 40 * MS, MS / 10, 3 * MS);
        assert!(!again.is_empty());
        assert!(s.count > 3, "{} after {reached}", s.count);
        let late = calm + 10_000 * MS;
        assert!(!s.late(late - MS, late - MS, late - MS - MS / 4));
        run(&mut s, late, late + 20 * MS, MS / 10, 3 * MS);
        assert_eq!(s.last_count, 1);
    }
    #[test]
    fn target_follows_service_time() {
        let mut s = Sojourn::default();
        assert_eq!(s.target, Tuning::default().target_ns);
        for _ in 0..200 {
            s.observe(4_500_000, 64, 64);
        }
        assert!(s.target > 8 * MS && s.target <= 9 * MS);
        assert!(s.interval() >= 30 * MS);
        assert_eq!(
            run(&mut s, 100 * MS, 600 * MS, MS / 10, 5 * MS),
            Vec::<u64>::new()
        );
        let mut t = Sojourn::default();
        t.observe(1_000_000, 16, 64);
        assert_eq!(t.service, 4_000_000);
        for _ in 0..400 {
            s.observe(30_000, 64, 64);
        }
        assert_eq!(s.target, Tuning::default().target_ns);
    }
    #[test]
    fn hand_set_target_and_interval_ignore_service_time() {
        let mut s = Sojourn::new(Tuning {
            target_ns: MS / 5,
            interval_ns: MS / 2,
            fixed: true,
            ..Tuning::default()
        });
        for _ in 0..200 {
            s.observe(4_500_000, 64, 64);
        }
        assert_eq!((s.target, s.interval()), (MS / 5, MS / 2));
    }
    #[test]
    fn deep_queue_is_shed_at_once() {
        let mut s = Sojourn::default();
        let t0 = 100 * MS;
        run(&mut s, t0, t0 + MS / 2, MS / 100, 2 * MS);
        run(&mut s, t0 + MS / 2, t0 + 3 * MS, MS / 100, 2 * MS);
        assert!(s.dropping);
        let deep = run(&mut s, t0 + 3 * MS, t0 + 4 * MS, MS / 100, 20 * MS);
        assert_eq!(deep.len(), 100);
    }
    #[test]
    fn drained_queue_cancels_dropping() {
        let mut s = Sojourn::default();
        let t0 = 100 * MS;
        assert!(!run(&mut s, t0, t0 + 20 * MS, MS / 100, 3 * MS).is_empty());
        s.drained();
        assert!(
            run(
                &mut s,
                t0 + 20 * MS,
                t0 + 20 * MS + MS / 2,
                MS / 100,
                3 * MS
            )
            .is_empty()
        );
    }
    #[test]
    fn disabled_never_drops() {
        let mut s = Sojourn::new(Tuning {
            enabled: false,
            ..Tuning::default()
        });
        assert_eq!(
            run(&mut s, 100 * MS, 400 * MS, MS / 10, 50 * MS),
            Vec::<u64>::new()
        );
    }
    #[test]
    fn schedule_ignores_wall_clock_offset() {
        let (mut a, mut b) = (Sojourn::default(), Sojourn::default());
        let t0 = 100 * MS;
        let plain = run_skew(&mut a, t0, t0 + 50 * MS, MS / 10, 3 * MS, 0);
        let stepped = run_skew(&mut b, t0, t0 + 50 * MS, MS / 10, 3 * MS, 7_000_000 * MS);
        assert!(!plain.is_empty());
        assert_eq!(plain, stepped);
    }
    #[test]
    fn ceilings_saturate() {
        let zero = Tuning {
            interval_ns: 0,
            fixed: true,
            ..Tuning::default()
        };
        assert_eq!(Sojourn::new(zero).interval(), 1);
        let mut s = Sojourn::new(Tuning::default());
        (s.dropping, s.count) = (true, u32::MAX);
        assert!(s.late(MS, u64::MAX, 0));
        assert_eq!((s.count, s.first_above), (u32::MAX, u64::MAX));
    }
    #[test]
    fn clock_step_is_ignored() {
        let mut s = Sojourn::default();
        let now = 100_000 * MS;
        assert_eq!(run(&mut s, now, now + 50 * MS, MS, now), Vec::<u64>::new());
        assert!(!s.late(now, now, now + MS));
    }
}
