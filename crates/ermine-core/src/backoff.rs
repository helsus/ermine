//! Exponential backoff: `min`, doubling up to `max`, until a reset.
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    min: Duration,
    max: Duration,
    next: Duration,
}

impl Backoff {
    pub const fn new(min: Duration, max: Duration) -> Self {
        Self {
            min,
            max,
            next: min,
        }
    }

    pub fn step(&mut self) -> Duration {
        let delay = self.next;
        self.next = delay.saturating_mul(2).min(self.max);
        delay
    }

    pub fn reset(&mut self) {
        self.next = self.min;
    }

    pub fn max(&self) -> Duration {
        self.max
    }

    pub fn min(&self) -> Duration {
        self.min
    }
}

static CLOCK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The clock was set (NTP after a start without it): dials that failed on certificate times
/// retry now instead of waiting out their backoff.
pub fn clock_set() {
    CLOCK.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    WATCHERS.run();
}

static WATCHERS: crate::poll::Hooks = crate::poll::Hooks::new();
pub fn watch_clock(hook: &crate::poll::Hook) {
    WATCHERS.add(hook);
}

pub fn clock_epoch() -> usize {
    CLOCK.load(std::sync::atomic::Ordering::Acquire)
}

pub fn jittered(delay: Duration) -> Duration {
    let spread = u64::try_from(delay.as_millis() / 4).unwrap_or(0).max(1);
    let mut seed = [0; 8];
    let random = ermine_crypto::random::fill(&mut seed).map_or(0, |()| u64::from_le_bytes(seed));
    delay + Duration::from_millis(random % spread)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_to_the_cap_and_resets() {
        let mut b = Backoff::new(Duration::from_secs(2), Duration::from_secs(60));
        let steps: Vec<u64> = (0..7).map(|_| b.step().as_secs()).collect();
        assert_eq!(steps, [2, 4, 8, 16, 32, 60, 60]);
        b.reset();
        assert_eq!(b.step(), Duration::from_secs(2));
        let j = jittered(Duration::from_secs(4));
        assert!(j >= Duration::from_secs(4) && j <= Duration::from_secs(5));
    }

    #[test]
    fn clock_set_moves_the_epoch_and_runs_hooks() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};
        let n = Arc::new(AtomicU32::new(0));
        let seen = Arc::clone(&n);
        let hook: crate::poll::Hook = Arc::new(move || {
            seen.fetch_add(1, Ordering::AcqRel);
        });
        watch_clock(&hook);
        let e = clock_epoch();
        clock_set();
        assert!(clock_epoch() > e);
        assert!(n.load(Ordering::Acquire) >= 1);
    }
}
