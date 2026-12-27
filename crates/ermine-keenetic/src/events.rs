//! Triggers for the `er-ndm` jobs, and generations that mark cached ndm reads as stale.
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

pub(crate) type Trig = u32;

pub(crate) const WAKE: Trig = 1;
pub(crate) const LINK: Trig = 1 << 1;
/// ndm rewrote filter or nat (netfilter.d hook).
pub(crate) const NETFILTER: Trig = 1 << 2;
/// ndm's WAN selection changed (wan.d hook).
pub(crate) const WAN: Trig = 1 << 3;
pub(crate) const TIME: Trig = 1 << 4;
pub(crate) const NDNPROXY: Trig = 1 << 5;
pub(crate) const STATUS: Trig = 1 << 6;
/// Every hook class: an unknown hook file or a lost inotify queue.
pub(crate) const HOOKS: Trig = NETFILTER | WAN | TIME;
/// What may come with a change of ndm's config: cached ndm reads are stale.
pub(crate) const CONFIG_CHANGE: Trig = NETFILTER | NDNPROXY | STATUS;

/// Handled at once: no settle time, no storm cap.
pub(crate) const PROMPT: Trig = WAN | TIME | STATUS;

pub(crate) const NAMES: [&str; 7] = [
    "poke",
    "link",
    "netfilter",
    "wan",
    "time",
    "ndnproxy",
    "status",
];

static PENDING: AtomicU32 = AtomicU32::new(0);
pub(crate) const GEN_CONFIG: usize = 0;
pub(crate) const GEN_LINK: usize = 1;
pub(crate) const GEN_STATUS: usize = 2;
pub(crate) const GEN_OTHER: usize = 3;
pub(crate) const GEN_CLOCK: usize = 4;
pub(crate) const GEN_ANY: usize = 5;
const MASKS: [Trig; 6] = [
    CONFIG_CHANGE,
    LINK,
    STATUS,
    !(WAKE | CONFIG_CHANGE),
    TIME,
    !WAKE,
];
static GENS: [AtomicUsize; 6] = [const { AtomicUsize::new(0) }; 6];
static WAKER: OnceLock<ermine_core::poll::Wake> = OnceLock::new();

pub(crate) fn waker() -> Option<&'static ermine_core::poll::Wake> {
    if WAKER.get().is_none()
        && let Ok(wake) = ermine_core::poll::Wake::new()
    {
        let _ = WAKER.set(wake);
    }
    WAKER.get()
}

pub(crate) fn notify(t: Trig) {
    raise(t);
    if let Some(w) = WAKER.get() {
        w.wake();
    }
}

/// Without a wake: `er-ndm` itself takes the bits next.
pub(crate) fn raise(t: Trig) {
    for (mask, g) in MASKS.iter().zip(&GENS) {
        if t & mask != 0 {
            g.fetch_add(1, Ordering::AcqRel);
        }
    }
    for bit in 0..NAMES.len() {
        if t & (1 << bit) != 0 {
            crate::counters::event(bit);
        }
    }
    PENDING.fetch_or(t, Ordering::AcqRel);
}

pub(crate) fn take() -> Trig {
    PENDING.swap(0, Ordering::AcqRel)
}

pub(crate) fn generation(i: usize) -> usize {
    GENS[i].load(Ordering::Acquire)
}

// Config and link generations at the last settled burst, read as one; mipsel has no 64-bit atomic.
static SETTLED: std::sync::Mutex<(usize, usize)> = std::sync::Mutex::new((0, 0));

pub(crate) fn settle_generations() {
    *crate::lock(&SETTLED) = (generation(GEN_CONFIG), generation(GEN_LINK));
}

/// Lets a reader ask ndm once per burst.
pub(crate) fn settled_generations() -> (usize, usize) {
    *crate::lock(&SETTLED)
}

pub(crate) fn settle(t: Trig) -> Duration {
    let ms = if t & NDNPROXY != 0 {
        300
    } else if t & NETFILTER != 0 {
        250
    } else if t & LINK != 0 {
        200
    } else {
        0
    };
    Duration::from_millis(ms)
}

/// The longest wait from a burst's first event to its jobs, doubled for each capped burst in a row.
pub(crate) const STORM_CAP: Duration = Duration::from_secs(2);
/// The most doublings: 32 s.
pub(crate) const STORM_MAX: u8 = 4;

pub(crate) fn storm_cap(storm: u8) -> Duration {
    STORM_CAP * (1 << storm.min(STORM_MAX))
}

pub(crate) fn of_hook(name: &[u8]) -> Trig {
    match name {
        b"iptables.filter" | b"iptables.nat" | b"ip6tables.filter" | b"ip6tables.nat"
        | b"rewrite" => NETFILTER,
        b"wan" => WAN,
        b"time" => TIME,
        _ => HOOKS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_names_map_to_their_trigger() {
        assert_eq!(of_hook(b"iptables.nat"), NETFILTER);
        assert_eq!(of_hook(b"rewrite"), NETFILTER);
        assert_eq!(of_hook(b"wan"), WAN);
        assert_eq!(of_hook(b"time"), TIME);
        assert_eq!(of_hook(b"050-ermine-event.sh"), HOOKS);
        assert_eq!(NAMES.len(), (STATUS.trailing_zeros() + 1) as usize);
    }

    #[test]
    fn generations_move_with_their_source() {
        let l = generation(GEN_LINK);
        let any = generation(GEN_ANY);
        raise(WAKE);
        assert_eq!(generation(GEN_ANY), any);
        let (other, clock) = (generation(GEN_OTHER), generation(GEN_CLOCK));
        raise(NETFILTER);
        assert_eq!(
            (generation(GEN_OTHER), generation(GEN_CLOCK)),
            (other, clock)
        );
        let c = generation(GEN_CONFIG);
        raise(TIME | WAN);
        assert_eq!((generation(GEN_CONFIG), generation(GEN_LINK)), (c, l));
        assert!(generation(GEN_OTHER) > other && generation(GEN_CLOCK) > clock);
        assert!(generation(GEN_ANY) > any);
        raise(NDNPROXY | LINK);
        assert!(generation(GEN_CONFIG) > c && generation(GEN_LINK) > l);
        assert_ne!(take() & (TIME | WAN), 0);
        let settled = settled_generations();
        raise(NETFILTER | LINK);
        assert_eq!(settled_generations(), settled);
        settle_generations();
        assert_eq!(
            settled_generations(),
            (generation(GEN_CONFIG), generation(GEN_LINK))
        );
    }

    #[test]
    fn settle_follows_the_slowest_source() {
        assert_eq!(settle(WAN), Duration::ZERO);
        assert_eq!(settle(LINK | NETFILTER), Duration::from_millis(250));
        assert_eq!(settle(NDNPROXY | LINK), Duration::from_millis(300));
        assert_eq!(storm_cap(0), STORM_CAP);
        assert_eq!(storm_cap(9), Duration::from_secs(32));
    }
}
