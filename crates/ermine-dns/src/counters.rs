//! Forwarder counters since start, for the metrics.
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Count {
    Local,
    Cached,
    Stale,
    Forwarded,
    /// Failed: the upstreams' own error reply, relayed.
    UpstreamError,
    /// Failed: no upstream answered.
    NoAnswer,
    /// Failed: our own verdict (malformed, no route, no upstream, no room).
    Refused,
    /// Failed: dropped by us (eviction, shutdown).
    Dropped,
    Timeout,
    DohFailed,
    /// A resolver lost a race to one asked after it.
    Lost,
    /// A second resolver was asked while the first was still awaited.
    Hedged,
    Prefetched,
    /// Queries of exit node clients: taken, and refused for who asked.
    Peer,
    PeerDenied,
}

const QUERIES: [(Count, &str, &str); 8] = [
    (Count::Local, "local", ""),
    (Count::Cached, "cached", ""),
    (Count::Stale, "stale", ""),
    (Count::Forwarded, "forwarded", ""),
    (Count::UpstreamError, "failed", "upstream-error"),
    (Count::NoAnswer, "failed", "no-answer"),
    (Count::Refused, "failed", "refused"),
    (Count::Dropped, "failed", "dropped"),
];
const UPSTREAM: [(Count, &str, &str); 5] = [
    (Count::Timeout, "failed", "timeout"),
    (Count::DohFailed, "failed", "doh"),
    (Count::Lost, "failed", "lost"),
    (Count::Hedged, "hedged", ""),
    (Count::Prefetched, "prefetched", ""),
];

// usize: mipsel has no 64-bit atomics; a wrap reads as a counter reset.
static COUNTS: [AtomicUsize; 15] = [const { AtomicUsize::new(0) }; 15];

#[inline]
pub(crate) fn add(what: Count, n: usize) {
    COUNTS[what as usize].fetch_add(n, Relaxed);
}

fn read(what: Count) -> usize {
    COUNTS[what as usize].load(Relaxed)
}

/// Client queries by how they were answered, and why one failed ("" otherwise).
pub fn queries() -> [(&'static str, &'static str, usize); 8] {
    QUERIES.map(|(what, name, reason)| (name, reason, read(what)))
}

pub fn exit_clients() -> [(&'static str, &'static str, usize); 2] {
    [
        ("taken", "", read(Count::Peer)),
        ("denied", "", read(Count::PeerDenied)),
    ]
}

pub fn upstream() -> [(&'static str, &'static str, usize); 5] {
    UPSTREAM.map(|(what, name, reason)| (name, reason, read(what)))
}
