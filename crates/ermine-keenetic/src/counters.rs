//! Counters for idle work: ndm requests, helper RPCs, events.
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

// The first matching prefix wins; the last entry takes the rest.
const NDM: [(&str, &str); 12] = [
    ("show running-config", "show running-config"),
    ("show last-change", "show last-change"),
    ("show rc ", "show rc"),
    ("show ip policy", "show ip policy"),
    ("show ip name-server", "show ip name-server"),
    ("show interface", "show interface"),
    ("show version", "show version"),
    ("show ", "show other"),
    ("interface ", "interface"),
    ("no ", "no"),
    ("ip ", "ip"),
    ("", "other"),
];
const JOBS: [&str; 6] = ["dns", "lan", "main", "kick", "exits", "other"];
const SOURCES: [&str; crate::events::NAMES.len()] = crate::events::NAMES;

// usize: mipsel has no 64-bit atomics; a wrap reads as a counter reset.
static NDM_REQUESTS: [AtomicUsize; NDM.len()] = [const { AtomicUsize::new(0) }; NDM.len()];
static HELPER_RPCS: AtomicUsize = AtomicUsize::new(0);
static EVENTS: [AtomicUsize; SOURCES.len()] = [const { AtomicUsize::new(0) }; SOURCES.len()];
static JOB_TURNS: [AtomicUsize; JOBS.len()] = [const { AtomicUsize::new(0) }; JOBS.len()];

pub(crate) fn ndm_request(cmd: &str) {
    let at = NDM
        .iter()
        .position(|(prefix, _)| cmd.starts_with(prefix))
        .unwrap_or(NDM.len() - 1);
    NDM_REQUESTS[at].fetch_add(1, Relaxed);
}

pub(crate) fn helper_rpc() {
    HELPER_RPCS.fetch_add(1, Relaxed);
}

pub(crate) fn event(source: usize) {
    EVENTS[source].fetch_add(1, Relaxed);
}

pub(crate) fn job_turn(name: &str) {
    let at = JOBS
        .iter()
        .position(|j| *j == name)
        .unwrap_or(JOBS.len() - 1);
    JOB_TURNS[at].fetch_add(1, Relaxed);
}

fn read<const N: usize>(
    names: [&'static str; N],
    cells: &[AtomicUsize; N],
) -> [(&'static str, usize); N] {
    std::array::from_fn(|i| (names[i], cells[i].load(Relaxed)))
}

pub fn ndm_requests() -> [(&'static str, usize); NDM.len()] {
    read(NDM.map(|(_, name)| name), &NDM_REQUESTS)
}

pub fn helper_rpcs() -> usize {
    HELPER_RPCS.load(Relaxed)
}

pub fn events() -> [(&'static str, usize); SOURCES.len()] {
    read(SOURCES, &EVENTS)
}

pub fn job_turns() -> [(&'static str, usize); JOBS.len()] {
    read(JOBS, &JOB_TURNS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(name: &str) -> usize {
        ndm_requests()
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |(_, c)| *c)
    }

    #[test]
    fn requests_count_by_class() {
        let (rc, other) = (get("show running-config"), get("other"));
        ndm_request("show running-config");
        ndm_request("show rc ip policy");
        ndm_request("whatever");
        assert_eq!(get("show running-config"), rc + 1);
        assert_eq!(get("other"), other + 1);
        assert!(get("show rc") >= 1);
    }
}
