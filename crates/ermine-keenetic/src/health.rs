//! One health warning for every Keenetic integration that is off or failing.
use ermine_core::health::{self, Warnable};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Area {
    Interface,
    WebUi,
    Main,
    Exits,
    NameServers,
    Unserved,
    Coverage,
}

static ISSUES: Mutex<Vec<(Area, String)>> = Mutex::new(Vec::new());

pub fn report(area: Area, issue: Option<String>) {
    let mut issues = crate::lock(&ISSUES);
    if set_keyed(&mut issues, area, issue, |t| {
        tracing::warn!("keenetic: {t}");
    }) {
        let detail = (!issues.is_empty()).then(|| detail(&issues));
        health::set_detail(Warnable::Keenetic, detail.as_deref());
    }
}

// Sets or clears the value at `key`, kept sorted by key; logs a new value before storing it.
// False when nothing changed.
pub(crate) fn set_keyed<K: Copy + Ord>(
    list: &mut Vec<(K, String)>,
    key: K,
    value: Option<String>,
    log: impl FnOnce(&str),
) -> bool {
    if list.iter().find(|(k, _)| *k == key).map(|(_, v)| v) == value.as_ref() {
        return false;
    }
    list.retain(|(k, _)| *k != key);
    if let Some(value) = value {
        log(&value);
        list.push((key, value));
        list.sort_by_key(|(k, _)| *k);
    }
    true
}

fn detail(issues: &[(Area, String)]) -> String {
    let texts: Vec<&str> = issues.iter().map(|i| i.1.as_str()).collect();
    format!("Keenetic: {}", texts.join("; "))
}

const FIRST: Duration = Duration::from_secs(3);
pub const MAX_DELAY: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug)]
pub struct Backoff {
    delay: ermine_core::backoff::Backoff,
    next: Option<Instant>,
}

impl Backoff {
    pub const fn new() -> Self {
        Self {
            delay: ermine_core::backoff::Backoff::new(FIRST, MAX_DELAY),
            next: None,
        }
    }

    pub fn due(&self, now: Instant) -> bool {
        self.next.is_none_or(|n| now >= n)
    }

    pub fn next(&self) -> Option<Instant> {
        self.next
    }

    pub fn failed(&mut self, now: Instant) -> Duration {
        let wait = self.delay.step();
        self.next = Some(now + wait);
        wait
    }

    pub fn succeeded(&mut self) {
        *self = Self::new();
    }
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_five_minutes_and_resets() {
        let mut b = Backoff::default();
        let now = Instant::now();
        assert!(b.due(now));
        let waits: Vec<u64> = (0..10).map(|_| b.failed(now).as_secs()).collect();
        assert_eq!(waits, [3, 6, 12, 24, 48, 96, 192, 300, 300, 300]);
        assert!(!b.due(now + Duration::from_secs(299)));
        assert!(b.due(now + MAX_DELAY));
        b.succeeded();
        assert!(b.due(now));
        assert_eq!(b.failed(now), FIRST);
    }

    fn issues() -> Vec<String> {
        ISSUES
            .lock()
            .map_or_default(|i| i.iter().map(|i| i.1.clone()).collect())
    }

    #[test]
    fn issues_join_in_a_fixed_order_and_clear() {
        assert_eq!(
            detail(&[(Area::WebUi, "a".to_owned()), (Area::Exits, "b".to_owned())]),
            "Keenetic: a; b"
        );
        report(Area::Exits, Some("exits fail".to_owned()));
        report(Area::Interface, Some("no OpkgTun".to_owned()));
        let held = issues();
        let at = |s: &str| held.iter().position(|i| i == s);
        assert!(at("no OpkgTun") < at("exits fail") && at("no OpkgTun").is_some());
        report(Area::Exits, None);
        report(Area::Interface, None);
        assert!(
            !issues()
                .iter()
                .any(|i| i == "no OpkgTun" || i == "exits fail")
        );
    }
}
