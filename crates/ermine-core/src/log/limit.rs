//! Rate limits: a burst per callsite and window, then a "suppressed N" summary; and a
//! per-minute budget for syslog. Time is a parameter (seconds), so tests need no sleeping.
use super::Level;

const SLOTS: usize = 32;
const KEEP: usize = 160;
/// Syslog lines per minute; ndm keeps about 4000.
pub(super) const BUDGET: u32 = 300;

pub(super) const fn rule(level: Level) -> (u64, u32) {
    match level {
        Level::Debug => (1, 20),
        _ => (60, 10),
    }
}

#[derive(Debug, Default)]
struct Slot {
    key: usize,
    level: Option<Level>,
    start: u64,
    count: u32,
    suppressed: u32,
    text: String,
}

impl Slot {
    fn summary(&mut self, out: &mut Vec<(Level, String)>) {
        if let Some(level) = self.level
            && self.suppressed > 0
        {
            out.push((
                level,
                format!("suppressed {} like: {}", self.suppressed, self.text),
            ));
            self.suppressed = 0;
        }
    }

    fn keep(&mut self, text: &str) {
        self.text.clear();
        self.text.push_str(&text[..text.floor_char_boundary(KEEP)]);
    }
}

/// The first `burst` lines of a window go out. The rest are counted, and reported by the first
/// check after the window.
#[derive(Debug)]
pub(super) struct Limiter {
    slots: Vec<Slot>,
}

impl Limiter {
    pub(super) const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    pub(super) fn keep(&mut self, key: usize, text: &str) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.key == key) {
            slot.keep(text);
        }
    }

    pub(super) fn check(
        &mut self,
        now: u64,
        key: usize,
        level: Level,
        out: &mut Vec<(Level, String)>,
    ) -> bool {
        if self.slots.is_empty() {
            self.slots.resize_with(SLOTS, Slot::default);
        }
        for slot in &mut self.slots {
            if let Some(l) = slot.level
                && now.saturating_sub(slot.start) >= rule(l).0
            {
                slot.summary(out);
            }
        }
        let (window, burst) = rule(level);
        if let Some(slot) = self.slots.iter_mut().find(|s| s.key == key) {
            if now.saturating_sub(slot.start) >= window {
                (slot.start, slot.count) = (now, 0);
            }
            if slot.count >= burst {
                slot.suppressed = slot.suppressed.saturating_add(1);
                return false;
            }
            slot.count += 1;
            slot.level = Some(level);
            return true;
        }
        let at = (0..SLOTS)
            .min_by_key(|&i| {
                let s = &self.slots[i];
                (s.key != 0, s.suppressed != 0, s.start)
            })
            .unwrap_or(0);
        let slot = &mut self.slots[at];
        slot.summary(out);
        *slot = Slot {
            key,
            level: Some(level),
            start: now,
            count: 1,
            suppressed: 0,
            text: std::mem::take(&mut slot.text),
        };
        true
    }
}

#[derive(Debug, Default)]
pub(super) struct Budget {
    minute: u64,
    used: u32,
    dropped: u32,
}

impl Budget {
    pub(super) const fn new() -> Self {
        Self {
            minute: 0,
            used: 0,
            dropped: 0,
        }
    }

    pub(super) fn take(&mut self, now: u64, limit: u32) -> (bool, Option<u32>) {
        let minute = now / 60;
        let mut report = None;
        if minute != self.minute {
            if self.dropped > 0 {
                report = Some(self.dropped);
                self.used = 1;
            } else {
                self.used = 0;
            }
            (self.minute, self.dropped) = (minute, 0);
        }
        if self.used < limit {
            self.used += 1;
            (true, report)
        } else {
            self.dropped = self.dropped.saturating_add(1);
            (false, report)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admit_raw(
        l: &mut Limiter,
        now: u64,
        key: usize,
        level: Level,
        text: &str,
        out: &mut Vec<(Level, String)>,
    ) -> bool {
        let ok = l.check(now, key, level, out);
        if ok {
            l.keep(key, text);
        }
        ok
    }

    fn admit(l: &mut Limiter, now: u64, key: usize, text: &str) -> (bool, Vec<String>) {
        let mut out = Vec::new();
        let ok = admit_raw(l, now, key, Level::Warn, text, &mut out);
        (ok, out.into_iter().map(|(_, t)| t).collect())
    }

    #[test]
    fn a_callsite_bursts_then_collapses_whatever_its_text() {
        let mut l = Limiter::new();
        let (_, burst) = rule(Level::Warn);
        for n in 0..burst {
            assert_eq!(admit(&mut l, 0, 1, &format!("down {n}")), (true, vec![]));
        }
        for t in 1..50 {
            assert_eq!(admit(&mut l, t, 1, &format!("down {t}")), (false, vec![]));
        }
        assert!(admit(&mut l, 2, 2, "other").0);
        let (ok, due) = admit(&mut l, 70, 2, "other");
        assert!(ok);
        assert_eq!(due, ["suppressed 49 like: down 9"]);
        assert_eq!(admit(&mut l, 71, 1, "down again"), (true, vec![]));
    }

    #[test]
    fn debug_windows_are_a_second() {
        let mut l = Limiter::new();
        let mut out = Vec::new();
        let admitted = (0..100)
            .filter(|_| admit_raw(&mut l, 5, 7, Level::Debug, "drop", &mut out))
            .count();
        assert_eq!(admitted, 20);
        assert!(admit_raw(&mut l, 6, 7, Level::Debug, "drop", &mut out));
        assert_eq!(out, [(Level::Debug, "suppressed 80 like: drop".into())]);
    }

    #[test]
    fn full_table_keeps_pending_counts() {
        let mut l = Limiter::new();
        let mut out = Vec::new();
        for _ in 0..rule(Level::Info).1 {
            assert!(admit_raw(&mut l, 0, 1, Level::Info, "m", &mut out));
        }
        assert!(!admit_raw(&mut l, 1, 1, Level::Info, "m", &mut out));
        for key in 2..=3 * SLOTS {
            assert!(admit_raw(&mut l, 2, key, Level::Info, "fresh", &mut out));
        }
        assert!(out.is_empty(), "{out:?}");
        assert!(admit_raw(&mut l, 61, 999, Level::Info, "later", &mut out));
        assert_eq!(out, [(Level::Info, "suppressed 1 like: m".into())]);
    }

    #[test]
    fn budget_caps_a_minute_and_reports_the_rest() {
        let mut b = Budget::new();
        let sent = (0..10).filter(|_| b.take(5, 4).0).count();
        assert_eq!(sent, 4);
        assert_eq!(b.take(59, 4), (false, None));
        assert_eq!(b.take(61, 4), (true, Some(7)));
        assert_eq!(b.take(62, 4), (true, None));
        assert_eq!(b.take(63, 4), (true, None));
        assert_eq!(b.take(64, 4), (false, None));
        assert_eq!(b.take(200, 4), (true, Some(1)));
    }
}
