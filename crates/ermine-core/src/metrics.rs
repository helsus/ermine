//! Prometheus text exposition 0.0.4, and the process-wide values that only the metrics read.
//! Nothing here runs per packet.
use std::fmt::{Display, Write as _};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
}

pub struct Exposition<'a> {
    out: &'a mut String,
    name: &'static str,
}

impl<'a> Exposition<'a> {
    pub fn new(out: &'a mut String) -> Self {
        Self { out, name: "" }
    }

    pub fn family(&mut self, name: &'static str, kind: Kind, help: &str) -> &mut Self {
        self.name = name;
        self.out.push_str("# HELP ");
        self.out.push_str(name);
        self.out.push(' ');
        for c in help.chars() {
            match c {
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                c => self.out.push(c),
            }
        }
        let kind = match kind {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
        };
        let _ = writeln!(self.out, "\n# TYPE {name} {kind}");
        self
    }

    /// A sample of the family last begun.
    pub fn sample(&mut self, labels: &[(&str, &str)], value: impl Display) -> &mut Self {
        self.out.push_str(self.name);
        if !labels.is_empty() {
            self.out.push('{');
            for (i, (key, value)) in labels.iter().enumerate() {
                if i > 0 {
                    self.out.push(',');
                }
                self.out.push_str(key);
                self.out.push_str("=\"");
                escape_label(self.out, value);
                self.out.push('"');
            }
            self.out.push('}');
        }
        let _ = writeln!(self.out, " {value}");
        self
    }

    pub fn single(&mut self, name: &'static str, kind: Kind, help: &str, value: impl Display) {
        self.family(name, kind, help).sample(&[], value);
    }
}

fn escape_label(out: &mut String, value: &str) {
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
}

use crate::log::Level;

const LEVELS: [Level; 4] = [Level::Error, Level::Warn, Level::Info, Level::Debug];

// usize: mipsel has no 64-bit atomics; a wrap reads as a counter reset.
static LOG_EVENTS: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];

#[inline]
pub fn log_event(level: Level) {
    LOG_EVENTS[level as usize].fetch_add(1, Relaxed);
}

pub fn log_events() -> [(&'static str, usize); 4] {
    LEVELS.map(|level| (level.name(), LOG_EVENTS[level as usize].load(Relaxed)))
}

static SPINS: std::sync::Mutex<Vec<(&'static str, usize)>> = std::sync::Mutex::new(Vec::new());

pub fn spin_throttled(thread: &'static str) {
    let mut spins = crate::small::lock(&SPINS);
    match spins.iter_mut().find(|(t, _)| *t == thread) {
        Some((_, n)) => *n += 1,
        None => spins.push((thread, 1)),
    }
}

pub fn spin_throttles() -> Vec<(&'static str, usize)> {
    crate::small::lock(&SPINS).clone()
}

struct Build {
    started: Instant,
    features: String,
}

static BUILD: OnceLock<Build> = OnceLock::new();
static ADVERTISED_ROUTES: AtomicUsize = AtomicUsize::new(0);

pub fn start(features: &[&str]) {
    let _ = BUILD.set(Build {
        started: Instant::now(),
        features: features.join(","),
    });
}

pub fn started() -> Option<Instant> {
    BUILD.get().map(|b| b.started)
}

pub fn features() -> &'static str {
    BUILD.get().map_or("", |b| b.features.as_str())
}

pub fn set_advertised_routes(n: usize) {
    ADVERTISED_ROUTES.store(n, Relaxed);
}

pub fn advertised_routes() -> usize {
    ADVERTISED_ROUTES.load(Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_escape_help_and_labels() {
        let mut out = String::new();
        Exposition::new(&mut out)
            .family("x_total", Kind::Counter, "a \\ b\nc \"q\"")
            .sample(&[("peer", "a\"b\\c\nd"), ("path", "derp")], 7_u64)
            .sample(&[], 0.5_f64);
        assert_eq!(
            out,
            "# HELP x_total a \\\\ b\\nc \"q\"\n# TYPE x_total counter\n\
             x_total{peer=\"a\\\"b\\\\c\\nd\",path=\"derp\"} 7\nx_total 0.5\n"
        );
    }

    #[test]
    fn log_events_count_by_level() {
        let before = log_events();
        log_event(Level::Warn);
        log_event(Level::Warn);
        let after = log_events();
        assert_eq!(after[1].0, "warn");
        assert!(after[1].1 >= before[1].1 + 2);
    }
}
