//! Logging: `tracing` macros into ermine's own subscriber, with runtime level directives, rate
//! limits, a syslog or stderr sink and a ring of recent lines for `ermine log`.
pub mod filter;
mod limit;
mod line;
mod ring;
mod sink;
mod subscriber;

use std::sync::Once;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

pub use filter::Directives;
pub use sink::{Target, syslog_line};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Error = 3,
    Warn = 4,
    Info = 6,
    Debug = 7,
}

impl Level {
    fn prefix(self, journal: bool) -> &'static str {
        let marked = match self {
            Self::Error => "<3>error: ",
            Self::Warn => "<4>warning: ",
            Self::Info => "<6>",
            Self::Debug => "<7>debug: ",
        };
        if journal { marked } else { &marked[3..] }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

impl From<tracing::Level> for Level {
    fn from(level: tracing::Level) -> Self {
        match level {
            tracing::Level::ERROR => Self::Error,
            tracing::Level::WARN => Self::Warn,
            tracing::Level::INFO => Self::Info,
            _ => Self::Debug,
        }
    }
}

static SHARED: subscriber::Shared = subscriber::Shared::new();
static INSTALL: Once = Once::new();
static REQUESTED: AtomicU8 = AtomicU8::new(0);

/// Idempotent; call first thing in `main`.
pub fn install() {
    INSTALL.call_once(|| {
        if let Ok(stream) = std::env::var("JOURNAL_STREAM") {
            SHARED.detect_journal(&stream);
        }
        let level = std::env::var("ERMINE_LOG_LEVEL").ok();
        let parsed = level.as_deref().map(Directives::parse);
        if let Some(Ok(directives)) = &parsed {
            SHARED.set(directives.clone());
        }
        let _ = tracing::subscriber::set_global_default(subscriber::Subscriber(&SHARED));
        if let Some(Err(message)) = parsed {
            tracing::warn!("ERMINE_LOG_LEVEL: {message}");
        }
    });
}

pub fn init(target: Target) {
    open(target);
    SHARED.keep_recent(ring::SIZE);
}

fn open(target: Target) {
    install();
    REQUESTED.store(u8::from(target == Target::Syslog), Relaxed);
    if target == Target::Syslog {
        crate::date::adopt_zone();
    }
    SHARED.open(target, sink::SOCKET.into());
}

pub fn init_from_env() {
    let target = std::env::var("ERMINE_LOG")
        .ok()
        .and_then(|v| Target::parse(&v))
        .unwrap_or(Target::Stderr);
    open(target);
}

pub fn requested() -> Target {
    if REQUESTED.load(Relaxed) == 1 {
        Target::Syslog
    } else {
        Target::Stderr
    }
}

pub fn directives() -> Directives {
    SHARED.directives()
}

pub fn set_directives(directives: Directives) {
    SHARED.set(directives);
}

pub fn recent() -> String {
    SHARED.recent()
}
