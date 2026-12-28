//! The `tracing` subscriber: filter, span fields, limits, ring and sink.
use std::cell::RefCell;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock, PoisonError, RwLock};
use std::time::Instant;

use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata};

use super::Level;
use super::filter::Directives;
use super::limit::Limiter;
use super::line::Fields;
use super::ring::Ring;
use super::sink::{Sink, Target, is_journal};
use crate::date::local_stamp;
use crate::small::lock;

// Spans are few (control plane only); past this they carry no fields.
const MAX_SPANS: usize = 256;
const NO_SPAN: u64 = u64::MAX;

#[derive(Debug)]
struct Span {
    refs: usize,
    fields: String,
}

#[derive(Debug)]
struct Output {
    limiter: Limiter,
    sink: Sink,
    ring: Ring,
}

impl Output {
    fn write(&mut self, now: u64, level: Level, text: &str, err: &mut dyn Write) {
        if self.ring.enabled() {
            let stamp = local_stamp();
            for line in text.lines().filter(|l| !l.is_empty()) {
                self.ring
                    .push(&format!("{stamp} {:<5} {line}", level.name()));
            }
        }
        self.sink.write(now, level, text, err);
    }
}

#[derive(Debug)]
pub(super) struct Shared {
    filter: RwLock<Directives>,
    out: Mutex<Output>,
    spans: Mutex<Vec<Option<Span>>>,
    start: OnceLock<Instant>,
}

impl Shared {
    pub(super) const fn new() -> Self {
        Self {
            filter: RwLock::new(Directives::new()),
            out: Mutex::new(Output {
                limiter: Limiter::new(),
                sink: Sink::new(),
                ring: Ring::new(),
            }),
            spans: Mutex::new(Vec::new()),
            start: OnceLock::new(),
        }
    }

    pub(super) fn directives(&self) -> Directives {
        self.filter
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(super) fn set(&self, directives: Directives) {
        *self.filter.write().unwrap_or_else(PoisonError::into_inner) = directives;
        tracing::callsite::rebuild_interest_cache();
    }

    pub(super) fn open(&self, target: Target, path: PathBuf) {
        lock(&self.out)
            .sink
            .open(target, path, &mut std::io::stderr());
    }

    pub(super) fn detect_journal(&self, stream: &str) {
        lock(&self.out).sink.journal = is_journal(stream, std::io::stderr());
    }

    pub(super) fn keep_recent(&self, bytes: usize) {
        lock(&self.out).ring.enable(bytes);
    }

    pub(super) fn recent(&self) -> String {
        lock(&self.out).ring.text()
    }

    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        let level = self
            .filter
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .level_for(meta.target());
        // Info spans give context to quieter events too.
        let level = if meta.is_span() {
            level.max(LevelFilter::INFO)
        } else {
            level
        };
        *meta.level() <= level
    }

    fn now(&self) -> u64 {
        self.start.get_or_init(Instant::now).elapsed().as_secs()
    }

    fn admit(&self, key: usize, level: Level) -> bool {
        let now = self.now();
        let mut due = Vec::new();
        let mut out = lock(&self.out);
        let admit = out.limiter.check(now, key, level, &mut due);
        // stderr after `out`, the order `open` uses.
        for (level, text) in &due {
            out.write(now, *level, text, &mut std::io::stderr().lock());
        }
        admit
    }

    fn emit(&self, key: usize, level: Level, text: &str) {
        let now = self.now();
        let mut out = lock(&self.out);
        out.limiter.keep(key, text);
        out.write(now, level, text, &mut std::io::stderr().lock());
    }

    fn span_fields(&self, out: &mut String) {
        STACK.with(|stack| {
            let stack = stack.borrow();
            if stack.is_empty() {
                return;
            }
            let spans = lock(&self.spans);
            for &id in stack.iter() {
                let Some(Some(span)) = slot(id).and_then(|i| spans.get(i)) else {
                    continue;
                };
                if !span.fields.is_empty() {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(&span.fields);
                }
            }
        });
    }
}

fn slot(id: u64) -> Option<usize> {
    usize::try_from(id.checked_sub(1)?).ok()
}

thread_local! {
    static STACK: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Subscriber(pub(super) &'static Shared);

impl tracing::Subscriber for Subscriber {
    fn register_callsite(&self, meta: &'static Metadata<'static>) -> Interest {
        if self.0.enabled(meta) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        self.0.enabled(meta)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(std::cmp::max(
            self.0
                .filter
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .max(),
            LevelFilter::INFO,
        ))
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        let mut fields = Fields::default();
        attrs.record(&mut fields);
        let span = Span {
            refs: 1,
            fields: fields.line(),
        };
        let mut spans = lock(&self.0.spans);
        let at = match spans.iter().position(Option::is_none) {
            Some(at) => at,
            None if spans.len() < MAX_SPANS => {
                spans.push(None);
                spans.len() - 1
            }
            None => return Id::from_u64(NO_SPAN),
        };
        spans[at] = Some(span);
        Id::from_u64(at as u64 + 1)
    }

    fn record(&self, id: &Id, values: &Record<'_>) {
        let mut fields = Fields::default();
        values.record(&mut fields);
        let line = fields.line();
        let mut spans = lock(&self.0.spans);
        if let Some(Some(span)) = slot(id.into_u64()).and_then(|i| spans.get_mut(i))
            && !line.is_empty()
        {
            if !span.fields.is_empty() {
                span.fields.push(' ');
            }
            span.fields.push_str(&line);
        }
    }

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let level = Level::from(*meta.level());
        crate::metrics::log_event(level);
        let key = std::ptr::from_ref(meta) as usize;
        if !self.0.admit(key, level) {
            return;
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        self.0.span_fields(&mut fields.rest);
        self.0.emit(key, level, &fields.line());
    }

    fn enter(&self, id: &Id) {
        STACK.with(|s| s.borrow_mut().push(id.into_u64()));
    }

    fn exit(&self, id: &Id) {
        let id = id.into_u64();
        STACK.with(|s| {
            let mut s = s.borrow_mut();
            if let Some(at) = s.iter().rposition(|&x| x == id) {
                s.remove(at);
            }
        });
    }

    fn clone_span(&self, id: &Id) -> Id {
        let mut spans = lock(&self.0.spans);
        if let Some(Some(span)) = slot(id.into_u64()).and_then(|i| spans.get_mut(i)) {
            span.refs += 1;
        }
        id.clone()
    }

    fn try_close(&self, id: Id) -> bool {
        let mut spans = lock(&self.0.spans);
        let Some(entry) = slot(id.into_u64()).and_then(|i| spans.get_mut(i)) else {
            return false;
        };
        let Some(span) = entry else { return false };
        span.refs -= 1;
        if span.refs == 0 {
            *entry = None;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A static per test, so leak checkers see it reachable. Lines also go to stderr.
    fn shared(shared: &'static Shared) -> &'static Shared {
        shared.keep_recent(4096);
        shared
    }

    fn lines(shared: &Shared) -> Vec<String> {
        shared
            .recent()
            .lines()
            .map(|l| l[16..].to_owned())
            .collect()
    }

    #[test]
    fn directives_change_at_runtime() {
        static SHARED: Shared = Shared::new();
        let shared = shared(&SHARED);
        tracing::subscriber::with_default(Subscriber(shared), || {
            let say = |n: u32| {
                tracing::debug!(target: "ermine_test::a", n, "a");
                tracing::debug!(target: "ermine_test::b", n, "b");
                tracing::info!(target: "ermine_test::b", n, "c");
            };
            say(1);
            shared.set(Directives::parse("warn,ermine_test::a=debug").unwrap());
            say(2);
            shared.set(Directives::parse("off").unwrap());
            say(3);
        });
        assert_eq!(lines(shared), ["info  c n=1", "debug a n=2"]);
    }

    #[test]
    fn span_fields_follow_the_message() {
        static SHARED: Shared = Shared::new();
        let shared = shared(&SHARED);
        tracing::subscriber::with_default(Subscriber(shared), || {
            let outer = tracing::info_span!("control", server = "example.com");
            let _outer = outer.enter();
            {
                let inner = tracing::info_span!("netmap", peers = 3, seq = tracing::field::Empty);
                inner.record("seq", 7);
                let _inner = inner.enter();
                tracing::warn!(peer = "a b", "dropped");
            }
            tracing::info!("after");
        });
        assert_eq!(
            lines(shared),
            [
                "warn  dropped peer=\"a b\" server=example.com peers=3 seq=7",
                "info  after server=example.com",
            ]
        );
        assert!(lock(&shared.spans).iter().all(Option::is_none));
    }

    #[test]
    fn a_flooding_callsite_is_collapsed() {
        static SHARED: Shared = Shared::new();
        let shared = shared(&SHARED);
        tracing::subscriber::with_default(Subscriber(shared), || {
            for n in 0..50 {
                tracing::warn!(n, "flood");
            }
            tracing::warn!("other");
        });
        let got = lines(shared);
        assert_eq!(got.len(), 11, "{got:?}");
        assert_eq!(got[9], "warn  flood n=9");
        assert_eq!(got[10], "warn  other");
    }

    #[test]
    fn suppressed_events_are_not_formatted() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static SHARED: Shared = Shared::new();
        static FORMATS: AtomicU32 = AtomicU32::new(0);
        struct Counted;
        impl std::fmt::Display for Counted {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                FORMATS.fetch_add(1, Ordering::Relaxed);
                f.write_str("x")
            }
        }
        let shared = shared(&SHARED);
        tracing::subscriber::with_default(Subscriber(shared), || {
            for _ in 0..30 {
                tracing::warn!(v = %Counted, "flood");
            }
        });
        assert_eq!(FORMATS.load(Ordering::Relaxed), 10);
    }
}
