//! What follows the listener state: resolv.conf, the router resolver, health, status.

use std::io;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ermine_core::backoff::Backoff;
use ermine_core::health::{self, Warnable};
use ermine_core::rt;
use tokio::sync::mpsc;

use super::super::router;
use super::listen::{Entry, Mode};
use super::{Alive, Cfg, Event, REGISTER_V6, REPORT, service_v4};
use crate::Integration;

const WRITER_STACK: usize = 128 * 1024;
const RESOLV_RETRY: Backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(300));

/// How often to look for another program's rewrite of resolv.conf: more rarely while it keeps
/// coming back.
const RESOLV_CHECK: Backoff = Backoff::new(CHECK_AFTER, Duration::from_secs(300));
const CHECK_AFTER: Duration = Duration::from_secs(30);

pub(super) type Resolv = Option<(Vec<String>, bool)>;

pub(super) struct Hooks {
    accept: bool,
    router_tool: Option<std::path::PathBuf>,
    // What resolv.conf holds; a failed write keeps the old value and is retried.
    resolv: Resolv,
    resolv_error: Option<String>,
    // The content whose write failed, its next attempt, and the delay after that.
    retry_at: Option<Instant>,
    failed: Resolv,
    backoff: Backoff,
    check_at: Option<Instant>,
    contested: Backoff,
    // A write runs on its own thread: it syncs the file and its directory.
    writing: bool,
    router: Option<(router::Request, router::RequestId)>,
    problem: Option<String>,
    events: mpsc::Sender<Event>,
    alive: Alive,
}

impl Hooks {
    pub(super) fn new(events: mpsc::Sender<Event>, alive: Alive) -> Self {
        let accept = crate::accept_dns();
        let router_tool = router::current().detect();
        if accept && router_tool.is_none() && !ermine_core::instance::holds_service() {
            tracing::warn!(
                "dns: --accept-dns leaves resolv.conf to instance 0, which holds 100.100.100.100"
            );
        }
        Self {
            accept,
            router_tool,
            resolv: None,
            resolv_error: None,
            retry_at: None,
            failed: None,
            backoff: RESOLV_RETRY,
            check_at: None,
            contested: RESOLV_CHECK,
            writing: false,
            router: None,
            problem: None,
            events,
            alive,
        }
    }

    /// A router integration owns the resolver ports (ndnproxy on a Keenetic).
    pub(super) fn router_owns_port(&self) -> bool {
        self.router_tool.is_some()
    }
    pub(super) fn retry_at(&self) -> Option<Instant> {
        let check = self.check_at.filter(|_| self.resolv.is_some());
        self.retry_at.into_iter().chain(check).min()
    }

    /// Forgets what resolv.conf holds once another program has replaced it.
    fn check(&mut self, now: Instant, installed: impl FnOnce() -> bool) {
        if self.resolv.is_none() || self.check_at.is_some_and(|at| now < at) {
            return;
        }
        if installed() {
            self.contested.reset();
        } else {
            tracing::warn!("dns: another program rewrote resolv.conf; putting it back");
            self.resolv = None;
        }
        self.check_at = Some(now + self.contested.step());
    }

    fn resolv(&mut self, want: Resolv, now: Instant) {
        if want == self.resolv {
            (self.resolv_error, self.retry_at) = (None, None);
            self.backoff.reset();
            return;
        }
        if self.writing {
            return;
        }
        // The backoff paces the content that failed; new content is written at once.
        if want != self.failed {
            self.backoff.reset();
        } else if self.retry_at.is_some_and(|at| now < at) {
            return;
        }
        self.retry_at = None;
        self.writing = true;
        let (events, alive) = (self.events.clone(), self.alive.clone());
        rt::spawn(async move {
            let wanted = want.clone();
            let written = rt::on_thread("er-dns-resolv", WRITER_STACK, move || {
                let _alive = alive;
                match &wanted {
                    Some((search, v6)) => super::super::accept::apply(search, *v6),
                    None => super::super::accept::restore(),
                }
            })
            .await;
            let _ = events
                .send(Event::Resolv(want, written.map_err(|e| e.to_string())))
                .await;
        });
    }

    pub(super) fn written(&mut self, want: Resolv, result: Result<(), String>, now: Instant) {
        self.writing = false;
        match result {
            Ok(()) => {
                (self.resolv, self.resolv_error, self.retry_at) = (want, None, None);
                self.backoff.reset();
                let checked = self.resolv.is_some();
                self.check_at = checked.then(|| self.check_at.unwrap_or(now + CHECK_AFTER));
            }
            Err(e) => {
                self.retry_at = Some(now + self.backoff.step());
                self.failed.clone_from(&want);
                let e = format!("--accept-dns cannot update resolv.conf: {e}");
                if self.resolv_error.as_ref() != Some(&e) {
                    tracing::warn!("dns: {e}; retrying");
                }
                self.resolv_error = Some(e);
            }
        }
    }

    pub(super) fn tick(&mut self, entries: &[Entry], cfg: Option<&Cfg>, now: Instant) {
        let v4 = entries
            .iter()
            .find(|e| !e.tcp && e.service && e.want.is_ipv4());
        let bound = v4.and_then(|e| e.bound.as_ref());
        let primary = |v6: bool| {
            [false, true].into_iter().all(|tcp| {
                entries.iter().any(|e| {
                    e.service && e.tcp == tcp && e.want.is_ipv6() == v6 && e.mode() == Mode::Primary
                })
            })
        };
        let serving = cfg.is_some_and(|c| c.serving);
        // A router's resolv.conf belongs to its firmware (ndm on a Keenetic): never ours.
        if self.accept
            && self.router_tool.is_none()
            && let Some(c) = cfg
        {
            self.check(now, super::super::accept::installed);
            let v6 = REGISTER_V6.load(Ordering::Relaxed) && primary(true);
            self.resolv(
                (c.serving && primary(false) && ermine_core::instance::holds_service())
                    .then(|| (c.search.clone(), v6)),
                now,
            );
        }
        if let Some(path) = &self.router_tool {
            let req = match (bound, cfg) {
                (Some(l), Some(c)) if self.accept && c.serving => match router::Registration::new(
                    l.registration,
                    std::net::SocketAddrV4::new(service_v4(l.local.ip()), l.local.port()),
                    c.domains.clone(),
                ) {
                    Ok(r) => router::Request::Apply(r),
                    Err(_) => router::Request::Withdraw,
                },
                _ => router::Request::Withdraw,
            };
            if self.router.as_ref().is_none_or(|(old, _)| *old != req) {
                self.router = router::current()
                    .request(path.clone(), req.clone())
                    .ok()
                    .map(|id| (req, id));
            }
        }
        let registration = self
            .router
            .as_ref()
            .zip(bound)
            .map(|((_, id), l)| (*id, l.registration));
        let integration =
            registration.map_or(Integration::Off, |(id, l)| router::current().view(id, l));
        let integrated = matches!(integration, Integration::Active(_));
        // On a router the service port is not 53: clients need the router's lines.
        let reachable = entries.iter().any(|e| {
            !(e.exit || e.peer)
                && match e.mode() {
                    Mode::Down => false,
                    Mode::Primary if !e.service || !self.router_owns_port() => true,
                    _ => integrated,
                }
        });
        // Clients miss us only for names that no other resolver has. The router itself still
        // reaches us on the fallback port. Without --accept-dns nothing is promised.
        let service = v4.or_else(|| entries.iter().find(|e| !e.tcp && e.service));
        let problem = if let Some(e) = service.filter(|_| self.accept && serving && !reachable)
            && cfg.is_some_and(|c| c.names)
        {
            Some(unreachable_detail(e))
        } else {
            self.resolv_error.clone()
        };
        if self.problem != problem {
            health::set_detail(Warnable::ResolverUnreachable, problem.as_deref());
            self.problem = problem;
        }
        let mut status = crate::lock(&REPORT);
        status.1 = registration;
        let r = &mut status.0;
        r.listeners = entries.iter().map(Entry::info).collect();
        r.zone_ready = cfg.is_some();
        r.magic_dns = cfg.is_some_and(|c| c.proxied);
    }
}

fn unreachable_detail(e: &Entry) -> String {
    let want = e.want;
    let err = io::Error::from_raw_os_error(e.errno);
    let why = match e.bound.as_ref() {
        Some(l) if l.local == want => {
            format!("MagicDNS answers on port {} of {}", want.port(), want.ip())
        }
        Some(l) => format!(
            "MagicDNS answers only on port {} of {}: port {} is taken ({err})",
            l.local.port(),
            want.ip(),
            want.port()
        ),
        None => format!("MagicDNS cannot listen on {want} ({err})"),
    };
    let fix = if e.mode() == Mode::Primary {
        "the router does not forward them to it".to_owned()
    } else {
        format!("free port {} on {}", want.port(), want.ip())
    };
    format!("{why}, so clients asking port 53 cannot resolve tailnet names; {fix}")
}

#[cfg(test)]
mod tests {
    use super::super::FALLBACK_PORT;
    use super::super::SERVICE_V4;
    use super::super::listen::bind_listener;
    use super::*;
    use std::net::{IpAddr, SocketAddr};

    #[tokio::test]
    async fn a_failed_resolv_write_waits_out_a_growing_backoff() {
        let (tx, _rx) = mpsc::channel(1);
        let (alive, _gone) = std::sync::mpsc::sync_channel(1);
        let mut hooks = Hooks::new(tx, Alive(alive));
        let want: Resolv = Some((vec!["tail.ts.net".to_owned()], false));
        let t0 = Instant::now();
        let fail = |hooks: &mut Hooks, at| {
            hooks.written(want.clone(), Err("read-only".to_owned()), at);
        };
        fail(&mut hooks, t0);
        assert_eq!(hooks.retry_at(), Some(t0 + Duration::from_secs(1)));
        hooks.resolv(want.clone(), t0 + Duration::from_millis(900));
        assert!(!hooks.writing, "retried before the backoff");
        fail(&mut hooks, t0);
        assert_eq!(hooks.retry_at(), Some(t0 + Duration::from_secs(2)));
        for _ in 0..12 {
            fail(&mut hooks, t0);
        }
        assert_eq!(hooks.retry_at(), Some(t0 + Duration::from_secs(300)));
        hooks.resolv(Some((Vec::new(), true)), t0 + Duration::from_millis(900));
        assert!(hooks.writing, "new content waited out the old backoff");
        hooks.writing = false;
        hooks.written(want.clone(), Ok(()), t0);
        assert_eq!(hooks.retry_at(), Some(t0 + CHECK_AFTER));
        fail(&mut hooks, t0);
        assert_eq!(hooks.retry_at(), Some(t0 + Duration::from_secs(1)));
    }

    #[tokio::test]
    async fn a_rewritten_resolv_conf_is_put_back_less_and_less_often() {
        let (tx, _rx) = mpsc::channel(1);
        let (alive, _gone) = std::sync::mpsc::sync_channel(1);
        let mut hooks = Hooks::new(tx, Alive(alive));
        let want: Resolv = Some((vec!["tail.ts.net".to_owned()], false));
        let mut now = Instant::now();
        hooks.written(want.clone(), Ok(()), now);
        let mut waits = Vec::new();
        for _ in 0..6 {
            let at = hooks.retry_at().unwrap();
            waits.push((at - now).as_secs());
            let early = at.checked_sub(Duration::from_millis(1)).unwrap();
            hooks.check(early, || false);
            assert_eq!(hooks.resolv, want);
            now = at;
            hooks.check(now, || false);
            assert_eq!(hooks.resolv, None, "to be written again");
            assert_eq!(hooks.retry_at(), None, "only the write is due");
            hooks.written(want.clone(), Ok(()), now);
        }
        assert_eq!(waits, [30, 30, 60, 120, 240, 300]);
        now = hooks.retry_at().unwrap();
        hooks.check(now, || true);
        assert_eq!(hooks.resolv, want);
        assert_eq!(hooks.retry_at(), Some(now + CHECK_AFTER));
        hooks.written(None, Ok(()), now);
        assert_eq!(hooks.retry_at(), None);
    }

    #[test]
    fn a_service_address_not_yet_installed_is_quiet() {
        let want = SocketAddr::new(IpAddr::V4(SERVICE_V4), 53);
        let mut e = Entry::new(want, false, Some(FALLBACK_PORT), Instant::now());
        e.errno = libc::EADDRNOTAVAIL;
        e.note();
        assert!(!e.failed_logged, "not logged while the address is missing");
        e.errno = libc::EACCES;
        e.note();
        assert!(e.failed_logged, "other errors are logged");
    }

    #[tokio::test]
    async fn no_service_listener_means_no_resolver_warning() {
        let (tx, _rx) = mpsc::channel(1);
        let (alive, _gone) = std::sync::mpsc::sync_channel(1);
        let mut hooks = Hooks::new(tx, Alive(alive));
        hooks.router_tool = None;
        hooks.accept = true;
        let cfg = Cfg {
            serving: true,
            names: true,
            proxied: true,
            search: Vec::new(),
            domains: Vec::new(),
        };
        hooks.tick(&[], Some(&cfg), Instant::now());
        assert_eq!(hooks.problem, None);
        let want = SocketAddr::new(IpAddr::V4(SERVICE_V4), 53);
        let mut e = Entry::new(want, false, Some(FALLBACK_PORT), Instant::now());
        e.errno = libc::EADDRINUSE;
        hooks.tick(&[e], Some(&cfg), Instant::now());
        assert!(hooks.problem.is_some(), "a failed service bind still warns");
        // A slot above 0 on an IPv6-only node has only its own v6 address.
        let mut e = Entry::new(
            "[fd7a:115c:a1e0::1]:53".parse().expect("addr"),
            false,
            Some(FALLBACK_PORT),
            Instant::now(),
        );
        e.errno = libc::EACCES;
        hooks.tick(&[e], Some(&cfg), Instant::now());
        let text = hooks.problem.clone().unwrap_or_default();
        assert!(text.contains("[fd7a:115c:a1e0::1]:53"), "{text}");
        hooks.tick(&[], None, Instant::now());
    }

    #[tokio::test]
    async fn the_routers_port_needs_its_lines_but_is_no_fault() {
        let (tx, _rx) = mpsc::channel(1);
        let (alive, _gone) = std::sync::mpsc::sync_channel(1);
        let mut hooks = Hooks::new(tx, Alive(alive));
        hooks.router_tool = Some("ndmc".into());
        hooks.accept = true;
        let cfg = Cfg {
            serving: true,
            names: true,
            proxied: true,
            search: Vec::new(),
            domains: vec!["example.ts.net".to_owned()],
        };
        let now = Instant::now();
        let want = super::super::test_util::quiet_port();
        let mut e = Entry::new(want, false, None, now);
        e.service = true;
        e.bind(now);
        assert_eq!(e.mode(), Mode::Primary);
        hooks.tick(&[e], Some(&cfg), now);
        let text = hooks.problem.clone().unwrap_or_default();
        assert!(text.contains("cannot resolve tailnet names"), "{text}");
        assert!(!text.contains("taken"), "{text}");
        hooks.tick(&[], None, now);
    }

    #[tokio::test]
    async fn the_resolver_warning_says_why_and_how_to_fix_it() {
        let want = SocketAddr::new(IpAddr::V4(SERVICE_V4), 53);
        let mut e = Entry::new(want, false, Some(FALLBACK_PORT), Instant::now());
        e.errno = libc::EADDRINUSE;
        let text = unreachable_detail(&e);
        assert!(
            text.starts_with("MagicDNS cannot listen on 100.100.100.100:53"),
            "{text}"
        );
        assert!(text.ends_with("free port 53 on 100.100.100.100"), "{text}");
        e.bound = Some(bind_listener("127.0.0.1:0".parse().expect("addr"), false).expect("bind"));
        let text = unreachable_detail(&e);
        assert!(text.contains("answers only on port"), "{text}");
        assert!(text.contains("port 53 is taken"), "{text}");
        assert!(text.contains("cannot resolve tailnet names"), "{text}");
    }
}
