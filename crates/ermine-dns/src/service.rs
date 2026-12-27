//! The resolver as tasks on the `er-svc` runtime: kernel UDP and TCP sockets on the service
//! addresses (and `--dns-listen`) in, per-query upstream sockets out.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver as StdReceiver, SyncSender};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use ermine_core::rt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::doh;
use super::forward::{Client, REPLY_MAX, Resolver as Engine};
use super::zone::Zone;
use crate::config::{DnsConfig, ExitScope};
use crate::msg::Name;

use super::router;
use crate::{Integration, Report};

mod drain;
mod hooks;
mod intake;
mod listen;
mod net;
mod peer;
#[cfg(test)]
mod test_util;

use hooks::Hooks;
pub use intake::{apply, service_addresses};
use listen::Entry;
use net::Net;
pub(super) use net::connect;

// Set before DIRTY, so the resolver sees it when it takes the new map.
static REGISTER_V6: AtomicBool = AtomicBool::new(false);
pub const SERVICE_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
pub const SERVICE_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

pub(crate) fn is_service(ip: IpAddr) -> bool {
    ip == IpAddr::V4(SERVICE_V4) || ip == IpAddr::V6(SERVICE_V6)
}
/// Where a service address is served while another program holds its port 53 (slot 0's).
#[cfg(test)]
const FALLBACK_PORT: u16 = 1053;
const CONN_OUT_CAP: usize = 64 * 1024;
const DRAIN_GRACE: Duration = Duration::from_secs(3);
const EVENTS: usize = 64;
const BURST: usize = 32;
const STACK: usize = 256 * 1024;

pub(super) enum Event {
    Query(Client, Vec<u8>),
    Tcp {
        slot: usize,
        id: u16,
        answer: Option<(Vec<u8>, TcpStream)>,
    },
    Drain(std::net::TcpStream),
    Resolv(Option<(Vec<String>, bool)>, Result<(), String>),
    Doh(doh::Event),
}

// The latest config and zone, kept outside the task so that an early map is not lost, and our own
// tailnet addresses: an instance without 100.100.100.100 serves on those.
type Latest = (DnsConfig, Zone, Vec<IpAddr>);
static LATEST: Mutex<Option<Box<Latest>>> = Mutex::new(None);
static DIRTY: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicBool = AtomicBool::new(false);
static WORKER: Mutex<Option<Worker>> = Mutex::new(None);
static RUNTIME: Mutex<Option<rt::Spawner>> = Mutex::new(None);
static WAKE: LazyLock<rt::Signal> = LazyLock::new(rt::Signal::new);
type Status = (Report, Option<(router::RequestId, router::ListenerId)>);
static REPORT: LazyLock<Mutex<Status>> = LazyLock::new(|| Mutex::new((Report::default(), None)));

/// Letters, digits, `-` and `_` only: safe to write into resolv.conf.
pub(super) fn valid_search(name: &Name) -> bool {
    name.label_count() > 0
        && name.labels().all(|l| {
            l.iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        })
}

#[derive(Clone)]
struct Alive(#[allow(dead_code)] SyncSender<()>);

struct Worker {
    stop: rt::Stop,
    done: StdReceiver<()>,
    thread: Option<rt::Handle>,
}

pub fn serve_on(spawner: rt::Spawner) {
    *crate::lock(&RUNTIME) = Some(spawner);
}

pub fn start() -> io::Result<()> {
    let mut worker = crate::lock(&WORKER);
    if STARTED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let stop = rt::Stop::default();
    let (alive, done) = std::sync::mpsc::sync_channel(0);
    let root = serve(wanted(), stop.clone(), Alive(alive));
    let spawner = crate::lock(&RUNTIME).clone();
    let thread = match spawner {
        Some(spawner) => {
            spawner.spawn(root);
            None
        }
        None => Some(
            rt::spawn_thread("er-dns", STACK, move |_| root)
                .inspect_err(|_| STARTED.store(false, Ordering::Release))?,
        ),
    };
    *worker = Some(Worker { stop, done, thread });
    Ok(())
}

/// Stops the resolver for good and waits for it and its resolv.conf writes, so nothing
/// installs after this. Not for the runtime's own thread.
pub(super) fn stop() {
    let Some(worker) = crate::lock(&WORKER).take() else {
        return;
    };
    worker.stop.stop();
    let _ = worker.done.recv();
    drop(worker.thread);
}

pub(crate) fn wake() {
    WAKE.waker().wake();
}

fn service_v4(ip: IpAddr) -> Ipv4Addr {
    match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => SERVICE_V4,
    }
}

/// The service port. A router's resolver owns 53 and may start after us: never take it there.
fn service_port(router: bool) -> u16 {
    if router {
        ermine_core::instance::dns_fallback_port()
    } else {
        53
    }
}

/// A service listener. A router's port has no alternative: a busy one is retried.
fn service_entry(addr: SocketAddr, tcp: bool, now: Instant, router: bool) -> Entry {
    let fallback = (!router).then(ermine_core::instance::dns_fallback_port);
    let mut entry = Entry::new(addr, tcp, fallback, now);
    entry.service = true;
    entry
}

fn own_service(addresses: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    addresses
        .iter()
        .filter(|ip| super::zone::in_tailnet(**ip))
        .map(|ip| SocketAddr::new(*ip, port))
        .collect()
}

fn wanted() -> Vec<SocketAddr> {
    let router = router::current().detect().is_some();
    wanted_for(crate::serves_service(), router, crate::listen_addr())
}

fn wanted_for(service: bool, router: bool, listen: Option<SocketAddr>) -> Vec<SocketAddr> {
    let port = service_port(router);
    let mut want: Vec<SocketAddr> = if service {
        vec![(SERVICE_V4, port).into(), (SERVICE_V6, port).into()]
    } else {
        Vec::new()
    };
    if let Some(a) = listen
        && !want.contains(&a)
    {
        want.push(a);
    }
    want
}

struct Cfg {
    serving: bool,
    names: bool,
    proxied: bool,
    search: Vec<String>,
    domains: Vec<String>,
}

impl Cfg {
    fn new(cfg: &DnsConfig, zone: &Zone) -> Self {
        let names = zone.suffix().is_some();
        Self {
            serving: cfg.serving() || names,
            names: names || !cfg.routes.is_empty(),
            proxied: cfg.proxied,
            search: cfg
                .domains
                .iter()
                .filter(|d| valid_search(d))
                .map(|d| format!("{d:?}").trim_end_matches('.').to_owned())
                .collect(),
            domains: router::current().domains(cfg, zone.suffix(), &zone.reverse_zones()),
        }
    }
}

pub fn report() -> Report {
    let status = crate::lock(&REPORT);
    let mut r = status.0.clone();
    r.router = status
        .1
        .map_or(Integration::Off, |(id, l)| router::current().view(id, l));
    r
}

/// Exit scopes are served while this lives; it ends after the resolver's sockets closed.
struct Running;

impl Running {
    fn start() -> Self {
        crate::config::exit_scopes_running(true);
        Self
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        crate::set_peer_ports(0, 0);
        crate::config::set_exit_bound(Vec::new());
        crate::config::exit_scopes_running(false);
    }
}

async fn serve(want: Vec<SocketAddr>, stop: rt::Stop, alive: Alive) {
    let running = Running::start();
    let (mut service, mut events) = Service::new(&want, alive);
    service.run(&stop, &mut events).await;
    service.net.close_with(&mut events).await;
    drop(service);
    drop(events);
    drop(running);
}

/// Time spent suspended since boot. MIPS routers do not suspend, and there this is a syscall.
fn suspended() -> Duration {
    use rustix::time::{ClockId, clock_gettime};
    if cfg!(target_arch = "mips") {
        return Duration::ZERO;
    }
    let read = |id| Duration::try_from(clock_gettime(id)).unwrap_or_default();
    let awake = read(ClockId::Monotonic);
    read(ClockId::Boottime).saturating_sub(awake)
}

enum Woke {
    Stop,
    Event(Event),
    Sockets,
    Other,
}

struct Service {
    engine: Option<Engine>,
    cfg: Option<Cfg>,
    net: Net,
    hooks: Hooks,
    start: Instant,
    own: Vec<SocketAddr>,
    next_conn: u32,
    rebind: Option<Instant>,
    scope_generation: u32,
    scopes: Arc<[ExitScope]>,
    slept: Duration,
}

impl Service {
    fn new(want: &[SocketAddr], alive: Alive) -> (Self, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel(EVENTS);
        let start = Instant::now();
        let mut net = Net::new(DRAIN_GRACE, tx.clone());
        let hooks = Hooks::new(tx, alive);
        for &addr in want {
            let service = is_service(addr.ip());
            for tcp in [false, true] {
                net.listeners.push(if service {
                    service_entry(addr, tcp, start, hooks.router_owns_port())
                } else {
                    Entry::new(addr, tcp, None, start)
                });
            }
        }
        let mut service = Self {
            engine: None,
            cfg: None,
            net,
            hooks,
            start,
            own: Vec::new(),
            next_conn: 1,
            rebind: Some(start),
            scope_generation: u32::MAX,
            scopes: Vec::new().into(),
            slept: suspended(),
        };
        service.own = service.owned();
        (service, rx)
    }

    fn owned(&self) -> Vec<SocketAddr> {
        let fallback = ermine_core::instance::dns_fallback_port();
        self.net
            .listeners
            .iter()
            .flat_map(|e| {
                // Port 53 of a service address leads back here through a router's resolver.
                let dns = e.service.then(|| SocketAddr::new(e.want.ip(), 53));
                [e.want, SocketAddr::new(e.want.ip(), fallback)]
                    .into_iter()
                    .chain(dns)
            })
            .collect()
    }

    async fn run(&mut self, stop: &rt::Stop, events: &mut mpsc::Receiver<Event>) {
        let mut ready = Vec::new();
        // One byte over the cap distinguishes oversized upstream datagrams.
        let mut buf = vec![0u8; REPLY_MAX + 1];
        let mut held = Vec::new();
        loop {
            self.refresh(events, &mut held).await;
            for (client, query) in held.drain(..) {
                self.event(Event::Query(client, query));
            }
            let deadline = self.deadline();
            let woke = tokio::select! {
                biased;
                () = stop.stopped() => Woke::Stop,
                () = WAKE.signaled() => Woke::Other,
                event = events.recv() => event.map_or(Woke::Other, Woke::Event),
                () = std::future::poll_fn(|cx| self.net.poll(cx, &mut ready)) => Woke::Sockets,
                () = tokio::time::sleep_until(deadline.into()) => Woke::Other,
            };
            let slept = suspended();
            // The clocks are read apart, so only a second or more is a suspend.
            if slept.saturating_sub(self.slept) >= Duration::from_secs(1) {
                self.slept = slept;
                if let Some(e) = self.engine.as_mut() {
                    e.flush();
                }
            }
            match woke {
                Woke::Stop => break,
                Woke::Event(event) => {
                    self.event(event);
                    for _ in 0..EVENTS {
                        let Ok(event) = events.try_recv() else { break };
                        self.event(event);
                    }
                }
                Woke::Sockets => self.sockets(&mut ready, &mut buf),
                Woke::Other => {}
            }
            self.advance();
        }
    }

    fn deadline(&self) -> Instant {
        let far = Instant::now() + Duration::from_secs(3600);
        let engine = self.engine.as_ref().and_then(Engine::next_deadline);
        let doh = self.net.doh.next_deadline();
        let accept = self.net.accept_deadline();
        [
            self.rebind,
            engine,
            self.net.drains.next_deadline(),
            doh,
            accept,
        ]
        .into_iter()
        .flatten()
        .fold(far, Instant::min)
    }

    fn event(&mut self, event: Event) {
        let now = Instant::now();
        match event {
            Event::Query(client, query) => {
                if let Some(e) = self.engine.as_mut() {
                    e.query(client, &query, now, &mut self.net);
                }
            }
            Event::Tcp { slot, id, answer } => {
                self.net.jobs.retain(|j| (j.slot, j.id) != (slot, id));
                let Some(e) = self.engine.as_mut() else {
                    return;
                };
                let (answer, stream) = answer.unzip();
                if e.tcp_done(slot, id, answer.as_deref(), now, &mut self.net)
                    && let Some(stream) = stream
                {
                    self.net.drains.tcp(stream, now);
                }
            }
            Event::Drain(stream) => {
                if let Ok(stream) = TcpStream::from_std(stream) {
                    self.net.drains.tcp(stream, now);
                }
            }
            Event::Resolv(want, result) => {
                self.hooks.written(want, result, now);
                self.rebind = Some(now);
            }
            Event::Doh(event) => self.net.doh.event(event, now),
        }
    }

    fn advance(&mut self) {
        while self.net.clients.try_join_next().is_some() {}
        if let Some((local, stream, peer)) = self.net.parked.take() {
            self.accept_peer(local, stream, peer);
        }
        while self.net.marked.try_join_next().is_some() {}
        let Some(e) = self.engine.as_mut() else {
            return;
        };
        let now = Instant::now();
        for ((slot, target, id), answer) in self.net.doh.advance(now) {
            e.https_done(slot, target, id, answer.as_deref(), now, &mut self.net);
        }
        e.tick(now, &mut self.net);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::{Io as _, Kind};
    use std::io::{Read, Write};
    use test_util::{all_closed, quiet_port, udp_sockets};

    #[test]
    fn search_domains_are_plain_labels() {
        assert!(valid_search(&Name::parse("tail.ts.net").expect("n")));
        assert!(valid_search(&Name::parse("a-b_c.example").expect("n")));
        for bad in ["x\noptions ndots:15.example", "x y.example", "a;b.example"] {
            if let Some(n) = Name::parse(bad) {
                assert!(!valid_search(&n), "{bad}");
            }
        }
    }

    // For the tests that share the process-wide map and exit scopes.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn a_router_leaves_port_53_alone() {
        let listen: SocketAddr = "192.168.1.1:53".parse().expect("addr");
        for (router, port) in [(true, 1053), (false, 53)] {
            let service = [(SERVICE_V4, port).into(), (SERVICE_V6, port).into()];
            assert_eq!(wanted_for(true, router, None), service);
            let with = wanted_for(true, router, Some(listen));
            assert_eq!(with, [service[0], service[1], listen]);
            assert_eq!(wanted_for(true, router, Some(service[0])), service);
            assert_eq!(wanted_for(false, router, Some(listen)), [listen]);
        }
        let own = ["100.64.0.2", "fd7a:115c:a1e0::2"].map(|ip| ip.parse().expect("ip"));
        for slot in 1..ermine_core::instance::SLOTS {
            let port = ermine_core::instance::dns_fallback_port_of(slot);
            let want = own.map(|ip| SocketAddr::new(ip, port));
            assert_eq!(own_service(&own, port), want);
        }
    }

    const ROUTER: router::Fake = router::Fake {
        tool: Some("ndmc"),
        upstreams: &[],
    };

    // 100.100.100.100 is not on this host: loopback stands in, with a free "port 53".
    #[tokio::test]
    async fn a_router_event_does_not_move_the_listeners() {
        let _serial = SERIAL.lock().await;
        router::register_local(&ROUTER);
        let (alive, _held) = std::sync::mpsc::sync_channel(1);
        let (mut service, mut events) = Service::new(&wanted(), Alive(alive));
        let now = Instant::now();
        let (free, busy) = (quiet_port(), quiet_port());
        let _hold = std::net::UdpSocket::bind(busy).expect("occupy");
        service.net.listeners = [(free, false), (free, true), (busy, false)]
            .into_iter()
            .map(|(addr, tcp)| service_entry(addr, tcp, now, true))
            .collect();
        let mut held = Vec::new();
        service.refresh(&mut events, &mut held).await;
        let state = |s: &Service| -> Vec<_> {
            let of = |e: &Entry| {
                let bound = e.bound.as_ref().map(|l| (l.local, l.registration));
                (bound, e.errno, e.retry_at())
            };
            s.net.listeners.iter().map(of).collect()
        };
        let before = state(&service);
        let bound: Vec<_> = before.iter().map(|s| s.0.map(|b| b.0)).collect();
        assert_eq!(bound, [Some(free), Some(free), None]);
        assert_eq!(before[2].1, libc::EADDRINUSE);
        router::changed();
        service.refresh(&mut events, &mut held).await;
        assert_eq!(state(&service), before, "the busy port keeps its backoff");
        assert_eq!(service.rebind, before[2].2);
    }

    #[tokio::test]
    async fn an_ipv6_service_address_the_node_lacks_is_not_retried() {
        let _serial = SERIAL.lock().await;
        router::register_local(&ROUTER);
        let (alive, _held) = std::sync::mpsc::sync_channel(1);
        let (mut service, mut events) = Service::new(&[], Alive(alive));
        let absent: SocketAddr = "[2001:db8::53]:1053".parse().expect("addr");
        let old = REGISTER_V6.load(Ordering::Relaxed);
        for (v6, kind, retried) in [
            (false, "service", false),
            (false, "exit", false),
            (false, "listen", true),
            (true, "service", true),
            (true, "exit", true),
        ] {
            REGISTER_V6.store(v6, Ordering::Relaxed);
            let now = Instant::now();
            let mut entry = Entry::new(absent, false, None, now);
            entry.service = kind == "service";
            entry.exit = kind == "exit";
            service.net.listeners = vec![service_entry(quiet_port(), false, now, true), entry];
            // The first refresh retires unknown exit entries.
            service.scope_generation = crate::config::exit_scopes().0;
            service.rebind = Some(now);
            service.refresh(&mut events, &mut Vec::new()).await;
            assert!(service.net.listeners[0].bound.is_some());
            assert!(service.net.listeners[1].bound.is_none());
            assert_eq!(service.rebind.is_some(), retried, "{v6} {kind}");
        }
        REGISTER_V6.store(old, Ordering::Relaxed);
    }

    #[tokio::test]
    async fn an_answered_upstream_socket_closes_at_once_unless_marked() {
        let (alive, _held) = std::sync::mpsc::sync_channel(1);
        let (mut service, _events) = Service::new(&[], Alive(alive));
        service.engine = Some(Engine::new(DnsConfig::default(), Zone::default()));
        let (mut ready, mut buf) = (Vec::new(), vec![0; REPLY_MAX + 1]);
        for (sends, mark, drained) in [(1, 0, 0), (2, 0, 1), (1, 1, 1)] {
            let upstream = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let to = upstream.local_addr().expect("addr");
            for _ in 0..sends {
                service.net.upstream(0, to, 0, b"query");
            }
            // Setting a real mark needs a capability.
            service.net.socks[0][0].1 = mark;
            let (_, from) = upstream.recv_from(&mut [0; 512]).expect("query");
            upstream.send_to(b"answer", from).expect("answer");
            std::future::poll_fn(|cx| service.net.poll(cx, &mut ready)).await;
            service.sockets(&mut ready, &mut buf);
            service.net.release(0);
            assert_eq!(service.net.drains.len(), drained, "{sends} {mark}");
            let deadline = service.net.drains.next_deadline();
            assert_eq!(deadline.is_some(), drained > 0);
            service.net.drains.clear();
        }
    }

    // Upstreams there would loop: port 53 of our address reaches us through the router.
    #[tokio::test]
    async fn port_53_of_a_service_address_stays_our_own() {
        router::register_local(&ROUTER);
        let (alive, _held) = std::sync::mpsc::sync_channel(1);
        let want = wanted_for(true, true, None);
        let (service, _events) = Service::new(&want, Alive(alive));
        assert!(service.net.listeners.iter().all(|e| e.want.port() == 1053));
        for port in [53, 1053] {
            assert!(service.own.contains(&(SERVICE_V4, port).into()));
            assert!(service.own.contains(&(SERVICE_V6, port).into()));
        }
    }

    #[tokio::test]
    async fn a_query_of_our_own_is_not_forwarded_again() {
        use crate::msg::{A, build_query};
        let port = quiet_port().port();
        let (alive, _held) = std::sync::mpsc::sync_channel(1);
        let want = SocketAddr::from(([0, 0, 0, 0], port));
        let (mut service, _events) = Service::new(&[want], Alive(alive));
        for e in &mut service.net.listeners {
            e.bind(Instant::now());
        }
        let cfg = DnsConfig {
            resolvers: vec![crate::config::Upstream::Udp(
                (Ipv4Addr::new(127, 0, 0, 2), port).into(),
            )],
            ..DnsConfig::default()
        };
        let mut engine = Engine::new(cfg, Zone::default());
        engine.set_own(service.own.clone());
        service.engine = Some(engine);
        let mut query = build_query(1, "www.example", A, false);
        // Not cacheable: it shares no live query.
        query[3] |= 0x40;
        let asker = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        asker.send_to(&query, ("127.0.0.1", port)).expect("send");
        let (mut ready, mut buf) = (Vec::new(), vec![0; 64 * 1024]);
        let turns = async {
            loop {
                std::future::poll_fn(|cx| service.net.poll(cx, &mut ready)).await;
                service.sockets(&mut ready, &mut buf);
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(300), turns).await;
        assert_eq!(service.engine.as_ref().expect("engine").stats.forwarded, 1);
    }

    #[tokio::test]
    async fn a_udp_query_is_taken_only_from_an_admitted_source() {
        use crate::msg::{A, build_query};
        use ermine_core::source::{Table, publish};
        // Loopback is always admitted: the query comes from another address of this host.
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
        let own = probe.connect("192.0.2.1:9");
        let own = own.and_then(|()| probe.local_addr());
        let Some(own) = own.ok().filter(|a| !a.ip().is_loopback()) else {
            return; // no route
        };
        let port = quiet_port().port();
        let (alive, _held) = std::sync::mpsc::sync_channel(1);
        let want = SocketAddr::from(([0, 0, 0, 0], port));
        let (mut service, _events) = Service::new(&[want], Alive(alive));
        for e in &mut service.net.listeners {
            e.bind(Instant::now());
        }
        service.engine = Some(Engine::new(DnsConfig::default(), Zone::default()));
        let asker = std::net::UdpSocket::bind((own.ip(), 0)).expect("bind");
        let (mut ready, mut buf) = (Vec::new(), vec![0; 64 * 1024]);
        for (id, known, answered) in [(1, Vec::new(), 0), (2, vec![own.ip()], 1)] {
            publish(Table {
                own: known,
                ..Table::default()
            });
            let query = build_query(id, "www.example", A, false);
            asker.send_to(&query, (own.ip(), port)).expect("send");
            let turn = std::future::poll_fn(|cx| service.net.poll(cx, &mut ready));
            let turn = tokio::time::timeout(Duration::from_secs(10), turn).await;
            turn.expect("the query arrives");
            service.sockets(&mut ready, &mut buf);
            // Without an upstream an accepted query fails.
            let failed = service.engine.as_ref().expect("engine").stats.failed;
            assert_eq!(failed, answered, "{id}");
        }
    }

    // Round two would ask the first upstream again, but only after 1.7 s.
    #[tokio::test]
    async fn a_hedge_to_the_other_family_keeps_the_first_upstreams_answer() {
        use crate::msg::{A, build_query};
        let upstream = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let limit = Some(Duration::from_secs(10));
        upstream.set_read_timeout(limit).expect("timeout");
        let first = upstream.local_addr().expect("addr");
        let silent = SocketAddr::from((Ipv6Addr::LOCALHOST, first.port()));
        let addr = quiet_port();
        let (alive, _held) = std::sync::mpsc::sync_channel(1);
        let (mut service, _events) = Service::new(&[addr], Alive(alive));
        for e in &mut service.net.listeners {
            e.bind(Instant::now());
        }
        let cfg = DnsConfig {
            resolvers: [first, silent].map(crate::config::Upstream::Udp).into(),
            ..DnsConfig::default()
        };
        let mut engine = Engine::new(cfg, Zone::default());
        let asker = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let client = Client {
            src: asker.local_addr().expect("addr"),
            dst: addr,
            kind: Kind::Udp(0),
        };
        let query = build_query(1, "slow.example", A, false);
        let start = Instant::now();
        engine.query(client, &query, start, &mut service.net);
        let mut answer = [0; 512];
        let (n, from) = upstream.recv_from(&mut answer).expect("query");
        engine.tick(start + Duration::from_secs(1), &mut service.net);
        service.engine = Some(engine);
        answer[2] |= 0x80;
        upstream.send_to(&answer[..n], from).expect("answer");
        let (mut ready, mut buf) = (Vec::new(), vec![0; REPLY_MAX + 1]);
        let turns = async {
            while service
                .engine
                .as_ref()
                .and_then(Engine::next_deadline)
                .is_some()
            {
                std::future::poll_fn(|cx| service.net.poll(cx, &mut ready)).await;
                service.sockets(&mut ready, &mut buf);
            }
        };
        tokio::time::timeout(Duration::from_secs(10), turns)
            .await
            .expect("the first upstream's answer");
        asker.set_read_timeout(limit).expect("timeout");
        assert_eq!(asker.recv(&mut [0; 512]).expect("reply"), n);
    }

    // The engine would take them as unscoped and ask through the WAN.
    #[tokio::test]
    async fn queries_and_connections_of_a_retired_exit_scope_are_dropped() {
        let _serial = SERIAL.lock().await;
        let old_scopes = crate::config::exit_scopes().1;
        let publish = |port, mark| {
            crate::config::set_exit_scopes(vec![ExitScope {
                port,
                mark,
                root: crate::config::ExitRoot::None,
                proxy_dns: false,
                lan: Vec::new(),
            }]);
        };
        let client = |port, kind| Client {
            src: "100.64.0.2:4000".parse().expect("addr"),
            dst: (SERVICE_V4, port).into(),
            kind,
        };
        let (alive, _held) = std::sync::mpsc::sync_channel(1);
        let (mut service, mut events) = Service::new(&[], Alive(alive));
        let mut held = Vec::new();
        publish(1101, 123);
        service.refresh(&mut events, &mut held).await;
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let to = sink.local_addr().expect("addr");
        service.net.upstream(0, to, 0, b"old mark");
        let queued = Event::Query(client(1101, Kind::Udp(0)), b"query".to_vec());
        service.net.events.send(queued).await.expect("queued");
        publish(1101, 124);
        service.refresh(&mut events, &mut held).await;
        assert!(service.net.socks[0].is_empty(), "a new mark, new sockets");
        assert_eq!(held.len(), 1, "waits for the new scope");
        held.push((client(1102, Kind::Udp(0)), b"query".to_vec()));
        let task = service.net.clients.spawn(std::future::pending());
        service.net.conns.push(listen::ConnLink {
            client: client(1101, Kind::Tcp(1)),
            replies: mpsc::unbounded_channel().0,
            backlog: Arc::default(),
            task,
        });
        publish(1102, 124);
        service.refresh(&mut events, &mut held).await;
        let ports: Vec<u16> = held.iter().map(|(c, _)| c.dst.port()).collect();
        assert_eq!(ports, [1102]);
        assert!(service.net.conns.is_empty());
        let ended = tokio::time::timeout(Duration::from_secs(10), service.net.clients.join_next());
        let ended = ended.await.expect("aborted").expect("a task");
        assert!(ended.expect_err("cancelled").is_cancelled());
        crate::config::set_exit_scopes(old_scopes.to_vec());
    }

    fn polled_sockets() -> [std::net::UdpSocket; 2] {
        [(); 2].map(|()| {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            s.set_read_timeout(Some(Duration::from_millis(10)))
                .expect("timeout");
            s
        })
    }

    /// Answers only the hedge, so the socket drains for the first upstream's answer.
    fn forwarded_port(
        upstreams: &[std::net::UdpSocket; 2],
        addr: SocketAddr,
        id: u16,
        name: &str,
    ) -> SocketAddr {
        let asker = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        asker
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let q = crate::msg::build_query(id, name, crate::msg::A, false);
        asker.send_to(&q, addr).expect("query");
        let mut answer = [0; 512];
        let mut next_try = || {
            let end = Instant::now() + Duration::from_secs(10);
            loop {
                for upstream in upstreams {
                    if let Ok((n, from)) = upstream.recv_from(&mut answer) {
                        return (upstream, n, from);
                    }
                }
                assert!(Instant::now() < end, "no query");
            }
        };
        next_try();
        let (upstream, n, retired) = next_try();
        answer[2] |= 0x80;
        upstream.send_to(&answer[..n], retired).expect("answer");
        assert_eq!(asker.recv(&mut [0; 512]).expect("reply"), n);
        assert_eq!(
            std::net::UdpSocket::bind(retired)
                .expect_err("draining")
                .kind(),
            io::ErrorKind::AddrInUse
        );
        retired
    }

    #[test]
    fn serves_udp_and_tcp_on_kernel_sockets() {
        use crate::msg::{A, build_query};
        use std::net::{TcpStream, UdpSocket};
        let _serial = SERIAL.blocking_lock();
        let upstreams = polled_sockets();
        let addr = quiet_port();
        let mut cfg = serde_json::from_str::<crate::config::WireDns>(
            r#"{"Domains":["tail.ts.net"],"Proxied":true}"#,
        )
        .expect("json")
        .convert();
        cfg.resolvers.extend(
            upstreams
                .iter()
                .map(|u| crate::config::Upstream::Udp(u.local_addr().expect("addr"))),
        );
        let ips: Vec<IpAddr> = vec!["100.64.0.2".parse().expect("ip")];
        let zone = Zone::new(&cfg, [("peer.tail.ts.net.", ips.as_slice())]);
        *LATEST.lock().expect("lock") = Some(Box::new((cfg, zone, Vec::new())));
        DIRTY.store(true, Ordering::Release);
        let old_scopes = crate::config::exit_scopes().1;
        crate::config::set_exit_scopes(vec![crate::config::ExitScope {
            port: 1101,
            mark: 123,
            root: crate::config::ExitRoot::None,
            proxy_dns: false,
            lan: Vec::new(),
        }]);
        let (alive, done) = std::sync::mpsc::sync_channel(0);
        let worker = rt::spawn_thread("er-dns-test", STACK, move |stop| {
            serve(vec![addr], stop, Alive(alive))
        })
        .expect("runtime");
        let query = build_query(0x4242, "peer.tail.ts.net", A, false);
        let ask_udp = || {
            let c = UdpSocket::bind("127.0.0.1:0").expect("bind");
            c.set_read_timeout(Some(Duration::from_millis(300)))
                .expect("timeout");
            c.send_to(&query, addr).ok()?;
            let mut b = [0u8; 512];
            let (n, _) = c.recv_from(&mut b).ok()?;
            Some(b[..n].to_vec())
        };
        let mut answer = None;
        for _ in 0..30 {
            answer = ask_udp();
            if answer.is_some() {
                break;
            }
        }
        let answer = answer.expect("a UDP answer");
        assert_eq!(
            (&answer[..2], answer[7], &answer[answer.len() - 4..]),
            (&query[..2], 1, &[100, 64, 0, 2][..])
        );
        let mut s = TcpStream::connect(addr).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let q2 = build_query(0x4343, "peer.tail.ts.net", A, false);
        for q in [&query, &q2] {
            s.write_all(&u16::try_from(q.len()).expect("len").to_be_bytes())
                .expect("w");
            s.write_all(q).expect("w");
        }
        s.shutdown(std::net::Shutdown::Write).expect("shutdown");
        let mut ids = Vec::new();
        for _ in 0..2 {
            let mut len = [0u8; 2];
            s.read_exact(&mut len).expect("len");
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
            s.read_exact(&mut body).expect("body");
            assert_eq!(body[7], 1);
            ids.push(u16::from_be_bytes([body[0], body[1]]));
        }
        ids.sort_unstable();
        assert_eq!(ids, [0x4242, 0x4343]);
        assert_eq!(s.read(&mut [0; 1]).expect("eof"), 0);
        let retired = forwarded_port(&upstreams, addr, 3, "scope.example");
        let retired = udp_sockets(retired.port());
        assert_eq!(retired.len(), 1);
        let mut replacement = crate::config::exit_scopes().1[0].clone();
        replacement.mark = 124;
        crate::config::quiesce_exit_scopes(std::slice::from_ref(&replacement)).expect("quiescent");
        assert!(all_closed(&retired), "acknowledged before closing drain");
        assert!(
            crate::config::exit_scopes().1.is_empty(),
            "replacement activated before routing"
        );
        crate::config::set_exit_scopes(vec![replacement]);
        let retired = forwarded_port(&upstreams, addr, 4, "stop.example");
        let mut held = udp_sockets(retired.port());
        held.extend(udp_sockets(addr.port()));
        assert!(held.len() >= 2);
        worker.stop();
        assert!(done.recv().is_err(), "every Alive dropped");
        worker.join();
        assert!(all_closed(&held));
        crate::config::set_exit_scopes(old_scopes.to_vec());
    }
}
