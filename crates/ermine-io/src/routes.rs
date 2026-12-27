//! Connected UDP sockets for busy paths: a cached route instead of one lookup per packet.
//! They share the main socket's port, so peers see no change, and take that peer's inbound.
//! With several lanes, each lane reads the sockets lent to it.
use crate::dataplane::Stats;
use crate::udp_batch::Features;
use ermine_core::underlay::{self, Family};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_ROUTES: usize = 4;
pub const MAX_OPEN: usize = 2 * MAX_ROUTES;
const HOT_PACKETS: u32 = 1024;
const HOT_WINDOW: Duration = Duration::from_secs(1);
// A server has more busy peers at once.
const HOT_SLOTS: usize = if cfg!(target_arch = "x86_64") { 16 } else { 4 };
const CHECK_EVERY: Duration = Duration::from_secs(5);
const CLOSE_CHECK: Duration = Duration::from_secs(1);
const IDLE: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(30);

pub struct Route {
    pub addr: SocketAddr,
    pub key: libc::sockaddr_in6,
    pub socket: UdpSocket,
    pub used: AtomicU32,
    // The socket can no longer reach `addr`; the sender falls back to the main socket.
    pub failed: AtomicBool,
    // Consecutive EINVAL sends: three retire the route like `failed`.
    pub strikes: AtomicU8,
    pub steering: underlay::SocketTarget,
    /// Who reads it; 0 is the main loop.
    pub lane: usize,
    // The last `SO_RXQ_OVFL` value, a count per socket: it stays when the reader changes.
    pub overflow: AtomicU32,
}

impl Route {
    pub fn new(
        addr: SocketAddr,
        key: libc::sockaddr_in6,
        socket: UdpSocket,
        steering: underlay::SocketTarget,
    ) -> Self {
        Self {
            addr,
            key,
            socket,
            used: AtomicU32::new(0),
            failed: AtomicBool::new(false),
            strikes: AtomicU8::new(0),
            steering,
            lane: 0,
            overflow: AtomicU32::new(0),
        }
    }
}

pub type Table = Arc<[Arc<Route>]>;

pub struct Routes {
    table: Mutex<Table>,
    generation: AtomicUsize,
    want: Mutex<Option<SocketAddr>>,
    // Idle senders sleep without a timeout: each new table wakes them.
    published: ermine_core::poll::Hooks,
}

impl Routes {
    #[inline]
    pub fn generation(&self) -> usize {
        self.generation.load(Ordering::Relaxed)
    }
    #[inline]
    pub fn table(&self) -> Table {
        Arc::clone(&ermine_core::small::lock(&self.table))
    }
    fn ask(&self, addr: SocketAddr) {
        *ermine_core::small::lock(&self.want) = Some(addr);
    }
    pub fn on_publish(&self, hook: &ermine_core::poll::Hook) {
        self.published.add(hook);
    }
}

#[derive(Default)]
pub struct Hot {
    slots: [Option<(SocketAddr, u32, Instant)>; HOT_SLOTS],
    next: usize,
}

impl Hot {
    pub fn note(&mut self, addr: SocketAddr, packets: u32, routes: &Routes) {
        let slot = if let Some(slot) = self
            .slots
            .iter_mut()
            .flatten()
            .find(|(known, _, _)| *known == addr)
        {
            slot
        } else {
            let at = self.next;
            self.next = (at + 1) % HOT_SLOTS;
            self.slots[at].insert((addr, 0, Instant::now()))
        };
        slot.1 = slot.1.saturating_add(packets);
        if slot.1 >= HOT_PACKETS {
            let now = Instant::now();
            if now.duration_since(slot.2) <= HOT_WINDOW {
                routes.ask(addr);
            }
            (slot.1, slot.2) = (0, now);
        }
    }
}

pub struct Source {
    pub route: Arc<Route>,
    retired: bool,
    seen: u32,
    active: Instant,
}

impl Source {
    fn new(route: Arc<Route>, now: Instant) -> Self {
        Self {
            route,
            retired: false,
            seen: 0,
            active: now,
        }
    }
    /// Brings a lane's sources in line with the table: its own routes, kept ones with their state.
    pub fn follow(lane: usize, table: &[Arc<Route>], sources: &mut Vec<Self>) {
        let mine = |r: &&Arc<Route>| r.lane == lane;
        sources.retain(|s| table.iter().any(|r| Arc::ptr_eq(r, &s.route)));
        for route in table.iter().filter(mine) {
            if !sources.iter().any(|s| Arc::ptr_eq(route, &s.route)) {
                sources.push(Self::new(Arc::clone(route), Instant::now()));
            }
        }
    }
    #[inline]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.route.socket.as_fd()
    }
}

pub struct Manager {
    routes: Arc<Routes>,
    port: u16,
    family: Family,
    buffer: i32,
    features: Features,
    pub open: Vec<Source>,
    // Read by the other lanes; a retired one moves to `open`, which reads it to the end.
    lent: Vec<Source>,
    lanes: usize,
    check: Instant,
    backoff: Vec<(SocketAddr, Instant)>,
}

impl Manager {
    pub fn new(
        socket: &UdpSocket,
        buffer: i32,
        features: Features,
        now: Instant,
    ) -> std::io::Result<Self> {
        let port = socket.local_addr()?.port();
        underlay::share_port(socket)?;
        Ok(Self {
            routes: Arc::new(Routes {
                table: Mutex::new(Arc::from(Vec::new())),
                generation: AtomicUsize::new(0),
                want: Mutex::new(None),
                published: ermine_core::poll::Hooks::new(),
            }),
            port,
            family: underlay::family_of(socket),
            buffer,
            features,
            open: Vec::with_capacity(MAX_OPEN),
            lent: Vec::new(),
            lanes: 1,
            check: now + CHECK_EVERY,
            backoff: Vec::new(),
        })
    }
    #[must_use]
    pub fn lanes(mut self, lanes: usize) -> Self {
        self.lanes = lanes.max(1);
        self
    }
    fn sources(&self) -> impl Iterator<Item = &Source> {
        self.open.iter().chain(&self.lent)
    }
    // The lane with the fewest routes; the main loop, which has more to do, last.
    fn next_lane(&self) -> usize {
        let load = |lane: usize| {
            self.sources()
                .filter(|s| !s.retired && s.route.lane == lane)
                .count()
        };
        (0..self.lanes)
            .rev()
            .min_by_key(|&lane| load(lane))
            .unwrap_or(0)
    }
    #[inline]
    pub fn routes(&self) -> Arc<Routes> {
        Arc::clone(&self.routes)
    }
    #[inline]
    pub fn shared(&self) -> &Routes {
        &self.routes
    }
    fn live(&self) -> usize {
        self.sources().filter(|s| !s.retired).count()
    }
    fn publish(&self) {
        let table: Vec<_> = self
            .sources()
            .filter(|s| !s.retired)
            .map(|s| Arc::clone(&s.route))
            .collect();
        *ermine_core::small::lock(&self.routes.table) = Arc::from(table);
        self.routes.generation.fetch_add(1, Ordering::Release);
        self.routes.published.run();
    }
    /// When `tick` next has work: a path check while a route is open, or closing a retired socket.
    pub fn next_due(&self, now: Instant) -> Option<Instant> {
        if self.sources().any(|s| s.retired) {
            Some(self.check.min(now + CLOSE_CHECK))
        } else if self.open.is_empty() && self.lent.is_empty() {
            None
        } else {
            Some(self.check)
        }
    }
    fn install(&mut self, addr: SocketAddr, now: Instant) {
        let (port, family) = (self.port, self.family);
        self.install_with(addr, now, || underlay::open_connected(port, family, addr));
    }
    fn install_with(
        &mut self,
        addr: SocketAddr,
        now: Instant,
        open: impl FnOnce() -> std::io::Result<(UdpSocket, underlay::SocketTarget)>,
    ) {
        self.backoff.retain(|(_, until)| now < *until);
        if self.backoff.iter().any(|(a, _)| *a == addr)
            || self.live() >= MAX_ROUTES * self.lanes
            || self.open.len() >= MAX_OPEN
            || self.sources().any(|s| !s.retired && s.route.addr == addr)
        {
            return;
        }
        let Some(key) = crate::udp_batch::route_key(addr, self.family) else {
            return;
        };
        let opened = open().and_then(|(socket, steering)| {
            crate::udp_batch::configure_with(
                &socket,
                self.buffer,
                &mut Stats::default(),
                self.features,
            )?;
            socket.set_nonblocking(true)?;
            Ok((socket, steering))
        });
        match opened {
            Ok((socket, steering)) => {
                let mut route = Route::new(addr, key, socket, steering);
                route.lane = self.next_lane();
                let to = if route.lane == 0 {
                    &mut self.open
                } else {
                    &mut self.lent
                };
                to.push(Source::new(Arc::new(route), now));
                self.publish();
            }
            Err(error) => {
                tracing::warn!("connected socket to {addr}: {error}");
                if self.backoff.len() >= MAX_OPEN {
                    self.backoff.remove(0);
                }
                self.backoff.push((addr, now + RETRY));
            }
        }
    }
    pub fn set_gro(&self, on: bool) -> std::io::Result<()> {
        let mut result = Ok(());
        for source in self.sources() {
            if let Err(error) = crate::udp_batch::set_gro(&source.route.socket, on) {
                result = Err(error);
            }
        }
        result
    }
    /// `wanted` tells whether a peer is reached there: anyone can send from an address.
    pub fn tick(&mut self, now: Instant, wanted: impl FnOnce(SocketAddr) -> bool) -> bool {
        let before = self.open.len() + self.lent.len();
        let want = ermine_core::small::lock(&self.routes.want).take();
        if let Some(addr) = want.filter(|&addr| wanted(addr)) {
            self.install(addr, now);
        }
        let mut retire = false;
        let steering = ermine_core::selection::socket_version();
        let full = now >= self.check;
        if full {
            self.check = now + CHECK_EVERY;
        }
        for source in self.open.iter_mut().chain(&mut self.lent) {
            if source.retired {
                continue;
            }
            let route = &source.route;
            let mut stale =
                route.failed.load(Ordering::Relaxed) || route.steering.version() != steering;
            if full {
                let used = route.used.load(Ordering::Relaxed);
                if used != source.seen {
                    (source.seen, source.active) = (used, now);
                }
                // The source address is fixed at connect; the network may have moved on.
                stale |= now.duration_since(source.active) >= IDLE
                    || underlay::source_for(self.family, route.addr)
                        != route
                            .socket
                            .local_addr()
                            .ok()
                            .map(|a| a.ip().to_canonical());
            }
            if stale {
                source.retired = true;
                retire = true;
            }
        }
        if retire {
            self.publish();
        }
        // Close once no sender holds it: until then it still takes the peer's inbound.
        for sources in [&mut self.open, &mut self.lent] {
            sources.retain(|s| !s.retired || Arc::strong_count(&s.route) > 1);
        }
        while self.open.len() < MAX_OPEN
            && let Some(at) = self.lent.iter().position(|s| s.retired)
        {
            self.open.push(self.lent.swap_remove(at));
        }
        retire || self.open.len() + self.lent.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::Offload;
    use crate::udp_batch::Sender;

    fn features() -> Features {
        Features {
            timestamps: false,
            offload: Offload::Off,
        }
    }
    fn main_socket() -> Result<(UdpSocket, Family), std::io::Error> {
        let (socket, family) = underlay::open(0)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        Ok((socket, family))
    }
    fn hot(routes: &Routes, addr: SocketAddr) {
        Hot::default().note(addr, HOT_PACKETS, routes);
    }

    #[test]
    fn route_shares_the_port_and_no_packet_is_lost() -> Result<(), Box<dyn std::error::Error>> {
        let (main, family) = main_socket()?;
        let port = main.local_addr()?.port();
        let now = Instant::now();
        let mut manager = Manager::new(&main, 1 << 18, features(), now)?;
        let (peer, other) = (
            UdpSocket::bind("127.0.0.1:0")?,
            UdpSocket::bind("127.0.0.1:0")?,
        );
        peer.set_read_timeout(Some(Duration::from_secs(2)))?;
        let addr = peer.local_addr()?;
        hot(&manager.routes(), addr);
        assert!(manager.tick(now, |_| true));
        let table = manager.routes().table();
        assert_eq!(table.len(), 1);
        // AF_INET even beside a dual-stack socket, so sends keep the cached route.
        assert!(table[0].socket.local_addr()?.is_ipv4());

        let mut sender = Sender::new(family);
        sender.gso = false;
        sender.attach(manager.routes());
        let mut stats = Stats::default();
        sender.queue(b"out", addr, &mut stats);
        sender.flush(&main, None, &mut stats);
        let mut buf = [0; 16];
        let (n, from) = peer.recv_from(&mut buf)?;
        assert_eq!((&buf[..n], from.port()), (&b"out"[..], port));
        assert_eq!(table[0].used.load(Ordering::Relaxed), 1);

        // Linux 4.9 picks within the port group by hash, later kernels the connected socket. Either
        // way, reading both sees each packet once, with its true source.
        peer.send_to(b"peer", ("127.0.0.1", port))?;
        other.send_to(b"other", ("127.0.0.1", port))?;
        std::thread::sleep(Duration::from_millis(50));
        main.set_nonblocking(true)?;
        let mut got = Vec::new();
        for socket in [&main, &table[0].socket] {
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                got.push((buf[..n].to_vec(), underlay::normalize(from)));
            }
        }
        got.sort();
        assert_eq!(
            got,
            [
                (b"other".to_vec(), other.local_addr()?),
                (b"peer".to_vec(), peer.local_addr()?),
            ]
        );
        Ok(())
    }

    #[test]
    fn lanes_share_the_routes_and_give_back_retired_ones() -> Result<(), Box<dyn std::error::Error>>
    {
        let (main, _) = main_socket()?;
        let now = Instant::now();
        let mut manager = Manager::new(&main, 1 << 18, features(), now)?.lanes(3);
        let peers = (0..6)
            .map(|_| UdpSocket::bind("127.0.0.1:0"))
            .collect::<Result<Vec<_>, _>>()?;
        for peer in &peers {
            hot(&manager.routes(), peer.local_addr()?);
            manager.tick(now, |_| true);
        }
        let table = manager.routes().table();
        // More than one lane's limit, and the main loop is the last choice.
        assert_eq!(
            table.iter().map(|r| r.lane).collect::<Vec<_>>(),
            [0, 0, 2, 1, 2, 1]
        );
        assert_eq!(manager.open.len(), 2);

        let mut sources = Vec::new();
        Source::follow(2, &table, &mut sources);
        assert_eq!(sources.len(), 2);
        sources[0].seen = 7;
        sources[1].route.overflow.store(9, Ordering::Relaxed);
        let failed = Arc::clone(&sources[1].route);
        failed.failed.store(true, Ordering::Relaxed);
        drop(table);
        manager.tick(now, |_| true);
        Source::follow(2, &manager.routes().table(), &mut sources);
        assert_eq!((sources.len(), sources[0].seen), (1, 7));
        // The main loop reads it until no sender holds it, and counts its drops from there.
        assert_eq!(manager.open.len(), 3);
        let moved = manager.open.iter().find(|s| Arc::ptr_eq(&s.route, &failed));
        assert_eq!(
            moved.map(|s| s.route.overflow.load(Ordering::Relaxed)),
            Some(9)
        );
        drop(failed);
        manager.tick(now, |_| true);
        assert_eq!(manager.open.len(), 2);
        Ok(())
    }

    #[test]
    fn a_lent_route_is_checked_and_not_opened_twice() -> Result<(), Box<dyn std::error::Error>> {
        let (main, _) = main_socket()?;
        let now = Instant::now();
        let mut manager = Manager::new(&main, 1 << 18, features(), now)?.lanes(2);
        let peer = UdpSocket::bind("127.0.0.1:0")?;
        hot(&manager.routes(), peer.local_addr()?);
        manager.tick(now, |_| true);
        assert!(manager.open.is_empty());
        assert_eq!(manager.next_due(now), Some(now + CHECK_EVERY));
        hot(&manager.routes(), peer.local_addr()?);
        manager.tick(now, |_| true);
        assert_eq!(manager.routes().table().len(), 1);
        Ok(())
    }

    #[test]
    fn many_retired_routes_close_together() -> Result<(), Box<dyn std::error::Error>> {
        let (main, _) = main_socket()?;
        let now = Instant::now();
        let mut manager = Manager::new(&main, 1 << 18, features(), now)?.lanes(8);
        // Kept open: a closed one could give its port, and so its route, to the next.
        let peers = (0..32)
            .map(|_| UdpSocket::bind("127.0.0.1:0"))
            .collect::<Result<Vec<_>, _>>()?;
        for peer in &peers {
            hot(&manager.routes(), peer.local_addr()?);
            manager.tick(now, |_| true);
        }
        let table = manager.routes().table();
        assert_eq!(table.len(), 32);
        for route in table.iter() {
            route.failed.store(true, Ordering::Relaxed);
        }
        manager.tick(now, |_| true);
        assert_eq!((manager.open.len(), manager.lent.len()), (MAX_OPEN, 24));
        drop(table);
        manager.tick(now, |_| true);
        assert_eq!(manager.sources().count(), 0);
        Ok(())
    }

    #[test]
    fn a_second_daemon_still_cannot_take_the_port() -> Result<(), Box<dyn std::error::Error>> {
        let (main, _) = main_socket()?;
        let port = main.local_addr()?.port();
        let _manager = Manager::new(&main, 1 << 18, features(), Instant::now())?;
        assert!(underlay::open(port).is_err());
        Ok(())
    }

    #[test]
    fn idle_route_retires_and_its_peer_returns_to_the_main_socket()
    -> Result<(), Box<dyn std::error::Error>> {
        let (main, family) = main_socket()?;
        let port = main.local_addr()?.port();
        let start = Instant::now();
        let mut manager = Manager::new(&main, 1 << 18, features(), start)?;
        assert_eq!(manager.next_due(start), None, "idle: no check");
        let published = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&published);
        let hook: ermine_core::poll::Hook = Arc::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        manager.routes().on_publish(&hook);
        let peer = UdpSocket::bind("127.0.0.1:0")?;
        hot(&manager.routes(), peer.local_addr()?);
        manager.tick(start, |_| true);
        assert_eq!(published.load(Ordering::Relaxed), 1);
        assert_eq!(manager.next_due(start), Some(start + CHECK_EVERY));
        let mut sender = Sender::new(family);
        sender.attach(manager.routes());
        let mut stats = Stats::default();
        sender.queue(b"x", peer.local_addr()?, &mut stats);
        sender.flush(&main, None, &mut stats);

        let late = start + IDLE + CHECK_EVERY;
        manager.tick(start + CHECK_EVERY, |_| true);
        assert!(manager.tick(late, |_| true));
        assert_eq!(published.load(Ordering::Relaxed), 2);
        assert_eq!(manager.open.len(), 1);
        assert_eq!(manager.routes().table().len(), 0);
        assert_eq!(manager.next_due(late), Some(late + CLOSE_CHECK));
        sender.refresh();
        manager.tick(late, |_| true);
        assert_eq!(manager.open.len(), 0);
        assert_eq!(manager.next_due(late), None);
        // A child forked by a parallel test holds the closed route until it execs, and a
        // packet sent meanwhile goes there: resend. An open route would still take them all.
        main.set_read_timeout(Some(Duration::from_millis(100)))?;
        let mut buf = [0; 16];
        let mut n = 0;
        for _ in 0..50 {
            peer.send_to(b"back", ("127.0.0.1", port))?;
            if let Ok((got, _)) = main.recv_from(&mut buf) {
                n = got;
                break;
            }
        }
        assert_eq!(&buf[..n], b"back");
        Ok(())
    }

    #[test]
    fn a_closed_peer_port_loses_packets_but_nothing_fails() -> Result<(), Box<dyn std::error::Error>>
    {
        let (main, family) = main_socket()?;
        let now = Instant::now();
        let mut manager = Manager::new(&main, 1 << 18, features(), now)?;
        let addr = UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
        hot(&manager.routes(), addr);
        manager.tick(now, |_| true);
        let mut sender = Sender::new(family);
        sender.gso = false;
        sender.attach(manager.routes());
        let mut stats = Stats::default();
        for _ in 0..4 {
            sender.queue(b"x", addr, &mut stats);
            sender.flush(&main, None, &mut stats);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(stats.udp_sent >= 1);
        assert!(!manager.routes().table()[0].failed.load(Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn slow_traffic_gets_no_route() -> Result<(), Box<dyn std::error::Error>> {
        let (main, _) = main_socket()?;
        let now = Instant::now();
        let mut manager = Manager::new(&main, 1 << 18, features(), now)?;
        let mut hot = Hot::default();
        let addr: SocketAddr = "127.0.0.1:9".parse()?;
        hot.note(addr, HOT_PACKETS - 1, &manager.routes());
        assert!(!manager.tick(now, |_| true));
        if let Some(slot) = hot.slots[0].as_mut() {
            slot.2 = now.checked_sub(HOT_WINDOW * 2).unwrap_or(now);
        }
        hot.note(addr, 1, &manager.routes());
        assert!(!manager.tick(now, |_| true));
        Ok(())
    }

    #[test]
    fn only_peers_get_routes_and_up_to_the_limit() -> Result<(), Box<dyn std::error::Error>> {
        let (main, _) = main_socket()?;
        let now = Instant::now();
        let mut manager = Manager::new(&main, 1 << 18, features(), now)?;
        let peers = (0..=MAX_ROUTES)
            .map(|_| UdpSocket::bind("127.0.0.1:0"))
            .collect::<Result<Vec<_>, _>>()?;
        hot(&manager.routes(), peers[0].local_addr()?);
        assert!(!manager.tick(now, |_| false));
        assert!(manager.routes().table().is_empty());
        for peer in &peers {
            hot(&manager.routes(), peer.local_addr()?);
            manager.tick(now, |_| true);
        }
        assert_eq!(manager.routes().table().len(), MAX_ROUTES);
        Ok(())
    }

    fn manager_without_sockets(now: Instant) -> Manager {
        Manager {
            routes: Arc::new(Routes {
                table: Mutex::new(Arc::from([])),
                generation: AtomicUsize::new(0),
                want: Mutex::new(None),
                published: ermine_core::poll::Hooks::new(),
            }),
            port: 9,
            family: Family::V4,
            buffer: 0,
            features: features(),
            lent: Vec::new(),
            lanes: 1,
            open: Vec::new(),
            check: now,
            backoff: Vec::new(),
        }
    }

    #[test]
    fn failed_connects_back_off_only_their_destination() -> Result<(), Box<dyn std::error::Error>> {
        let now = Instant::now();
        let mut manager = manager_without_sockets(now);
        let one = "127.0.0.1:9".parse()?;
        let two = "127.0.0.2:9".parse()?;
        manager.install_with(
            one,
            now,
            || Err(std::io::ErrorKind::PermissionDenied.into()),
        );
        manager.install_with(one, now, || panic!("destination still cooling down"));
        let mut attempted = false;
        manager.install_with(two, now, || {
            attempted = true;
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert!(attempted);
        assert_eq!(manager.backoff.len(), 2);
        manager.install_with(one, now + RETRY, || {
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert_eq!(manager.backoff.len(), 1);
        for port in 10..30 {
            manager.install_with(
                SocketAddr::from(([127, 0, 0, 1], port)),
                now + RETRY,
                || Err(std::io::ErrorKind::PermissionDenied.into()),
            );
        }
        assert_eq!(manager.backoff.len(), MAX_OPEN);
        Ok(())
    }

    #[test]
    fn gro_failures_are_reported_for_retry() -> Result<(), Box<dyn std::error::Error>> {
        let now = Instant::now();
        let mut manager = manager_without_sockets(now);
        assert!(manager.set_gro(false).is_ok());
        let addr = "127.0.0.1:9".parse()?;
        manager.open.push(Source {
            route: crate::udp_batch::tests::injected_route(addr)?,
            retired: false,
            seen: 0,
            active: now,
        });
        assert!(manager.set_gro(false).is_err());
        Ok(())
    }
}
