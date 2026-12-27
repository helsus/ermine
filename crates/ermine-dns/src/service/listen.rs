//! The listeners: binding with fallback, accepting, and TCP client connections.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ermine_core::backoff::Backoff;
use tokio::io::Interest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;

use super::super::forward::{Client, Kind, REPLY_MAX, hog};
use super::super::router;
use super::net::Ready;
use super::{BURST, CONN_OUT_CAP, Event, Service};
use crate::ListenerInfo;
use crate::config::ExitScope;

const MAX_CONNS: usize = 8;

const FRAMES_PER_ROUND: usize = 4;

const IDLE: Duration = Duration::from_secs(10);

pub(super) enum Sock {
    Udp(UdpSocket),
    Tcp(TcpListener),
}

pub(super) struct Listener {
    pub(super) sock: Sock,
    pub(super) local: SocketAddr,
    pub(super) registration: router::ListenerId,
}

impl Listener {
    pub(super) fn serves(&self, dst: SocketAddr) -> bool {
        self.local == dst || self.local.ip().is_unspecified() && self.local.port() == dst.port()
    }

    // None: nothing to read. `dst` is the address the client asked, also on a wildcard.
    fn receive(&self, i: usize, buf: &mut [u8]) -> Option<(usize, Client, Option<u32>)> {
        let Sock::Udp(s) = &self.sock else {
            return None;
        };
        let (n, from, arrival) = s
            .try_io(Interest::READABLE, || {
                ermine_core::underlay::recv_with_arrival(s.as_fd(), buf)
            })
            .ok()?;
        let asked = arrival
            .map(|a| a.local)
            .filter(|ip| self.local.ip().is_unspecified() && !ip.is_multicast());
        let client = Client {
            src: ermine_core::underlay::normalize(from),
            dst: asked.map_or(self.local, |ip| SocketAddr::new(ip, self.local.port())),
            kind: Kind::Udp(u8::try_from(i).unwrap_or(0)),
        };
        Some((n, client, arrival.map(|a| a.ifindex)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Down,
    Primary,
    Fallback,
}

#[allow(clippy::struct_excessive_bools)] // Independent listener and logging flags.
pub(super) struct Entry {
    pub(super) want: SocketAddr,
    pub(super) tcp: bool,
    fallback: Option<u16>,
    // MagicDNS itself: 100.100.100.100, or our own address without it. Not --dns-listen.
    pub(super) service: bool,
    pub(super) exit: bool,
    // The peer API, on an own tailnet address: DNS for the clients of this exit node.
    pub(super) peer: bool,
    pub(super) bound: Option<Listener>,
    pub(super) errno: i32,
    backoff: Backoff,
    next: Instant,
    logged: (Mode, i32),
    pub(super) failed_logged: bool,
}

const RETRY: Backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));

impl Entry {
    fn allows(&self, ip: IpAddr, ingress: Option<u32>, scopes: &[ExitScope]) -> bool {
        let ok = ermine_core::source::admit(ip, ingress)
            || (self.exit
                && scopes.iter().any(|s| {
                    s.port == self.want.port()
                        && s.lan
                            .iter()
                            .any(|prefix| prefix.contains(&ip.to_canonical()))
                }));
        if !ok {
            ermine_core::source::count_refused();
        }
        ok
    }

    pub(super) fn new(want: SocketAddr, tcp: bool, fallback: Option<u16>, now: Instant) -> Self {
        Self {
            want,
            tcp,
            fallback,
            service: fallback.is_some(),
            exit: false,
            peer: false,
            bound: None,
            errno: 0,
            backoff: RETRY,
            next: now,
            logged: (Mode::Down, 0),
            failed_logged: false,
        }
    }
    pub(super) fn peer(ip: IpAddr, now: Instant) -> Self {
        let mut entry = Self::new(SocketAddr::new(ip, peer_port(ip, 0)), true, None, now);
        entry.peer = true;
        entry
    }
    // A few ports that follow from the address, so a restart keeps the port; then any.
    fn bind_peer(&mut self, now: Instant) {
        let ip = self.want.ip();
        for attempt in 0..=5 {
            let port = if attempt < 5 {
                peer_port(ip, attempt)
            } else {
                0
            };
            match bind_listener(SocketAddr::new(ip, port), true) {
                Ok(mut l) => {
                    if let Sock::Tcp(s) = &l.sock {
                        l.local = s.local_addr().unwrap_or(l.local);
                        // As tailscaled: the kernel answers no handshake from another link.
                        if let Some(iface) = crate::exit_iface()
                            && let Err(e) = ermine_core::underlay::bind_device(s.as_fd(), iface)
                        {
                            tracing::warn!("dns: exit clients' port not bound to {iface}: {e}");
                        }
                    }
                    self.want = l.local;
                    (self.bound, self.errno) = (Some(l), 0);
                    self.backoff.reset();
                    return self.note();
                }
                Err(e) => self.errno = e.raw_os_error().unwrap_or(-1),
            }
            if self.errno != libc::EADDRINUSE {
                break;
            }
        }
        self.next = now + self.backoff.step();
        self.note();
    }
    pub(super) fn mode(&self) -> Mode {
        match &self.bound {
            None => Mode::Down,
            Some(l) if l.local == self.want => Mode::Primary,
            Some(_) => Mode::Fallback,
        }
    }
    pub(super) fn retry_at(&self) -> Option<Instant> {
        (self.mode() != Mode::Primary).then_some(self.next)
    }
    pub(super) fn reset(&mut self, now: Instant) {
        self.backoff.reset();
        self.next = now;
    }
    pub(super) fn info(&self) -> ListenerInfo {
        ListenerInfo {
            want: self.want,
            tcp: self.tcp,
            bound: self.bound.as_ref().map(|l| l.local),
            errno: self.errno,
        }
    }
    pub(super) fn bind(&mut self, now: Instant) {
        if now < self.next || self.mode() == Mode::Primary {
            return;
        }
        if self.peer {
            return self.bind_peer(now);
        }
        match bind_listener(self.want, self.tcp) {
            Ok(l) => {
                self.bound = Some(l);
                self.errno = 0;
                self.backoff.reset();
            }
            Err(e) => {
                let busy = e.kind() == io::ErrorKind::AddrInUse;
                self.errno = e.raw_os_error().unwrap_or(-1);
                // Doubling for any error: a missing address is retried by its
                // own events (a new map resets the entry), not every second.
                self.next = now + self.backoff.step();
                if busy
                    && self.bound.is_none()
                    && let Some(port) = self.fallback
                {
                    match bind_listener(SocketAddr::new(self.want.ip(), port), self.tcp) {
                        Ok(l) => self.bound = Some(l),
                        Err(e) => self.errno = e.raw_os_error().unwrap_or(-1),
                    }
                }
            }
        }
        self.note();
    }
    pub(super) fn note(&mut self) {
        let (mode, prev) = (self.mode(), self.logged);
        if (mode, self.errno) == prev {
            return;
        }
        self.logged = (mode, self.errno);
        let proto = if self.tcp { "TCP" } else { "UDP" };
        let err = io::Error::from_raw_os_error(self.errno);
        let want = self.want;
        match (mode, &self.bound) {
            (Mode::Fallback, Some(l)) => {
                tracing::warn!(
                    "dns: {want} ({proto}) in use ({err}); serving on {} and retrying",
                    l.local
                );
            }
            (Mode::Primary, _) if self.peer => {
                self.failed_logged = false;
                tracing::info!("dns: answering exit node clients on {want}");
            }
            (Mode::Primary, _) if prev.0 == Mode::Fallback => {
                tracing::info!("dns: {want} ({proto}) is free; moved back from the fallback port");
            }
            (Mode::Primary, _) if self.failed_logged => {
                self.failed_logged = false;
                tracing::info!("dns: listening on {want} ({proto})");
            }
            (Mode::Down, _)
                if self.errno != libc::EADDRNOTAVAIL || !(self.service || self.peer) =>
            {
                self.failed_logged = true;
                tracing::warn!("dns: cannot listen on {want} ({proto}): {err}; retrying");
            }
            _ => {}
        }
    }
}

pub(super) struct ConnLink {
    pub(super) client: Client,
    pub(super) replies: mpsc::UnboundedSender<Vec<u8>>,
    pub(super) backlog: Arc<AtomicUsize>,
    pub(super) task: AbortHandle,
}

#[derive(Default)]
struct OutBuf {
    bytes: Vec<u8>,
    sent: usize,
}

impl OutBuf {
    fn unsent(&self) -> &[u8] {
        &self.bytes[self.sent..]
    }
    fn wrote(&mut self, n: usize) {
        self.sent += n;
        if self.sent == self.bytes.len() {
            self.bytes.clear();
            self.sent = 0;
        }
    }
    fn push(&mut self, reply: &[u8]) {
        self.bytes.drain(..self.sent);
        self.sent = 0;
        self.bytes.extend_from_slice(reply);
    }
}

async fn client_conn(
    mut stream: TcpStream,
    client: Client,
    mut replies: mpsc::UnboundedReceiver<Vec<u8>>,
    backlog: Arc<AtomicUsize>,
    events: mpsc::Sender<Event>,
    mut serving: watch::Receiver<bool>,
) {
    let (mut reader, mut writer) = stream.split();
    let mut inbuf = Vec::new();
    let mut out = OutBuf::default();
    let mut tmp = [0u8; 2048];
    let mut pending = 0usize;
    let mut eof = false;
    let mut deadline = tokio::time::Instant::now() + IDLE;
    let frame = |inbuf: &[u8]| {
        (inbuf.len() >= 2).then(|| 2 + usize::from(u16::from_be_bytes([inbuf[0], inbuf[1]])))
    };
    loop {
        // Without a config frames stay buffered until one arrives.
        let mut taken = 0;
        while *serving.borrow()
            && taken < FRAMES_PER_ROUND
            && backlog.load(Ordering::Acquire) <= CONN_OUT_CAP / 4
            && let Some(len) = frame(&inbuf)
        {
            if len > 2 + REPLY_MAX {
                return;
            }
            if inbuf.len() < len {
                break;
            }
            let query = inbuf[2..len].to_vec();
            inbuf.drain(..len);
            if events.send(Event::Query(client, query)).await.is_err() {
                return;
            }
            // Only whole queries count: single bytes must not hold one of the few places.
            deadline = tokio::time::Instant::now() + IDLE;
            pending += 1;
            taken += 1;
        }
        // After EOF only complete frames are answered; an incomplete tail is not.
        let whole = frame(&inbuf).is_some_and(|len| inbuf.len() >= len);
        if eof && pending == 0 && backlog.load(Ordering::Acquire) == 0 && !whole {
            return;
        }
        // Backpressure: no reads while earlier answers are unsent or the input is full.
        let reads = !eof
            && backlog.load(Ordering::Acquire) <= CONN_OUT_CAP / 4
            && inbuf.len() < 2 + REPLY_MAX;
        // Never past the input cap, so a full frame and the next one both fit.
        let room = (2 + REPLY_MAX - inbuf.len()).min(tmp.len());
        let more = taken == FRAMES_PER_ROUND && whole;
        tokio::select! {
            biased;
            read = reader.read(&mut tmp[..room]), if reads => match read {
                Ok(0) => eof = true,
                Ok(n) => {
                    inbuf.extend_from_slice(&tmp[..n]);
                }
                Err(_) => return,
            },
            written = writer.write(out.unsent()), if !out.unsent().is_empty() => match written {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    out.wrote(n);
                    backlog.fetch_sub(n, Ordering::AcqRel);
                }
            },
            Some(reply) = replies.recv() => {
                pending = pending.saturating_sub(1);
                out.push(&reply);
            }
            Ok(()) = serving.changed() => {}
            () = tokio::task::yield_now(), if more => {}
            () = tokio::time::sleep_until(deadline) => return,
        }
    }
}

/// Paces accepts after a resource error such as EMFILE: tokio registers no waker for an
/// accept error, and the listener stays readable, so retrying at once would spin.
pub(super) struct AcceptPause {
    pub(super) until: Option<Instant>,
    backoff: Backoff,
}

impl AcceptPause {
    const FIRST: Duration = Duration::from_millis(5);
    const MAX: Duration = Duration::from_secs(1);
    pub(super) const TRIES: usize = 4;

    pub(super) fn new() -> Self {
        Self {
            until: None,
            backoff: Backoff::new(Self::FIRST, Self::MAX),
        }
    }

    pub(super) fn paused(&mut self, now: Instant) -> bool {
        match self.until {
            Some(t) if now < t => true,
            Some(_) => {
                self.until = None;
                false
            }
            None => false,
        }
    }

    /// After an accept error: true to accept again now, for an error of that one
    /// connection; otherwise accepts pause, longer each time in a row.
    pub(super) fn failed(&mut self, error: &io::Error, now: Instant) -> bool {
        use io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted};
        if matches!(
            error.kind(),
            ConnectionAborted | ConnectionReset | Interrupted
        ) {
            return true;
        }
        self.until = Some(now + self.backoff.step());
        false
    }

    pub(super) fn accepted(&mut self) {
        self.backoff.reset();
    }
}

pub(super) fn peer_port(ip: IpAddr, attempt: u8) -> u16 {
    let bytes = match ip {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    };
    // FNV-1a over the last three bytes, which a node's two addresses mostly share.
    let hash = bytes[13..]
        .iter()
        .fold(0x811c_9dc5 ^ u32::from(attempt), |h, &b| {
            (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
        });
    let [_, a, b, _] = hash.to_be_bytes();
    0x8000 | u16::from_be_bytes([a, b])
}

pub(super) fn bind_listener(addr: SocketAddr, tcp: bool) -> io::Result<Listener> {
    let sock = if tcp {
        let l = std::net::TcpListener::bind(addr)?;
        l.set_nonblocking(true)?;
        Sock::Tcp(TcpListener::from_std(l)?)
    } else {
        let u = std::net::UdpSocket::bind(addr)?;
        u.set_nonblocking(true)?;
        // Without it, admission sees only the source address, not the interface.
        let _ = ermine_core::underlay::enable_pktinfo(u.as_fd(), addr.is_ipv6());
        Sock::Udp(UdpSocket::from_std(u)?)
    };
    let registration = router::ListenerId::fresh().map_err(|_| io::Error::other("closed"))?;
    Ok(Listener {
        sock,
        local: addr,
        registration,
    })
}

impl Service {
    pub(super) fn sockets(&mut self, ready: &mut Vec<Ready>, buf: &mut [u8]) {
        let now = Instant::now();
        for r in ready.drain(..) {
            match r {
                Ready::Lost(i) => {
                    let entry = &mut self.net.listeners[i];
                    entry.bound = None;
                    entry.reset(now);
                    self.rebind = Some(now);
                }
                Ready::Udp(i) => {
                    for _ in 0..BURST {
                        let entry = &self.net.listeners[i];
                        let Some((n, client, ingress)) = entry
                            .bound
                            .as_ref()
                            .and_then(|l| l.receive(i, &mut buf[..REPLY_MAX]))
                        else {
                            break;
                        };
                        if entry.allows(client.src.ip(), ingress, &self.scopes)
                            && !self.net.sent_by_us(&client)
                            && let Some(e) = self.engine.as_mut()
                        {
                            e.query(client, &buf[..n], now, &mut self.net);
                        }
                    }
                }
                Ready::Accept(i, stream, peer) => self.accept(i, stream, peer),
                Ready::Paused => {}
                Ready::Slot(slot, i) => {
                    let Some(e) = self.engine.as_mut() else {
                        continue;
                    };
                    for _ in 0..BURST {
                        // An answer releases the slot's sockets.
                        let Some((socket, _, open)) = self.net.socks[slot].get_mut(i) else {
                            break;
                        };
                        let Ok((n, from)) = socket.try_recv_from(buf) else {
                            break;
                        };
                        *open = open.saturating_sub(1);
                        if n <= REPLY_MAX {
                            e.response(
                                slot,
                                ermine_core::underlay::normalize(from),
                                &buf[..n],
                                now,
                                &mut self.net,
                            );
                        }
                    }
                }
            }
        }
    }

    fn accept(&mut self, i: usize, stream: TcpStream, peer: SocketAddr) {
        let peer = ermine_core::underlay::normalize(peer);
        let entry = &self.net.listeners[i];
        let Some(l) = &entry.bound else { return };
        if entry.peer {
            return self.accept_peer(l.local, stream, peer);
        }
        self.net.conns.retain(|c| !c.replies.is_closed());
        let ingress = ermine_core::underlay::accepted_ingress(stream.as_fd());
        if !entry.allows(peer.ip(), ingress, &self.scopes) {
            return;
        }
        let conns = &mut self.net.conns;
        if conns.len() >= MAX_CONNS {
            let ips = || conns.iter().map(|c| c.client.src.ip());
            let oldest = hog(peer.ip(), ips().collect()).and_then(|h| ips().position(|ip| ip == h));
            let Some(oldest) = oldest else { return };
            conns.remove(oldest).task.abort();
        }
        let client = Client {
            src: peer,
            dst: l.local,
            kind: Kind::Tcp(self.next_conn),
        };
        self.next_conn = self.next_conn.wrapping_add(1).max(1);
        let (replies, rx) = mpsc::unbounded_channel();
        let backlog = Arc::new(AtomicUsize::new(0));
        let task = self.net.clients.spawn(client_conn(
            stream,
            client,
            rx,
            Arc::clone(&backlog),
            self.net.events.clone(),
            self.net.serving.subscribe(),
        ));
        self.net.conns.push(ConnLink {
            client,
            replies,
            backlog,
            task,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{net, quiet_port, tcp_accepted};
    use super::super::{DRAIN_GRACE, SERVICE_V4};
    use super::*;
    use crate::forward::{Io, TCP_REPLY_MAX};

    #[test]
    fn written_answers_leave_the_buffer_of_a_slow_client() {
        let mut out = OutBuf::default();
        out.push(&[1; 1000]);
        out.wrote(999);
        for _ in 0..1000 {
            out.push(&[2; 1000]);
            assert_eq!(out.unsent().len(), 1001);
            out.wrote(1000);
        }
        assert_eq!(out.unsent(), [2]);
        assert!(out.bytes.len() <= 1001);
    }

    #[test]
    fn accept_errors_pause_with_backoff_and_connection_errors_retry() {
        let t0 = Instant::now();
        let mut pause = AcceptPause::new();
        assert!(!pause.paused(t0));
        let aborted = io::Error::from(io::ErrorKind::ConnectionAborted);
        assert!(pause.failed(&aborted, t0));
        assert!(!pause.paused(t0));
        let emfile = io::Error::from_raw_os_error(libc::EMFILE);
        assert!(!pause.failed(&emfile, t0));
        assert_eq!(pause.until, Some(t0 + AcceptPause::FIRST));
        assert!(pause.paused(t0 + AcceptPause::FIRST / 2));
        assert!(!pause.paused(t0 + AcceptPause::FIRST));
        assert_eq!(pause.until, None);
        assert!(!pause.failed(&emfile, t0));
        assert_eq!(pause.until, Some(t0 + AcceptPause::FIRST * 2));
        for _ in 0..16 {
            pause.failed(&emfile, t0);
        }
        assert_eq!(pause.until, Some(t0 + AcceptPause::MAX));
        pause.accepted();
        assert_eq!(pause.backoff, AcceptPause::new().backoff);
    }

    #[test]
    fn exit_listeners_admit_only_their_trusted_global_prefixes() {
        let scope = crate::config::ExitScope {
            port: 1101,
            mark: 123,
            proxy_dns: false,
            root: crate::config::ExitRoot::None,
            lan: vec!["2001:db8:1::/64".parse().unwrap()],
        };
        for tcp in [false, true] {
            let mut entry = Entry::new(
                SocketAddr::new(SERVICE_V4.into(), 1101),
                tcp,
                None,
                Instant::now(),
            );
            let lan = "2001:db8:1::1234".parse().unwrap();
            assert!(!entry.allows(lan, None, std::slice::from_ref(&scope)));
            entry.exit = true;
            assert!(entry.allows(lan, None, std::slice::from_ref(&scope)));
            assert!(!entry.allows(
                "2001:db8:2::1234".parse().unwrap(),
                None,
                std::slice::from_ref(&scope)
            ));
            assert!(!entry.allows(lan, None, &[]));
            entry.want.set_port(1102);
            assert!(!entry.allows(lan, None, std::slice::from_ref(&scope)));
            assert!(entry.allows("192.168.1.2".parse().unwrap(), Some(1), &[]));
            let before = ermine_core::source::refused();
            assert!(!entry.allows("8.8.8.8".parse().unwrap(), Some(2), &[]));
            assert!(ermine_core::source::refused() > before);
        }
    }

    #[tokio::test]
    async fn a_tailnet_source_is_refused_over_tcp_on_another_link() {
        use ermine_core::source::{Class, Table, publish};
        let want = quiet_port();
        let alive = super::super::Alive(std::sync::mpsc::sync_channel(1).0);
        let (mut service, _events) = Service::new(&[want], alive);
        let tcp = service.net.listeners.iter().position(|e| e.tcp);
        let tcp = tcp.expect("a TCP listener");
        service.net.listeners[tcp].bind(Instant::now());
        for (class, conns) in [(Class::Wan, 0), (Class::Tunnel, 1)] {
            let (stream, _peer) = tcp_accepted();
            let Some(link) = ermine_core::underlay::accepted_ingress(stream.as_fd()) else {
                return; // qemu-user
            };
            publish(Table {
                nets: vec![("100.64.0.0/10".parse().expect("net"), Class::Tunnel)],
                links: vec![(link, class)],
                own: Vec::new(),
            });
            service.accept(tcp, stream, "100.90.0.7:5".parse().expect("peer"));
            assert_eq!(service.net.conns.len(), conns, "{class:?}");
        }
    }

    #[tokio::test]
    async fn a_peer_with_most_connections_gives_one_up_to_another() {
        let (probe, _far) = tcp_accepted();
        if ermine_core::underlay::accepted_ingress(probe.as_fd()).is_none() {
            return; // qemu-user
        }
        let alive = super::super::Alive(std::sync::mpsc::sync_channel(1).0);
        let (mut service, _events) = Service::new(&[quiet_port()], alive);
        let tcp = service.net.listeners.iter().position(|e| e.tcp);
        let tcp = tcp.expect("a TCP listener");
        service.net.listeners[tcp].bind(Instant::now());
        let mut far = Vec::new();
        let mut accept = |service: &mut Service, peer: &str| {
            let (stream, end) = tcp_accepted();
            far.push(end);
            service.accept(tcp, stream, peer.parse().expect("peer"));
            let kinds = service.net.conns.iter().map(|c| c.client.kind);
            kinds.collect::<Vec<_>>()
        };
        for _ in 0..MAX_CONNS {
            accept(&mut service, "192.168.1.2:5");
        }
        // Cutting one off keeps the order of the others.
        let cut = service.net.conns[0].client;
        service.net.conns[0]
            .backlog
            .store(CONN_OUT_CAP, Ordering::Release);
        service.net.reply(&cut, b"answer");
        assert_eq!(service.net.conns.len(), MAX_CONNS - 1);
        let full = accept(&mut service, "192.168.1.2:5");
        assert_eq!(full, (2..=9).map(Kind::Tcp).collect::<Vec<_>>());
        assert_eq!(accept(&mut service, "192.168.1.2:6"), full);
        let now = accept(&mut service, "192.168.1.3:5");
        assert_eq!((now.len(), &now[..MAX_CONNS - 1]), (MAX_CONNS, &full[1..]));
        service.net.conns.clear();
        for _ in 0..MAX_CONNS {
            accept(&mut service, "127.0.0.1:5");
        }
        let full = accept(&mut service, "127.0.0.1:5");
        assert_eq!(accept(&mut service, "192.168.1.3:5"), full);
    }

    #[tokio::test]
    async fn a_wildcard_listener_answers_from_the_address_asked() {
        for (wildcard, asked) in [("0.0.0.0", "127.0.0.2"), ("::", "127.0.0.2"), ("::", "::1")] {
            let port = quiet_port().port();
            let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
            let want = SocketAddr::new(ip(wildcard), port);
            let mut entry = Entry::new(want, false, None, Instant::now());
            entry.bind(Instant::now());
            if entry.bound.is_none() && want.is_ipv6() {
                continue;
            }
            let any = if ip(asked).is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let asker = std::net::UdpSocket::bind(any).expect("bind");
            asker
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            // Connected: takes answers only from the address it asked.
            asker.connect((ip(asked), port)).expect("connect");
            asker.send(b"query").expect("send");
            let mut buf = [0; 64];
            let listener = entry.bound.as_ref().expect("bound");
            let Sock::Udp(s) = &listener.sock else {
                panic!("udp");
            };
            let (n, client, _) = loop {
                s.readable().await.expect("readable");
                if let Some(got) = listener.receive(0, &mut buf) {
                    break got;
                }
            };
            assert_eq!(&buf[..n], b"query");
            assert_eq!(client.dst, SocketAddr::new(ip(asked), port));
            let (mut net, _events) = net(DRAIN_GRACE);
            net.listeners.push(entry);
            net.reply(&client, b"answer");
            let n = asker.recv(&mut buf).expect("an answer");
            assert_eq!(&buf[..n], b"answer", "{wildcard} {asked}");
        }
    }

    #[tokio::test]
    async fn large_answers_that_finish_together_fit() {
        let (mut net, _events) = net(DRAIN_GRACE);
        let addr = SocketAddr::from(([127, 0, 0, 1], 53));
        let client = Client {
            src: addr,
            dst: addr,
            kind: Kind::Tcp(1),
        };
        let (replies, _rx) = mpsc::unbounded_channel();
        net.conns.push(ConnLink {
            client,
            replies,
            backlog: Arc::default(),
            task: net.clients.spawn(std::future::pending()),
        });
        for _ in 0..3 {
            net.reply(&client, &[7; TCP_REPLY_MAX]);
            assert_eq!(net.conns.len(), 1);
        }
    }

    #[tokio::test]
    async fn the_clients_share_one_limit_of_unread_answers() {
        let (mut net, _events) = net(DRAIN_GRACE);
        let addr = SocketAddr::from(([127, 0, 0, 1], 53));
        let clients = [1, 2, 3].map(|n| Client {
            src: addr,
            dst: addr,
            kind: Kind::Tcp(n),
        });
        let (replies, _rx) = mpsc::unbounded_channel();
        for client in clients {
            net.conns.push(ConnLink {
                client,
                replies: replies.clone(),
                backlog: Arc::default(),
                task: net.clients.spawn(std::future::pending()),
            });
        }
        let full = vec![7; CONN_OUT_CAP - 2];
        for client in &clients[..2] {
            net.reply(client, &full);
        }
        assert_eq!(net.conns.len(), 3);
        net.reply(&clients[2], b"answer");
        assert_eq!(net.conns.len(), 2);
    }

    #[tokio::test]
    async fn a_client_that_never_reads_is_cut_off_at_the_cap() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let reader = std::net::TcpStream::connect(addr).expect("connect"); // never reads
        let (stream, peer) = listener.accept().expect("accept");
        // Small buffers reach the cap long before the idle close, even under qemu.
        rustix::net::sockopt::set_socket_recv_buffer_size(&reader, 4096).expect("rcvbuf");
        rustix::net::sockopt::set_socket_send_buffer_size(&stream, 4096).expect("sndbuf");
        stream.set_nonblocking(true).expect("nb");
        let (mut net, _events) = net(DRAIN_GRACE);
        let client = Client {
            src: peer,
            dst: addr,
            kind: Kind::Tcp(1),
        };
        let (replies, rx) = mpsc::unbounded_channel();
        let backlog = Arc::new(AtomicUsize::new(0));
        let task = net.clients.spawn(client_conn(
            TcpStream::from_std(stream).expect("register"),
            client,
            rx,
            Arc::clone(&backlog),
            net.events.clone(),
            net.serving.subscribe(),
        ));
        net.conns.push(ConnLink {
            client,
            replies,
            backlog: Arc::clone(&backlog),
            task,
        });
        let answer = [7u8; 1000];
        for _ in 0..200_000 {
            net.reply(&client, &answer);
            assert!(
                backlog.load(Ordering::Acquire) <= CONN_OUT_CAP,
                "queue stayed bounded"
            );
            if net.conns.is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            net.conns.is_empty(),
            "the connection is closed once over the cap"
        );
        let joined = net.clients.join_next().await.expect("task");
        assert!(joined.expect_err("aborted").is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn single_bytes_do_not_hold_a_connection() {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut slow = std::net::TcpStream::connect(addr).expect("connect");
        let (stream, peer) = listener.accept().expect("accept");
        stream.set_nonblocking(true).expect("nb");
        let (net, _events) = net(DRAIN_GRACE);
        let client = Client {
            src: peer,
            dst: addr,
            kind: Kind::Tcp(1),
        };
        let (_replies, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(client_conn(
            TcpStream::from_std(stream).expect("register"),
            client,
            rx,
            Arc::default(),
            net.events.clone(),
            net.serving.subscribe(),
        ));
        for _ in 0..3 {
            slow.write_all(&[1]).expect("write");
            tokio::time::sleep(IDLE * 2 / 5).await;
        }
        assert!(task.is_finished());
    }

    #[tokio::test]
    async fn falls_back_when_the_port_is_taken_and_moves_back_when_free() {
        let occupant = std::net::UdpSocket::bind(quiet_port()).expect("occupy");
        let want = occupant.local_addr().expect("addr");
        let t0 = Instant::now();
        let mut e = Entry::new(want, false, Some(0), t0);
        e.bind(t0);
        assert_eq!(e.mode(), Mode::Fallback);
        let bound = e.info().bound.expect("bound");
        assert_eq!(bound.ip(), want.ip());
        assert_ne!(bound.port(), want.port());
        assert_eq!(e.errno, libc::EADDRINUSE);
        drop(occupant);
        e.bind(t0);
        assert_eq!(e.mode(), Mode::Fallback);
        e.bind(t0 + Duration::from_secs(2));
        assert_eq!((e.mode(), e.errno), (Mode::Primary, 0), "port {want}");
        assert_eq!((e.errno, e.backoff), (0, RETRY));
        let mut once = RETRY;
        once.step();
        drop(e);
        let mut e = Entry::new(want, false, None, t0);
        let hold = std::net::UdpSocket::bind(want).expect("occupy");
        e.bind(t0);
        assert_eq!((e.mode(), e.backoff), (Mode::Down, once));
        e.bind(t0 + Duration::from_millis(500));
        assert_eq!(e.backoff, once);
        e.reset(t0);
        e.bind(t0);
        assert_eq!(e.backoff, once);
        drop(hold);
    }

    // The router's port: no other one is tried while it is busy.
    #[tokio::test]
    async fn a_busy_router_port_is_retried_until_free() {
        let want = quiet_port();
        let v6 = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), want.port());
        let has_v6 = std::net::UdpSocket::bind("[::1]:0").is_ok();
        for want in [Some(want), has_v6.then_some(v6)].into_iter().flatten() {
            let hold_udp = std::net::UdpSocket::bind(want).expect("occupy");
            let hold_tcp = std::net::TcpListener::bind(want).expect("occupy");
            let t0 = Instant::now();
            let mut entries = [false, true].map(|tcp| Entry::new(want, tcp, None, t0));
            for e in &mut entries {
                e.bind(t0);
                assert_eq!((e.mode(), e.errno), (Mode::Down, libc::EADDRINUSE));
                assert_eq!(e.retry_at(), Some(t0 + Duration::from_secs(1)));
                e.bind(t0 + Duration::from_secs(1));
                assert_eq!(e.retry_at(), Some(t0 + Duration::from_secs(3)));
            }
            drop((hold_udp, hold_tcp));
            for e in &mut entries {
                e.bind(t0 + Duration::from_secs(3));
                assert_eq!((e.mode(), e.errno), (Mode::Primary, 0));
                assert_eq!((e.info().bound, e.retry_at()), (Some(want), None));
            }
        }
    }

    #[tokio::test]
    async fn tcp_and_udp_fall_back_independently() {
        let want = quiet_port();
        let _hold = std::net::TcpListener::bind(want).expect("occupy");
        let t0 = Instant::now();
        let mut tcp = Entry::new(want, true, Some(0), t0);
        let mut udp = Entry::new(want, false, Some(0), t0);
        tcp.bind(t0);
        udp.bind(t0);
        assert_eq!(tcp.mode(), Mode::Fallback);
        assert_eq!(udp.mode(), Mode::Primary);
        assert_ne!(tcp.info().bound.map(|b| b.port()), Some(want.port()));
    }
}
