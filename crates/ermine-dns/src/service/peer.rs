//! The peer API: DNS over plain HTTP/1.1 for the clients of this exit node, as tailscaled's
//! `/dns-query`. Who may ask is decided for each request.

use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use ermine_core::http1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::{Instant, timeout, timeout_at};

use super::super::forward::{Client, Kind, hog};
use super::{Event, Service};
use crate::counters::{self, Count};

pub(super) const MAX_PEERS: usize = 32;
const MAX_HEAD: usize = 2048;
const MAX_BODY: usize = 4096;
const IDLE: Duration = Duration::from_secs(30);
// A whole request after its first byte, and a whole answer written.
const REQUEST: Duration = Duration::from_secs(5);
const ANSWER: Duration = Duration::from_secs(10);
const DNS_TYPE: &str = "application/dns-message";

// The listener waits for a place: a connection that becomes idle wakes it.
pub(super) static WAITING: AtomicBool = AtomicBool::new(false);

pub(super) struct PeerLink {
    pub(super) client: Client,
    pub(super) replies: mpsc::UnboundedSender<Vec<u8>>,
    busy: Arc<AtomicBool>,
    pub(super) task: AbortHandle,
}

fn idle(c: &PeerLink) -> bool {
    !c.busy.load(Relaxed)
}

fn sources(conns: &[PeerLink]) -> Vec<IpAddr> {
    conns.iter().map(|c| c.client.src.ip()).collect()
}

/// Whether one more connection can be placed, or may have to wait as the parked one.
pub(super) fn room(conns: &[PeerLink], parked: bool) -> bool {
    let any = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    !parked
        && (conns.len() < MAX_PEERS || conns.iter().any(idle) || hog(any, sources(conns)).is_some())
}

struct Busy(Arc<AtomicBool>);

impl Busy {
    fn set(&self, busy: bool) {
        self.0.store(busy, Relaxed);
        if !busy && WAITING.load(Relaxed) {
            crate::service::wake();
        }
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.set(false);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    More,
    /// A status with no body; then the connection closes.
    Close(u16),
    /// 200 with no body: the length of the head, and whether to close.
    Empty(usize, bool),
    /// A DNS query: the lengths of head and body, and whether to close.
    Query(usize, usize, bool),
}

fn route(buf: &[u8], allowed: impl FnOnce() -> bool) -> Step {
    let req = match http1::request_head(buf, MAX_HEAD) {
        Ok(Some(req)) => req,
        Ok(None) => return Step::More,
        Err(_) if buf.len() > MAX_HEAD => return Step::Close(431),
        Err(_) => return Step::Close(400),
    };
    let h = req.headers;
    let own = |host: &str| {
        host == "peer" || host.parse::<SocketAddr>().is_ok() || host.parse::<IpAddr>().is_ok()
    };
    // As tailscaled: a browser must not reach this through a name of its own.
    if h.get("origin").is_some() || h.get("referer").is_some() || !h.values("host").all(own) {
        return Step::Close(403);
    }
    let close = h.has_token("connection", "close");
    let framed = h.get("content-length").is_some() || h.get("transfer-encoding").is_some();
    let path = req
        .target
        .split_once('?')
        .map_or(req.target, |(path, _)| path);
    match (req.method, path) {
        // `tailscale ping --peerapi`.
        ("GET" | "HEAD", "/") => Step::Empty(req.len, close || framed),
        ("POST", "/dns-query") => {
            if !allowed() {
                return Step::Close(403);
            }
            let plain = h.chunked() == Ok(false) && h.get("expect").is_none();
            match h.content_length() {
                Ok(Some(n)) if plain && h.get("content-type") == Some(DNS_TYPE) => match n {
                    12..=MAX_BODY => Step::Query(req.len, n, close),
                    0..12 => Step::Close(400),
                    _ => Step::Close(413),
                },
                Ok(None) if plain => Step::Close(411),
                _ => Step::Close(400),
            }
        }
        (_, "/dns-query") => Step::Close(405),
        // Also Taildrop's /v0/put: its body is never read.
        _ => Step::Close(404),
    }
}

fn head(code: u16, len: usize, close: bool) -> Vec<u8> {
    let reason = match code {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let kind = if len > 0 {
        "Content-Type: application/dns-message\r\n"
    } else {
        ""
    };
    let close = if close { "Connection: close\r\n" } else { "" };
    format!("HTTP/1.1 {code} {reason}\r\n{kind}Content-Length: {len}\r\n{close}\r\n").into_bytes()
}

async fn send(stream: &mut TcpStream, out: &[u8]) -> bool {
    matches!(timeout(REQUEST, stream.write_all(out)).await, Ok(Ok(())))
}

// Closing with unread bytes resets the connection before the client reads the answer.
async fn finish(stream: &mut TcpStream, code: u16) {
    if !send(stream, &head(code, 0, true)).await || code == 404 {
        return;
    }
    let _ = stream.shutdown().await;
    let mut sink = [0; 512];
    let drain = async {
        let mut left = MAX_HEAD + MAX_BODY;
        while let Ok(n @ 1..) = stream.read(&mut sink).await {
            left = left.saturating_sub(n);
            if left == 0 {
                break;
            }
        }
    };
    let _ = timeout(Duration::from_secs(1), drain).await;
}

async fn peer_conn(
    mut stream: TcpStream,
    client: Client,
    replies: mpsc::UnboundedReceiver<Vec<u8>>,
    busy: Arc<AtomicBool>,
    events: mpsc::Sender<Event>,
) {
    let busy = Busy(busy);
    // Dropped before `busy`: the listener sees the place as free when it wakes.
    let mut replies = replies;
    let mut buf = Vec::new();
    let mut tmp = [0; 1024];
    loop {
        busy.set(!buf.is_empty());
        let wait = if buf.is_empty() { IDLE } else { REQUEST };
        let mut due = Instant::now() + wait;
        let (head_len, body, close) = loop {
            match route(&buf, || crate::peer_allowed(client.src.ip())) {
                Step::Query(head, body, close) if buf.len() >= head + body => {
                    break (head, body, close);
                }
                Step::More | Step::Query(..) => {}
                Step::Empty(head_len, close) => break (head_len, 0, close),
                Step::Close(code) => {
                    if code == 403 {
                        counters::add(Count::PeerDenied, 1);
                    }
                    return finish(&mut stream, code).await;
                }
            }
            match timeout_at(due, stream.read(&mut tmp)).await {
                Ok(Ok(n @ 1..)) => {
                    if buf.is_empty() {
                        busy.set(true);
                        due = Instant::now() + REQUEST;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                _ => return,
            }
        };
        let mut out = head(200, 0, close);
        if body > 0 {
            let query = buf[head_len..head_len + body].to_vec();
            if events.send(Event::Query(client, query)).await.is_err() {
                return;
            }
            let Ok(Some(answer)) = timeout(ANSWER, replies.recv()).await else {
                return finish(&mut stream, 500).await;
            };
            out = head(200, answer.len(), close);
            out.extend_from_slice(&answer);
        }
        if !send(&mut stream, &out).await || close {
            return;
        }
        buf.drain(..head_len + body);
        if buf.is_empty() {
            buf = Vec::new();
        }
    }
}

impl Service {
    pub(super) fn accept_peer(&mut self, local: SocketAddr, stream: TcpStream, peer: SocketAddr) {
        let peer = ermine_core::underlay::normalize(peer);
        let ingress = ermine_core::underlay::accepted_ingress(stream.as_fd());
        if !ermine_core::source::from_tunnel(peer.ip(), ingress) {
            ermine_core::source::count_refused();
            return;
        }
        let conns = &mut self.net.peers;
        conns.retain(|c| !c.replies.is_closed());
        if conns.len() >= MAX_PEERS {
            // An idle connection goes first; a busy one only from a peer that holds most.
            let of = |ip| move |c: &PeerLink| c.client.src.ip() == ip;
            let cut = hog(peer.ip(), sources(conns))
                .and_then(|ip| {
                    let idle_one = conns.iter().position(|c| of(ip)(c) && idle(c));
                    idle_one.or_else(|| conns.iter().position(of(ip)))
                })
                .or_else(|| conns.iter().position(idle));
            let Some(cut) = cut else {
                self.net.parked = Some((local, stream, peer));
                return;
            };
            conns.remove(cut).task.abort();
        }
        let client = Client {
            src: peer,
            dst: local,
            kind: Kind::Peer(self.next_conn),
        };
        self.next_conn = self.next_conn.wrapping_add(1).max(1);
        let (replies, rx) = mpsc::unbounded_channel();
        let busy = Arc::new(AtomicBool::new(false));
        let events = self.net.events.clone();
        let conn = peer_conn(stream, client, rx, Arc::clone(&busy), events);
        let task = self.net.clients.spawn(conn);
        self.net.peers.push(PeerLink {
            client,
            replies,
            busy,
            task,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{net, tcp_accepted};
    use super::super::{Alive, DRAIN_GRACE, Entry};
    use super::*;
    use crate::config::DnsConfig;
    use crate::zone::Zone;
    use ermine_core::source::{Class, Table, publish};
    use std::task::Poll;

    fn post(host: &str, more: &str, body: usize) -> Vec<u8> {
        let mut out = format!(
            "POST /dns-query HTTP/1.1\r\nHost: {host}\r\nUser-Agent: tailscaled/1.90\r\n\
             Content-Length: {body}\r\nAccept: {DNS_TYPE}\r\nContent-Type: {DNS_TYPE}\r\n\
             Accept-Encoding: gzip\r\n{more}\r\n"
        )
        .into_bytes();
        out.resize(out.len() + body, 7);
        out
    }

    #[test]
    fn requests_are_routed_as_tailscaled_does() {
        const HOST: &str = "100.64.0.1:40000";
        let yes = || true;
        let ask = post(HOST, "", 30);
        let head = ask.len() - 30;
        assert_eq!(route(&ask, yes), Step::Query(head, 30, false));
        assert_eq!(route(&ask[..head], yes), Step::Query(head, 30, false));
        assert_eq!(route(&ask[..head - 1], yes), Step::More);
        let closing = post("[fd7a:115c:a1e0::1]:40000", "Connection: close\r\n", 30);
        assert_eq!(
            route(&closing, yes),
            Step::Query(closing.len() - 30, 30, true)
        );
        assert_eq!(
            route(&post("peer", "", 30), yes),
            Step::Query(head - 12, 30, false)
        );
        let other = String::from_utf8_lossy(&ask)
            .replace("Type: application/dns-message", "Type: text/plain");
        let other = other.into_bytes();
        for (what, request, code) in [
            ("who may not ask", post(HOST, "", 30), 403),
            (
                "a browser",
                post(HOST, "Origin: http://evil.example\r\n", 30),
                403,
            ),
            (
                "a link",
                post(HOST, "Referer: http://evil.example/\r\n", 30),
                403,
            ),
            ("a name of its own", post("evil.example:40000", "", 30), 403),
            ("no query", post(HOST, "", 11), 400),
            ("too large", post(HOST, "", MAX_BODY + 1), 413),
            (
                "chunked",
                post(HOST, "Transfer-Encoding: chunked\r\n", 30),
                400,
            ),
            ("expect", post(HOST, "Expect: 100-continue\r\n", 30), 400),
            ("another type", other, 400),
            ("garbage", b"\x16\x03\x01 hello\r\n\r\n".to_vec(), 400),
            ("a long head", vec![b'A'; MAX_HEAD + 1], 431),
        ] {
            let allowed = || what != "who may not ask";
            assert_eq!(route(&request, allowed), Step::Close(code), "{what}");
        }
        let plain = |text: &str| route(text.as_bytes(), || false);
        let no_length = "POST /dns-query HTTP/1.1\r\nHost: peer\r\n\r\n";
        assert_eq!(route(no_length.as_bytes(), yes), Step::Close(411));
        let get = "GET /dns-query?dns=AAAA HTTP/1.1\r\nHost: peer\r\n\r\n";
        assert_eq!(plain(get), Step::Close(405));
        for method in ["GET", "HEAD"] {
            let ping = format!("{method} / HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
            assert_eq!(plain(&ping), Step::Empty(ping.len(), false));
        }
        // Taildrop: refused at the head, whatever follows.
        let put = "PUT /v0/put/a.bin HTTP/1.1\r\nHost: peer\r\nContent-Length: 99999999\r\n\r\n";
        assert_eq!(plain(put), Step::Close(404));
        assert_eq!(
            plain("GET /v0/env HTTP/1.1\r\nHost: peer\r\n\r\n"),
            Step::Close(404)
        );
    }

    struct Conn {
        far: TcpStream,
        events: mpsc::Receiver<Event>,
        replies: mpsc::UnboundedSender<Vec<u8>>,
        busy: Arc<AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    fn conn() -> Conn {
        let _ = crate::PEER_AUTH.set(Box::new(|ip| ip.to_string() == "100.64.0.2"));
        let (stream, far) = tcp_accepted();
        far.set_nonblocking(true).expect("nonblocking");
        let (tx, events) = mpsc::channel(4);
        let (replies, rx) = mpsc::unbounded_channel();
        let busy = Arc::new(AtomicBool::new(false));
        let client = Client {
            src: "100.64.0.2:5".parse().expect("peer"),
            dst: "100.64.0.1:40000".parse().expect("own"),
            kind: Kind::Peer(1),
        };
        let task = tokio::spawn(peer_conn(stream, client, rx, Arc::clone(&busy), tx));
        Conn {
            far: TcpStream::from_std(far).expect("register"),
            events,
            replies,
            busy,
            task,
        }
    }

    async fn answer(far: &mut TcpStream, want: &[u8]) {
        let mut got = vec![0; want.len()];
        let read = timeout(Duration::from_secs(30), far.read_exact(&mut got));
        read.await.expect("in time").expect("read");
        assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(want));
    }

    #[tokio::test]
    async fn a_connection_answers_one_request_after_another() {
        let mut c = conn();
        let ask = post("peer", "", 30);
        // The second request waits behind the first, also when it came with it.
        c.far.write_all(&ask[..ask.len() - 5]).await.expect("write");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(c.busy.load(Relaxed) && c.events.try_recv().is_err());
        let rest = [&ask[ask.len() - 5..], &ask[..]].concat();
        c.far.write_all(&rest).await.expect("write");
        for reply in [&b"first answer"[..], b"the second one"] {
            let Some(Event::Query(client, query)) = c.events.recv().await else {
                panic!("no query");
            };
            assert_eq!((client.kind, query), (Kind::Peer(1), vec![7; 30]));
            assert!(c.events.try_recv().is_err());
            c.replies.send(reply.to_vec()).expect("send");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {DNS_TYPE}\r\nContent-Length: {}\r\n\r\n",
                reply.len()
            );
            answer(&mut c.far, &[head.as_bytes(), reply].concat()).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!c.busy.load(Relaxed));
        c.far
            .write_all(b"HEAD / HTTP/1.1\r\nHost: peer\r\n\r\n")
            .await
            .expect("write");
        answer(&mut c.far, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let put = b"PUT /v0/put/a HTTP/1.1\r\nHost: peer\r\nContent-Length: 9999\r\n\r\nbody";
        c.far.write_all(put).await.expect("write");
        let gone = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        answer(&mut c.far, gone).await;
        timeout(Duration::from_secs(10), c.task)
            .await
            .expect("closed")
            .expect("task");
    }

    #[tokio::test]
    async fn a_peer_without_the_right_is_refused_for_each_request() {
        let (stream, far) = tcp_accepted();
        far.set_nonblocking(true).expect("nonblocking");
        let mut far = TcpStream::from_std(far).expect("register");
        let _ = crate::PEER_AUTH.set(Box::new(|ip| ip.to_string() == "100.64.0.2"));
        let (tx, mut events) = mpsc::channel(4);
        let (_replies, rx) = mpsc::unbounded_channel();
        let client = Client {
            src: "100.64.0.3:5".parse().expect("peer"),
            dst: "100.64.0.1:40000".parse().expect("own"),
            kind: Kind::Peer(1),
        };
        let before = counters::exit_clients()[1].2;
        tokio::spawn(peer_conn(stream, client, rx, Arc::default(), tx));
        far.write_all(&post("peer", "", 30)).await.expect("write");
        let denied = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        answer(&mut far, denied).await;
        assert!(events.try_recv().is_err());
        assert_eq!(counters::exit_clients()[1].2, before + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_and_silent_clients_are_closed() {
        for (sent, limit) in [(&b"POST /dns-query HT"[..], REQUEST), (b"", IDLE)] {
            let mut c = conn();
            c.far.write_all(sent).await.expect("write");
            let start = Instant::now();
            (&mut c.task).await.expect("task");
            let took = start.elapsed();
            assert!(took >= limit && took < limit + REQUEST, "{took:?}");
        }
        // No answer from the resolver: an error, not a held place.
        let mut c = conn();
        c.far.write_all(&post("peer", "", 30)).await.expect("write");
        let failed = b"HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        answer(&mut c.far, failed).await;
    }

    fn link(src: &str, busy: bool) -> PeerLink {
        let (replies, rx) = mpsc::unbounded_channel();
        // The task keeps the link open.
        let task = tokio::spawn(async move {
            let _rx = rx;
            std::future::pending::<()>().await;
        });
        PeerLink {
            client: Client {
                src: src.parse().expect("peer"),
                dst: "100.64.0.1:40000".parse().expect("own"),
                kind: Kind::Peer(0),
            },
            replies,
            busy: Arc::new(AtomicBool::new(busy)),
            task: task.abort_handle(),
        }
    }

    fn tunnel(stream: &TcpStream, class: Class) -> bool {
        let Some(link) = ermine_core::underlay::accepted_ingress(stream.as_fd()) else {
            return false; // qemu-user
        };
        publish(Table {
            nets: vec![("100.64.0.0/10".parse().expect("net"), Class::Tunnel)],
            links: vec![(link, class)],
            own: Vec::new(),
        });
        true
    }

    #[tokio::test]
    async fn only_a_tailnet_source_on_the_tunnel_is_served() {
        let alive = Alive(std::sync::mpsc::sync_channel(1).0);
        let (mut service, _events) = Service::new(&[], alive);
        let local = "100.64.0.1:40000".parse().expect("own");
        for (class, peer, conns) in [
            (Class::Wan, "100.64.0.2:5", 0),
            (Class::Lan, "100.64.0.2:5", 0),
            (Class::Local, "100.64.0.2:5", 0),
            (Class::Tunnel, "192.168.1.2:5", 0),
            (Class::Tunnel, "127.0.0.1:5", 0),
            (Class::Tunnel, "100.64.0.2:5", 1),
        ] {
            let (stream, _far) = tcp_accepted();
            if !tunnel(&stream, class) {
                return;
            }
            service.accept_peer(local, stream, peer.parse().expect("peer"));
            assert_eq!(service.net.peers.len(), conns, "{class:?} {peer}");
        }
    }

    #[tokio::test]
    async fn a_full_table_cuts_idle_connections_and_keeps_busy_ones() {
        let alive = Alive(std::sync::mpsc::sync_channel(1).0);
        let (mut service, _events) = Service::new(&[], alive);
        let local: SocketAddr = "100.64.0.1:40000".parse().expect("own");
        let mut far = Vec::new();
        let mut accept = |service: &mut Service, peer: &str| {
            let (stream, end) = tcp_accepted();
            far.push(end);
            assert!(tunnel(&stream, Class::Tunnel));
            service.accept_peer(local, stream, peer.parse().expect("peer"));
            let held = service.net.peers.iter().map(|c| c.client.src);
            held.map(|src| src.to_string()).collect::<Vec<_>>()
        };
        {
            let (probe, _far) = tcp_accepted();
            if !tunnel(&probe, Class::Tunnel) {
                return;
            }
        }
        let fill = |service: &mut Service, busy: bool| {
            service.net.peers.clear();
            for n in 0..MAX_PEERS {
                let peer = format!("100.64.0.{}:{n}", 2 + n % 2);
                service.net.peers.push(link(&peer, busy));
            }
        };
        // Idle ones go, the oldest first.
        fill(&mut service, false);
        let held = accept(&mut service, "100.64.0.9:1");
        assert_eq!(
            (held.len(), &*held[0], &*held[31]),
            (MAX_PEERS, "100.64.0.3:1", "100.64.0.9:1")
        );
        // All busy and nobody holds most: the newcomer waits, and no other is accepted.
        fill(&mut service, true);
        let before = accept(&mut service, "100.64.0.9:2");
        assert_eq!(
            (before.len(), before.contains(&"100.64.0.9:2".to_owned())),
            (MAX_PEERS, false)
        );
        assert!(service.net.parked.is_some() && !room(&service.net.peers, true));
        service.net.parked = None;
        assert!(!room(&service.net.peers, false));
        // A place frees: the next loop round gives it away.
        service.net.peers[4].busy.store(false, Relaxed);
        assert!(room(&service.net.peers, false));
        accept(&mut service, "100.64.0.9:2");
        service.net.peers[4].busy.store(true, Relaxed);
        accept(&mut service, "100.64.0.9:3");
        service.net.peers.remove(0);
        service.advance();
        let mut held = service.net.peers.iter().map(|c| c.client.src.to_string());
        assert_eq!(held.next_back().as_deref(), Some("100.64.0.9:3"));
        // One peer holds most: its busy ones give way to others, but not to itself.
        fill(&mut service, true);
        for c in &mut service.net.peers {
            c.client.src.set_ip("100.64.0.2".parse().expect("ip"));
        }
        assert!(room(&service.net.peers, false));
        let held = accept(&mut service, "100.64.0.9:4");
        assert_eq!(
            (held.len(), &*held[0], &*held[31]),
            (MAX_PEERS, "100.64.0.2:1", "100.64.0.9:4")
        );
        service.net.peers[31].busy.store(true, Relaxed);
        accept(&mut service, "100.64.0.2:99");
        assert!(service.net.parked.is_some());
    }

    #[tokio::test]
    async fn a_full_table_leaves_new_connections_in_the_backlog() {
        let (mut net, _events) = net(DRAIN_GRACE);
        let mut entry = Entry::peer("127.0.0.1".parse().expect("ip"), std::time::Instant::now());
        entry.bind(std::time::Instant::now());
        let at = entry.bound.as_ref().expect("bound").local;
        assert!(entry.want == at && at.port() >= 0x8000);
        net.listeners.push(entry);
        let _waiting = std::net::TcpStream::connect(at).expect("connect");
        for n in 0..MAX_PEERS {
            net.peers
                .push(link(&format!("100.64.0.{}:5", 2 + n % 2), true));
        }
        let mut ready = Vec::new();
        let mut accepted = |net: &mut super::super::net::Net| {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let polled = net.poll(&mut cx, &mut ready);
            polled == Poll::Ready(()) && !ready.is_empty()
        };
        // Not polled at all, so nothing wakes the loop until a place is free.
        assert!(!accepted(&mut net) && WAITING.load(Relaxed));
        Busy(Arc::clone(&net.peers[3].busy)).set(false);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(accepted(&mut net) && !WAITING.load(Relaxed));
    }

    #[tokio::test]
    async fn the_listeners_follow_the_addresses_of_an_exit_node() {
        let alive = Alive(std::sync::mpsc::sync_channel(1).0);
        let (mut service, mut events) = Service::new(&[], alive);
        let mut held = Vec::new();
        let mut wanted = async |service: &mut Service, addresses: &[&str]| {
            let addresses = addresses.iter().map(|a| a.parse().expect("ip")).collect();
            let latest = (DnsConfig::default(), Zone::default(), addresses);
            *crate::lock(&super::super::LATEST) = Some(Box::new(latest));
            super::super::DIRTY.store(true, Relaxed);
            service.refresh(&mut events, &mut held).await;
            let peers = service.net.listeners.iter().filter(|e| e.peer);
            peers.map(|e| e.want.ip().to_string()).collect::<Vec<_>>()
        };
        let both = ["100.64.0.1", "fd7a:115c:a1e0::1", "192.168.1.1"];
        // Not an exit node.
        assert_eq!(wanted(&mut service, &both).await, [""; 0]);
        crate::serve_exit_clients("lo");
        assert_eq!(wanted(&mut service, &both).await, both[..2]);
        service.net.peers.push(link("100.64.0.2:5", true));
        assert_eq!(wanted(&mut service, &both).await, both[..2]);
        assert_eq!(service.net.peers.len(), 1);
        // A new address: the old listener and its connections go.
        let moved = ["100.64.0.7", "fd7a:115c:a1e0::1"];
        assert_eq!(
            wanted(&mut service, &moved).await,
            ["fd7a:115c:a1e0::1", "100.64.0.7"]
        );
        assert!(service.net.peers.is_empty());
        assert_eq!(wanted(&mut service, &[]).await, [""; 0]);
    }

    #[test]
    fn the_port_follows_the_address() {
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        let (v4, v6) = (ip("100.64.3.7"), ip("fd7a:115c:a1e0::40:307"));
        let ports: Vec<u16> = (0..5)
            .map(|n| super::super::listen::peer_port(v4, n))
            .collect();
        assert!(ports.iter().all(|p| *p >= 0x8000), "{ports:?}");
        assert!((1..5).all(|n| ports[n] != ports[0]), "{ports:?}");
        assert_eq!(super::super::listen::peer_port(v6, 0), ports[0]);
        assert_ne!(
            super::super::listen::peer_port(ip("100.64.3.8"), 0),
            ports[0]
        );
    }
}
