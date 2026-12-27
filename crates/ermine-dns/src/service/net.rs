//! The resolver's sockets and tasks: upstream UDP and TCP, drains, and `DoH`.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ermine_core::rt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};

use super::super::doh;
use super::super::forward::{Client, Io, Kind, SLOTS, TCP_REPLY_MAX};
use super::drain::Drains;
use super::listen::{AcceptPause, ConnLink, Entry, Listener, Sock};
use super::peer::{self, PeerLink};
use super::{CONN_OUT_CAP, Event};

const TOTAL_OUT_CAP: usize = 128 * 1024;

const MAX_TCP: usize = 4;

const TCP_LIMIT: Duration = Duration::from_secs(3);

pub(super) struct Job {
    pub(super) slot: usize,
    pub(super) id: u16,
    task: AbortHandle,
}

async fn tcp_job(
    stream: std::net::TcpStream,
    out: Vec<u8>,
    (slot, id): (usize, u16),
    events: mpsc::Sender<Event>,
) {
    let exchange = async {
        let mut stream = rt::connected(stream).await?;
        stream.write_all(&out).await?;
        let mut len = [0; 2];
        stream.read_exact(&mut len).await?;
        let want = usize::from(u16::from_be_bytes(len));
        if !(12..=TCP_REPLY_MAX).contains(&want) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut answer = vec![0; want];
        stream.read_exact(&mut answer).await?;
        Ok::<_, io::Error>((answer, stream))
    };
    let answer = tokio::time::timeout(TCP_LIMIT, exchange)
        .await
        .ok()
        .and_then(Result::ok);
    let _ = events.send(Event::Tcp { slot, id, answer }).await;
}

pub(super) struct Net {
    pub(super) listeners: Vec<Entry>,
    accept_pause: AcceptPause,
    // Oldest first.
    pub(super) conns: Vec<ConnLink>,
    pub(super) peers: Vec<PeerLink>,
    // An accepted exit node client for which no place is free yet.
    pub(super) parked: Option<(SocketAddr, TcpStream, SocketAddr)>,
    // Per slot, one socket for each address family and mark in use, and its unanswered sends.
    pub(super) socks: Vec<Vec<(UdpSocket, u32, u8)>>,
    pub(super) drains: Drains,
    pub(super) jobs: Vec<Job>,
    // TCP retries: their sockets carry exit scope marks.
    pub(super) marked: JoinSet<()>,
    pub(super) clients: JoinSet<()>,
    pub(super) events: mpsc::Sender<Event>,
    pub(super) serving: watch::Sender<bool>,
    pub(super) doh: doh::Pool,
}

impl Net {
    pub(super) fn new(grace: Duration, events: mpsc::Sender<Event>) -> Self {
        Self {
            listeners: Vec::new(),
            accept_pause: AcceptPause::new(),
            conns: Vec::new(),
            peers: Vec::new(),
            parked: None,
            socks: (0..SLOTS).map(|_| Vec::new()).collect(),
            drains: Drains::new(grace),
            jobs: Vec::new(),
            marked: JoinSet::new(),
            clients: JoinSet::new(),
            doh: doh::Pool::new(events.clone()),
            events,
            serving: watch::Sender::new(false),
        }
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>, ready: &mut Vec<Ready>) -> Poll<()> {
        ready.clear();
        self.drains.poll(cx);
        let now = Instant::now();
        let paused = self.accept_pause.paused(now);
        // Set first: a connection that goes idle after `room` was read wakes the loop.
        peer::WAITING.store(true, Ordering::Relaxed);
        self.peers.retain(|c| !c.replies.is_closed());
        let room = peer::room(&self.peers, self.parked.is_some());
        peer::WAITING.store(!room, Ordering::Relaxed);
        for (i, e) in self.listeners.iter().enumerate() {
            let Some(l) = &e.bound else { continue };
            match &l.sock {
                Sock::Udp(s) => match s.poll_recv_ready(cx) {
                    Poll::Ready(Ok(())) => ready.push(Ready::Udp(i)),
                    Poll::Ready(Err(_)) => ready.push(Ready::Lost(i)),
                    Poll::Pending => {}
                },
                // Without a place the connection stays in the kernel's backlog.
                Sock::Tcp(_) if paused || e.peer && !room => {}
                Sock::Tcp(s) => {
                    let mut tries = AcceptPause::TRIES;
                    loop {
                        match s.poll_accept(cx) {
                            Poll::Ready(Ok((stream, peer))) => {
                                self.accept_pause.accepted();
                                ready.push(Ready::Accept(i, stream, peer));
                            }
                            Poll::Ready(Err(e)) if self.accept_pause.failed(&e, now) => {
                                tries -= 1;
                                if tries > 0 {
                                    continue;
                                }
                                cx.waker().wake_by_ref();
                            }
                            // The loop takes the pause into its deadline.
                            Poll::Ready(Err(_)) => ready.push(Ready::Paused),
                            Poll::Pending => {}
                        }
                        break;
                    }
                }
            }
        }
        for (slot, socks) in self.socks.iter().enumerate() {
            for (i, (s, ..)) in socks.iter().enumerate() {
                if s.poll_recv_ready(cx).is_ready() {
                    ready.push(Ready::Slot(slot, i));
                }
            }
        }
        if ready.is_empty() {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }

    // An upstream that is this host's own address leads back to a wildcard listener.
    pub(super) fn sent_by_us(&self, client: &Client) -> bool {
        let ip = client.src.ip();
        (ip == client.dst.ip() || ip.is_loopback())
            && self.socks.iter().flatten().any(|(s, ..)| {
                s.local_addr()
                    .is_ok_and(|own| own.port() == client.src.port())
            })
    }

    pub(super) fn accept_deadline(&self) -> Option<Instant> {
        self.accept_pause.until
    }

    async fn close(&mut self) {
        self.retire_marked().await;
        self.clients.shutdown().await;
        self.conns.clear();
        self.peers.clear();
        self.parked = None;
        self.listeners.clear();
    }

    /// Closes every socket before exit scopes end, also those queued as events (a
    /// drain). Aborted tasks on this runtime drop only once polled, so this waits for them.
    pub(super) async fn close_with(&mut self, events: &mut mpsc::Receiver<Event>) {
        self.close().await;
        events.close();
        while events.try_recv().is_ok() {}
    }

    pub(super) async fn retire_marked(&mut self) {
        self.marked.shutdown().await;
        self.doh.shutdown().await;
        self.jobs.clear();
        self.drains.clear();
        self.socks.fill_with(Vec::new);
    }
}

pub(super) enum Ready {
    Udp(usize),
    Lost(usize),
    Accept(usize, TcpStream, SocketAddr),
    Slot(usize, usize),
    Paused,
}

/// Sends straight away: tokio's `try_send_to` fails on a new socket until the reactor has
/// seen it writable. A full send buffer drops the datagram, as UDP does.
fn send_to(s: &UdpSocket, data: &[u8], to: SocketAddr) {
    let _ = rustix::net::sendto(s, data, rustix::net::SendFlags::empty(), &to);
}

fn upstream_socket(to: SocketAddr, mark: u32) -> Option<(UdpSocket, u32, u8)> {
    let bind: SocketAddr = if to.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let s = std::net::UdpSocket::bind(bind).ok()?;
    if mark != 0 {
        ermine_core::underlay::set_int(
            s.as_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            mark.cast_signed(),
        )
        .ok()?;
    }
    s.set_nonblocking(true).ok()?;
    Some((UdpSocket::from_std(s).ok()?, mark, 1))
}

impl Io for Net {
    fn upstream(&mut self, slot: usize, to: SocketAddr, mark: u32, data: &[u8]) {
        let Some(socks) = self.socks.get_mut(slot) else {
            return;
        };
        // A fresh socket (and so a fresh random source port) per query. One that does not fit
        // `to` stays: the answer to an earlier try can still come.
        if let Some((s, _, open)) = socks.iter_mut().find(|(s, m, _)| {
            *m == mark && s.local_addr().is_ok_and(|l| l.is_ipv4() == to.is_ipv4())
        }) {
            send_to(s, data, to);
            *open = open.saturating_add(1);
        } else if let Some(new) = upstream_socket(to, mark) {
            send_to(&new.0, data, to);
            socks.push(new);
        }
    }
    fn release(&mut self, slot: usize) {
        if let Some(socks) = self.socks.get_mut(slot) {
            for (s, mark, open) in socks.drain(..) {
                // Under an exit mark even a duplicate must not meet a closed port: the ICMP
                // error has no mark and can leave through the WAN.
                if open > 0 || mark != 0 {
                    self.drains.push(s, Instant::now());
                }
            }
        }
        for j in self.jobs.extract_if(.., |j| j.slot == slot) {
            j.task.abort();
        }
        self.doh.cancel(slot);
    }
    fn https(
        &mut self,
        slot: usize,
        target: u8,
        id: u16,
        to: &Arc<crate::config::Https>,
        query: &[u8],
    ) -> bool {
        self.doh
            .submit((slot, target, id), to, query, Instant::now())
    }
    fn tcp_start(&mut self, slot: usize, id: u16, to: SocketAddr, mark: u32, query: &[u8]) -> bool {
        let Ok(len) = u16::try_from(query.len()) else {
            return false;
        };
        if self.jobs.len() >= MAX_TCP {
            return false;
        }
        let Ok(stream) = connect(to, mark) else {
            return false;
        };
        let out = [&len.to_be_bytes()[..], query].concat();
        let task = self
            .marked
            .spawn(tcp_job(stream, out, (slot, id), self.events.clone()));
        self.jobs.push(Job { slot, id, task });
        true
    }
    fn reply(&mut self, to: &Client, data: &[u8]) {
        match to.kind {
            Kind::Udp(_) => {
                if let Some(Listener {
                    sock: Sock::Udp(s),
                    local,
                    ..
                }) = self
                    .listeners
                    .iter()
                    .filter_map(|e| e.bound.as_ref())
                    .find(|l| l.serves(to.dst) && matches!(l.sock, Sock::Udp(_)))
                {
                    if *local == to.dst {
                        send_to(s, data, to.src);
                    } else {
                        let from = to.dst.ip();
                        let _ = ermine_core::underlay::send_from(s.as_fd(), data, to.src, from);
                    }
                }
            }
            Kind::Peer(_) => {
                if let Some(c) = self.peers.iter().find(|c| c.client.kind == to.kind) {
                    let _ = c.replies.send(data.to_vec());
                }
            }
            Kind::Tcp(_) => {
                let total: usize = self
                    .conns
                    .iter()
                    .map(|c| c.backlog.load(Ordering::Acquire))
                    .sum();
                let Some(i) = self.conns.iter().position(|c| c.client.kind == to.kind) else {
                    return;
                };
                let Ok(len) = u16::try_from(data.len()) else {
                    return;
                };
                let c = &self.conns[i];
                // A client that does not read its answers is cut off, not buffered.
                if c.backlog.load(Ordering::Acquire) + data.len() + 2 > CONN_OUT_CAP
                    || total + data.len() + 2 > TOTAL_OUT_CAP
                {
                    c.task.abort();
                    self.conns.remove(i);
                    return;
                }
                let framed = [&len.to_be_bytes()[..], data].concat();
                c.backlog.fetch_add(framed.len(), Ordering::AcqRel);
                if c.replies.send(framed).is_err() {
                    self.conns.remove(i);
                }
            }
        }
    }
}

fn connect_marked(to: SocketAddr, mark: u32) -> io::Result<std::net::TcpStream> {
    use rustix::net::{self, AddressFamily, SocketFlags, SocketType};
    let family = if to.is_ipv4() {
        AddressFamily::INET
    } else {
        AddressFamily::INET6
    };
    let socket = net::socket_with(
        family,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    ermine_core::underlay::set_int(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_MARK,
        i32::from_ne_bytes(mark.to_ne_bytes()),
    )?;
    match net::connect(&socket, &to) {
        Ok(()) | Err(rustix::io::Errno::INPROGRESS) => Ok(std::net::TcpStream::from(socket)),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn connect(to: SocketAddr, mark: u32) -> io::Result<std::net::TcpStream> {
    let stream = if mark == 0 {
        ermine_core::underlay::tcp_connect(to)
    } else {
        connect_marked(to, mark)
    }?;
    // An aborted scope must not leave DNS bytes queued for retransmission.
    rustix::net::sockopt::set_socket_linger(&stream, Some(Duration::ZERO))?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    use super::super::DRAIN_GRACE;
    use super::super::drain::DrainSocket;
    use super::super::listen::bind_listener;
    use super::super::test_util::{all_closed, net, quiet_port, socket_inode, tcp_pair};
    use crate::config::DnsConfig;
    use crate::forward::Resolver as Engine;
    use crate::zone::Zone;

    #[tokio::test]
    async fn a_paused_listener_is_not_polled_and_sets_the_deadline() {
        let (mut net, _events) = net(DRAIN_GRACE);
        let want = quiet_port();
        let mut entry = Entry::new(want, true, None, Instant::now());
        entry.bind(Instant::now());
        let local = entry.info().bound.expect("bound");
        net.listeners.push(entry);
        let _client = std::net::TcpStream::connect(local).expect("connect");
        net.accept_pause.until = Some(Instant::now() + Duration::from_secs(60));
        assert_eq!(net.accept_deadline(), net.accept_pause.until);
        let mut ready = Vec::new();
        let waker = std::task::Waker::noop();
        let polled = net.poll(&mut Context::from_waker(waker), &mut ready);
        assert!(
            polled.is_pending(),
            "a pending connection waits out the pause"
        );
        net.accept_pause.until = Some(Instant::now());
        let accepted = async {
            loop {
                let polled = std::future::poll_fn(|cx| net.poll(cx, &mut ready)).await;
                if ready.iter().any(|r| matches!(r, Ready::Accept(..))) {
                    return polled;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), accepted)
            .await
            .expect("accepted after the pause");
        assert_eq!(net.accept_deadline(), None);
    }

    #[tokio::test]
    async fn upstream_tcp_retries_are_limited() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let to = silent.local_addr().expect("addr");
        let (mut net, _events) = net(DRAIN_GRACE);
        for slot in 0..MAX_TCP {
            assert!(net.tcp_start(slot, 0, to, 0, b"query"));
        }
        assert!(!net.tcp_start(MAX_TCP, 0, to, 0, b"query"));
        net.release(0);
        assert!(net.tcp_start(MAX_TCP, 0, to, 0, b"query"));
    }

    #[tokio::test]
    async fn closing_drops_sockets_queued_as_events() {
        let (mut net, mut events) = net(DRAIN_GRACE);
        let (queued, mut peer) = tcp_pair();
        let queued = queued.into_std().expect("std");
        net.events.send(Event::Drain(queued)).await.expect("queued");
        net.close_with(&mut events).await;
        assert_eq!(peer.read(&mut [0; 1]).expect("queued FIN"), 0);
        assert!(events.recv().await.is_none(), "closed for later events");
    }

    #[tokio::test]
    async fn closing_the_net_drops_task_sockets_before_it_returns() {
        let (mut net, _events) = net(DRAIN_GRACE);
        let (marked, mut marked_peer) = tcp_pair();
        let (client, mut client_peer) = tcp_pair();
        net.marked.spawn(async move {
            let _hold = marked;
            std::future::pending::<()>().await;
        });
        net.clients.spawn(async move {
            let _hold = client;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        net.close().await;
        // Blocking reads: a socket still open would time out here.
        assert_eq!(marked_peer.read(&mut [0; 1]).expect("marked FIN"), 0);
        assert_eq!(client_peer.read(&mut [0; 1]).expect("client FIN"), 0);
    }

    #[tokio::test]
    async fn released_udp_ports_stay_bound_until_the_grace_expires() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let to = server.local_addr().expect("addr");
        let grace = Duration::from_millis(20);
        let (mut net, _events) = net(grace);
        let local = |net: &Net| net.socks[0][0].0.local_addr().expect("addr");
        net.upstream(0, to, 0, b"query");
        let addr = local(&net);
        let first = [socket_inode(&net.socks[0][0].0)];
        let released = Instant::now();
        net.release(0);
        assert!(net.socks[0].is_empty());
        let deadline = net.drains.next_deadline().expect("deadline");
        assert!(deadline >= released + grace);
        assert!(deadline <= Instant::now() + grace);
        net.release(0);
        assert_eq!(net.drains.len(), 1);
        net.upstream(0, to, 0, b"next query");
        assert_ne!(local(&net), addr);
        net.drains.expire(
            deadline
                .checked_sub(Duration::from_nanos(1))
                .expect("before deadline"),
        );
        assert_eq!(
            std::net::UdpSocket::bind(addr).expect_err("held").kind(),
            io::ErrorKind::AddrInUse
        );
        assert!(!all_closed(&first));
        net.drains.expire(deadline);
        assert!(all_closed(&first));
        assert_eq!(net.drains.next_deadline(), None);
        net.socks[0][0].1 = 1;
        net.upstream(0, to, 0, b"other mark");
        assert_eq!((net.socks[0].len(), net.drains.len()), (2, 0));
        net.release(0);
        assert_eq!(net.drains.len(), 2);
    }

    #[tokio::test]
    async fn late_udp_replies_are_drained_without_answering_a_reused_slot() {
        use crate::msg::{A, build_query};
        let server = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("timeout");
        let to = server.local_addr().expect("addr");
        let cfg = DnsConfig {
            resolvers: vec![crate::config::Upstream::Udp(to)],
            ..DnsConfig::default()
        };
        let mut engine = Engine::new(cfg.clone(), Zone::new(&cfg, []));
        let want = "127.0.0.1:0".parse().expect("addr");
        let mut entry = Entry::new(want, false, None, Instant::now());
        let listener = bind_listener(want, false).expect("bind");
        let local = match &listener.sock {
            Sock::Udp(s) => s.local_addr().expect("addr"),
            Sock::Tcp(_) => panic!("udp"),
        };
        entry.bound = Some(Listener { local, ..listener });
        let asker = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        asker
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("timeout");
        let client = Client {
            src: asker.local_addr().expect("addr"),
            dst: local,
            kind: Kind::Udp(0),
        };
        let (mut net, _events) = net(DRAIN_GRACE);
        net.listeners = vec![entry];
        let mut answer = [0; 512];
        let query = build_query(1, "first.example", A, false);
        engine.query(client, &query, Instant::now(), &mut net);
        let (n, retired) = server.recv_from(&mut answer).expect("query");
        answer[2] |= 0x80;
        engine.response(0, to, &answer[..n], Instant::now(), &mut net);
        asker.recv(&mut [0; 512]).expect("first answer");
        let query = build_query(2, "second.example", A, false);
        engine.query(client, &query, Instant::now(), &mut net);
        let (n, active) = server.recv_from(&mut answer).expect("query");
        assert_ne!(active, retired);
        answer[2] |= 0x80;
        // Even an answer to the live slot must be discarded on the retired socket.
        for packet in [
            &answer[..n],
            &[][..],
            &vec![0; TCP_REPLY_MAX + 1][..],
            &answer[..n],
        ] {
            server.send_to(packet, retired).expect("late reply");
        }
        net.drains.step().await;
        let DrainSocket::Udp(socket) = &net.drains.sockets[0].socket else {
            panic!("UDP drain");
        };
        assert_eq!(
            socket
                .try_recv_from(&mut [0; 1])
                .expect_err("drained")
                .kind(),
            io::ErrorKind::WouldBlock
        );
        asker.set_nonblocking(true).expect("nonblocking");
        assert_eq!(
            asker.recv(&mut [0; 512]).expect_err("no reply").kind(),
            io::ErrorKind::WouldBlock
        );
        asker.set_nonblocking(false).expect("blocking");
        assert!(engine.next_deadline().is_some());
        engine.response(0, to, &answer[..n], Instant::now(), &mut net);
        assert_eq!(asker.recv(&mut [0; 512]).expect("second answer"), n);
        let query = build_query(3, "timeout.example", A, false);
        engine.query(client, &query, Instant::now(), &mut net);
        let (_, timed_out) = server.recv_from(&mut answer).expect("query");
        engine.tick(Instant::now() + Duration::from_secs(60), &mut net);
        asker.recv(&mut [0; 512]).expect("servfail");
        assert!(net.socks[0].is_empty());
        assert_eq!(net.drains.len(), 3);
        assert_eq!(
            std::net::UdpSocket::bind(timed_out)
                .expect_err("draining timeout")
                .kind(),
            io::ErrorKind::AddrInUse
        );
    }

    #[tokio::test]
    async fn tcp_job_exchanges_a_framed_message_and_drains() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let to = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().expect("accept");
            let mut len = [0u8; 2];
            c.read_exact(&mut len).expect("len");
            let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
            c.read_exact(&mut q).expect("query");
            let mut a = q.clone();
            a.extend_from_slice(b"answer");
            let framed = [
                u16::try_from(a.len()).expect("len").to_be_bytes().to_vec(),
                a,
            ]
            .concat();
            c.write_all(&framed[..5]).expect("w1");
            std::thread::sleep(Duration::from_millis(50));
            c.write_all(&framed[5..]).expect("w2");
            (q, c)
        });
        let query = b"hello-query".to_vec();
        let mut out = u16::try_from(query.len())
            .expect("len")
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(&query);
        let stream = connect(to, 0).expect("connect");
        assert_eq!(
            rustix::net::sockopt::socket_linger(&stream).expect("linger"),
            Some(Duration::ZERO)
        );
        let (tx, mut rx) = mpsc::channel(4);
        tokio::spawn(tcp_job(stream, out, (3, 7), tx.clone()));
        let Some(Event::Tcp {
            slot: 3,
            id: 7,
            answer: Some((answer, stream)),
        }) = rx.recv().await
        else {
            panic!("an answer");
        };
        let mut drains = Drains::new(DRAIN_GRACE);
        drains.tcp(stream, Instant::now());
        let (asked, mut peer) = server.join().expect("server");
        assert_eq!(asked, query);
        assert_eq!(answer, [query, b"answer".to_vec()].concat());
        peer.set_read_timeout(Some(Duration::from_secs(1)))
            .expect("timeout");
        assert_eq!(peer.read(&mut [0; 1]).expect("FIN"), 0);
        peer.write_all(b"trailing bytes").expect("late write");
        drains.step().await;
        assert_eq!(drains.len(), 1);
        peer.write_all(b"more bytes").expect("second late write");
        peer.shutdown(std::net::Shutdown::Write).expect("peer FIN");
        let end = Instant::now() + Duration::from_secs(1);
        while drains.len() > 0 {
            assert!(Instant::now() < end, "EOF did not close drain");
            drains.step().await;
        }
        assert!(peer.take_error().expect("socket error").is_none());
        // A refused connection finishes with no answer.
        // A connected socket's own port refuses, and no other test can bind it meanwhile.
        let other = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let held = std::net::TcpStream::connect(other.local_addr().expect("addr")).expect("held");
        let addr = held.local_addr().expect("addr");
        let stream = ermine_core::underlay::tcp_connect(addr).expect("connect starts");
        tokio::spawn(tcp_job(stream, vec![0, 0], (0, 1), tx));
        assert!(matches!(
            rx.recv().await,
            Some(Event::Tcp {
                slot: 0,
                id: 1,
                answer: None
            })
        ));
    }

    #[tokio::test]
    async fn forwards_over_doh_through_the_loop_io() {
        use crate::msg::{A, build_query};
        doh::test_util::test_tls();
        let (server, _worker) = doh::test_util::server(4, 1);
        let json = format!(
            r#"{{"Resolvers":[{{"Addr":"https://doh.test:{}/dns-query",
                "BootstrapResolution":["{}"]}}]}}"#,
            server.port(),
            server.ip()
        );
        let cfg = serde_json::from_str::<crate::config::WireDns>(&json)
            .expect("json")
            .convert();
        let mut engine = Engine::new(cfg, Zone::new(&DnsConfig::default(), []));
        let now = Instant::now();
        let mut entry = Entry::new("127.0.0.1:0".parse().expect("addr"), false, None, now);
        entry.bound = Some(bind_listener(entry.want, false).expect("bind"));
        let local = entry.want;
        let asker = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        asker.set_nonblocking(true).expect("nonblocking");
        let (mut net, mut events) = net(DRAIN_GRACE);
        net.listeners = vec![entry];
        net.doh.warm(engine.https_upstreams(), now);
        let client = Client {
            src: asker.local_addr().expect("addr"),
            dst: local,
            kind: Kind::Udp(0),
        };
        for id in [0x1111, 0x2222] {
            let q = build_query(id, "www.example.com", A, false);
            engine.query(client, &q, Instant::now(), &mut net);
            let end = Instant::now() + Duration::from_secs(10);
            let mut buf = [0u8; 512];
            let n = loop {
                assert!(Instant::now() < end, "timed out");
                let wait = Duration::from_millis(10);
                if let Ok(Some(Event::Doh(event))) = tokio::time::timeout(wait, events.recv()).await
                {
                    net.doh.event(event, Instant::now());
                }
                let now = Instant::now();
                for ((slot, target, id), answer) in net.doh.advance(now) {
                    engine.https_done(slot, target, id, answer.as_deref(), now, &mut net);
                }
                engine.tick(now, &mut net);
                if let Ok(n) = asker.recv(&mut buf) {
                    break n;
                }
            };
            assert_eq!(&buf[..2], &id.to_be_bytes());
            assert_eq!((buf[7], &buf[n - 4..n]), (1, &[192, 0, 2, 9][..]));
        }
        assert_eq!(engine.stats.forwarded, 1);
    }
}
