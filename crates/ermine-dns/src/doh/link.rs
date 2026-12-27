//! One `DoH` or `DoT` connection task: TCP, TLS with a split first flight, then HTTP/2, HTTP/1.1 or
//! `DoT`.
//! A bad stream fails only its request, a connection error all.
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ermine_core::http2::{self, Io, SendRequest, Settings};
use h2::{Ping, PingPong, Reason};
use http::{Request, header};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use super::ServiceEvent;
use super::{
    BODY_MAX, Bad, DNS_TYPE, Event, INBUF_MAX, More, Outcome, REQUEST_TIMEOUT, Req, Response,
    answers, dial, hello_cut, parse,
};
use crate::config::{Https, Transport};

const SETTINGS: Settings = Settings {
    max_header_list: 16 * 1024,
    stream_window: 128 * 1024,
    // Room for a few bodies at once; every stream is read as it arrives.
    connection_window: 256 * 1024,
};
/// After this much silence the next address joins.
const STAGGER: Duration = Duration::from_millis(500);
const CLOSE_LIMIT: Duration = Duration::from_secs(1);
const WRITE_LIMIT: Duration = Duration::from_secs(2);
const PING_LIMIT: Duration = Duration::from_secs(2);
/// PINGs an idle HTTP/2 connection gets, one per idle period, before it closes at the next.
const KEEPALIVES: u32 = 2;
/// A request on a connection silent this long takes a PING with it: a dead connection then
/// costs the request `PING_LIMIT`, not its whole deadline.
const UNCHECKED: Duration = Duration::from_secs(10);

pub(super) enum Cmd {
    Req(Req),
    Cancel(usize),
    Close,
}

pub(super) struct Args {
    pub(super) id: u64,
    pub(super) https: Arc<Https>,
    pub(super) tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    pub(super) stream: std::net::TcpStream,
    /// Where `stream` goes, and the addresses to try while it is silent.
    pub(super) to: SocketAddr,
    pub(super) others: VecDeque<SocketAddr>,
    pub(super) cmds: mpsc::UnboundedReceiver<Cmd>,
    pub(super) events: mpsc::Sender<ServiceEvent>,
    pub(super) idle: Duration,
}

/// The TCP stream under TLS. Its first write ends at `hello_cut`. After a clean shutdown it goes
/// to the resolver's drains.
pub(super) struct Wire {
    tcp: Option<TcpStream>,
    split: Option<Box<[u8]>>,
    shut: bool,
    drains: mpsc::Sender<ServiceEvent>,
}

impl Wire {
    pub(super) fn new(
        tcp: TcpStream,
        split: Option<&str>,
        drains: mpsc::Sender<ServiceEvent>,
    ) -> Self {
        Self {
            tcp: Some(tcp),
            split: split.map(|name| name.as_bytes().into()),
            shut: false,
            drains,
        }
    }

    fn tcp(&mut self) -> io::Result<Pin<&mut TcpStream>> {
        self.tcp
            .as_mut()
            .map(Pin::new)
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().tcp()?.poll_read(cx, buf)
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let end = match &this.split {
            Some(name) if !buf.is_empty() => hello_cut(buf, name).max(1),
            _ => buf.len(),
        };
        let n = ready!(this.tcp()?.poll_write(cx, &buf[..end]))?;
        this.split = None;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().tcp()?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.tcp()?.poll_shutdown(cx))?;
        this.shut = true;
        Poll::Ready(Ok(()))
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        if self.shut
            && let Some(tcp) = self.tcp.take()
            && let Ok(tcp) = tcp.into_std()
        {
            let _ = self.drains.try_send(ServiceEvent::Drain(tcp));
        }
    }
}

/// The first address to finish its handshake wins. A silent or failed one brings in the next.
/// None: every address failed.
async fn race(
    stream: std::net::TcpStream,
    to: SocketAddr,
    mut others: VecDeque<SocketAddr>,
    https: &Https,
    tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    drains: mpsc::Sender<ServiceEvent>,
) -> Option<(SocketAddr, Io, bool)> {
    let uri = https.url();
    let attempt = |stream| connect(stream, https, tls.clone(), drains.clone());
    let mut tries = vec![(to, Box::pin(attempt(stream)))];
    let mut next = Instant::now() + STAGGER;
    while !(tries.is_empty() && others.is_empty()) {
        let first = std::future::poll_fn(|cx| {
            for (at, (_, work)) in tries.iter_mut().enumerate() {
                if let Poll::Ready(done) = work.as_mut().poll(cx) {
                    return Poll::Ready((at, done));
                }
            }
            Poll::Pending
        });
        let (to, error) = tokio::select! {
            biased;
            (at, done) = first => {
                let (to, _) = tries.swap_remove(at);
                match done {
                    Ok((io, h2)) => return Some((to, io, h2)),
                    Err(e) => (to, e),
                }
            }
            () = tokio::time::sleep_until(next), if !others.is_empty() => {
                let Some(to) = others.pop_front() else {
                    continue;
                };
                match dial(https, to) {
                    Ok(stream) => {
                        tries.push((to, Box::pin(attempt(stream))));
                        next = Instant::now() + STAGGER;
                        continue;
                    }
                    Err(e) => (to, e),
                }
            }
        };
        tracing::warn!("dns: {uri}: connection to {to} failed: {error}");
        next = Instant::now();
    }
    None
}

async fn connect(
    stream: std::net::TcpStream,
    https: &Https,
    tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    drains: mpsc::Sender<ServiceEvent>,
) -> io::Result<(Io, bool)> {
    let tcp = ermine_core::rt::connected(stream).await?;
    let Some((config, name)) = tls else {
        return Ok((Box::new(Wire::new(tcp, None, drains)), false));
    };
    let wire = Wire::new(tcp, Some(&https.host), drains);
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(name, wire)
        .await?;
    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    Ok((Box::new(tls), h2))
}

struct Run {
    id: u64,
    events: mpsc::Sender<ServiceEvent>,
    cmds: mpsc::UnboundedReceiver<Cmd>,
    waiting: VecDeque<Req>,
    served: bool,
    // Bounds the connect once every request it was for is cancelled.
    opened: Instant,
    // The idle period: HTTP/1.1 and `DoT` close after one, HTTP/2 after `KEEPALIVES` more.
    idle: Duration,
}

pub(super) async fn run(args: Args) {
    let Args {
        id,
        https,
        tls,
        stream,
        to,
        others,
        cmds,
        events,
        idle,
    } = args;
    let uri = https.url();
    let mut run = Run::new(id, cmds, events, idle);
    let connected = race(stream, to, others, &https, tls, run.events.clone());
    match run.during(async { Ok(connected.await) }).await {
        Ok(Some((at, io, h2))) => {
            if at != to {
                tracing::info!("dns: {uri}: connected to {at} instead of {to}");
                run.send(Event::Moved { link: id, to: at }).await;
            }
            if https.transport == Transport::Tls {
                run.dot(io).await;
            } else {
                run.http(io, h2, &uri).await;
            }
        }
        Ok(None) => {
            run.close_intake().await;
            for req in std::mem::take(&mut run.waiting) {
                run.report(req, Outcome::Answer(None, true)).await;
            }
        }
        Err(e) => {
            if e.kind() != io::ErrorKind::ConnectionAborted {
                tracing::warn!("dns: {uri}: connection failed: {e}");
            }
            run.cmds.close();
            for req in std::mem::take(&mut run.waiting) {
                run.report(req, Outcome::Failed).await;
            }
        }
    }
    run.end().await;
}

#[derive(Debug, PartialEq)]
enum Fail {
    /// Reset, or a response we refuse; the connection is fine.
    Stream,
    /// Past its deadline, reset with CANCEL; the connection may be stuck.
    Late,
    /// Not taken before a graceful GOAWAY: safe to send elsewhere.
    GoAway,
    /// The connection failed; `bytes`: the response had begun.
    Conn { bytes: bool },
}

fn failed(e: &h2::Error) -> Fail {
    if e.is_reset() {
        Fail::Stream
    } else if e.is_go_away() && e.is_remote() && e.reason() == Some(Reason::NO_ERROR) {
        Fail::GoAway
    } else {
        Fail::Conn { bytes: false }
    }
}

fn post(uri: String, len: usize) -> Result<Request<()>, Fail> {
    Request::post(uri)
        .header(header::ACCEPT, DNS_TYPE)
        .header(header::CONTENT_TYPE, DNS_TYPE)
        .header(header::CONTENT_LENGTH, len)
        .header(header::USER_AGENT, "ermine")
        .body(())
        .map_err(|_| Fail::Stream)
}

async fn exchange(
    send: SendRequest,
    uri: String,
    query: Vec<u8>,
    deadline: Instant,
) -> Result<(u16, Vec<u8>), Fail> {
    let request = post(uri, query.len())?;
    let mut send = tokio::time::timeout_at(deadline, send.ready())
        .await
        .map_err(|_| Fail::Late)?
        .map_err(|e| failed(&e))?;
    let (response, mut stream) = send.send_request(request, false).map_err(|e| failed(&e))?;
    stream
        .send_data(query.into(), true)
        .map_err(|e| failed(&e))?;
    let work = async {
        let response = response.await.map_err(|e| failed(&e))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Ok((status, Vec::new()));
        }
        let mut body = response.into_body();
        match http2::read_body(&mut body, BODY_MAX).await {
            Ok(mut out) => Ok((status, std::mem::take(&mut *out))),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(Fail::Stream),
            Err(_) => Err(Fail::Conn { bytes: true }),
        }
    };
    if let Ok(done) = tokio::time::timeout_at(deadline, work).await {
        done
    } else {
        stream.send_reset(Reason::CANCEL);
        Err(Fail::Late)
    }
}

struct Flight {
    task: tokio::task::Id,
    abort: AbortHandle,
    req: Req,
}

async fn ended(connection: &mut Option<http2::Connection>) {
    if let Some(connection) = connection {
        let _ = connection.await;
    }
}

fn send_ping(ping: &mut Option<PingPong>) -> bool {
    ping.as_mut()
        .is_some_and(|p| p.send_ping(Ping::opaque()).is_ok())
}

fn pong(ping: &mut Option<PingPong>, cx: &mut Context<'_>) -> Poll<bool> {
    match ping {
        Some(p) => p.poll_pong(cx).map(|r| r.is_ok()),
        None => Poll::Ready(false),
    }
}

impl Run {
    fn new(
        id: u64,
        cmds: mpsc::UnboundedReceiver<Cmd>,
        events: mpsc::Sender<ServiceEvent>,
        idle: Duration,
    ) -> Self {
        Self {
            id,
            events,
            cmds,
            waiting: VecDeque::new(),
            served: false,
            opened: Instant::now(),
            idle,
        }
    }

    async fn send(&self, event: Event) {
        let _ = self.events.send(ServiceEvent::Doh(event)).await;
    }

    async fn report(&self, req: Req, outcome: Outcome) {
        let link = self.id;
        self.send(Event::Done { link, req, outcome }).await;
    }

    fn first_answer(&mut self) -> bool {
        !std::mem::replace(&mut self.served, true)
    }

    async fn fail(&self, req: Req, bytes: bool) {
        let outcome = if !self.served {
            Outcome::Failed
        } else if !bytes && !req.retried {
            Outcome::Retry
        } else {
            Outcome::Answer(None, false)
        };
        self.report(req, outcome).await;
    }

    /// Takes no more requests, so the pool routes past this connection; what it was
    /// given and has not sent goes back.
    async fn stop_intake(&mut self) {
        self.close_intake().await;
        self.requeue_waiting().await;
    }

    /// Closes intake before anything is reported, so nothing reported comes back here.
    async fn close_intake(&mut self) {
        self.cmds.close();
        // Not `try_recv`: it misses a send that began before the close.
        while let Some(cmd) = self.cmds.recv().await {
            match cmd {
                Cmd::Req(req) => self.waiting.push_back(req),
                Cmd::Cancel(slot) => self.waiting.retain(|r| r.tag.0 != slot),
                Cmd::Close => {}
            }
        }
    }

    async fn requeue_waiting(&mut self) {
        for req in std::mem::take(&mut self.waiting) {
            self.report(req, Outcome::Requeue).await;
        }
    }

    async fn end(mut self) {
        self.stop_intake().await;
        self.send(Event::Closed { link: self.id }).await;
    }

    /// Takes requests while `work` runs; fails it at the first request's deadline, or
    /// when told to close.
    async fn during<T>(&mut self, work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let mut work = pin!(work);
        loop {
            let first = self
                .waiting
                .iter()
                .map(|r| Instant::from_std(r.deadline))
                .min();
            let deadline = first.unwrap_or(self.opened + REQUEST_TIMEOUT);
            tokio::select! {
                biased;
                done = &mut work => return done,
                cmd = self.cmds.recv() => match cmd {
                    Some(Cmd::Req(req)) => self.waiting.push_back(req),
                    Some(Cmd::Cancel(slot)) => self.waiting.retain(|r| r.tag.0 != slot),
                    Some(Cmd::Close) | None => return Err(io::ErrorKind::ConnectionAborted.into()),
                },
                () = tokio::time::sleep_until(deadline) => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
        }
    }

    async fn ready(&self, multiplex: bool) {
        let link = self.id;
        self.send(Event::Ready { link, multiplex }).await;
    }

    async fn http(&mut self, io: Io, h2: bool, uri: &str) {
        self.ready(h2).await;
        if h2 {
            self.h2(io, uri).await;
        } else {
            self.http1(io).await;
        }
    }

    async fn fail_all(&self, flights: &mut Vec<Flight>) {
        for f in flights.drain(..) {
            f.abort.abort();
            self.fail(f.req, false).await;
        }
    }

    /// A PING went unanswered. `idle`: it checked a connection that had been silent, so
    /// what was sent on it goes to another connection; else the flights fail with it.
    async fn dead(&mut self, flights: &mut Vec<Flight>, idle: bool) {
        if !idle {
            self.fail_all(flights).await;
            return;
        }
        self.close_intake().await;
        for f in flights.drain(..) {
            f.abort.abort();
            self.report(f.req, Outcome::Requeue).await;
        }
        self.requeue_waiting().await;
    }

    #[allow(clippy::too_many_lines)]
    async fn h2(&mut self, io: Io, uri: &str) {
        let Ok((send, connection)) = self.during(http2::handshake(io, SETTINGS)).await else {
            for req in std::mem::take(&mut self.waiting) {
                self.fail(req, false).await;
            }
            return;
        };
        // Dropped once it ends: h2 then fails every stream, also after an error it did not record.
        let mut connection = Some(connection);
        let mut ping = connection.as_mut().and_then(http2::Connection::ping_pong);
        let mut streams = JoinSet::new();
        let mut flights: Vec<Flight> = Vec::new();
        let begun = Instant::now();
        let mut last = begun;
        let mut checked = last;
        let mut pings = 0;
        // A PING is out: the connection fails at this time without its PONG. True: it checks
        // a silent connection.
        let mut probe: Option<(Instant, bool)> = None;
        // No new streams: closing, or the server sent GOAWAY. What is in flight finishes.
        let mut draining = false;
        loop {
            if !draining && !self.waiting.is_empty() {
                let now = Instant::now();
                if probe.is_none()
                    && connection.is_some()
                    && now - checked >= UNCHECKED
                    && send_ping(&mut ping)
                {
                    probe = Some((now + PING_LIMIT, true));
                }
                last = now;
                pings = 0;
                for req in std::mem::take(&mut self.waiting) {
                    let query = req.query().to_vec();
                    let work = exchange(send.clone(), uri.into(), query, req.deadline.into());
                    let abort = streams.spawn(work);
                    flights.push(Flight {
                        task: abort.id(),
                        abort,
                        req,
                    });
                }
            }
            if (draining || connection.is_none()) && flights.is_empty() {
                break;
            }
            let idle = flights.is_empty() && self.waiting.is_empty();
            tokio::select! {
                biased;
                () = ended(&mut connection), if connection.is_some() => {
                    connection = None;
                    self.stop_intake().await;
                }
                Some(joined) = streams.join_next_with_id() => {
                    let (task, result) = match joined {
                        Ok((task, result)) => (task, result),
                        Err(e) => (e.id(), Err(Fail::Stream)),
                    };
                    let Some(at) = flights.iter().position(|f| f.task == task) else {
                        continue;
                    };
                    let flight = flights.swap_remove(at);
                    last = Instant::now();
                    pings = 0;
                    if matches!(result, Ok(_) | Err(Fail::Stream)) {
                        checked = last;
                    }
                    match result {
                        Ok((status, body)) => {
                            let fresh = self.first_answer();
                            let ok = status == 200 && answers(&flight.req, &body);
                            self.report(flight.req, Outcome::Answer(ok.then_some(body), fresh)).await;
                        }
                        Err(Fail::Stream) => {
                            self.report(flight.req, Outcome::Answer(None, false)).await;
                        }
                        Err(Fail::Late) => {
                            // A slow path left it less time than the handshake took.
                            let short = begun.elapsed() < begun - self.opened;
                            if self.served || short {
                                self.report(flight.req, Outcome::Answer(None, false)).await;
                            } else {
                                // Silent from the start: the next query begins elsewhere.
                                draining = true;
                                self.close_intake().await;
                                self.report(flight.req, Outcome::Failed).await;
                                self.requeue_waiting().await;
                            }
                            if probe.is_none() && connection.is_some() && send_ping(&mut ping) {
                                probe = Some((Instant::now() + PING_LIMIT, false));
                            }
                        }
                        Err(Fail::GoAway) => {
                            draining = true;
                            self.close_intake().await;
                            // GOAWAY before serving or taking anything fails the address: the pool
                            // moves on. One still working on a stream is only draining.
                            let working = flights.iter().any(|f| !f.abort.is_finished());
                            let outcome = if self.served || working {
                                Outcome::Requeue
                            } else {
                                Outcome::Failed
                            };
                            self.report(flight.req, outcome).await;
                            self.requeue_waiting().await;
                        }
                        Err(Fail::Conn { bytes }) => {
                            self.fail(flight.req, bytes).await;
                            self.fail_all(&mut flights).await;
                            return;
                        }
                    }
                }
                alive = std::future::poll_fn(|cx| pong(&mut ping, cx)), if probe.is_some() => {
                    let idle = probe.take().is_some_and(|p| p.1);
                    if !alive {
                        self.dead(&mut flights, idle).await;
                        return;
                    }
                    checked = Instant::now();
                }
                () = tokio::time::sleep_until(probe.map_or(last, |p| p.0)), if probe.is_some() => {
                    let idle = probe.is_some_and(|p| p.1);
                    self.dead(&mut flights, idle).await;
                    return;
                }
                cmd = self.cmds.recv(), if !draining && connection.is_some() => match cmd {
                    Some(Cmd::Req(req)) => self.waiting.push_back(req),
                    Some(Cmd::Cancel(slot)) => {
                        for f in flights.extract_if(.., |f| f.req.tag.0 == slot) {
                            f.abort.abort();
                        }
                    }
                    Some(Cmd::Close) | None => {
                        draining = true;
                        self.stop_intake().await;
                    }
                },
                // Idle: a PING at each of the first periods, the close at the one after.
                () = tokio::time::sleep_until(last + self.idle * (pings + 1)),
                    if idle && !draining && connection.is_some() && probe.is_none() =>
                {
                    if pings < KEEPALIVES && send_ping(&mut ping) {
                        pings += 1;
                        probe = Some((Instant::now() + PING_LIMIT, true));
                    } else {
                        draining = true;
                        self.stop_intake().await;
                    }
                }
            }
        }
        let Some(connection) = connection else {
            return;
        };
        drop(send);
        drop(streams);
        let _ = tokio::time::timeout(CLOSE_LIMIT, connection).await;
    }

    /// `DoT`: messages go out as they come and answers match by ID, in any order.
    async fn dot(&mut self, io: Io) {
        self.ready(true).await;
        let (mut read, mut write) = tokio::io::split(io);
        let mut flights: Vec<(u16, Instant, Req)> = Vec::new();
        let mut inbuf = Vec::new();
        let mut next = 0u16;
        let mut heard = Instant::now();
        let mut closing = false;
        'link: loop {
            if !self.waiting.is_empty() {
                let mut out = Vec::new();
                for req in std::mem::take(&mut self.waiting) {
                    next = next.wrapping_add(1);
                    let at = out.len() + req.wire.len() - req.asked;
                    out.extend_from_slice(&req.wire);
                    out[at..at + 2].copy_from_slice(&next.to_be_bytes());
                    flights.push((next, Instant::now(), req));
                }
                let sent = async {
                    write.write_all(&out).await?;
                    write.flush().await
                };
                if !matches!(tokio::time::timeout(WRITE_LIMIT, sent).await, Ok(Ok(()))) {
                    break;
                }
            }
            if closing && flights.is_empty() {
                break;
            }
            let first = flights
                .iter()
                .map(|f| Instant::from_std(f.2.deadline))
                .min();
            inbuf.reserve(2048);
            tokio::select! {
                biased;
                got = read.read_buf(&mut inbuf) => {
                    if !matches!(got, Ok(n) if n > 0) {
                        break;
                    }
                    heard = Instant::now();
                    loop {
                        let body = match message(&mut inbuf) {
                            Ok(body) => body,
                            Err(More) => break,
                            Err(Bad) => break 'link,
                        };
                        let id = u16::from_be_bytes([body[0], body[1]]);
                        let Some(at) = flights.iter().position(|f| f.0 == id) else {
                            continue;
                        };
                        let req = flights.swap_remove(at).2;
                        let fresh = self.first_answer();
                        let answer = answers(&req, &body).then_some(body);
                        self.report(req, Outcome::Answer(answer, fresh)).await;
                    }
                }
                cmd = self.cmds.recv(), if !closing => match cmd {
                    Some(Cmd::Req(req)) => self.waiting.push_back(req),
                    Some(Cmd::Cancel(slot)) => flights.retain(|f| f.2.tag.0 != slot),
                    Some(Cmd::Close) | None => {
                        closing = true;
                        self.stop_intake().await;
                    }
                },
                () = tokio::time::sleep_until(first.unwrap_or(heard + self.idle)) => {
                    if first.is_none() {
                        break;
                    }
                    let now = Instant::now();
                    let late = |f: &(u16, Instant, Req)| now >= f.2.deadline.into();
                    // Silent since the late request went out: the connection is dead.
                    if flights.iter().any(|f| late(f) && heard < f.1) {
                        break;
                    }
                    for (_, _, req) in flights.extract_if(.., |f| late(f)) {
                        self.report(req, Outcome::Answer(None, false)).await;
                    }
                }
            }
        }
        self.close_intake().await;
        for (_, _, req) in flights {
            self.fail(req, !inbuf.is_empty()).await;
        }
        self.requeue_waiting().await;
        let _ = tokio::time::timeout(CLOSE_LIMIT, write.shutdown()).await;
    }

    async fn http1(&mut self, mut io: Io) {
        let mut inbuf = Vec::new();
        let mut idle_at = Instant::now() + self.idle;
        let mut closing = false;
        loop {
            let Some(req) = self.waiting.pop_front() else {
                if closing {
                    break;
                }
                // Nothing is owed to us while idle; the server may close.
                let mut probe = [0; 1];
                tokio::select! {
                    biased;
                    cmd = self.cmds.recv() => match cmd {
                        Some(Cmd::Req(req)) => self.waiting.push_back(req),
                        Some(Cmd::Cancel(_)) => {}
                        Some(Cmd::Close) | None => break,
                    },
                    read = io.read(&mut probe) => match read {
                        Ok(0) => break,
                        _ => return,
                    },
                    () = tokio::time::sleep_until(idle_at) => break,
                }
                continue;
            };
            let result = {
                let exchange = tokio::time::timeout_at(
                    req.deadline.into(),
                    exchange_http1(&mut io, &req.wire, &mut inbuf),
                );
                let mut exchange = pin!(exchange);
                loop {
                    tokio::select! {
                        biased;
                        done = &mut exchange => {
                            break done.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                        }
                        cmd = self.cmds.recv(), if !closing => match cmd {
                            Some(Cmd::Req(next)) => self.waiting.push_back(next),
                            Some(Cmd::Cancel(slot)) if slot == req.tag.0 => return,
                            Some(Cmd::Cancel(slot)) => self.waiting.retain(|r| r.tag.0 != slot),
                            Some(Cmd::Close) | None => {
                                closing = true;
                                self.stop_intake().await;
                            }
                        },
                    }
                }
            };
            let Ok(Response {
                status,
                dns,
                close,
                body,
                used,
            }) = result
            else {
                let bytes = !inbuf.is_empty();
                self.fail(req, bytes).await;
                return;
            };
            inbuf.drain(..used);
            let fresh = self.first_answer();
            idle_at = Instant::now() + self.idle;
            let ok = status == 200 && dns && answers(&req, &body);
            // Reused only after a valid exchange with nothing left over.
            let clean = inbuf.is_empty();
            self.report(req, Outcome::Answer(ok.then_some(body), fresh))
                .await;
            if !(ok && clean) {
                return;
            }
            if close || closing {
                break;
            }
        }
        self.stop_intake().await;
        let _ = tokio::time::timeout(CLOSE_LIMIT, io.shutdown()).await;
    }
}

/// Takes the first whole message out of `buf`.
fn message(buf: &mut Vec<u8>) -> Result<Vec<u8>, super::ParseError> {
    let Some(&len) = buf.first_chunk() else {
        return Err(More);
    };
    let len = usize::from(u16::from_be_bytes(len));
    // Shorter than a DNS header.
    if len < 12 {
        return Err(Bad);
    }
    if buf.len() < 2 + len {
        return Err(More);
    }
    Ok(buf.drain(..2 + len).skip(2).collect())
}

pub(super) async fn exchange_http1<T: AsyncRead + AsyncWrite + Unpin>(
    io: &mut T,
    wire: &[u8],
    inbuf: &mut Vec<u8>,
) -> io::Result<Response> {
    io.write_all(wire).await?;
    io.flush().await?;
    let mut tmp = [0; 4096];
    loop {
        match parse(inbuf) {
            Ok(response) => return Ok(response),
            Err(Bad) => return Err(io::ErrorKind::InvalidData.into()),
            Err(More) => {}
        }
        let n = io.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if inbuf.len() + n > INBUF_MAX {
            return Err(io::ErrorKind::InvalidData.into());
        }
        inbuf.extend_from_slice(&tmp[..n]);
    }
}

pub(super) fn fuzz_dot(data: &[u8]) {
    let mut buf = data.to_vec();
    while message(&mut buf).is_ok() {}
}

pub(super) fn fuzz_h2(data: &[u8]) {
    ermine_core::testing::fuzz_client(data, async |ours| {
        let Ok((send, connection)) = http2::handshake(Box::new(ours), SETTINGS).await else {
            return;
        };
        let query = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'x', 0, 0, 1, 0, 1];
        let deadline = Instant::now() + Duration::from_secs(5);
        let work = exchange(
            send,
            "https://doh.example/dns-query".into(),
            query,
            deadline,
        );
        tokio::select! {
            biased;
            _ = work => {}
            _ = connection => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{echo, ep, server_config, test_tls};
    use super::*;
    use crate::msg;
    use ermine_core::http2::Transport;
    use h2::server::SendResponse;
    use tokio::io::DuplexStream;
    use tokio::task::JoinHandle;

    const URI: &str = "https://doh.test/dns-query";

    fn req(slot: usize, name: &str, wait: Duration) -> Req {
        let query = msg::build_query(0, name, msg::A, false);
        Req {
            tag: (slot, 0, 0),
            asked: query.len(),
            wire: query,
            deadline: (Instant::now() + wait).into_std(),
            retried: false,
            tried: 0,
            requeued: 0,
        }
    }

    // On the paused clock, which moves only while nothing is ready.
    #[tokio::test(start_paused = true)]
    async fn a_slow_address_outlives_the_failure_of_the_next() {
        test_tls();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let slow = listener.local_addr().expect("addr");
        let (joined, wait) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            wait.await.expect("the next address");
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config());
            let _tls = acceptor.accept(tcp).await.expect("TLS");
            std::future::pending::<()>().await;
        });
        // It breaks the connection off, and then the slow one answers.
        let broken = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let next = broken.local_addr().expect("addr");
        let start = Instant::now();
        tokio::spawn(async move {
            drop(broken.accept().await.expect("accept"));
            assert!((500..600).contains(&start.elapsed().as_millis()));
            tokio::time::sleep(Duration::from_millis(100)).await;
            joined.send(()).expect("the slow one waits");
        });
        let https = ep("doh.test", slow.port(), &[]);
        let config = super::super::TLS.get().expect("TLS")[0].clone();
        let tls = Some((config, ServerName::try_from("doh.test").expect("name")));
        let stream = dial(&https, slow).expect("dial");
        let (drains, _events) = mpsc::channel(1);
        let raced = race(stream, slow, [next].into(), &https, tls, drains).await;
        assert_eq!(raced.map(|won| won.0), Some(slow));
    }

    // A connected socket's own port refuses, and no other test can bind it meanwhile.
    fn refusing() -> (SocketAddr, [std::net::TcpStream; 2]) {
        let peer = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let held = std::net::TcpStream::connect(peer.local_addr().expect("addr")).expect("held");
        let (other, _) = peer.accept().expect("accept");
        (held.local_addr().expect("addr"), [held, other])
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_address_brings_in_the_next_at_once() {
        let (refused, _held) = refusing();
        let good = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let good = (good.local_addr().expect("addr"), good);
        let https = ep("doh.test", 443, &[]);
        let (drains, _events) = mpsc::channel(1);
        let start = Instant::now();
        let stream = dial(&https, refused).expect("dial");
        let raced = race(stream, refused, [good.0].into(), &https, None, drains).await;
        assert_eq!(raced.map(|won| won.0), Some(good.0));
        assert!(start.elapsed() < STAGGER);
    }

    struct Lines(Arc<std::sync::Mutex<Vec<String>>>);
    impl tracing::Subscriber for Lines {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            meta.is_event() && *meta.level() <= tracing::Level::WARN
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Text(String);
            impl tracing::field::Visit for Text {
                fn record_debug(&mut self, _: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    self.0 = format!("{v:?}");
                }
            }
            let mut text = Text(String::new());
            event.record(&mut text);
            self.0.lock().expect("lines").push(text.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[tokio::test(start_paused = true)]
    async fn a_race_tries_and_logs_each_address_once() {
        test_tls();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let slow = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let held = listener.accept().await.expect("accept");
            tokio::time::sleep(STAGGER + Duration::from_millis(200)).await;
            drop(held);
        });
        let (refused, _held) = refusing();
        let lines = Arc::default();
        let _logs = tracing::subscriber::set_default(Lines(Arc::clone(&lines)));
        let https = ep("doh.test", 443, &[]);
        let config = super::super::TLS.get().expect("TLS")[0].clone();
        let (cmds, rx) = mpsc::unbounded_channel();
        let (events, mut got) = mpsc::channel(16);
        cmds.send(Cmd::Req(req(1, "x.example", REQUEST_TIMEOUT)))
            .expect("send");
        run(Args {
            id: 1,
            tls: Some((config, ServerName::try_from("doh.test").expect("name"))),
            stream: dial(&https, slow).expect("dial"),
            https,
            to: slow,
            others: [refused].into(),
            cmds: rx,
            events,
            idle: Duration::from_secs(30),
        })
        .await;
        let (_, outcome) = done(next(&mut got).await);
        assert!(matches!(outcome, Outcome::Answer(None, true)));
        let lines = lines.lock().expect("lines");
        let [first, second] = &lines[..] else {
            panic!("{lines:?}");
        };
        assert!(first.contains(&format!(
            "connection to {refused} failed: Connection refused"
        )));
        assert!(second.contains(&format!("connection to {slow} failed: ")));
        assert!(!second.contains("refused"), "{second}");
    }

    #[test]
    fn dot_messages_are_cut_out_whole() {
        let one = [1; 12];
        let mut buf = vec![0, 12];
        buf.extend(one);
        buf.extend([0, 13, 2]);
        assert!(message(&mut buf).is_ok_and(|m| m == one));
        assert!(matches!(message(&mut buf), Err(More)));
        buf.extend(one);
        assert!(message(&mut buf).is_ok_and(|m| m.len() == 13));
        assert!(matches!(message(&mut buf), Err(More)) && buf.is_empty());
        assert!(matches!(message(&mut vec![0, 0, 0, 0]), Err(Bad)));
    }

    fn start(
        io: impl Transport + 'static,
        h2: bool,
        idle: Duration,
    ) -> (
        mpsc::UnboundedSender<Cmd>,
        mpsc::Receiver<ServiceEvent>,
        JoinHandle<()>,
    ) {
        let (cmds, rx) = mpsc::unbounded_channel();
        let (events, got) = mpsc::channel(16);
        let task = tokio::spawn(async move {
            let mut run = Run::new(1, rx, events, idle);
            run.http(Box::new(io), h2, URI).await;
            run.end().await;
        });
        (cmds, got, task)
    }

    async fn next(events: &mut mpsc::Receiver<ServiceEvent>) -> Event {
        loop {
            match events.recv().await {
                Some(ServiceEvent::Doh(Event::Ready { .. })) => {}
                Some(ServiceEvent::Doh(event)) => return event,
                Some(_) => {}
                None => panic!("the link ended without Closed"),
            }
        }
    }

    fn done(event: Event) -> (usize, Outcome) {
        match event {
            Event::Done { req, outcome, .. } => (req.tag.0, outcome),
            _ => panic!("not a Done"),
        }
    }

    fn answer(respond: &mut SendResponse<bytes::Bytes>, query: &[u8]) {
        let response = http::Response::builder()
            .status(200)
            .body(())
            .expect("response");
        let mut send = respond.send_response(response, false).expect("headers");
        send.send_data(echo(query).into(), true).expect("data");
    }

    async fn query(request: http::Request<h2::RecvStream>) -> Vec<u8> {
        let mut body = request.into_body();
        let mut query = Vec::new();
        while let Some(Ok(chunk)) = body.data().await {
            let _ = body.flow_control().release_capacity(chunk.len());
            query.extend_from_slice(&chunk);
        }
        query
    }

    async fn all_but_the_first(io: DuplexStream) -> Reason {
        let mut conn = h2::server::handshake(io).await.expect("server");
        let (_, mut first) = conn.accept().await.expect("first").expect("stream");
        let reset = tokio::spawn(async move {
            std::future::poll_fn(|cx| first.poll_reset(cx))
                .await
                .expect("reset")
        });
        while let Some(Ok((request, mut respond))) = conn.accept().await {
            tokio::spawn(async move {
                let asked = query(request).await;
                answer(&mut respond, &asked);
            });
        }
        reset.await.expect("reset task")
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_stream_is_cancelled_and_the_connection_kept() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(all_but_the_first(theirs));
        let (cmds, mut events, task) = start(ours, true, Duration::from_secs(60));
        let late = req(1, "slow.example", Duration::from_millis(500));
        cmds.send(Cmd::Req(late)).expect("send");
        tokio::time::sleep(Duration::from_millis(1)).await;
        cmds.send(Cmd::Req(req(2, "fast.example", REQUEST_TIMEOUT)))
            .expect("send");
        let (slot, outcome) = done(next(&mut events).await);
        assert_eq!(slot, 2);
        assert!(matches!(outcome, Outcome::Answer(Some(_), true)));
        let (slot, outcome) = done(next(&mut events).await);
        assert_eq!(slot, 1);
        assert!(matches!(outcome, Outcome::Answer(None, false)));
        cmds.send(Cmd::Req(req(3, "third.example", REQUEST_TIMEOUT)))
            .expect("send");
        let (slot, outcome) = done(next(&mut events).await);
        assert_eq!(slot, 3);
        assert!(matches!(outcome, Outcome::Answer(Some(_), false)));
        tokio::time::sleep(PING_LIMIT * 2).await;
        assert!(events.try_recv().is_err());
        assert!(!cmds.is_closed());
        drop(cmds);
        assert!(matches!(next(&mut events).await, Event::Closed { .. }));
        task.await.expect("link");
        assert_eq!(server.await.expect("server"), Reason::CANCEL);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stuck_connection_fails_its_flights_after_a_missed_pong() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(theirs).await.expect("server");
            let (request, mut first) = conn.accept().await.expect("first").expect("stream");
            let asked = query(request).await;
            answer(&mut first, &asked);
            let _late = conn.accept().await.expect("late").expect("stream");
            let _other = conn.accept().await.expect("other").expect("stream");
            std::future::pending::<()>().await;
        });
        let (cmds, mut events, task) = start(ours, true, Duration::from_secs(60));
        cmds.send(Cmd::Req(req(1, "first.example", REQUEST_TIMEOUT)))
            .expect("send");
        let (_, outcome) = done(next(&mut events).await);
        assert!(matches!(outcome, Outcome::Answer(Some(_), true)));
        let late = req(2, "late.example", Duration::from_millis(500));
        cmds.send(Cmd::Req(late)).expect("send");
        cmds.send(Cmd::Req(req(3, "other.example", REQUEST_TIMEOUT)))
            .expect("send");
        let (slot, outcome) = done(next(&mut events).await);
        assert_eq!(slot, 2);
        assert!(matches!(outcome, Outcome::Answer(None, false)));
        let late_at = Instant::now();
        let (slot, outcome) = done(next(&mut events).await);
        assert_eq!(slot, 3);
        assert!(matches!(outcome, Outcome::Retry));
        let waited = Instant::now() - late_at;
        assert!(
            waited >= PING_LIMIT && waited < REQUEST_TIMEOUT,
            "{waited:?}"
        );
        assert!(matches!(next(&mut events).await, Event::Closed { .. }));
        task.await.expect("link");
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn goaway_finishes_taken_streams_and_requeues_the_rest() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let (taken, mut got) = mpsc::channel(1);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(theirs).await.expect("server");
            let (request, mut first) = conn.accept().await.expect("first").expect("stream");
            conn.graceful_shutdown();
            let _ = taken.send(()).await;
            let answering = async {
                let asked = query(request).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                answer(&mut first, &asked);
            };
            let serving = async { while conn.accept().await.is_some() {} };
            tokio::join!(answering, serving);
        });
        let (cmds, mut events, task) = start(ours, true, Duration::from_secs(60));
        cmds.send(Cmd::Req(req(1, "first.example", REQUEST_TIMEOUT)))
            .expect("send");
        got.recv().await.expect("taken");
        tokio::time::sleep(Duration::from_millis(10)).await;
        cmds.send(Cmd::Req(req(2, "second.example", REQUEST_TIMEOUT)))
            .expect("send");
        let mut outcomes = Vec::new();
        loop {
            match next(&mut events).await {
                Event::Done { req, outcome, .. } => outcomes.push((req.tag.0, outcome)),
                Event::Closed { .. } => break,
                _ => {}
            }
        }
        outcomes.sort_by_key(|o| o.0);
        assert_eq!(outcomes.len(), 2);
        assert!(matches!(outcomes[0], (1, Outcome::Answer(Some(_), true))));
        assert!(matches!(outcomes[1], (2, Outcome::Requeue)));
        assert!(cmds.is_closed());
        task.await.expect("link");
        server.await.expect("server");
    }

    #[tokio::test(start_paused = true)]
    async fn goaway_before_any_answer_fails_the_address_with_intake_closed() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(theirs).await.expect("server");
            // Refuses everything: GOAWAY(NO_ERROR) with last stream 0, before any request.
            conn.abrupt_shutdown(Reason::NO_ERROR);
            while let Some(Ok(_)) = conn.accept().await {}
        });
        let (cmds, mut events, task) = start(ours, true, Duration::from_secs(60));
        cmds.send(Cmd::Req(req(1, "first.example", REQUEST_TIMEOUT)))
            .expect("send");
        cmds.send(Cmd::Req(req(2, "second.example", REQUEST_TIMEOUT)))
            .expect("send");
        let mut outcomes = Vec::new();
        loop {
            match next(&mut events).await {
                Event::Done { req, outcome, .. } => {
                    assert!(cmds.is_closed(), "reported while intake was open");
                    outcomes.push((req.tag.0, outcome));
                }
                Event::Closed { .. } => break,
                _ => {}
            }
        }
        assert_eq!(outcomes.len(), 2);
        assert!(matches!(outcomes[0], (_, Outcome::Failed)));
        assert!(
            outcomes
                .iter()
                .all(|o| matches!(o.1, Outcome::Failed | Outcome::Requeue))
        );
        task.await.expect("link");
        server.abort();
    }

    async fn answers_once_then_hangs(io: DuplexStream, mut hang: mpsc::Receiver<()>) {
        let mut conn = h2::server::handshake(io).await.expect("server");
        let (request, mut first) = conn.accept().await.expect("first").expect("stream");
        let asked = query(request).await;
        answer(&mut first, &asked);
        tokio::select! {
            _ = conn.accept() => {}
            _ = hang.recv() => {}
        }
        std::future::pending::<()>().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_idle_h2_link_closes_at_its_first_ping() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let (stop, stopped) = mpsc::channel(1);
        let server = tokio::spawn(answers_once_then_hangs(theirs, stopped));
        let idle = Duration::from_secs(30);
        let (cmds, mut events, task) = start(ours, true, idle);
        cmds.send(Cmd::Req(req(1, "first.example", REQUEST_TIMEOUT)))
            .expect("send");
        let (_, outcome) = done(next(&mut events).await);
        assert!(matches!(outcome, Outcome::Answer(Some(_), true)));
        stop.send(()).await.expect("stop");
        let from = Instant::now();
        assert!(matches!(next(&mut events).await, Event::Closed { .. }));
        assert_eq!(Instant::now() - from, idle + PING_LIMIT);
        assert!(cmds.is_closed());
        task.await.expect("link");
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_on_a_dead_idle_link_is_requeued_after_the_ping_limit() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let (stop, stopped) = mpsc::channel(1);
        let server = tokio::spawn(answers_once_then_hangs(theirs, stopped));
        let (cmds, mut events, task) = start(ours, true, Duration::from_secs(30));
        cmds.send(Cmd::Req(req(1, "first.example", REQUEST_TIMEOUT)))
            .expect("send");
        let (_, outcome) = done(next(&mut events).await);
        assert!(matches!(outcome, Outcome::Answer(Some(_), true)));
        stop.send(()).await.expect("stop");
        tokio::time::sleep(UNCHECKED + Duration::from_secs(5)).await;
        let from = Instant::now();
        cmds.send(Cmd::Req(req(2, "second.example", REQUEST_TIMEOUT)))
            .expect("send");
        let (slot, outcome) = done(next(&mut events).await);
        assert_eq!(slot, 2);
        assert!(matches!(outcome, Outcome::Requeue));
        assert_eq!(Instant::now() - from, PING_LIMIT);
        assert!(cmds.is_closed(), "requeued while intake was open");
        assert!(matches!(next(&mut events).await, Event::Closed { .. }));
        task.await.expect("link");
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_on_a_live_idle_link_is_answered_and_the_link_kept() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(theirs).await.expect("server");
            while let Some(Ok((request, mut respond))) = conn.accept().await {
                let asked = query(request).await;
                answer(&mut respond, &asked);
            }
        });
        let idle = Duration::from_secs(30);
        let (cmds, mut events, task) = start(ours, true, idle);
        for (slot, fresh) in [(1, true), (2, false), (3, false)] {
            cmds.send(Cmd::Req(req(slot, "name.example", REQUEST_TIMEOUT)))
                .expect("send");
            let (got, outcome) = done(next(&mut events).await);
            assert_eq!(got, slot);
            assert!(matches!(outcome, Outcome::Answer(Some(_), f) if f == fresh));
            tokio::time::sleep(idle + UNCHECKED).await;
            assert!(events.try_recv().is_err());
            assert!(!cmds.is_closed());
        }
        let from = Instant::now();
        assert!(matches!(next(&mut events).await, Event::Closed { .. }));
        assert_eq!(Instant::now() - from + UNCHECKED, idle * 2);
        task.await.expect("link");
        server.await.expect("server");
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_dot_server_ends_the_link_at_the_requests_deadline() {
        let (ours, theirs) = tokio::io::duplex(1 << 12);
        let (cmds, rx) = mpsc::unbounded_channel();
        let (events, mut got) = mpsc::channel(16);
        let task = tokio::spawn(async move {
            let mut run = Run::new(1, rx, events, Duration::from_secs(60));
            run.dot(Box::new(ours)).await;
            run.end().await;
        });
        tokio::time::sleep(Duration::from_millis(1)).await;
        let from = Instant::now();
        let wait = Duration::from_secs(5);
        cmds.send(Cmd::Req(req(1, "silent.example", wait)))
            .expect("send");
        let (slot, outcome) = done(next(&mut got).await);
        assert_eq!(slot, 1);
        assert!(matches!(outcome, Outcome::Failed));
        assert_eq!(Instant::now() - from, wait);
        assert!(cmds.is_closed(), "reported while intake was open");
        assert!(matches!(next(&mut got).await, Event::Closed { .. }));
        task.await.expect("link");
        drop(theirs);
    }

    /// Never finishes a shutdown, so a graceful close waits its whole limit.
    struct Stuck(DuplexStream);

    impl AsyncRead for Stuck {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Stuck {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    /// Takes the preface and fails every write after it.
    struct Broken(DuplexStream, bool);

    impl AsyncRead for Broken {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if std::mem::replace(&mut this.1, true) {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            Pin::new(&mut this.0).poll_write(cx, buf)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_h2_link_broken_at_its_first_write_fails_the_address_at_once() {
        let (ours, _theirs) = tokio::io::duplex(1 << 16);
        let (_cmds, rx) = mpsc::unbounded_channel();
        let (events, mut got) = mpsc::channel(16);
        let mut run = Run::new(1, rx, events, Duration::from_secs(60));
        run.waiting.push_back(req(1, "x.example", REQUEST_TIMEOUT));
        let from = Instant::now();
        run.http(Box::new(Broken(ours, false)), true, URI).await;
        let (_, outcome) = done(next(&mut got).await);
        assert!(matches!(outcome, Outcome::Failed));
        assert_eq!(from.elapsed(), Duration::ZERO);
    }

    async fn intake_closed_while_closing(
        cmds: &mpsc::UnboundedSender<Cmd>,
        events: &mut mpsc::Receiver<ServiceEvent>,
    ) {
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(cmds.is_closed(), "intake still open while closing");
        let late = Cmd::Req(req(9, "late.example", REQUEST_TIMEOUT));
        assert!(cmds.send(late).is_err());
        let from = Instant::now();
        assert!(matches!(next(events).await, Event::Closed { .. }));
        assert!(Instant::now() - from >= CLOSE_LIMIT / 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_h2_link_stops_intake_before_it_closes() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(theirs).await.expect("server");
            while conn.accept().await.is_some() {}
            std::future::pending::<()>().await;
        });
        let idle = Duration::from_secs(30);
        let (cmds, mut events, task) = start(Stuck(ours), true, idle);
        tokio::time::sleep(Duration::from_millis(89_999)).await;
        assert!(!cmds.is_closed());
        tokio::time::sleep(Duration::from_millis(1)).await;
        intake_closed_while_closing(&cmds, &mut events).await;
        task.await.expect("link");
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_http1_link_stops_intake_before_it_closes() {
        let (ours, _theirs) = tokio::io::duplex(1 << 16);
        let (cmds, mut events, task) = start(Stuck(ours), false, Duration::from_secs(60));
        cmds.send(Cmd::Close).expect("close");
        intake_closed_while_closing(&cmds, &mut events).await;
        task.await.expect("link");
    }
}
