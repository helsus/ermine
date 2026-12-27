//! The connection pool: endpoints, their links and queues, and `er-doh`.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ermine_core::rt;
use rustls::pki_types::ServerName;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::link::{self, Cmd};
use super::{
    Done, Event, Outcome, REQUEST_TIMEOUT, Req, ServiceEvent, TLS, Tag, dial, known_addrs, request,
};
use crate::config::{Https, Transport};
use crate::msg;

const MAX_ENDPOINTS: usize = 16;

const CONNS: usize = 2;

/// To an exit node, which takes one request at a time per connection.
const PROXY_CONNS: usize = 8;

/// Times a request returns unsent from closing connections before it fails the address.
const REQUEUE_MAX: u8 = 3;

/// An idle HTTP/1.1 or `DoT` connection closes after this. An HTTP/2 one gets a PING after one and
/// two such periods, so the next query finds it open, and closes after three.
const IDLE: Duration = Duration::from_secs(30);

const LOOKUP_TTL: Duration = Duration::from_secs(600);

const LOOKUP_RETRY: Duration = Duration::from_secs(10);

const LOOKUP_LIMIT: Duration = Duration::from_secs(30);

const DOH_STACK: usize = 256 * 1024;

const DOH_LINGER: Duration = Duration::from_secs(60);

struct Link {
    id: u64,
    to: SocketAddr,
    cmds: mpsc::UnboundedSender<Cmd>,
    // Takes requests side by side; None until the handshake.
    multiplex: Option<bool>,
    inflight: Vec<Tag>,
}

impl Link {
    fn takes(&self, multiplex: bool) -> bool {
        !self.cmds.is_closed()
            && match self.multiplex {
                Some(true) => true,
                Some(false) => self.inflight.is_empty(),
                None => multiplex,
            }
    }

    fn send(&mut self, req: Req) -> Result<(), Req> {
        let tag = req.tag;
        match self.cmds.send(Cmd::Req(req)) {
            Ok(()) => {
                self.inflight.push(tag);
                Ok(())
            }
            Err(mpsc::error::SendError(Cmd::Req(req))) => Err(req),
            Err(_) => Ok(()),
        }
    }
}

struct Tasks {
    links: JoinSet<()>,
    lookups: JoinSet<()>,
    events: mpsc::Sender<ServiceEvent>,
    next: u64,
    idle: Duration,
    // Links whose task may still run, by id, with the task once spawned. An id leaves
    // on `Closed` or when its task ends; ids are never reused.
    live: Vec<(u64, Option<tokio::task::Id>)>,
    generation: u64,
    quiet: Option<Instant>,
    // Dropped after `links`: the thread outlives its tasks.
    doh: Doh,
}

/// `er-doh`: connections run there so a TLS handshake never holds up the resolver. Started by the
/// first connection, stopped when none is left; er-svc never waits on either.
enum Doh {
    Off,
    Starting {
        thread: rt::Background,
        queued: Vec<link::Args>,
    },
    On {
        thread: rt::Background,
        spawner: rt::Spawner,
    },
}

impl Doh {
    fn thread(self) -> Option<rt::Background> {
        match self {
            Self::Off => None,
            Self::Starting { thread, .. } | Self::On { thread, .. } => Some(thread),
        }
    }
}

impl Tasks {
    fn open(
        &mut self,
        h: &Arc<Https>,
        to: SocketAddr,
        others: VecDeque<SocketAddr>,
    ) -> io::Result<Link> {
        let tls = if h.transport == Transport::Http {
            None
        } else {
            let [https, dot] = TLS.get().ok_or_else(|| io::Error::other("no TLS config"))?;
            let config = if h.transport == Transport::Tls {
                dot
            } else {
                https
            };
            let name = ServerName::try_from(h.host.to_string()).map_err(io::Error::other)?;
            Some((config.clone(), name))
        };
        let stream = dial(h, to)?;
        if matches!(self.doh, Doh::Off) {
            self.start()?;
        }
        let (cmds, rx) = mpsc::unbounded_channel();
        let id = self.next;
        self.next += 1;
        let args = link::Args {
            id,
            https: Arc::clone(h),
            tls,
            stream,
            to,
            others,
            cmds: rx,
            events: self.events.clone(),
            idle: self.idle,
        };
        let task = match &mut self.doh {
            Doh::On { spawner, .. } => {
                Some(spawner.spawn_into(&mut self.links, link::run(args)).id())
            }
            Doh::Starting { queued, .. } => {
                queued.push(args);
                None
            }
            Doh::Off => return Err(io::ErrorKind::NotConnected.into()),
        };
        self.live.push((id, task));
        Ok(Link {
            id,
            to,
            cmds,
            multiplex: None,
            inflight: Vec::new(),
        })
    }

    fn start(&mut self) -> io::Result<()> {
        self.generation += 1;
        let generation = self.generation;
        let (events, failed) = (self.events.clone(), self.events.clone());
        let thread = rt::spawn_background(
            "er-doh",
            DOH_STACK,
            move |stop| async move {
                let spawner = rt::Spawner::current();
                let ready = ServiceEvent::Doh(Event::Runtime {
                    generation,
                    spawner,
                });
                tokio::select! {
                    biased;
                    () = stop.stopped() => return,
                    _ = events.send(ready) => {}
                }
                drop(events);
                stop.stopped().await;
            },
            // Best effort: a full channel loses it, and the waiting links with it.
            move |_| {
                let ready = Event::Runtime {
                    generation,
                    spawner: None,
                };
                let _ = failed.try_send(ServiceEvent::Doh(ready));
            },
        )?;
        self.doh = Doh::Starting {
            thread,
            queued: Vec::new(),
        };
        Ok(())
    }

    /// `er-doh` runs: the waiting links start. None: it failed, and these links are gone.
    fn started(&mut self, generation: u64, spawner: Option<rt::Spawner>) -> Vec<u64> {
        if generation != self.generation || !matches!(self.doh, Doh::Starting { .. }) {
            return Vec::new();
        }
        let Doh::Starting { thread, queued } = std::mem::replace(&mut self.doh, Doh::Off) else {
            return Vec::new();
        };
        let Some(spawner) = spawner else {
            return queued.iter().map(|a| a.id).collect();
        };
        for args in queued {
            let id = args.id;
            let task = spawner.spawn_into(&mut self.links, link::run(args)).id();
            if let Some(live) = self.live.iter_mut().find(|l| l.0 == id) {
                live.1 = Some(task);
            }
        }
        self.doh = Doh::On { thread, spawner };
        Vec::new()
    }

    fn reap(&mut self) -> Vec<u64> {
        let mut lost = Vec::new();
        while let Some(joined) = self.links.try_join_next_with_id() {
            let (task, died) = match joined {
                Ok((task, ())) => (task, false),
                Err(e) => (e.id(), true),
            };
            if let Some(at) = self.live.iter().position(|l| l.1 == Some(task)) {
                let (link, _) = self.live.swap_remove(at);
                if died {
                    lost.push(link);
                }
            }
        }
        lost
    }

    fn lookup(&mut self, https: Arc<Https>) {
        let events = self.events.clone();
        self.lookups.spawn(async move {
            let (host, port) = (https.host.to_string(), https.port);
            let deadline = Instant::now() + LOOKUP_LIMIT;
            let mut found = ermine_core::resolve::lookup_for(&host, port, https.mark, deadline)
                .await
                .unwrap_or_default();
            found.truncate(8);
            let event = Event::Resolved { https, found };
            let _ = events.send(ServiceEvent::Doh(event)).await;
        });
    }
}

struct Endpoint {
    https: Arc<Https>,
    addrs: Vec<SocketAddr>,
    expires: Option<Instant>,
    lookup: bool,
    retry_at: Option<Instant>,
    next_addr: usize,
    links: Vec<Link>,
    queue: VecDeque<Req>,
    wanted: bool,
    // `DoT`, HTTP/2 last time, or not known yet: one connection takes every request.
    multiplex: bool,
}

impl Endpoint {
    fn new(https: Arc<Https>) -> Self {
        let addrs: Vec<SocketAddr> = known_addrs(&https)
            .into_iter()
            .map(|ip| SocketAddr::new(ip, https.port))
            .collect();
        let multiplex = https.transport != Transport::Http;
        let expires = addrs.is_empty().then_some(Instant::now());
        Self {
            https,
            addrs,
            expires,
            lookup: false,
            retry_at: None,
            next_addr: 0,
            links: Vec::new(),
            queue: VecDeque::new(),
            wanted: true,
            multiplex,
        }
    }

    fn resolve(&mut self, now: Instant, tasks: &mut Tasks) {
        let due = self.expires.is_some_and(|t| now >= t);
        if due && !self.lookup && self.retry_at.is_none_or(|t| now >= t) {
            self.retry_at = None;
            self.lookup = true;
            self.expires = Some(now + LOOKUP_RETRY);
            tasks.lookup(Arc::clone(&self.https));
        }
    }

    fn resolved(&mut self, found: Vec<SocketAddr>, now: Instant) {
        self.lookup = false;
        if found.is_empty() {
            if self.addrs.is_empty() {
                self.retry_at = Some(now + LOOKUP_RETRY);
            }
            self.expires = Some(now + LOOKUP_RETRY);
        } else {
            self.addrs = found;
            self.next_addr = 0;
            self.retry_at = None;
            self.expires = Some(now + LOOKUP_TTL);
        }
    }

    fn dispatch(&mut self, now: Instant, done: &mut Vec<Done>, tasks: &mut Tasks) {
        // Requeued requests are not in the order of their deadlines.
        self.queue.retain(|req| {
            let live = now < req.deadline;
            if !live {
                done.push((req.tag, None));
            }
            live
        });
        while let Some(req) = self.queue.pop_front() {
            let multiplex = self.multiplex;
            if let Some(l) = self.links.iter_mut().find(|l| l.takes(multiplex)) {
                if let Err(req) = l.send(req) {
                    self.queue.push_front(req);
                    return;
                }
                continue;
            }
            let open = self.links.iter().filter(|l| !l.cmds.is_closed()).count();
            let limit = match self.https.transport {
                Transport::Http => PROXY_CONNS,
                _ if multiplex => 1,
                _ => CONNS,
            };
            if open >= limit || self.addrs.is_empty() {
                if self.addrs.is_empty() && self.retry_at.is_some() {
                    done.push((req.tag, None));
                    continue;
                }
                self.queue.push_front(req);
                return;
            }
            let at = self.next_addr % self.addrs.len();
            let to = self.addrs[at];
            let others = self.addrs[at + 1..].iter().chain(&self.addrs[..at]);
            let others = others.copied().collect();
            match tasks.open(&self.https, to, others) {
                Ok(mut link) => {
                    if let Err(req) = link.send(req) {
                        done.push((req.tag, None));
                    }
                    self.links.push(link);
                }
                Err(e) => {
                    tracing::warn!("dns: {}: connect to {to} failed: {e}", self.https.url());
                    self.failed(to, req, now, done);
                }
            }
        }
    }

    // `to` failed for `req`: move past it unless another failure already did, and try the
    // next address while any is untried.
    fn failed(&mut self, to: SocketAddr, mut req: Req, now: Instant, done: &mut Vec<Done>) {
        self.skip(to);
        req.tried += 1;
        if req.tried < self.addrs.len() && now < req.deadline {
            self.queue.push_front(req);
        } else {
            done.push((req.tag, None));
        }
    }

    fn skip(&mut self, to: SocketAddr) {
        if !self.addrs.is_empty() && self.addrs[self.next_addr % self.addrs.len()] == to {
            self.next_addr += 1;
        }
    }

    fn retire(self) {
        for l in self.links {
            let _ = l.cmds.send(Cmd::Close);
        }
    }

    fn busy(&self) -> bool {
        self.lookup
            || !self.queue.is_empty()
            || self
                .links
                .iter()
                .any(|l| l.multiplex.is_none() || !l.inflight.is_empty())
    }
}

pub struct Pool {
    endpoints: Vec<Endpoint>,
    done: Vec<Done>,
    tasks: Tasks,
    timeout: Duration,
}

impl Pool {
    pub(crate) fn new(events: mpsc::Sender<ServiceEvent>) -> Self {
        Self {
            endpoints: Vec::new(),
            done: Vec::new(),
            tasks: Tasks {
                links: JoinSet::new(),
                lookups: JoinSet::new(),
                events,
                next: 0,
                idle: IDLE,
                live: Vec::new(),
                generation: 0,
                quiet: None,
                doh: Doh::Off,
            },
            timeout: REQUEST_TIMEOUT,
        }
    }

    fn index(&mut self, h: &Arc<Https>) -> Option<usize> {
        if let Some(i) = self.endpoints.iter().position(|e| e.https == *h) {
            return Some(i);
        }
        if self.endpoints.len() >= MAX_ENDPOINTS {
            let i = self.endpoints.iter().position(|e| !e.busy())?;
            self.endpoints.remove(i).retire();
        }
        self.endpoints.push(Endpoint::new(Arc::clone(h)));
        Some(self.endpoints.len() - 1)
    }

    pub(crate) fn warm(&mut self, wanted: Vec<Arc<Https>>, now: Instant) {
        for e in &mut self.endpoints {
            e.wanted = wanted.contains(&e.https);
        }
        self.retire_unwanted();
        for h in wanted {
            if let Some(i) = self.index(&h) {
                self.endpoints[i].resolve(now, &mut self.tasks);
            }
        }
    }

    pub(crate) fn submit(&mut self, tag: Tag, to: &Arc<Https>, query: &[u8], now: Instant) -> bool {
        if to.transport != Transport::Http && TLS.get().is_none() {
            return false;
        }
        let Some(i) = self.index(to) else {
            return false;
        };
        let e = &mut self.endpoints[i];
        e.resolve(now, &mut self.tasks);
        if e.addrs.is_empty() {
            // Our own lookup of this host can come back to us: never wait on ourselves.
            let own =
                msg::parse_query(query).is_some_and(|q| Some(q.name) == msg::Name::parse(&to.host));
            if own || e.retry_at.is_some() || !e.lookup {
                return false;
            }
        }
        e.queue.push_back(Req {
            tag,
            wire: request(to, query),
            asked: query.len(),
            deadline: now + self.timeout,
            retried: false,
            tried: 0,
            requeued: 0,
        });
        e.dispatch(now, &mut self.done, &mut self.tasks);
        true
    }

    pub fn cancel(&mut self, slot: usize) {
        self.done.retain(|d| d.0.0 != slot);
        for e in &mut self.endpoints {
            e.queue.retain(|r| r.tag.0 != slot);
            for l in &mut e.links {
                let before = l.inflight.len();
                l.inflight.retain(|t| t.0 != slot);
                if l.inflight.len() != before {
                    let _ = l.cmds.send(Cmd::Cancel(slot));
                }
            }
        }
    }

    pub(crate) fn event(&mut self, event: Event, now: Instant) {
        match event {
            Event::Runtime {
                generation,
                spawner,
            } => {
                for link in self.tasks.started(generation, spawner) {
                    self.gone(link, now);
                }
            }
            Event::Closed { link } => self.gone(link, now),
            event => self.take(event, now),
        }
        self.reap(now);
    }

    fn gone(&mut self, link: u64, now: Instant) {
        self.tasks.live.retain(|l| l.0 != link);
        self.take(Event::Closed { link }, now);
    }

    fn reap(&mut self, now: Instant) {
        for link in self.tasks.reap() {
            self.gone(link, now);
        }
        let tasks = &mut self.tasks;
        if !tasks.live.is_empty() || matches!(tasks.doh, Doh::Off) {
            tasks.quiet = None;
            return;
        }
        let since = *tasks.quiet.get_or_insert(now);
        if self.endpoints.is_empty() || now >= since + DOH_LINGER {
            tasks.doh = Doh::Off;
            tasks.quiet = None;
        }
    }

    fn take(&mut self, event: Event, now: Instant) {
        let (done, tasks) = (&mut self.done, &mut self.tasks);
        if let Event::Resolved { https, found } = event {
            if let Some(e) = self
                .endpoints
                .iter_mut()
                .find(|e| e.lookup && e.https == https)
            {
                e.resolved(found, now);
                e.dispatch(now, done, tasks);
            }
            return;
        }
        let link = match &event {
            Event::Ready { link, .. }
            | Event::Moved { link, .. }
            | Event::Done { link, .. }
            | Event::Closed { link } => *link,
            Event::Runtime { .. } | Event::Resolved { .. } => return,
        };
        let Some((e, i)) = self.endpoints.iter_mut().find_map(|e| {
            let i = e.links.iter().position(|l| l.id == link)?;
            Some((e, i))
        }) else {
            return;
        };
        match event {
            Event::Ready { multiplex, .. } => {
                e.links[i].multiplex = Some(multiplex);
                e.multiplex = multiplex;
            }
            Event::Moved { to, .. } => {
                e.links[i].to = to;
                if let Some(at) = e.addrs.iter().position(|a| *a == to) {
                    e.next_addr = at;
                }
            }
            Event::Done { req, outcome, .. } => {
                let l = &mut e.links[i];
                let Some(at) = l.inflight.iter().position(|t| *t == req.tag) else {
                    return;
                };
                l.inflight.swap_remove(at);
                let to = l.to;
                match outcome {
                    Outcome::Answer(answer, fresh) => {
                        if answer.is_none() && fresh {
                            e.skip(to);
                        }
                        done.push((req.tag, answer));
                    }
                    Outcome::Retry => e.queue.push_front(Req {
                        retried: true,
                        ..req
                    }),
                    Outcome::Requeue if req.requeued < REQUEUE_MAX => {
                        e.queue.push_front(Req {
                            requeued: req.requeued + 1,
                            ..req
                        });
                    }
                    Outcome::Failed | Outcome::Requeue => e.failed(to, req, now, done),
                }
            }
            Event::Closed { .. } => {
                let l = e.links.swap_remove(i);
                // Its requests may all be cancelled, so none reported the dead address.
                if l.multiplex.is_none() {
                    e.skip(l.to);
                }
                for tag in l.inflight {
                    done.push((tag, None));
                }
            }
            Event::Resolved { .. } | Event::Runtime { .. } => {}
        }
        e.dispatch(now, done, tasks);
    }

    pub(crate) fn advance(&mut self, now: Instant) -> Vec<Done> {
        while self.tasks.lookups.try_join_next().is_some() {}
        for e in &mut self.endpoints {
            e.resolve(now, &mut self.tasks);
            e.dispatch(now, &mut self.done, &mut self.tasks);
        }
        self.retire_unwanted();
        self.reap(now);
        std::mem::take(&mut self.done)
    }

    fn retire_unwanted(&mut self) {
        for e in self.endpoints.extract_if(.., |e| !e.wanted && !e.busy()) {
            e.retire();
        }
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let queued = self.endpoints.iter().flat_map(|e| e.queue.iter());
        let linger = self.tasks.quiet.map(|since| since + DOH_LINGER);
        let first = queued.map(|r| r.deadline).chain(linger).min();
        if self.done.is_empty() {
            first
        } else {
            Some(Instant::now())
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        self.endpoints.clear();
        self.done.clear();
        self.tasks.links.shutdown().await;
        self.tasks.lookups.shutdown().await;
        self.tasks.live.clear();
        // Waits without blocking: links that have not started end with their thread.
        if let Some(thread) = std::mem::replace(&mut self.tasks.doh, Doh::Off).thread() {
            thread.exited().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use super::super::answers;
    use super::super::test_util::{
        echo, ep, h, h2_server, serve_one, server, server_config, test_tls,
    };
    use crate::bootstrap::v4;

    struct Harness {
        pool: Pool,
        events: mpsc::Receiver<ServiceEvent>,
        drained: Vec<tokio::net::TcpStream>,
    }

    impl Harness {
        fn new() -> Self {
            let (tx, events) = mpsc::channel(64);
            let mut pool = Pool::new(tx);
            // Links time requests out on the real clock: a TLS handshake under a
            // loaded emulator can take longer than REQUEST_TIMEOUT.
            pool.timeout = Duration::from_secs(60);
            Self {
                pool,
                events,
                drained: Vec::new(),
            }
        }

        fn submit(&mut self, tag: Tag, to: &Arc<Https>, query: &[u8]) -> bool {
            self.pool.submit(tag, to, query, Instant::now())
        }

        fn take(&mut self, event: ServiceEvent, now: Instant) {
            match event {
                ServiceEvent::Doh(event) => self.pool.event(event, now),
                ServiceEvent::Drain(stream) => {
                    let stream = tokio::net::TcpStream::from_std(stream).expect("register");
                    self.drained.push(stream);
                }
                _ => {}
            }
        }

        // The pool's clock stays at the start: a slow emulated run must not hit
        // REQUEST_TIMEOUT.
        async fn drive(&mut self, want: usize) -> Vec<Done> {
            let t0 = Instant::now();
            let mut got = Vec::new();
            let work = async {
                loop {
                    got.extend(self.pool.advance(t0));
                    if got.len() >= want {
                        return;
                    }
                    let event = self.events.recv().await.expect("events");
                    self.take(event, t0);
                }
            };
            tokio::time::timeout(Duration::from_secs(10), work)
                .await
                .expect("timed out");
            got
        }

        async fn settle(&mut self, wait: Duration) {
            let end = tokio::time::Instant::now() + wait;
            while let Ok(Some(event)) = tokio::time::timeout_at(end, self.events.recv()).await {
                self.take(event, Instant::now());
            }
            assert_eq!(self.pool.advance(Instant::now()), []);
        }

        async fn drained(&mut self) -> tokio::net::TcpStream {
            let end = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(stream) = self.drained.pop() {
                    return stream;
                }
                let event = tokio::time::timeout_at(end, self.events.recv())
                    .await
                    .expect("no drain")
                    .expect("events");
                self.take(event, Instant::now());
            }
        }
    }

    fn dot_message(s: &mut impl Read) -> Option<Vec<u8>> {
        let mut len = [0; 2];
        s.read_exact(&mut len).ok()?;
        let mut query = vec![0; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut query).ok()?;
        Some(query)
    }

    // Takes one batch of queries per connection and answers it last query first.
    fn dot_server(batches: &'static [usize]) -> (Arc<Https>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let worker = std::thread::spawn(move || {
            for &batch in batches {
                let (tcp, _) = listener.accept().expect("accept");
                let tls = rustls::ServerConnection::new(server_config()).expect("TLS");
                let mut s = rustls::StreamOwned::new(tls, tcp);
                let queries: Vec<_> = (0..batch)
                    .map(|_| dot_message(&mut s).expect("query"))
                    .collect();
                let mut out = Vec::new();
                for query in queries.iter().rev() {
                    let answer = echo(query);
                    out.extend_from_slice(&u16::try_from(answer.len()).expect("len").to_be_bytes());
                    out.extend_from_slice(&answer);
                }
                // A record boundary inside a message.
                for part in out.chunks(37) {
                    s.write_all(part).expect("write");
                    s.flush().expect("flush");
                }
                s.conn.send_close_notify();
                let _ = s.flush();
            }
        });
        let url = format!("tls://doh.test:{port}");
        let to = Https::parse(&url, vec![[127, 0, 0, 1].into()]).expect("url");
        (Arc::new(to), worker)
    }

    #[tokio::test]
    async fn dot_answers_match_in_any_order_and_a_closed_connection_is_replaced() {
        test_tls();
        let (to, worker) = dot_server(&[2, 1]);
        let mut h = Harness::new();
        let ask = |name| msg::build_query(1, name, msg::A, false);
        for (i, name) in ["a.example", "b.example"].into_iter().enumerate() {
            assert!(h.submit((i, 0, 1), &to, &ask(name)));
        }
        let mut done = h.drive(2).await;
        done.sort_by_key(|d| d.0);
        for ((tag, answer), name) in done.iter().zip(["a.example", "b.example"]) {
            let answer = answer.as_ref().expect("answer");
            assert!(msg::same_question(&ask(name), answer), "{tag:?}");
        }
        assert!(h.submit((2, 0, 1), &to, &ask("c.example")));
        let done = h.drive(1).await;
        assert!(done[0].1.is_some());
        worker.join().expect("server");
        assert_eq!(h.pool.tasks.next, 2, "connections");
    }

    #[tokio::test]
    async fn a_burst_to_one_server_is_queued() {
        test_tls();
        let mut h = Harness::new();
        let to = ep("192.0.2.1", 443, &[]);
        for slot in 0..crate::forward::SLOTS {
            assert!(h.submit((slot, 0, 1), &to, &[0; 17]), "{slot}");
        }
    }

    #[tokio::test]
    async fn an_expired_request_behind_a_younger_one_is_reported() {
        let mut h = Harness::new();
        let to = ep("192.0.2.1", 443, &[]);
        let now = Instant::now();
        let mut e = Endpoint::new(Arc::clone(&to));
        e.addrs.clear();
        for (slot, secs) in [(0, 60), (1, 1)] {
            e.queue.push_back(Req {
                tag: (slot, 0, 1),
                wire: Vec::new(),
                asked: 0,
                deadline: now + Duration::from_secs(secs),
                retried: false,
                tried: 0,
                requeued: 0,
            });
        }
        h.pool.endpoints.push(e);
        let late = now + Duration::from_secs(2);
        assert_eq!(h.pool.advance(late), [((1, 0, 1), None)]);
        assert!(h.pool.next_deadline().is_none_or(|t| t > late));
    }

    #[tokio::test]
    async fn retired_connections_send_fin_and_drain_through_peer_fin() {
        use tokio::io::AsyncReadExt;
        test_tls();
        for plain in [true, false] {
            for reason in 0..4 {
                let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
                let addr = listener.local_addr().expect("addr");
                let worker = std::thread::spawn(move || {
                    let (tcp, _) = listener.accept().expect("accept");
                    tcp.set_read_timeout(Some(Duration::from_secs(10)))
                        .expect("timeout");
                    if plain {
                        let mut tcp = tcp;
                        serve_one(&mut tcp).expect("answer");
                        (tcp, None)
                    } else {
                        let tls = rustls::ServerConnection::new(server_config()).expect("TLS");
                        let mut stream = rustls::StreamOwned::new(tls, tcp);
                        serve_one(&mut stream).expect("answer");
                        (stream.sock, Some(stream.conn))
                    }
                });
                let mut to = (*ep("doh.test", addr.port(), &[addr.ip()])).clone();
                if plain {
                    to.transport = Transport::Http;
                }
                let to = Arc::new(to);
                let mut h = Harness::new();
                if reason == 0 {
                    h.pool.tasks.idle = Duration::from_millis(50);
                }
                let q = msg::build_query(1, "x.example", msg::A, false);
                assert!(h.submit((0, 0, 1), &to, &q));
                let done = h.drive(1).await;
                assert!(done[0].1.is_some());
                let (mut peer, mut tls) = worker.join().expect("server");
                let now = Instant::now();
                match reason {
                    0 => {}
                    1 => h.pool.warm(Vec::new(), now),
                    2 => {
                        while h.pool.endpoints.len() < MAX_ENDPOINTS {
                            h.pool.endpoints.push(Endpoint::new(Arc::clone(&to)));
                        }
                        let mut other = (*to).clone();
                        other.path = "/other".into();
                        assert!(h.pool.index(&Arc::new(other)).is_some());
                    }
                    _ => {
                        let mut other = (*to).clone();
                        other.mark = 1;
                        h.pool.warm(vec![Arc::new(other)], now);
                    }
                }
                let mut drained = h.drained().await;
                if let Some(tls) = &mut tls {
                    let mut stream = rustls::Stream::new(tls, &mut peer);
                    assert_eq!(stream.read(&mut [0; 1]).expect("close_notify"), 0);
                    assert!(
                        tls.process_new_packets()
                            .expect("packets")
                            .peer_has_closed()
                    );
                }
                assert_eq!(peer.read(&mut [0; 1]).expect("FIN"), 0);
                peer.write_all(b"trailing bytes").expect("late write");
                if let Some(tls) = &mut tls {
                    tls.send_close_notify();
                    while tls.wants_write() {
                        tls.write_tls(&mut peer).expect("server close_notify");
                    }
                }
                peer.shutdown(std::net::Shutdown::Write).expect("peer FIN");
                let mut rest = Vec::new();
                tokio::time::timeout(Duration::from_secs(10), drained.read_to_end(&mut rest))
                    .await
                    .expect("EOF")
                    .expect("drained");
                assert!(rest.starts_with(b"trailing bytes"));
                assert!(peer.take_error().expect("socket error").is_none());
            }
        }
    }

    #[tokio::test]
    async fn a_silent_dot_server_fails_the_request_at_its_deadline() {
        test_tls();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let worker = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let tls = rustls::ServerConnection::new(server_config()).expect("TLS");
            let mut s = rustls::StreamOwned::new(tls, tcp);
            assert!(dot_message(&mut s).is_some());
            // Until the client gives the connection up.
            assert!(dot_message(&mut s).is_none());
        });
        let url = format!("tls://doh.test:{port}");
        let to = Https::parse(&url, vec![[127, 0, 0, 1].into()]).expect("url");
        let mut h = Harness::new();
        h.pool.timeout = Duration::from_secs(1);
        let q = msg::build_query(1, "x.example", msg::A, false);
        assert!(h.submit((0, 0, 1), &Arc::new(to), &q));
        assert_eq!(h.drive(1).await, [((0, 0, 1), None)]);
        worker.join().expect("server");
    }

    #[test]
    fn configured_idle_endpoints_yield_to_other_exit_scopes() {
        let wanted: Vec<_> = (0..18)
            .map(|n| {
                let url = format!("https://192.0.2.{}/dns-query", 53 + n % 2);
                let mut https = Https::parse(&url, vec![]).expect("url");
                https.mark = n / 2;
                Arc::new(https)
            })
            .collect();
        let mut h = Harness::new();
        h.pool.warm(wanted.clone(), Instant::now());
        assert_eq!(h.pool.endpoints.len(), MAX_ENDPOINTS);
        for https in &wanted {
            assert!(h.pool.index(https).is_some(), "mark {} starved", https.mark);
            assert_eq!(h.pool.endpoints.len(), MAX_ENDPOINTS);
        }
        let query = msg::build_query(1, "x.example", msg::A, false);
        for e in &mut h.pool.endpoints {
            e.queue.push_back(Req {
                tag: (0, 0, 1),
                wire: request(&e.https, &query),
                asked: query.len(),
                deadline: Instant::now() + REQUEST_TIMEOUT,
                retried: false,
                tried: 0,
                requeued: 0,
            });
        }
        let mut other = (*wanted[0]).clone();
        other.mark = 100;
        assert!(
            h.pool.index(&Arc::new(other)).is_none(),
            "active work stays"
        );
    }

    #[test]
    fn only_an_answer_to_its_own_question_counts() {
        let q = msg::build_query(0, "www.example.com", msg::A, false);
        let req = Req {
            tag: (1, 0, 0),
            wire: request(&h("https://doh.test/dns-query"), &q),
            asked: q.len(),
            deadline: Instant::now(),
            retried: false,
            tried: 0,
            requeued: 0,
        };
        let mut a = q.clone();
        a[2] |= 0x80;
        assert!(answers(&req, &a));
        assert!(!answers(&req, &q));
        let mut other = msg::build_query(0, "www.example.org", msg::A, false);
        other[2] |= 0x80;
        assert!(!answers(&req, &other));
        let mut h = Harness::new();
        h.pool.done.push((req.tag, Some(a)));
        h.pool.cancel(1);
        assert_eq!(h.pool.advance(Instant::now()), []);
    }

    #[tokio::test]
    async fn http2_multiplexes_one_connection_and_survives_a_refused_stream() {
        test_tls();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(h2_server(listener, true));
        let to = ep("doh.test", addr.port(), &[addr.ip()]);
        let mut h = Harness::new();
        let query = msg::build_query(0x4242, "www.example.com", msg::A, false);
        for id in 0..3 {
            assert!(h.submit((usize::from(id), 0, id), &to, &query));
        }
        let mut done = h.drive(3).await;
        done.sort_by_key(|d| d.0);
        let answered: Vec<bool> = done.iter().map(|d| d.1.is_some()).collect();
        assert_eq!(answered.iter().filter(|a| **a).count(), 2, "{answered:?}");
        assert!(h.submit((3, 0, 3), &to, &query));
        let done = h.drive(1).await;
        let a = done[0].1.as_ref().expect("answer on the same connection");
        assert_eq!(&a[a.len() - 4..], &[192, 0, 2, 9]);
        assert_eq!(h.pool.endpoints[0].links.len(), 1);
    }

    #[tokio::test]
    async fn exchanges_reuse_a_connection_and_survive_a_server_close() {
        test_tls();
        let (addr, server) = server(2, 2);
        let to = ep("doh.test", addr.port(), &[addr.ip()]);
        let mut h = Harness::new();
        let q = msg::build_query(0x4242, "www.example.com", msg::A, false);
        for round in 0..3u16 {
            assert!(h.submit((1, 2, round), &to, &q));
            let done = h.drive(1).await;
            assert_eq!(done[0].0, (1, 2, round));
            let a = done[0].1.as_ref().expect("answer");
            assert_eq!(
                (a[2] & 0x80, a[7], &a[a.len() - 4..]),
                (0x80, 1, &[192, 0, 2, 9][..])
            );
            // Idle between rounds, so the server's close is seen before the next request.
            h.settle(Duration::from_millis(50)).await;
        }
        h.pool.shutdown().await;
        assert_eq!(server.join().expect("server"), 2);
    }

    #[tokio::test]
    async fn a_refused_first_address_falls_over_to_the_next_in_the_same_query() {
        test_tls();
        let (addr, server) = server(1, 2);
        let to = ep(
            "doh.test",
            addr.port(),
            &["127.0.0.2".parse().expect("ip"), addr.ip()],
        );
        let mut h = Harness::new();
        let q = msg::build_query(1, "x.example", msg::A, false);
        assert!(h.submit((0, 0, 1), &to, &q));
        assert!(h.submit((0, 0, 2), &to, &q));
        let done = h.drive(2).await;
        assert!(done.iter().all(|d| d.1.is_some()), "every query answered");
        let e = &h.pool.endpoints[0];
        assert_eq!(e.addrs[e.next_addr % e.addrs.len()], addr);
        h.pool.shutdown().await;
        assert_eq!(server.join().expect("server"), 2);
    }

    // The kernel accepts for a listener that never does: the hello goes unanswered.
    #[tokio::test]
    async fn a_silent_first_address_leaves_time_for_the_next_in_the_same_query() {
        test_tls();
        let (addr, server) = server(1, 2);
        let silent = TcpListener::bind(("127.0.0.3", addr.port())).expect("bind");
        let first = silent.local_addr().expect("addr");
        let to = ep("doh.test", addr.port(), &[first.ip(), addr.ip()]);
        let mut h = Harness::new();
        let q = msg::build_query(1, "x.example", msg::A, false);
        for id in 1..3 {
            assert!(h.submit((0, 0, id), &to, &q));
            assert!(h.drive(1).await[0].1.is_some(), "{id}");
            let e = &h.pool.endpoints[0];
            assert_eq!(e.addrs[e.next_addr % e.addrs.len()], addr);
        }
        h.pool.shutdown().await;
        assert_eq!(server.join().expect("server"), 2);
        silent.set_nonblocking(true).expect("nonblocking");
        assert!(silent.accept().is_ok(), "the first query tried it");
        assert!(silent.accept().is_err(), "the second one did not");
    }

    #[tokio::test]
    async fn a_silent_last_address_is_joined_by_the_first() {
        test_tls();
        let (addr, server) = server(1, 1);
        let silent = TcpListener::bind(("127.0.0.3", addr.port())).expect("bind");
        let last = silent.local_addr().expect("addr").ip();
        let to = ep("doh.test", addr.port(), &[addr.ip(), last]);
        let mut h = Harness::new();
        let i = h.pool.index(&to).expect("endpoint");
        h.pool.endpoints[i].next_addr = 1;
        let q = msg::build_query(1, "x.example", msg::A, false);
        assert!(h.submit((0, 0, 1), &to, &q));
        assert!(h.drive(1).await[0].1.is_some());
        h.pool.shutdown().await;
        assert_eq!(server.join().expect("server"), 1);
        silent.set_nonblocking(true).expect("nonblocking");
        assert!(silent.accept().is_ok(), "the last one was tried first");
    }

    #[tokio::test]
    async fn an_address_that_never_answers_a_request_is_left_for_the_next_query() {
        test_tls();
        let (addr, server) = server(1, 1);
        let mute = tokio::net::TcpListener::bind(("127.0.0.3", addr.port()))
            .await
            .expect("bind");
        let first = mute.local_addr().expect("addr").ip();
        tokio::spawn(async move {
            let mut config = Arc::unwrap_or_clone(server_config());
            config.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let mut held = Vec::new();
            while let Ok((tcp, _)) = mute.accept().await {
                let tls = acceptor.accept(tcp).await.expect("TLS");
                let mut conn = h2::server::handshake(tls).await.expect("h2");
                while let Some(Ok(stream)) = conn.accept().await {
                    held.push(stream);
                }
            }
        });
        let to = ep("doh.test", addr.port(), &[first, addr.ip()]);
        let mut h = Harness::new();
        let q = msg::build_query(1, "x.example", msg::A, false);
        for (id, wait) in [(1, 1), (2, 5)] {
            h.pool.timeout = Duration::from_secs(wait);
            assert!(h.submit((0, 0, id), &to, &q));
            let done = loop {
                if let Some(done) = h.pool.advance(Instant::now()).pop() {
                    break done;
                }
                let event = h.events.recv().await.expect("events");
                h.take(event, Instant::now());
            };
            assert_eq!((done.0.2, done.1.is_some()), (id, id == 2));
        }
        h.pool.shutdown().await;
        assert_eq!(server.join().expect("server"), 1);
    }

    #[tokio::test]
    async fn a_slow_server_keeps_its_connection() {
        test_tls();
        let slow = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = slow.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut config = Arc::unwrap_or_clone(server_config());
            config.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let (tcp, _) = slow.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_millis(2500)).await;
            let tls = acceptor.accept(tcp).await.expect("TLS");
            let mut conn = h2::server::handshake(tls).await.expect("h2");
            while let Some(Ok((request, mut respond))) = conn.accept().await {
                tokio::spawn(async move {
                    let query = request.into_body().data().await.expect("body");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let answer = echo(&query.expect("query"));
                    let response = http::Response::new(());
                    let mut send = respond.send_response(response, false).expect("headers");
                    let _ = send.send_data(answer.into(), true);
                });
            }
        });
        let to = ep("doh.test", addr.port(), &[addr.ip()]);
        let mut h = Harness::new();
        let q = msg::build_query(1, "x.example", msg::A, false);
        // The handshake leaves the first query too little time.
        for (id, wait) in [(1, 4), (2, 10)] {
            h.pool.timeout = Duration::from_secs(wait);
            assert!(h.submit((0, 0, id), &to, &q));
            let done = loop {
                if let Some(done) = h.pool.advance(Instant::now()).pop() {
                    break done;
                }
                let event = h.events.recv().await.expect("events");
                h.take(event, Instant::now());
            };
            assert_eq!((done.0.2, done.1.is_some()), (id, id == 2));
        }
        h.pool.shutdown().await;
    }

    #[tokio::test]
    async fn unreachable_and_unverified_endpoints_fail_without_blocking() {
        test_tls();
        // A connected socket's own port refuses, and no other test can bind it meanwhile.
        let peer = TcpListener::bind("127.0.0.1:0").expect("bind");
        let held = std::net::TcpStream::connect(peer.local_addr().expect("addr")).expect("held");
        let port = held.local_addr().expect("addr").port();
        let mut h = Harness::new();
        let q = msg::build_query(1, "x.example", msg::A, false);
        let refused = ep("doh.test", port, &["127.0.0.1".parse().expect("ip")]);
        assert!(h.submit((0, 0, 7), &refused, &q));
        let done = h.drive(1).await;
        assert_eq!((done[0].0.2, done[0].1.is_none()), (7, true));
        let (addr, _server) = server(1, 1);
        let wrong = ep("other.test", addr.port(), &[addr.ip()]);
        assert!(h.submit((0, 0, 8), &wrong, &q));
        let done = h.drive(1).await;
        assert_eq!((done[0].0.2, done[0].1.is_none()), (8, true));
        let own = ep("x.example", 443, &[]);
        let mut e = Endpoint::new(Arc::clone(&own));
        e.lookup = true;
        e.expires = None;
        h.pool.endpoints.push(e);
        assert!(!h.submit((0, 0, 9), &own, &q));
    }

    #[tokio::test]
    async fn live_links_end_on_their_own_closed_or_a_dead_task() {
        let (events, _rx) = mpsc::channel(4);
        let mut pool = Pool::new(events);
        let to = ep("doh.test", 443, &[v4(192, 0, 2, 1)]);
        let addr = SocketAddr::new(v4(192, 0, 2, 1), 443);
        let mut e = Endpoint::new(to);
        for id in [5, 6] {
            let (cmds, _) = mpsc::unbounded_channel();
            e.links.push(Link {
                id,
                to: addr,
                cmds,
                multiplex: Some(true),
                inflight: vec![(0, 0, u16::try_from(id).expect("id"))],
            });
        }
        pool.endpoints.push(e);
        let dead = pool.tasks.links.spawn(async {
            panic!("link task died");
        });
        pool.tasks.live = vec![(5, None), (6, Some(dead.id()))];
        let now = Instant::now();
        pool.event(Event::Closed { link: 3 }, now);
        assert_eq!(pool.tasks.live.len(), 2);
        let mut done = Vec::new();
        while pool.tasks.live.len() == 2 {
            tokio::task::yield_now().await;
            done.extend(pool.advance(now));
        }
        assert_eq!(pool.tasks.live, [(5, None)]);
        assert_eq!(done, [((0, 0, 6), None)]);
        pool.event(Event::Closed { link: 5 }, now);
        assert_eq!(pool.tasks.live, []);
        assert_eq!(pool.advance(now), [((0, 0, 5), None)]);
    }

    // Plain DNS wins each race, so every request to a silent address is cancelled.
    #[test]
    fn a_connection_that_never_opened_moves_to_the_next_address() {
        let (events, _rx) = mpsc::channel(4);
        let mut pool = Pool::new(events);
        let mut e = Endpoint::new(ep("doh.test", 443, &[v4(192, 0, 2, 1), v4(192, 0, 2, 2)]));
        let addrs = e.addrs.clone();
        for (id, to, multiplex) in [(1, addrs[0], None), (2, addrs[1], Some(true))] {
            let (cmds, _) = mpsc::unbounded_channel();
            e.links.push(Link {
                id,
                to,
                cmds,
                multiplex,
                inflight: Vec::new(),
            });
        }
        pool.endpoints.push(e);
        for link in [1, 2] {
            pool.event(Event::Closed { link }, Instant::now());
            let e = &pool.endpoints[0];
            assert_eq!(e.addrs[e.next_addr % addrs.len()], addrs[1], "{link}");
        }
    }

    #[test]
    fn requests_sent_back_unsent_are_bounded() {
        let (events, _rx) = mpsc::channel(4);
        let mut pool = Pool::new(events);
        let to = ep("doh.test", 443, &[v4(192, 0, 2, 1)]);
        let addr = SocketAddr::new(v4(192, 0, 2, 1), 443);
        let mut e = Endpoint::new(Arc::clone(&to));
        let (cmds, mut taken) = mpsc::unbounded_channel();
        e.links.push(Link {
            id: 7,
            to: addr,
            cmds,
            multiplex: Some(true),
            inflight: Vec::new(),
        });
        let now = Instant::now();
        let query = msg::build_query(1, "x.example", msg::A, false);
        e.queue.push_back(Req {
            tag: (0, 0, 1),
            wire: request(&to, &query),
            asked: query.len(),
            deadline: now + REQUEST_TIMEOUT,
            retried: false,
            tried: 0,
            requeued: 0,
        });
        pool.endpoints.push(e);
        assert_eq!(pool.advance(now), []);
        let mut rounds = 0;
        let done = loop {
            let Ok(Cmd::Req(req)) = taken.try_recv() else {
                panic!("not sent to the link");
            };
            rounds += 1;
            pool.event(
                Event::Done {
                    link: 7,
                    req,
                    outcome: Outcome::Requeue,
                },
                now,
            );
            let done = pool.advance(now);
            if !done.is_empty() {
                break done;
            }
        };
        assert_eq!(rounds, usize::from(REQUEUE_MAX) + 1);
        assert_eq!(done, [((0, 0, 1), None)]);
    }

    #[tokio::test]
    async fn plain_peerapi_reuses_one_connection_for_two_queries() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            for _ in 0..2 {
                assert!(serve_one(&mut stream).is_some());
            }
        });
        let mut to = h(&format!("https://{addr}/dns-query"));
        to.transport = Transport::Http;
        to.bootstrap = vec![addr.ip()];
        let to = Arc::new(to);
        let mut h = Harness::new();
        assert!(matches!(h.pool.tasks.doh, Doh::Off));
        for id in [1, 2] {
            let q = msg::build_query(id, "peer.example", msg::A, false);
            assert!(h.submit((0, 0, id), &to, &q));
            let starting = matches!(h.pool.tasks.doh, Doh::Starting { .. });
            assert_eq!(starting, id == 1);
            let done = h.drive(1).await;
            assert!(matches!(h.pool.tasks.doh, Doh::On { .. }));
            assert_eq!(done[0].0.2, id);
            assert!(done[0].1.is_some());
        }
        h.pool.warm(Vec::new(), Instant::now());
        let end = tokio::time::Instant::now() + Duration::from_secs(5);
        while !matches!(h.pool.tasks.doh, Doh::Off) {
            let event = tokio::time::timeout_at(end, h.events.recv()).await;
            h.take(event.expect("closed").expect("events"), Instant::now());
        }
        assert!(h.pool.endpoints.is_empty());
        h.pool.shutdown().await;
        server.join().expect("server");
    }

    #[tokio::test]
    async fn doh_thread_stops_a_while_after_the_last_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .expect("timeout");
            assert!(serve_one(&mut stream).is_some());
            let _ = stream.read(&mut [0; 64]);
        });
        let mut to = h(&format!("https://{addr}/dns-query"));
        to.transport = Transport::Http;
        to.bootstrap = vec![addr.ip()];
        let to = Arc::new(to);
        let mut h = Harness::new();
        h.pool.tasks.idle = Duration::from_millis(200);
        h.pool.warm(vec![Arc::clone(&to)], Instant::now());
        let q = msg::build_query(1, "peer.example", msg::A, false);
        assert!(h.submit((0, 0, 1), &to, &q));
        assert!(h.drive(1).await[0].1.is_some());
        let end = tokio::time::Instant::now() + Duration::from_secs(20);
        while !h.pool.tasks.live.is_empty() {
            let event = tokio::time::timeout_at(end, h.events.recv()).await;
            h.take(event.expect("closed").expect("events"), Instant::now());
        }
        let now = Instant::now();
        assert_eq!(h.pool.advance(now), []);
        assert!(matches!(h.pool.tasks.doh, Doh::On { .. }));
        let stop = h.pool.next_deadline().expect("linger deadline");
        assert!(stop > now && stop <= now + DOH_LINGER);
        assert_eq!(h.pool.advance(stop), []);
        assert!(matches!(h.pool.tasks.doh, Doh::Off));
        assert_eq!(h.pool.next_deadline(), None);
        assert_eq!(h.pool.endpoints.len(), 1);
        h.pool.shutdown().await;
        server.join().expect("server");
    }

    #[tokio::test]
    async fn two_slow_answers_from_an_exit_do_not_hold_up_the_rest() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let to = Arc::new(Https::proxy(listener.local_addr().expect("addr")));
        std::thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok((mut stream, _)) = listener.accept() {
                if held.len() < 2 {
                    held.push(stream);
                } else {
                    std::thread::spawn(move || while serve_one(&mut stream).is_some() {});
                }
            }
        });
        let mut h = Harness::new();
        h.pool.timeout = Duration::from_secs(10);
        for id in 1..=30 {
            let q = msg::build_query(id, "example.com", msg::A, false);
            assert!(h.pool.submit((id.into(), 0, id), &to, &q, Instant::now()));
        }
        let (mut answered, mut failed) = (0, 0);
        while answered < 28 && failed == 0 {
            for (_, answer) in h.pool.advance(Instant::now()) {
                *(if answer.is_some() {
                    &mut answered
                } else {
                    &mut failed
                }) += 1;
            }
            if let Ok(Some(event)) =
                tokio::time::timeout(Duration::from_millis(50), h.events.recv()).await
            {
                h.take(event, Instant::now());
            }
        }
        assert_eq!((answered, failed), (28, 0));
        h.pool.shutdown().await;
    }
}
