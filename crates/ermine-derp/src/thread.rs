//! `er-derp` thread: TLS over `TcpStream`, rings and eventfds.
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use super::secure::{Config as TlsConfig, Secure};
use super::{CTL_SLOTS, RX_SLOTS, TX_SLOTS, frame, handle::Shared};
use ermine_control::dial::Gate;
use ermine_control::shared::DerpNode;
use ermine_control::{DerpMap, Identity};
use ermine_core::health::{self, Warnable};
use ermine_core::http1;
use ermine_core::poll::{PollFd, PollFlags, Timespec, poll};
use ermine_core::selection::{UnderlayId, underlay_id};
use ermine_crypto::keys::{Export, ExportableKey, NodePrivateKey, NodePublicKey};
use ermine_io::relay_queue::{Consumer, Producer};

const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
// For a lookup that only adds to an address from the map.
const EXTRA_LOOKUP: Duration = Duration::from_secs(2);
const PING_AFTER: Duration = Duration::from_secs(45);
// Floor of a ping interval learned from a path that drops idle connections.
const MIN_PING_AFTER: Duration = Duration::from_secs(5);
const DEAD_AFTER: Duration = Duration::from_secs(120);
const PROBE_AFTER: Duration = Duration::from_secs(5);
// A connection with a ping unanswered this long is dead.
const PONG_WAIT: Duration = Duration::from_secs(10);
const IDLE_CLOSE: Duration = Duration::from_secs(60);
const FAILURE_MEMORY: Duration = Duration::from_secs(300);
const FAILS_BEFORE_FALLBACK: u32 = 3;
const FIRST_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const NO_ROUTE_RETRY: Duration = Duration::from_secs(30);
const MAX_PENDING: usize = 256 * 1024;
const BUF_KEEP: usize = 4096;
const MAX_ROUTES: usize = 4096;
const STABLE: Duration = Duration::from_secs(60);
// fill() rounds per receive() before yielding to other connections.
const FILL_ROUNDS: usize = 4;
const MAX_CONNS: usize = 16;
const HEALTH_MAX: usize = 256;
const HEALTH_LOG_EVERY: Duration = Duration::from_secs(10);
// After this long with output pending and no byte written, the server has stopped reading. Outlasts
// a WAN blackout.
const WRITE_STALL: Duration = Duration::from_secs(20);
const HELD_PACKETS: usize = 32;
const HELD_BYTES: usize = 64 * 1024;
const HELD_AGE: Duration = Duration::from_secs(5);
const RESTART_DELAY_MAX: Duration = Duration::from_secs(10);
const RESTART_GRACE_MAX: Duration = Duration::from_secs(60);
// The server closed a stable connection: a restart without the frame, which stock derper doesn't
// send. Redials for this long don't count toward a fallback.
const CLOSE_GRACE: Duration = Duration::from_secs(30);
const GRACE_BACKOFF: Duration = Duration::from_secs(5);
// A full RX ring pauses reading this long; then packets that do not fit are dropped.
// Tests wait longer: threads stall under QEMU and on loaded CI machines.
const RX_STALL: Duration = Duration::from_millis(if cfg!(test) { 5000 } else { 200 });
const IDLE_LEARN_AGE: Duration = Duration::from_secs(600);
const RING_IDLE: Duration = Duration::from_secs(30);

/// The thread's ends of the rings and what it shares with the engine.
pub(super) struct Worker {
    pub rx: Producer<RX_SLOTS>,
    pub tx: Consumer<TX_SLOTS>,
    pub ctl: Consumer<CTL_SLOTS>,
    pub shared: Arc<Shared>,
}

impl std::ops::Deref for Worker {
    type Target = Shared;
    fn deref(&self) -> &Shared {
        &self.shared
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.live.0.home.store(0, Ordering::Relaxed);
        self.live.publish([]);
        self.held.store(0, Ordering::Relaxed);
        self.stopped.store(true, Ordering::Release);
    }
}

pub(super) use ermine_core::small::invalid;
// `sent` leading bytes of `out` are already written and do not count as pending.
fn queue(out: &mut Vec<u8>, sent: usize, kind: u8, parts: &[&[u8]]) -> bool {
    let len = parts
        .iter()
        .try_fold(0usize, |len, part| len.checked_add(part.len()));
    let pending = out.len().saturating_sub(sent);
    if len.is_none_or(|len| {
        len > frame::MAX_FRAME
            || pending.saturating_add(frame::HEADER).saturating_add(len) > MAX_PENDING
    }) {
        return false;
    }
    frame::push(out, kind, parts);
    true
}

#[allow(clippy::struct_excessive_bools)] // independent per-connection flags
struct Conn {
    region: u16,
    id: u64,
    tcp: TcpStream,
    secure: Secure,
    rbuf: Vec<u8>,
    // Dispatched prefix of rbuf. Nonzero only while stalled.
    rpos: usize,
    wbuf: Vec<u8>,
    wpos: usize,
    blocked_since: Option<Instant>,
    last_rx: Instant,
    last_used: Instant,
    // When a buffer last held more than `BUF_KEEP`.
    bulk: Instant,
    since: Instant,
    pinged: Option<Instant>,
    unanswered: Option<Instant>,
    home: bool,
    node: Box<str>,
    note: Option<u8>,
    // The TLS layer may hold plaintext: read again without socket readiness.
    more: bool,
    health: Health,
    restarting: Option<(Duration, Duration)>,
    stalled: bool,
    rx_blocked: Option<Instant>,
}

#[derive(Default)]
struct Health {
    text: String,
    shown: String,
    logged: Option<Instant>,
    deferred: bool,
}

impl Health {
    fn update(&mut self, text: &str, now: Instant) -> Option<tracing::Level> {
        let text = &text[..text.floor_char_boundary(HEALTH_MAX)];
        if self.text == text {
            return None;
        }
        self.text.clear();
        self.text.push_str(text);
        self.flush(now)
    }
    fn flush(&mut self, now: Instant) -> Option<tracing::Level> {
        if self.text == self.shown {
            self.deferred = false;
            return None;
        }
        if self
            .logged
            .is_some_and(|t| now.saturating_duration_since(t) < HEALTH_LOG_EVERY)
        {
            self.deferred = true;
            return None;
        }
        self.deferred = false;
        self.shown.clone_from(&self.text);
        self.logged = Some(now);
        Some(if self.text.is_empty() {
            tracing::Level::INFO
        } else {
            tracing::Level::WARN
        })
    }
    fn due(&self) -> Option<Instant> {
        self.logged
            .filter(|_| self.deferred)
            .map(|t| t + HEALTH_LOG_EVERY)
    }
}

fn log_health(region: u16, health: &Health, level: Option<tracing::Level>) {
    match level {
        Some(tracing::Level::WARN) => tracing::warn!(region, "DERP health: {}", health.text),
        Some(_) => tracing::info!(region, "DERP healthy again"),
        None => (),
    }
}

impl Conn {
    fn new(region: u16, tcp: TcpStream, secure: Secure, rbuf: Vec<u8>) -> Self {
        let now = Instant::now();
        Self {
            region,
            id: 0,
            tcp,
            secure,
            rbuf,
            rpos: 0,
            wbuf: Vec::new(),
            wpos: 0,
            blocked_since: None,
            last_rx: now,
            last_used: now,
            bulk: now,
            since: now,
            pinged: None,
            unanswered: None,
            home: false,
            node: "".into(),
            note: None,
            more: false,
            health: Health::default(),
            restarting: None,
            stalled: false,
            rx_blocked: None,
        }
    }

    fn queue(&mut self, kind: u8, parts: &[&[u8]]) -> bool {
        queue(&mut self.wbuf, self.wpos, kind, parts)
    }
    fn note(&mut self, preferred: Option<u8>) {
        if preferred.is_some() {
            self.note = preferred;
        }
        if let Some(v) = self.note
            && self.queue(frame::NOTE_PREFERRED, &[&[v]])
        {
            self.note = None;
        }
    }
    fn drop_mode(&self, now: Instant) -> bool {
        self.rx_blocked
            .is_some_and(|t| now.saturating_duration_since(t) >= RX_STALL)
    }
    fn wants_write(&self) -> bool {
        self.wpos < self.wbuf.len() || self.secure.wants_write()
    }
    fn release_buffers(&mut self) {
        for buf in [&mut self.rbuf, &mut self.wbuf] {
            if buf.is_empty() && buf.capacity() > BUF_KEEP {
                *buf = Vec::new();
            }
        }
    }
    fn flush(&mut self) -> io::Result<bool> {
        let (n, progress) = self.secure.flush(&mut self.tcp, &self.wbuf[self.wpos..])?;
        self.wpos += n;
        let rest = self.wbuf.len() - self.wpos;
        if rest == 0 {
            self.wbuf.clear();
            self.wpos = 0;
        } else if self.wpos >= rest {
            // Moves at most as many bytes as were sent since the last compaction.
            drop(self.wbuf.drain(..self.wpos));
            self.wpos = 0;
        }
        Ok(progress)
    }
    fn fill(&mut self) -> io::Result<bool> {
        self.secure
            .fill(&mut self.tcp, &mut self.rbuf, &mut self.more)
    }
}

// The connection each peer was last heard on (magicsock derpRoute). Two generations, so a flood of
// sources ages out.
#[derive(Default)]
struct Routes {
    cur: HashMap<NodePublicKey, (u16, u64)>,
    prev: HashMap<NodePublicKey, (u16, u64)>,
}
impl Routes {
    #[inline]
    fn note(&mut self, peer: &NodePublicKey, region: u16, conn: u64) {
        if let Some(route) = self.cur.get_mut(peer) {
            *route = (region, conn);
        } else {
            self.prev.remove(peer);
            self.insert(*peer, (region, conn));
        }
    }
    fn insert(&mut self, peer: NodePublicKey, route: (u16, u64)) {
        if self.cur.len() >= MAX_ROUTES / 2 {
            std::mem::swap(&mut self.cur, &mut self.prev);
            self.cur.clear();
        }
        self.cur.insert(peer, route);
    }
    fn gone(&mut self, peer: &NodePublicKey, conn: u64) {
        for map in [&mut self.cur, &mut self.prev] {
            if map.get(peer).is_some_and(|r| r.1 == conn) {
                map.remove(peer);
            }
        }
    }
    fn prune(&mut self, conns: &[Conn]) {
        for map in [&mut self.cur, &mut self.prev] {
            map.retain(|_, r| conns.iter().any(|c| c.id == r.1 && c.region == r.0));
        }
    }
    fn via<'c>(&mut self, peer: &NodePublicKey, conns: &'c mut [Conn]) -> Option<&'c mut Conn> {
        let (region, id) = if let Some(route) = self.cur.get(peer) {
            *route
        } else {
            let route = self.prev.remove(peer)?;
            self.insert(*peer, route);
            route
        };
        conns.iter_mut().find(|c| c.id == id && c.region == region)
    }
    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.cur.is_empty() && self.prev.is_empty()
    }
}

struct Dial {
    failures: u32,
    backoff: ermine_core::backoff::Backoff,
    failed_at: Option<Instant>,
    next: Option<Instant>,
    // The dial in flight; its result counts only while this is the same gate.
    gate: Option<Arc<Gate>>,
    // Since when no node had an address of a routable family (e.g. IPv6-only underlay).
    no_route: Option<Instant>,
    grace_until: Option<Instant>,
    awaiting: bool,
    held: Vec<u8>,
    held_count: usize,
    held_at: Option<Instant>,
    idle_closed: bool,
}

// Non-home regions connect on demand and close idle: only the first connection, or one
// after a loss or failed dial, is logged at info; the home always is.
fn routine(idle_closed: bool, home: bool) -> bool {
    idle_closed && !home
}

fn log_connected(conn: &Conn, routine: bool) {
    let addr = conn.tcp.peer_addr().ok();
    let (region, node) = (conn.region, &*conn.node);
    if routine {
        tracing::debug!(region, node, addr = ?addr, "DERP connected again after idling");
    } else if let Some(addr) = addr {
        tracing::info!(region, node, %addr, "DERP connected");
    } else {
        tracing::info!(region, node, "DERP connected");
    }
}

#[derive(Debug)]
struct NoRoute;
impl std::fmt::Display for NoRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no DERP node address of a family this host can route")
    }
}
impl std::error::Error for NoRoute {}

fn no_route(e: &io::Error) -> bool {
    matches!(e.get_ref(), Some(inner) if inner.is::<NoRoute>())
}

fn routable(addr: SocketAddr) -> bool {
    use ermine_core::underlay::{Family, source_for};
    ermine_core::settings::underlay_allows(addr.is_ipv6())
        && source_for(
            if addr.is_ipv4() {
                Family::V4
            } else {
                Family::Dual
            },
            addr,
        )
        .is_some()
}

impl Default for Dial {
    fn default() -> Self {
        Self {
            failures: 0,
            backoff: ermine_core::backoff::Backoff::new(FIRST_BACKOFF, MAX_BACKOFF),
            failed_at: None,
            next: None,
            gate: None,
            no_route: None,
            grace_until: None,
            awaiting: false,
            held: Vec::new(),
            held_count: 0,
            held_at: None,
            idle_closed: false,
        }
    }
}

impl Dial {
    // False inside a restart grace, where a failure is not counted.
    fn fail(&mut self, now: Instant) -> bool {
        let step = self.backoff.step();
        if self.grace_until.is_some_and(|t| now < t) {
            self.next = Some(now + step.min(GRACE_BACKOFF));
            return false;
        }
        self.failures = self.failures.saturating_add(1);
        self.failed_at = Some(now);
        self.next = Some(now + step);
        true
    }
    fn expire(&mut self, now: Instant) -> bool {
        if !self.awaiting || self.grace_until.is_some_and(|t| now < t) {
            return false;
        }
        self.awaiting = false;
        self.failures = self.failures.max(FAILS_BEFORE_FALLBACK);
        self.failed_at = Some(now);
        true
    }
    fn can_hold(&self, now: Instant) -> bool {
        self.gate.is_some() || self.next.is_none_or(|t| now >= t)
    }
    fn hold(
        &mut self,
        peer: &NodePublicKey,
        bytes: &[u8],
        now: Instant,
        drops: &AtomicUsize,
    ) -> bool {
        // A stale batch would take this packet with it when dropped.
        if self
            .held_at
            .is_some_and(|t| now.saturating_duration_since(t) >= HELD_AGE)
        {
            self.discard(drops);
        }
        let len = frame::HEADER + 32 + bytes.len();
        if self.held_count >= HELD_PACKETS
            || self.held.len() + len > HELD_BYTES
            || !queue(
                &mut self.held,
                0,
                frame::SEND_PACKET,
                &[peer.bytes(), bytes],
            )
        {
            return false;
        }
        self.held_count += 1;
        self.held_at.get_or_insert(now);
        true
    }
    fn release(&mut self, now: Instant, drops: &AtomicUsize) -> (Vec<u8>, usize) {
        let fresh = self
            .held_at
            .is_some_and(|t| now.saturating_duration_since(t) <= HELD_AGE);
        let held = std::mem::take(&mut self.held);
        if fresh {
            self.held_at = None;
            (held, std::mem::take(&mut self.held_count))
        } else {
            self.discard(drops);
            (Vec::new(), 0)
        }
    }
    fn discard(&mut self, drops: &AtomicUsize) {
        if self.held_count > 0 {
            drops.fetch_add(self.held_count, Ordering::Relaxed);
        }
        self.held = Vec::new();
        self.held_count = 0;
        self.held_at = None;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Loss {
    Closed,
    Silent,
}

// A loss before STABLE counts as a failed dial. A restarting server gets a grace window; a stable
// home that closes is redialed at once, a silent one is not.
fn lost(dials: &mut BTreeMap<u16, Dial>, c: &Conn, now: Instant, loss: Loss) {
    let early = now.saturating_duration_since(c.since) < STABLE;
    let Some((delay, grace)) = c.restarting else {
        if early {
            dials.entry(c.region).or_default().fail(now);
        } else if loss == Loss::Closed && c.home {
            let dial = dials.entry(c.region).or_default();
            dial.grace_until = Some(now + CLOSE_GRACE);
            dial.awaiting = true;
            dial.backoff.reset();
            dial.next = None;
        }
        return;
    };
    let delay = delay.clamp(FIRST_BACKOFF, RESTART_DELAY_MAX);
    let dial = dials.entry(c.region).or_default();
    if !early
        || dial
            .grace_until
            .is_none_or(|t| now >= t + RESTART_GRACE_MAX)
    {
        // The grace outlasts the whole first redial. A shorter one would fail the home untried.
        let redial = delay + DIAL_TIMEOUT + IO_TIMEOUT + Duration::from_secs(1);
        dial.grace_until = Some(now + grace.min(RESTART_GRACE_MAX).max(redial));
        dial.next = Some(now + delay);
        if c.home {
            dial.awaiting = true;
            dial.backoff.reset();
        }
        return;
    }
    dial.fail(now);
    dial.next = Some(dial.next.map_or(now + delay, |t| t.max(now + delay)));
}

// Two connections in a row lost while idle crossed a middlebox with a short timeout: ping within
// it. After `IDLE_LEARN_AGE` it was the server.
fn learn_idle(ping_after: &mut Duration, last: &mut Duration, c: &Conn, now: Instant) {
    if c.restarting.is_some() || now.saturating_duration_since(c.since) > IDLE_LEARN_AGE {
        return;
    }
    let idle = now.saturating_duration_since(c.last_rx.max(c.last_used));
    let want = idle.max(std::mem::replace(last, idle)) * 2 / 3;
    if want >= MIN_PING_AFTER && want < *ping_after {
        tracing::info!(
            region = c.region,
            "DERP connection lost after {}s idle; pinging every {}s",
            idle.as_secs(),
            want.as_secs()
        );
        *ping_after = want;
    }
}

struct State<'a> {
    shared: &'a Worker,
    identity: &'a Arc<Identity>,
    tls: TlsConfig,
    map: Arc<DerpMap>,
    preferred: u16,
    home: u16,
    conns: Vec<Conn>,
    dials: BTreeMap<u16, Dial>,
    done: mpsc::Sender<DialResult>,
    results: mpsc::Receiver<DialResult>,
    inflight: usize,
    routes: Routes,
    next_id: u64,
    underlay: UnderlayId,
    clock: usize,
    // The last netcheck round reached some region; else dial failures do not count.
    online: bool,
    ping_after: Duration,
    idle_loss: Duration,
    rx_seen: (usize, Instant),
}

type DialResult = (u16, Arc<Gate>, io::Result<Conn>);

impl Drop for State<'_> {
    fn drop(&mut self) {
        self.cancel_dials(|_| true);
    }
}

pub(super) fn run(
    shared: &Worker,
    commands: &mpsc::Receiver<()>,
    identity: &Arc<Identity>,
    tls: &ermine_control::DerpTls,
) -> io::Result<()> {
    let mut st = State::new(shared, identity, TlsConfig::new(tls));
    let hook = shared.wake.hook();
    ermine_core::selection::on_change(&hook);
    ermine_core::backoff::watch_clock(&hook);
    loop {
        let now = Instant::now();
        if !st.commands(commands) {
            return Ok(());
        }
        st.follow_underlay();
        while let Ok((region, gate, result)) = st.results.try_recv() {
            st.dialed(region, &gate, result, now);
        }
        let before = st.conns.len();
        st.maintain(now);
        st.transmit(now);
        st.flush(now);
        st.closed(before);
        st.publish_home();
        let timeout = st.next_deadline(now).map(ermine_core::poll::until);
        st.poll_once(timeout)?;
    }
}

fn receive(shared: &Worker, c: &mut Conn, now: Instant, routes: &mut Routes) -> bool {
    for _ in 0..FILL_ROUNDS {
        if !receive_once(shared, c, now, routes) {
            return false;
        }
        if !c.more || c.stalled {
            break;
        }
    }
    true
}

// Delivers one packet: Some(true) sent, Some(false) dropped, None when the
// ring is full and a space wake is armed.
fn deliver(
    shared: &Worker,
    region: u16,
    src: &NodePublicKey,
    bytes: &[u8],
    drop_mode: bool,
) -> Option<bool> {
    // Larger than a ring slot: no wait makes it fit.
    if bytes.len() > ermine_io::dataplane::SLOT {
        shared.rx_drop.fetch_add(1, Ordering::Relaxed);
        return Some(false);
    }
    loop {
        // One wake per burst: `receive_once` flushes after its last frame.
        if shared.rx.push_tagged_batched(region, src, bytes) {
            return Some(true);
        }
        if drop_mode {
            shared.rx_drop.fetch_add(1, Ordering::Relaxed);
            return Some(false);
        }
        // False: at least half the ring is free now, so the retry fits.
        if shared.rx.wait_space() {
            return None;
        }
    }
}

// Reads unless stalled, then dispatches buffered frames.
fn receive_once(shared: &Worker, c: &mut Conn, now: Instant, routes: &mut Routes) -> bool {
    let mut alive = true;
    if !c.stalled {
        let before = c.rbuf.len();
        alive = match c.fill() {
            Ok(true) => true,
            Ok(false) => {
                tracing::warn!(region = c.region, "DERP closed by server");
                false
            }
            Err(e) => {
                tracing::warn!(region = c.region, "DERP read failed: {e}");
                return false;
            }
        };
        if c.rbuf.len() > before {
            c.last_rx = now;
            c.pinged = None;
            c.unanswered = None;
        }
        if c.rbuf.len() > BUF_KEEP {
            c.bulk = now;
        }
    }
    // A closing connection delivers what fits now instead of waiting.
    let mut drop_mode = !alive || c.drop_mode(now);
    c.stalled = false;
    let mut used = std::mem::take(&mut c.rpos);
    let key = |payload: &[u8]| {
        let mut src = [0; 32];
        src.copy_from_slice(&payload[..32]);
        Export::<NodePublicKey>::from_bytes(src).import()
    };
    while let Some((kind, payload, n)) = frame::parse(&c.rbuf[used..]) {
        match kind {
            frame::RECV_PACKET if payload.len() >= 32 => {
                let src = key(payload);
                routes.note(&src, c.region, c.id);
                match deliver(shared, c.region, &src, &payload[32..], drop_mode) {
                    Some(true) => c.rx_blocked = None,
                    Some(false) => (),
                    None => {
                        // Not consumed: resumes on the space wake.
                        c.stalled = true;
                        c.rx_blocked.get_or_insert(now);
                        break;
                    }
                }
            }
            frame::PEER_GONE if payload.len() >= 32 => {
                routes.gone(&key(payload), c.id);
            }
            frame::PING if payload.len() >= 8 => {
                let mut data = [0; 8];
                data.copy_from_slice(&payload[..8]);
                let _ = c.queue(frame::PONG, &[&data]);
            }
            frame::HEALTH => {
                let level = c.health.update(&String::from_utf8_lossy(payload), now);
                log_health(c.region, &c.health, level);
            }
            frame::RESTARTING if payload.len() >= 8 => {
                let ms = |at: usize| {
                    let b = &payload[at..at + 4];
                    Duration::from_millis(u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
                };
                c.restarting = Some((ms(0), ms(4)));
                tracing::info!(region = c.region, "DERP server restarting");
                alive = false;
                // Closing: frames after it must not stall.
                drop_mode = true;
            }
            _ => (),
        }
        used += n;
    }
    shared.rx.flush();
    if c.stalled {
        c.rpos = used;
        return alive;
    }
    if frame::declared_len(&c.rbuf[used..]).is_some_and(|len| len > frame::MAX_FRAME) {
        tracing::warn!(region = c.region, "DERP sent an oversize frame");
        return false;
    }
    drop(c.rbuf.drain(..used));
    alive
}

impl<'a> State<'a> {
    fn new(shared: &'a Worker, identity: &'a Arc<Identity>, tls: TlsConfig) -> Self {
        let (done, results) = mpsc::channel();
        Self {
            shared,
            identity,
            tls,
            map: Arc::default(),
            preferred: 0,
            home: 0,
            conns: Vec::new(),
            dials: BTreeMap::new(),
            done,
            results,
            inflight: 0,
            routes: Routes::default(),
            next_id: 0,
            underlay: underlay_id(),
            clock: ermine_core::backoff::clock_epoch(),
            online: true,
            ping_after: PING_AFTER,
            idle_loss: Duration::MAX / 2,
            rx_seen: (0, Instant::now()),
        }
    }
}

impl State<'_> {
    fn rearm_dials(&mut self) {
        for dial in self.dials.values_mut().filter(|d| d.gate.is_none()) {
            dial.backoff.reset();
            dial.next = None;
        }
    }
    #[cold]
    fn follow_underlay(&mut self) {
        // The clock was set: failed dials (certificate times) retry now.
        let clock = ermine_core::backoff::clock_epoch();
        if clock != self.clock {
            self.clock = clock;
            self.rearm_dials();
        }
        if self.underlay.is_current() {
            return;
        }
        self.underlay = underlay_id();
        self.restart();
    }

    #[cold]
    fn restart(&mut self) {
        if !self.conns.is_empty() {
            tracing::info!("DERP: the underlay interface changed; reconnecting");
        }
        let before = self.conns.len();
        self.conns.clear();
        self.closed(before);
        // Dials in flight are on the old interface; history (failures, no route) restarts.
        self.cancel_dials(|_| true);
        self.dials.clear();
        (self.ping_after, self.idle_loss) = (PING_AFTER, Duration::MAX / 2);
    }

    fn cancel_dials(&mut self, mut stale: impl FnMut(u16) -> bool) {
        for (&region, dial) in &mut self.dials {
            if stale(region) {
                if let Some(gate) = dial.gate.take() {
                    gate.cancel();
                }
                dial.discard(&self.shared.tx_drop);
                dial.idle_closed = false;
            }
        }
    }

    fn commands(&mut self, commands: &mpsc::Receiver<()>) -> bool {
        let mut notified = false;
        // Capacity is one. The second read detects a closed channel that was full.
        for _ in 0..2 {
            match commands.try_recv() {
                Ok(()) => notified = true,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return false,
            }
        }
        if !notified {
            return true;
        }
        let mut pending = ermine_core::small::lock(&self.shared.updates);
        if let Some(map) = pending.map.take() {
            let old = std::mem::replace(&mut self.map, Arc::clone(&map));
            let kept = |r: &u16| {
                map.regions
                    .get(r)
                    .is_some_and(|n| old.regions.get(r) == Some(n))
            };
            let before = self.conns.len();
            self.conns.retain(|c| kept(&c.region));
            self.closed(before);
            self.cancel_dials(|r| !kept(&r));
            self.dials.retain(|r, _| kept(r));
        }
        if let Some(home) = pending.home.take() {
            self.preferred = home;
        }
        if let Some(online) = pending.online.take() {
            if online && !self.online {
                self.rearm_dials();
            }
            self.online = online;
        }
        true
    }

    fn flush(&mut self, now: Instant) {
        let dials = &mut self.dials;
        let mut recheck = false;
        let before = self.conns.len();
        self.conns.retain_mut(|c| {
            if c.wbuf.len() > BUF_KEEP {
                c.bulk = now;
            }
            match c.flush() {
                Ok(progress) => {
                    if progress || !c.wants_write() {
                        c.blocked_since = None;
                        return true;
                    }
                    let since = *c.blocked_since.get_or_insert(now);
                    if now.saturating_duration_since(since) < WRITE_STALL {
                        return true;
                    }
                    // Redialed at once; not a dial failure, the relay may be fine.
                    tracing::warn!(region = c.region, "DERP write stalled");
                    recheck |= c.home;
                    false
                }
                Err(e) => {
                    tracing::warn!(region = c.region, "DERP write failed: {e}");
                    lost(dials, c, now, Loss::Closed);
                    false
                }
            }
        });
        if recheck {
            self.recheck();
        }
        if self.conns.len() < before {
            self.choose_home(now);
        }
    }

    fn recheck(&self) {
        self.shared.recheck.store(true, Ordering::Release);
        self.shared.notify.call();
    }

    fn poll_timeout(&self, timeout: Option<Timespec>) -> Option<Timespec> {
        if !self.shared.tx.is_empty()
            || !self.shared.ctl.is_empty()
            || self.conns.iter().any(|c| c.more && !c.stalled)
        {
            Some(Timespec::default())
        } else {
            timeout
        }
    }

    // Next protocol timer: ping, dead, idle, stalled, dial backoff, failure memory; None sleeps.
    fn next_deadline(&self, now: Instant) -> Option<Instant> {
        // Strict comparisons in `maintain` fire just after the bound.
        const SLACK: Duration = Duration::from_millis(1);
        let mut due: Option<Instant> = None;
        let mut at = |t: Instant| {
            if t > now {
                due = Some(due.map_or(t, |d| d.min(t)));
            }
        };
        for c in &self.conns {
            at(c.last_rx + DEAD_AFTER + SLACK);
            if let Some(t) = c.pinged {
                at(t + PONG_WAIT + SLACK);
            } else {
                at(c.last_rx + self.ping_after + SLACK);
                if let Some(t) = c.unanswered {
                    at(t + PROBE_AFTER + SLACK);
                }
            }
            if !c.home {
                at(c.last_used + IDLE_CLOSE + SLACK);
            }
            if self.dials.get(&c.region).is_some_and(|d| d.failures > 0) {
                at(c.since + STABLE);
            }
            if c.note.is_some() {
                at(now + Duration::from_secs(1));
            }
            if let Some(t) = c.health.due() {
                at(t);
            }
            if let Some(t) = c.blocked_since {
                at(t + WRITE_STALL + SLACK);
            }
            if c.stalled
                && let Some(t) = c.rx_blocked
            {
                // Checked with a later clock: a bound that passed meanwhile is still due.
                at((t + RX_STALL).max(now + SLACK));
            }
        }
        for d in self.dials.values() {
            if let Some(t) = d.next {
                at(t);
            }
            if let Some(t) = d.grace_until {
                at(t);
            }
            if d.failures >= FAILS_BEFORE_FALLBACK
                && let Some(t) = d.failed_at
            {
                at(t + FAILURE_MEMORY + SLACK);
            }
            if let Some(t) = d.no_route {
                at(t + FAILURE_MEMORY + SLACK);
            }
        }
        due
    }

    fn poll_once(&mut self, timeout: Option<Timespec>) -> io::Result<()> {
        const FIXED: usize = 4;
        let shared = self.shared;
        let mut fds: [PollFd<'_>; FIXED + MAX_CONNS] =
            std::array::from_fn(|_| PollFd::new(shared.wake.fd(), PollFlags::IN));
        fds[1] = PollFd::from_borrowed_fd(shared.tx.wake(), PollFlags::IN);
        fds[2] = PollFd::from_borrowed_fd(shared.ctl.wake(), PollFlags::IN);
        fds[3] = PollFd::from_borrowed_fd(shared.rx.space_fd(), PollFlags::IN);
        let conns = self.conns.len().min(MAX_CONNS);
        // A stalled connection is left out (or polled for OUT only): its readable
        // socket, or a HUP, would return at once on every round.
        let mut slot = [None; MAX_CONNS];
        let mut polled = FIXED;
        for (i, c) in self.conns.iter().enumerate().take(conns) {
            let flags = match (c.stalled, c.wants_write()) {
                (true, false) => continue,
                (true, true) => PollFlags::OUT,
                (false, true) => PollFlags::IN | PollFlags::OUT,
                (false, false) => PollFlags::IN,
            };
            fds[polled] = PollFd::new(&c.tcp, flags);
            slot[i] = Some(polled);
            polled += 1;
        }
        let timeout = self.poll_timeout(timeout);
        match poll(&mut fds[..polled], timeout.as_ref()) {
            Ok(_) => (),
            Err(e) if e == rustix::io::Errno::INTR => (),
            Err(e) => return Err(e.into()),
        }
        let ready = |i: usize| !fds[i].revents().is_empty();
        let (wake, tx, ctl, space) = (ready(0), ready(1), ready(2), ready(3));
        if space {
            shared.rx.drain_space();
        }
        let now = Instant::now();
        let mut readable = [false; MAX_CONNS];
        for (i, flag) in readable.iter_mut().enumerate().take(conns) {
            let c = &self.conns[i];
            *flag = if c.stalled {
                space || c.drop_mode(now)
            } else {
                slot[i].is_some_and(ready) || c.more
            };
        }
        if wake {
            shared.wake.drain();
        }
        if tx {
            shared.tx.drain_wake();
        }
        if ctl {
            shared.ctl.drain_wake();
        }
        self.receive(&readable[..conns], now);
        Ok(())
    }

    // Readable, holding plaintext, or stalled with ring space; stalled first, the room is theirs.
    fn receive(&mut self, readable: &[bool], now: Instant) {
        let before = self.conns.len();
        let (shared, dials, routes) = (self.shared, &mut self.dials, &mut self.routes);
        let (ping_after, idle_loss) = (&mut self.ping_after, &mut self.idle_loss);
        let mut done = [false; MAX_CONNS];
        let mut keep = [true; MAX_CONNS];
        for stalled in [true, false] {
            for (i, c) in self.conns.iter_mut().enumerate() {
                if !readable.get(i).copied().unwrap_or(false) || done[i] || c.stalled != stalled {
                    continue;
                }
                done[i] = true;
                if !receive(shared, c, now, routes) {
                    learn_idle(ping_after, idle_loss, c, now);
                    lost(dials, c, now, Loss::Closed);
                    keep[i] = false;
                }
            }
        }
        let mut i = 0;
        self.conns.retain(|_| {
            i += 1;
            keep.get(i - 1).copied().unwrap_or(true)
        });
        self.closed(before);
    }

    fn conn(&mut self, region: u16) -> Option<&mut Conn> {
        self.conns.iter_mut().find(|c| c.region == region)
    }

    fn eligible(&self, region: u16) -> bool {
        self.map.regions.get(&region).is_some_and(|r| {
            !r.avoid && !r.no_measure_no_home && r.nodes.iter().any(|n| !n.stun_only)
        })
    }

    fn usable(&self, region: u16, now: Instant) -> bool {
        self.eligible(region)
            && self.dials.get(&region).is_none_or(|d| {
                (d.failures < FAILS_BEFORE_FALLBACK
                    || d.failed_at
                        .is_none_or(|t| now.saturating_duration_since(t) > FAILURE_MEMORY))
                    && d.no_route
                        .is_none_or(|t| now.saturating_duration_since(t) > FAILURE_MEMORY)
            })
    }

    fn pick_home(&self, now: Instant) -> u16 {
        [self.preferred, self.home]
            .into_iter()
            .chain(self.map.regions.keys().copied())
            .find(|&r| self.usable(r, now))
            .or_else(|| self.map.regions.keys().copied().find(|&r| self.eligible(r)))
            .unwrap_or(0)
    }

    // Make before break: dials a new home while the connected one serves.
    fn choose_home(&mut self, now: Instant) {
        let want = self.pick_home(now);
        if want != self.home {
            if want == 0 || self.conn(want).is_some() || self.conn(self.home).is_none() {
                self.switch_home(want, now);
            } else {
                self.dial(want, now);
            }
        }
        if self.home != 0 && self.conn(self.home).is_none() {
            self.dial(self.home, now);
        }
    }

    fn release_idle_ring(&mut self, now: Instant) {
        let pushed = self.shared.rx.pushed();
        if pushed != self.rx_seen.0 {
            self.rx_seen = (pushed, now);
        } else if now.saturating_duration_since(self.rx_seen.1) >= RING_IDLE {
            self.shared.rx.release_idle();
        }
    }

    fn maintain(&mut self, now: Instant) {
        self.choose_home(now);
        self.release_idle_ring(now);
        let mut rng = [0u8; 8];
        let dials = &mut self.dials;
        let ping_after = self.ping_after;
        let mut recheck = false;
        let before = self.conns.len();
        self.conns.retain_mut(|c| {
            let silent = now.saturating_duration_since(c.last_rx);
            let unanswered = c
                .pinged
                .is_some_and(|t| now.saturating_duration_since(t) > PONG_WAIT);
            if silent > DEAD_AFTER || unanswered {
                tracing::warn!(region = c.region, "DERP timed out");
                lost(dials, c, now, Loss::Silent);
                recheck |= c.home;
                return false;
            }
            if now.saturating_duration_since(c.since) >= STABLE
                && let Some(dial) = dials.get_mut(&c.region)
            {
                dial.failures = 0;
                dial.backoff.reset();
            }
            if !c.home && now.saturating_duration_since(c.last_used) > IDLE_CLOSE {
                dials.entry(c.region).or_default().idle_closed = true;
                return false;
            }
            if now.saturating_duration_since(c.bulk) > IDLE_CLOSE {
                c.release_buffers();
            }
            c.note(None);
            if c.health.due().is_some_and(|t| now >= t) {
                let level = c.health.flush(now);
                log_health(c.region, &c.health, level);
            }
            let probe = silent > ping_after
                || c.unanswered
                    .is_some_and(|t| now.saturating_duration_since(t) > PROBE_AFTER);
            if probe && c.pinged.is_none() {
                let _ = ermine_crypto::random::fill(&mut rng);
                if c.queue(frame::PING, &[&rng]) {
                    c.pinged = Some(now);
                }
            }
            true
        });
        let mut expired = false;
        for (&region, dial) in &mut *dials {
            if dial.expire(now) {
                tracing::warn!(region, "DERP did not come back");
                expired = true;
                recheck |= region == self.home;
            }
        }
        if recheck {
            self.recheck();
        }
        if expired || self.conns.len() < before {
            self.choose_home(now);
            for c in &mut self.conns {
                c.note(None);
            }
        }
    }

    fn switch_home(&mut self, want: u16, now: Instant) {
        let old = std::mem::replace(&mut self.home, want);
        if let Some(c) = self.conn(old) {
            c.home = false;
            c.last_used = now;
            c.note = Some(0);
        }
        if let Some(c) = self.conn(want) {
            c.home = true;
            c.note = Some(1);
        }
    }

    // After closures: routes and the published home never name a gone connection.
    fn closed(&mut self, before: usize) {
        if self.conns.len() < before {
            self.routes.prune(&self.conns);
            self.publish_home();
        }
    }

    fn publish_home(&self) {
        let up = self.conns.iter().any(|c| c.home && c.region == self.home);
        self.shared
            .live
            .0
            .home
            .store(if up { self.home } else { 0 }, Ordering::Relaxed);
        let down = self.home != 0 && !up;
        // Checked first: this runs every round, and `set` reads the clock.
        if health::holds(Warnable::DerpHomeDown) != down {
            health::set(Warnable::DerpHomeDown, down);
        }
        self.shared
            .live
            .publish(self.conns.iter().map(|c| c.region));
        // Down but in a grace window: netcheck keeps the region.
        let held = !up
            && self
                .dials
                .get(&self.home)
                .and_then(|d| d.grace_until)
                .is_some_and(|t| Instant::now() < t);
        self.shared
            .held
            .store(if held { self.home } else { 0 }, Ordering::Relaxed);
    }

    fn transmit(&mut self, now: Instant) {
        let shared = self.shared;
        let mut wanted = [0; 64];
        let mut wanted_len = 0;
        let mut send = |tag: u16, peer: &NodePublicKey, bytes: &mut [u8]| {
            let region = if tag == 0 { self.home } else { tag };
            let conn = match self.conns.iter().position(|c| c.region == region) {
                Some(i) => self.conns.get_mut(i),
                None => self.routes.via(peer, &mut self.conns),
            };
            let sent = if let Some(c) = conn {
                c.last_used = now;
                c.unanswered.get_or_insert(now);
                c.queue(frame::SEND_PACKET, &[peer.bytes(), bytes])
            } else if region != 0 && self.map.regions.contains_key(&region) {
                // Held for the dial below; dropped there if none starts.
                if !wanted[..wanted_len].contains(&region)
                    && let Some(slot) = wanted.get_mut(wanted_len)
                {
                    *slot = region;
                    wanted_len += 1;
                }
                let dial = self.dials.entry(region).or_default();
                dial.can_hold(now) && dial.hold(peer, bytes, now, &shared.tx_drop)
            } else {
                false
            };
            if !sent {
                shared.tx_drop.fetch_add(1, Ordering::Relaxed);
            }
        };
        drain_transmit(&shared.tx, &mut send);
        drain_transmit(&shared.ctl, &mut send);
        for &region in &wanted[..wanted_len] {
            self.dial(region, now);
            if let Some(dial) = self.dials.get_mut(&region)
                && dial.gate.is_none()
            {
                dial.discard(&shared.tx_drop);
            }
        }
    }

    // The last slot is the home's: others leave it free unless the home is connected or dialed.
    fn room(&self, region: u16) -> bool {
        let home = region == self.home
            || self.conns.iter().any(|c| c.region == self.home)
            || self.dials.get(&self.home).is_some_and(|d| d.gate.is_some());
        self.conns.len() + self.inflight < MAX_CONNS - usize::from(!home)
    }

    fn dial(&mut self, region: u16, now: Instant) {
        let Some(target) = self.map.regions.get(&region) else {
            return;
        };
        if !self.room(region) {
            return;
        }
        let dial = self.dials.entry(region).or_default();
        if dial.gate.is_some() || dial.next.is_some_and(|t| now < t) {
            return;
        }
        let nodes = target.nodes.clone();
        let gate = Arc::new(Gate::default());
        dial.gate = Some(Arc::clone(&gate));
        self.inflight += 1;
        let ours = Arc::clone(&gate);
        let identity = Arc::clone(self.identity);
        let tls = self.tls.clone();
        let done = self.done.clone();
        let wake = Arc::clone(&self.shared.wake);
        let spawned = std::thread::Builder::new()
            .name("er-derp-dial".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let result = connect_until(
                    region,
                    &nodes,
                    identity.private_key(),
                    &tls,
                    (Instant::now() + DIAL_TIMEOUT + IO_TIMEOUT, routable),
                    &gate,
                );
                let _ = done.send((region, gate, result));
                wake.wake();
            });
        if let Err(e) = spawned {
            self.dialed(region, &ours, Err(e), now);
        }
    }

    fn dialed(&mut self, region: u16, gate: &Arc<Gate>, result: io::Result<Conn>, now: Instant) {
        self.inflight = self.inflight.saturating_sub(1);
        let Some(dial) = self
            .dials
            .get_mut(&region)
            .filter(|d| d.gate.as_ref().is_some_and(|g| Arc::ptr_eq(g, gate)))
        else {
            return;
        };
        dial.gate = None;
        match result {
            Ok(mut conn) => {
                dial.next = None;
                dial.no_route = None;
                dial.awaiting = false;
                let (held, held_count) = dial.release(now, &self.shared.tx_drop);
                let routine = routine(std::mem::take(&mut dial.idle_closed), region == self.home);
                log_connected(&conn, routine);
                self.next_id += 1;
                conn.id = self.next_id;
                conn.home = region == self.home;
                conn.note(conn.home.then_some(1));
                if !held.is_empty() {
                    conn.wbuf.extend_from_slice(&held);
                    conn.last_used = now;
                    conn.unanswered = Some(now);
                }
                self.conns.retain(|c| c.region != region);
                self.routes.prune(&self.conns);
                // Frames may already sit in rustls' plaintext buffer.
                if receive(self.shared, &mut conn, now, &mut self.routes) {
                    self.conns.push(conn);
                } else {
                    if held_count > 0 {
                        self.shared.tx_drop.fetch_add(held_count, Ordering::Relaxed);
                    }
                    lost(&mut self.dials, &conn, now, Loss::Closed);
                    self.routes.prune(&self.conns);
                }
            }
            Err(e) if no_route(&e) => {
                dial.idle_closed = false;
                dial.discard(&self.shared.tx_drop);
                if dial.no_route.is_none() {
                    tracing::warn!(region, "DERP skipped: {e}");
                }
                dial.no_route = Some(now);
                dial.next = Some(now + NO_ROUTE_RETRY);
            }
            Err(e) => {
                dial.idle_closed = false;
                dial.discard(&self.shared.tx_drop);
                let counted = if self.online {
                    dial.fail(now)
                } else {
                    dial.next = Some(now + dial.backoff.step());
                    false
                };
                if counted {
                    tracing::warn!(region, failures = dial.failures, "DERP connect failed: {e}");
                } else {
                    tracing::debug!(region, "DERP connect failed, retrying: {e}");
                }
            }
        }
    }
}

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "DERP dial cancelled")
}

fn connect_until(
    region: u16,
    nodes: &[DerpNode],
    private: &NodePrivateKey,
    tls: &TlsConfig,
    (deadline, routable): (Instant, fn(SocketAddr) -> bool),
    gate: &Gate,
) -> io::Result<Conn> {
    let path = ermine_core::selection::underlay_id();
    let check = || -> io::Result<()> {
        super::tls::remaining(deadline)?;
        if !gate.is_open() {
            return Err(cancelled());
        }
        if path.is_current() {
            Ok(())
        } else {
            Err(io::ErrorKind::Interrupted.into())
        }
    };
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no DERP nodes");
    let mut skipped = false;
    let mut tried = false;
    for node in nodes.iter().filter(|n| !n.stun_only) {
        check()?;
        let port = Some(node.derp_port).filter(|&p| p != 0).unwrap_or(443);
        let mut resolved = None;
        let addrs = match node_addrs(node, port, (deadline, routable), |until| {
            check()?;
            let found = ermine_control::dial::resolve_gated(&node.host, port, until, gate)?;
            let addresses = found.addresses().collect();
            resolved = Some(found);
            Ok(addresses)
        }) {
            Ok(addrs) => addrs,
            Err(e) => {
                last = e;
                continue;
            }
        };
        let mut usable: Vec<SocketAddr> = addrs
            .into_iter()
            .filter(|&addr| {
                let ok = routable(addr);
                skipped |= !ok;
                ok
            })
            .collect();
        // Family policy orders them (Happy Eyeballs if it prefers one); TLS failure moves on.
        while !usable.is_empty() {
            tried = true;
            check()?;
            let (tcp, addr) =
                match ermine_control::dial::connect_gated(&usable, DIAL_TIMEOUT, deadline, gate) {
                    Ok(dialed) => dialed,
                    Err(e) => {
                        last = e;
                        break;
                    }
                };
            usable.retain(|a| *a != addr);
            if !gate.is_open() {
                return Err(cancelled());
            }
            let _watch = gate.watch(&tcp)?;
            let attempt = resolved.as_mut().and_then(|r| r.take_attempt(addr));
            match connect_node(region, node, tcp, addr, private, tls, deadline) {
                Ok(conn) => {
                    check()?;
                    let ip = addr.ip();
                    if node.ipv4.map(IpAddr::from) != Some(ip)
                        && node.ipv6.map(IpAddr::from) != Some(ip)
                        && !node.insecure_for_tests
                        && let Some(attempt) = attempt
                    {
                        attempt.accept();
                    }
                    return Ok(conn);
                }
                Err(e) => last = e,
            }
        }
    }
    if skipped && !tried {
        return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, NoRoute));
    }
    Err(last)
}

fn drain_transmit<const N: usize>(
    ring: &Consumer<N>,
    mut send: impl FnMut(u16, &NodePublicKey, &mut [u8]),
) {
    for _ in 0..N {
        if !ring.pop_tagged(|tag, peer, bytes| send(tag, peer, bytes)) {
            break;
        }
    }
}

fn node_addrs(
    node: &DerpNode,
    port: u16,
    (deadline, routable): (Instant, fn(SocketAddr) -> bool),
    resolve: impl FnOnce(Instant) -> io::Result<Vec<SocketAddr>>,
) -> io::Result<Vec<SocketAddr>> {
    let mut addrs: Vec<SocketAddr> = node
        .ipv6
        .map(|ip| SocketAddr::new(ip.into(), port))
        .into_iter()
        .chain(node.ipv4.map(|ip| SocketAddr::new(ip.into(), port)))
        .collect();
    let dns4 = node.ipv4.is_none() && node.ipv4_dns;
    let dns6 = node.ipv6.is_none() && node.ipv6_dns;
    if dns4 || dns6 {
        let until = if addrs.iter().any(|&a| routable(a)) {
            deadline.min(Instant::now() + EXTRA_LOOKUP)
        } else {
            deadline
        };
        match resolve(until) {
            Ok(found) => addrs.extend(
                found
                    .into_iter()
                    .filter(|a| if a.is_ipv4() { dns4 } else { dns6 }),
            ),
            Err(e) if addrs.is_empty() => return Err(e),
            Err(_) => (),
        }
        ermine_core::small::sort_by_key(&mut addrs, SocketAddr::is_ipv4);
    }
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no usable DERP node address",
        ));
    }
    Ok(addrs)
}

fn connect_node(
    region: u16,
    node: &DerpNode,
    mut tcp: std::net::TcpStream,
    addr: SocketAddr,
    private: &NodePrivateKey,
    config: &TlsConfig,
    deadline: Instant,
) -> io::Result<Conn> {
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;
    let host = ermine_control::derp_server_name(&node.host, &node.cert_name, addr.ip());
    let (secure, rbuf) = config.connect(node, &host, &mut tcp, private, deadline)?;
    tcp.set_read_timeout(None)?;
    tcp.set_write_timeout(None)?;
    tcp.set_nonblocking(true)?;
    let mut conn = Conn::new(region, tcp, secure, rbuf);
    conn.node = node.name.as_str().into();
    Ok(conn)
}

fn read_frame(s: &mut impl Read, max: usize) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0; frame::HEADER];
    s.read_exact(&mut header)?;
    let len = frame::declared_len(&header).unwrap_or(usize::MAX);
    if len > max {
        return Err(invalid("DERP frame too large"));
    }
    let mut payload = vec![0; len];
    s.read_exact(&mut payload)?;
    Ok((header[0], payload))
}

pub(super) fn handshake(
    s: &mut (impl Read + Write),
    host: &str,
    private: &NodePrivateKey,
) -> io::Result<[u8; 32]> {
    write!(
        s,
        "GET /derp HTTP/1.1\r\nHost: {host}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nUser-Agent: ermine\r\n\r\n"
    )?;
    s.flush()?;
    // Byte reads keep the first DERP frame out of the HTTP parser.
    let mut head = Vec::with_capacity(256);
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 {
            return Err(invalid("DERP upgrade response too long"));
        }
        s.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let status = http1::response_head(&head, head.len())
        .ok()
        .flatten()
        .map(|head| head.status);
    if status != Some(101) {
        let line = head.split(|&b| b == b'\r').next().unwrap_or_default();
        return Err(invalid(format!(
            "DERP upgrade refused: {}",
            String::from_utf8_lossy(line)
        )));
    }
    let (kind, payload) = read_frame(s, 1024)?;
    let server = (kind == frame::SERVER_KEY)
        .then(|| frame::server_key(&payload))
        .flatten()
        .ok_or_else(|| invalid("invalid DERP server greeting"))?;
    let mut nonce = [0; 24];
    ermine_crypto::random::fill(&mut nonce).map_err(io::Error::other)?;
    let info = frame::client_info(private, &server, nonce)
        .ok_or_else(|| invalid("DERP ClientInfo seal failed"))?;
    s.write_all(&info)?;
    s.flush()?;
    let (kind, payload) = read_frame(s, frame::MAX_FRAME)?;
    if kind != frame::SERVER_INFO || frame::server_info(private, &server, &payload).is_none() {
        return Err(invalid("invalid DERP ServerInfo"));
    }
    Ok(server)
}

#[cfg(test)]
mod tests {
    use super::super::handle::Updates;
    use super::super::tls::Session;
    use super::frame::tests::{hex, private};
    use super::*;
    use rustls::ClientConfig;
    use rustls::pki_types::{CertificateDer, ServerName};

    const SERVER_INFO: &str = "040404040404040404040404040404040404040404040404311240fe8e4dcb463940b69e7fa72e9f5e7d8d056324f186e7165c1bf5";

    struct Script {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Script {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = out.len().min(7);
            self.input.read(&mut out[..n])
        }
    }
    impl Write for Script {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let n = bytes.len().min(3);
            self.output.extend_from_slice(&bytes[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn scripted(status: &str) -> Script {
        let mut input = format!(
            "HTTP/1.1 {status}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nDerp-Version: 2\r\n\r\n"
        )
        .into_bytes();
        if status.starts_with("101") {
            frame::push(
                &mut input,
                frame::SERVER_KEY,
                &[frame::MAGIC, private(2).public_key().bytes()],
            );
            frame::push(&mut input, frame::SERVER_INFO, &[&hex(SERVER_INFO)]);
            frame::push(&mut input, frame::PING, &[&[1; 8]]);
        }
        Script {
            input: std::io::Cursor::new(input),
            output: Vec::new(),
        }
    }

    pub(super) fn plain(region: u16, id: u64) -> io::Result<(Conn, std::net::TcpStream)> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let tcp = TcpStream::connect(listener.local_addr()?)?;
        let (server, _) = listener.accept()?;
        tcp.set_nonblocking(true)?;
        let mut conn = Conn::new(region, tcp, Secure::default(), Vec::new());
        conn.id = id;
        Ok((conn, server))
    }

    pub(super) struct Ends {
        pub rx: Consumer<RX_SLOTS>,
        pub tx: crate::Out,
        pub ctl: crate::Out,
    }

    pub(super) fn shared() -> io::Result<(Worker, Ends)> {
        let (h, rx, tx) = crate::DerpHandle::new()?;
        Ok((
            h.take_worker(),
            Ends {
                rx: rx.rx,
                tx,
                ctl: rx.ctl,
            },
        ))
    }
    fn client_config() -> io::Result<ermine_control::DerpTls> {
        let provider = Arc::new(ermine_crypto::tls::provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(hex(ermine_crypto::tests::TEST_CERT)))
            .map_err(io::Error::other)?;
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(io::Error::other)?;
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_webpki_verifier(Arc::clone(&verifier))
            .with_no_client_auth();
        Ok(ermine_control::DerpTls::new(Arc::new(config), verifier))
    }

    fn node(host: &str, dns: bool) -> DerpNode {
        DerpNode {
            name: "n".into(),
            host: host.into(),
            ipv4_dns: dns,
            ipv6_dns: dns,
            derp_port: 443,
            stun_port: 3478,
            ..DerpNode::default()
        }
    }

    fn with_state<T>(
        shared: &Worker,
        f: impl FnOnce(&mut State<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let identity = Arc::new(Identity::new(
            private(1),
            ermine_crypto::keys::DiscoKeyPair::random(),
        ));
        let mut st = State::new(shared, &identity, TlsConfig::new(&client_config()?));
        f(&mut st)
    }

    fn in_state<T>(f: impl FnOnce(&mut State<'_>) -> io::Result<T>) -> io::Result<T> {
        let (shared, _ends) = shared()?;
        with_state(&shared, f)
    }

    fn dialing(st: &mut State<'_>, region: u16) -> Arc<Gate> {
        let gate = Arc::new(Gate::default());
        st.dials.entry(region).or_default().gate = Some(Arc::clone(&gate));
        st.inflight += 1;
        gate
    }

    fn wait_readable(c: &Conn) {
        let mut fds = [PollFd::new(&c.tcp, PollFlags::IN)];
        let _ = poll(
            &mut fds,
            Some(&Timespec {
                tv_sec: 2,
                tv_nsec: 0,
            }),
        );
    }

    #[test]
    fn queued_updates_do_not_hide_engine_disconnect() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        let (sender, commands) = mpsc::sync_channel(1);
        sender.send(()).map_err(io::Error::other)?;
        drop(sender);
        with_state(&shared, |st| {
            assert!(!st.commands(&commands));
            Ok(())
        })
    }

    #[test]
    fn an_expired_dial_does_not_start_another_node() -> io::Result<()> {
        let node = DerpNode {
            name: "empty".into(),
            ..node("unused.invalid", false)
        };
        let result = connect_until(
            1,
            std::slice::from_ref(&node),
            &private(1),
            &TlsConfig::new(&client_config()?),
            (Instant::now(), routable),
            &Gate::default(),
        );
        let error = result
            .err()
            .ok_or_else(|| io::Error::other("expected timeout"))?;
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let gate = Gate::default();
        gate.cancel();
        let result = connect_until(
            1,
            &[node],
            &private(1),
            &TlsConfig::new(&client_config()?),
            (Instant::now() + Duration::from_secs(60), routable),
            &gate,
        );
        let error = result
            .err()
            .ok_or_else(|| io::Error::other("expected cancel"))?;
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        Ok(())
    }

    #[test]
    fn transmit_yields_even_when_refilled() -> io::Result<()> {
        let (producer, consumer) = ermine_io::relay_queue::channel::<32>()?;
        let key = private(1).public_key();
        assert!(producer.push_tagged(0, &key, b"packet"));
        let mut sent = 0;
        drain_transmit(&consumer, |_, _, _| {
            sent += 1;
            if sent < 96 {
                assert!(producer.push_tagged(0, &key, b"packet"));
            }
        });
        assert_eq!(sent, 32);
        assert!(!consumer.is_empty());
        Ok(())
    }

    #[test]
    fn two_engine_batches_fit_the_send_ring_and_leave_in_one_turn() -> io::Result<()> {
        const PACKETS: usize = 2 * ermine_io::dataplane::BATCH;
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        for i in 0..PACKETS {
            assert!(ends.tx.push_tagged(1, &peer, &[5; 1400]), "packet {i}");
        }
        with_state(&shared, |st| {
            st.map = two_regions();
            let (mut conn, _server) = plain(1, 1)?;
            conn.home = true;
            st.conns.push(conn);
            st.home = 1;
            st.transmit(Instant::now());
            assert_eq!(frames(&st.conns[0], frame::SEND_PACKET).len(), PACKETS);
            assert!(shared.tx.is_empty());
            assert_eq!(shared.tx_drop.load(Ordering::Relaxed), 0);
            Ok(())
        })
    }

    #[test]
    fn a_working_home_stays_when_the_preferred_region_fails() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        with_state(&shared, |st| {
            let mut map = Arc::unwrap_or_clone(two_regions());
            let third = map.regions[&2].clone();
            map.regions.insert(3, third);
            st.map = Arc::new(map);
            (st.preferred, st.home) = (3, 2);
            let now = Instant::now();
            let fail = |st: &mut State, region| {
                let dial = st.dials.entry(region).or_default();
                (dial.failures, dial.failed_at) = (FAILS_BEFORE_FALLBACK, Some(now));
            };
            fail(st, 3);
            assert_eq!(st.pick_home(now), 2);
            fail(st, 2);
            assert_eq!(st.pick_home(now), 1);
            Ok(())
        })
    }

    #[test]
    fn an_oversized_relayed_packet_is_dropped_not_retried() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        let peer = private(7).public_key();
        let big = vec![0; ermine_io::dataplane::SLOT + 1];
        assert_eq!(deliver(&shared, 1, &peer, &big, false), Some(false));
        assert_eq!(shared.rx_drop.load(Ordering::Relaxed), 1);
        while deliver(&shared, 1, &peer, &[1; 100], true) == Some(true) {}
        assert_eq!(deliver(&shared, 1, &peer, &big, false), Some(false));
        Ok(())
    }

    fn frames(c: &Conn, wanted: u8) -> Vec<&[u8]> {
        let (mut at, mut found) = (c.wpos, Vec::new());
        while let Some((kind, payload, n)) = frame::parse(&c.wbuf[at..]) {
            if kind == wanted {
                found.push(payload);
            }
            at += n;
        }
        found
    }

    #[test]
    fn packets_for_a_region_being_dialed_wait_for_the_connection() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        let drops = || shared.tx_drop.load(Ordering::Relaxed);
        with_state(&shared, |st| {
            st.map = two_regions();
            let now = Instant::now();
            let gate = dialing(st, 2);
            for _ in 0..3 {
                assert!(ends.tx.push_tagged(2, &peer, &[1; 100]));
            }
            st.transmit(now);
            assert_eq!(drops(), 0);
            let (conn, _server) = plain(2, 0)?;
            st.dialed(2, &gate, Ok(conn), now);
            assert_eq!(frames(&st.conns[0], frame::SEND_PACKET).len(), 3);
            assert_eq!(drops(), 0);
            let gate = dialing(st, 1);
            assert!(ends.ctl.push_tagged(1, &peer, &[1; 100]));
            st.transmit(now);
            let (conn, _server) = plain(1, 0)?;
            st.dialed(1, &gate, Ok(conn), now + HELD_AGE + Duration::from_secs(1));
            assert_eq!(frames(&st.conns[1], frame::SEND_PACKET).len(), 0);
            assert_eq!(drops(), 1);
            Ok(())
        })?;
        shared.tx_drop.store(0, Ordering::Relaxed);
        with_state(&shared, |st| {
            st.map = two_regions();
            let now = Instant::now();
            let gate = dialing(st, 2);
            for burst in [32, 8] {
                for _ in 0..burst {
                    assert!(ends.tx.push_tagged(2, &peer, &[1; 100]));
                }
                st.transmit(now);
            }
            assert_eq!(st.dials[&2].held_count, HELD_PACKETS);
            assert_eq!(drops(), 8);
            st.dialed(2, &gate, Err(io::Error::other("refused")), now);
            assert_eq!(drops(), 40);
            assert!(!st.dials[&2].can_hold(now));
            assert!(ends.tx.push_tagged(2, &peer, &[1; 100]));
            st.transmit(now);
            assert_eq!(st.dials[&2].held_count, 0);
            assert_eq!(drops(), 41);
            let later = st.dials[&2]
                .next
                .map_or(now, |t| t + Duration::from_millis(1));
            assert!(st.dials[&2].can_hold(later));
            assert!(Dial::default().can_hold(now));
            let gate = dialing(st, 2);
            assert!(st.dials[&2].can_hold(now));
            assert!(ends.tx.push_tagged(2, &peer, &[1; 100]));
            st.transmit(now);
            assert_eq!(st.dials[&2].held_count, 1);
            drop(gate);
            Ok(())
        })
    }

    #[test]
    fn held_packets_on_a_connection_that_dies_at_once_are_counted() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        with_state(&shared, |st| {
            st.map = two_regions();
            let now = Instant::now();
            let gate = dialing(st, 2);
            for _ in 0..3 {
                assert!(ends.tx.push_tagged(2, &peer, &[1; 100]));
            }
            st.transmit(now);
            let (conn, server) = plain(2, 0)?;
            server.shutdown(std::net::Shutdown::Write)?;
            wait_readable(&conn);
            st.dialed(2, &gate, Ok(conn), now);
            assert!(st.conns.is_empty());
            assert_eq!(shared.tx_drop.load(Ordering::Relaxed), 3);
            Ok(())
        })
    }

    #[test]
    fn a_retry_held_after_a_stale_one_is_still_sent() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        with_state(&shared, |st| {
            st.map = two_regions();
            let t0 = Instant::now();
            let gate = dialing(st, 2);
            assert!(ends.tx.push_tagged(2, &peer, &[1; 100]));
            st.transmit(t0);
            assert!(ends.tx.push_tagged(2, &peer, &[2; 100]));
            st.transmit(t0 + HELD_AGE);
            let (conn, _server) = plain(2, 0)?;
            st.dialed(2, &gate, Ok(conn), t0 + HELD_AGE + Duration::from_secs(1));
            assert_eq!(frames(&st.conns[0], frame::SEND_PACKET).len(), 1);
            assert_eq!(shared.tx_drop.load(Ordering::Relaxed), 1);
            Ok(())
        })
    }

    #[test]
    fn pending_transmit_prevents_sleep_after_wake_drain() -> io::Result<()> {
        fn check<const N: usize>(
            shared: &Worker,
            producer: &crate::Out,
            consumer: &Consumer<N>,
        ) -> io::Result<()> {
            assert!(producer.push_tagged(0, &private(1).public_key(), b"packet"));
            consumer.drain_wake();
            with_state(shared, |st| {
                let timeout = st.poll_timeout(Some(Timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                }));
                assert_eq!(timeout, Some(Timespec::default()));
                Ok(())
            })?;
            assert!(consumer.pop_tagged(|_, _, _| {}));
            Ok(())
        }
        let (shared, ends) = shared()?;
        check(&shared, &ends.tx, &shared.tx)?;
        check(&shared, &ends.ctl, &shared.ctl)
    }

    #[test]
    fn worker_exit_clears_readiness() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        let after = Arc::clone(&shared.shared);
        let worker = std::thread::spawn(move || -> io::Result<()> {
            let worker = shared;
            worker.live.0.home.store(900, Ordering::Relaxed);
            Err(io::Error::other("injected poll failure"))
        });
        assert!(
            worker
                .join()
                .map_err(|_| io::Error::other("worker panic"))?
                .is_err()
        );
        assert!(after.stopped.load(Ordering::Acquire));
        assert_eq!(after.live.0.home.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[test]
    fn reverse_routes_follow_peer_gone_and_disconnect() -> io::Result<()> {
        let (shared, ends) = shared()?;
        with_state(&shared, |st| {
            let peer = private(7).public_key();
            let (conn, mut server) = plain(1, 1)?;
            st.home = 1;
            st.conns.push(conn);
            let mut frames = Vec::new();
            frame::push(&mut frames, frame::RECV_PACKET, &[peer.bytes(), &[9; 40]]);
            server.write_all(&frames)?;
            let now = Instant::now();
            wait_readable(&st.conns[0]);
            assert!(receive(&shared, &mut st.conns[0], now, &mut st.routes));
            assert!(ends.tx.push_tagged(2, &peer, &[1; 40]));
            st.transmit(now);
            assert_ne!(st.conns[0].wbuf.len(), 0);
            assert_eq!(shared.tx_drop.load(Ordering::Relaxed), 0);
            st.conns[0].wbuf.clear();
            frames.clear();
            frame::push(&mut frames, frame::PEER_GONE, &[peer.bytes(), &[0]]);
            server.write_all(&frames)?;
            wait_readable(&st.conns[0]);
            assert!(receive(&shared, &mut st.conns[0], now, &mut st.routes));
            assert!(ends.tx.push_tagged(2, &peer, &[1; 40]));
            st.transmit(now);
            assert_eq!(st.conns[0].wbuf.len(), 0);
            assert_eq!(shared.tx_drop.load(Ordering::Relaxed), 1);
            st.routes.note(&peer, 1, 1);
            let before = st.conns.len();
            st.conns.clear();
            st.closed(before);
            assert!(st.routes.is_empty());
            Ok(())
        })
    }

    #[test]
    fn a_flood_of_sources_cannot_pin_the_route_table() -> io::Result<()> {
        let mut routes = Routes::default();
        let (conn, _server) = plain(2, 1)?;
        let mut conns = vec![conn];
        let active = private(7).public_key();
        routes.note(&active, 2, 1);
        for i in 0..10_000_u32 {
            let mut forged = [1; 32];
            forged[..4].copy_from_slice(&i.to_le_bytes());
            routes.note(&Export::<NodePublicKey>::from_bytes(forged).import(), 2, 1);
            if i % 1000 == 0 {
                assert!(routes.via(&active, &mut conns).is_some(), "{i}");
            }
            assert!(routes.cur.len() + routes.prev.len() <= MAX_ROUTES);
        }
        let late = private(8).public_key();
        routes.note(&late, 2, 1);
        assert!(routes.via(&late, &mut conns).is_some());
        assert!(routes.via(&active, &mut conns).is_some());
        routes.gone(&active, 1);
        assert!(routes.via(&active, &mut conns).is_none());
        Ok(())
    }

    #[test]
    fn oversize_frames_close_before_dispatch_even_after_a_valid_frame() -> io::Result<()> {
        let (shared, ends) = shared()?;
        for prefix in [false, true] {
            for buffered in [false, true] {
                let (mut conn, _server) = plain(1, 1)?;
                if prefix {
                    frame::push(&mut conn.rbuf, frame::KEEP_ALIVE, &[]);
                }
                conn.rbuf
                    .extend_from_slice(&frame::header(frame::RECV_PACKET, frame::MAX_FRAME + 1));
                if buffered {
                    conn.rbuf.resize(conn.rbuf.len() + frame::MAX_FRAME + 1, 7);
                }
                let mut routes = Routes::default();
                assert!(!receive_once(
                    &shared,
                    &mut conn,
                    Instant::now(),
                    &mut routes
                ));
                assert!(routes.is_empty());
                assert!(!ends.rx.pop_tagged(|_, _, _| {}));
                assert_eq!(shared.rx_drop.load(Ordering::Relaxed), 0);
            }
        }
        Ok(())
    }

    fn two_regions() -> Arc<DerpMap> {
        let node = node("derp.test", true);
        let mut map = DerpMap::default();
        for id in [1, 2] {
            map.regions.insert(
                id,
                ermine_control::shared::DerpRegion {
                    id,
                    code: format!("r{id}"),
                    nodes: vec![node.clone()],
                    ..Default::default()
                },
            );
        }
        Arc::new(map)
    }

    use ermine_crypto::tests::{TEST_CERT as CERT, TEST_KEY as KEY};
    type Server = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;
    // `tls12` limits the server to TLS 1.2.
    fn handshaken(region: u16, tls12: bool) -> io::Result<(Conn, Server)> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let client = ermine_control::derp_tls_config(None)?;
        let tls12_versions: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12 {
            tls12_versions
        } else {
            &[&rustls::version::TLS13]
        };
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
            ermine_crypto::tls::stock_provider(),
        ))
        .with_protocol_versions(versions)
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(hex(CERT))],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(hex(KEY))),
        )
        .map_err(io::Error::other)?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let accept = std::thread::spawn(move || -> io::Result<_> {
            let (mut tcp, _) = listener.accept()?;
            tcp.set_nodelay(true)?;
            let mut tls =
                rustls::ServerConnection::new(Arc::new(server)).map_err(io::Error::other)?;
            while tls.is_handshaking() {
                tls.complete_io(&mut tcp)?;
            }
            while tls.wants_write() {
                tls.write_tls(&mut tcp)?;
            }
            Ok(rustls::StreamOwned::new(tls, tcp))
        });
        let verifier =
            ermine_control::DerpTls::insecure_verifier(client.config().crypto_provider());
        let config = client.with_verifier(verifier);
        let mut tcp = TcpStream::connect(addr)?;
        tcp.set_nodelay(true)?;
        let name = ServerName::try_from("derp.test").map_err(io::Error::other)?;
        let mut session = Session::new(config, name)?;
        session.complete(&mut tcp)?;
        let server = accept
            .join()
            .map_err(|_| io::Error::other("server panicked"))??;
        let (secure, rbuf) = Secure::greeted(session, &mut tcp)?;
        tcp.set_nonblocking(true)?;
        let (mut conn, _) = plain(region, 1)?;
        conn.tcp = tcp;
        conn.secure = secure;
        conn.rbuf = rbuf;
        Ok((conn, server))
    }
    pub(super) fn tls_pair(region: u16) -> io::Result<(Conn, Server)> {
        handshaken(region, false)
    }
    fn pump(
        shared: &Worker,
        ends: &Ends,
        conn: &mut Conn,
        want: usize,
        routes: &mut Routes,
    ) -> io::Result<usize> {
        let mut delivered = 0;
        // Wait for all frames, not a quiet socket: qemu-user writers can stall past polls.
        let deadline = Instant::now() + Duration::from_secs(20);
        while delivered < want && Instant::now() < deadline {
            // The event loop's rule: read on readiness, a pending `more` or ring space.
            let mut fds = [PollFd::new(&conn.tcp, PollFlags::IN)];
            let timeout = Timespec {
                tv_sec: 0,
                tv_nsec: if conn.more { 0 } else { 100_000_000 },
            };
            let _ = poll(&mut fds, Some(&timeout));
            if fds[0].revents().is_empty() && !conn.more && !conn.stalled {
                continue;
            }
            if !receive(shared, conn, Instant::now(), routes) {
                return Err(io::Error::other("connection lost"));
            }
            while ends.rx.pop_tagged(|_, _, _| delivered += 1) {}
        }
        Ok(delivered)
    }
    #[test]
    fn tls_carries_frames_both_ways() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        let (mut conn, mut server) = tls_pair(1)?;
        let mut routes = Routes::default();
        let mut state = 99u64;
        let mut next = |m: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from((state >> 33) % m).unwrap_or(0)
        };
        for _ in 0..60 {
            let count = 1 + next(40);
            let mut frames = Vec::new();
            for _ in 0..count {
                let body = vec![u8::try_from(next(256)).unwrap_or(0); next(1200)];
                frame::push(&mut frames, frame::RECV_PACKET, &[peer.bytes(), &body]);
            }
            server.write_all(&frames)?;
            assert_eq!(pump(&shared, &ends, &mut conn, count, &mut routes)?, count);
            let mut want = 0;
            for _ in 0..=next(40) {
                let body = vec![7u8; next(1200)];
                if conn.queue(frame::SEND_PACKET, &[peer.bytes(), &body]) {
                    want += frame::HEADER + 32 + body.len();
                }
            }
            let deadline = Instant::now() + Duration::from_secs(20);
            while conn.wants_write() && Instant::now() < deadline {
                conn.flush()?;
            }
            let mut got = vec![0; want];
            server.read_exact(&mut got)?;
            let mut at = 0;
            while at < got.len() {
                let (kind, payload, n) = frame::parse(&got[at..]).ok_or_else(|| invalid("cut"))?;
                assert_eq!(
                    (kind, &payload[..32]),
                    (frame::SEND_PACKET, &peer.bytes()[..])
                );
                at += n;
            }
        }
        Ok(())
    }
    #[test]
    fn data_that_a_write_read_keeps_its_place() -> io::Result<()> {
        let (mut conn, mut server) = tls_pair(1)?;
        let sent: Vec<u8> = (0..50_000u32).flat_map(u32::to_le_bytes).collect();
        let data = sent.clone();
        let writer = std::thread::spawn(move || {
            // Several records per read.
            let mut chunks = data.chunks(1000);
            chunks
                .try_for_each(|c| server.write_all(c))
                .map(|()| server)
        });
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        while got.len() < sent.len() && Instant::now() < deadline {
            // A nearly full buffer stops each fill with records left, which the next write reads.
            let full = 2 * frame::MAX_FRAME - 1;
            let mut part = vec![0; full];
            conn.secure.flush(&mut conn.tcp, &[1; 100])?;
            assert!(conn.secure.fill(&mut conn.tcp, &mut part, &mut conn.more)?);
            got.extend_from_slice(&part[full..]);
        }
        assert!(got == sent);
        writer.join().map_err(|_| io::Error::other("writer"))??;
        Ok(())
    }
    fn exchange(
        shared: &Worker,
        ends: &Ends,
        conn: &mut Conn,
        server: &mut Server,
        count: usize,
    ) -> io::Result<()> {
        let peer = private(7).public_key();
        let mut routes = Routes::default();
        let mut frames = Vec::new();
        for _ in 0..count {
            frame::push(&mut frames, frame::RECV_PACKET, &[peer.bytes(), &[3; 900]]);
        }
        server.write_all(&frames)?;
        server.flush()?;
        assert_eq!(pump(shared, ends, conn, count, &mut routes)?, count);
        for _ in 0..count {
            assert!(conn.queue(frame::SEND_PACKET, &[peer.bytes(), &[4; 700]]));
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while conn.wants_write() && Instant::now() < deadline {
            conn.flush()?;
        }
        let mut got = vec![0; count * (frame::HEADER + 32 + 700)];
        server.read_exact(&mut got)?;
        Ok(())
    }
    #[test]
    fn key_update_from_an_unmodified_server_keeps_the_stream() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let (mut conn, mut server) = tls_pair(1)?;
        exchange(&shared, &ends, &mut conn, &mut server, 30)?;
        for _ in 0..3 {
            server
                .conn
                .refresh_traffic_keys()
                .map_err(io::Error::other)?;
            server.flush()?;
            exchange(&shared, &ends, &mut conn, &mut server, 30)?;
        }
        Ok(())
    }
    #[test]
    fn clean_close_delivers_tls_frames_before_disconnect() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        let (mut conn, mut server) = tls_pair(1)?;
        let mut bytes = Vec::new();
        frame::push(
            &mut bytes,
            frame::RECV_PACKET,
            &[peer.bytes(), b"last packet"],
        );
        server.write_all(&bytes)?;
        server.conn.send_close_notify();
        server.flush()?;
        let mut routes = Routes::default();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut open = true;
        while open && Instant::now() < deadline {
            wait_readable(&conn);
            open = receive(&shared, &mut conn, Instant::now(), &mut routes);
        }
        assert!(!open);
        assert!(ends.rx.pop_tagged(|region, src, packet| {
            assert_eq!(region, 1);
            assert_eq!(*src, peer);
            assert_eq!(packet, b"last packet");
        }));
        Ok(())
    }
    #[test]
    fn bad_records_and_eof_close_the_connection() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        let mut routes = Routes::default();
        let mut dead = |conn: &mut Conn| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                wait_readable(conn);
                if !receive(&shared, conn, Instant::now(), &mut routes) {
                    return true;
                }
            }
            false
        };
        let (mut conn, mut server) = tls_pair(1)?;
        let mut junk = vec![0x17, 3, 3, 0, 40];
        junk.extend_from_slice(&[9; 40]);
        server.sock.write_all(&junk)?;
        assert!(dead(&mut conn));
        let (mut conn, server) = tls_pair(1)?;
        drop(server);
        assert!(dead(&mut conn));
        Ok(())
    }

    #[test]
    fn a_tls12_only_server_works() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        let (mut conn, mut server) = handshaken(1, true)?;
        let mut frames = Vec::new();
        for _ in 0..50 {
            frame::push(&mut frames, frame::RECV_PACKET, &[peer.bytes(), &[5; 1000]]);
        }
        server.write_all(&frames)?;
        let mut routes = Routes::default();
        assert_eq!(pump(&shared, &ends, &mut conn, 50, &mut routes)?, 50);
        assert!(conn.queue(frame::SEND_PACKET, &[peer.bytes(), &[1; 100]]));
        while conn.wants_write() {
            conn.flush()?;
        }
        let mut got = [0; frame::HEADER + 132];
        server.read_exact(&mut got)?;
        assert_eq!(got[0], frame::SEND_PACKET);
        Ok(())
    }
    #[test]
    fn a_full_send_buffer_does_not_stop_the_reader() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        let (mut conn, mut server) = tls_pair(1)?;
        // Fixed sizes: the kernel would grow them during the test.
        rustix::net::sockopt::set_socket_send_buffer_size(&conn.tcp, 4096)?;
        rustix::net::sockopt::set_socket_recv_buffer_size(&server.sock, 4096)?;
        // Full means still full after the kernel moved what it could.
        let mut full = 0;
        while full < 5 {
            if conn.wants_write() {
                full += 1;
                std::thread::sleep(Duration::from_millis(20));
            } else {
                full = 0;
                assert!(conn.queue(frame::SEND_PACKET, &[peer.bytes(), &[1; 1000]]));
            }
            conn.flush()?;
        }
        // More than the kernel can take later.
        for _ in 0..200 {
            assert!(conn.queue(frame::SEND_PACKET, &[peer.bytes(), &[1; 1000]]));
        }
        let mut one = Vec::new();
        frame::push(&mut one, frame::RECV_PACKET, &[peer.bytes(), &[5; 100]]);
        server.write_all(&one)?;
        server.flush()?;
        let mut routes = Routes::default();
        assert_eq!(pump(&shared, &ends, &mut conn, 1, &mut routes)?, 1);
        assert!(conn.wants_write());
        Ok(())
    }
    // Nine full records fill `rbuf`; rustls holds the short tenth, and the socket is empty.
    #[test]
    fn buffered_plaintext_is_drained_without_socket_readiness() -> io::Result<()> {
        use rustix::net::sockopt;
        const TOTAL: usize = 9 * 16 * 1024 + 500;
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        let (mut conn, mut server) = tls_pair(1)?;
        sockopt::set_socket_recv_buffer_size(&conn.tcp, 1 << 20)?;
        sockopt::set_socket_send_buffer_size(&server.sock, 1 << 20)?;
        let mut frames = Vec::new();
        let mut count = 0;
        while frames.len() < TOTAL {
            let body = (TOTAL - frames.len() - frame::HEADER - 32).min(1200);
            frame::push(
                &mut frames,
                frame::RECV_PACKET,
                &[peer.bytes(), &[5; 1200][..body]],
            );
            count += 1;
        }
        let writer = std::thread::spawn(move || -> io::Result<_> {
            server.write_all(&frames)?;
            server.flush()?;
            Ok(server)
        });
        // Each record has 22 bytes of its own.
        let wire = TOTAL as u64 + 10 * 22;
        let queued = || rustix::io::ioctl_fionread(&conn.tcp).unwrap_or(0);
        assert!(ermine_core::testing::within(
            Duration::from_secs(20),
            || queued() >= wire
        ));
        assert!(conn.fill()?);
        assert_eq!(rustix::io::ioctl_fionread(&conn.tcp)?, 0);
        assert!(conn.rbuf.len() < TOTAL);
        let mut routes = Routes::default();
        assert_eq!(pump(&shared, &ends, &mut conn, count, &mut routes)?, count);
        let _server = writer
            .join()
            .map_err(|_| io::Error::other("writer panicked"))??;
        Ok(())
    }

    fn burst(server: &mut impl Write, count: usize, ping: bool) -> io::Result<()> {
        let peer = private(7).public_key();
        let mut frames = Vec::new();
        for i in 0..count {
            let n = u32::try_from(i).unwrap_or(u32::MAX).to_be_bytes();
            frame::push(
                &mut frames,
                frame::RECV_PACKET,
                &[peer.bytes(), &n, &[5; 1100]],
            );
        }
        if ping {
            frame::push(&mut frames, frame::PING, &[&[1; 8]]);
        }
        server.write_all(&frames)?;
        server.flush()
    }

    #[test]
    fn a_burst_larger_than_the_ring_is_delivered_without_drops() -> io::Result<()> {
        burst_without_drops(false)?;
        burst_without_drops(true)
    }

    fn burst_without_drops(tls: bool) -> io::Result<()> {
        const COUNT: usize = 200;
        let (shared, ends) = shared()?;
        let Ends {
            rx,
            tx: _tx,
            ctl: _ctl,
        } = ends;
        let got = Arc::new(AtomicUsize::new(0));
        let consumer = {
            let got = Arc::clone(&got);
            std::thread::spawn(move || -> io::Result<()> {
                std::thread::sleep(Duration::from_millis(50));
                let deadline = Instant::now() + Duration::from_secs(20);
                let mut next = 0_u32;
                while (next as usize) < COUNT && Instant::now() < deadline {
                    let wake = rx.wake();
                    let mut fds = [PollFd::new(&wake, PollFlags::IN)];
                    let _ = poll(
                        &mut fds,
                        Some(&Timespec {
                            tv_sec: 0,
                            tv_nsec: 10_000_000,
                        }),
                    );
                    rx.drain_wake();
                    while rx.pop_tagged(|_, _, bytes| {
                        assert_eq!(bytes[..4], next.to_be_bytes());
                        next += 1;
                    }) {}
                    got.store(next as usize, Ordering::Relaxed);
                }
                Ok(())
            })
        };
        with_state(&shared, |st| {
            let (mut conn, mut server): (Conn, Box<dyn Write + Send>) = if tls {
                let (conn, server) = tls_pair(1)?;
                (conn, Box::new(server))
            } else {
                let (conn, server) = plain(1, 1)?;
                (conn, Box::new(server))
            };
            conn.home = true;
            st.conns.push(conn);
            st.home = 1;
            // Its own thread: the burst can outgrow the socket buffers before any read.
            let writer = std::thread::spawn(move || -> io::Result<_> {
                burst(&mut server, COUNT, false)?;
                Ok(server)
            });
            let start = Instant::now();
            let deadline = start + Duration::from_secs(20);
            let mut rounds: u128 = 0;
            while got.load(Ordering::Relaxed) < COUNT && Instant::now() < deadline {
                st.poll_once(Some(Timespec {
                    tv_sec: 0,
                    tv_nsec: 10_000_000,
                }))?;
                rounds += 1;
            }
            drop(
                writer
                    .join()
                    .map_err(|_| io::Error::other("writer panicked"))??,
            );
            assert_eq!(st.conns.len(), 1);
            // Sleeps between events: a stalled connection must not spin the poll.
            let bound = 50 + start.elapsed().as_millis() / 5;
            assert!(rounds <= bound, "{rounds} polls, bound {bound}");
            Ok(())
        })?;
        consumer
            .join()
            .map_err(|_| io::Error::other("consumer panicked"))??;
        assert_eq!(got.load(Ordering::Relaxed), COUNT);
        assert_eq!(shared.rx_drop.load(Ordering::Relaxed), 0);
        Ok(())
    }

    fn numbered_frames(range: std::ops::Range<u32>) -> Vec<u8> {
        let peer = private(7).public_key();
        let mut frames = Vec::new();
        for i in range {
            frame::push(
                &mut frames,
                frame::RECV_PACKET,
                &[peer.bytes(), &i.to_be_bytes(), &[5; 1100]],
            );
        }
        frames
    }

    #[test]
    fn a_burst_is_handed_over_with_one_wake() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let (mut conn, _server) = plain(1, 1)?;
        conn.rbuf = numbered_frames(0..40);
        let mut routes = Routes::default();
        assert!(receive_once(
            &shared,
            &mut conn,
            Instant::now(),
            &mut routes
        ));
        let mut wakes = [0; 8];
        assert_eq!(rustix::io::read(ends.rx.wake(), &mut wakes)?, 8);
        assert_eq!(u64::from_ne_bytes(wakes), 1);
        let mut next = 0_u32;
        while ends.rx.pop_tagged(|_, _, bytes| {
            assert_eq!(bytes[..4], next.to_be_bytes());
            next += 1;
        }) {}
        assert_eq!(next, 40);
        Ok(())
    }

    #[test]
    fn a_stalled_burst_resumes_in_place_and_in_order() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let (mut conn, _server) = plain(1, 1)?;
        conn.rbuf = numbered_frames(0..100);
        let len = conn.rbuf.len();
        let mut routes = Routes::default();
        let now = Instant::now();
        assert!(receive_once(&shared, &mut conn, now, &mut routes));
        assert!(conn.stalled);
        assert_eq!(conn.rbuf.len(), len);
        assert_eq!(conn.rpos, len / 100 * 64);
        let mut next = 0_u32;
        let mut pop = |count: usize| {
            for _ in 0..count {
                assert!(ends.rx.pop_tagged(|_, _, bytes| {
                    assert_eq!(bytes[..4], next.to_be_bytes());
                    next += 1;
                }));
            }
        };
        pop(40);
        assert!(receive_once(&shared, &mut conn, now, &mut routes));
        assert!(!conn.stalled);
        assert_eq!((conn.rbuf.len(), conn.rpos), (0, 0));
        pop(60);
        assert!(ends.rx.is_empty());
        assert_eq!(shared.rx_drop.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[test]
    fn packets_after_a_restart_frame_are_dropped_and_counted_on_a_full_ring() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        let peer = private(7).public_key();
        while shared.rx.push_tagged(0, &peer, b"fill") {}
        let (mut conn, _server) = plain(1, 1)?;
        frame::push(&mut conn.rbuf, frame::RESTARTING, &[&[0; 8]]);
        frame::push(&mut conn.rbuf, frame::RECV_PACKET, &[peer.bytes(), b"late"]);
        let mut routes = Routes::default();
        assert!(!receive_once(
            &shared,
            &mut conn,
            Instant::now(),
            &mut routes
        ));
        assert!(!conn.stalled);
        assert_eq!(shared.rx_drop.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    fn a_wedged_consumer_gets_drops_not_a_stalled_connection() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        with_state(&shared, |st| {
            let (mut conn, mut server) = plain(1, 1)?;
            conn.home = true;
            st.conns.push(conn);
            st.home = 1;
            burst(&mut server, 100, true)?;
            let poll_until = |st: &mut State<'_>, done: fn(&Conn) -> bool| -> io::Result<()> {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !done(&st.conns[0]) && Instant::now() < deadline {
                    st.poll_once(Some(Timespec {
                        tv_sec: 0,
                        tv_nsec: 10_000_000,
                    }))?;
                }
                assert!(done(&st.conns[0]));
                Ok(())
            };
            poll_until(st, |c| c.stalled)?;
            let since = st.conns[0].rx_blocked.ok_or(io::ErrorKind::NotFound)?;
            let end = since + RX_STALL;
            assert_eq!(st.next_deadline(since), Some(end));
            assert!(
                !st.conns[0].drop_mode(end.checked_sub(Duration::from_millis(1)).unwrap_or(end))
            );
            assert_eq!(shared.rx_drop.load(Ordering::Relaxed), 0);
            // The wait is over.
            st.conns[0].rx_blocked = since.checked_sub(RX_STALL);
            poll_until(st, Conn::wants_write)?;
            assert!(!st.conns[0].stalled);
            assert_eq!(shared.rx_drop.load(Ordering::Relaxed), 100 - 64);
            Ok(())
        })
    }

    // Allocations by the DERP side in ROUNDS of steady relay traffic after warm-up.
    fn relay_allocations(
        st: &mut State<'_>,
        ends: &Ends,
        server: &mut (impl Read + Write),
        rounds: u64,
    ) -> io::Result<u64> {
        let peer = private(7).public_key();
        let mut frame_in = Vec::new();
        frame::push(
            &mut frame_in,
            frame::RECV_PACKET,
            &[peer.bytes(), &[5; 1200]],
        );
        let mut sink = [0; 4096];
        let mut total = 0;
        for round in 0..rounds + 50 {
            server.write_all(&frame_in)?;
            server.flush()?;
            let mut got = 0;
            ermine_core::profile_memory::count_allocations(true);
            while got == 0 {
                st.poll_once(Some(Timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                }))?;
                while ends.rx.pop_tagged(|_, _, _| got += 1) {}
            }
            let now = Instant::now();
            let _ = ends.tx.push_tagged(1, &peer, &[6; 1200]);
            st.transmit(now);
            st.flush(now);
            let allocations = ermine_core::profile_memory::count_allocations(false);
            if round >= 50 {
                total += allocations;
            }
            let mut read = 0;
            while read < frame::HEADER + 32 + 1200 {
                read += server.read(&mut sink)?;
            }
        }
        assert_eq!(st.conns.len(), 1);
        Ok(total)
    }

    #[test]
    fn relay_path_allocations() -> io::Result<()> {
        let (shared, ends) = shared()?;
        with_state(&shared, |st| {
            let (mut conn, mut server) = plain(1, 1)?;
            conn.home = true;
            st.conns.push(conn);
            st.home = 1;
            let plain = relay_allocations(st, &ends, &mut server, 200)?;
            assert_eq!(plain, 0);
            st.conns.clear();
            let (mut conn, mut server) = tls_pair(1)?;
            conn.home = true;
            st.conns.push(conn);
            let tls = relay_allocations(st, &ends, &mut server, 200)?;
            assert!(tls <= 2 * 200, "{tls}");
            Ok(())
        })
    }

    #[test]
    fn early_disconnects_back_off_and_fall_back() -> io::Result<()> {
        in_state(|st| {
            st.map = two_regions();
            st.preferred = 1;
            let mut now = Instant::now();
            assert_eq!(st.pick_home(now), 1);
            for round in 1..=FAILS_BEFORE_FALLBACK {
                let (conn, _server) = plain(1, 0)?;
                let gate = dialing(st, 1);
                st.dialed(1, &gate, Ok(conn), now);
                assert_eq!(st.conns.len(), 1);
                let before = st.conns.len();
                let conn = st.conns.remove(0);
                lost(&mut st.dials, &conn, now, Loss::Closed);
                st.closed(before);
                let dial = st.dials.get(&1).ok_or(io::ErrorKind::NotFound)?;
                assert_eq!(dial.failures, round);
                assert!(dial.next.is_some_and(|t| t > now));
                now += Duration::from_secs(1);
            }
            assert_eq!(st.pick_home(now), 2);
            let (mut conn, _server) = plain(1, 0)?;
            conn.since = now.checked_sub(STABLE).unwrap_or(now);
            st.conns.push(conn);
            dialing(st, 2);
            st.maintain(now);
            assert_eq!(st.dials.get(&1).map(|d| d.failures), Some(0));
            Ok(())
        })
    }

    #[test]
    fn a_recovering_preferred_region_is_dialed_before_the_fallback_is_demoted() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        with_state(&shared, |st| {
            st.map = two_regions();
            st.preferred = 1;
            let t0 = Instant::now();
            let alive = |st: &mut State<'_>, t: Instant| {
                for c in &mut st.conns {
                    (c.last_rx, c.last_used) = (t, t);
                }
            };
            let dial = st.dials.entry(1).or_default();
            (dial.failures, dial.failed_at) = (FAILS_BEFORE_FALLBACK, Some(t0));
            let (mut conn, _s2) = plain(2, 2)?;
            conn.home = true;
            st.conns.push(conn);
            st.home = 2;
            st.maintain(t0);
            assert_eq!(st.home, 2);
            let t1 = t0 + FAILURE_MEMORY + Duration::from_secs(1);
            let gate = dialing(st, 1);
            alive(st, t1);
            st.maintain(t1);
            st.publish_home();
            assert_eq!((st.home, st.conns[0].home), (2, true));
            assert_eq!(shared.live.0.home.load(Ordering::Relaxed), 2);
            st.dialed(1, &gate, Err(io::Error::other("refused")), t1);
            assert_eq!(st.dials[&1].failed_at, Some(t1));
            st.maintain(t1);
            assert_eq!(st.home, 2);
            let t2 = t1 + FAILURE_MEMORY + Duration::from_secs(1);
            let gate = dialing(st, 1);
            alive(st, t2);
            st.maintain(t2);
            assert_eq!(st.home, 2);
            let (conn, _s1) = plain(1, 0)?;
            st.dialed(1, &gate, Ok(conn), t2);
            assert!(!st.conns[1].home);
            alive(st, t2);
            // A quiet home does not close as idle when demoted.
            st.conns[0].last_used = t0;
            st.maintain(t2);
            assert_eq!((st.home, st.conns.len()), (1, 2));
            assert!(st.conns[1].home && !st.conns[0].home);
            assert_eq!(
                (
                    frames(&st.conns[1], frame::NOTE_PREFERRED).concat(),
                    frames(&st.conns[0], frame::NOTE_PREFERRED).concat()
                ),
                (vec![1], vec![0])
            );
            Ok(())
        })
    }

    fn restart_once(st: &mut State<'_>, payload: &[u8], now: Instant) -> io::Result<bool> {
        restart_after(st, payload, now, now)
    }

    fn restart_after(
        st: &mut State<'_>,
        payload: &[u8],
        since: Instant,
        now: Instant,
    ) -> io::Result<bool> {
        let (mut conn, mut server) = plain(1, 1)?;
        (conn.home, conn.since) = (true, since);
        st.conns.push(conn);
        let mut bytes = Vec::new();
        frame::push(&mut bytes, frame::RESTARTING, &[payload]);
        server.write_all(&bytes)?;
        server.shutdown(std::net::Shutdown::Write)?;
        let i = st.conns.len() - 1;
        wait_readable(&st.conns[i]);
        let mut readable = vec![false; st.conns.len()];
        readable[i] = true;
        st.receive(&readable, now);
        Ok(st.conns.len() > i)
    }

    #[test]
    fn a_server_that_keeps_restarting_backs_off_and_falls_back() -> io::Result<()> {
        in_state(|st| {
            st.map = two_regions();
            st.preferred = 1;
            st.home = 1;
            let mut now = Instant::now();
            let mut rounds = 0;
            while st.pick_home(now) == 1 && rounds < 30 {
                rounds += 1;
                assert!(!restart_once(st, &[0; 8], now)?);
                let next = st.dials[&1].next.ok_or(io::ErrorKind::NotFound)?;
                assert!(next >= now + FIRST_BACKOFF, "round {rounds}");
                now = next;
            }
            assert_eq!(st.pick_home(now), 2, "still home after {rounds} restarts");
            Ok(())
        })
    }

    #[test]
    fn a_restart_after_a_stable_connection_gets_a_new_grace() -> io::Result<()> {
        in_state(|st| {
            st.map = two_regions();
            st.preferred = 1;
            st.home = 1;
            let frame = [2_000_u32.to_be_bytes(), 60_000_u32.to_be_bytes()].concat();
            let t0 = Instant::now();
            let long_ago = t0.checked_sub(STABLE * 2).unwrap_or(t0);
            restart_after(st, &frame, long_ago, t0)?;
            let t1 = t0 + Duration::from_secs(100);
            restart_after(st, &frame, t0 + Duration::from_secs(5), t1)?;
            let dial = &st.dials[&1];
            assert_eq!(dial.grace_until, Some(t1 + RESTART_GRACE_MAX));
            assert_eq!(dial.next, Some(t1 + FIRST_BACKOFF));
            assert_eq!(dial.failures, 0);
            Ok(())
        })
    }

    #[test]
    fn a_home_lost_in_flush_redials_and_a_passed_stall_bound_is_due() -> io::Result<()> {
        in_state(|st| {
            st.map = two_regions();
            st.preferred = 1;
            st.home = 1;
            let (mut conn, server) = plain(1, 1)?;
            conn.home = true;
            conn.since = Instant::now()
                .checked_sub(STABLE * 2)
                .unwrap_or_else(Instant::now);
            rustix::net::sockopt::set_socket_linger(&server, Some(Duration::ZERO))?;
            drop(server);
            std::thread::sleep(Duration::from_millis(50));
            st.conns.push(conn);
            for _ in 0..4 {
                st.conns
                    .iter_mut()
                    .for_each(|c| c.wbuf.extend_from_slice(&[0; 4096]));
                st.flush(Instant::now());
                if st.conns.is_empty() {
                    break;
                }
            }
            assert!(st.conns.is_empty());
            assert!(
                st.dials.get(&1).is_some_and(|d| d.gate.is_some()),
                "no redial"
            );
            let (mut conn, _server) = plain(2, 2)?;
            let now = Instant::now();
            conn.stalled = true;
            conn.rx_blocked = now.checked_sub(RX_STALL * 2);
            st.conns.push(conn);
            assert!(
                st.next_deadline(now)
                    .is_some_and(|t| t <= now + Duration::from_millis(1))
            );
            Ok(())
        })
    }

    #[test]
    fn a_home_is_left_after_the_longer_of_its_grace_and_the_redial() -> io::Result<()> {
        let redial = Duration::from_secs(3) + DIAL_TIMEOUT + IO_TIMEOUT;
        for (grace, end) in [(0_u32, redial), (60_000, RESTART_GRACE_MAX)] {
            in_state(|st| {
                st.map = two_regions();
                st.preferred = 1;
                st.home = 1;
                let frame = [2_000_u32.to_be_bytes(), grace.to_be_bytes()].concat();
                let t0 = Instant::now();
                let long_ago = t0.checked_sub(STABLE * 2).unwrap_or(t0);
                restart_after(st, &frame, long_ago, t0)?;
                let dial = st
                    .dials
                    .get_mut(&1)
                    .ok_or_else(|| io::Error::other("no dial"))?;
                assert!(!dial.expire(t0 + end.saturating_sub(Duration::from_secs(1))));
                assert!(dial.expire(t0 + end));
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn a_short_restarting_frame_is_ignored() -> io::Result<()> {
        in_state(|st| {
            let now = Instant::now();
            restart_once(st, &[0; 4], now)?;
            assert_eq!(st.dials[&1].failures, 1);
            assert!(st.dials[&1].grace_until.is_none());
            Ok(())
        })
    }

    #[test]
    fn a_restarting_server_is_redialed_after_its_delay_and_not_counted() -> io::Result<()> {
        in_state(|st| {
            st.map = two_regions();
            st.preferred = 1;
            st.home = 1;
            for (delay, grace, want) in [
                (2_000_u32, 30_000_u32, (2, 30)),
                (u32::MAX, u32::MAX, (10, 60)),
            ] {
                let (mut conn, mut server) = plain(1, 1)?;
                conn.home = true;
                st.conns.push(conn);
                let mut bytes = Vec::new();
                frame::push(
                    &mut bytes,
                    frame::RESTARTING,
                    &[&delay.to_be_bytes(), &grace.to_be_bytes()],
                );
                server.write_all(&bytes)?;
                wait_readable(&st.conns[0]);
                let now = Instant::now();
                st.receive(&[true], now);
                assert!(st.conns.is_empty());
                let dial = st.dials.get_mut(&1).ok_or(io::ErrorKind::NotFound)?;
                assert_eq!(dial.failures, 0);
                assert_eq!(dial.next, Some(now + Duration::from_secs(want.0)));
                assert_eq!(dial.grace_until, Some(now + Duration::from_secs(want.1)));
                for i in 0..5 {
                    dial.fail(now + Duration::from_secs(3 + i));
                }
                assert_eq!(dial.failures, 0);
                assert!(dial.next.is_some());
                assert_eq!(st.pick_home(now + Duration::from_secs(10)), 1);
                let dial = st.dials.get_mut(&1).ok_or(io::ErrorKind::NotFound)?;
                dial.fail(now + Duration::from_secs(want.1));
                assert_eq!(dial.failures, 1);
                st.dials.clear();
            }
            Ok(())
        })
    }

    // A stable home connection the server closes without a RESTARTING frame, as stock derper.
    fn closed_by_server(st: &mut State<'_>, now: Instant) -> io::Result<()> {
        st.map = two_regions();
        (st.preferred, st.home) = (1, 1);
        let (mut conn, server) = plain(1, 1)?;
        (conn.home, conn.since) = (true, now.checked_sub(STABLE * 2).unwrap_or(now));
        st.conns.push(conn);
        drop(server);
        wait_readable(&st.conns[0]);
        st.receive(&[true], now);
        assert!(st.conns.is_empty());
        st.publish_home();
        Ok(())
    }

    fn refused() -> io::Error {
        io::ErrorKind::ConnectionRefused.into()
    }

    // A server down for 10 s refuses three dials: the home must stay.
    #[test]
    fn a_server_restart_without_the_frame_keeps_the_home() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        with_state(&shared, |st| {
            let t0 = Instant::now();
            closed_by_server(st, t0)?;
            let dial = &st.dials[&1];
            assert_eq!(dial.grace_until, Some(t0 + CLOSE_GRACE));
            assert_eq!((dial.failures, dial.next), (0, None), "redialed at once");
            assert_eq!(shared.live.0.home.load(Ordering::Relaxed), 0);
            assert!(health::holds(Warnable::DerpHomeDown));
            assert_eq!(shared.held.load(Ordering::Relaxed), 1);
            assert!(!shared.recheck.load(Ordering::Relaxed));
            let mut now = t0;
            let mut dials = 0;
            while now < t0 + Duration::from_secs(10) {
                let gate = dialing(st, 1);
                st.dialed(1, &gate, Err(refused()), now);
                dials += 1;
                let dial = &st.dials[&1];
                assert_eq!(dial.failures, 0);
                let next = dial.next.ok_or(io::ErrorKind::NotFound)?;
                assert!(next > now && next <= now + GRACE_BACKOFF);
                assert_eq!(st.next_deadline(now), Some(next));
                st.maintain(now);
                assert_eq!((st.home, st.pick_home(now)), (1, 1));
                now = next;
            }
            assert_eq!(dials, 3);
            assert!(
                now < t0 + Duration::from_secs(15),
                "back within 5 s of the server"
            );
            let gate = dialing(st, 1);
            let (conn, _server) = plain(1, 0)?;
            st.dialed(1, &gate, Ok(conn), now);
            st.publish_home();
            assert!(st.conns[0].home);
            assert_eq!(shared.live.0.home.load(Ordering::Relaxed), 1);
            assert!(!health::holds(Warnable::DerpHomeDown));
            assert_eq!(shared.held.load(Ordering::Relaxed), 0);
            st.conns[0].last_rx = t0 + CLOSE_GRACE;
            st.maintain(t0 + CLOSE_GRACE);
            assert_eq!((st.home, st.dials[&1].failures), (1, 0));
            assert!(!shared.recheck.load(Ordering::Relaxed));
            Ok(())
        })
    }

    #[test]
    fn a_closed_server_that_stays_down_is_left_after_the_grace_window() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        with_state(&shared, |st| {
            let t0 = Instant::now();
            closed_by_server(st, t0)?;
            let mut now = t0;
            while now < t0 + CLOSE_GRACE {
                let gate = dialing(st, 1);
                st.dialed(1, &gate, Err(refused()), now);
                st.maintain(now);
                assert_eq!(st.home, 1);
                now = st.dials[&1].next.ok_or(io::ErrorKind::NotFound)?;
            }
            let end = t0 + CLOSE_GRACE;
            let before = end
                .checked_sub(Duration::from_secs(1))
                .ok_or(io::ErrorKind::InvalidInput)?;
            assert!(st.next_deadline(before) <= Some(end));
            dialing(st, 1);
            dialing(st, 2);
            st.maintain(end);
            st.publish_home();
            assert_eq!(st.home, 2);
            assert_eq!(st.dials[&1].failures, FAILS_BEFORE_FALLBACK);
            assert_eq!(shared.held.load(Ordering::Relaxed), 0);
            assert!(
                shared.recheck.load(Ordering::Relaxed),
                "netcheck is asked to run"
            );
            Ok(())
        })
    }

    #[test]
    fn only_a_close_of_a_stable_connection_opens_a_grace_window() -> io::Result<()> {
        in_state(|st| {
            let now = Instant::now();
            let old = now.checked_sub(STABLE * 2).unwrap_or(now);
            let (mut conn, _server) = plain(1, 1)?;
            conn.since = old;
            lost(&mut st.dials, &conn, now, Loss::Silent);
            assert!(st.dials.get(&1).is_none_or(|d| d.grace_until.is_none()));
            conn.since = now;
            lost(&mut st.dials, &conn, now, Loss::Closed);
            assert_eq!(st.dials[&1].failures, 1);
            assert!(st.dials[&1].grace_until.is_none());
            conn.since = old;
            lost(&mut st.dials, &conn, now, Loss::Closed);
            assert!(st.dials[&1].grace_until.is_none());
            conn.home = true;
            lost(&mut st.dials, &conn, now, Loss::Closed);
            assert_eq!(st.dials[&1].grace_until, Some(now + CLOSE_GRACE));
            Ok(())
        })
    }

    // A SOCKS tunnel with a 20 s read-write timeout resets a relay connection before the 45 s ping.
    #[test]
    fn a_connection_lost_while_idle_shortens_the_ping_interval() -> io::Result<()> {
        in_state(|st| {
            let ms = Duration::from_millis(1);
            let t0 = Instant::now();
            let close_after = |st: &mut State<'_>, idle: Duration, restarting: bool| {
                let (mut conn, server) = plain(1, 1)?;
                (conn.last_rx, conn.last_used, conn.since) = (t0, t0, t0);
                if restarting {
                    conn.restarting = Some((Duration::from_secs(1), Duration::from_secs(1)));
                }
                st.conns.push(conn);
                drop(server);
                wait_readable(&st.conns[0]);
                st.receive(&[true], t0 + idle);
                assert!(st.conns.is_empty());
                io::Result::Ok(())
            };
            close_after(st, Duration::from_secs(7), false)?;
            close_after(st, Duration::from_secs(20), true)?;
            close_after(st, Duration::from_secs(100), false)?;
            close_after(st, Duration::from_secs(20), false)?;
            assert_eq!(st.ping_after, PING_AFTER, "one loss is no pattern");
            close_after(st, Duration::from_secs(19), false)?;
            let learned = Duration::from_secs(20) * 2 / 3;
            assert_eq!(st.ping_after, learned);
            close_after(st, Duration::from_secs(60), false)?;
            assert_eq!(st.ping_after, learned);
            let (mut conn, _server) = plain(1, 2)?;
            (conn.home, conn.last_rx, conn.last_used, conn.since) = (true, t0, t0, t0);
            st.conns.push(conn);
            assert_eq!(st.next_deadline(t0), Some(t0 + learned + ms));
            st.maintain(t0 + learned + ms);
            assert_eq!(frames(&st.conns[0], frame::PING).len(), 1);
            Ok(())
        })
    }

    #[test]
    fn a_server_that_closes_old_connections_keeps_the_ping_interval() {
        let now = Instant::now();
        let (mut ping_after, mut last) = (PING_AFTER, Duration::MAX / 2);
        let (mut conn, _server) = plain(1, 1).expect("pair");
        conn.since = now;
        for idle in [30, 20, 12, 8] {
            let end = now + Duration::from_hours(48);
            let rx = end.checked_sub(Duration::from_secs(idle)).expect("time");
            (conn.last_rx, conn.last_used) = (rx, rx);
            learn_idle(&mut ping_after, &mut last, &conn, end);
        }
        assert_eq!(ping_after, PING_AFTER);
    }

    // A blackholed home: the kernel takes every write, so only missing answers show it dead.
    #[test]
    fn data_without_any_answer_is_probed_and_the_connection_dropped() -> io::Result<()> {
        let (shared, ends) = shared()?;
        let peer = private(7).public_key();
        with_state(&shared, |st| {
            st.map = two_regions();
            (st.preferred, st.home) = (1, 1);
            let ms = Duration::from_millis(1);
            let t0 = Instant::now();
            let (mut conn, mut server) = plain(1, 1)?;
            (conn.home, conn.since) = (true, t0.checked_sub(STABLE * 2).unwrap_or(t0));
            (conn.last_rx, conn.last_used) = (t0, t0);
            st.conns.push(conn);
            assert_eq!(st.next_deadline(t0), Some(t0 + PING_AFTER + ms));
            assert!(ends.tx.push_tagged(1, &peer, b"data"));
            st.transmit(t0);
            let probe = t0 + PROBE_AFTER + ms;
            assert_eq!(st.next_deadline(t0), Some(probe));
            let mut bytes = Vec::new();
            frame::push(&mut bytes, frame::KEEP_ALIVE, &[]);
            server.write_all(&bytes)?;
            wait_readable(&st.conns[0]);
            let t1 = t0 + Duration::from_secs(1);
            st.receive(&[true], t1);
            st.maintain(probe);
            assert_eq!(frames(&st.conns[0], frame::PING).len(), 0);
            assert_eq!(st.next_deadline(t1), Some(t1 + PING_AFTER + ms));
            assert!(ends.tx.push_tagged(1, &peer, b"data"));
            st.transmit(t1);
            let probe = t1 + PROBE_AFTER + ms;
            st.maintain(probe);
            assert_eq!(frames(&st.conns[0], frame::PING).len(), 1);
            let dead = probe + PONG_WAIT + ms;
            assert_eq!(st.next_deadline(probe), Some(dead));
            st.maintain(
                dead.checked_sub(ms * 2)
                    .ok_or(io::ErrorKind::InvalidInput)?,
            );
            assert_eq!(st.conns.len(), 1);
            assert!(!shared.recheck.load(Ordering::Relaxed));
            dialing(st, 1);
            st.maintain(dead);
            assert!(st.conns.is_empty());
            assert!(dead - t1 < Duration::from_secs(16));
            assert!(st.dials[&1].grace_until.is_none());
            assert!(shared.recheck.load(Ordering::Relaxed));
            st.publish_home();
            assert_eq!(shared.held.load(Ordering::Relaxed), 0);
            Ok(())
        })
    }

    #[test]
    fn a_region_with_new_nodes_starts_without_the_old_failures() -> io::Result<()> {
        in_state(|st| {
            st.map = two_regions();
            let now = Instant::now();
            for region in [1, 2] {
                for _ in 0..FAILS_BEFORE_FALLBACK {
                    st.dials.entry(region).or_default().fail(now);
                }
            }
            assert!(!st.usable(1, now));
            let mut map = DerpMap::clone(&two_regions());
            map.regions
                .get_mut(&1)
                .ok_or(io::ErrorKind::NotFound)?
                .nodes = vec![node("fixed.test", true)];
            let (sender, commands) = mpsc::sync_channel(1);
            sender.send(()).map_err(io::Error::other)?;
            *st.shared.updates.lock().unwrap() = Updates {
                map: Some(Arc::new(map)),
                ..Updates::default()
            };
            assert!(st.commands(&commands));
            assert_eq!((st.usable(1, now), st.usable(2, now)), (true, false));
            Ok(())
        })
    }

    #[test]
    fn failed_dials_do_not_count_while_nothing_is_reachable() -> io::Result<()> {
        in_state(|st| {
            st.map = two_regions();
            (st.preferred, st.home) = (1, 1);
            let online = |st: &mut State<'_>, online: bool| -> io::Result<()> {
                let (sender, commands) = mpsc::sync_channel(1);
                sender.send(()).map_err(io::Error::other)?;
                *st.shared.updates.lock().unwrap() = Updates {
                    online: Some(online),
                    ..Updates::default()
                };
                assert!(st.commands(&commands));
                Ok(())
            };
            let now = Instant::now();
            online(st, false)?;
            for i in 0..5 {
                let gate = dialing(st, 1);
                st.dialed(1, &gate, Err(io::ErrorKind::TimedOut.into()), now);
                assert_eq!(st.dials[&1].failures, 0, "dial {i}");
            }
            assert!(
                st.dials[&1]
                    .next
                    .is_some_and(|t| t >= now + FIRST_BACKOFF * 16)
            );
            assert_eq!(st.pick_home(now), 1);
            online(st, true)?;
            assert_eq!(st.dials[&1].next, None);
            for _ in 0..FAILS_BEFORE_FALLBACK {
                let gate = dialing(st, 1);
                st.dialed(1, &gate, Err(io::ErrorKind::TimedOut.into()), now);
            }
            assert_eq!(st.pick_home(now), 2);
            Ok(())
        })
    }

    #[test]
    fn a_failed_dial_or_the_home_makes_a_return_news_again() -> io::Result<()> {
        assert!(routine(true, false));
        assert!(!routine(true, true) && !routine(false, false));
        in_state(|st| {
            st.map = two_regions();
            (st.preferred, st.home) = (1, 1);
            let now = Instant::now();
            for error in [
                io::Error::from(io::ErrorKind::TimedOut),
                io::Error::new(io::ErrorKind::AddrNotAvailable, NoRoute),
            ] {
                st.dials.entry(2).or_default().idle_closed = true;
                let gate = dialing(st, 2);
                st.dialed(2, &gate, Err(error), now);
                assert!(!st.dials[&2].idle_closed);
            }
            st.dials.entry(2).or_default().idle_closed = true;
            st.cancel_dials(|region| region == 2);
            assert!(!st.dials[&2].idle_closed);
            Ok(())
        })
    }

    #[test]
    fn live_regions_follow_the_connections() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        let live = shared.live.clone();
        assert!(!live.connected(0) && !live.connected(4));
        live.publish([4, 22]);
        assert!(live.connected(4) && live.connected(22) && !live.connected(1));
        assert!(!live.connected(0));
        shared.live.0.home.store(22, Ordering::Relaxed);
        assert!(live.connected(0));
        live.publish([4]);
        assert!(!live.connected(0) && !live.connected(22));
        drop(shared);
        assert!(!live.connected(4));
        Ok(())
    }

    #[test]
    fn idle_sleep_reaches_ping_idle_close_and_dead_deadlines() -> io::Result<()> {
        let (shared, _ends) = shared()?;
        with_state(&shared, |st| {
            let t0 = Instant::now();
            assert_eq!(st.next_deadline(t0), None, "nothing to wait for");
            st.map = two_regions();
            let ms = Duration::from_millis(1);
            let mut servers = Vec::new();
            for region in [1, 2] {
                let (mut conn, server) = plain(region, u64::from(region))?;
                servers.push(server);
                (conn.last_rx, conn.last_used, conn.since) = (t0, t0, t0);
                (conn.bulk, conn.home) = (t0, region == 1);
                st.conns.push(conn);
            }
            st.home = 1;
            st.preferred = 1;
            st.conns[0].rbuf.reserve(64 * 1024);
            let ping = st.next_deadline(t0).ok_or(io::ErrorKind::NotFound)?;
            assert_eq!(ping, t0 + PING_AFTER + ms);
            st.maintain(ping);
            assert!(st.conns.iter().all(|c| c.pinged == Some(ping)));
            assert_eq!(st.next_deadline(ping), Some(ping + PONG_WAIT + ms));
            let answered = ping + Duration::from_secs(1);
            for c in &mut st.conns {
                (c.last_rx, c.pinged) = (answered, None);
            }
            let idle = st.next_deadline(answered).ok_or(io::ErrorKind::NotFound)?;
            assert_eq!(idle, t0 + IDLE_CLOSE + ms);
            st.maintain(idle);
            assert_eq!(st.conns.len(), 1, "the idle non-home connection closed");
            st.publish_home();
            assert!(shared.live.connected(st.conns[0].region));
            assert_eq!(st.dials.values().filter(|d| d.idle_closed).count(), 1);
            assert_eq!(st.conns[0].rbuf.capacity(), 0, "idle home buffer released");
            let ping = st.next_deadline(idle).ok_or(io::ErrorKind::NotFound)?;
            assert_eq!(ping, answered + PING_AFTER + ms);
            st.maintain(ping);
            let dead = st.next_deadline(ping).ok_or(io::ErrorKind::NotFound)?;
            assert_eq!(dead, ping + PONG_WAIT + ms);
            st.maintain(
                dead.checked_sub(ms * 2)
                    .ok_or(io::ErrorKind::InvalidInput)?,
            );
            assert_eq!(st.conns.len(), 1);
            dialing(st, 1);
            st.maintain(dead);
            assert!(st.conns.is_empty(), "no pong in time");
            let (mut conn, server) = plain(1, 3)?;
            servers.push(server);
            (conn.last_rx, conn.last_used, conn.since, conn.home) = (t0, t0, t0, true);
            st.conns.push(conn);
            assert_eq!(
                st.next_deadline(t0 + PING_AFTER + ms),
                Some(t0 + DEAD_AFTER + ms)
            );
            st.conns.clear();
            st.dials.entry(2).or_default().fail(idle);
            let retry = st.dials[&2].next.ok_or(io::ErrorKind::NotFound)?;
            assert_eq!(st.next_deadline(idle), Some(retry));
            assert_eq!(st.next_deadline(retry), None);
            Ok(())
        })
    }

    #[test]
    fn large_buffers_go_after_a_minute_without_bulk_data() -> io::Result<()> {
        in_state(|st| {
            let t0 = Instant::now();
            let late = t0 + IDLE_CLOSE * 2;
            // Only receives, then only a little traffic.
            for (last_used, bulk, kept) in [(t0, late, true), (late, t0, false)] {
                let (mut conn, _server) = plain(1, 1)?;
                (conn.home, conn.last_rx) = (true, late);
                (conn.last_used, conn.bulk) = (last_used, bulk);
                conn.rbuf = Vec::with_capacity(BUF_KEEP * 2);
                st.conns.push(conn);
                st.maintain(late);
                assert_eq!(st.conns[0].rbuf.capacity() > BUF_KEEP, kept);
                st.conns.clear();
            }
            Ok(())
        })
    }

    #[test]
    fn the_last_connection_slot_is_the_homes() -> io::Result<()> {
        in_state(|st| {
            st.home = 1;
            let mut servers = Vec::new();
            for region in 2..=15 {
                let (conn, server) = plain(region, u64::from(region))?;
                st.conns.push(conn);
                servers.push(server);
            }
            assert!(st.room(16) && st.room(1));
            let gate = dialing(st, 16);
            assert_eq!(st.conns.len() + st.inflight, MAX_CONNS - 1);
            assert!(!st.room(17));
            assert!(st.room(1));
            let home = dialing(st, 1);
            assert!(!st.room(17) && !st.room(1));
            let now = Instant::now();
            let (conn, server) = plain(1, 1)?;
            servers.push(server);
            st.dialed(1, &home, Ok(conn), now);
            assert!(!st.room(17));
            st.dialed(16, &gate, Err(io::ErrorKind::TimedOut.into()), now);
            assert_eq!(st.conns.len() + st.inflight, MAX_CONNS - 1);
            assert!(st.room(17));
            st.conns.retain(|c| c.region != 1);
            assert!(st.room(17));
            let _other = dialing(st, 17);
            assert!(!st.room(18));
            assert!(st.room(1));
            Ok(())
        })
    }

    #[test]
    fn the_rx_ring_is_released_after_a_quiet_spell() -> io::Result<()> {
        let (shared, ends) = shared()?;
        with_state(&shared, |st| {
            let peer = private(2).public_key();
            let t0 = Instant::now();
            st.release_idle_ring(t0);
            assert!(shared.rx.push_tagged(0, &peer, b"packet"));
            assert!(ends.rx.pop_tagged(|_, _, _| ()));
            st.release_idle_ring(t0 + RING_IDLE);
            st.release_idle_ring(t0 + RING_IDLE + RING_IDLE / 2);
            assert!(shared.rx.release_idle());
            assert!(shared.rx.push_tagged(0, &peer, b"packet"));
            assert!(ends.rx.pop_tagged(|_, _, _| ()));
            st.release_idle_ring(t0 + 3 * RING_IDLE);
            st.release_idle_ring(t0 + 4 * RING_IDLE);
            assert!(!shared.rx.release_idle());
            Ok(())
        })
    }

    #[test]
    fn dials_cancelled_by_underlay_or_map_changes_are_dropped() -> io::Result<()> {
        in_state(|st| {
            st.map = two_regions();
            let now = Instant::now();
            let old = dialing(st, 1);
            st.dials.entry(1).or_default().no_route = Some(now);
            st.restart();
            assert!(!old.is_open() && st.dials.is_empty());
            let fresh = dialing(st, 1);
            let (conn, _server) = plain(1, 0)?;
            st.dialed(1, &old, Ok(conn), now);
            assert!(st.conns.is_empty());
            assert_eq!(st.inflight, 1);
            let mut map = (*st.map).clone();
            map.regions.get_mut(&1).ok_or(io::ErrorKind::NotFound)?.name = "edited".into();
            let (sender, commands) = mpsc::sync_channel(1);
            sender.send(()).map_err(io::Error::other)?;
            *st.shared.updates.lock().unwrap() = Updates {
                map: Some(Arc::new(map)),
                ..Updates::default()
            };
            assert!(st.commands(&commands));
            assert!(!fresh.is_open());
            let (conn, _server) = plain(1, 0)?;
            st.dialed(1, &fresh, Ok(conn), now);
            assert!(st.conns.is_empty());
            assert_eq!(st.inflight, 0);
            let gate = dialing(st, 1);
            let (conn, _server) = plain(1, 0)?;
            st.dialed(1, &gate, Ok(conn), now);
            assert_eq!(st.conns.len(), 1);
            Ok(())
        })
    }

    #[test]
    fn stun_only_avoided_and_no_home_regions_are_never_home() -> io::Result<()> {
        in_state(|st| {
            let mut map = (*two_regions()).clone();
            for node in map
                .regions
                .get_mut(&1)
                .into_iter()
                .flat_map(|r| r.nodes.iter_mut())
            {
                node.stun_only = true;
            }
            map.regions
                .get_mut(&2)
                .ok_or(io::ErrorKind::NotFound)?
                .avoid = true;
            st.map = Arc::new(map.clone());
            st.preferred = 1;
            assert_eq!(st.pick_home(Instant::now()), 0);
            map.regions
                .get_mut(&2)
                .ok_or(io::ErrorKind::NotFound)?
                .avoid = false;
            st.map = Arc::new(map);
            assert_eq!(st.pick_home(Instant::now()), 2);
            let mut map = (*two_regions()).clone();
            map.regions
                .get_mut(&1)
                .ok_or(io::ErrorKind::NotFound)?
                .no_measure_no_home = true;
            st.map = Arc::new(map);
            assert_eq!(st.pick_home(Instant::now()), 2);
            Ok(())
        })
    }

    #[test]
    fn a_home_is_kept_when_every_region_has_failed() -> io::Result<()> {
        in_state(|st| {
            st.map = two_regions();
            st.preferred = 1;
            let now = Instant::now();
            for region in [1, 2] {
                let dial = st.dials.entry(region).or_default();
                (dial.failures, dial.failed_at) = (FAILS_BEFORE_FALLBACK, Some(now));
                assert!(!st.usable(region, now));
            }
            assert_ne!(st.pick_home(now), 0);
            Ok(())
        })
    }

    #[test]
    fn frame_queue_checks_the_whole_frame_before_writing() {
        let mut out = vec![0; MAX_PENDING - frame::HEADER - 8];
        assert!(queue(&mut out, 0, frame::PONG, &[&[1; 8]]));
        assert_eq!(out.len(), MAX_PENDING);
        assert!(!queue(&mut out, 0, frame::PONG, &[&[2; 8]]));
        assert_eq!(&out[out.len() - 8..], &[1; 8]);
        out.clear();
        assert!(!queue(
            &mut out,
            0,
            frame::SEND_PACKET,
            &[&vec![0; frame::MAX_FRAME + 1]]
        ));
        assert_eq!(out, [] as [u8; 0]);
    }

    fn numbered(conn: &mut Conn, next: &mut u32) -> bool {
        let peer = private(7).public_key();
        let body = [next.to_be_bytes().as_slice(), &[0; 996]].concat();
        let queued = conn.queue(frame::SEND_PACKET, &[peer.bytes(), &body]);
        *next += u32::from(queued);
        queued
    }

    #[test]
    fn a_partially_flushed_backlog_keeps_order_and_the_pending_limit() -> io::Result<()> {
        use rustix::net::sockopt;
        let (mut conn, mut server) = plain(1, 1)?;
        // Small socket buffers: one flush takes only a part of the backlog.
        sockopt::set_socket_send_buffer_size(&conn.tcp, 4096)?;
        sockopt::set_socket_recv_buffer_size(&server, 4096)?;
        let mut next = 0;
        while numbered(&mut conn, &mut next) {}
        let full = conn.wbuf.len();
        assert!(conn.flush()?);
        assert!(
            conn.wpos > 0 && conn.wpos < full / 2,
            "{} of {full}",
            conn.wpos
        );
        assert!(numbered(&mut conn, &mut next));
        assert!(conn.wbuf.len() > full);
        assert!(conn.wbuf.len() - conn.wpos <= MAX_PENDING);
        // Room again, or delayed ACKs on tiny windows slow the rest to a crawl.
        sockopt::set_socket_send_buffer_size(&conn.tcp, 1 << 20)?;
        sockopt::set_socket_recv_buffer_size(&server, 1 << 20)?;
        let reader = std::thread::spawn(move || -> io::Result<Vec<u32>> {
            let mut seen = Vec::new();
            let mut frame = [0; frame::HEADER + 32 + 1000];
            while server.read_exact(&mut frame).is_ok() {
                let mut n = [0; 4];
                n.copy_from_slice(&frame[frame::HEADER + 32..][..4]);
                seen.push(u32::from_be_bytes(n));
            }
            Ok(seen)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        while next < 2000 && Instant::now() < deadline {
            while next < 2000 && numbered(&mut conn, &mut next) {}
            conn.flush()?;
            assert!(conn.wpos <= conn.wbuf.len() - conn.wpos || conn.wpos == 0);
        }
        while conn.wants_write() && Instant::now() < deadline {
            conn.flush()?;
        }
        assert!(!conn.wants_write());
        conn.tcp.shutdown(std::net::Shutdown::Write)?;
        let seen = reader
            .join()
            .map_err(|_| io::Error::other("reader panicked"))??;
        assert_eq!(seen, (0..next).collect::<Vec<_>>());
        Ok(())
    }

    #[test]
    fn health_is_per_connection_and_logged_on_change() -> io::Result<()> {
        let (mut a, _sa) = plain(1, 1)?;
        let (mut b, _sb) = plain(2, 2)?;
        let t0 = Instant::now();
        let mut lines = Vec::new();
        for i in 0..10 {
            let now = t0 + Duration::from_secs(i);
            lines.extend(a.health.update("a", now));
            lines.extend(b.health.update("", now));
        }
        lines.extend(a.health.update("", t0 + Duration::from_secs(20)));
        assert_eq!(lines, [tracing::Level::WARN, tracing::Level::INFO]);
        assert_eq!(a.health.text, "");
        let long = "x".repeat(300);
        assert_eq!(b.health.update(&long, t0), Some(tracing::Level::WARN));
        assert_eq!(b.health.text.len(), HEALTH_MAX);
        let later = t0 + Duration::from_secs(1);
        assert_eq!(b.health.update("y", later), None);
        assert_eq!(b.health.text, "y");
        assert_eq!(b.health.due(), Some(t0 + HEALTH_LOG_EVERY));
        let due = t0 + HEALTH_LOG_EVERY;
        assert_eq!(b.health.flush(due), Some(tracing::Level::WARN));
        assert_eq!(b.health.due(), None);
        let (mut c, _sc) = plain(3, 3)?;
        assert_eq!(c.health.update("p", t0), Some(tracing::Level::WARN));
        assert_eq!(c.health.update("", t0 + Duration::from_secs(5)), None);
        assert_eq!(c.health.flush(due), Some(tracing::Level::INFO));
        assert_eq!(c.health.update("q", due + Duration::from_secs(1)), None);
        assert_eq!(c.health.update("", due + Duration::from_secs(2)), None);
        assert_eq!(c.health.flush(due + HEALTH_LOG_EVERY), None);
        in_state(|st| {
            let (mut conn, _s) = plain(1, 1)?;
            (conn.last_rx, conn.last_used) = (t0, t0);
            conn.home = true;
            st.home = 1;
            assert_eq!(conn.health.update("p", t0), Some(tracing::Level::WARN));
            assert_eq!(conn.health.update("", t0 + Duration::from_secs(1)), None);
            st.conns.push(conn);
            assert_eq!(st.next_deadline(t0), Some(due));
            st.maintain(due);
            assert_eq!(st.conns[0].health.due(), None);
            Ok(())
        })
    }

    #[test]
    fn a_server_that_never_reads_is_closed_as_a_stalled_write() -> io::Result<()> {
        use rustix::net::sockopt;
        in_state(|st| {
            let t0 = Instant::now();
            let (mut conn, server) = plain(1, 1)?;
            sockopt::set_socket_send_buffer_size(&conn.tcp, 4096)?;
            sockopt::set_socket_recv_buffer_size(&server, 4096)?;
            conn.since = t0;
            st.conns.push(conn);
            let mut next = 0;
            for _ in 0..1000 {
                while numbered(&mut st.conns[0], &mut next) {}
                st.flush(t0);
                if st.conns[0].blocked_since.is_some() {
                    break;
                }
            }
            assert_eq!(st.conns[0].blocked_since, Some(t0));
            let ms = Duration::from_millis(1);
            assert!(
                st.next_deadline(t0)
                    .is_some_and(|t| t <= t0 + WRITE_STALL + ms)
            );
            st.flush(t0 + WRITE_STALL.saturating_sub(ms));
            assert_eq!(st.conns.len(), 1);
            st.flush(t0 + WRITE_STALL);
            assert!(st.conns.is_empty());
            assert_eq!(st.dials.get(&1).map_or(0, |d| d.failures), 0);
            // TCP rides out a short blackout or an LTE handover.
            const { assert!(WRITE_STALL.as_secs() >= 20) };
            drop(server);
            Ok(())
        })
    }

    #[test]
    fn a_preferred_note_that_did_not_fit_is_retried() -> io::Result<()> {
        let (mut conn, _server) = plain(1, 0)?;
        conn.wbuf.resize(MAX_PENDING + 1, 0);
        conn.note(Some(1));
        assert_eq!(conn.note, Some(1));
        conn.wbuf.clear();
        conn.note(None);
        assert_eq!(conn.note, None);
        assert_eq!(conn.wbuf.first(), Some(&frame::NOTE_PREFERRED));
        Ok(())
    }

    #[test]
    fn regions_without_a_routable_family_are_skipped_not_failed() -> io::Result<()> {
        let node = DerpNode {
            name: "900a".into(),
            ipv4: Some("192.0.2.1".parse().map_err(io::Error::other)?),
            ..node("", false)
        };
        let v6_only: fn(SocketAddr) -> bool = |a| a.is_ipv6();
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = connect_until(
            1,
            &[node],
            &private(1),
            &TlsConfig::new(&client_config()?),
            (deadline, v6_only),
            &Gate::default(),
        )
        .err()
        .ok_or_else(|| io::Error::other("connected without a route"))?;
        assert!(no_route(&error), "{error}");
        in_state(|st| {
            st.map = two_regions();
            st.preferred = 1;
            let now = Instant::now();
            for _ in 0..=FAILS_BEFORE_FALLBACK {
                let gate = dialing(st, 1);
                st.dialed(
                    1,
                    &gate,
                    Err(io::Error::new(io::ErrorKind::AddrNotAvailable, NoRoute)),
                    now,
                );
            }
            let dial = st.dials.get(&1).ok_or(io::ErrorKind::NotFound)?;
            assert_eq!(dial.failures, 0);
            assert_eq!(dial.next, Some(now + NO_ROUTE_RETRY));
            assert_eq!(st.pick_home(now), 2);
            assert_eq!(
                st.pick_home(now + FAILURE_MEMORY + Duration::from_secs(1)),
                1
            );
            Ok(())
        })
    }

    #[test]
    fn derp_dns_fallback_is_per_family() -> io::Result<()> {
        let mut node = node("derp.test", true);
        let v4: SocketAddr = "192.0.2.1:443".parse().map_err(io::Error::other)?;
        let v6: SocketAddr = "[2001:db8::1]:443".parse().map_err(io::Error::other)?;
        let limits: (_, fn(_) -> _) = (Instant::now(), |_| true);
        let dns = |_| Ok(vec![v4, v6]);
        node.ipv6 = Some("2001:db8::9".parse().map_err(io::Error::other)?);
        node.ipv6_dns = false;
        let got = node_addrs(&node, 443, limits, dns)?;
        assert_eq!(got.len(), 2);
        assert_eq!(got[1], v4);
        node.ipv4_dns = false;
        assert_eq!(node_addrs(&node, 443, limits, dns)?.len(), 1);
        node.ipv6 = None;
        (node.ipv4_dns, node.ipv6_dns) = (true, true);
        assert_eq!(node_addrs(&node, 443, limits, dns)?, [v6, v4]);
        node.ipv4 = Some("192.0.2.7".parse().map_err(io::Error::other)?);
        let failing = |_| Err(io::Error::other("no DNS"));
        assert_eq!(node_addrs(&node, 443, limits, failing)?.len(), 1);
        node.ipv4 = None;
        assert!(node_addrs(&node, 443, limits, failing).is_err());
        Ok(())
    }

    #[test]
    fn a_routable_address_from_the_map_bounds_the_lookup() -> io::Result<()> {
        let mut node = node("derp.test", true);
        let deadline = Instant::now() + Duration::from_secs(600);
        let until = |node: &DerpNode, routable: fn(SocketAddr) -> bool| {
            let mut until = None;
            let _ = node_addrs(node, 443, (deadline, routable), |t| {
                until = Some(t);
                Err(io::ErrorKind::TimedOut.into())
            });
            until.ok_or_else(|| io::Error::other("no lookup"))
        };
        assert_eq!(until(&node, |_| true)?, deadline);
        node.ipv4 = Some("192.0.2.1".parse().map_err(io::Error::other)?);
        assert!(until(&node, |_| true)? < deadline);
        assert_eq!(until(&node, |a| a.is_ipv6())?, deadline);
        Ok(())
    }

    #[test]
    fn handshake_against_scripted_server() -> io::Result<()> {
        let mut client = scripted("101 Switching Protocols");
        let key = handshake(&mut client, "derp.example", &private(1))?;
        assert_eq!(&key, private(2).public_key().bytes());
        let (kind, payload) = read_frame(&mut client, 64)?;
        assert_eq!((kind, payload), (frame::PING, vec![1; 8]));
        let end = client
            .output
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| invalid("no request"))?
            + 4;
        let request = String::from_utf8_lossy(&client.output[..end]);
        assert!(request.starts_with("GET /derp HTTP/1.1\r\nHost: derp.example\r\n"));
        assert!(
            request.contains("Upgrade: DERP\r\n") && request.contains("Connection: Upgrade\r\n")
        );
        let (kind, info) = read_frame(&mut &client.output[end..], 4096)?;
        assert_eq!(kind, frame::CLIENT_INFO);
        assert_eq!(&info[..32], private(1).public_key().bytes());
        let peer = info[..32].try_into().map_err(io::Error::other)?;
        let json = frame::server_info(&private(2), &peer, &info[32..]);
        assert_eq!(
            json.as_deref(),
            Some(&br#"{"version":2,"CanAckPings":true}"#[..])
        );
        Ok(())
    }

    #[test]
    fn handshake_rejects_refused_upgrade() {
        let error =
            handshake(&mut scripted("403 Forbidden"), "derp.example", &private(1)).unwrap_err();
        assert!(error.to_string().contains("403"), "{error}");
    }
}
