//! The mapping task: probes, maps, renews and releases on the runtime, waiting on
//! timers and sockets, so nothing here touches the packet path.
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::task::Waker;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ermine_core::rt::{self, Signal};
use ermine_core::small::lock;
use ipnet::{IpNet, Ipv4Net};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

use super::{Protocol, Report, pcp, pmp, upnp};

const LIFETIME: u32 = 7200;
const TRUST: Duration = Duration::from_secs(600);
const PROBE_EVERY: Duration = Duration::from_secs(120);
// The shortest wait before a renewal: a 4 s grant still holds.
const MIN_RENEW: Duration = Duration::from_secs(2);
const PROBE_WAIT: Duration = Duration::from_millis(1000);
const RETRANSMIT: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(1000),
];
const HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const RELEASE_TIMEOUT: Duration = Duration::from_secs(1);
// The longest that Drop waits. The cleanup on exit fits inside.
const STOP_WAIT: Duration = Duration::from_secs(3);
const RELEASE_BUDGET: Duration = Duration::from_millis(2500);
const NO_SUCH_ENTRY: u16 = 714;
const CONFLICT: u16 = 718;
const ONLY_PERMANENT: u16 = 725;
const MAX_DEBT: usize = 4;
const MAP_TIMEOUT: Duration = Duration::from_secs(60);

static JOURNAL: OnceLock<std::path::PathBuf> = OnceLock::new();
/// Journals gateway entries on tmpfs: after a crash, the next start deletes them. After a reboot,
/// they expire.
pub fn configure(path: &std::path::Path) {
    if let Some(path) = ermine_core::persist::runtime_file(path, "portmap") {
        let _ = JOURNAL.set(path);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Key {
    Pcp([u8; 12]),
    Pmp,
    Upnp(upnp::Service, u16, String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    underlay: Underlay,
    port: u16,
    key: Key,
    expires: Option<u64>,
}
impl Record {
    fn same_entry(&self, other: &Self) -> bool {
        self.underlay == other.underlay && self.port == other.port && self.key == other.key
    }

    // One router entry, even through another control URL.
    fn replaced_by(&self, live: &Self) -> bool {
        self.underlay == live.underlay
            && matches!((&self.key, &live.key), (Key::Upnp(a, port, _), Key::Upnp(b, live, _))
                if a.control.host == b.control.host && port == live)
    }

    fn covers(&self, expires: Option<u64>) -> bool {
        match (self.expires, expires) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(held), Some(new)) => held >= new,
        }
    }

    fn expired(&self, now: SystemTime) -> bool {
        self.expires.is_some_and(|until| {
            now.duration_since(UNIX_EPOCH)
                .is_ok_and(|now| now.as_secs() >= until)
        })
    }

    fn encode(&self) -> Option<String> {
        let u = self.underlay;
        let head = format!("{} {} {}", u.gateway, u.local, self.port);
        let mut line = match &self.key {
            Key::Pcp(nonce) => format!("pcp {head} {}", hex::encode(nonce)),
            Key::Pmp => format!("pmp {head}"),
            Key::Upnp(service, external, tag) => {
                let c = &service.control;
                let kind = &service.kind;
                if !kind.bytes().all(|b| b.is_ascii_graphic()) {
                    return None;
                }
                format!(
                    "upnp {head} http://{}:{}{} {kind} {external} {tag}",
                    c.host, c.port, c.path
                )
            }
        };
        if let Some(until) = self.expires {
            use std::fmt::Write as _;
            let _ = write!(line, " until={until}");
        }
        Some(line)
    }
    fn decode(line: &str) -> Option<Self> {
        let mut f: Vec<&str> = line.split(' ').collect();
        let expires = if let Some(until) = f.last()?.strip_prefix("until=") {
            let until = until.parse().ok()?;
            f.pop();
            Some(until)
        } else {
            None
        };
        let underlay = Underlay {
            gateway: f.get(1)?.parse().ok()?,
            local: f.get(2)?.parse().ok()?,
        };
        let port = f.get(3)?.parse().ok().filter(|&p| p != 0)?;
        let key = match (f[0], f.len()) {
            ("pcp", 5) => {
                let mut nonce = [0; 12];
                hex::decode_to_slice(f[4], &mut nonce).ok()?;
                Key::Pcp(nonce)
            }
            ("pmp", 4) => Key::Pmp,
            ("upnp", 8) => Key::Upnp(
                upnp::Service {
                    kind: f[5].into(),
                    control: upnp::Url::parse(f[4]).filter(|c| on_link(&underlay, c.host))?,
                },
                f[6].parse().ok()?,
                f[7].starts_with("ermine-").then(|| f[7].into())?,
            ),
            _ => return None,
        };
        Some(Self {
            underlay,
            port,
            key,
            expires,
        })
    }
}

fn lease_deadline(lifetime: Duration) -> Option<u64> {
    SystemTime::now()
        .checked_add(lifetime)?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs()
        .checked_add(1)
}

// The journal's records; None when it cannot be read, so nothing may overwrite it.
fn load_debt() -> Option<Vec<Record>> {
    let Some(journal) = JOURNAL.get() else {
        return Some(Vec::new());
    };
    let bytes = match ermine_core::state::read_private(journal, 4096) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(e) => {
            tracing::warn!("portmap: cleanup journal: {e}, not mapping");
            return None;
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let records = parse_debt(&text);
    if records.is_none() {
        tracing::warn!("portmap: damaged cleanup journal, not mapping");
    }
    records
}
fn parse_debt(text: &str) -> Option<Vec<Record>> {
    if text.lines().count() > MAX_DEBT {
        return None;
    }
    text.lines().map(Record::decode).collect()
}

fn save_debt(debt: &[Record]) -> io::Result<()> {
    let journal = JOURNAL
        .get()
        .ok_or_else(|| io::Error::other("no state path"))?;
    let mut text = String::new();
    for record in debt {
        text += &record.encode().ok_or(io::ErrorKind::InvalidData)?;
        text.push('\n');
    }
    ermine_core::persist::write_runtime(journal, text.as_bytes()).map(drop)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Underlay {
    pub gateway: Ipv4Addr,
    pub local: Ipv4Net,
}

pub fn classify(
    gateway: Option<(Ipv4Addr, Ipv4Addr, u32)>,
    addresses: &[(u32, IpNet)],
    tunnels: &[u32],
) -> Result<Underlay, &'static str> {
    if !ermine_core::settings::underlay_family().allows(false) {
        return Err("IPv6 only");
    }
    let (gateway, source, oif) = gateway.ok_or("no IPv4 gateway")?;
    if tunnels.contains(&oif) {
        return Err("the default route is a tunnel");
    }
    if public(source) {
        return Err("the interface has a public address");
    }
    let local = addresses
        .iter()
        .filter(|(index, _)| *index == oif)
        .find_map(|(_, net)| match net {
            IpNet::V4(net) if net.addr() == source => Some(*net),
            _ => None,
        })
        .ok_or("no address on the gateway's link")?;
    if !local.contains(&gateway)
        || gateway == local.addr()
        || (local.prefix_len() < 31 && (gateway == local.network() || gateway == local.broadcast()))
    {
        return Err("gateway off-link");
    }
    Ok(Underlay { gateway, local })
}

fn public(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && o[1] & 0xc0 == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0))
}

fn advertisable(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local())
}

fn on_link(u: &Underlay, ip: Ipv4Addr) -> bool {
    (ip.is_private() || ip.is_link_local())
        && u.local.contains(&ip)
        && ip != u.local.addr()
        && (u.local.prefix_len() >= 31 || ip != u.local.broadcast())
}

#[derive(Debug, Default)]
struct Input {
    underlay: Option<Result<Underlay, &'static str>>,
    changed: bool,
}

#[derive(Debug, Default)]
struct Shared {
    input: Mutex<Input>,
    stop: AtomicBool,
    ended: Mutex<bool>,
    end: Condvar,
}

#[derive(Debug)]
pub struct Client {
    shared: Arc<Shared>,
    wake: Waker,
}

pub struct Task {
    ended: Ended,
    signal: Signal,
    port: u16,
    lifetime: u32,
}

struct Ended(Arc<Shared>);
impl Drop for Ended {
    fn drop(&mut self) {
        *lock(&self.0.ended) = true;
        self.0.end.notify_all();
    }
}

impl Client {
    pub fn new(port: u16) -> (Self, Task) {
        // Test hook: a short lifetime shows renewal within a test's time.
        let lifetime = std::env::var("ERMINE_PORTMAP_LIFETIME")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|l| (4..=LIFETIME).contains(l))
            .unwrap_or(LIFETIME);
        let shared = Arc::new(Shared::default());
        let signal = Signal::new();
        let client = Self {
            shared: Arc::clone(&shared),
            wake: signal.waker(),
        };
        let task = Task {
            ended: Ended(shared),
            signal,
            port,
            lifetime,
        };
        (client, task)
    }
    pub fn set_underlay(&self, underlay: Result<Underlay, &'static str>) {
        let mut input = lock(&self.shared.input);
        let changed = input.underlay != Some(underlay);
        super::fence(changed);
        if changed {
            input.underlay = Some(underlay);
            input.changed = true;
            self.wake.wake_by_ref();
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.wake.wake_by_ref();
        let ended = lock(&self.shared.ended);
        let _ = self
            .shared
            .end
            .wait_timeout_while(ended, STOP_WAIT, |ended| !*ended);
    }
}

impl Task {
    pub(crate) async fn run(self) {
        let worker = Worker::new(self.port, self.lifetime);
        worker.run(&self.ended.0, &self.signal).await;
    }
}

// Ends a step's waits once the client is dropped. None never does: the last cleanup.
#[derive(Clone, Copy)]
struct Halt<'a>(Option<(&'a AtomicBool, &'a Signal)>);
impl Halt<'_> {
    fn set(&self) -> bool {
        self.0.is_some_and(|(stop, _)| stop.load(Ordering::Acquire))
    }
    async fn wait(&self) {
        let Some((stop, signal)) = self.0 else {
            return std::future::pending().await;
        };
        while !stop.load(Ordering::Acquire) {
            signal.signaled().await;
        }
    }
}

/// RFC 6887 8.5 and RFC 6886 3.6: the server's epoch must advance with our clock.
#[derive(Debug, Default)]
struct Epoch(Option<(u32, Instant)>);
impl Epoch {
    fn observe(&mut self, server: u32, now: Instant) -> bool {
        let ok = self.0.is_none_or(|(prev, at)| {
            let (s, p) = (i64::from(server), i64::from(prev));
            if s + 1 < p {
                return false;
            }
            let sd = s - p;
            let cd = i64::try_from(now.saturating_duration_since(at).as_secs()).unwrap_or(i64::MAX);
            !(cd + 2 < sd - sd / 16 || sd + 2 < cd - cd / 16)
        });
        self.0 = Some((server, now));
        ok
    }
}

#[derive(Clone, Debug)]
struct Mapping {
    external: SocketAddrV4,
    renew: Instant,
    expires: Instant,
    record: Record,
    location: Option<upnp::Url>,
}

enum Event {
    Stop,
    Underlay(Result<Underlay, &'static str>),
    Timer,
}

#[derive(Debug)]
struct Worker {
    port: u16,
    lifetime: u32,
    underlay: Option<Underlay>,
    skipped: Option<&'static str>,
    probed: bool,
    pcp: Option<Instant>,
    pmp: Option<(Instant, Ipv4Addr)>,
    upnp: Option<(Instant, upnp::Url)>,
    pcp_epoch: Epoch,
    pmp_epoch: Epoch,
    described: Option<(upnp::Url, upnp::Service)>,
    mapping: Option<Mapping>,
    next_probe: Instant,
    failed: Option<String>,
    unreleased: Vec<String>,
    debt: Option<Vec<Record>>,
    cleanup_at: Instant,
}

impl Worker {
    fn new(port: u16, lifetime: u32) -> Self {
        Self {
            port,
            lifetime,
            underlay: None,
            skipped: None,
            probed: false,
            pcp: None,
            pmp: None,
            upnp: None,
            pcp_epoch: Epoch::default(),
            pmp_epoch: Epoch::default(),
            described: None,
            mapping: None,
            next_probe: Instant::now(),
            failed: None,
            unreleased: Vec::new(),
            debt: Some(Vec::new()),
            cleanup_at: Instant::now(),
        }
    }
    // Well within a renewal, so a restarted gateway is seen before the mapping lapses.
    fn probe_every(&self) -> Duration {
        PROBE_EVERY.min(Duration::from_secs(self.lifetime.into()) / 4)
    }
    async fn run(mut self, shared: &Shared, signal: &Signal) {
        self.debt = load_debt();
        let halt = Halt(Some((&shared.stop, signal)));
        loop {
            match self.next_event(shared, signal).await {
                Event::Stop => {
                    self.mapping = None;
                    self.cleanup(Instant::now() + RELEASE_BUDGET, Halt(None))
                        .await;
                    super::publish(Report::default(), None);
                    return;
                }
                Event::Underlay(underlay) => self.set_underlay(underlay),
                Event::Timer => (),
            }
            if self.underlay.is_some() {
                self.step(halt).await;
            }
            if self.stale() && Instant::now() >= self.cleanup_at {
                self.cleanup(Instant::now() + RELEASE_BUDGET, halt).await;
            }
            self.publish(shared);
        }
    }
    fn stale(&self) -> bool {
        let live = self.mapping.as_ref().map(|m| &m.record);
        self.debt
            .iter()
            .flatten()
            .any(|r| live.is_none_or(|live| !r.same_entry(live)))
    }
    fn deadline(&self) -> Option<Instant> {
        let cleanup = self.stale().then_some(self.cleanup_at);
        let Some(_) = self.underlay else {
            return cleanup;
        };
        let renew = self.mapping.as_ref().map(|m| m.renew);
        let at = renew.map_or(self.next_probe, |r| r.min(self.next_probe));
        Some(cleanup.map_or(at, |c| c.min(at)))
    }
    fn owe(&mut self, record: &Record) -> Result<(), String> {
        self.owe_with(record, save_debt)
    }
    fn owe_with(
        &mut self,
        record: &Record,
        save: impl FnOnce(&[Record]) -> io::Result<()>,
    ) -> Result<(), String> {
        let debt = self.debt.as_mut().ok_or("cleanup journal unreadable")?;
        let held = debt.iter().position(|r| r.same_entry(record));
        if held.is_some_and(|i| debt[i].covers(record.expires)) {
            return Ok(());
        }
        let before = debt.clone();
        if let Some(i) = held {
            debt[i] = record.clone();
        } else {
            // A router that refuses to delete a permanent entry must not end port mapping.
            if debt.len() >= MAX_DEBT {
                let live = self.mapping.as_ref().map(|m| &m.record);
                // Give up first an entry that expires by itself.
                let (oldest, _) = (debt.iter().enumerate())
                    .filter(|(_, r)| !live.is_some_and(|live| r.same_entry(live)))
                    .min_by_key(|(_, r)| r.expires.is_none())
                    .ok_or("earlier mappings await cleanup")?;
                let left = debt.remove(oldest);
                tracing::warn!(
                    "portmap: {} {} stays on the router",
                    left.key.protocol().name(),
                    left.port
                );
            }
            debt.push(record.clone());
        }
        save(debt).map_err(|e| {
            *debt = before;
            format!("cleanup journal: {e}")
        })
    }
    fn previous(&self, p: Protocol) -> Option<&Mapping> {
        self.mapping
            .as_ref()
            .filter(|m| m.record.key.protocol() == p)
    }

    fn request(&mut self, u: &Underlay, key: Key, expires: Option<u64>) -> Result<Record, String> {
        let mut record = Record {
            underlay: *u,
            port: self.port,
            key,
            expires,
        };
        self.request_with(&mut record, save_debt)?;
        Ok(record)
    }
    fn request_with(
        &mut self,
        record: &mut Record,
        save: impl FnOnce(&[Record]) -> io::Result<()>,
    ) -> Result<(), String> {
        let held = self.debt.iter().flatten().find(|r| r.same_entry(record));
        if let Some(held) = held.filter(|h| h.covers(record.expires)) {
            record.expires = held.expires;
            return Ok(());
        }
        // Longer than the lease, so that few renewals rewrite the journal.
        let ahead = u64::from(self.lifetime);
        record.expires = record.expires.map(|until| until.saturating_add(ahead));
        self.owe_with(record, save)
    }
    async fn cleanup(&mut self, deadline: Instant, halt: Halt<'_>) {
        let Some(debt) = self.debt.take() else {
            return;
        };
        let live = self.mapping.as_ref().map(|m| &m.record);
        let before = debt.len();
        let (mut kept, mut failures) = (Vec::new(), Vec::new());
        for record in debt {
            let name = record.key.protocol().name();
            if live.is_some_and(|live| record.same_entry(live)) {
                kept.push(record);
                continue;
            }
            if record.expired(SystemTime::now())
                || live.is_some_and(|live| record.replaced_by(live))
            {
                continue;
            }
            if Instant::now() >= deadline {
                kept.push(record);
                continue;
            }
            match release(&record, deadline, halt).await {
                Ok(()) => tracing::info!("portmap: released {name} {}", record.port),
                Err(error) => {
                    failures.push(format!("{name} {}: {error}", record.port));
                    kept.push(record);
                }
            }
        }
        if kept.len() != before
            && let Err(e) = save_debt(&kept)
        {
            tracing::warn!("portmap: cleanup journal: {e}");
        }
        self.debt = Some(kept);
        if !failures.is_empty() && self.unreleased != failures {
            tracing::warn!("portmap: release {}", failures.join("; "));
        }
        self.unreleased = failures;
        self.cleanup_at = Instant::now() + self.probe_every();
    }
    // Stop, a new underlay, or the next deadline; without one only a wake ends the wait.
    async fn next_event(&self, shared: &Shared, signal: &Signal) -> Event {
        loop {
            if shared.stop.load(Ordering::Acquire) {
                return Event::Stop;
            }
            let changed = {
                let mut input = lock(&shared.input);
                std::mem::take(&mut input.changed)
                    .then_some(input.underlay)
                    .flatten()
            };
            if let Some(underlay) = changed {
                return Event::Underlay(underlay);
            }
            match self.deadline() {
                Some(at) if at <= Instant::now() => return Event::Timer,
                Some(at) => tokio::select! {
                    () = signal.signaled() => (),
                    () = sleep_until(at) => (),
                },
                None => signal.signaled().await,
            }
        }
    }
    fn set_underlay(&mut self, underlay: Result<Underlay, &'static str>) {
        let next = underlay.ok();
        if next != self.underlay {
            *self = Self {
                underlay: next,
                debt: self.debt.take(),
                ..Self::new(self.port, self.lifetime)
            };
        }
        let skipped = underlay.err();
        if skipped != self.skipped {
            if let Some(reason) = skipped {
                tracing::info!("portmap: not mapping: {reason}");
            }
            self.skipped = skipped;
        }
    }
    async fn step(&mut self, halt: Halt<'_>) {
        let probed = Instant::now() >= self.next_probe;
        if probed {
            self.probe(halt).await;
            self.next_probe = Instant::now() + self.probe_every();
        }
        let due = match &self.mapping {
            None => probed,
            Some(m) => Instant::now() >= m.renew,
        };
        if due && !halt.set() {
            self.map(halt).await;
        }
    }
    fn publish(&self, shared: &Shared) {
        let now = Instant::now();
        let recent = |at: Option<Instant>| Some(at.is_some_and(|t| now.duration_since(t) < TRUST));
        let mut report = if self.underlay.is_none() || !self.probed {
            Report {
                skipped: self.skipped,
                ..Report::default()
            }
        } else {
            Report {
                skipped: None,
                upnp: recent(self.upnp.as_ref().map(|u| u.0)),
                pmp: recent(self.pmp.map(|p| p.0)),
                pcp: recent(self.pcp),
                mapping: self
                    .mapping
                    .as_ref()
                    .filter(|m| advertisable(*m.external.ip()))
                    .map(|m| (m.external, m.record.key.protocol())),
            }
        };
        let input = lock(&shared.input);
        if input.changed {
            report.mapping = None;
        }
        super::publish(report, self.mapping.as_ref().map(|m| m.expires.into_std()));
    }

    // Records what answered; a restarted gateway or a moved device means mapping again.
    async fn probe(&mut self, halt: Halt<'_>) {
        let Some(u) = self.underlay else {
            return;
        };
        match probe_round(&u, halt).await {
            Ok(found) => self.probed(&u, found),
            Err(error) => tracing::warn!("portmap: probe socket: {error}"),
        }
    }
    fn probed(&mut self, u: &Underlay, (pcp, pmp, ssdp): Found) {
        let now = Instant::now();
        self.probed = true;
        if let Some(epoch) = pcp {
            self.pcp = Some(now);
            if !self.pcp_epoch.observe(epoch, now) {
                self.lost(Protocol::Pcp, now);
            }
        }
        if let Some((epoch, ip)) = pmp {
            self.pmp = Some((now, ip));
            if !self.pmp_epoch.observe(epoch, now) {
                self.lost(Protocol::Pmp, now);
            }
            if let Some(m) = self
                .mapping
                .as_mut()
                .filter(|m| m.record.key.protocol() == Protocol::Pmp)
                && *m.external.ip() != ip
            {
                m.external.set_ip(ip);
            }
        }
        if let Some(url) = ssdp {
            if let Some(m) = self.previous(Protocol::Upnp)
                && m.location.as_ref() != Some(&url)
            {
                self.lost(Protocol::Upnp, now);
            }
            self.upnp = Some((now, url));
        }
        tracing::debug!(
            gateway = %u.gateway,
            pcp = self.pcp.is_some(),
            pmp = ?self.pmp.map(|p| p.1),
            upnp = ?self.upnp.as_ref().map(|u| &u.1),
            "portmap probe"
        );
    }
    fn lost(&mut self, protocol: Protocol, now: Instant) {
        if let Some(m) = self
            .mapping
            .as_mut()
            .filter(|m| m.record.key.protocol() == protocol)
        {
            tracing::warn!(
                "portmap: the gateway lost {} {}, mapping again",
                protocol.name(),
                m.external
            );
            m.renew = now;
        }
    }

    async fn map(&mut self, halt: Halt<'_>) {
        let Some(u) = self.underlay else {
            return;
        };
        let now = Instant::now();
        let recent = |at: Instant| now.duration_since(at) < TRUST;
        let mut order = Vec::new();
        if self.pcp.is_some_and(recent) {
            order.push(Protocol::Pcp);
        }
        if self.pmp.is_some_and(|p| recent(p.0)) {
            order.push(Protocol::Pmp);
        }
        if self.upnp.as_ref().is_some_and(|p| recent(p.0)) {
            order.push(Protocol::Upnp);
        }
        let mut errors = Vec::new();
        for protocol in order {
            if halt.set() {
                return;
            }
            let result = match protocol {
                Protocol::Pcp => self.map_pcp(&u, halt).await,
                Protocol::Pmp => self.map_pmp(&u, halt).await,
                Protocol::Upnp => self.map_upnp(&u, halt).await,
            };
            match result {
                Ok(next) => {
                    let previous = self.mapping.take();
                    self.cleanup_at = Instant::now();
                    if previous.as_ref().is_none_or(|p| {
                        p.external != next.external
                            || p.record.key.protocol() != next.record.key.protocol()
                    }) {
                        tracing::info!(
                            "portmap: {} maps UDP {} to {}, lifetime {} s",
                            protocol.name(),
                            self.port,
                            next.external,
                            (next.expires.saturating_duration_since(Instant::now())
                                + Duration::from_millis(500))
                            .as_secs()
                        );
                    }
                    self.failed = None;
                    self.mapping = Some(next);
                    return;
                }
                Err(error) => errors.push(format!("{}: {error}", protocol.name())),
            }
        }
        self.cleanup_at = Instant::now();
        let failed = errors.join("; ");
        if !errors.is_empty() && self.failed.as_ref() != Some(&failed) {
            tracing::warn!("portmap: mapping failed: {failed}");
        }
        self.failed = (!errors.is_empty()).then_some(failed);
        let now = Instant::now();
        let retry = self.probe_every() / 4;
        if let Some(m) = self.mapping.as_mut() {
            if now + retry >= m.expires {
                tracing::info!(
                    "portmap: {} {} expired",
                    m.record.key.protocol().name(),
                    m.external
                );
                self.mapping = None;
            } else {
                m.renew = now + retry;
            }
        }
    }
    fn granted(&self, protocol: Protocol, granted: u32) -> Result<(Instant, Instant), String> {
        if granted == 0 {
            return Err("zero lifetime".into());
        }
        let now = Instant::now();
        let full = Duration::from_secs(granted.min(self.lifetime).into());
        let mut renew = (full / 2).max(MIN_RENEW);
        // UPnP has no epoch to show a gateway restart or a new external address.
        if protocol == Protocol::Upnp {
            renew = renew.min(TRUST);
        }
        Ok((now + renew, now + full))
    }
    fn record_grant(
        &mut self,
        mut record: Record,
        granted: Option<u32>,
        external: SocketAddrV4,
        location: Option<upnp::Url>,
    ) -> Result<Mapping, String> {
        let (renew, expires) =
            self.granted(record.key.protocol(), granted.unwrap_or(self.lifetime))?;
        record.expires = granted.and_then(|s| lease_deadline(Duration::from_secs(s.into())));
        self.owe(&record)?;
        Ok(Mapping {
            external,
            renew,
            expires,
            record,
            location,
        })
    }
    async fn map_pcp(&mut self, u: &Underlay, halt: Halt<'_>) -> Result<Mapping, String> {
        // The journal still has the nonce after a lost link or a crash. With another one the
        // gateway refuses the port, or the cleanup of the old entry deletes the new one.
        let kept = self.debt.iter().flatten().find_map(|r| match r.key {
            Key::Pcp(nonce) if r.underlay == *u && r.port == self.port => Some(nonce),
            _ => None,
        });
        let mut nonce = kept.unwrap_or_default();
        if kept.is_none() {
            ermine_crypto::random::fill(&mut nonce).map_err(|e| e.to_string())?;
        }
        let previous = self.previous(Protocol::Pcp);
        let suggest = previous.map_or((Ipv4Addr::UNSPECIFIED, self.port), |m| {
            (*m.external.ip(), m.external.port())
        });
        let renewing = previous.is_some();
        let record = self.request(
            u,
            Key::Pcp(nonce),
            lease_deadline(Duration::from_secs(self.lifetime.into()) + MAP_TIMEOUT),
        )?;
        let request = pcp::map(&nonce, u.local.addr(), self.port, suggest, self.lifetime);
        let port = self.port;
        let response = exchange(u, pcp::PORT, &request, soon(), halt, |b| {
            pcp::parse(b).filter(|r| {
                r.opcode == pcp::MAP
                    && (r.result != 0 || r.map.is_some_and(|m| m.0 == nonce && m.1 == port))
            })
        })
        .await?;
        if !self.pcp_epoch.observe(response.epoch, Instant::now()) && renewing {
            tracing::info!("portmap: the PCP server restarted");
        }
        let Some((_, _, ip, external)) = response.map else {
            return Err(format!("result code {}", response.result));
        };
        if ip.is_unspecified() || external == 0 {
            return Err("no external address".into());
        }
        self.record_grant(
            record,
            Some(response.lifetime),
            SocketAddrV4::new(ip, external),
            None,
        )
    }
    async fn map_pmp(&mut self, u: &Underlay, halt: Halt<'_>) -> Result<Mapping, String> {
        let ip = self
            .pmp
            .map(|p| p.1)
            .filter(|ip| !ip.is_unspecified())
            .ok_or("no external address")?;
        let previous = self.previous(Protocol::Pmp);
        let suggest = previous.map_or(self.port, |m| m.external.port());
        let record = self.request(
            u,
            Key::Pmp,
            lease_deadline(Duration::from_secs(self.lifetime.into()) + MAP_TIMEOUT),
        )?;
        let request = pmp::map(self.port, suggest, self.lifetime);
        let port = self.port;
        let answer = exchange(u, pcp::PORT, &request, soon(), halt, |b| {
            match pmp::parse(b) {
                Some(pmp::Response::Map {
                    result,
                    epoch,
                    internal,
                    external,
                    lifetime,
                }) if internal == port => Some((result, epoch, external, lifetime)),
                _ => None,
            }
        });
        let (result, epoch, external, lifetime) = answer.await?;
        let _ = self.pmp_epoch.observe(epoch, Instant::now());
        if result != 0 {
            return Err(format!("result code {result}"));
        }
        if external == 0 {
            return Err("no external port".into());
        }
        self.record_grant(
            record,
            Some(lifetime),
            SocketAddrV4::new(ip, external),
            None,
        )
    }
    async fn map_upnp(&mut self, u: &Underlay, halt: Halt<'_>) -> Result<Mapping, String> {
        let location = self
            .upnp
            .as_ref()
            .map(|p| p.1.clone())
            .ok_or("no gateway device")?;
        // Taken, so that a service that fails is looked up again: the gateway can have another now.
        let services = match self.described.take() {
            Some((at, service)) if at == location => vec![service],
            _ => {
                let (status, body) = http(&location, None, HTTP_TIMEOUT, halt)
                    .await
                    .map_err(|e| format!("description: {e}"))?;
                if status != 200 {
                    return Err(format!("description: HTTP {status}"));
                }
                let text = String::from_utf8_lossy(&body);
                let mut services = upnp::find_services(&text, &location);
                services.retain(|s| on_link(u, s.control.host));
                services
            }
        };
        let (service, ip) = connected(services, halt).await?;
        self.described = Some((location.clone(), service.clone()));
        let previous = self.previous(Protocol::Upnp);
        let mut external = previous.map_or(self.port, |m| m.external.port());
        let tag = if let Some(Key::Upnp(_, _, tag)) = previous.map(|m| &m.record.key) {
            tag.clone()
        } else {
            let mut r = [0u8; 8];
            ermine_crypto::random::fill(&mut r).map_err(|e| e.to_string())?;
            format!("ermine-{}", hex::encode(r))
        };
        let (internal, client) = (self.port.to_string(), u.local.addr().to_string());
        let mut lease = self.lifetime;
        let mut tries = 0;
        let record = loop {
            tries += 1;
            let record = self.request(
                u,
                Key::Upnp(service.clone(), external, tag.clone()),
                (lease != 0)
                    .then(|| lease_deadline(Duration::from_secs(lease.into()) + HTTP_TIMEOUT))
                    .flatten(),
            )?;
            let (port, lease_text) = (external.to_string(), lease.to_string());
            let fields = [
                ("NewRemoteHost", ""),
                ("NewExternalPort", &port),
                ("NewProtocol", "UDP"),
                ("NewInternalPort", &internal),
                ("NewInternalClient", &client),
                ("NewEnabled", "1"),
                ("NewPortMappingDescription", &tag),
                ("NewLeaseDuration", &lease_text),
            ];
            match soap(&service, "AddPortMapping", &fields, HTTP_TIMEOUT, halt).await {
                Ok(_) => break record,
                Err(error)
                    if tries < 3
                        && error.ends_with(&format!("fault {ONLY_PERMANENT}"))
                        && lease != 0 =>
                {
                    lease = 0;
                }
                Err(error) if tries < 3 && error.ends_with(&format!("fault {CONFLICT}")) => {
                    let mut r = [0u8; 2];
                    ermine_crypto::random::fill(&mut r).map_err(|e| e.to_string())?;
                    external = 1024 + u16::from_ne_bytes(r) % (65535 - 1024);
                }
                Err(error) => return Err(error),
            }
        };
        // A permanent lease is still renewed, and deleted on exit.
        self.record_grant(
            record,
            (lease != 0).then_some(lease),
            SocketAddrV4::new(ip, external),
            Some(location),
        )
    }
}

/// The first service with an external address: a gateway lists one for each kind of WAN.
async fn connected(
    services: Vec<upnp::Service>,
    halt: Halt<'_>,
) -> Result<(upnp::Service, Ipv4Addr), String> {
    let mut error = "no WAN connection service".to_owned();
    for service in services {
        match soap(&service, "GetExternalIPAddress", &[], HTTP_TIMEOUT, halt).await {
            Ok(body) => {
                let ip = upnp::elements(&body, "NewExternalIPAddress")
                    .first()
                    .and_then(|ip| upnp::unescape(ip).parse().ok())
                    .filter(|ip: &Ipv4Addr| !ip.is_unspecified());
                if let Some(ip) = ip {
                    return Ok((service, ip));
                }
                error = "no external address".into();
            }
            Err(e) => error = e,
        }
    }
    Err(error)
}

impl Key {
    fn protocol(&self) -> Protocol {
        match self {
            Self::Pcp(_) => Protocol::Pcp,
            Self::Pmp => Protocol::Pmp,
            Self::Upnp(..) => Protocol::Upnp,
        }
    }
}

async fn release(r: &Record, deadline: Instant, halt: Halt<'_>) -> Result<(), String> {
    let (u, port) = (&r.underlay, r.port);
    match &r.key {
        Key::Pcp(nonce) => {
            let request = pcp::map(nonce, u.local.addr(), port, (Ipv4Addr::UNSPECIFIED, 0), 0);
            exchange(u, pcp::PORT, &request, deadline, halt, |b| {
                pcp::parse(b).filter(|x| {
                    x.opcode == pcp::MAP
                        && x.result == 0
                        && x.lifetime == 0
                        && x.map.is_some_and(|m| m.0 == *nonce && m.1 == port)
                })
            })
            .await
            .map(drop)
        }
        Key::Pmp => {
            exchange(u, pcp::PORT, &pmp::map(port, 0, 0), deadline, halt, |b| {
                matches!(pmp::parse(b), Some(pmp::Response::Map { result: 0, internal, lifetime: 0, .. }) if internal == port)
                    .then_some(())
            })
            .await
        }
        Key::Upnp(service, external, tag) => {
            let left =
                || RELEASE_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()));
            let external = external.to_string();
            let args = [
                ("NewRemoteHost", ""),
                ("NewExternalPort", external.as_str()),
                ("NewProtocol", "UDP"),
            ];
            let entry = soap(service, "GetSpecificPortMappingEntry", &args, left(), halt);
            let entry = match entry.await {
                Ok(entry) => entry,
                Err(e) if e.ends_with(&format!("fault {NO_SUCH_ENTRY}")) => return Ok(()),
                Err(e) => return Err(e),
            };
            let value = |name| {
                upnp::elements(&entry, name)
                    .first()
                    .map(|v| upnp::unescape(v))
            };
            if value("NewInternalClient") != Some(u.local.addr().to_string())
                || value("NewInternalPort") != Some(port.to_string())
                || value("NewPortMappingDescription").as_ref() != Some(tag)
            {
                return Ok(());
            }
            soap(service, "DeletePortMapping", &args, left(), halt)
                .await
                .map(drop)
        }
    }
}

/// What answered one round: the PCP epoch, the NAT-PMP epoch and address, the SSDP location.
type Found = (Option<u32>, Option<(u32, Ipv4Addr)>, Option<upnp::Url>);

async fn probe_round(u: &Underlay, halt: Halt<'_>) -> io::Result<Found> {
    let socket = udp(u.local.addr(), None)?;
    let _ = rustix::net::sockopt::set_ip_multicast_if(&socket, &u.local.addr());
    let gateway = SocketAddr::from((u.gateway, pcp::PORT));
    let announce = pcp::announce(u.local.addr());
    let mut seen = Seen::default();
    let start = Instant::now();
    let mut sends = [Duration::ZERO, RETRANSMIT[1]].into_iter().peekable();
    let mut buf = vec![0u8; upnp::MAX_DATAGRAM];
    loop {
        let elapsed = start.elapsed();
        if sends.peek().is_some_and(|&at| elapsed >= at) {
            let first = sends.next() == Some(Duration::ZERO);
            let search = |to| first.then_some((upnp::MSEARCH, SocketAddr::from(to)));
            let requests = [
                seen.pcp.is_none().then_some((&announce[..], gateway)),
                seen.pmp
                    .is_none()
                    .then_some((&pmp::EXTERNAL_REQUEST[..], gateway)),
                search((upnp::SSDP_GROUP, upnp::SSDP_PORT)),
                search((u.gateway, upnp::SSDP_PORT)),
            ];
            for (request, to) in requests.into_iter().flatten() {
                let _ = socket.send_to(request, to).await;
            }
        }
        if seen.all() || elapsed >= PROBE_WAIT || halt.set() {
            break;
        }
        let until = start + sends.peek().map_or(PROBE_WAIT, |&at| at.min(PROBE_WAIT));
        let received = tokio::select! {
            biased;
            () = halt.wait() => break,
            received = timeout_at(until, socket.recv_from(&mut buf)) => received,
        };
        match received {
            Ok(Ok((n, from))) => seen.take(u, &buf[..n], from),
            Ok(Err(_)) => sleep_until(until).await,
            Err(_) => (),
        }
    }
    Ok((seen.pcp, seen.pmp, seen.ssdp.map(|s| s.0)))
}

#[derive(Default)]
struct Seen {
    pcp: Option<u32>,
    pmp: Option<(u32, Ipv4Addr)>,
    ssdp: Option<(upnp::Url, bool)>,
}
impl Seen {
    fn all(&self) -> bool {
        self.pcp.is_some() && self.pmp.is_some() && self.ssdp.as_ref().is_some_and(|s| s.1)
    }
    fn take(&mut self, u: &Underlay, bytes: &[u8], from: SocketAddr) {
        if from == SocketAddr::from((u.gateway, pcp::PORT)) {
            if let Some(r) = pcp::parse(bytes) {
                if r.opcode == pcp::ANNOUNCE && r.result == 0 {
                    self.pcp = Some(r.epoch);
                }
            } else if let Some(pmp::Response::External {
                result: 0,
                epoch,
                ip,
            }) = pmp::parse(bytes)
            {
                self.pmp = Some((epoch, ip));
            }
            return;
        }
        let IpAddr::V4(sender) = from.ip() else {
            return;
        };
        if !on_link(u, sender) {
            return;
        }
        if let Some(url) = upnp::parse_ssdp(bytes).filter(|url| on_link(u, url.host)) {
            let preferred = sender == u.gateway;
            if self.ssdp.as_ref().is_none_or(|s| !s.1 && preferred) {
                self.ssdp = Some((url, preferred));
            }
        }
    }
}

// Marked IPv4 UDP socket on our address: PCP checks the client address.
fn udp(local: Ipv4Addr, peer: Option<SocketAddrV4>) -> io::Result<UdpSocket> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let socket = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    let _ = ermine_core::underlay::mark(&socket);
    rustix::net::bind(&socket, &SocketAddrV4::new(local, 0))?;
    if let Some(peer) = peer {
        rustix::net::connect(&socket, &peer)?;
    }
    UdpSocket::from_std(socket.into())
}

fn soon() -> Instant {
    Instant::now() + MAP_TIMEOUT
}

async fn exchange<T>(
    u: &Underlay,
    port: u16,
    request: &[u8],
    deadline: Instant,
    halt: Halt<'_>,
    mut accept: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T, String> {
    let socket =
        udp(u.local.addr(), Some(SocketAddrV4::new(u.gateway, port))).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; pcp::MAX];
    for wait in RETRANSMIT {
        socket.send(request).await.map_err(|e| e.to_string())?;
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let until = deadline.min(now + wait);
        loop {
            let received = tokio::select! {
                biased;
                () = halt.wait() => break,
                received = timeout_at(until, socket.recv(&mut buf)) => received,
            };
            match received {
                Ok(Ok(n)) => {
                    if let Some(answer) = accept(&buf[..n]) {
                        return Ok(answer);
                    }
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                // ICMP port unreachable: nothing listens.
                Ok(Err(e)) => return Err(e.to_string()),
                Err(_) => break,
            }
        }
        if halt.set() {
            break;
        }
    }
    Err("no answer".into())
}

async fn http(
    url: &upnp::Url,
    soap: Option<(&str, &str, &str)>,
    limit: Duration,
    halt: Halt<'_>,
) -> io::Result<(u16, Vec<u8>)> {
    let answer = async {
        let addr = SocketAddr::from((url.host, url.port));
        let connecting = ermine_core::underlay::tcp_connect_marked(addr)?;
        let mut stream = rt::connected(connecting).await?;
        stream.write_all(&upnp::request(url, soap)).await?;
        let mut buf = Vec::new();
        loop {
            buf.reserve(4096);
            if stream.read_buf(&mut buf).await? == 0 {
                break;
            }
            if buf.len() > upnp::MAX_HEADER + upnp::MAX_BODY + 1024 {
                return Err(ermine_core::small::invalid("response too large"));
            }
            if let Some((status, body, true)) = upnp::parse_response(&buf) {
                return Ok((status, body));
            }
        }
        upnp::parse_response(&buf)
            .map(|(status, body, _)| (status, body))
            .ok_or_else(|| ermine_core::small::invalid("malformed HTTP response"))
    };
    tokio::select! {
        biased;
        () = halt.wait() => Err(io::ErrorKind::Interrupted.into()),
        answer = timeout(limit, answer) => {
            answer.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        }
    }
}

async fn soap(
    service: &upnp::Service,
    action: &str,
    args: &[(&str, &str)],
    limit: Duration,
    halt: Halt<'_>,
) -> Result<String, String> {
    let body = upnp::soap(&service.kind, action, args);
    let request = Some((service.kind.as_str(), action, body.as_str()));
    let (status, response) = http(&service.control, request, limit, halt)
        .await
        .map_err(|e| format!("{action}: {e}"))?;
    let text = String::from_utf8_lossy(&response).into_owned();
    if status == 200 && upnp::fault(&text).is_none() && upnp::elements(&text, "Fault").is_empty() {
        return Ok(text);
    }
    match upnp::fault(&text) {
        Some(code) => Err(format!("{action}: HTTP {status}, fault {code}")),
        None => Err(format!("{action}: HTTP {status}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::thread::JoinHandle;

    // qemu-user rejects SO_MARK with ENOPROTOOPT; real kernels have it.
    fn unmarkable() -> bool {
        std::net::UdpSocket::bind("127.0.0.1:0").is_ok_and(|socket| {
            ermine_core::underlay::mark(&socket).is_err_and(|e| {
                e.raw_os_error() == Some(rustix::io::Errno::NOPROTOOPT.raw_os_error())
            })
        })
    }

    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn underlay() -> Result<Underlay> {
        Ok(Underlay {
            gateway: "192.168.1.1".parse()?,
            local: "192.168.1.2/24".parse()?,
        })
    }
    fn gateway(
        answers: Vec<(u16, &'static str)>,
    ) -> Result<(upnp::Service, JoinHandle<Vec<String>>)> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let control =
            upnp::Url::parse(&format!("http://{}/ctl", listener.local_addr()?)).ok_or("url")?;
        let thread = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for (status, body) in answers {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut request = [0; 4096];
                let n = stream.read(&mut request).unwrap_or(0);
                let text = String::from_utf8_lossy(&request[..n]);
                seen.extend(text.split_once("<u:").map(|(_, action)| action.to_owned()));
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
            seen
        });
        let kind = "urn:schemas-upnp-org:service:WANIPConnection:1".into();
        Ok((upnp::Service { kind, control }, thread))
    }
    const FAULT: &str = "<errorCode>714</errorCode>";
    const ENTRY: &str = "<NewInternalClient>192.168.1.2</NewInternalClient>\
        <NewInternalPort>41641</NewInternalPort>\
        <NewPortMappingDescription>ermine-00</NewPortMappingDescription>";

    #[tokio::test]
    async fn expired_cleanup_debt_retires_without_the_old_wan_address() -> Result {
        let record = Record {
            underlay: underlay()?,
            port: 41641,
            key: Key::Pmp,
            expires: Some(1),
        };
        let line = record.encode().ok_or("encode")? + "\n";
        let mut w = Worker::new(41641, 7200);
        w.debt = parse_debt(&line.repeat(MAX_DEBT));
        w.cleanup(Instant::now(), Halt(None)).await;
        assert_eq!(w.debt, Some(vec![]));
        w.owe_with(
            &Record {
                expires: Some(u64::MAX),
                ..record.clone()
            },
            |_| Ok(()),
        )?;
        assert_eq!(w.debt.as_ref().map(Vec::len), Some(1));
        let old = Record::decode("pmp 192.168.1.1 192.168.1.2/24 41642").ok_or("no expiry")?;
        assert!(!old.expired(SystemTime::now()));
        w.debt.as_mut().ok_or("debt")?.push(old.clone());
        w.cleanup(Instant::now(), Halt(None)).await;
        assert_eq!(w.debt.as_ref().map(Vec::len), Some(2));
        assert!(w.debt.as_ref().ok_or("debt")?.contains(&old));
        w.debt.as_mut().ok_or("debt")?.reverse();
        for port in 1..=4 {
            let lasting = w.debt.as_ref().is_some_and(|d| d.contains(&old));
            assert!(lasting, "the timed one goes first");
            let next = Record {
                port,
                ..old.clone()
            };
            w.owe_with(&next, |_| Ok(()))?;
        }
        let debt = w.debt.as_ref().ok_or("debt")?;
        assert_eq!(
            debt.iter().map(|r| r.port).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        Ok(())
    }

    #[test]
    fn renewal_replaces_and_persists_the_deadline_without_new_debt() -> Result {
        let mut record = Record {
            underlay: underlay()?,
            port: 41641,
            key: Key::Pcp([1; 12]),
            expires: Some(1),
        };
        let mut w = Worker::new(41641, 7200);
        w.debt = Some(vec![record.clone()]);
        let until = lease_deadline(Duration::from_secs(7200)).ok_or("clock")?;
        record.expires = Some(until);
        w.owe_with(&record, |debt| {
            assert_eq!(debt.len(), 1);
            let line = debt[0].encode().ok_or(io::ErrorKind::InvalidData)?;
            assert_eq!(Record::decode(&line), Some(record.clone()));
            Ok(())
        })?;
        let renewed = w.debt.clone();
        record.expires = Some(until + 7200);
        assert!(
            w.owe_with(&record, |_| Err(io::ErrorKind::PermissionDenied.into()))
                .is_err()
        );
        assert_eq!(w.debt, renewed);
        Ok(())
    }

    #[test]
    fn corrupt_or_overfull_cleanup_debt_is_never_truncated() -> Result {
        let record = Record {
            expires: None,
            underlay: underlay()?,
            port: 41641,
            key: Key::Pmp,
        };
        let line = record.encode().ok_or("record")? + "\n";
        assert_eq!(parse_debt(&line), Some(vec![record]));
        assert!(parse_debt(&(line.clone() + "damaged\n")).is_none());
        assert!(parse_debt(&line.repeat(MAX_DEBT + 1)).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn soap_faults_are_errors_even_with_http_200() -> Result {
        if unmarkable() {
            return Ok(());
        }
        let (service, thread) = gateway(vec![
            (200, FAULT),
            (200, "<s:Fault><faultcode>Server</faultcode></s:Fault>"),
        ])?;
        let add = || soap(&service, "AddPortMapping", &[], HTTP_TIMEOUT, Halt(None));
        assert!(add().await.is_err_and(|e| e.ends_with("fault 714")));
        assert!(add().await.is_err());
        let seen = thread.join().map_err(|_| "server")?;
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|a| a.starts_with("AddPortMapping ")));
        Ok(())
    }

    #[tokio::test]
    async fn a_gateway_that_moved_its_service_is_described_again() -> Result {
        if unmarkable() {
            return Ok(());
        }
        let (service, thread) = gateway(vec![(404, "")])?;
        let location = upnp::Url::parse("http://192.168.1.1:49000/igd.xml").ok_or("url")?;
        let mut w = Worker::new(41641, 7200);
        w.underlay = Some(underlay()?);
        w.upnp = Some((Instant::now(), location.clone()));
        w.described = Some((location, service));
        w.map(Halt(None)).await;
        thread.join().map_err(|_| "server")?;
        assert!(w.mapping.is_none());
        assert_eq!(w.described, None);
        Ok(())
    }

    // Mapping needs a journal; the static is this test's own, as each has a process.
    fn journal() -> Result<ermine_core::testing::TempDir> {
        let dir = ermine_core::testing::TempDir::new("portmap")?;
        JOURNAL.set(dir.join("journal")).map_err(|_| "journal")?;
        Ok(dir)
    }

    // A UPnP mapping whose gateway refuses the first AddPortMapping with FAULT.
    async fn upnp_after(fault: &'static str) -> Result<(Mapping, Worker, Vec<String>)> {
        let _dir = journal()?;
        let ip = "<NewExternalIPAddress>203.0.113.5</NewExternalIPAddress>";
        let (service, thread) = gateway(vec![(200, ip), (500, fault), (200, "")])?;
        let location = upnp::Url::parse("http://192.168.1.1:49000/igd.xml").ok_or("url")?;
        let mut w = Worker::new(41641, 7200);
        w.upnp = Some((Instant::now(), location.clone()));
        w.described = Some((location, service));
        let mapping = w.map_upnp(&underlay()?, Halt(None)).await?;
        let mut seen = thread.join().map_err(|_| "server")?;
        assert_eq!(seen.len(), 3);
        Ok((mapping, w, seen.split_off(1)))
    }
    fn sent(action: &str, name: &str) -> Option<String> {
        upnp::elements(action, name)
            .first()
            .map(|v| (*v).to_owned())
    }

    #[tokio::test]
    async fn a_gateway_with_only_permanent_leases_gets_one_that_is_still_owed() -> Result {
        if unmarkable() {
            return Ok(());
        }
        let (mapping, w, adds) = upnp_after("<errorCode>725</errorCode>").await?;
        let leases: Vec<_> = adds.iter().map(|a| sent(a, "NewLeaseDuration")).collect();
        assert_eq!(leases, [Some("7200".into()), Some("0".into())]);
        assert_eq!(mapping.external, "203.0.113.5:41641".parse()?);
        // A deadline would drop the record unreleased while the entry stays on the gateway.
        assert_eq!(mapping.record.expires, None);
        assert_eq!(w.debt, Some(vec![mapping.record]));
        Ok(())
    }

    #[tokio::test]
    async fn a_port_in_use_on_the_gateway_is_replaced_by_another() -> Result {
        if unmarkable() {
            return Ok(());
        }
        let (mapping, _, adds) = upnp_after("<errorCode>718</errorCode>").await?;
        let ports: Vec<_> = adds.iter().map(|a| sent(a, "NewExternalPort")).collect();
        assert_eq!(ports[0].as_deref(), Some("41641"));
        assert_eq!(ports[1], Some(mapping.external.port().to_string()));
        assert_ne!(ports[0], ports[1]);
        Ok(())
    }

    #[tokio::test]
    async fn a_control_url_off_the_link_is_not_followed() -> Result {
        if unmarkable() {
            return Ok(());
        }
        // Loopback is off this underlay's link; the stub answers the description only.
        let (stub, thread) = gateway(vec![(
            200,
            "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
             <controlURL>/ctl</controlURL></service>",
        )])?;
        let mut w = Worker::new(41641, 7200);
        w.upnp = Some((Instant::now(), stub.control));
        let refused = w.map_upnp(&underlay()?, Halt(None)).await;
        assert_eq!(
            refused.map(|m| m.external),
            Err("no WAN connection service".into())
        );
        thread.join().map_err(|_| "server")?;
        Ok(())
    }

    #[test]
    fn an_ssdp_location_off_the_link_is_ignored() -> Result {
        let u = underlay()?;
        let from = SocketAddr::from((u.gateway, upnp::SSDP_PORT));
        for (host, found) in [("192.168.2.1", false), ("192.168.1.1", true)] {
            let answer = format!(
                "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
                 LOCATION: http://{host}:5000/igd.xml\r\n\r\n"
            );
            let mut seen = Seen::default();
            seen.take(&u, answer.as_bytes(), from);
            assert_eq!(seen.ssdp.is_some(), found, "{host}");
        }
        Ok(())
    }

    // A gateway on the PCP port of 127.0.0.HOST, a host for each test. It runs while the test
    // waits, and sends all datagrams that ANSWER gives for a request.
    async fn udp_gateway(
        host: u8,
        mut answer: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> Result<Underlay> {
        let gateway = Ipv4Addr::new(127, 0, 0, host);
        let socket = UdpSocket::bind((gateway, pcp::PORT)).await?;
        tokio::spawn(async move {
            let mut buf = [0; pcp::MAX];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                for reply in answer(&buf[..n]) {
                    let _ = socket.send_to(&reply, from).await;
                }
            }
        });
        Ok(Underlay {
            gateway,
            local: "127.0.0.1/8".parse()?,
        })
    }
    fn pcp_nonce(request: &[u8]) -> [u8; 12] {
        request[24..36].try_into().unwrap_or_default()
    }
    // Grants what the request asks for, at 203.0.113.9:PORT.
    fn pcp_grant(request: &[u8], port: u16) -> Vec<u8> {
        let mut reply = request.to_vec();
        reply[1] |= 0x80;
        reply[42..44].copy_from_slice(&port.to_be_bytes());
        reply[44..].copy_from_slice(&Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped().octets());
        reply
    }

    #[tokio::test]
    async fn a_pcp_renewal_keeps_its_nonce_and_ignores_answers_to_another() -> Result {
        let _dir = journal()?;
        let nonces = Arc::new(Mutex::new(Vec::new()));
        let asked = Arc::clone(&nonces);
        let u = udp_gateway(21, move |request| {
            lock(&asked).push(pcp_nonce(request));
            let mut other = pcp_grant(request, 6666);
            other[24] ^= 1;
            vec![other, pcp_grant(request, 4000)]
        })
        .await?;
        let mut w = Worker::new(41641, 7200);
        for _ in 0..2 {
            let mapping = w.map_pcp(&u, Halt(None)).await?;
            assert_eq!(mapping.external, "203.0.113.9:4000".parse()?);
            w.mapping = Some(mapping);
        }
        let nonces = lock(&nonces);
        assert!(nonces.len() >= 2 && nonces[0] != [0; 12]);
        assert!(nonces.iter().all(|n| *n == nonces[0]));
        Ok(())
    }

    #[tokio::test]
    async fn a_pcp_mapping_survives_a_link_flap() -> Result {
        let _dir = journal()?;
        // As a gateway that does not check nonces: any request for the port changes the entry.
        let entry = Arc::new(Mutex::new(None));
        let held = Arc::clone(&entry);
        let u = udp_gateway(22, move |request| {
            let lasts = request[4..8] != [0; 4];
            *lock(&held) = lasts.then(|| pcp_nonce(request));
            vec![pcp_grant(request, 4000)]
        })
        .await?;
        let mut w = Worker::new(41641, 7200);
        let mut nonces = Vec::new();
        for _ in 0..2 {
            // The release of the old entry fails while the link is down.
            w.set_underlay(Err("no IPv4 gateway"));
            w.set_underlay(Ok(u));
            w.pcp = Some(Instant::now());
            w.map(Halt(None)).await;
            assert!(w.mapping.is_some());
            nonces.push(*lock(&entry));
        }
        assert_eq!(nonces[0], nonces[1]);
        w.cleanup(Instant::now() + RELEASE_BUDGET, Halt(None)).await;
        assert_eq!(*lock(&entry), nonces[0]);
        Ok(())
    }

    #[tokio::test]
    async fn port_zero_is_not_a_mapping() -> Result {
        let _dir = journal()?;
        let u = udp_gateway(23, |request| {
            if request[0] == 2 {
                return vec![pcp_grant(request, 0)];
            }
            let mut reply = vec![0, 0x80 | pmp::MAP_UDP, 0, 0, 0, 0, 0, 1];
            reply.extend_from_slice(&request[4..6]);
            reply.extend_from_slice(&[0, 0]);
            reply.extend_from_slice(&request[8..12]);
            vec![reply]
        })
        .await?;
        let mut w = Worker::new(41641, 7200);
        w.pmp = Some((Instant::now(), "203.0.113.9".parse()?));
        let pcp = w.map_pcp(&u, Halt(None)).await;
        assert_eq!(pcp.map(|m| m.external), Err("no external address".into()));
        let pmp = w.map_pmp(&u, Halt(None)).await;
        assert_eq!(pmp.map(|m| m.external), Err("no external port".into()));
        Ok(())
    }

    #[tokio::test]
    async fn a_mapping_that_is_not_renewed_ends_when_it_expires() -> Result {
        let now = Instant::now();
        let mut w = Worker::new(41641, 7200);
        w.underlay = Some(underlay()?);
        w.mapping = Some(Mapping {
            external: "203.0.113.5:41641".parse()?,
            renew: now,
            expires: now + Duration::from_secs(3600),
            record: Record::decode("pmp 192.168.1.1 192.168.1.2/24 41641").ok_or("record")?,
            location: None,
        });
        w.map(Halt(None)).await;
        let m = w.mapping.as_mut().ok_or("ended early")?;
        assert!(m.renew > now && m.renew < m.expires);
        m.expires = now;
        w.map(Halt(None)).await;
        assert!(w.mapping.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn the_wan_service_with_an_address_is_used() -> Result {
        if unmarkable() {
            return Ok(());
        }
        let answers = vec![
            (200, "<NewExternalIPAddress>0.0.0.0</NewExternalIPAddress>"),
            (
                200,
                "<NewExternalIPAddress>203.0.113.5</NewExternalIPAddress>",
            ),
        ];
        let (service, thread) = gateway(answers)?;
        let at = service.control.port;
        let entry = |kind| {
            format!(
                "<service><serviceType>urn:schemas-upnp-org:service:{kind}:1</serviceType>\
                 <controlURL>/{kind}</controlURL></service>"
            )
        };
        let xml = entry("WANIPConnection") + &entry("WANPPPConnection");
        let base = upnp::Url::parse(&format!("http://127.0.0.1:{at}/")).ok_or("url")?;
        let (used, ip) = connected(upnp::find_services(&xml, &base), Halt(None)).await?;
        thread.join().map_err(|_| "server")?;
        assert_eq!(used.control.path, "/WANPPPConnection");
        assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 5));
        Ok(())
    }

    #[tokio::test]
    async fn upnp_cleanup_deletes_only_our_own_entry() -> Result {
        if unmarkable() {
            return Ok(());
        }
        let record = |service: &upnp::Service, tag: &str| -> Result<Record> {
            Ok(Record {
                expires: None,
                underlay: underlay()?,
                port: 41641,
                key: Key::Upnp(service.clone(), 41641, tag.into()),
            })
        };
        let (until, live) = (Instant::now() + RELEASE_BUDGET, Halt(None));
        let (service, thread) = gateway(vec![(500, FAULT), (200, ENTRY)])?;
        release(&record(&service, "ermine-00")?, until, live).await?;
        release(&record(&service, "ermine-01")?, until, live).await?;
        assert_eq!(thread.join().map_err(|_| "server")?.len(), 2);
        let (service, thread) = gateway(vec![(200, ENTRY), (200, ""), (200, ENTRY), (200, FAULT)])?;
        release(&record(&service, "ermine-00")?, until, live).await?;
        assert!(
            release(&record(&service, "ermine-00")?, until, live)
                .await
                .is_err()
        );
        let seen = thread.join().map_err(|_| "server")?;
        let deleted = seen.iter().filter(|a| a.starts_with("DeletePortMapping "));
        assert_eq!(deleted.count(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn upnp_cleanup_spares_the_live_entry_behind_another_control_url() -> Result {
        let record = |url: &str, external: u16| -> Result<Record> {
            Ok(Record {
                underlay: underlay()?,
                port: 41641,
                key: Key::Upnp(
                    upnp::Service {
                        kind: "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
                        control: upnp::Url::parse(url).ok_or("url")?,
                    },
                    external,
                    "ermine-00".into(),
                ),
                expires: None,
            })
        };
        let live = record("http://192.168.1.1:5000/ctl2", 41641)?;
        let other = record("http://192.168.1.1:5000/ctl1", 4000)?;
        let mut w = Worker::new(41641, 7200);
        w.debt = Some(vec![
            record("http://192.168.1.1:5000/ctl1", 41641)?,
            other.clone(),
            live.clone(),
        ]);
        let now = Instant::now();
        w.mapping = Some(Mapping {
            external: "203.0.113.5:41641".parse()?,
            renew: now,
            expires: now,
            record: live.clone(),
            location: None,
        });
        // Past its deadline it sends nothing: what it still would release stays.
        w.cleanup(now, Halt(None)).await;
        assert_eq!(w.debt, Some(vec![other, live]));
        Ok(())
    }

    #[test]
    fn journal_records_round_trip_and_damage_is_refused() -> Result {
        let u = underlay()?;
        let service = upnp::Service {
            kind: "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
            control: upnp::Url::parse("http://192.168.1.1:5000/ctl/IPConn").ok_or("url")?,
        };
        for key in [
            Key::Pcp(*b"0123456789ab"),
            Key::Pmp,
            Key::Upnp(service.clone(), 4000, "ermine-0a".into()),
        ] {
            let record = Record {
                expires: Some(123_456_789),
                underlay: u,
                port: 41641,
                key,
            };
            let line = record.encode().ok_or("encode")?;
            assert_eq!(Record::decode(&line), Some(record));
        }
        for bad in [
            "pcp 192.168.1.1 192.168.1.2/24 41641 00",
            "pmp 192.168.1.1 192.168.1.2/24 0",
            "upnp 192.168.1.1 192.168.1.2/24 41641 http://10.9.9.9/c k 1 ermine-0",
            "upnp 192.168.1.1 192.168.1.2/24 41641 http://192.168.1.1/c k 1 other",
        ] {
            assert_eq!(Record::decode(bad), None, "{bad}");
        }
        let spaced = Record {
            expires: None,
            underlay: u,
            port: 1,
            key: Key::Upnp(
                upnp::Service {
                    kind: "a b".into(),
                    ..service
                },
                1,
                "ermine-0".into(),
            ),
        };
        assert_eq!(spaced.encode(), None);
        Ok(())
    }

    #[test]
    fn mapping_waits_while_the_journal_is_full_unreadable_or_unwritable() -> Result {
        let record = |port| -> Result<Record> {
            Ok(Record {
                expires: None,
                underlay: underlay()?,
                port,
                key: Key::Pmp,
            })
        };
        let mut w = Worker::new(41641, 7200);
        w.debt = Some((1..=4).map(record).collect::<Result<_>>()?);
        assert!(w.owe(&record(1)?).is_ok());
        assert!(w.owe(&record(5)?).is_err());
        w.debt = None;
        assert!(w.owe(&record(1)?).is_err());
        w.debt = Some(Vec::new());
        assert!(w.owe(&record(1)?).is_err());
        assert_eq!(w.debt, Some(Vec::new()));
        Ok(())
    }

    #[test]
    fn the_published_mapping_lapses_and_follows_the_underlay() -> Result {
        let _report = super::super::test_report_lock();
        let now = std::time::Instant::now();
        let mapping = Some(("203.0.113.1:4000".parse()?, Protocol::Pcp));
        let report = Report {
            mapping,
            ..Report::default()
        };
        super::super::publish(report.clone(), Some(now + TRUST));
        super::super::fence(false);
        assert_eq!(super::super::report().mapping, mapping);
        super::super::publish(report.clone(), Some(now));
        assert_eq!(super::super::report().mapping, None);
        super::super::publish(report, Some(now + TRUST));
        super::super::fence(true);
        assert_eq!(super::super::report().mapping, None);
        super::super::publish(Report::default(), None);
        Ok(())
    }

    fn silent() -> Result<(Underlay, std::net::UdpSocket)> {
        let gateway = std::net::UdpSocket::bind("127.0.0.1:0")?;
        gateway.set_nonblocking(true)?;
        let underlay = Underlay {
            gateway: Ipv4Addr::LOCALHOST,
            local: "127.0.0.1/8".parse()?,
        };
        Ok((underlay, gateway))
    }
    fn received(gateway: &std::net::UdpSocket) -> usize {
        let mut buf = [0; 64];
        std::iter::from_fn(|| gateway.recv(&mut buf).ok()).count()
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_exchange_retransmits_then_gives_up() -> Result {
        let (u, gateway) = silent()?;
        let port = gateway.local_addr()?.port();
        let start = Instant::now();
        let answer = exchange(&u, port, b"request", soon(), Halt(None), |_| Some(())).await;
        assert_eq!(answer, Err("no answer".into()));
        assert_eq!(start.elapsed(), RETRANSMIT.iter().sum());
        assert_eq!(received(&gateway), RETRANSMIT.len());
        let start = Instant::now();
        let until = start + Duration::from_millis(300);
        let answer = exchange(&u, port, b"request", until, Halt(None), |_| Some(())).await;
        assert!(answer.is_err());
        assert_eq!(start.elapsed(), Duration::from_millis(300));
        assert_eq!(received(&gateway), 3);
        let answer = exchange(&u, port, b"request", start, Halt(None), |_| Some(())).await;
        assert!(answer.is_err());
        assert_eq!(received(&gateway), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_client_ends_an_exchange_at_once() -> Result {
        let (u, gateway) = silent()?;
        let port = gateway.local_addr()?.port();
        let (stop, signal) = (AtomicBool::new(false), Signal::new());
        let waker = signal.waker();
        let halt = Halt(Some((&stop, &signal)));
        let start = Instant::now();
        let wait = exchange(&u, port, b"request", soon(), halt, |_| Some(()));
        let drop_client = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            waker.wake_by_ref();
            tokio::time::sleep(Duration::from_millis(20)).await;
            stop.store(true, Ordering::Release);
            waker.wake_by_ref();
        };
        let (answer, ()) = tokio::join!(wait, drop_client);
        assert!(answer.is_err());
        assert_eq!(start.elapsed(), Duration::from_millis(120));
        assert_eq!(received(&gateway), 1);
        Ok(())
    }

    #[tokio::test]
    async fn an_exchange_takes_the_answer_it_accepts() -> Result {
        let (u, gateway) = silent()?;
        gateway.set_nonblocking(false)?;
        let port = gateway.local_addr()?.port();
        let peer = std::thread::spawn(move || -> io::Result<()> {
            let mut buf = [0; 64];
            let (_, from) = gateway.recv_from(&mut buf)?;
            gateway.send_to(b"other", from)?;
            gateway.send_to(b"answer", from)?;
            Ok(())
        });
        let accept = |b: &[u8]| (b == b"answer").then_some(7);
        let answer = exchange(&u, port, b"request", soon(), Halt(None), accept).await;
        assert_eq!(answer, Ok(7));
        peer.join().map_err(|_| "peer")??;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_probe_round_lasts_the_answer_window() -> Result {
        let (u, _gateway) = silent()?;
        let start = Instant::now();
        let found = probe_round(&u, Halt(None)).await?;
        assert_eq!(found, (None, None, None));
        assert_eq!(start.elapsed(), PROBE_WAIT);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_mute_http_server_costs_the_timeout() -> Result {
        if unmarkable() {
            return Ok(());
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let url =
            upnp::Url::parse(&format!("http://{}/ctl", listener.local_addr()?)).ok_or("url")?;
        let start = Instant::now();
        let answer = http(&url, None, HTTP_TIMEOUT, Halt(None)).await;
        assert!(answer.is_err_and(|e| e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(start.elapsed(), HTTP_TIMEOUT);
        Ok(())
    }

    #[test]
    fn the_task_follows_its_client_and_ends_with_it() -> Result {
        let _report = super::super::test_report_lock();
        let (client, task) = Client::new(41641);
        let runtime = rt::spawn_thread("er-test-portmap", 128 * 1024, |_| task.run())?;
        client.set_underlay(Err("the interface has a public address"));
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while super::super::report().skipped != Some("the interface has a public address") {
            assert!(
                std::time::Instant::now() < until,
                "the task saw no underlay"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let start = std::time::Instant::now();
        drop(client);
        assert!(start.elapsed() < STOP_WAIT);
        assert_eq!(super::super::report(), Report::default());
        runtime.join();
        let (client, task) = Client::new(41641);
        drop(task);
        let start = std::time::Instant::now();
        drop(client);
        assert!(start.elapsed() < STOP_WAIT);
        Ok(())
    }

    #[test]
    fn the_probe_waits_out_the_ssdp_answer_window() {
        let text = String::from_utf8_lossy(upnp::MSEARCH);
        let mx: u64 = text
            .lines()
            .find_map(|l| l.strip_prefix("MX: "))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(u64::MAX);
        assert!(
            Duration::from_secs(mx) <= PROBE_WAIT,
            "MX {mx} s outlasts the probe"
        );
    }

    #[test]
    fn epochs_follow_the_clock() {
        let t0 = Instant::now();
        let mut e = Epoch::default();
        assert!(e.observe(1000, t0));
        assert!(e.observe(1060, t0 + Duration::from_secs(60)));
        assert!(!e.observe(5, t0 + Duration::from_secs(120)));
        assert!(e.observe(65, t0 + Duration::from_secs(180)));
        assert!(!e.observe(70, t0 + Duration::from_mins(63)));
        assert!(!e.observe(100_000, t0 + Duration::from_secs(3790)));
    }

    #[test]
    fn mappings_last_as_granted() -> std::result::Result<(), String> {
        let w = Worker::new(41641, 7200);
        let now = Instant::now();
        let (renew, expires) = w.granted(Protocol::Pcp, 60)?;
        assert!(expires <= Instant::now() + Duration::from_secs(60));
        assert!(expires >= now + Duration::from_secs(60));
        assert!(renew >= now + Duration::from_secs(30) && renew < now + Duration::from_secs(40));
        let (_, expires) = Worker::new(41641, 60).granted(Protocol::Pcp, 3600)?;
        assert!(expires <= Instant::now() + Duration::from_mins(1));
        let (renew, expires) = w.granted(Protocol::Upnp, 7200)?;
        assert!(renew <= Instant::now() + TRUST && expires > now + TRUST);
        assert!(w.granted(Protocol::Pcp, 7200)?.0 > Instant::now() + TRUST);
        // Tiny grants are not renewed in a loop.
        for secs in [1, 3] {
            let (renew, expires) = w.granted(Protocol::Pcp, secs)?;
            assert!(renew >= now + MIN_RENEW, "{secs}");
            assert!(
                expires <= Instant::now() + Duration::from_secs(secs.into()),
                "{secs}"
            );
        }
        assert!(w.granted(Protocol::Pcp, 0).is_err());
        Ok(())
    }

    #[test]
    fn renewals_rewrite_the_journal_rarely() -> Result {
        let mut w = Worker::new(41641, 7200);
        w.debt = Some(Vec::new());
        let u = underlay()?;
        let fresh = |secs: u64| Record {
            underlay: u,
            port: 41641,
            key: Key::Pcp([1; 12]),
            expires: lease_deadline(Duration::from_secs(secs)),
        };
        let writes = std::cell::Cell::new(0);
        let request = |w: &mut Worker, record: &mut Record| {
            w.request_with(record, |_| {
                writes.set(writes.get() + 1);
                Ok(())
            })
        };
        let mut record = fresh(7260);
        request(&mut w, &mut record)?;
        assert_eq!(writes.get(), 1);
        let until = w.debt.as_ref().and_then(|d| d.first()?.expires);
        assert!(until >= lease_deadline(Duration::from_secs(14_400)));
        w.owe_with(&fresh(1), |_| Err(io::ErrorKind::PermissionDenied.into()))?;
        for _ in 0..100 {
            request(&mut w, &mut fresh(7260))?;
        }
        assert_eq!(writes.get(), 1);
        assert_eq!(w.debt.as_ref().map(Vec::len), Some(1));
        Ok(())
    }

    #[test]
    fn classifies_the_underlay() -> Result {
        let addresses = vec![
            (2, "192.168.1.2/24".parse()?),
            (3, "198.51.100.2/24".parse()?),
            (4, "10.0.0.2/32".parse()?),
        ];
        let gw = |g: [u8; 4], s: [u8; 4], oif| Some((Ipv4Addr::from(g), Ipv4Addr::from(s), oif));
        let u = classify(gw([192, 168, 1, 1], [192, 168, 1, 2], 2), &addresses, &[])?;
        assert_eq!(u.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(u.local.prefix_len(), 24);
        assert_eq!(classify(None, &addresses, &[]), Err("no IPv4 gateway"));
        assert_eq!(
            classify(gw([192, 168, 1, 1], [192, 168, 1, 2], 2), &addresses, &[2]),
            Err("the default route is a tunnel")
        );
        assert_eq!(
            classify(gw([198, 51, 100, 1], [198, 51, 100, 2], 3), &addresses, &[]),
            Err("the interface has a public address")
        );
        assert_eq!(
            classify(gw([10, 1, 1, 1], [10, 0, 0, 2], 4), &addresses, &[]),
            Err("gateway off-link")
        );
        assert_eq!(
            classify(gw([192, 168, 1, 255], [192, 168, 1, 2], 2), &addresses, &[]),
            Err("gateway off-link")
        );
        assert_eq!(
            classify(gw([192, 168, 1, 1], [192, 168, 1, 9], 2), &addresses, &[]),
            Err("no address on the gateway's link")
        );
        let cgnat = vec![(2, "100.64.3.2/22".parse()?)];
        assert!(classify(gw([100, 64, 0, 1], [100, 64, 3, 2], 2), &cgnat, &[]).is_ok());
        Ok(())
    }

    #[test]
    fn lan_hosts() -> Result {
        let u = Underlay {
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            local: "192.168.1.2/24".parse()?,
        };
        assert!(on_link(&u, Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!on_link(&u, Ipv4Addr::new(169, 254, 169, 254)));
        let ll = Underlay {
            gateway: Ipv4Addr::new(169, 254, 1, 1),
            local: "169.254.1.2/16".parse()?,
        };
        assert!(on_link(&ll, Ipv4Addr::new(169, 254, 9, 9)));
        assert!(!on_link(&u, Ipv4Addr::new(192, 168, 1, 2)));
        assert!(!on_link(&u, Ipv4Addr::new(192, 168, 1, 255)));
        let pair = Underlay {
            gateway: "192.168.1.3".parse()?,
            local: "192.168.1.2/31".parse()?,
        };
        assert!(on_link(&pair, pair.gateway));
        assert!(!on_link(&u, Ipv4Addr::new(192, 168, 2, 1)));
        assert!(!on_link(&u, Ipv4Addr::new(8, 8, 8, 8)));
        assert!(advertisable(Ipv4Addr::new(10, 99, 1, 2)) && !advertisable(Ipv4Addr::UNSPECIFIED));
        Ok(())
    }
}
