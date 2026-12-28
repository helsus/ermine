//! Endpoint set, NAT classification, DERP latency and report diffing.
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;
use std::time::{Duration, Instant, SystemTime};

use crate::paths::ENDPOINTS_FRESH;
use crate::stun::TxId;
use ermine_control::{DerpMap, LocalReport, Reporter};
use ermine_core::backoff::Backoff;
use ermine_core::rt;
use ermine_core::small::lock;
use ermine_core::underlay::{Family, normalize};
use ermine_net::netlink::is_vpn_link;

mod topology;
use topology::{Context, Request, Snapshot, Worker};

const ROUND: Duration = Duration::from_secs(3);
// What is left of a round at the first and the second retry.
const RETRIES_LEFT: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(1)];
const INTERVAL: Duration = Duration::from_secs(30);
// Notifications report changes at once, but not an IPv6 address that only became deprecated.
const TOPOLOGY_INTERVAL: Duration = Duration::from_secs(120);
const STALE_AFTER: Duration = Duration::from_secs(60);
// Between topology reads: short after a quiet time, as a start or a failover changes routes once
// more during the read; longer while routes keep changing.
const COLLECT_GAP_MIN: Duration = Duration::from_millis(500);
const COLLECT_GAP: Duration = Duration::from_secs(5);
const REFRESH_GAP: Duration = Duration::from_secs(5);
const FETCH_RETRY_MIN: Duration = Duration::from_secs(1);
const FETCH_RETRY_MAX: Duration = Duration::from_secs(60);
const NODES_PER_REGION: usize = 2;
// As Go: every 5 minutes all regions are probed; the home is the best of the last 5 minutes.
const FULL_INTERVAL: Duration = Duration::from_secs(300);
const HISTORY: Duration = Duration::from_secs(300);
// A family that comes back sooner had an outage.
const LACKS_AFTER: Duration = Duration::from_mins(1);
// The first home comes from a busy start, so one more full round this much later decides again.
const CONFIRM_AFTER: Duration = Duration::from_secs(10);
const MAX_FULL_NODES: usize = 64;
// A new home must be a third faster and this much faster than the current one.
const SWITCH_MARGIN: Duration = Duration::from_millis(10);
const FAST_REGIONS: usize = 3;
// The fast regions and the home.
const MAX_NODES: usize = (FAST_REGIONS + 1) * NODES_PER_REGION;
// How long a resolved STUN hostname is used. Failures retry sooner.
const NAME_TTL: Duration = Duration::from_secs(600);
const NAME_RETRY: Duration = Duration::from_secs(60);
const MAX_NAMES: usize = 64;
const NAMES_BUDGET: Duration = Duration::from_secs(15);
// UDP blocked: DERP-port TCP connect times stand in for STUN, as Go's HTTPS fallback.
const TCP_TIMEOUT: Duration = Duration::from_secs(1);
const TCP_TTL: Duration = Duration::from_secs(60);
const TCP_BUDGET: Duration = Duration::from_secs(3);
const TCP_REGIONS: usize = 64;
const LOCAL: u8 = 1;
const STUN: u8 = 2;
const PORTMAPPED: u8 = 3;
const STUN_LOCAL_PORT: u8 = 4;
const EXPLICIT: u8 = 5;

#[derive(Debug)]
struct Probe {
    txid: TxId,
    region: u16,
    server: SocketAddr,
    sent: Instant,
}

#[derive(Debug)]
struct Answer {
    region: u16,
    server: SocketAddr,
    mapped: SocketAddr,
    rtt: Duration,
}

#[derive(Debug, Default)]
struct Names {
    // With the time of the next lookup; None is now.
    found: Vec<(String, Vec<IpAddr>, Option<Instant>)>,
    wanted: Vec<String>,
    busy: bool,
    fresh: bool,
    // A host got its first addresses: no round has asked it yet.
    added: bool,
    epoch: u32,
}
type SharedNames = Arc<Mutex<Names>>;

// Times of TCP connects to the DERP port, taken by a task while STUN gets no answers.
#[derive(Debug, Default)]
struct Tcp {
    latency: BTreeMap<(u16, bool), Duration>,
    at: Option<Instant>,
    busy: bool,
    fresh: bool,
    epoch: u32,
    offset: usize,
    queued: Option<Vec<(u16, SocketAddr)>>,
}
type SharedTcp = Arc<Mutex<Tcp>>;

impl Tcp {
    fn finish(
        &mut self,
        epoch: u32,
        latency: BTreeMap<(u16, bool), Duration>,
        done: usize,
        targets: usize,
    ) {
        self.busy = false;
        if self.epoch == epoch {
            self.latency = latency;
            self.at = Some(Instant::now());
            self.fresh = true;
            // The home came first, outside the rotation.
            self.offset = (self.offset + done.saturating_sub(1)) % targets;
        }
    }
}

async fn tcp_sweep<F: Future<Output = bool>>(
    targets: &[(u16, SocketAddr)],
    mut connect: impl FnMut(SocketAddr, Duration) -> F,
) -> (BTreeMap<(u16, bool), Duration>, usize) {
    let mut latency = BTreeMap::new();
    let begin = tokio::time::Instant::now();
    let mut done = 0;
    for &(region, addr) in targets {
        let left = TCP_BUDGET.saturating_sub(begin.elapsed());
        if left.is_zero() {
            break;
        }
        done += 1;
        let start = tokio::time::Instant::now();
        if connect(addr, TCP_TIMEOUT.min(left)).await {
            latency.insert((region, addr.is_ipv6()), start.elapsed());
        }
    }
    (latency, done)
}

async fn tcp_connect(tcp: SharedTcp, epoch: u32, addr: SocketAddr, wait: Duration) -> bool {
    let path = ermine_core::selection::underlay_id();
    if lock(&tcp).epoch != epoch {
        return false;
    }
    let Ok(stream) = ermine_core::underlay::tcp_connect_policy(addr) else {
        return false;
    };
    let connected = tokio::time::timeout(wait, rt::connected(stream)).await;
    matches!(connected, Ok(Ok(_))) && path.is_current()
}

async fn sweeps(tcp: SharedTcp, queued: rt::Signal) {
    loop {
        let job = {
            let mut t = lock(&tcp);
            t.queued.take().map(|targets| (targets, t.epoch))
        };
        let Some((targets, epoch)) = job else {
            queued.signaled().await;
            continue;
        };
        let connect = |addr, wait| tcp_connect(Arc::clone(&tcp), epoch, addr, wait);
        let (latency, done) = tcp_sweep(&targets, connect).await;
        lock(&tcp).finish(epoch, latency, done, targets.len());
    }
}

// Each sweep starts with the home: without a sample in it, the home would count as failed.
fn measure_tcp(
    shared: &SharedTcp,
    sweeper: Option<&Waker>,
    mut targets: Vec<(u16, SocketAddr)>,
    home: u16,
) {
    let Some(sweeper) = sweeper else {
        return;
    };
    let mut t = lock(shared);
    if !t.busy && !targets.is_empty() {
        t.busy = true;
        let len = targets.len();
        targets.rotate_left(t.offset % len);
        if let Some(i) = targets.iter().position(|&(region, _)| region == home) {
            targets[..=i].rotate_right(1);
        }
        t.queued = Some(targets);
        sweeper.wake_by_ref();
    }
}

/// The driver's tasks for the `er-svc` runtime.
pub struct Tasks {
    collector: topology::Collector,
    tcp: SharedTcp,
    sweep: rt::Signal,
    names: SharedNames,
    named: rt::Signal,
    port_map: Option<crate::portmap::Task>,
}

impl std::fmt::Debug for Tasks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tasks")
    }
}

pub async fn serve(tasks: Tasks) {
    let collector = tasks.collector.run(topology::fetch);
    let sweeps = sweeps(tasks.tcp, tasks.sweep);
    let lookups = lookups(tasks.names, tasks.named);
    let port_map = async {
        if let Some(task) = tasks.port_map {
            task.run().await;
        }
    };
    tokio::join!(collector, sweeps, lookups, port_map);
}

impl Names {
    fn get(&mut self, host: &str, now: Instant) -> Vec<IpAddr> {
        let (addrs, stale) = match self.found.iter().find(|f| f.0 == host) {
            Some((_, addrs, due)) => (addrs.clone(), due.is_none_or(|due| now >= due)),
            None => (Vec::new(), true),
        };
        if stale && !self.wanted.iter().any(|h| h == host) && self.wanted.len() < MAX_NAMES {
            self.wanted.push(host.to_owned());
        }
        addrs
    }

    // Names wanted since an invalidation start the next batch at once.
    fn finish(&mut self, epoch: u32) {
        self.busy = self.epoch != epoch && !self.wanted.is_empty();
    }
}

// Without a runtime the names stay wanted.
fn resolve(names: &SharedNames, wake: Option<&Waker>) {
    let Some(wake) = wake else {
        return;
    };
    let mut n = lock(names);
    if !n.busy && !n.wanted.is_empty() {
        n.busy = true;
        wake.wake_by_ref();
    }
}

async fn lookups(names: SharedNames, queued: rt::Signal) {
    loop {
        if lock(&names).busy {
            lookup_names(&names).await;
        } else {
            queued.signaled().await;
        }
    }
}

// Looks up the wanted names within `NAMES_BUDGET`; an invalidation stops the batch.
async fn lookup_names(shared: &SharedNames) {
    let (hosts, epoch) = {
        let n = lock(shared);
        (n.wanted.clone(), n.epoch)
    };
    let begin = Instant::now();
    for host in hosts {
        if begin.elapsed() >= NAMES_BUDGET || lock(shared).epoch != epoch {
            break;
        }
        // The underlay resolver: libc would ignore the restriction and --bootstrap-dns.
        let addrs: Vec<IpAddr> = ermine_core::resolve::lookup(&host, 0, begin + NAMES_BUDGET)
            .await
            .map_or_default(|found| found.into_iter().map(|a| a.ip().to_canonical()).collect());
        let mut n = lock(shared);
        if n.epoch == epoch {
            n.wanted.retain(|h| *h != host);
            let old = n.found.iter().position(|f| f.0 == host);
            let old = old.map_or_default(|i| n.found.remove(i).1);
            // A failed lookup keeps the last addresses, so the home is still probed.
            let (addrs, wait) = if addrs.is_empty() {
                (old, NAME_RETRY)
            } else {
                n.added |= old.is_empty();
                (addrs, NAME_TTL)
            };
            n.found.push((host, addrs, Some(Instant::now() + wait)));
            n.fresh = true;
        }
    }
    lock(shared).finish(epoch);
}

#[derive(Debug, Default)]
pub struct Netcheck {
    port: u16,
    pending: Vec<Probe>,
    answers: Vec<Answer>,
    sent: [bool; 2],
    local: Vec<SocketAddr>,
    explicit: Vec<SocketAddr>,
    ipv6: bool,
    last: Option<LocalReport>,
    names: SharedNames,
    tcp: SharedTcp,
    sweeper: Option<Waker>,
    namer: Option<Waker>,
    tcp_targets: Vec<(u16, SocketAddr)>,
    fast: Vec<u16>,
    cursor: usize,
    last_full: Option<Instant>,
    full: Option<Instant>,
    confirm: Option<Instant>,
    // This round decides without regard to the current home.
    tentative: bool,
    history: Vec<(Instant, Vec<(u16, Duration)>)>,
    // `Avoid`, `NoMeasureNoHome`, and regions without a relay: never the home.
    homeless: Vec<u16>,
    regions: Vec<u16>,
    // The DERP home while its restarting server is redialed, else 0.
    held: u16,
    reachable: Option<bool>,
}

#[derive(Clone, Debug, Default)]
pub struct Published {
    pub at: Option<SystemTime>,
    pub udp: Option<bool>,
    pub ipv6: Option<bool>,
    pub global_v4: Option<SocketAddr>,
    pub global_v6: Option<SocketAddr>,
    pub mapping_varies: Option<bool>,
    pub preferred: u16,
    pub latency: Vec<(u16, Duration)>,
    pub via_tcp: bool,
    pub port_map: crate::portmap::Report,
    /// The first and the last check in a row that found only the other family, for IPv4 and IPv6.
    pub lacking: [Option<[Instant; 2]>; 2],
}
static PUBLISHED: Mutex<Option<Published>> = Mutex::new(None);

pub fn published() -> Option<Published> {
    lock(&PUBLISHED).clone()
}

/// Whether only the other address family has worked for a minute.
pub fn lacks(ip: IpAddr) -> bool {
    lock(&PUBLISHED)
        .as_ref()
        .and_then(|report| report.lacking[usize::from(ip.is_ipv6())])
        .is_some_and(|[first, last]| last.saturating_duration_since(first) >= LACKS_AFTER)
}

impl Published {
    fn lacking(&mut self, probed: [bool; 2], before: Option<&Self>, now: Instant) {
        let works = [self.global_v4.is_some(), self.ipv6 == Some(true)];
        self.lacking = [0, 1].map(|family| {
            let since = before.and_then(|report| report.lacking[family]);
            (probed[family] && !works[family] && works[1 - family])
                .then(|| [since.map_or(now, |[first, _]| first), now])
        });
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn publish_families(ipv4: bool, ipv6: bool, age: Duration) {
    let mut report = Published {
        global_v4: ipv4.then(|| ([192, 0, 2, 1], 1).into()),
        ipv6: Some(ipv6),
        ..Published::default()
    };
    let now = Instant::now();
    report.lacking([true; 2], None, now);
    let first = report.clone();
    report.lacking([true; 2], Some(&first), now + age);
    *lock(&PUBLISHED) = Some(report);
}
// The IPv4 and IPv6 address to ask NODE at: its own, else a resolved one.
fn node_ips(
    node: &ermine_control::shared::DerpNode,
    ipv6: bool,
    cache: &mut Names,
    now: Instant,
) -> [Option<IpAddr>; 2] {
    let dns4 = node.ipv4.is_none() && node.ipv4_dns;
    let dns6 = ipv6 && node.ipv6.is_none() && node.ipv6_dns;
    let resolved = if (dns4 || dns6) && !node.host.is_empty() {
        cache.get(&node.host, now)
    } else {
        Vec::new()
    };
    let pick = |own: Option<IpAddr>, dns: bool, v6: bool| {
        let found = || resolved.iter().copied().find(|ip| ip.is_ipv6() == v6);
        own.or_else(|| found().filter(|_| dns))
            .filter(|_| ermine_core::settings::underlay_allows(v6))
    };
    [
        pick(node.ipv4.map(IpAddr::V4), dns4, false),
        pick(node.ipv6.filter(|_| ipv6).map(IpAddr::V6), dns6, true),
    ]
}
impl Netcheck {
    pub fn set_endpoints(&mut self, local: Vec<SocketAddr>, explicit: &[SocketAddr], ipv6: bool) {
        self.local = local;
        self.explicit.clear();
        self.explicit.extend_from_slice(explicit);
        self.ipv6 = ipv6;
    }
    pub fn start_round(
        &mut self,
        map: &DerpMap,
        now: Instant,
        send: &mut dyn FnMut(&[u8], SocketAddr),
    ) {
        self.pending.clear();
        self.answers.clear();
        self.sent = [false; 2];
        self.homeless.clear();
        self.homeless.extend(
            map.regions
                .values()
                .filter(|r| r.avoid || r.no_measure_no_home || r.nodes.iter().all(|n| n.stun_only))
                .map(|r| r.id),
        );
        self.regions.clear();
        self.regions.extend(map.regions.values().map(|r| r.id));
        self.tentative |= std::mem::take(&mut lock(&self.names).added)
            | self.confirm.take_if(|at| now >= *at).is_some();
        let full = self.tentative
            || self
                .last_full
                .is_none_or(|at| now.saturating_duration_since(at) >= FULL_INTERVAL);
        self.full = full.then_some(now);
        let nodes = self.plan(map, full);
        let names = Arc::clone(&self.names);
        let mut cache = lock(&names);
        // Drop only names that left the map: a dropped one would start another full round.
        if cache.found.len() > MAX_NAMES {
            let hosts = map.regions.values().flat_map(|r| &r.nodes);
            cache.found.retain(|f| hosts.clone().any(|n| n.host == f.0));
        }
        for (region, node) in nodes {
            let ips = node_ips(node, self.ipv6, &mut cache, now);
            for ip in ips.into_iter().flatten() {
                let to = SocketAddr::new(ip, node.stun_port);
                if !self.send_probe(region, to, now, send) {
                    self.pending.clear();
                    self.sent = [false; 2];
                    return;
                }
                self.sent[usize::from(ip.is_ipv6())] = true;
            }
        }
        self.tcp_targets.clear();
        for region in map
            .regions
            .values()
            .filter(|r| !r.no_measure_no_home)
            .take(TCP_REGIONS)
        {
            let Some(node) = region.nodes.iter().find(|n| !n.stun_only) else {
                continue;
            };
            let ips = node_ips(node, self.ipv6, &mut cache, now);
            if let Some(ip) = ips.into_iter().flatten().next() {
                self.tcp_targets
                    .push((region.id, SocketAddr::new(ip, node.derp_port)));
            }
        }
        drop(cache);
        resolve(&self.names, self.namer.as_ref());
    }
    fn tcp_measured(&self) -> bool {
        std::mem::take(&mut lock(&self.tcp).fresh)
    }
    // Full: every region; else the fast set and the home, then regions from the cursor.
    fn plan<'m>(
        &mut self,
        map: &'m DerpMap,
        full: bool,
    ) -> Vec<(u16, &'m ermine_control::shared::DerpNode)> {
        // STUNPort -1 (stored as 0) disables a node.
        let stun = |id: &u16| {
            map.regions
                .get(id)
                .filter(|region| !region.no_measure_no_home)
                .map(|region| {
                    region
                        .nodes
                        .iter()
                        .filter(|node| node.stun_port != 0)
                        .take(NODES_PER_REGION)
                        .map(move |node| (region.id, node))
                })
        };
        if full {
            // The limit drops second nodes before whole regions.
            return (0..NODES_PER_REGION)
                .flat_map(|i| map.regions.keys().filter_map(move |id| stun(id)?.nth(i)))
                .take(MAX_FULL_NODES)
                .collect();
        }
        let mut out: Vec<_> = self.fast.iter().filter_map(stun).flatten().collect();
        out.truncate(MAX_NODES);
        let ids: Vec<u16> = map
            .regions
            .keys()
            .copied()
            .filter(|id| !self.fast.contains(id))
            .collect();
        if ids.is_empty() {
            return out;
        }
        let start = self.cursor % ids.len();
        let mut visited = 0;
        for id in ids[start..].iter().chain(&ids[..start]) {
            let nodes: Vec<_> = stun(id).into_iter().flatten().collect();
            if out.len() + nodes.len() > MAX_NODES {
                break;
            }
            out.extend(nodes);
            visited += 1;
        }
        self.cursor = (start + visited.max(1)) % ids.len();
        out
    }
    fn names_resolved(&self) -> bool {
        std::mem::take(&mut lock(&self.names).fresh)
    }
    pub fn receive(&mut self, bytes: &[u8], from: SocketAddr, now: Instant) -> bool {
        if !Self::is_stun(bytes) {
            return false;
        }
        let from = normalize(from);
        if let Some((txid, mapped)) = crate::stun::response(bytes)
            && let Some(i) = self
                .pending
                .iter()
                .position(|p| p.txid == txid && p.server == from)
        {
            let probe = self.pending.remove(i);
            (self.pending).retain(|p| (p.region, p.server) != (probe.region, probe.server));
            self.answers.push(Answer {
                region: probe.region,
                server: probe.server,
                mapped: normalize(mapped),
                rtt: now.saturating_duration_since(probe.sent),
            });
        }
        true
    }
    pub fn answered(&self) -> bool {
        self.pending.is_empty()
    }
    fn silent_regions(&mut self, failed: &mut Vec<u16>, current: &[(u16, Duration)], tcp: bool) {
        if tcp {
            failed.clone_from(&self.regions);
        }
        failed.retain(|r| !current.iter().any(|(c, _)| c == r));
        if !current.is_empty() {
            self.reachable = Some(true);
        } else if self.sent[0] || self.sent[1] {
            self.reachable = Some(false);
        }
    }
    /// Some when the report changed since the last round; latency alone is not a change.
    pub fn finish(&mut self) -> Option<LocalReport> {
        let mut failed: Vec<u16> = self.pending.iter().map(|p| p.region).collect();
        self.pending.clear();
        let mut latency: BTreeMap<(u16, bool), Duration> = BTreeMap::new();
        for a in &self.answers {
            let entry = latency
                .entry((a.region, a.server.is_ipv6()))
                .or_insert(a.rtt);
            *entry = (*entry).min(a.rtt);
        }
        // As Go: no UDP answer means TCP times pick the home but are not UDP latency.
        let mut tcp = BTreeMap::new();
        let mut due = false;
        if self.answers.is_empty() {
            let t = lock(&self.tcp);
            if t.at.is_some_and(|at| at.elapsed() < TCP_TTL) {
                tcp.clone_from(&t.latency);
            }
            // A tentative round waits for times taken after the busy start.
            let every = if self.tentative {
                CONFIRM_AFTER
            } else {
                INTERVAL
            };
            due = t.at.is_none_or(|at| at.elapsed() >= every);
            drop(t);
            if due {
                let targets = std::mem::take(&mut self.tcp_targets);
                let home = self.last.as_ref().map_or(0, |l| l.preferred_derp);
                measure_tcp(&self.tcp, self.sweeper.as_ref(), targets, home);
            }
        }
        let via_tcp = !tcp.is_empty();
        let ranked = if via_tcp { &tcp } else { &latency };
        let mut current = best_per_region(ranked.iter().map(|(&(r, _), &d)| (r, d)));
        ermine_core::small::sort_by_key(&mut current, |&(r, d)| (d, r));
        self.fast.clear();
        self.fast
            .extend(current.iter().take(FAST_REGIONS).map(|&(region, _)| region));
        let port_map = crate::portmap::report();
        let endpoints = self.endpoints(&port_map);
        let mapping_varies = self.mapping_varies();
        self.silent_regions(&mut failed, &current, via_tcp);
        if let Some(at) = self.full.take()
            && !self.answers.is_empty()
        {
            self.last_full = Some(at);
        }
        let now = Instant::now();
        self.history
            .retain(|(at, _)| now.saturating_duration_since(*at) < HISTORY);
        if !current.is_empty() {
            self.history.push((now, current.clone()));
        }
        let report = LocalReport {
            endpoints,
            preferred_derp: self.preferred(&current, &failed),
            derp_latency_us: latency
                .iter()
                .map(|(&(region, v6), rtt)| {
                    let family = if v6 { "v6" } else { "v4" };
                    let us = u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX);
                    (format!("{region}-{family}"), us)
                })
                .collect(),
            mapping_varies,
            // As tailscaled: no IPv6 to probe from is no working IPv6, which exit clients read.
            working_ipv6: (self.sent[0] || self.sent[1])
                .then(|| self.sent[1] && self.answers.iter().any(|a| a.server.is_ipv6())),
            working_udp: (self.sent[0] || self.sent[1]).then_some(!self.answers.is_empty()),
            upnp: port_map.upnp,
            pmp: port_map.pmp,
            pcp: port_map.pcp,
            have_port_map: port_map.mapping.is_some(),
        };
        // Its latency decides if it stays, so each round must measure it.
        if !self.fast.contains(&report.preferred_derp) {
            self.fast.push(report.preferred_derp);
        }
        ermine_core::health::set(
            ermine_core::health::Warnable::NetcheckFailed,
            report.working_udp == Some(false),
        );
        self.publish(&report, via_tcp, port_map);
        let old = self.last.as_ref().map_or(0, |l| l.preferred_derp);
        // A held home stayed without a comparison.
        let held = old != 0 && old == self.held;
        self.tentative &= current.is_empty() || due || held;
        if old == 0 && report.preferred_derp != 0 || held && self.tentative {
            self.confirm = Some(now + CONFIRM_AFTER);
        }
        if let Some(last) = &mut self.last {
            last.derp_latency_us.clone_from(&report.derp_latency_us);
            if *last == report {
                return None;
            }
        }
        self.last = Some(report.clone());
        Some(report)
    }
    fn mapping_varies(&self) -> Option<bool> {
        let mut v4 = self.answers.iter().filter(|a| a.server.is_ipv4());
        let first = v4.next()?;
        let mut rest = v4.filter(|a| a.server.ip() != first.server.ip()).peekable();
        rest.peek()?;
        Some(rest.any(|a| a.mapped != first.mapped))
    }
    // As Go: the fastest per family, then mappings two servers saw. Unlike Go, one of the last
    // report goes first, so RTT jitter does not change it.
    fn mappings(&self) -> Vec<SocketAddr> {
        let rank = |a: &&Answer| {
            let last = self.last.as_ref();
            let at = last.and_then(|l| l.endpoints.iter().position(|e| e.0 == a.mapped));
            (at.unwrap_or(usize::MAX), a.rtt)
        };
        let mut out: Vec<SocketAddr> = Vec::new();
        for v6 in [false, true] {
            let family = || self.answers.iter().filter(|a| a.server.is_ipv6() == v6);
            out.extend(family().min_by_key(rank).map(|a| a.mapped));
            let shared = |a: &&Answer| {
                family().any(|b| b.mapped == a.mapped && b.server.ip() != a.server.ip())
            };
            let mut more: Vec<_> = family().filter(shared).map(|a| a.mapped).collect();
            ermine_core::small::sort(&mut more);
            out.extend(more);
        }
        out
    }
    /// One lost packet must not move the home region.
    fn retry_home(
        &mut self,
        deadline: Instant,
        now: Instant,
        send: &mut dyn FnMut(&[u8], SocketAddr),
    ) {
        // The times that `next_due` wakes at: a probe itself is a little younger than its round.
        let due = (RETRIES_LEFT.iter()).filter(|left| now + **left >= deadline);
        let due = due.count();
        let region = self.last.as_ref().map_or(0, |l| l.preferred_derp);
        let mut asked: Vec<(SocketAddr, usize)> = Vec::new();
        for p in self.pending.iter().filter(|p| p.region == region) {
            match asked.iter_mut().find(|(server, _)| *server == p.server) {
                Some((_, times)) => *times += 1,
                None => asked.push((p.server, 1)),
            }
        }
        for (server, times) in asked {
            // The earlier requests stay: on a slow link their answers can still come.
            if times <= due {
                self.send_probe(region, server, now, send);
            }
        }
    }
    fn send_probe(
        &mut self,
        region: u16,
        server: SocketAddr,
        now: Instant,
        send: &mut dyn FnMut(&[u8], SocketAddr),
    ) -> bool {
        let mut txid = [0; 12];
        if ermine_crypto::random::fill(&mut txid).is_err() {
            return false;
        }
        // Its own send time: a full round takes a while. `now` is ahead only in tests.
        let at = now.max(Instant::now());
        send(&crate::stun::request(&txid), server);
        self.pending.push(Probe {
            txid,
            region,
            server,
            sent: at,
        });
        true
    }
    fn endpoints(&self, port_map: &crate::portmap::Report) -> Vec<(SocketAddr, u8)> {
        let mut endpoints: Vec<(SocketAddr, u8)> = Vec::new();
        // As Go, the gateway's mapping before STUN's view of it.
        let portmapped = port_map
            .mapping
            .map(|(a, _)| (SocketAddr::V4(a), PORTMAPPED));
        let mapped = self.mappings();
        // As Go: behind a hard NAT the user may have forwarded our own port by hand.
        let forwarded = (self.port != 0 && self.mapping_varies() == Some(true))
            .then(|| mapped.iter().find(|a| a.is_ipv4()))
            .flatten()
            .map(|a| (SocketAddr::new(a.ip(), self.port), STUN_LOCAL_PORT));
        let mapped = mapped.into_iter().map(|a| (a, STUN));
        let local = self.local.iter().map(|&a| (a, LOCAL));
        for (addr, kind) in self
            .explicit
            .iter()
            .map(|&a| (a, EXPLICIT))
            .chain(portmapped)
            .chain(mapped)
            .chain(forwarded)
            .chain(local)
        {
            if !endpoints.iter().any(|(e, _)| *e == addr) {
                endpoints.push((addr, kind));
            }
        }
        endpoints
    }
    // As Go: the best recent region alive now. The home stays unless the best is a third and
    // `SWITCH_MARGIN` faster, or the round is tentative.
    fn preferred(&self, current: &[(u16, Duration)], failed: &[u16]) -> u16 {
        let eligible = |r: &u16| {
            !self.homeless.contains(r) && (self.regions.is_empty() || self.regions.contains(r))
        };
        let old = self.last.as_ref().map_or(0, |l| l.preferred_derp);
        if old != 0 && eligible(&old) && (current.is_empty() || old == self.held) {
            return old;
        }
        let best = self.history_best();
        let Some(&(new, new_rtt)) = best
            .iter()
            .filter(|(r, _)| eligible(r) && !failed.contains(r))
            .min_by_key(|(r, rtt)| (*rtt, *r))
        else {
            return 0;
        };
        let old_now = current.iter().find(|(r, _)| *r == old).map(|&(_, d)| d);
        match old_now {
            Some(old_rtt)
                if !self.tentative
                    && old != new
                    && eligible(&old)
                    && (new_rtt * 3 > old_rtt * 2
                        || old_rtt.saturating_sub(new_rtt) < SWITCH_MARGIN) =>
            {
                old
            }
            _ => new,
        }
    }
    fn history_best(&self) -> Vec<(u16, Duration)> {
        best_per_region(self.history.iter().flat_map(|(_, r)| r.iter().copied()))
    }
    #[cold]
    fn publish(&self, report: &LocalReport, via_tcp: bool, port_map: crate::portmap::Report) {
        let mut latency = self.history_best();
        latency.sort_by_key(|&(r, d)| (d, r));
        let mapped = |v6: bool| {
            self.answers
                .iter()
                .find(|a| a.server.is_ipv6() == v6)
                .map(|a| a.mapped)
        };
        let mut published = Published {
            at: Some(SystemTime::now()),
            udp: report.working_udp,
            ipv6: report.working_ipv6,
            global_v4: mapped(false),
            global_v6: mapped(true),
            mapping_varies: report.mapping_varies,
            preferred: report.preferred_derp,
            latency,
            via_tcp,
            port_map,
            lacking: [None; 2],
        };
        tracing::debug!(
            home = published.preferred,
            latency = ?published.latency,
            tcp = via_tcp,
            "netcheck"
        );
        let mut last = lock(&PUBLISHED);
        published.lacking(self.sent, last.as_ref(), Instant::now());
        *last = Some(published);
    }
    fn reset(&mut self) {
        let (names, tcp) = (Arc::clone(&self.names), Arc::clone(&self.tcp));
        let mut n = lock(&names);
        let mut found = std::mem::take(&mut n.found);
        for (_, _, due) in &mut found {
            *due = None;
        }
        *n = Names {
            found,
            epoch: n.epoch.wrapping_add(1),
            busy: n.busy,
            added: n.added,
            ..Names::default()
        };
        drop(n);
        let mut t = lock(&tcp);
        *t = Tcp {
            epoch: t.epoch.wrapping_add(1),
            busy: t.busy && t.queued.is_none(),
            ..Tcp::default()
        };
        drop(t);
        let last = self.last.take().map(|last| LocalReport {
            preferred_derp: last.preferred_derp,
            ..LocalReport::default()
        });
        *self = Self {
            port: self.port,
            last,
            names,
            tcp,
            sweeper: self.sweeper.take(),
            namer: self.namer.take(),
            confirm: self.confirm,
            tentative: self.tentative,
            ..Self::default()
        };
    }
    pub fn is_stun(bytes: &[u8]) -> bool {
        bytes.len() >= 20 && bytes[0] & 0xc0 == 0 && bytes[4..8] == crate::stun::COOKIE
    }
}

fn best_per_region(latency: impl IntoIterator<Item = (u16, Duration)>) -> Vec<(u16, Duration)> {
    let mut out: Vec<(u16, Duration)> = Vec::new();
    for (region, rtt) in latency {
        match out.iter_mut().find(|(r, _)| *r == region) {
            Some((_, best)) => *best = (*best).min(rtt),
            None => out.push((region, rtt)),
        }
    }
    out
}

#[derive(Debug)]
struct Monitor {
    socket: ermine_net::netlink::Monitor,
    ready: bool,
}
impl Monitor {
    fn new(socket: ermine_net::netlink::Monitor) -> Self {
        Self {
            socket,
            ready: !ermine_core::helper::remote(),
        }
    }
    fn changed(&mut self, events: &mut [u8]) -> std::io::Result<bool> {
        if !self.ready {
            self.ready = ermine_net::netlink::monitor_ready(&self.socket)?;
        }
        if self.ready {
            ermine_net::netlink::topology_changed(&self.socket, events)
        } else {
            Ok(false)
        }
    }
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // Independent collection and DERP flags.
pub struct Driver {
    netcheck: Netcheck,
    reporter: Arc<Reporter>,
    port: u16,
    family: Family,
    explicit: Vec<SocketAddr>,
    tun: u32,
    map: Option<Arc<DerpMap>>,
    next: Option<Instant>,
    periodic: bool,
    round_done: Option<Instant>,
    rerun: bool,
    deadline: Option<Instant>,
    // Connected DERP home, sent to control in place of the netcheck pick.
    home: u16,
    report: Option<LocalReport>,
    derp_seen: Instant,
    sent: Option<LocalReport>,
    nested: crate::paths::Nested,
    candidates: Vec<IpAddr>,
    worker: Worker,
    // Before `port_map`: an unserved mapping task must be gone when its client drops.
    tasks: Option<Tasks>,
    monitor: Option<Monitor>,
    events: Box<[u8]>,
    epoch: Arc<AtomicBool>,
    context: Option<Context>,
    valid_until: Option<Instant>,
    dirty: bool,
    notified: bool,
    refresh_at: Instant,
    pending: bool,
    retry_at: Instant,
    fetch_backoff: Backoff,
    collect_gap: Backoff,
    collected: Option<Instant>,
    fetch_error: Option<String>,
    port_map: Option<crate::portmap::Client>,
    port_map_generation: u32,
    derp_up: bool,
}
impl Driver {
    pub fn new(
        reporter: Arc<Reporter>,
        port: u16,
        family: Family,
        explicit: Vec<SocketAddr>,
    ) -> Self {
        let (worker, collector) = topology::channel();
        let (sweep, named) = (rt::Signal::new(), rt::Signal::new());
        let netcheck = Netcheck {
            port,
            sweeper: Some(sweep.waker()),
            namer: Some(named.waker()),
            ..Netcheck::default()
        };
        let tasks = Tasks {
            collector,
            tcp: Arc::clone(&netcheck.tcp),
            sweep,
            names: Arc::clone(&netcheck.names),
            named,
            port_map: None,
        };
        Self {
            netcheck,
            reporter,
            port,
            family,
            explicit,
            tun: 0,
            map: None,
            next: Some(Instant::now()),
            periodic: false,
            round_done: None,
            rerun: false,
            deadline: None,
            home: 0,
            report: None,
            derp_seen: Instant::now(),
            sent: None,
            nested: unknown_prefixes(),
            candidates: Vec::new(),
            worker,
            tasks: Some(tasks),
            monitor: ermine_net::netlink::monitor().ok().map(Monitor::new),
            events: vec![0; 16 * 1024].into_boxed_slice(),
            epoch: Arc::new(AtomicBool::new(false)),
            context: None,
            valid_until: None,
            dirty: false,
            notified: false,
            refresh_at: Instant::now(),
            pending: false,
            retry_at: Instant::now(),
            fetch_backoff: Backoff::new(FETCH_RETRY_MIN, FETCH_RETRY_MAX),
            collect_gap: Backoff::new(COLLECT_GAP_MIN, COLLECT_GAP),
            collected: None,
            fetch_error: None,
            port_map: None,
            port_map_generation: crate::portmap::generation(),
            derp_up: false,
        }
    }
    /// Peer traffic keeps rounds every 30 s.
    pub fn set_active(&mut self, active: bool, now: Instant) {
        self.periodic = active;
        if active && self.deadline.is_none() {
            if !self.fresh(now) {
                self.next = Some(now);
            } else if self.next.is_none() {
                self.next = self.round_done.map(|done| done + INTERVAL);
            }
        }
    }
    pub fn recheck(&mut self, now: Instant) {
        self.next = Some(now);
        self.rerun |= self.deadline.is_some();
    }
    pub fn fresh(&self, now: Instant) -> bool {
        self.round_done
            .is_some_and(|done| now.saturating_duration_since(done) <= ENDPOINTS_FRESH)
    }
    pub fn measured(&self) -> Option<Instant> {
        self.round_done
    }
    pub fn refresh(&mut self, now: Instant) {
        if self.deadline.is_some()
            || self
                .round_done
                .is_some_and(|done| now.saturating_duration_since(done) < REFRESH_GAP)
        {
            return;
        }
        self.next = Some(now);
    }
    /// When `tick` next has work. STUN answers and map changes arrive as calls instead.
    pub fn next_due(&self, now: Instant) -> Instant {
        let ready = self.monitor.as_ref().map(|m| m.ready);
        let collecting = self.valid_until.is_none() || self.dirty || now >= self.refresh_at;
        let mut due = if !collecting {
            self.next
                .map_or(self.refresh_at, |n| n.min(self.refresh_at))
        } else if ready == Some(false) {
            // Readiness is read on a tick: nothing else wakes the driver for it.
            now + Duration::from_millis(250)
        } else {
            self.retry_at
        };
        if ready.is_none() {
            due = due.min(self.retry_at);
        }
        if self.pending {
            due = due.min(now + Duration::from_millis(250));
        }
        for t in [
            self.deadline.filter(|_| !collecting),
            (self.deadline.filter(|_| !collecting)).and_then(|end| {
                (RETRIES_LEFT.iter())
                    .filter_map(|left| end.checked_sub(*left))
                    .find(|at| *at > now)
            }),
            self.valid_until,
            Some(self.derp_seen + NO_DERP_AFTER).filter(|t| !self.derp_up && *t > now),
        ]
        .into_iter()
        .flatten()
        {
            due = due.min(t);
        }
        due
    }
    /// Call before `tasks`: the mapping is one of them.
    pub fn enable_port_mapping(&mut self) {
        if let Some(tasks) = &mut self.tasks {
            let (client, task) = crate::portmap::Client::new(self.port);
            tasks.port_map = Some(task);
            self.port_map = Some(client);
        }
    }
    pub fn tasks(&mut self) -> Option<Tasks> {
        self.tasks.take()
    }
    pub fn set_held(&mut self, region: u16) {
        self.netcheck.held = region;
    }
    pub fn reachable(&self) -> Option<bool> {
        self.netcheck.reachable
    }
    pub fn set_home(&mut self, home: u16) {
        self.derp_up = home != 0;
        if home != 0 {
            self.derp_seen = Instant::now();
        }
        if home == 0 || home == self.home {
            return;
        }
        self.home = home;
        if let Some(report) = self.report.clone() {
            self.submit(report);
        }
    }
    // Control hears the connected home; a failed submission is retried.
    fn submit(&mut self, report: LocalReport) {
        self.report = Some(report.clone());
        let report = LocalReport {
            preferred_derp: if self.home != 0 {
                self.home
            } else {
                report.preferred_derp
            },
            ..report
        };
        if self.sent.as_ref() == Some(&report) {
            return;
        }
        self.reporter.submit(report.clone());
        self.sent = Some(report);
    }
    pub fn set_tun(&mut self, ifindex: u32) {
        if self.tun != ifindex {
            self.tun = ifindex;
            self.invalidate();
        }
    }
    /// `send` sends at once: a wait in a queue would count as latency.
    pub fn tick(
        &mut self,
        map: Option<&Arc<DerpMap>>,
        now: Instant,
        send: &mut dyn FnMut(&[u8], SocketAddr),
    ) -> Option<(u16, Vec<SocketAddr>)> {
        self.tick_with_pinned(map, now, send, ermine_net::routing::pinned_tables)
    }
    fn tick_with_pinned(
        &mut self,
        map: Option<&Arc<DerpMap>>,
        now: Instant,
        send: &mut dyn FnMut(&[u8], SocketAddr),
        mut pinned: impl FnMut() -> [u32; 2],
    ) -> Option<(u16, Vec<SocketAddr>)> {
        if map != self.map.as_ref() {
            self.recheck(now);
        }
        let generation = crate::portmap::generation();
        if generation != self.port_map_generation {
            self.port_map_generation = generation;
            self.recheck(now);
        }
        self.map = map.cloned();
        let mut context = Context {
            tun: self.tun,
            pinned: pinned(),
            withhold: self.map.as_deref().is_none_or(|m| !m.regions.is_empty())
                && now.saturating_duration_since(self.derp_seen) < NO_DERP_AFTER,
            underlay: ermine_core::settings::underlay_epoch(),
        };
        if self.context != Some(context) {
            self.context = Some(context);
            self.invalidate();
            self.retry_at = now;
        }
        if self.valid_until.is_some_and(|until| now >= until) {
            self.invalidate();
        }
        self.watch(now);
        self.dirty |= now >= self.refresh_at;
        let mut done = if self.valid_until.is_none() {
            self.withdraw()
        } else {
            None
        };
        if self.pending {
            match self.worker.take() {
                Ok(Some((request, result))) => {
                    self.pending = false;
                    self.watch(now);
                    done = self.apply(&request, result, context, now).or(done);
                    self.dirty |= self.unclassified();
                }
                Err(_) => {
                    self.pending = false;
                    self.invalidate();
                    self.retry_at = now + Duration::from_secs(1);
                }
                Ok(None) => (),
            }
        }
        let latest = pinned();
        if latest != context.pinned {
            context.pinned = latest;
            self.context = Some(context);
            self.invalidate();
            self.retry_at = now;
            done = self.withdraw().or(done);
        }
        if self.valid_until.is_none() || self.dirty {
            self.collect(context, now);
            return done;
        }
        if let Some(deadline) = self.deadline {
            if now < deadline && !self.netcheck.answered() {
                self.netcheck.retry_home(deadline, now, send);
                return None;
            }
            self.deadline = None;
            self.next = if std::mem::take(&mut self.rerun) {
                Some(now)
            } else {
                self.periodic.then_some(now + INTERVAL)
            };
            self.round_done = Some(now);
            if let Some(report) = self.report.clone() {
                self.submit(report);
            }
            if let Some(report) = self.netcheck.finish() {
                log(&report);
                let endpoints = report.endpoints.iter().map(|e| e.0).collect();
                done = Some((report.preferred_derp, endpoints));
                self.submit(report);
            }
            if let Some(at) = self.netcheck.confirm {
                self.next = Some(self.next.map_or(at, |next| next.min(at)));
            }
        }
        let resolved = self.netcheck.names_resolved() | self.netcheck.tcp_measured();
        if self.next.is_none_or(|next| now < next) && !resolved {
            return done;
        }
        let empty = DerpMap::default();
        let map = self.map.as_deref().unwrap_or(&empty);
        self.netcheck.start_round(map, now, send);
        self.deadline = Some(now + ROUND);
        self.rerun = false;
        done
    }
    // Only a proven difference withdraws endpoints. A snapshot that a notification overlapped is
    // not installed.
    fn apply(
        &mut self,
        request: &Request,
        result: std::io::Result<Snapshot>,
        context: Context,
        now: Instant,
    ) -> Option<(u16, Vec<SocketAddr>)> {
        if !Arc::ptr_eq(&request.epoch, &self.epoch)
            || request.context != context
            || now >= request.at + STALE_AFTER
        {
            return None;
        }
        let snapshot = match result {
            Ok(snapshot) if self.monitor.is_some() => snapshot,
            Ok(_) => return None,
            Err(error) => {
                self.fetch_failed(format!("topology: {error}"), now);
                return None;
            }
        };
        self.fetch_backoff.reset();
        self.fetch_error = None;
        if let Some(client) = &self.port_map
            && !self.notified
        {
            client.set_underlay(snapshot.port_map);
        }
        let published = self.valid_until.is_some();
        if published
            && snapshot.local == self.netcheck.local
            && snapshot.nested.prefixes == self.nested.prefixes
        {
            if !self.notified {
                self.nested.exact = snapshot.nested.exact;
                self.nested.unroutable = snapshot.nested.unroutable;
                self.accept(request.at);
            }
            return None;
        }
        // Routes through other tunnels only steer peer paths: published endpoints stay until a
        // fresh round, so another VPN coming up does not empty them.
        if published && snapshot.local == self.netcheck.local {
            if !self.notified {
                self.nested = snapshot.nested;
                self.accept(request.at);
                self.deadline = None;
                self.next = Some(now);
            }
            return None;
        }
        let done = if published {
            self.invalidate();
            self.withdraw()
        } else {
            None
        };
        if !self.notified {
            self.nested = snapshot.nested;
            self.netcheck.set_endpoints(
                snapshot.local,
                &self.explicit,
                self.family == Family::Dual,
            );
            self.accept(request.at);
            self.next = Some(now);
        }
        done
    }
    fn accept(&mut self, at: Instant) {
        self.dirty = false;
        self.refresh_at = at + TOPOLOGY_INTERVAL;
        self.valid_until = Some(self.refresh_at + STALE_AFTER);
    }
    fn fetch_failed(&mut self, text: String, now: Instant) {
        if self.fetch_error.as_deref() != Some(&text) {
            tracing::warn!("netcheck: {text}");
            self.fetch_error = Some(text);
        }
        self.retry_at = now + self.fetch_backoff.step();
    }
    fn withdraw(&mut self) -> Option<(u16, Vec<SocketAddr>)> {
        let report = LocalReport {
            preferred_derp: self.report.as_ref().map_or(self.home, |r| r.preferred_derp),
            ..LocalReport::default()
        };
        if self.report.as_ref() == Some(&report) {
            return None;
        }
        let home = report.preferred_derp;
        self.submit(report);
        Some((home, Vec::new()))
    }
    fn invalidate(&mut self) {
        self.epoch.store(true, Ordering::Relaxed);
        self.worker.retire();
        self.epoch = Arc::new(AtomicBool::new(false));
        self.valid_until = None;
        self.deadline = None;
        self.nested = unknown_prefixes();
        self.netcheck.reset();
    }
    fn watch(&mut self, now: Instant) {
        if let Some(monitor) = &mut self.monitor {
            match monitor.changed(&mut self.events) {
                Ok(false) => (),
                Ok(true) => {
                    self.dirty = true;
                    self.notified = true;
                }
                Err(error) => {
                    tracing::warn!("netcheck: topology notifications: {error}");
                    self.monitor = None;
                    self.invalidate();
                    self.retry_at = now + self.fetch_backoff.step();
                }
            }
        } else if now >= self.retry_at {
            match ermine_net::netlink::monitor() {
                Ok(monitor) => {
                    self.monitor = Some(Monitor::new(monitor));
                    self.invalidate();
                }
                Err(error) => self.fetch_failed(format!("topology monitor: {error}"), now),
            }
        }
    }
    fn collect(&mut self, context: Context, now: Instant) {
        if self.pending || !self.monitor.as_ref().is_some_and(|m| m.ready) || now < self.retry_at {
            return;
        }
        let request = Request {
            epoch: Arc::clone(&self.epoch),
            context,
            at: now,
            port: self.port,
            family: self.family,
            candidates: self.candidates.clone(),
        };
        self.notified = false;
        self.pending = self.worker.request(request);
        if self
            .collected
            .replace(now)
            .is_none_or(|at| now.saturating_duration_since(at) >= COLLECT_GAP * 2)
        {
            self.collect_gap.reset();
        }
        self.retry_at = now + self.collect_gap.step();
        if !self.pending {
            self.invalidate();
            self.retry_at = now + Duration::from_secs(1);
        }
    }
    pub fn sync_endpoints(&self, now: Instant, out: &mut Vec<SocketAddr>) -> bool {
        let valid = self.valid_until.is_some_and(|until| now < until);
        let mapping = crate::portmap::report()
            .mapping
            .map(|m| SocketAddr::V4(m.0));
        let live = || {
            (self.report.iter().filter(|_| valid))
                .flat_map(|r| &r.endpoints)
                .filter(|&&(addr, kind)| kind != PORTMAPPED || Some(addr) == mapping)
                .map(|e| e.0)
        };
        if live().eq(out.iter().copied()) {
            return false;
        }
        out.clear();
        out.extend(live());
        true
    }
    pub fn nested(&self) -> &crate::paths::Nested {
        &self.nested
    }
    pub fn set_candidates(&mut self, candidates: &[IpAddr]) {
        let candidates = &candidates[..candidates.len().min(ermine_net::netlink::MAX_LOOKUPS)];
        if candidates == self.candidates.as_slice() {
            return;
        }
        candidates.clone_into(&mut self.candidates);
        self.dirty |= self.unclassified();
    }
    fn unclassified(&self) -> bool {
        self.candidates
            .iter()
            .any(|ip| self.nested.exact.binary_search_by_key(ip, |e| e.0).is_err())
    }
    pub fn receive(&mut self, bytes: &[u8], from: SocketAddr, now: Instant) -> bool {
        self.netcheck.receive(bytes, from, now)
    }
}

fn log(report: &LocalReport) {
    static LAST: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
    let line = summary(report);
    let mut last = ermine_core::small::lock(&LAST);
    if *last != line {
        tracing::info!("{line}");
        *last = line;
    }
}

fn summary(report: &LocalReport) -> String {
    let mut endpoints = report.endpoints.clone();
    endpoints.sort_unstable_by_key(|&(addr, kind)| (std::cmp::Reverse(kind), addr));
    let endpoints: Vec<String> = endpoints
        .iter()
        .map(|(addr, kind)| format!("{addr}/{kind}"))
        .collect();
    format!(
        "netcheck: udp={:?} ipv6={:?} mapping_varies={:?} derp={} endpoints=[{}]",
        report.working_udp,
        report.working_ipv6,
        report.mapping_varies,
        report.preferred_derp,
        endpoints.join(" ")
    )
}

const MAIN_TABLE: u32 = 254;
const DEFAULT_TABLE: u32 = 253;
// Without DERP for this long, peers learn VPN addresses only from control: publish them.
const NO_DERP_AFTER: Duration = Duration::from_secs(60);
// Unknown topology must never promote a VPN path to native.
fn unknown_prefixes() -> crate::paths::Nested {
    crate::paths::Nested {
        exact: Vec::new(),
        prefixes: vec![
            ipnet::Ipv4Net::default().into(),
            ipnet::Ipv6Net::default().into(),
        ],
        own: Vec::new(),
        unknown: true,
        unroutable: Vec::new(),
    }
}

// A private address on a tunnel only reaches peers through it: paths there encrypt twice yet
// can look fastest. They are withheld while DERP works. Public ones stay (PPPoE).
fn inside_tunnel(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

fn punch(net: ipnet::IpNet, hole: ipnet::IpNet, out: &mut Vec<ipnet::IpNet>) {
    let mut rest = net;
    while rest.prefix_len() < hole.prefix_len() {
        let Ok(halves) = rest.subnets(rest.prefix_len() + 1) else {
            return;
        };
        for half in halves {
            if half.contains(&hole) {
                rest = half;
            } else {
                out.push(half);
            }
        }
    }
}

// What other VPNs carry. A longer route over a real link wins. A VPN's default route counts only if
// it is the best one, and our sockets are not pinned past it.
fn nested_prefixes(
    addresses: &[(u32, ipnet::IpNet)],
    routes: impl Iterator<Item = ermine_net::netlink::RouteEntry>,
    tunnels: &[u32],
    tun: u32,
    pinned: [u32; 2],
) -> Vec<ipnet::IpNet> {
    let pin = |ip: IpAddr| pinned[usize::from(ip.is_ipv6())];
    let mut routes: Vec<_> = routes
        .filter(ermine_net::netlink::RouteEntry::is_unicast)
        .filter(|r| {
            matches!(r.table, DEFAULT_TABLE | MAIN_TABLE) || r.table == pin(r.prefix.addr())
        })
        .collect();
    let ends = |routes: &[ermine_net::netlink::RouteEntry], v6: bool| {
        pinned[usize::from(v6)] != 0
            || routes.iter().any(|r| {
                r.table == MAIN_TABLE
                    && r.prefix.prefix_len() == 0
                    && r.prefix.addr().is_ipv6() == v6
            })
    };
    let ended = [ends(&routes, false), ends(&routes, true)];
    routes.retain(|r| {
        let family = usize::from(r.prefix.addr().is_ipv6());
        r.table != DEFAULT_TABLE || pinned[family] == DEFAULT_TABLE || !ended[family]
    });
    let best_default = |v4: bool| {
        routes
            .iter()
            .filter(|r| r.oif != tun && r.prefix.prefix_len() == 0)
            .filter(|r| r.prefix.addr().is_ipv4() == v4)
            .filter(|r| match pinned[usize::from(!v4)] {
                0 => matches!(r.table, MAIN_TABLE | DEFAULT_TABLE),
                table => r.table == table,
            })
            .min_by_key(|r| r.metric)
            .filter(|r| tunnels.contains(&r.oif))
            .map(|r| (r.prefix, r.table == MAIN_TABLE, r.metric))
    };
    let on_links = addresses
        .iter()
        .filter(|(index, _)| tunnels.contains(index))
        .map(|(_, net)| (net.trunc(), true, u32::MAX));
    let carried = routes
        .iter()
        .filter(|r| tunnels.contains(&r.oif) && r.prefix.prefix_len() > 0)
        .map(|r| (r.prefix, r.table == MAIN_TABLE, r.metric));
    let defaults = [best_default(true), best_default(false)];
    // Per piece: route length, whether it is in main, metric. Main is looked up first, then a
    // longer route or a better metric.
    let mut out: Vec<(ipnet::IpNet, u8, bool, u32)> = Vec::new();
    for (net, main, metric) in on_links
        .chain(carried)
        .chain(defaults.into_iter().flatten())
    {
        let piece = (net, net.prefix_len(), main, metric);
        if !out.contains(&piece) {
            out.push(piece);
        }
    }
    let real = |r: &&ermine_net::netlink::RouteEntry| {
        r.oif != 0 && r.oif != tun && !tunnels.contains(&r.oif) && r.prefix.prefix_len() > 0
    };
    for hole in routes.iter().filter(real) {
        let first = hole.table == MAIN_TABLE;
        let (cost, hole) = (hole.metric, hole.prefix);
        let mut next = Vec::with_capacity(out.len());
        for (net, len, main, metric) in out {
            let longer =
                (hole.prefix_len(), std::cmp::Reverse(cost)) > (len, std::cmp::Reverse(metric));
            if !(first && !main || first == main && longer) {
                next.push((net, len, main, metric));
            } else if hole.contains(&net) {
            } else if net.contains(&hole) {
                let mut pieces = Vec::new();
                punch(net, hole, &mut pieces);
                next.extend(pieces.into_iter().map(|piece| (piece, len, main, metric)));
            } else {
                next.push((net, len, main, metric));
            }
        }
        out = next;
    }
    let mut nets = Vec::with_capacity(out.len());
    for (net, ..) in out {
        if !nets.contains(&net) {
            nets.push(net);
        }
    }
    nets
}

// IFF_UP and IFF_RUNNING.
const LIVE_LINK: u32 = 0x1 | 0x40;

// Documentation, benchmarking and CLAT ranges: never a real host, though routers use them inside.
fn reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            matches!(
                o,
                [192, 0, 0, 0..=7]
                    | [192, 0, 2, _]
                    | [198, 51, 100, _]
                    | [203, 0, 113, _]
                    | [198, 18 | 19, _, _]
            )
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 2 && s[2] == 0)
                || s[0] == 0x3fff && s[1] < 0x1000
        }
    }
}

fn local_endpoints(
    addresses: &[(u32, ipnet::IpNet)],
    tunnels: &[u32],
    tun: u32,
    port: u16,
    family: Family,
    withhold: bool,
) -> Vec<SocketAddr> {
    let tailnet: [ipnet::IpNet; 2] = [
        ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert([100, 64, 0, 0].into(), 10)),
        ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
            [0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0].into(),
            48,
        )),
    ];
    let mut out = Vec::new();
    for &(index, net) in addresses {
        let ip = net.addr();
        let usable = match ip {
            IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
            IpAddr::V6(v6) => family == Family::Dual && !v6.is_unicast_link_local(),
        };
        if index == tun
            || !usable
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || reserved(ip)
            || tailnet.iter().any(|t| t.contains(&ip))
            || (withhold && tunnels.contains(&index) && inside_tunnel(ip))
        {
            continue;
        }
        let addr = SocketAddr::new(ip, port);
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_control::shared::{DerpNode, DerpRegion};
    use std::net::UdpSocket;

    #[test]
    fn names_wanted_during_an_invalidated_lookup_start_the_next_one() {
        let mut names = Names {
            busy: true,
            epoch: 2,
            ..Names::default()
        };
        names.get("derp.example", Instant::now());
        names.finish(1);
        assert!(names.busy);
        // A batch that ran out of time waits for the next round.
        names.finish(2);
        assert!(!names.busy);
    }

    #[test]
    fn the_logged_summary_ignores_endpoint_order() {
        let ep = |s: &str, kind| (s.parse::<SocketAddr>().unwrap(), kind);
        let a = LocalReport {
            endpoints: vec![
                ep("192.168.1.1:41641", 1),
                ep("91.0.0.1:8877", 2),
                ep("[2a02::1]:41641", 2),
            ],
            preferred_derp: 4,
            ..LocalReport::default()
        };
        let mut b = a.clone();
        b.endpoints.reverse();
        assert_eq!(summary(&a), summary(&b));
        assert!(
            summary(&a)
                .ends_with("endpoints=[91.0.0.1:8877/2 [2a02::1]:41641/2 192.168.1.1:41641/1]"),
            "{}",
            summary(&a)
        );
        b.preferred_derp = 22;
        assert_ne!(summary(&a), summary(&b));
    }
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    // libc answers localhost; the underlay resolver under a blocked underlay does not.
    // The blocked selection is process-wide, so it runs in a child.
    #[test]
    fn stun_names_follow_the_underlay_restriction() -> Result {
        if ermine_core::testing::rerun_in_child(
            "netcheck::tests::stun_names_follow_the_underlay_restriction",
            "ERMINE_STUN_CHILD",
        )? {
            return Ok(());
        }
        ermine_core::selection::set_selection(ermine_core::settings::Selection {
            listed: vec!["wan9".to_owned()],
            blocked: true,
            ..ermine_core::settings::Selection::default()
        });
        let names = SharedNames::default();
        lock(&names).get("localhost", Instant::now());
        let signal = rt::Signal::new();
        resolve(&names, Some(&signal.waker()));
        assert!(lock(&names).busy);
        rt::block_on(lookup_names(&names))?;
        {
            let mut n = lock(&names);
            assert!(n.fresh && !n.busy);
            assert_eq!(n.found.len(), 1);
            assert_eq!(n.found[0].1, Vec::<IpAddr>::new());
            // A failed repeat keeps the known address and is retried soon.
            n.found[0].1 = vec![IpAddr::from([192, 0, 2, 9])];
            n.get("localhost", Instant::now() + NAME_TTL);
            assert_eq!(n.wanted, ["localhost"]);
        }
        rt::block_on(lookup_names(&names))?;
        let now = Instant::now();
        let mut n = lock(&names);
        assert_eq!(n.get("localhost", now), [IpAddr::from([192, 0, 2, 9])]);
        assert_eq!(n.wanted, Vec::<String>::new());
        n.get("localhost", now + NAME_RETRY);
        assert_eq!(n.wanted, ["localhost"]);
        Ok(())
    }

    #[test]
    fn a_home_known_by_name_stays_after_a_reset() -> Result {
        let _report = crate::portmap::test_report_lock();
        let mut named = node(None, None, 3479)?;
        named.host = "localhost".into();
        named.ipv4_dns = true;
        let map = map(vec![
            (1, vec![node(Some("192.0.2.1"), None, 3478)?]),
            (9, vec![named]),
        ]);
        let round = |n: &mut Netcheck, now: Instant| -> Result {
            let mut sent = Vec::new();
            n.start_round(&map, now, &mut |bytes, to| sent.push((bytes.to_vec(), to)));
            for (request, to) in sent {
                let ms = if to.port() == 3479 { 32 } else { 30 };
                let txid: TxId = request[8..20].try_into()?;
                let reply = crate::stun::success(&txid, "203.0.113.5:9".parse()?);
                n.receive(&reply, to, now + Duration::from_millis(ms));
            }
            n.finish();
            assert_eq!(n.last.as_ref().map(|l| l.preferred_derp), Some(9));
            Ok(())
        };
        let mut n = Netcheck {
            last: Some(LocalReport {
                preferred_derp: 9,
                ..LocalReport::default()
            }),
            ..Netcheck::default()
        };
        let cache = Arc::clone(&n.names);
        let now = Instant::now() + ROUND;
        lock(&cache).get("localhost", now);
        rt::block_on(lookup_names(&cache))?;
        lock(&cache).added = false;
        round(&mut n, now)?;
        assert_eq!(lock(&cache).wanted, Vec::<String>::new());
        n.reset();
        // The driver took its time before the reset.
        round(&mut n, now)?;
        assert_eq!(lock(&cache).wanted, ["localhost"]);
        rt::block_on(lookup_names(&cache))?;
        round(&mut n, now + INTERVAL)
    }

    #[test]
    fn port_mapped_endpoint_comes_after_explicit_and_before_stun() -> Result {
        let mut n = Netcheck::default();
        n.set_endpoints(
            vec!["192.168.1.2:41641".parse()?],
            &["198.51.100.9:41641".parse()?],
            false,
        );
        n.answers.push(Answer {
            region: 1,
            server: "192.0.2.1:3478".parse()?,
            mapped: "203.0.113.5:41641".parse()?,
            rtt: Duration::from_millis(5),
        });
        let report = crate::portmap::Report {
            pcp: Some(true),
            mapping: Some(("203.0.113.5:41641".parse()?, crate::portmap::Protocol::Pcp)),
            ..crate::portmap::Report::default()
        };
        assert_eq!(
            n.endpoints(&report),
            [
                ("198.51.100.9:41641".parse()?, EXPLICIT),
                ("203.0.113.5:41641".parse()?, PORTMAPPED),
                ("192.168.1.2:41641".parse()?, LOCAL),
            ]
        );
        assert_eq!(
            n.endpoints(&crate::portmap::Report::default())[1],
            ("203.0.113.5:41641".parse()?, STUN)
        );
        Ok(())
    }

    #[test]
    fn a_hard_nats_single_mappings_are_not_advertised() -> Result {
        let mut n = Netcheck::default();
        n.set_endpoints(vec!["192.168.1.2:41641".parse()?], &[], true);
        let answer = |i: u8, mapped: &str, ms: u64| -> Result<Answer> {
            Ok(Answer {
                region: u16::from(i),
                server: SocketAddr::from(([192, 0, 2, i], 3478)),
                mapped: mapped.parse()?,
                rtt: Duration::from_millis(ms),
            })
        };
        for i in 1..20 {
            let mapped = format!("203.0.113.5:{}", 1000 + u16::from(i));
            n.answers.push(answer(i, &mapped, 100 - u64::from(i))?);
        }
        n.answers.push(answer(30, "203.0.113.6:7", 200)?);
        n.answers.push(answer(31, "203.0.113.6:7", 200)?);
        let found = n.endpoints(&crate::portmap::Report::default());
        assert_eq!(
            found,
            [
                ("203.0.113.5:1019".parse()?, STUN),
                ("203.0.113.6:7".parse()?, STUN),
                ("192.168.1.2:41641".parse()?, LOCAL),
            ]
        );
        n.answers.reverse();
        assert_eq!(n.endpoints(&crate::portmap::Report::default()), found);
        n.port = 41641;
        let forwarded = ("203.0.113.5:41641".parse()?, STUN_LOCAL_PORT);
        assert_eq!(
            n.endpoints(&crate::portmap::Report::default())[2],
            forwarded
        );
        n.reset();
        assert_eq!(n.port, 41641);
        for i in [1, 2] {
            n.answers.push(answer(i, "203.0.113.5:9", 5)?);
        }
        let found = n.endpoints(&crate::portmap::Report::default());
        assert_eq!(found, [("203.0.113.5:9".parse()?, STUN)]);
        Ok(())
    }

    #[test]
    fn rtt_jitter_does_not_change_the_reported_mapping() -> Result {
        // The port that each server sees: one per server, then one per pair of servers.
        for ports in [&[1000, 2000][..], &[1000, 1000, 2000, 2000]] {
            let mut n = Netcheck::default();
            for round in 0..6 {
                n.answers.clear();
                for (i, &port) in (0_u8..).zip(ports) {
                    let slow = (port == 1000) == (round % 2 == 0);
                    n.answers.push(Answer {
                        region: 1,
                        server: SocketAddr::from(([192, 0, 2, i], 3478)),
                        mapped: SocketAddr::from(([203, 0, 113, 7], port)),
                        rtt: Duration::from_millis(20 + u64::from(slow)),
                    });
                }
                let changed = n.finish().is_some();
                assert_eq!(changed, round == 0, "{ports:?}, round {round}");
            }
            // The old mapping is gone, so the live one is reported.
            n.answers.retain(|a| a.mapped.port() == 1000);
            let report = n.finish().ok_or("no change")?;
            assert_eq!(report.endpoints, [("203.0.113.7:1000".parse()?, STUN)]);
        }
        Ok(())
    }

    #[test]
    fn a_home_behind_the_fast_regions_stays_between_full_rounds() -> Result {
        let rtt = |region: u16| match region {
            1..=3 => Duration::from_millis(24 + u64::from(region)),
            27 => Duration::from_millis(28),
            _ => Duration::from_millis(150),
        };
        let mut map = DerpMap::default();
        for id in 1..=28_u8 {
            let node = |host| DerpNode {
                ipv4: Some([10, 0, id, host].into()),
                stun_port: 3478,
                ..DerpNode::default()
            };
            let region = DerpRegion {
                id: id.into(),
                nodes: vec![node(1), node(2)],
                ..DerpRegion::default()
            };
            map.regions.insert(region.id, region);
        }
        let mut n = Netcheck {
            last: Some(LocalReport {
                preferred_derp: 27,
                ..LocalReport::default()
            }),
            ..Netcheck::default()
        };
        let start = Instant::now() + ROUND;
        for round in 0..8 {
            let now = start + INTERVAL * round;
            let mut sent = Vec::new();
            n.start_round(&map, now, &mut |bytes, to| sent.push((bytes.to_vec(), to)));
            if round > 0 {
                let home = |to: &SocketAddr| to.ip().to_string().starts_with("10.0.27.");
                assert_eq!(sent.iter().filter(|(_, to)| home(to)).count(), 2);
                assert_eq!(sent.len(), 8);
            }
            for (request, server) in sent {
                let IpAddr::V4(ip) = server.ip() else {
                    return Err("family".into());
                };
                let txid: TxId = request[8..20].try_into()?;
                let reply = crate::stun::success(&txid, "203.0.113.5:9".parse()?);
                n.receive(&reply, server, now + rtt(ip.octets()[2].into()));
            }
            n.finish();
            let home = n.last.as_ref().map(|l| l.preferred_derp);
            assert_eq!(home, Some(27), "round {round}");
        }
        Ok(())
    }

    #[test]
    fn a_silent_home_is_asked_again_within_the_round() -> Result {
        let mut n = Netcheck::default();
        let start = Instant::now() + ROUND;
        n.last = Some(LocalReport {
            preferred_derp: 1,
            ..LocalReport::default()
        });
        for region in [1, 2] {
            n.pending.push(Probe {
                txid: [0; 12],
                region,
                server: SocketAddr::from(([192, 0, 2, 1], 3477 + region)),
                sent: start,
            });
        }
        let mut sent = Vec::new();
        for ms in [0, 999, 1000, 1500] {
            let at = start + Duration::from_millis(ms);
            n.retry_home(start + ROUND, at, &mut |bytes, to| {
                sent.push((bytes.to_vec(), to));
            });
        }
        assert_eq!(sent.len(), 1);
        let txid: TxId = sent[0].0[8..20].try_into()?;
        let reply = crate::stun::success(&txid, "203.0.113.5:9".parse()?);
        n.receive(&reply, sent[0].1, start + Duration::from_millis(1020));
        assert_eq!(n.answers[0].rtt, Duration::from_millis(20));
        assert_eq!(n.pending.len(), 1, "only the other region is left");
        Ok(())
    }

    #[test]
    fn a_late_answer_of_the_home_counts_after_it_was_asked_again() -> Result {
        let mut n = Netcheck::default();
        let start = Instant::now();
        n.last = Some(LocalReport {
            preferred_derp: 1,
            ..LocalReport::default()
        });
        let server = SocketAddr::from(([192, 0, 2, 1], 3478));
        n.pending.push(Probe {
            txid: [7; 12],
            region: 1,
            server,
            sent: start,
        });
        let mut sent = 0;
        // The first retry comes late, the second on time.
        for ms in [1005, 2000] {
            let at = start + Duration::from_millis(ms);
            n.retry_home(start + ROUND, at, &mut |_, _| sent += 1);
        }
        assert_eq!(sent, 2);
        let reply = crate::stun::success(&[7; 12], "203.0.113.5:9".parse()?);
        n.receive(&reply, server, start + Duration::from_millis(2300));
        assert_eq!(n.answers[0].rtt, Duration::from_millis(2300));
        assert!(n.answered());
        Ok(())
    }

    #[test]
    fn slow_dump_does_not_stall_rx() -> Result {
        use std::sync::mpsc;
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        let (progress_tx, progress_rx) = mpsc::sync_channel(1);
        let reporter = Arc::new(Reporter::default());
        let mut driver = Driver::new(reporter, 41641, Family::V4, Vec::new());
        driver.worker = Worker::spawn(move |_, _| {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
            Ok(ermine_net::netlink::Topology::default())
        })?;
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let address = socket.local_addr()?;
        let rx = std::thread::spawn(move || -> std::io::Result<()> {
            driver.tick(None, Instant::now(), &mut |_, _| {});
            let mut bytes = [0; 64];
            let (len, from) = socket.recv_from(&mut bytes)?;
            assert!(!driver.receive(&bytes[..len], from, Instant::now()));
            let _ = progress_tx.send(());
            Ok(())
        });
        entered_rx.recv_timeout(Duration::from_secs(5))?;
        UdpSocket::bind("127.0.0.1:0")?.send_to(b"next RX packet", address)?;
        let progressed = progress_rx.recv_timeout(Duration::from_secs(5));
        drop(release_tx);
        rx.join().map_err(|_| "RX panicked")??;
        assert!(progressed.is_ok(), "RX stalled behind the topology dump");
        Ok(())
    }

    struct Controlled {
        driver: Driver,
        reporter: Arc<Reporter>,
        pinned: [u32; 2],
        events: std::os::unix::net::UnixDatagram,
        entered: std::sync::mpsc::Receiver<()>,
        // Disconnect before Driver::drop joins the collector.
        raw: Option<std::sync::mpsc::SyncSender<std::io::Result<ermine_net::netlink::Topology>>>,
    }
    impl Drop for Controlled {
        fn drop(&mut self) {
            drop(self.raw.take());
        }
    }
    impl Controlled {
        fn new() -> Result<Self> {
            let reporter = Arc::new(Reporter::default());
            let mut driver = Driver::new(Arc::clone(&reporter), 7, Family::Dual, Vec::new());
            let (monitor, events) = std::os::unix::net::UnixDatagram::pair()?;
            driver.monitor = Some(Monitor::new(monitor.into()));
            let (entered_tx, entered) = std::sync::mpsc::sync_channel(1);
            let (raw, results) = std::sync::mpsc::sync_channel(1);
            driver.worker = Worker::spawn(move |_, _| {
                let _ = entered_tx.send(());
                results
                    .recv()
                    .unwrap_or_else(|_| Err(std::io::ErrorKind::Interrupted.into()))
            })?;
            driver.set_tun(4);
            Ok(Self {
                driver,
                reporter,
                pinned: [0; 2],
                events,
                entered,
                raw: Some(raw),
            })
        }
        fn tick(
            &mut self,
            map: Option<&Arc<DerpMap>>,
            now: Instant,
        ) -> Option<(u16, Vec<SocketAddr>)> {
            self.driver
                .tick_with_pinned(map, now, &mut |_, _| {}, || self.pinned)
        }
        fn quiet(&mut self, now: Instant) {
            self.driver.port_map_generation = crate::portmap::generation();
            self.tick(None, now);
        }
        fn result(&self, raw: std::io::Result<ermine_net::netlink::Topology>) -> Result {
            self.raw.as_ref().ok_or("collector stopped")?.send(raw)?;
            Ok(())
        }
        fn change(&self) -> Result {
            let mut event = [0; 16];
            event[..4].copy_from_slice(&16_u32.to_ne_bytes());
            event[4..6].copy_from_slice(&16_u16.to_ne_bytes());
            self.events.send(&event)?;
            Ok(())
        }
        fn next_request(&mut self, map: Option<&Arc<DerpMap>>, now: Instant) -> Result {
            let until = Instant::now() + Duration::from_secs(5);
            loop {
                self.tick(map, now);
                if self.entered.try_recv().is_ok() {
                    return Ok(());
                }
                if Instant::now() >= until {
                    return Err("no collector request".into());
                }
                std::thread::yield_now();
            }
        }
        fn settle(
            &mut self,
            map: Option<&Arc<DerpMap>>,
            now: Instant,
        ) -> Result<Option<(u16, Vec<SocketAddr>)>> {
            let until = Instant::now() + Duration::from_secs(5);
            let mut done = None;
            while self.driver.pending {
                done = self.tick(map, now).or(done);
                if Instant::now() >= until {
                    return Err("result not consumed".into());
                }
                std::thread::yield_now();
            }
            Ok(done)
        }
        fn snapshot(&mut self, map: Option<&Arc<DerpMap>>, now: Instant) -> Result {
            self.next_request(map, now)?;
            self.result(Ok(raw_topology(false)?))?;
            self.accept(map, now)
        }
        fn publish(&mut self, map: Option<&Arc<DerpMap>>, now: Instant) -> Result {
            self.snapshot(map, now)?;
            self.tick(map, now);
            assert_ne!(self.reporter.take().ok_or("initial report")?.endpoints, []);
            Ok(())
        }
        fn accept(&mut self, map: Option<&Arc<DerpMap>>, now: Instant) -> Result {
            let until = Instant::now() + Duration::from_secs(5);
            while self.driver.valid_until.is_none() {
                self.tick(map, now);
                if Instant::now() >= until {
                    return Err("no valid snapshot".into());
                }
                std::thread::yield_now();
            }
            Ok(())
        }
    }
    fn raw_topology(vpn: bool) -> Result<ermine_net::netlink::Topology> {
        Ok(ermine_net::netlink::Topology {
            addresses: vec![(2, "192.168.1.2/24".parse()?)],
            links: vec![(
                2,
                if vpn { 0x51 } else { 0x41 },
                if vpn { 0xfffe } else { 1 },
            )],
            ..Default::default()
        })
    }
    fn moved_topology() -> Result<ermine_net::netlink::Topology> {
        let mut raw = raw_topology(false)?;
        raw.addresses[0].1 = "192.168.1.3/24".parse()?;
        Ok(raw)
    }

    #[test]
    fn topology_change_during_dump_cannot_publish_old_endpoints() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.next_request(None, now)?;
        c.change()?;
        c.tick(None, now);
        c.result(Ok(raw_topology(false)?))?;
        let later = now + COLLECT_GAP;
        c.next_request(None, later)?;
        assert!(c.driver.valid_until.is_none());
        assert_eq!(c.driver.netcheck.local, []);
        assert_eq!(*c.driver.nested(), unknown_prefixes());
        assert_eq!(c.reporter.take().ok_or("withdrawal")?.endpoints, []);
        c.result(Ok(raw_topology(true)?))?;
        c.accept(None, later)?;
        c.tick(None, later);
        assert_eq!(c.driver.netcheck.local, []);
        assert!(c.reporter.take().is_none_or(|r| r.endpoints.is_empty()));
        Ok(())
    }

    #[test]
    fn a_change_during_the_first_collection_waits_shortly_and_constant_ones_longer() -> Result {
        let mut c = Controlled::new()?;
        let mut now = Instant::now();
        let mut gaps = Vec::new();
        for _ in 0..6 {
            c.next_request(None, now)?;
            c.change()?;
            c.tick(None, now);
            c.result(Ok(raw_topology(false)?))?;
            c.settle(None, now)?;
            gaps.push(c.driver.retry_at - now);
            now = c.driver.retry_at;
        }
        assert_eq!(gaps[0], COLLECT_GAP_MIN);
        assert!(gaps.is_sorted());
        assert_eq!(gaps[4..], [COLLECT_GAP; 2]);
        // Quiet for a while: the next change is again read soon.
        now += COLLECT_GAP * 2;
        c.next_request(None, now)?;
        assert_eq!(c.driver.retry_at, now + COLLECT_GAP_MIN);
        Ok(())
    }

    #[test]
    fn context_changes_during_dump_reject_the_result() -> Result {
        for change in [0, 2, 4] {
            let mut c = Controlled::new()?;
            let now = Instant::now();
            let map = Arc::new(map(vec![(1, vec![node(Some("192.0.2.1"), None, 3478)?])]));
            let map = &map;
            c.next_request(Some(map), now)?;
            match change {
                0 => c.driver.set_tun(2),
                2 => c.driver.derp_seen = now.checked_sub(NO_DERP_AFTER).ok_or("clock")?,
                _ => c.pinned = [1001, 1002],
            }
            c.tick(Some(map), now);
            c.result(Ok(raw_topology(false)?))?;
            c.next_request(Some(map), now)?;
            assert!(c.driver.valid_until.is_none(), "change {change}");
            assert!(c.driver.netcheck.local.is_empty(), "change {change}");
            assert_eq!(c.reporter.take().ok_or("withdrawal")?.endpoints, []);
        }
        Ok(())
    }

    #[test]
    fn routine_refresh_keeps_published_endpoints() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.publish(None, now)?;
        let nested = c.driver.nested().clone();
        assert_ne!(nested, unknown_prefixes());
        let later = now + TOPOLOGY_INTERVAL;
        c.driver.derp_seen = later;
        c.next_request(None, later)?;
        assert!(c.reporter.take().is_none());
        c.result(Ok(raw_topology(false)?))?;
        assert_eq!(c.settle(None, later)?, None);
        assert!(!c.driver.dirty);
        let stale = later + TOPOLOGY_INTERVAL + STALE_AFTER;
        assert_eq!(c.driver.valid_until, Some(stale));
        assert_eq!(*c.driver.nested(), nested);
        assert_eq!(
            c.driver.netcheck.local,
            ["192.168.1.2:7".parse::<SocketAddr>()?]
        );
        assert!(c.reporter.take().is_none_or(|r| !r.endpoints.is_empty()));
        Ok(())
    }

    #[test]
    fn active_peers_repeat_rounds_without_reading_the_topology() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        let read_at = now + TOPOLOGY_INTERVAL;
        c.driver.derp_seen = read_at;
        c.driver.set_active(true, now);
        c.publish(None, now)?;
        let done = finish_round(&mut c, now)?;
        let later = done + INTERVAL;
        c.driver.set_active(true, later);
        assert_eq!(c.driver.next_due(later), later);
        c.quiet(later);
        assert_eq!(c.driver.deadline, Some(later + ROUND));
        assert!(!c.driver.pending, "read at {INTERVAL:?}");
        assert_eq!(c.driver.refresh_at, read_at);
        c.next_request(None, read_at)?;
        c.result(Ok(raw_topology(false)?))?;
        assert_eq!(c.settle(None, read_at)?, None);
        assert_eq!(c.driver.refresh_at, read_at + TOPOLOGY_INTERVAL);
        Ok(())
    }

    fn finish_round(c: &mut Controlled, now: Instant) -> Result<Instant> {
        c.quiet(now + ROUND);
        assert!(
            c.driver.deadline.is_none(),
            "round did not end: dirty={} valid={:?} pending={} next={:?} refresh_at={:?} now={now:?}",
            c.driver.dirty,
            c.driver.valid_until,
            c.driver.pending,
            c.driver.next,
            c.driver.refresh_at
        );
        Ok(c.driver.measured().ok_or("no round ended")?)
    }

    fn idle_after_a_round() -> Result<(Controlled, Instant)> {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.driver.set_active(false, now);
        c.publish(None, now)?;
        let done = finish_round(&mut c, now)?;
        Ok((c, done))
    }

    // Answers each probe of the round except those of `silent`; returns the regions asked.
    fn answer_round(n: &mut Netcheck, silent: u16) -> Result<Vec<u16>> {
        let mut asked = Vec::new();
        for (txid, region, server, sent) in n
            .pending
            .iter()
            .map(|p| (p.txid, p.region, p.server, p.sent))
            .collect::<Vec<_>>()
        {
            asked.push(region);
            if region != silent {
                let reply = crate::stun::success(&txid, "203.0.113.5:9".parse()?);
                let us = if region == 900 { 800 } else { 3900 };
                n.receive(&reply, server, sent + Duration::from_micros(us));
            }
        }
        asked.sort_unstable();
        asked.dedup();
        Ok(asked)
    }
    fn far_regions_and(own: DerpNode) -> Result<DerpMap> {
        let far = (1..=9).map(|i| {
            let at = |host| node(Some(&format!("198.51.100.{}", i * 10 + host)), None, 3478);
            Ok((i, vec![at(1)?, at(2)?]))
        });
        let mut regions = far.collect::<Result<Vec<_>>>()?;
        regions.push((900, vec![own]));
        Ok(map(regions))
    }

    #[test]
    fn a_first_home_is_confirmed_by_one_more_full_round() -> Result {
        let _report = crate::portmap::test_report_lock();
        let map = Arc::new(far_regions_and(node(Some("192.0.2.9"), None, 3478)?)?);
        let mut c = Controlled::new()?;
        let start = Instant::now();
        c.snapshot(Some(&map), start)?;
        c.tick(Some(&map), start);
        assert_eq!(answer_round(&mut c.driver.netcheck, 900)?.len(), 10);
        c.tick(Some(&map), start + ROUND);
        let home = |c: &Controlled| c.driver.report.as_ref().map(|r| r.preferred_derp);
        assert_eq!(home(&c), Some(1));

        let again = c.driver.next.ok_or("the first home is not confirmed")?;
        assert_eq!(c.driver.netcheck.confirm, Some(again));
        c.tick(Some(&map), again);
        assert_eq!(answer_round(&mut c.driver.netcheck, 0)?.len(), 10);
        c.tick(Some(&map), again + Duration::from_millis(50));
        assert_eq!(home(&c), Some(900));
        assert_eq!(c.driver.next, None, "one more round, not a series");
        assert!(!c.driver.netcheck.tentative);
        Ok(())
    }

    #[test]
    fn a_region_is_asked_once_its_name_resolves() -> Result {
        let _report = crate::portmap::test_report_lock();
        let mut own = node(None, None, 3478)?;
        own.host = "localhost".into();
        own.ipv4_dns = true;
        let map = far_regions_and(own)?;
        let mut n = Netcheck::default();
        let now = Instant::now();
        n.start_round(&map, now, &mut |_, _| {});
        assert_eq!(answer_round(&mut n, 0)?.len(), 9);
        n.finish();
        assert_eq!(n.last.as_ref().map(|l| l.preferred_derp), Some(1));
        let names = Arc::clone(&n.names);
        rt::block_on(lookup_names(&names))?;
        // The topology changes before the next round.
        n.reset();
        let second = now + Duration::from_secs(1);
        n.start_round(&map, second, &mut |_, _| {});
        assert_eq!(answer_round(&mut n, 0)?.len(), 10);
        n.finish();
        assert_eq!(n.last.as_ref().map(|l| l.preferred_derp), Some(900));
        // Known names bring no more full rounds.
        n.start_round(&map, second + Duration::from_secs(1), &mut |_, _| {});
        assert_eq!(answer_round(&mut n, 0)?.len(), 4);
        Ok(())
    }

    #[test]
    fn only_a_tentative_home_moves_for_a_few_milliseconds() {
        let us = Duration::from_micros;
        let latency = vec![(4, us(3900)), (900, us(800))];
        let mut n = Netcheck {
            history: vec![(Instant::now(), latency.clone())],
            last: Some(LocalReport {
                preferred_derp: 4,
                ..LocalReport::default()
            }),
            ..Netcheck::default()
        };
        assert_eq!(n.preferred(&latency, &[]), 4);
        n.tentative = true;
        assert_eq!(n.preferred(&latency, &[]), 900);
        n.held = 4;
        assert_eq!(n.preferred(&latency, &[]), 4);
    }

    #[test]
    fn a_reset_does_not_end_a_tentative_round() -> Result {
        let _report = crate::portmap::test_report_lock();
        let map = far_regions_and(node(Some("192.0.2.9"), None, 3478)?)?;
        let mut n = Netcheck::default();
        let start = Instant::now();
        n.start_round(&map, start, &mut |_, _| {});
        answer_round(&mut n, 900)?;
        n.finish();
        let mut at = n.confirm.ok_or("no confirmation")?;
        n.start_round(&map, at, &mut |_, _| {});
        // Nor does one that nothing answers, just after a sweep that found nothing.
        lock(&n.tcp).at = Some(Instant::now());
        n.finish();
        assert!(n.tentative && n.confirm.is_none());
        n.reset();
        for _ in 0..2 {
            at += Duration::from_secs(1);
            n.start_round(&map, at, &mut |_, _| {});
            answer_round(&mut n, 0)?;
            n.finish();
            assert_eq!(n.last.as_ref().map(|l| l.preferred_derp), Some(900));
            assert!(!n.tentative);
        }
        Ok(())
    }

    #[test]
    fn a_held_home_is_confirmed_once_it_is_free() -> Result {
        let _report = crate::portmap::test_report_lock();
        let map = far_regions_and(node(Some("192.0.2.9"), None, 3478)?)?;
        let mut n = Netcheck::default();
        n.start_round(&map, Instant::now(), &mut |_, _| {});
        answer_round(&mut n, 900)?;
        n.finish();
        for (held, home) in [(1, 1), (0, 900)] {
            n.held = held;
            let at = n.confirm.ok_or("no confirmation")?;
            n.start_round(&map, at, &mut |_, _| {});
            assert_eq!(answer_round(&mut n, 0)?.len(), 10);
            n.finish();
            assert_eq!(n.last.as_ref().map(|l| l.preferred_derp), Some(home));
        }
        assert!(!n.tentative && n.confirm.is_none());
        Ok(())
    }

    #[test]
    fn a_region_without_a_relay_is_never_the_home() -> Result {
        let _report = crate::portmap::test_report_lock();
        let mut own = node(Some("192.0.2.9"), None, 3478)?;
        own.stun_only = true;
        let map = far_regions_and(own)?;
        let mut n = Netcheck::default();
        n.start_round(&map, Instant::now(), &mut |_, _| {});
        assert_eq!(answer_round(&mut n, 0)?.len(), 10);
        n.finish();
        assert_eq!(n.last.as_ref().map(|l| l.preferred_derp), Some(1));
        Ok(())
    }

    #[test]
    fn a_full_round_asks_every_region_before_second_nodes() -> Result {
        let regions = (1..=40_u8).map(|id| {
            let at = |host| node(Some(&format!("10.0.{id}.{host}")), None, 3478);
            Ok((id.into(), vec![at(1)?, at(2)?]))
        });
        let map = map(regions.collect::<Result<_>>()?);
        let mut n = Netcheck::default();
        n.start_round(&map, Instant::now(), &mut |_, _| {});
        assert_eq!(n.pending.len(), MAX_FULL_NODES);
        assert_eq!(answer_round(&mut n, 0)?.len(), 40);
        Ok(())
    }

    #[test]
    fn many_names_settle() -> Result {
        let _report = crate::portmap::test_report_lock();
        // STUN asks both nodes, TCP the second one: 80 names in a round.
        let regions = (1..=40_u8).map(|id| {
            let at = |host, stun_only| -> Result<DerpNode> {
                let mut node = node(None, None, 3478)?;
                node.host = format!("10.0.{id}.{host}");
                (node.ipv4_dns, node.stun_only) = (true, stun_only);
                Ok(node)
            };
            Ok((id.into(), vec![at(1, true)?, at(2, false)?]))
        });
        let mut map = map(regions.collect::<Result<_>>()?);
        let mut n = Netcheck::default();
        let names = Arc::clone(&n.names);
        let mut lookups = 0;
        for _ in 0..6 {
            n.start_round(&map, Instant::now(), &mut |_, _| {});
            answer_round(&mut n, 0)?;
            n.finish();
            if !lock(&names).wanted.is_empty() {
                rt::block_on(lookup_names(&names))?;
                lookups += 1;
            }
        }
        assert_eq!((lookups, lock(&names).found.len()), (2, 80));
        assert!(!n.tentative);
        map.regions.retain(|id, _| *id <= 5);
        n.start_round(&map, Instant::now(), &mut |_, _| {});
        assert_eq!(lock(&names).found.len(), 10);
        Ok(())
    }

    #[test]
    fn a_home_probe_sent_late_is_still_repeated_on_time() -> Result {
        let map = Arc::new(map(vec![(1, vec![node(Some("192.0.2.1"), None, 3478)?])]));
        let map = Some(&map);
        let mut c = Controlled::new()?;
        let start = Instant::now();
        c.snapshot(map, start)?;
        c.driver.derp_up = true;
        c.driver.netcheck.last = Some(LocalReport {
            preferred_derp: 1,
            ..LocalReport::default()
        });
        c.driver.port_map_generation = crate::portmap::generation();
        // A resolved name starts the round of an idle node: only the retries wake it.
        (c.driver.deadline, c.driver.next) = (None, None);
        lock(&c.driver.netcheck.names).fresh = true;
        let mut at = start;
        for retries in 0..=2 {
            assert_eq!(at, start + Duration::from_secs(1) * retries);
            let mut sent = 0;
            (c.driver).tick_with_pinned(map, at, &mut |_, _| sent += 1, || [0; 2]);
            assert_eq!(sent, 1, "retry {retries}");
            at = c.driver.next_due(at);
        }
        Ok(())
    }

    #[test]
    fn a_home_picked_by_tcp_is_confirmed_by_a_new_sweep() -> Result {
        let _report = crate::portmap::test_report_lock();
        let map = far_regions_and(node(Some("192.0.2.9"), None, 3478)?)?;
        let queued = rt::Signal::new();
        let mut n = Netcheck {
            sweeper: Some(queued.waker()),
            ..Netcheck::default()
        };
        let tcp = Arc::clone(&n.tcp);
        let swept = |ms: &[(u16, u64)], ago| {
            let ms = ms.iter().map(|&(r, ms)| ((r, false), ms));
            let mut t = lock(&tcp);
            t.latency = ms.map(|(r, ms)| (r, Duration::from_millis(ms))).collect();
            (t.at, t.busy) = (Instant::now().checked_sub(ago), false);
        };
        let start = Instant::now();
        // The sweep of the busy start did not reach the own relay.
        swept(&[(1, 5)], Duration::ZERO);
        n.start_round(&map, start, &mut |_, _| {});
        n.finish();
        let home = |n: &Netcheck| n.last.as_ref().map(|l| l.preferred_derp);
        assert_eq!(home(&n), Some(1));
        let again = n.confirm.ok_or("no confirmation")?;
        swept(&[(1, 5)], CONFIRM_AFTER + ROUND);
        n.start_round(&map, again, &mut |_, _| {});
        n.finish();
        assert!(lock(&tcp).queued.take().is_some(), "no new sweep");
        assert!(n.tentative);
        swept(&[(1, 5), (900, 1)], ROUND);
        n.start_round(&map, again + ROUND, &mut |_, _| {});
        n.finish();
        assert_eq!(home(&n), Some(900));
        assert!(
            lock(&tcp).queued.is_none() && !n.tentative,
            "one more sweep"
        );
        Ok(())
    }

    #[test]
    fn a_slow_round_does_not_age_its_last_probes() -> Result {
        let map = Arc::new(map(vec![
            (1, vec![node(Some("192.0.2.1"), None, 3478)?]),
            (2, vec![node(Some("192.0.2.2"), None, 3478)?]),
        ]));
        let mut c = Controlled::new()?;
        c.snapshot(Some(&map), Instant::now())?;
        let slow = Duration::from_millis(20);
        let stale = Instant::now();
        std::thread::sleep(slow);
        c.driver.port_map_generation = crate::portmap::generation();
        (c.driver.deadline, c.driver.next) = (None, Some(stale));
        let map = Some(&map);
        c.driver
            .tick(map, stale, &mut |_, _| std::thread::sleep(slow));
        let sent: Vec<_> = c.driver.netcheck.pending.iter().map(|p| p.sent).collect();
        assert_eq!(sent.len(), 2);
        assert!(sent[0] >= stale + slow && sent[1] >= sent[0] + slow);
        Ok(())
    }

    #[test]
    fn an_idle_driver_starts_no_rounds() -> Result {
        let (mut c, done) = idle_after_a_round()?;
        assert_eq!(c.driver.next, None);
        let mut sent = 0;
        for k in 1..=5 {
            let at = done + TOPOLOGY_INTERVAL * k;
            c.driver.derp_seen = at;
            c.next_request(None, at)?;
            c.result(Ok(raw_topology(false)?))?;
            c.settle(None, at)?;
            assert!(!c.driver.dirty, "refresh {k} not installed");
            c.driver.port_map_generation = crate::portmap::generation();
            c.driver
                .tick_with_pinned(None, at, &mut |_, _| sent += 1, || c.pinned);
            assert!(c.driver.deadline.is_none(), "round at refresh {k}");
        }
        assert_eq!(sent, 0);
        assert_eq!(c.driver.measured(), Some(done));
        Ok(())
    }

    #[test]
    fn a_round_that_changes_nothing_still_moves_the_measure_time() -> Result {
        let (mut c, first) = idle_after_a_round()?;
        let later = first + Duration::from_secs(10);
        c.driver.refresh(later);
        c.quiet(later);
        assert!(c.driver.deadline.is_some());
        let end = later + ROUND;
        c.driver.port_map_generation = crate::portmap::generation();
        let report = c
            .driver
            .tick_with_pinned(None, end, &mut |_, _| {}, || c.pinned);
        assert_eq!(report, None, "the report did not change");
        assert_eq!(c.driver.measured(), Some(end));
        assert!(c.driver.fresh(end + ENDPOINTS_FRESH));
        Ok(())
    }

    #[test]
    fn set_active_every_tick_runs_one_round_per_wake() -> Result {
        let (mut c, first) = idle_after_a_round()?;
        let old = first + ENDPOINTS_FRESH + Duration::from_secs(5);
        let (mut starts, mut ends, mut last) = (0, 0, c.driver.measured());
        for second in 0..6 {
            let at = old + Duration::from_secs(second);
            c.driver.set_active(true, at);
            c.quiet(at);
            starts += i32::from(c.driver.deadline == Some(at + ROUND));
            ends += i32::from(c.driver.measured() != last);
            last = c.driver.measured();
        }
        assert_eq!((starts, ends), (1, 1));
        let end = c.driver.measured().ok_or("no round")?;
        assert_eq!(c.driver.next, Some(end + INTERVAL));
        Ok(())
    }

    #[test]
    fn a_dropped_round_leaves_no_stale_rerun() -> Result {
        let (mut c, first) = idle_after_a_round()?;
        let later = first + Duration::from_secs(10);
        c.driver.refresh(later);
        c.quiet(later);
        assert!(c.driver.deadline.is_some());
        c.driver.recheck(later + Duration::from_secs(1));
        assert!(c.driver.rerun);
        c.driver.deadline = None;
        c.driver.next = Some(later + Duration::from_secs(1));
        c.quiet(later + Duration::from_secs(1));
        assert!(c.driver.deadline.is_some());
        assert!(!c.driver.rerun);
        let end = later + Duration::from_secs(1) + ROUND;
        c.quiet(end);
        assert_eq!(
            c.driver.next, None,
            "no extra round after a covered trigger"
        );
        Ok(())
    }

    #[test]
    fn a_trigger_during_a_round_survives_its_end() -> Result {
        let (mut c, first) = idle_after_a_round()?;
        let later = first + Duration::from_secs(10);
        c.driver.refresh(later);
        c.quiet(later);
        assert_eq!(c.driver.deadline, Some(later + ROUND));
        let during = later + Duration::from_secs(1);
        c.driver.port_map_generation = crate::portmap::generation().wrapping_sub(1);
        c.tick(None, during);
        assert_eq!(c.driver.deadline, Some(during + ROUND));
        Ok(())
    }

    #[test]
    fn refresh_starts_one_round_when_stale_and_none_when_fresh() -> Result {
        let (mut c, done) = idle_after_a_round()?;
        assert!(c.driver.fresh(done + ENDPOINTS_FRESH));
        assert!(
            !c.driver
                .fresh(done + ENDPOINTS_FRESH + Duration::from_millis(1))
        );
        let soon = done + Duration::from_secs(4);
        c.driver.refresh(soon);
        c.quiet(soon);
        assert!(c.driver.deadline.is_none());
        let later = done + Duration::from_secs(10);
        c.driver.refresh(later);
        c.quiet(later);
        assert_eq!(c.driver.deadline, Some(later + ROUND));
        let next = c.driver.next;
        c.driver.refresh(later + Duration::from_secs(1));
        assert_eq!(c.driver.next, next);
        let end = finish_round(&mut c, later)?;
        assert_eq!(c.driver.measured(), Some(end));
        c.driver.refresh(end + Duration::from_secs(1));
        c.quiet(end + Duration::from_secs(1));
        assert!(c.driver.deadline.is_none());
        Ok(())
    }

    #[test]
    fn waking_from_idle_with_old_endpoints_starts_a_round() -> Result {
        let (mut c, done) = idle_after_a_round()?;
        let old = done + ENDPOINTS_FRESH + Duration::from_secs(5);
        assert!(!c.driver.fresh(old));
        c.driver.set_active(true, old);
        c.quiet(old);
        assert_eq!(c.driver.deadline, Some(old + ROUND));
        Ok(())
    }

    #[test]
    fn traffic_while_the_last_round_is_fresh_keeps_the_cadence() -> Result {
        let (mut c, done) = idle_after_a_round()?;
        let soon = done + Duration::from_secs(10);
        c.driver.set_active(true, soon);
        c.quiet(soon);
        assert!(c.driver.deadline.is_none());
        assert_eq!(c.driver.next, Some(done + INTERVAL));
        c.quiet(done + INTERVAL);
        assert!(c.driver.deadline.is_some());
        let end = finish_round(&mut c, done + INTERVAL)?;
        assert_eq!(c.driver.next, Some(end + INTERVAL));
        c.driver.set_active(false, end);
        assert!(!c.driver.periodic);
        Ok(())
    }

    #[test]
    fn notification_with_unchanged_topology_keeps_paths() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.publish(None, now)?;
        c.change()?;
        let later = now + COLLECT_GAP;
        c.next_request(None, later)?;
        assert!(c.driver.dirty);
        assert!(c.reporter.take().is_none());
        c.result(Ok(raw_topology(false)?))?;
        assert_eq!(c.settle(None, later)?, None);
        assert!(!c.driver.dirty);
        assert!(c.reporter.take().is_none_or(|r| !r.endpoints.is_empty()));
        Ok(())
    }

    #[test]
    fn equal_map_replacement_keeps_paths() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        let old = Arc::new(map(vec![(1, vec![node(Some("192.0.2.1"), None, 3478)?])]));
        c.snapshot(Some(&old), now)?;
        let next = c.driver.next;
        let same = Arc::new((*old).clone());
        c.tick(Some(&same), now);
        assert_eq!(c.driver.next, next);
        assert!(c.driver.valid_until.is_some());
        assert!(c.entered.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn changed_topology_discards_answers_and_withdraws_published_paths() -> Result {
        let mut c = Controlled::new()?;
        let map = Arc::new(map(vec![(1, vec![node(Some("192.0.2.1"), None, 3478)?])]));
        let now = Instant::now();
        c.snapshot(Some(&map), now)?;
        let txid = c.driver.netcheck.pending.first().ok_or("probe")?.txid;
        c.driver.receive(
            &crate::stun::success(&txid, "203.0.113.1:7".parse()?),
            "192.0.2.1:3478".parse()?,
            now,
        );
        c.tick(Some(&map), now);
        assert_ne!(c.reporter.take().ok_or("report")?.endpoints, []);
        c.driver.netcheck.answers.push(Answer {
            region: 1,
            server: "192.0.2.1:3478".parse()?,
            mapped: "203.0.113.99:7".parse()?,
            rtt: Duration::from_millis(1),
        });
        c.driver.deadline = Some(now);
        c.change()?;
        let later = now + COLLECT_GAP;
        c.next_request(Some(&map), later)?;
        assert!(c.reporter.take().is_none());
        c.result(Ok(moved_topology()?))?;
        assert_eq!(c.settle(Some(&map), later)?, Some((1, Vec::new())));
        assert_eq!(c.reporter.take().ok_or("withdrawal")?.endpoints, []);
        assert!(c.driver.netcheck.answers.is_empty());
        assert_eq!(
            c.driver.netcheck.local,
            ["192.168.1.3:7".parse::<SocketAddr>()?]
        );
        Ok(())
    }

    #[test]
    fn an_equal_overlapped_refresh_cannot_renew_or_replace_exact_answers() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.publish(None, now)?;
        let original = c.driver.valid_until;
        let later = now + COLLECT_GAP;
        c.change()?;
        c.next_request(None, later)?;
        c.change()?;
        c.tick(None, later);
        let mut raw = raw_topology(false)?;
        raw.lookups = vec![("203.0.113.7".parse()?, 2)];
        c.result(Ok(raw))?;
        c.settle(None, later)?;
        assert_eq!(c.driver.valid_until, original);
        assert_eq!(c.driver.nested().exact, []);
        assert!(c.driver.dirty);
        assert!(c.reporter.take().is_none());
        Ok(())
    }

    #[test]
    fn connected_home_overrides_control_but_keeps_the_measurement_pick_for_engine() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        let map = Arc::new(map(vec![(1, vec![node(Some("192.0.2.1"), None, 3478)?])]));
        c.driver.set_home(7);
        c.snapshot(Some(&map), now)?;
        let txid = c.driver.netcheck.pending.first().ok_or("probe")?.txid;
        let reply = crate::stun::success(&txid, "203.0.113.1:7".parse()?);
        c.driver.receive(&reply, "192.0.2.1:3478".parse()?, now);
        let (home, _) = c.tick(Some(&map), now).ok_or("round report")?;
        assert_eq!(home, 1);
        assert_eq!(c.reporter.take().ok_or("control report")?.preferred_derp, 7);
        let mut list = Vec::new();
        assert!(c.driver.sync_endpoints(now, &mut list));
        assert_ne!(list, []);
        ermine_core::profile_memory::count_allocations(true);
        let changed = c.driver.sync_endpoints(now, &mut list);
        assert_eq!(ermine_core::profile_memory::count_allocations(false), 0);
        assert!(!changed);
        let stale = now + TOPOLOGY_INTERVAL + STALE_AFTER;
        assert!(c.driver.sync_endpoints(stale, &mut list));
        assert_eq!(list, []);
        Ok(())
    }

    #[test]
    fn invalidation_retires_measurements_in_flight() {
        let mut n = Netcheck::default();
        let (tcp, names) = (Arc::clone(&n.tcp), Arc::clone(&n.names));
        let (mut t, mut m) = (lock(&tcp), lock(&names));
        t.latency.insert((1, false), Duration::from_millis(5));
        t.busy = true;
        m.wanted.push("derp.example".into());
        m.busy = true;
        drop((t, m));
        n.reset();
        let (mut t, m) = (lock(&tcp), lock(&names));
        assert!(t.epoch == 1 && t.latency.is_empty() && t.busy);
        assert!(m.epoch == 1 && m.wanted.is_empty() && m.busy);
        t.queued = Some(vec![(1, SocketAddr::from(([192, 0, 2, 1], 443)))]);
        drop((t, m));
        n.reset();
        let t = lock(&tcp);
        assert!(t.epoch == 2 && t.queued.is_none() && !t.busy);
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_sweep_keeps_partial_samples_within_its_budget() {
        let start = tokio::time::Instant::now();
        let targets: Vec<_> = (1..=8)
            .map(|region| (region, SocketAddr::from(([192, 0, 2, 1], 443))))
            .collect();
        let mut calls = 0;
        let (found, done) = tcp_sweep(&targets, |_, wait| {
            calls += 1;
            let first = calls == 1;
            async move {
                let took = if first {
                    Duration::from_millis(10)
                } else {
                    wait
                };
                tokio::time::sleep(took).await;
                first
            }
        })
        .await;
        assert_eq!(
            found,
            BTreeMap::from([((1, false), Duration::from_millis(10))])
        );
        assert_eq!(done, 4);
        assert_eq!(start.elapsed(), TCP_BUDGET);
    }

    #[tokio::test(start_paused = true)]
    async fn partial_tcp_sweeps_keep_the_home() -> Result {
        let regions = (1..=28)
            .map(|id| Ok((id, vec![node(Some(&format!("192.0.2.{id}")), None, 3478)?])))
            .collect::<Result<Vec<_>>>()?;
        let map = map(regions);
        let queued = rt::Signal::new();
        let mut n = Netcheck {
            sweeper: Some(queued.waker()),
            ..Netcheck::default()
        };
        let tcp = Arc::clone(&n.tcp);
        let mut seen = std::collections::BTreeSet::new();
        for sweep in 0..12 {
            lock(&tcp).at = None;
            n.start_round(&map, Instant::now(), &mut |_, _| ());
            n.finish();
            let targets = lock(&tcp).queued.take().ok_or("no sweep")?;
            let (latency, done) = tcp_sweep(&targets, |addr, wait| async move {
                let best = addr.ip() == IpAddr::from([192, 0, 2, 25]);
                let rtt = Duration::from_millis(if best { 20 } else { 150 });
                tokio::time::sleep(rtt.min(wait)).await;
                rtt <= wait
            })
            .await;
            assert!(done < targets.len());
            seen.extend(latency.keys().map(|&(region, _)| region));
            lock(&tcp).finish(0, latency, done, targets.len());
            n.start_round(&map, Instant::now(), &mut |_, _| ());
            n.finish();
            let home = n.last.as_ref().map(|l| l.preferred_derp);
            assert_eq!(home == Some(25), seen.contains(&25), "sweep {sweep}");
        }
        assert_eq!(seen.len(), 28);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_derp_port_costs_one_timeout_and_a_retired_epoch_none() -> Result {
        use rustix::net::{AddressFamily, SocketFlags, SocketType};
        // A listener that accepts nothing, its backlog full: the kernel drops the SYN.
        let listener = rustix::net::socket_with(
            AddressFamily::INET,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )?;
        rustix::net::bind(&listener, &SocketAddr::from(([127, 0, 0, 1], 0)))?;
        rustix::net::listen(&listener, 0)?;
        let listener = std::net::TcpListener::from(listener);
        let addr = listener.local_addr()?;
        let held: Vec<_> = (0..8)
            .map(|_| ermine_core::underlay::tcp_connect(addr))
            .collect();
        let tcp = SharedTcp::default();
        let start = tokio::time::Instant::now();
        assert!(!tcp_connect(Arc::clone(&tcp), 0, addr, TCP_TIMEOUT).await);
        assert_eq!(start.elapsed(), TCP_TIMEOUT);
        drop(held);
        let start = tokio::time::Instant::now();
        assert!(!tcp_connect(tcp, 1, addr, TCP_TIMEOUT).await);
        assert_eq!(start.elapsed(), Duration::ZERO);
        Ok(())
    }

    #[test]
    fn change_overlapping_a_differing_dump_stays_withdrawn() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.publish(None, now)?;
        let later = now + TOPOLOGY_INTERVAL;
        c.driver.derp_seen = later;
        c.next_request(None, later)?;
        c.change()?;
        c.tick(None, later);
        c.result(Ok(moved_topology()?))?;
        c.settle(None, later)?;
        assert!(c.driver.valid_until.is_none());
        assert_eq!(c.driver.netcheck.local, []);
        assert_eq!(*c.driver.nested(), unknown_prefixes());
        assert_eq!(c.reporter.take().ok_or("withdrawal")?.endpoints, []);
        Ok(())
    }

    #[test]
    fn another_tunnel_coming_up_keeps_published_paths() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.publish(None, now)?;
        let before = c.driver.nested().clone();
        c.driver.deadline = Some(now + ROUND);
        c.change()?;
        let later = now + COLLECT_GAP;
        c.next_request(None, later)?;
        let mut raw = raw_topology(false)?;
        raw.links.push((3, 0x51, 0xfffe));
        raw.routes = routes(&[("10.213.66.0/24", 3, 254, 0)]).collect();
        c.result(Ok(raw))?;
        assert_eq!(c.settle(None, later)?, None);
        assert!(c.reporter.take().is_none());
        assert_ne!(*c.driver.nested(), before);
        let stale = later + TOPOLOGY_INTERVAL + STALE_AFTER;
        assert_eq!(c.driver.valid_until, Some(stale));
        assert_eq!(
            c.driver.netcheck.local,
            ["192.168.1.2:7".parse::<SocketAddr>()?]
        );
        assert!(
            c.driver.deadline == Some(later + ROUND) || c.driver.next.is_some_and(|n| n <= later)
        );
        Ok(())
    }

    #[test]
    fn failed_refresh_withdraws_only_once_stale() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.publish(None, now)?;
        let later = now + TOPOLOGY_INTERVAL;
        c.driver.derp_seen = later;
        c.next_request(None, later)?;
        c.result(Err(std::io::ErrorKind::TimedOut.into()))?;
        c.settle(None, later)?;
        assert!(c.driver.valid_until.is_some());
        assert!(c.reporter.take().is_none());
        let stale = later + STALE_AFTER;
        c.driver.derp_seen = stale;
        assert!(c.tick(None, stale).is_some_and(|(_, e)| e.is_empty()));
        assert!(c.driver.valid_until.is_none());
        assert_eq!(c.driver.netcheck.local, []);
        assert_eq!(c.reporter.take().ok_or("withdrawal")?.endpoints, []);
        Ok(())
    }

    #[test]
    fn failed_fetches_back_off_and_leave_no_stale_due() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.publish(None, now)?;
        let later = now + TOPOLOGY_INTERVAL;
        c.driver.derp_seen = later;
        c.next_request(None, later)?;
        c.result(Err(std::io::ErrorKind::TimedOut.into()))?;
        c.settle(None, later)?;
        assert_eq!(c.driver.retry_at, later + Duration::from_secs(1));
        assert_eq!(c.driver.next_due(later), c.driver.retry_at);
        let retry = c.driver.retry_at;
        c.next_request(None, retry)?;
        c.result(Err(std::io::ErrorKind::TimedOut.into()))?;
        c.settle(None, retry)?;
        assert_eq!(c.driver.retry_at, retry + Duration::from_secs(2));
        Ok(())
    }

    #[test]
    fn a_region_removed_from_the_map_is_no_longer_preferred() {
        let mut driver = Driver::new(Arc::new(Reporter::default()), 7, Family::Dual, Vec::new());
        let ms = Duration::from_millis;
        driver
            .netcheck
            .history
            .push((Instant::now(), vec![(1, ms(10)), (2, ms(100)), (3, ms(30))]));
        driver.netcheck.regions = vec![1, 2, 3];
        assert_eq!(driver.netcheck.preferred(&[], &[]), 1);
        driver.netcheck.last = Some(LocalReport {
            preferred_derp: 1,
            ..LocalReport::default()
        });
        driver.netcheck.regions = vec![2, 3];
        assert_eq!(
            driver.netcheck.preferred(&[(1, ms(10)), (3, ms(30))], &[]),
            3
        );
    }

    #[test]
    fn a_silent_home_moves_unless_held_or_nothing_answers() {
        let mut driver = Driver::new(Arc::new(Reporter::default()), 7, Family::Dual, Vec::new());
        let ms = Duration::from_millis;
        let n = &mut driver.netcheck;
        n.history
            .push((Instant::now(), vec![(1, ms(10)), (2, ms(40))]));
        n.regions = vec![1, 2];
        n.last = Some(LocalReport {
            preferred_derp: 1,
            ..LocalReport::default()
        });
        assert_eq!(n.preferred(&[(2, ms(40))], &[1]), 2);
        assert_eq!(n.preferred(&[], &[1, 2]), 1);
        n.held = 1;
        assert_eq!(n.preferred(&[(2, ms(40))], &[1]), 1);
    }

    #[test]
    fn a_home_does_not_move_for_a_few_milliseconds() {
        let ms = Duration::from_millis;
        for (old, home) in [(12, 1), (16, 2)] {
            let latency = vec![(1, ms(old)), (2, ms(5))];
            let n = Netcheck {
                history: vec![(Instant::now(), latency.clone())],
                last: Some(LocalReport {
                    preferred_derp: 1,
                    ..LocalReport::default()
                }),
                ..Netcheck::default()
            };
            assert_eq!(n.preferred(&latency, &[]), home, "{old} ms");
        }
    }

    #[test]
    fn withdrawal_preserves_derp_hysteresis_without_old_endpoints() -> Result {
        let mut driver = Driver::new(Arc::new(Reporter::default()), 7, Family::Dual, Vec::new());
        driver.netcheck.last = Some(LocalReport {
            preferred_derp: 1,
            endpoints: vec![("192.0.2.9:7".parse()?, LOCAL)],
            ..LocalReport::default()
        });
        driver.invalidate();
        let latency = vec![
            (1, Duration::from_millis(10)),
            (2, Duration::from_millis(9)),
        ];
        driver
            .netcheck
            .history
            .push((Instant::now(), latency.clone()));
        assert_eq!(driver.netcheck.preferred(&latency, &[]), 1);
        assert!(
            driver
                .netcheck
                .last
                .as_ref()
                .is_none_or(|r| r.endpoints.is_empty())
        );
        Ok(())
    }

    #[test]
    fn pin_change_at_publication_withdraws_the_round() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.snapshot(None, now)?;
        c.tick(None, now);
        assert_ne!(c.reporter.take().ok_or("initial report")?.endpoints, []);
        let mut pins = [[0; 2], [1001, 1002]].into_iter();
        let done = c.driver.tick_with_pinned(None, now, &mut |_, _| {}, || {
            pins.next().unwrap_or([1001, 1002])
        });
        assert_eq!(done, Some((0, Vec::new())));
        assert!(c.driver.valid_until.is_none());
        assert_eq!(c.driver.netcheck.local, []);
        assert_eq!(c.reporter.take().ok_or("withdrawal")?.endpoints, []);
        Ok(())
    }

    #[test]
    fn pending_topology_updates_coalesce_into_one_replacement() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.next_request(None, now)?;
        for tun in 10..110 {
            c.driver.set_tun(tun);
            c.tick(None, now);
        }
        assert!(c.entered.try_recv().is_err());
        c.result(Ok(raw_topology(false)?))?;
        c.next_request(None, now)?;
        assert!(c.driver.valid_until.is_none());
        assert!(c.entered.try_recv().is_err());
        c.result(Ok(raw_topology(false)?))?;
        c.accept(None, now)?;
        assert_eq!(c.driver.context.map(|ctx| ctx.tun), Some(109));
        assert!(c.entered.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn lost_monitor_rejects_a_pending_result() -> Result {
        let mut c = Controlled::new()?;
        let now = Instant::now();
        c.next_request(None, now)?;
        c.events.send(&[])?;
        c.tick(None, now);
        assert!(c.driver.monitor.is_none());
        c.result(Ok(raw_topology(false)?))?;
        let until = Instant::now() + Duration::from_secs(5);
        while c.driver.pending {
            c.tick(None, now);
            if Instant::now() >= until {
                return Err("result not consumed".into());
            }
            std::thread::yield_now();
        }
        assert!(c.driver.valid_until.is_none());
        assert_eq!(c.driver.netcheck.local, []);
        assert_eq!(*c.driver.nested(), unknown_prefixes());
        Ok(())
    }

    fn node(ipv4: Option<&str>, ipv6: Option<&str>, port: u16) -> Result<DerpNode> {
        Ok(DerpNode {
            name: "n".into(),
            host: "derp.test".into(),
            ipv4: ipv4.map(str::parse).transpose()?,
            ipv6: ipv6.map(str::parse).transpose()?,
            derp_port: 443,
            stun_port: port,
            insecure_for_tests: true,
            ..DerpNode::default()
        })
    }
    fn map(regions: Vec<(u16, Vec<DerpNode>)>) -> DerpMap {
        DerpMap {
            regions: regions
                .into_iter()
                .map(|(id, nodes)| {
                    (
                        id,
                        DerpRegion {
                            id,
                            code: format!("r{id}"),
                            nodes,
                            ..Default::default()
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn blocked_udp_measures_derp_over_tcp_and_picks_that_home() -> Result {
        let _report = crate::portmap::test_report_lock();
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let mut reachable = node(Some("127.0.0.1"), None, 3478)?;
        reachable.derp_port = listener.local_addr()?.port();
        let mut closed = node(Some("127.0.0.1"), None, 3478)?;
        closed.derp_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            l.local_addr()?.port()
        };
        let map = map(vec![(1, vec![closed]), (2, vec![reachable])]);
        let queued = rt::Signal::new();
        let mut n = Netcheck {
            sweeper: Some(queued.waker()),
            ..Netcheck::default()
        };
        let tcp = Arc::clone(&n.tcp);
        let _runtime = rt::spawn_thread("er-test-sweep", 128 * 1024, |stop| async move {
            tokio::select! {
                () = sweeps(tcp, queued) => (),
                () = stop.stopped() => (),
            }
        })?;
        let now = Instant::now();
        n.start_round(&map, now, &mut |_, _| ());
        let first = n.finish().ok_or("no report")?;
        assert_eq!(first.working_udp, Some(false));
        assert_eq!(first.preferred_derp, 0);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !n.tcp_measured() {
            assert!(Instant::now() < deadline, "TCP fallback never finished");
            std::thread::sleep(Duration::from_millis(5));
        }
        n.start_round(&map, Instant::now(), &mut |_, _| ());
        let second = n.finish().ok_or("no report")?;
        assert_eq!(second.working_udp, Some(false));
        assert_eq!(second.preferred_derp, 2);
        assert!(second.derp_latency_us.is_empty());
        assert!(!n.tcp_measured());
        Ok(())
    }

    #[test]
    fn classifies_mapping_and_prefers_fast_region() -> Result {
        let _report = crate::portmap::test_report_lock();
        let map = map(vec![
            (1, vec![node(Some("192.0.2.1"), Some("2001:db8::1"), 3478)?]),
            (2, vec![node(Some("192.0.2.2"), None, 3479)?]),
        ]);
        let mut n = Netcheck::default();
        n.set_endpoints(
            vec!["10.0.0.5:41641".parse()?],
            &["198.51.100.9:41641".parse()?],
            true,
        );
        let start = Instant::now() + ROUND;
        let mut sent = Vec::new();
        n.start_round(&map, start, &mut |bytes, to| {
            sent.push((bytes.to_vec(), to));
        });
        let servers: Vec<SocketAddr> = sent.iter().map(|(_, to)| *to).collect();
        assert_eq!(
            servers,
            ["192.0.2.1:3478", "[2001:db8::1]:3478", "192.0.2.2:3479"]
                .map(|s| s.parse::<SocketAddr>().unwrap_or(sent[0].1))
        );
        let reply = |sent: &[(Vec<u8>, SocketAddr)],
                     i: usize,
                     mapped: &str,
                     ms: u64,
                     n: &mut Netcheck|
         -> Result<bool> {
            let txid: TxId = sent[i].0[8..20].try_into()?;
            let bytes = crate::stun::success(&txid, mapped.parse()?);
            Ok(n.receive(&bytes, sent[i].1, start + Duration::from_millis(ms)))
        };
        assert!(reply(&sent, 0, "203.0.113.7:1000", 40, &mut n)?);
        assert!(reply(&sent, 2, "203.0.113.7:2000", 10, &mut n)?);
        let txid: TxId = sent[1].0[8..20].try_into()?;
        let spoof = crate::stun::success(&txid, "[2001:db8::9]:1".parse()?);
        assert!(n.receive(&spoof, "192.0.2.9:3478".parse()?, start));
        assert!(!n.answered());
        let report = n.finish().ok_or("report")?;
        assert_eq!(report.mapping_varies, Some(true));
        assert_eq!(report.working_ipv6, Some(false));
        assert_eq!(report.working_udp, Some(true));
        assert_eq!(report.preferred_derp, 2);
        assert_eq!(report.derp_latency_us.get("1-v4"), Some(&40_000));
        assert_eq!(report.derp_latency_us.get("2-v4"), Some(&10_000));
        let kinds: Vec<u8> = report.endpoints.iter().map(|e| e.1).collect();
        assert_eq!(kinds, [EXPLICIT, STUN, LOCAL]);
        sent.clear();
        n.start_round(&map, start, &mut |bytes, to| {
            sent.push((bytes.to_vec(), to));
        });
        let at = |server: &str| sent.iter().position(|(_, to)| to.to_string() == server);
        assert_eq!(at("192.0.2.2:3479"), Some(0));
        let (one, two) = (
            at("192.0.2.1:3478").ok_or("1")?,
            at("192.0.2.2:3479").ok_or("2")?,
        );
        reply(&sent, one, "203.0.113.7:1000", 12, &mut n)?;
        reply(&sent, two, "203.0.113.7:2000", 9, &mut n)?;
        assert!(n.finish().is_none());
        Ok(())
    }

    #[test]
    fn control_hears_the_connected_derp_home() {
        let reporter = Arc::new(Reporter::default());
        let mut driver = Driver::new(Arc::clone(&reporter), 41641, Family::V4, Vec::new());
        driver.submit(LocalReport::default());
        assert_eq!(reporter.take().map(|r| r.preferred_derp), Some(0));
        driver.set_home(7);
        assert_eq!(reporter.take().map(|r| r.preferred_derp), Some(7));
        driver.set_home(0);
        assert!(reporter.take().is_none());
        driver.submit(LocalReport {
            preferred_derp: 3,
            working_udp: Some(true),
            ..LocalReport::default()
        });
        assert_eq!(reporter.take().map(|r| r.preferred_derp), Some(7));
    }

    #[test]
    fn disabled_stun_is_skipped_and_hostnames_resolve_off_the_round() -> Result {
        let mut named = node(None, None, 3479)?;
        named.host = "localhost".into();
        named.ipv4_dns = true;
        let map = map(vec![
            (1, vec![node(Some("192.0.2.1"), None, 0)?]),
            (2, vec![named]),
        ]);
        let signal = rt::Signal::new();
        let mut n = Netcheck {
            namer: Some(signal.waker()),
            ..Netcheck::default()
        };
        let cache = Arc::clone(&n.names);
        let _runtime = rt::spawn_thread("er-test-names", 128 * 1024, |stop| async move {
            tokio::select! {
                () = lookups(cache, signal) => (),
                () = stop.stopped() => (),
            }
        })?;
        n.set_endpoints(Vec::new(), &[], false);
        let mut sent = Vec::new();
        n.start_round(&map, Instant::now(), &mut |_, to| sent.push(to));
        assert_eq!(sent.len(), 0);
        ermine_core::testing::within(Duration::from_secs(5), || n.names_resolved());
        n.start_round(&map, Instant::now(), &mut |_, to| sent.push(to));
        assert_eq!(sent, ["127.0.0.1:3479".parse::<SocketAddr>()?]);
        Ok(())
    }

    #[test]
    fn the_first_round_is_full_and_picks_the_fastest_region() -> Result {
        let _report = crate::portmap::test_report_lock();
        let regions = (1..=20u16)
            .map(|id| Ok((id, vec![node(Some(&format!("192.0.2.{id}")), None, 3478)?])))
            .collect::<Result<Vec<_>>>()?;
        let mut map = map(regions);
        map.regions.get_mut(&19).ok_or("19")?.avoid = true;
        map.regions.get_mut(&20).ok_or("20")?.no_measure_no_home = true;
        let rtt = |id: u8| match id {
            18 => 30,
            19 => 5,
            4 => 40,
            _ => 80,
        };
        let round = |n: &mut Netcheck, faster: Option<(u8, u64)>| -> Result<Option<LocalReport>> {
            let start = Instant::now() + ROUND;
            let mut sent = Vec::new();
            n.start_round(&map, start, &mut |bytes, to| {
                sent.push((bytes.to_vec(), to));
            });
            assert!(
                sent.iter()
                    .all(|(_, to)| to.ip() != IpAddr::from([192, 0, 2, 20]))
            );
            for (bytes, to) in &sent {
                let IpAddr::V4(ip) = to.ip() else { continue };
                let id = ip.octets()[3];
                let ms = match faster {
                    Some((r, ms)) if r == id => ms,
                    _ => rtt(id),
                };
                let txid: TxId = bytes[8..20].try_into()?;
                let reply = crate::stun::success(&txid, "203.0.113.1:1".parse()?);
                n.receive(&reply, *to, start + Duration::from_millis(ms));
            }
            Ok(n.finish())
        };
        let mut n = Netcheck::default();
        n.start_round(&map, Instant::now(), &mut |_, _| ());
        n.finish();
        let first = round(&mut n, None)?.ok_or("report")?;
        assert_eq!(first.preferred_derp, 18);
        round(&mut n, Some((4, 25)))?;
        assert_eq!(n.last.as_ref().map(|l| l.preferred_derp), Some(18));
        Ok(())
    }

    #[test]
    fn rounds_rotate_until_every_region_is_probed() -> Result {
        let _report = crate::portmap::test_report_lock();
        let regions = (1..=20u16)
            .map(|id| Ok((id, vec![node(Some(&format!("192.0.2.{id}")), None, 3478)?])))
            .collect::<Result<Vec<_>>>()?;
        let map = map(regions);
        let mut n = Netcheck::default();
        let mut sent = Vec::new();
        n.start_round(&map, Instant::now(), &mut |bytes, to| {
            sent.push((bytes.to_vec(), to));
        });
        assert_eq!(sent.len(), 20);
        let txid: TxId = sent[0].0[8..20].try_into()?;
        n.receive(
            &crate::stun::success(&txid, "203.0.113.1:1".parse()?),
            sent[0].1,
            Instant::now(),
        );
        n.finish();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let mut sent = Vec::new();
            n.start_round(&map, Instant::now(), &mut |_, to| sent.push(to));
            assert_eq!(sent.len(), MAX_NODES);
            seen.extend(sent);
            n.finish();
        }
        assert_eq!(seen.len(), 20);
        let mut sent = Vec::new();
        n.start_round(&map, Instant::now(), &mut |bytes, to| {
            sent.push((bytes.to_vec(), to));
        });
        let (bytes, to) = sent.last().ok_or("no request")?;
        let txid: TxId = bytes[8..20].try_into()?;
        n.receive(
            &crate::stun::success(&txid, "203.0.113.1:1".parse()?),
            *to,
            Instant::now(),
        );
        n.finish();
        for _ in 0..3 {
            let mut sent = Vec::new();
            n.start_round(&map, Instant::now(), &mut |_, to| sent.push(to));
            assert_eq!(sent[0], *to);
        }
        Ok(())
    }

    #[test]
    fn local_endpoints_skip_tailnet_tun_and_link_local() -> Result {
        let addrs: Vec<(u32, ipnet::IpNet)> = vec![
            (1, "127.0.0.1/8".parse()?),
            (2, "10.0.0.2/24".parse()?),
            (2, "fe80::1/64".parse()?),
            (2, "2a01:4f8::2/64".parse()?),
            (2, "2001:db8::2/64".parse()?),
            (2, "2001:2::c633:640b/128".parse()?),
            (2, "3fff::1/64".parse()?),
            (2, "3fff:fff::1/64".parse()?),
            (2, "198.51.100.11/32".parse()?),
            (2, "192.0.2.1/24".parse()?),
            (2, "203.0.113.9/24".parse()?),
            (2, "198.19.0.1/16".parse()?),
            (2, "192.0.0.1/32".parse()?),
            (3, "100.64.0.1/32".parse()?),
            (4, "192.168.9.1/24".parse()?),
        ];
        let got = local_endpoints(&addrs, &[], 4, 7, Family::Dual, true);
        assert_eq!(got, ["10.0.0.2:7".parse()?, "[2a01:4f8::2]:7".parse()?]);
        assert!(reserved("2001:2::1".parse()?) && !reserved("2001:200::1".parse()?));
        assert_eq!(
            local_endpoints(&addrs, &[], 4, 7, Family::V4, true).len(),
            1
        );
        Ok(())
    }

    fn routes(
        entries: &[(&str, u32, u32, u32)],
    ) -> impl Iterator<Item = ermine_net::netlink::RouteEntry> {
        entries.iter().map(
            |&(prefix, oif, table, metric)| ermine_net::netlink::RouteEntry {
                source: None,
                prefix: prefix.parse().expect("route prefix"),
                table,
                rtn: 1,
                oif,
                metric,
            },
        )
    }
    fn contains(prefixes: &[ipnet::IpNet], cases: &[(&str, bool)]) {
        for &(ip, expected) in cases {
            let ip: IpAddr = ip.parse().expect("address");
            assert_eq!(
                prefixes.iter().any(|net| net.contains(&ip)),
                expected,
                "{ip}"
            );
        }
    }

    #[test]
    fn nested_prefixes_handle_defaults_and_split_routes() {
        let full = [
            ("0.0.0.0/0", 5, MAIN_TABLE, 0),
            ("192.168.1.0/24", 2, MAIN_TABLE, 0),
        ];
        let got = nested_prefixes(&[], routes(&full), &[5], 4, [0; 2]);
        contains(&got, &[("203.0.113.9", true), ("192.168.1.9", false)]);
        for (label, entries, tunnels, pinned) in [
            ("pinned past VPN", full.as_slice(), &[5][..], [u32::MAX; 2]),
            (
                "better real default",
                &[
                    ("0.0.0.0/0", 5, MAIN_TABLE, 100),
                    ("0.0.0.0/0", 2, MAIN_TABLE, 50),
                ],
                &[5][..],
                [0; 2],
            ),
            (
                "own default",
                &[("::/0", 4, MAIN_TABLE, 0)],
                &[5, 4][..],
                [0; 2],
            ),
            (
                "real halves",
                &[
                    ("fd00::/48", 5, MAIN_TABLE, 0),
                    ("fd00::/49", 2, MAIN_TABLE, 0),
                    ("fd00:0:0:8000::/49", 2, MAIN_TABLE, 0),
                ],
                &[5][..],
                [0; 2],
            ),
        ] {
            assert_eq!(
                nested_prefixes(&[], routes(entries), tunnels, 4, pinned),
                [],
                "{label}"
            );
        }
    }

    #[test]
    fn nested_prefixes_look_in_main_first() -> Result {
        let entries = [
            ("192.168.1.0/24", 2, 254, 0),
            ("0.0.0.0/0", 5, 1001, 0),
            ("192.168.1.5/32", 5, 1001, 0),
            ("10.1.0.0/16", 5, 254, 0),
            ("10.1.2.0/24", 2, 1001, 0),
        ];
        let got = nested_prefixes(&[], routes(&entries), &[5], 4, [1001, 0]);
        contains(
            &got,
            &[
                ("192.168.1.5", false),
                ("10.1.2.3", true),
                ("8.8.8.8", true),
            ],
        );
        for (label, entries, pinned, expected) in [
            (
                "main beats pin and better real metric",
                &[
                    ("10.8.0.0/24", 5, 254, 100),
                    ("10.8.0.0/24", 5, 1001, 1),
                    ("10.8.0.0/24", 2, 254, 10),
                ][..],
                [1001, 0],
                0,
            ),
            ("default table", &[("0.0.0.0/0", 5, 253, 0)][..], [0; 2], 1),
            (
                "pin stops before default table",
                &[("0.0.0.0/0", 5, 253, 0)][..],
                [1001, 0],
                0,
            ),
            (
                "main default stops lookup",
                &[("0.0.0.0/0", 2, 254, 0), ("10.9.0.0/24", 5, 253, 0)][..],
                [0; 2],
                0,
            ),
            (
                "real metric wins",
                &[("10.8.0.0/24", 2, 254, 10), ("10.8.0.0/24", 5, 254, 100)][..],
                [0; 2],
                0,
            ),
            (
                "VPN metric wins",
                &[("10.8.0.0/24", 2, 254, 100), ("10.8.0.0/24", 5, 254, 10)][..],
                [0; 2],
                1,
            ),
        ] {
            assert_eq!(
                nested_prefixes(&[], routes(entries), &[5], 4, pinned).len(),
                expected,
                "{label}"
            );
        }
        let on_vpn = [(5, "fd00:8::2/64".parse()?)];
        let entries = [("fd00:8::/64", 5, 254, 256), ("fd00:8::/64", 2, 254, 100)];
        assert_eq!(
            nested_prefixes(&on_vpn, routes(&entries), &[5], 4, [0; 2]),
            []
        );
        Ok(())
    }

    #[test]
    fn nested_prefixes_leave_longer_routes_over_real_links() {
        let entries = [
            ("192.168.0.0/16", 5, 254, 0),
            ("192.168.1.0/24", 2, 254, 0),
            ("192.168.1.9/32", 5, 254, 0),
            ("192.168.77.0/24", 4, 254, 0),
            ("10.0.0.0/8", 2, 254, 0),
            ("10.8.0.0/24", 5, 254, 0),
        ];
        let got = nested_prefixes(&[], routes(&entries), &[5], 4, [0; 2]);
        contains(
            &got,
            &[
                ("192.168.1.2", false),
                ("192.168.1.9", true),
                ("192.168.2.1", true),
                ("192.168.0.1", true),
                ("10.8.0.1", true),
                ("10.8.1.1", false),
                ("192.168.77.1", true),
            ],
        );
    }

    #[test]
    fn only_links_without_a_link_layer_count_as_vpns() {
        assert!(is_vpn_link(0x1091, 65534));
        assert!(!is_vpn_link(0x1091, 512));
        assert!(!is_vpn_link(0x1091, 778));
        assert!(!is_vpn_link(0x1003, 1));
        assert!(!is_vpn_link(0x81, 65534));
    }
    #[test]
    fn local_endpoints_skip_private_addresses_on_tunnels() -> Result {
        let addrs: Vec<(u32, ipnet::IpNet)> = vec![
            (2, "192.168.77.2/24".parse()?),
            (5, "10.99.0.2/24".parse()?),
            (5, "fd00::2/64".parse()?),
            (6, "9.9.9.7/32".parse()?),
        ];
        let got = local_endpoints(&addrs, &[5, 6], 4, 7, Family::Dual, true);
        let open = local_endpoints(&addrs, &[5, 6], 4, 7, Family::Dual, false);
        assert_eq!(open.len(), addrs.len());
        assert_eq!(got, ["192.168.77.2:7".parse()?, "9.9.9.7:7".parse()?]);
        Ok(())
    }

    #[test]
    fn loopback_stun_round() -> Result {
        let _report = crate::portmap::test_report_lock();
        let (client, family) = ermine_core::underlay::open(0)?;
        client.set_read_timeout(Some(Duration::from_millis(200)))?;
        let v6 = family == Family::Dual && UdpSocket::bind("[::1]:0").is_ok();
        let mut servers = vec![
            UdpSocket::bind("127.0.0.1:0")?,
            UdpSocket::bind("127.0.0.1:0")?,
        ];
        if v6 {
            servers.push(UdpSocket::bind("[::1]:0")?);
        }
        let ports: Vec<u16> = servers
            .iter()
            .map(|s| s.local_addr().map(|a| a.port()))
            .collect::<std::io::Result<_>>()?;
        let handles: Vec<_> = servers
            .into_iter()
            .map(|server| {
                std::thread::spawn(move || -> std::io::Result<()> {
                    server.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut buf = [0; 64];
                    let (n, from) = server.recv_from(&mut buf)?;
                    let txid: TxId = buf[8..20].try_into().map_err(std::io::Error::other)?;
                    assert_eq!(n, crate::stun::REQUEST_LEN);
                    server.send_to(&crate::stun::success(&txid, normalize(from)), from)?;
                    Ok(())
                })
            })
            .collect();
        let mut map = map(vec![
            (1, vec![node(Some("127.0.0.1"), None, ports[0])?]),
            (2, vec![node(Some("127.0.0.1"), None, ports[1])?]),
        ]);
        if v6 && let Some(region) = map.regions.get_mut(&1) {
            region.nodes.push(node(None, Some("::1"), ports[2])?);
        }
        let mut n = Netcheck::default();
        n.set_endpoints(Vec::new(), &[], v6);
        n.start_round(&map, Instant::now(), &mut |bytes, to| {
            let _ = client.send_to(bytes, to);
        });
        let mut buf = [0; 128];
        while !n.answered() {
            let (len, from) = client.recv_from(&mut buf)?;
            assert!(n.receive(&buf[..len], from, Instant::now()));
        }
        for handle in handles {
            handle.join().map_err(|_| "server panicked")??;
        }
        let report = n.finish().ok_or("report")?;
        let port = client.local_addr()?.port();
        assert!(
            report
                .endpoints
                .contains(&(SocketAddr::from(([127, 0, 0, 1], port)), STUN))
        );
        assert_eq!(report.mapping_varies, None);
        assert_eq!(report.working_udp, Some(true));
        assert_eq!(report.working_ipv6, Some(v6));
        assert!([1, 2].contains(&report.preferred_derp));
        assert!(n.finish().is_none());
        Ok(())
    }

    #[test]
    fn a_family_is_lacking_only_while_the_other_works() {
        let start = Instant::now();
        let mut last = Published::default();
        // (IPv4 works, IPv6 works, IPv6 was probed, since which round each is lacking)
        for (round, (ipv4, ipv6, probed, since)) in (0..).zip([
            (true, Some(true), true, [None, None]),
            (false, Some(false), true, [None, None]),
            (true, Some(false), true, [None, Some(2)]),
            (true, Some(false), true, [None, Some(2)]),
            (true, Some(false), false, [None, None]),
            (false, Some(false), true, [None, None]),
            (false, Some(true), true, [Some(6), None]),
            (false, None, false, [None, None]),
        ]) {
            let at = |round| start + INTERVAL * round;
            let mut report = Published {
                global_v4: ipv4.then(|| ([192, 0, 2, 1], 1).into()),
                ipv6,
                ..Published::default()
            };
            report.lacking([true, probed], Some(&last), at(round));
            assert_eq!(
                report.lacking,
                since.map(|s| s.map(|s| [at(s), at(round)])),
                "{round}"
            );
            last = report;
        }
    }

    #[test]
    fn rounds_keep_since_when_a_family_is_lacking() -> Result {
        let _report = crate::portmap::test_report_lock();
        let both = map(vec![(
            1,
            vec![node(Some("192.0.2.1"), Some("2001:db8::1"), 3478)?],
        )]);
        let only4 = map(vec![(1, vec![node(Some("192.0.2.1"), None, 3478)?])]);
        let mut n = Netcheck::default();
        n.set_endpoints(Vec::new(), &[], true);
        let mut round = |map: &DerpMap| -> Result<_> {
            let mut sent = Vec::new();
            n.start_round(map, Instant::now(), &mut |bytes, to| {
                sent.push((bytes.to_vec(), to));
            });
            let (probe, to) = sent.iter().find(|(_, to)| to.is_ipv4()).ok_or("probe")?;
            let reply = crate::stun::success(&probe[8..20].try_into()?, "203.0.113.7:1".parse()?);
            assert!(n.receive(&reply, *to, Instant::now()));
            n.finish();
            Ok(published().ok_or("report")?.lacking)
        };
        let [None, Some([first, _])] = round(&both)? else {
            return Err("IPv6 is not lacking".into());
        };
        std::thread::sleep(Duration::from_millis(5));
        let [None, Some([since, last])] = round(&both)? else {
            return Err("IPv6 is not lacking".into());
        };
        assert_eq!(since, first);
        assert!(last > first);
        assert_eq!(round(&only4)?, [None, None]);
        Ok(())
    }
}
