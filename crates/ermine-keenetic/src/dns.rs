//! `MagicDNS` on Keenetic: the tailnet's domains as scoped `ip name-server` lines in ndm.
// The lines are only in ndm's RAM config.
use super::{NEVER, Ndmc, Runner, clean, first_line};
use crate::events::Trig;
use crate::kdns::conf::{self, Conf};
use crate::kdns::plan::{Capability, Engine, PROFILE_LIMIT};
use ermine_dns::Integration;
use ermine_dns::config::{DnsConfig, Upstream};
use ermine_dns::msg::Name;
pub use ermine_dns::router::Request;
use ermine_dns::router::{Closed, ListenerId, Registration, RequestId, valid_domain};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

pub struct NdmResolver;

impl ermine_dns::router::RouterResolver for NdmResolver {
    fn upstreams(&self) -> Vec<Upstream> {
        crate::lock(&UPSTREAMS).clone()
    }
    fn detect(&self) -> Option<PathBuf> {
        super::detect()
    }
    fn domains(&self, cfg: &DnsConfig, suffix: Option<&Name>, reverse: &[Name]) -> Vec<String> {
        if super::detect().is_none() {
            return Vec::new();
        }
        domains(cfg, suffix, reverse)
    }
    fn view(&self, id: RequestId, listener: ListenerId) -> Integration {
        crate::lock(&WORK)
            .result
            .as_ref()
            .filter(|(i, l, _)| (*i, *l) == (id, listener))
            .map_or(Integration::Off, |(_, _, result)| result.clone())
    }
    fn request(&self, path: PathBuf, request: Request) -> Result<RequestId, Closed> {
        submit(path, request)
    }
    fn shutdown(&self) {
        shutdown();
    }
}

// ndm is slow to add or remove a line.
const MAX_DOMAINS: usize = 32;
// ndm's System server list holds 64 addresses, WAN servers included.
const NDM_SERVERS: usize = 64;
// Room for servers a WAN brings later.
const SERVER_MARGIN: usize = 2;
// Servers other than ours, until the first read.
const FOREIGN_GUESS: usize = 2;
// ndnproxy rewrites its conf up to a second after a command.
const VERIFY_WITHIN: Duration = Duration::from_secs(5);
const COVERAGE_GRACE: Duration = Duration::from_secs(3);
// Pauses between repairs of lines ndnproxy lost.
const REPAIR_FIRST: Duration = Duration::from_secs(10);
const REPAIR_MAX: Duration = Duration::from_secs(3600);
// Also after a WAN event, which ends the longer pauses.
const REPAIR_FLOOR: Duration = Duration::from_secs(30);
// Lines served this long reset the pauses.
const REPAIR_HELD: Duration = Duration::from_secs(300);
const REMOVED_SUFFIX: &str = ".dns-removed";
const OURS: Ipv4Addr = ermine_dns::SERVICE_V4;

static STATE: OnceLock<PathBuf> = OnceLock::new();
static OFFERS: Mutex<Option<Vec<String>>> = Mutex::new(None);
static UPSTREAMS: Mutex<Vec<Upstream>> = Mutex::new(Vec::new());
static FOREIGN: AtomicUsize = AtomicUsize::new(FOREIGN_GUESS);

pub fn configure(state: &Path) {
    let _ = STATE.set(state.to_owned());
}

fn read_conf() -> Option<Conf> {
    std::fs::read_to_string(crate::watch::PROXY_CONF)
        .ok()
        .map(|t| Conf::parse(&t))
}

fn remember_conf(conf: &Conf) {
    let local = ermine_net::netlink::addresses().map(|ips| {
        ips.into_iter()
            .map(|(_, net)| net.addr())
            .collect::<Vec<_>>()
    });
    *crate::lock(&UPSTREAMS) = upstreams(conf, local.as_deref().ok());
    FOREIGN.store(conf.foreign(owned), Ordering::Relaxed);
}

fn budget(foreign: usize) -> usize {
    MAX_DOMAINS.min(NDM_SERVERS.saturating_sub(foreign + SERVER_MARGIN))
}

fn upstreams(conf: &Conf, local: Option<&[IpAddr]>) -> Vec<Upstream> {
    let mut out = Vec::new();
    for server in conf.servers.iter().filter(|s| s.domain == ".") {
        let address = server.address.as_str();
        let endpoint = address
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| Some(SocketAddr::new(address.parse().ok()?, 53)));
        let Some(endpoint) = endpoint else { continue };
        let ip = endpoint.ip().to_canonical();
        let endpoint = SocketAddr::new(ip, endpoint.port());
        let is_local = ip.is_loopback() || local.is_none_or(|ips| ips.contains(&ip));
        if endpoint.port() == 0
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip == IpAddr::V4(OURS)
            || (endpoint.port() == 53 && is_local)
            || owned(&endpoint.to_string())
            || matches!(ip, IpAddr::V6(a) if a == ermine_dns::SERVICE_V6 || a.is_unicast_link_local())
            || ermine_dns::listen_addr().is_some_and(|a| {
                a.port() == endpoint.port()
                    && (a.ip() == ip || (a.ip().is_unspecified() && is_local))
            })
        {
            continue;
        }
        let upstream = Upstream::Udp(endpoint);
        if !out.contains(&upstream) {
            out.push(upstream);
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Note {
    Override,
    Removed,
    Rebind,
    Dormant,
    Overridden,
}
static NOTES: Mutex<Vec<(Note, String)>> = Mutex::new(Vec::new());
fn note(key: Note, value: Option<String>) {
    crate::health::set_keyed(&mut crate::lock(&NOTES), key, value, |v| {
        if matches!(key, Note::Override | Note::Overridden) {
            tracing::info!("keenetic DNS: {v}");
        } else {
            tracing::warn!("keenetic DNS: {v}");
        }
    });
}
pub fn status() -> Vec<String> {
    crate::lock(&NOTES).iter().map(|(_, v)| v.clone()).collect()
}
pub fn lan_state() -> Option<String> {
    crate::lock(&NOTES)
        .iter()
        .find(|(k, _)| *k == Note::Overridden)
        .map(|(_, v)| v.clone())
}
fn overridden(conf: &Conf, request: &Request) -> Option<String> {
    let Request::Apply(q) = request else {
        return None;
    };
    conf.rpc_only.then(|| {
        let names: Vec<&str> = q
            .domains()
            .iter()
            .map(String::as_str)
            .filter(|d| d.rsplit('.').next() != Some("arpa"))
            .collect();
        format!(
            "opkg dns-override is on: LAN clients use the DNS server on port 53; make it forward \
             {} to {}",
            if names.is_empty() {
                "the tailnet's domains".to_owned()
            } else {
                names.join(", ")
            },
            q.endpoint()
        )
    })
}

pub(super) fn cleanup_rules(r: &mut dyn Runner) -> Result<(), String> {
    cleanup_slots(r, &[ermine_core::instance::slot()])
}
pub(super) fn cleanup_slots(r: &mut dyn Runner, slots: &[u8]) -> Result<(), String> {
    let mut result = Ok(());
    for line in read_slots(r, slots)? {
        result = result.and(remove_line(r, &line));
    }
    if result.is_ok() {
        note(Note::Rebind, None);
        note(Note::Dormant, None);
        super::health::report(super::health::Area::Unserved, None);
    }
    result
}

/// The slot's lines, but none the admin may have added: ermine binds its own to its tunnel.
pub(super) fn sweep(r: &mut dyn Runner, slot: u8) -> Result<(), String> {
    let lines = read_slots(r, &[slot])?;
    let port = format!(":{}", ermine_core::instance::dns_fallback_port_of(slot));
    let mut result = Ok(());
    for old in lines.iter().filter(|(address, _, iface)| {
        address.ends_with(&port) && iface.as_deref().is_some_and(|i| i.starts_with("OpkgTun"))
    }) {
        result = result.and(remove_line(r, old));
    }
    result
}

fn load_removed(state: Option<&Path>) -> Result<Vec<String>, String> {
    let Some(path) = state else {
        return Ok(Vec::new());
    };
    match ermine_core::state::read_sibling(path, REMOVED_SUFFIX, 8192) {
        Ok(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
            let domains: Vec<_> = text.lines().map(str::to_owned).collect();
            if domains.len() > MAX_DOMAINS || domains.iter().any(|d| !valid_domain(d)) {
                return Err(format!(
                    "invalid DNS removal file beside {}",
                    path.display()
                ));
            }
            Ok(domains)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("DNS removal file: {e}")),
    }
}
fn save_removed(state: Option<&Path>, domains: &[String]) -> Result<(), String> {
    state.map_or(Ok(()), |path| {
        ermine_core::state::save_sibling(path, REMOVED_SUFFIX, domains.join("\n").as_bytes())
            .map_err(|e| format!("DNS removal file: {e}"))
    })
}
fn removal_note(removed: &[String], state: Option<&Path>) {
    note(
        Note::Removed,
        (!removed.is_empty()).then(|| {
            let undo = state.map_or_else(String::new, |path| {
                format!(
                    "; to undo, delete {} and restart",
                    ermine_core::state::sibling(path, REMOVED_SUFFIX).display()
                )
            });
            format!(
                "removed in the web UI, kept removed: {}{undo}",
                removed.join(", ")
            )
        }),
    );
}
fn expire_removed(state: Option<&Path>, offers: &[String]) -> Result<(), String> {
    let old = load_removed(state)?;
    let removed: Vec<_> = old.iter().filter(|d| offers.contains(d)).cloned().collect();
    if removed != old {
        save_removed(state, &removed)?;
    }
    removal_note(&removed, state);
    Ok(())
}
fn track_removed(
    r: &mut dyn Runner,
    have: &[Line],
    q: &Registration,
    rules: &mut OwnedRules,
    state: Option<&Path>,
    fresh: bool,
) -> Result<(), String> {
    if !rules.loaded {
        rules.removed = load_removed(state)?;
        rules.loaded = true;
    }
    let mut removed = rules.removed.clone();
    removed.retain(|d| q.domains().contains(d));
    let gone: Vec<String> = rules
        .applied
        .iter()
        .filter(|d| {
            q.domains().contains(d)
                && !have
                    .iter()
                    .any(|(h, domain, _)| h == &rules.endpoint && domain == *d)
                && !removed.contains(d)
        })
        .cloned()
        .collect();
    // Lines gone along with ermine's tunnel are ndm's config reset, not the admin's removals.
    // A changed generation tells of a tunnel already made again; only a fresh read may take it.
    let moved = fresh && rules.reset_seen != crate::reset_generation();
    let missing = !gone.is_empty() && !moved && r.tunnel_gone()?;
    let reset = !gone.is_empty() && (moved || missing);
    if fresh {
        // After `tunnel_gone`, which can bump it.
        rules.reset_seen = crate::reset_generation();
    }
    rules.missing_now |= missing;
    if reset {
        if missing {
            tracing::info!("keenetic: ndm lost ermine's tunnel: DNS lines wait for it");
        } else {
            tracing::info!("keenetic: ndm's config was reset: DNS lines are written again");
        }
        rules.forget_written();
    } else {
        removed.extend(gone);
    }
    if removed != rules.removed {
        save_removed(state, &removed)?;
        rules.removed = removed;
    }
    removal_note(&rules.removed, state);
    Ok(())
}
fn lacking<'a>(conf: &Conf, rules: &'a OwnedRules, now: Instant) -> Vec<&'a str> {
    let grace = rules.verify_by.is_some_and(|t| now < t);
    rules
        .applied
        .iter()
        .filter(|d| {
            !(conf.serves(&rules.endpoint, d)
                || grace && rules.unseen.contains(d)
                || rules.dormant.contains(d))
        })
        .map(String::as_str)
        .collect()
}
fn seen(conf: &Conf, rules: &mut OwnedRules, now: Instant) {
    let endpoint = &rules.endpoint;
    rules.unseen.retain(|d| !conf.serves(endpoint, d));
    rules.dormant.retain(|d| !conf.serves(endpoint, d));
    if rules.verify_by.is_some_and(|t| now >= t) {
        rules.unseen.clear();
    }
    if rules.unseen.is_empty() {
        rules.verify_by = None;
    }
    note(
        Note::Dormant,
        (!rules.dormant.is_empty()).then(|| {
            format!(
                "ndm has these lines but ndnproxy does not serve them: {}",
                rules.dormant.join(", ")
            )
        }),
    );
    // ndnproxy writes a line together with its rebind exclusions.
    let served: Vec<String> = rules
        .applied
        .iter()
        .filter(|d| conf.serves(endpoint, d))
        .cloned()
        .collect();
    let gaps = conf.rebind_gaps(&served);
    note(
        Note::Rebind,
        (!gaps.is_empty()).then(|| {
            format!(
                "no rebind exclusion for {}: tailnet answers may be dropped",
                gaps.join(", ")
            )
        }),
    );
}
// Whether ndnproxy may rightly lack a line that ndm has.
fn left_out(conf: &Conf, tunnel_down: bool) -> bool {
    tunnel_down || conf.servers.len() >= NDM_SERVERS
}

/// When a WAN goes down, ndm drops a tunnel's lines from ndnproxy's conf for good. Only removing
/// and adding a line brings it back.
struct Repair {
    at: Option<Instant>,
    pause: ermine_core::backoff::Backoff,
    last: Option<Instant>,
    // Since when the conf has every line.
    whole: Option<Instant>,
    tried: bool,
}
impl Default for Repair {
    fn default() -> Self {
        Self {
            at: None,
            pause: ermine_core::backoff::Backoff::new(REPAIR_FIRST, REPAIR_MAX),
            last: None,
            whole: None,
            tried: false,
        }
    }
}
impl Repair {
    fn due(&self, now: Instant) -> bool {
        self.at.is_some_and(|t| now >= t)
    }
    fn schedule(&mut self, now: Instant) {
        let floor = self.last.map_or(now, |t| t + REPAIR_FLOOR);
        ermine_core::poll::sooner(&mut self.at, floor.max(now + self.pause.step()));
    }
    fn wan_moved(&mut self, now: Instant) {
        self.pause.reset();
        if self.at.is_some() {
            self.schedule(now);
        }
    }
}

// After `seen`: sets the time of the next repair, and the health.
fn plan_repair(conf: &Conf, rules: &mut OwnedRules, tunnel_down: bool, now: Instant) {
    let repair = &mut rules.repair;
    let issue = if rules.dormant.is_empty() {
        repair.at = None;
        if rules.unseen.is_empty() {
            repair.whole.get_or_insert(now);
            repair.tried = false;
        }
        None
    } else if left_out(conf, tunnel_down) {
        repair.at = None;
        None
    } else {
        let held = repair.whole.take();
        if held.is_some_and(|t| now >= t + REPAIR_HELD) {
            repair.pause.reset();
        }
        if repair.at.is_none() {
            repair.schedule(now);
        }
        if !repair.tried || rules.verify_by.is_some() {
            return;
        }
        Some(format!(
            "ndnproxy does not serve {}, also after ermine added the lines again; retrying",
            rules.dormant.join(", ")
        ))
    };
    super::health::report(super::health::Area::Unserved, issue);
}

// Removes the lines ndnproxy lost from ndm, `have` and `applied`, for `reconcile` to add again, in
// a later pass after a failure.
fn take_out_lost(
    r: &mut dyn Runner,
    rules: &mut OwnedRules,
    conf: &Conf,
    have: &mut Vec<Line>,
) -> Result<(), String> {
    let lost: Vec<Line> = have
        .iter()
        .filter(|(h, d, _)| *h == rules.endpoint && rules.dormant.contains(d) && !conf.serves(h, d))
        .cloned()
        .collect();
    if lost.is_empty() {
        return Ok(());
    }
    tracing::info!("keenetic DNS: adding the lines ndnproxy lost again");
    rules.repair.tried = true;
    for old in lost {
        let removed = remove_line(r, &old);
        // ndm refuses to remove a line that the admin just removed. Without an answer, we may have
        // removed it.
        if !removed.as_ref().is_err_and(|e| e.contains("error[")) {
            rules.applied.retain(|d| *d != old.1);
        }
        removed?;
        have.retain(|h| *h != old);
    }
    Ok(())
}

// ermine's lines in ndm, read at start and when the conf lacks one: only ndm tells an admin's
// removal from a line ndnproxy leaves out.
fn lines(
    r: &mut dyn Runner,
    q: &Registration,
    rules: &mut OwnedRules,
    state: Option<&Path>,
    conf: Option<&Conf>,
    now: Instant,
) -> Result<Vec<Line>, String> {
    let lacks = conf.is_some_and(|c| !lacking(c, rules, now).is_empty());
    if let Some(have) = rules.have.take()
        && !lacks
    {
        if let Err(e) = track_removed(r, &have, q, rules, state, false) {
            rules.have = Some(have);
            return Err(e);
        }
        return Ok(have);
    }
    let have = read(r)?;
    track_removed(r, &have, q, rules, state, true)?;
    if let Some(c) = conf {
        let dormant = lacking(c, rules, now)
            .into_iter()
            .chain(rules.dormant.iter().map(String::as_str))
            .filter(|d| have.iter().any(|(_, h, _)| h == d))
            .map(str::to_owned)
            .collect();
        rules.dormant = dormant;
    }
    Ok(have)
}

fn apply(
    r: &mut dyn Runner,
    q: &Registration,
    rules: &mut OwnedRules,
    state: Option<&Path>,
    now: Instant,
) -> Result<(), String> {
    let conf = r.proxy_conf().map(|t| Conf::parse(&t));
    let endpoint = q.endpoint().to_string();
    if rules.endpoint != endpoint {
        rules.forget_written();
        rules.have = None;
        rules.endpoint = endpoint;
    }
    let lossy = conf
        .as_ref()
        .filter(|c| rules.repair.due(now) && !left_out(c, r.tunnel_down()));
    if lossy.is_some() {
        rules.repair.at = None;
        rules.repair.last = Some(now);
        // The admin may have removed a line since the last read.
        rules.have = None;
    }
    let mut have = lines(r, q, rules, state, conf.as_ref(), now)?;
    // Lines naming a missing interface fail; ermine restarts to make it again.
    let read_missing = std::mem::take(&mut rules.missing_now);
    rules.missing =
        crate::restart_requested() || read_missing || (rules.missing && r.tunnel_gone()?);
    if rules.missing {
        return Ok(());
    }
    let want: Vec<String> = q
        .domains()
        .iter()
        .filter(|d| !rules.removed.contains(d))
        .cloned()
        .collect();
    rules.applied.retain(|d| want.contains(d));
    rules.dormant.retain(|d| want.contains(d));
    if let Some(conf) = lossy {
        take_out_lost(r, rules, conf, &mut have)?;
    }
    let lines = reconcile(
        r,
        &rules.endpoint,
        &want,
        &rules.applied,
        super::managed(),
        &have,
    )?;
    // Or found in ndm: ndnproxy may have lost them before this start.
    let unproven = |d: &String| {
        !rules.applied.contains(d) && conf.as_ref().is_some_and(|c| !c.serves(&rules.endpoint, d))
    };
    let added: Vec<String> = want
        .iter()
        .filter(|d| !have.iter().any(|(_, h, _)| h == *d) || unproven(d))
        .cloned()
        .collect();
    if !added.is_empty() {
        rules.unseen = added;
        rules.verify_by = Some(now + VERIFY_WITHIN);
    }
    rules.have = Some(lines);
    rules.applied = want;
    if let Some(text) = r.proxy_conf() {
        let conf = Conf::parse(&text);
        seen(&conf, rules, now);
        plan_repair(&conf, rules, r.tunnel_down(), now);
    }
    Ok(())
}

pub fn domains(cfg: &DnsConfig, suffix: Option<&Name>, reverse: &[Name]) -> Vec<String> {
    if let Some(conf) = read_conf() {
        remember_conf(&conf);
    }
    let foreign = FOREIGN.load(Ordering::Relaxed);
    let forward = !cfg.resolvers.is_empty()
        || !cfg.fallback.is_empty()
        || !crate::lock(&UPSTREAMS).is_empty();
    let out = pick(cfg, suffix, reverse, budget(foreign), forward);
    *crate::lock(&OFFERS) = Some(out.clone());
    note(
        Note::Override,
        (!cfg.resolvers.is_empty())
            .then(|| "tailnet asks to override local DNS; not applied on Keenetic".to_owned()),
    );
    out
}

// IPv4 reverse zones: one line per /16 while all fit, else `100.in-addr.arpa` when ermine can
// `forward` the public rest of 100/8, else the busiest /16s.
fn pick(
    cfg: &DnsConfig,
    suffix: Option<&Name>,
    reverse: &[Name],
    cap: usize,
    forward: bool,
) -> Vec<String> {
    let text = |n: &Name| format!("{n:?}").trim_end_matches('.').to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    let push = |out: &mut Vec<String>, d: String| {
        if valid_domain(&d) && !out.contains(&d) && out.len() < cap {
            out.push(d);
        }
    };
    let forward_names = suffix
        .into_iter()
        .chain(cfg.routes.iter().map(|r| &r.suffix))
        .map(text)
        .filter(|d| d.rsplit('.').next() != Some("arpa"));
    for d in forward_names {
        push(&mut out, d);
    }
    let (v4, other): (Vec<String>, Vec<String>) = reverse
        .iter()
        .map(text)
        .partition(|d| d.ends_with(".100.in-addr.arpa") || d == "100.in-addr.arpa");
    for d in other {
        push(&mut out, d);
    }
    let fits = out.len() + v4.len() <= cap;
    if !fits && forward && !v4.is_empty() {
        push(&mut out, "100.in-addr.arpa".into());
    } else {
        for d in v4 {
            push(&mut out, d);
        }
    }
    out
}

fn line(address: &str, domain: &str, iface: Option<&str>) -> String {
    let on = iface.map_or_else(String::new, |i| format!(" on {i}"));
    format!("ip name-server {address} {domain}{on}")
}

// Slot 0 owns the lines to 100.100.100.100; another slot those to a tailnet address on its
// own fallback port.
fn owned(address: &str) -> bool {
    owned_by(ermine_core::instance::slot(), address)
}
fn owned_by(slot: u8, address: &str) -> bool {
    let Some((ip, port)) = address.split_once(':') else {
        return false;
    };
    let (Ok(ip), Ok(port)) = (ip.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        return false;
    };
    if slot == 0 {
        return ip == OURS;
    }
    ip != OURS && crate::tailnet_v4(ip) && port == ermine_core::instance::dns_fallback_port_of(slot)
}

pub(super) fn valid_iface(iface: &str) -> bool {
    (1..=64).contains(&iface.len())
        && iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}
// Address, domain and interface.
type Line = (String, String, Option<String>);
fn read(r: &mut dyn Runner) -> Result<Vec<Line>, String> {
    read_slots(r, &[ermine_core::instance::slot()])
}
fn read_slots(r: &mut dyn Runner, slots: &[u8]) -> Result<Vec<Line>, String> {
    let rc = clean(&r.run("show rc ip name-server")?);
    Ok(super::name_servers(&rc)
        .filter_map(|(addr, domain, iface)| {
            let domain = domain?;
            (slots.iter().any(|slot| owned_by(*slot, &addr))
                && valid_domain(domain)
                && iface.is_none_or(valid_iface))
            .then(|| (addr, domain.to_owned(), iface.map(str::to_owned)))
        })
        .collect())
}
fn remove_line(r: &mut dyn Runner, (address, domain, iface): &Line) -> Result<(), String> {
    r.run(&format!("no {}", line(address, domain, iface.as_deref())))
        .map(drop)
        .map_err(|e| format!("ndm: {}", first_line(&e)))
}

// Makes ermine's lines exactly `domains`. A `verified` one missing from `have` was just removed by
// the user: it stays out, and the next pass records it.
fn reconcile(
    r: &mut dyn Runner,
    endpoint: &str,
    domains: &[String],
    verified: &[String],
    iface: Option<&str>,
    have: &[Line],
) -> Result<Vec<Line>, String> {
    let want: Vec<Line> = domains
        .iter()
        .filter(|d| valid_domain(d))
        .take(MAX_DOMAINS)
        .filter(|d| !verified.contains(d) || have.iter().any(|h| h.0 == endpoint && h.1 == **d))
        .map(|d| (endpoint.to_owned(), d.clone(), iface.map(str::to_owned)))
        .collect();
    // Add first: after a refusal the working lines are still in place.
    for (a, d, i) in want.iter().filter(|w| !have.contains(w)) {
        r.run(&line(a, d, i.as_deref()))
            .map_err(|e| format!("ndm: {}", first_line(&e)))?;
    }
    let mut result = Ok(());
    for old in have.iter().filter(|h| !want.contains(h)) {
        result = result.and(remove_line(r, old));
    }
    result.map(|()| want)
}

#[derive(Clone)]
struct Intent {
    id: RequestId,
    path: PathBuf,
    request: Request,
}
#[derive(Default)]
struct OwnedRules {
    endpoint: String,
    applied: Vec<String>,
    removed: Vec<String>,
    loaded: bool,
    have: Option<Vec<Line>>,
    unseen: Vec<String>,
    verify_by: Option<Instant>,
    // In ndm but not in the conf: read again only for a repair.
    dormant: Vec<String>,
    repair: Repair,
    reset_seen: usize,
    missing_now: bool,
    missing: bool,
}
impl OwnedRules {
    // Nothing stays verified: a missing line is then written again, not taken as an admin's
    // removal.
    fn forget_written(&mut self) {
        self.applied.clear();
        self.unseen.clear();
        self.dormant.clear();
        self.verify_by = None;
    }
}
fn execute(
    r: &mut dyn Runner,
    request: &Request,
    inventory: &mut Option<Box<OwnedRules>>,
) -> Result<(), String> {
    let state = STATE.get().map(PathBuf::as_path);
    let applying = matches!(request, Request::Apply(_));
    if inventory.is_none() && !applying {
        r.run(super::helper::DNS_CLEANUP)?;
    }
    if let Some(conf) = r.proxy_conf() {
        remember_conf(&Conf::parse(&conf));
    }
    if !applying && let Some(offers) = crate::lock(&OFFERS).clone() {
        expire_removed(state, &offers)?;
    }
    match request {
        Request::Apply(q) => {
            let rules = inventory.get_or_insert_default();
            apply(r, q, rules, state, Instant::now()).inspect_err(|_| rules.have = None)
        }
        Request::Withdraw => {
            if let Some(rules) = inventory {
                **rules = OwnedRules::default();
                cleanup_rules(r)?;
                *inventory = None;
            }
            Ok(())
        }
    }
}

#[derive(Default)]
struct Work {
    request: Option<Intent>,
    result: Option<(RequestId, ListenerId, Integration)>,
    closed: bool,
}
static WORK: Mutex<Work> = Mutex::new(Work {
    request: None,
    result: None,
    closed: false,
});
static QUEUED: Mutex<bool> = Mutex::new(false);

fn submit(path: PathBuf, request: Request) -> Result<RequestId, Closed> {
    let mut queued = crate::lock(&QUEUED);
    let mut work = crate::lock(&WORK);
    if work.closed {
        return Err(Closed);
    }
    let id = RequestId::fresh()?;
    if !*queued {
        crate::worker::add("dns", Box::new(DnsJob::default())).map_err(|_| Closed)?;
        *queued = true;
    }
    work.request = Some(Intent { id, path, request });
    work.result = None;
    drop(work);
    crate::worker::poke("dns");
    Ok(id)
}

fn shutdown() {
    let queued = crate::lock(&QUEUED);
    crate::lock(&WORK).closed = true;
    if *queued {
        crate::worker::poke("dns");
        crate::worker::wait_gone("dns");
    }
}

struct Commands {
    ndm: Ndmc,
    cleanup_deadline: Option<Instant>,
}
impl Commands {
    fn ready(&self) -> Result<(), String> {
        let stopped = self
            .cleanup_deadline
            .map_or_else(|| crate::lock(&WORK).closed, |d| Instant::now() >= d);
        if stopped {
            Err("DNS work stopped; cleanup retained by the helper".into())
        } else {
            Ok(())
        }
    }
}
impl Runner for Commands {
    fn tunnel_gone(&mut self) -> Result<bool, String> {
        self.ready()?;
        self.ndm.tunnel_gone()
    }
    fn run(&mut self, command: &str) -> Result<String, String> {
        self.ready()?;
        self.ndm.run(command)
    }
}

struct Block {
    filter: Option<String>,
    applying: bool,
    lines: (usize, usize),
    coverage: Option<String>,
}
static BLOCK: Mutex<Block> = Mutex::new(Block {
    filter: None,
    applying: false,
    lines: (0, 0),
    coverage: None,
});

#[derive(Default)]
struct Coverage {
    policies: Option<Vec<(String, Vec<String>)>>,
    confs: Vec<(String, SystemTime)>,
    since: Option<Instant>,
}

const POLICIES: &str = "show rc ip policy";

impl Coverage {
    fn stale(&self, confs: &[(String, SystemTime)]) -> bool {
        let Some(live) = &self.policies else {
            return !confs
                .iter()
                .map(|c| &c.0)
                .eq(self.confs.iter().map(|c| &c.0));
        };
        confs
            .iter()
            .any(|conf| !live.iter().any(|p| p.0 == conf.0) && !self.confs.contains(conf))
    }

    fn read(&mut self, r: &mut dyn Runner, confs: Vec<(String, SystemTime)>, fresh: bool) {
        if fresh {
            crate::memo::fresh(POLICIES);
        }
        match crate::memo::Memo(r).run(POLICIES) {
            Ok(rc) => self.policies = Some(conf::policies(&rc)),
            Err(e) => tracing::debug!("ndm policies unread: {}", first_line(&e)),
        }
        self.confs = confs;
    }

    fn tunneled<'a>(&'a self, iface: Option<&'a str>) -> impl Iterator<Item = &'a String> {
        self.policies
            .iter()
            .flatten()
            .filter(move |(_, permits)| iface.is_some_and(|i| permits.iter().any(|p| p == i)))
            .map(|(name, _)| name)
    }

    // Policies with the tunnel that lack what System serves. ndm leaves the lines out of the
    // others, and hosts of exit policies ask ermine's own listener.
    fn gaps(
        &self,
        dir: &Path,
        endpoint: &str,
        domains: &[String],
        iface: Option<&str>,
    ) -> Vec<String> {
        let exits = crate::exits::exit_policies();
        self.tunneled(iface)
            .filter(|p| !exits.contains(p))
            .filter_map(|p| {
                let text = std::fs::read_to_string(conf::policy_path(dir, p)).ok()?;
                let missing = Conf::parse(&text).missing(endpoint, domains).join(", ");
                (!missing.is_empty()).then(|| format!("{p} ({missing})"))
            })
            .collect()
    }
}

struct DnsJob {
    inventory: Option<Box<OwnedRules>>,
    last: Option<Intent>,
    again: Instant,
    backoff: super::health::Backoff,
    started: bool,
    coverage: Coverage,
}
impl Default for DnsJob {
    fn default() -> Self {
        Self {
            inventory: None,
            last: None,
            again: Instant::now(),
            backoff: super::health::Backoff::new(),
            started: false,
            coverage: Coverage::default(),
        }
    }
}

impl crate::worker::Job for DnsJob {
    fn wants(&self) -> Trig {
        crate::events::NDNPROXY | crate::events::WAN | crate::events::STATUS
    }

    fn turn(&mut self, why: Trig) -> Option<Instant> {
        let mut work = crate::lock(&WORK);
        if work.closed {
            drop(work);
            self.close();
            return None;
        }
        let now = Instant::now();
        let request = work.request.take();
        drop(work);
        let new = self.take(request, why, now);
        let Some(intent) = self.last.clone() else {
            return Some(now + NEVER);
        };
        let mut reads = Commands {
            ndm: Ndmc(intent.path.clone()),
            cleanup_deadline: None,
        };
        let serving = !matches!(intent.request, Request::Withdraw);
        if serving && (!self.started || why & crate::events::STATUS != 0) {
            self.started = true;
            self.read_router(&mut reads);
        }
        let conf = read_conf();
        if let Some(c) = &conf {
            remember_conf(c);
            note(Note::Overridden, overridden(c, &intent.request));
        } else if !serving {
            note(Note::Overridden, None);
        }
        if new || self.ndm_due(conf.as_ref(), why, now) {
            self.full_turn(&intent, &mut reads);
        }
        let coverage = self.check_coverage(&mut reads, conf.as_ref(), now);
        Some(self.next_turn(now, conf.is_some(), coverage))
    }
}

impl DnsJob {
    // A full turn without a new request: the retry, or the conf's demand, which ndm's backoff
    // paces while it fails.
    fn ndm_due(&mut self, conf: Option<&Conf>, why: Trig, now: Instant) -> bool {
        now >= self.again
            || (self.conf_turn(conf, why, now) || conf.is_some() && self.repair_due(now))
                && self.backoff.due(now)
    }

    // Runs each turn. True with a new request.
    fn take(&mut self, request: Option<Intent>, why: Trig, now: Instant) -> bool {
        if why & crate::events::WAN != 0
            && let Some(rules) = &mut self.inventory
        {
            rules.repair.wan_moved(now);
        }
        let new = request.is_some();
        self.last = request.or(self.last.take());
        new
    }

    fn repair_due(&self, now: Instant) -> bool {
        self.applying()
            .is_some_and(|(_, rules)| rules.repair.due(now))
    }

    fn next_turn(&self, now: Instant, conf: bool, coverage: Option<Instant>) -> Instant {
        let own = self
            .applying()
            .filter(|_| conf && self.backoff.due(now))
            .map_or([None; 2], |(_, rules)| [rules.verify_by, rules.repair.at]);
        own.into_iter()
            .chain([coverage])
            .flatten()
            .fold(self.again, Instant::min)
    }

    fn full_turn(&mut self, intent: &Intent, commands: &mut Commands) {
        let registration = match &intent.request {
            Request::Apply(q) => Some(q.listener()),
            Request::Withdraw => None,
        };
        let wait;
        let result = match execute(commands, &intent.request, &mut self.inventory) {
            Ok(()) => {
                let domains = self
                    .inventory
                    .as_ref()
                    .map_or_default(|r| r.applied.clone());
                self.backoff.succeeded();
                wait = NEVER;
                super::health::report(super::health::Area::NameServers, None);
                Integration::Active(domains)
            }
            Err(error) => {
                wait = self.backoff.failed(Instant::now());
                super::health::report(
                    super::health::Area::NameServers,
                    Some(format!("ndm name-server lines: {error}; retrying")),
                );
                Integration::Failed(error)
            }
        };
        self.again = Instant::now() + wait;
        Self::publish(registration.map(|l| (intent.id, l)), result);
    }

    fn publish(registration: Option<(RequestId, ListenerId)>, result: Integration) {
        let mut work = crate::lock(&WORK);
        if work.request.is_none() && !work.closed {
            let result = registration.map(|(id, listener)| (id, listener, result));
            let moved = work.result != result;
            work.result = result;
            drop(work);
            if moved {
                ermine_dns::router::changed();
            }
        }
    }

    fn conf_turn(&mut self, conf: Option<&Conf>, why: Trig, now: Instant) -> bool {
        let Some(intent) = &self.last else {
            return false;
        };
        // The main job pokes when the tunnel is back: the conf does not show it.
        if why & crate::events::WAKE != 0 && self.applying().is_some_and(|(_, rules)| rules.missing)
        {
            return true;
        }
        let Some(conf) = conf else {
            return why & (crate::events::NDNPROXY | crate::events::WAN) != 0;
        };
        if let (Request::Apply(_), Some(rules)) = (&intent.request, &mut self.inventory) {
            if !lacking(conf, rules, now).is_empty() {
                return true;
            }
            seen(conf, rules, now);
            plan_repair(conf, rules, super::main_down(), now);
        }
        false
    }

    fn read_router(&mut self, r: &mut dyn Runner) {
        let components = crate::probe::get_if_run().map_or_default(|p| p.components.clone());
        let filter = components.iter().any(|c| c == "dns-filter").then(|| {
            crate::memo::Memo(r).run("show rc dns-proxy").map_or_else(
                |_| "unread".to_owned(),
                |rc| filter_text(&components, &crate::kdns::env::dns_proxy_rc(&rc)),
            )
        });
        crate::lock(&BLOCK).filter = filter;
        let confs = conf::policy_confs(Path::new(conf::POLICY_DIR));
        if !confs.is_empty() {
            self.coverage.read(r, confs, false);
        }
    }

    // Policy instances that lack what System serves. Reads only files, but asks ndm whether a
    // policy with an unseen conf still exists.
    fn check_coverage(
        &mut self,
        r: &mut dyn Runner,
        main: Option<&Conf>,
        now: Instant,
    ) -> Option<Instant> {
        let applied = self.applying();
        let applying = applied.is_some();
        let (endpoint, domains) =
            applied.map_or_default(|(q, rules)| (q.endpoint().to_string(), rules.applied.clone()));
        let served: Vec<String> = domains
            .iter()
            .filter(|d| main.is_some_and(|c| c.serves(&endpoint, d)))
            .cloned()
            .collect();
        let dir = Path::new(conf::POLICY_DIR);
        let confs = conf::policy_confs(dir);
        let (gaps, summary) = if served.is_empty() || confs.is_empty() {
            (Vec::new(), None)
        } else {
            if self.coverage.stale(&confs) {
                self.coverage.read(r, confs, true);
            }
            let iface = super::managed();
            let gaps = self.coverage.gaps(dir, &endpoint, &served, iface);
            let summary = match &self.coverage.policies {
                None => "policies unread".to_owned(),
                Some(_) if gaps.is_empty() => {
                    let n = self.coverage.tunneled(iface).count();
                    format!(
                        "ok in {n} polic{} with the tunnel",
                        if n == 1 { "y" } else { "ies" }
                    )
                }
                Some(_) => format!("lacking: {}", gaps.join("; ")),
            };
            (gaps, Some(summary))
        };
        {
            let mut block = crate::lock(&BLOCK);
            block.applying = applying;
            block.lines = (served.len(), domains.len());
            block.coverage = summary;
        }
        if gaps.is_empty() {
            self.coverage.since = None;
            super::health::report(super::health::Area::Coverage, None);
            return None;
        }
        let since = *self.coverage.since.get_or_insert(now);
        if now < since + COVERAGE_GRACE {
            return Some(since + COVERAGE_GRACE);
        }
        super::health::report(
            super::health::Area::Coverage,
            Some(format!(
                "policy ndnproxy lacks MagicDNS lines: {}; hosts in those policies cannot resolve those names",
                gaps.join("; ")
            )),
        );
        None
    }

    fn applying(&self) -> Option<(&Registration, &OwnedRules)> {
        match (self.last.as_ref().map(|i| &i.request), &self.inventory) {
            (Some(Request::Apply(q)), Some(rules)) => Some((q, rules)),
            _ => None,
        }
    }

    fn close(&mut self) {
        if self.inventory.is_some()
            && let Some(intent) = self.last.take()
        {
            let mut commands = Commands {
                ndm: Ndmc(intent.path),
                cleanup_deadline: Some(Instant::now() + super::TIMEOUT),
            };
            if let Err(e) = commands.run(super::helper::DNS_CLEANUP) {
                tracing::warn!("ndm DNS cleanup: {e}; retained by the helper ledger");
            }
        }
    }
}

fn filter_text(components: &[String], proxy: &crate::kdns::env::DnsProxy) -> String {
    let slot = ermine_core::instance::slot();
    let capability = crate::kdns::env::capability(components, proxy);
    let engine = match &capability {
        Capability::Present(Engine::Public) => "public",
        Capability::Present(Engine::Foreign(e)) => e,
        Capability::Present(Engine::Off) | Capability::Absent => "off",
    };
    let theirs = proxy
        .profiles
        .iter()
        .filter(|(p, _)| crate::kdns::backend::profile_exit(slot, p).is_none())
        .count();
    format!("engine {engine}, profiles {theirs}/{PROFILE_LIMIT}")
}

pub(crate) fn write_block(out: &mut String) {
    use std::fmt::Write as _;
    let block = crate::lock(&BLOCK);
    let mut item = |key: &str, text: &str| {
        let _ = writeln!(out, "  {key:<10} {text}");
    };
    let reach = if block.filter.is_some() {
        "System and every profile"
    } else {
        "System"
    };
    let (served, lines) = block.lines;
    if block.applying {
        item("dns", &format!("lines {served}/{lines} served ({reach})"));
    }
    item("dns-filter", block.filter.as_deref().unwrap_or("none"));
    if let Some(coverage) = &block.coverage {
        item("coverage", coverage);
    }
    item("events", &crate::watch::sources());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdns::env::DnsProxy;
    use std::fmt::Write as _;

    const ENDPOINT: &str = "100.100.100.100:1053";
    const TAIL: &str = "ip name-server 100.100.100.100:1053 tail.ts.net";
    const STATIC: &str = "ip name-server 1.1.1.1 .";

    fn d(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn names(v: &[&str]) -> Vec<Name> {
        v.iter().filter_map(|n| Name::parse(n)).collect()
    }

    fn registration(domains: &[&str]) -> Registration {
        Registration::new(
            ListenerId::fresh().unwrap(),
            std::net::SocketAddrV4::new(OURS, 1053),
            d(domains),
        )
        .unwrap()
    }

    fn intent(request: Request) -> Intent {
        Intent {
            id: RequestId::fresh().unwrap(),
            path: "fake-ndm".into(),
            request,
        }
    }

    fn reconcile_fresh(
        r: &mut Fake,
        domains: &[String],
        verified: &[String],
        iface: Option<&str>,
    ) -> Result<(), String> {
        let have = read(r)?;
        reconcile(r, ENDPOINT, domains, verified, iface, &have).map(drop)
    }

    fn with_static() -> Fake {
        Fake {
            lines: d(&[STATIC]),
            ..Fake::default()
        }
    }

    fn set_main() {
        assert!(
            crate::MAIN
                .set(crate::Main {
                    path: "fake-ndm".into(),
                    iface: "OpkgTun0".into(),
                    mtu: 1280,
                    fresh: false,
                    record: "fake-record".into(),
                    marks: crate::marks::Marks::default(),
                    boot: String::new(),
                    off: std::sync::atomic::AtomicBool::new(false),
                })
                .is_ok()
        );
    }

    fn ours(config: &str) -> Vec<Line> {
        let mut ndm = Fake {
            lines: clean(config)
                .lines()
                .filter(|line| line.starts_with("ip name-server "))
                .map(str::to_owned)
                .collect(),
            ..Fake::default()
        };
        read(&mut ndm).unwrap()
    }

    #[allow(clippy::struct_excessive_bools)]
    #[derive(Default)]
    struct Fake {
        lines: Vec<String>,
        log: Vec<String>,
        reject: bool,
        fail: bool,
        fail_read: Option<usize>,
        reads: usize,
        ansi: bool,
        dns_pending: bool,
        proxy: Option<String>,
        no_conf: bool,
        tunnel_gone: bool,
        tunnel_err: bool,
        tunnel_down: bool,
        // Lines ndnproxy's conf lacks, and whether it lacks new ones too.
        lost: Vec<String>,
        stubborn: bool,
        fail_add: bool,
        // Runs, but its answer is lost.
        mute_remove: bool,
    }

    impl Fake {
        fn proxy_text(&self) -> String {
            self.proxy.clone().unwrap_or_else(|| {
                let mut out = "proxy-name: System\n".to_owned();
                for l in self.lines.iter().filter(|l| !self.lost.contains(l)) {
                    let mut words = l.split_whitespace().skip(2);
                    let addr = words.next().unwrap();
                    let domain = words.next().unwrap_or("\"\"");
                    if domain != "\"\"" || words.next().is_none() {
                        let domain = if domain == "\"\"" { "." } else { domain };
                        let _ = writeln!(out, "dns_server = {addr} {domain}");
                    }
                }
                out
            })
        }
    }
    impl Runner for Fake {
        fn proxy_conf(&mut self) -> Option<String> {
            (!self.no_conf).then(|| self.proxy_text())
        }
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            if self.tunnel_err {
                return Err("tunnel read failed".into());
            }
            Ok(self.tunnel_gone)
        }
        fn tunnel_down(&mut self) -> bool {
            self.tunnel_down
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            if self.fail {
                return Err("ndmc: timed out".into());
            }
            self.log.push(cmd.to_owned());
            if cmd == super::super::helper::DNS_CLEANUP {
                if self.dns_pending {
                    cleanup_rules(self)?;
                    self.dns_pending = false;
                }
                return Ok(String::new());
            }
            if cmd == "show rc ip name-server" {
                self.reads += 1;
                if self.fail_read == Some(self.reads) {
                    return Err("read failed".into());
                }
                let mut out = String::new();
                for l in &self.lines {
                    let (on, off) = if self.ansi {
                        ("\x1b[1m", "\x1b[0m\r")
                    } else {
                        ("", "")
                    };
                    let mut w = l.split(' ').skip(2);
                    let target = w.next().expect("fake line");
                    let (address, port) = target.split_once(':').unwrap_or((target, ""));
                    out.push_str("config, name = name-server: \n");
                    let _ = writeln!(out, "{on}address: {address}{off}");
                    if !port.is_empty() {
                        let _ = writeln!(out, "port: {port}");
                    }
                    if let Some(domain) = w.next() {
                        let _ = writeln!(out, "domain: {domain}");
                    }
                    if w.next() == Some("on") {
                        let _ = writeln!(out, "on: {}", w.next().expect("interface"));
                    }
                }
                return Ok(out);
            }
            if cmd.starts_with("show ") {
                return Ok(String::new());
            }
            if self.reject {
                return Err("Dns::Manager error[1]: invalid IP address: nope".into());
            }
            if cmd.ends_with(" .") {
                return Err("Dns::Manager error[1]: invalid domain name: .".into());
            }
            if let Some(l) = cmd.strip_prefix("no ") {
                let before = self.lines.len();
                self.lines.retain(|x| x != l);
                if before == self.lines.len() {
                    return Err("Dns::Manager error[1]: no such server".into());
                }
                self.lost.retain(|x| x != l);
                if self.mute_remove {
                    return Err("ndmc: timed out".into());
                }
            } else {
                if self.fail_add {
                    return Err("ndmc: timed out".into());
                }
                if self.stubborn {
                    self.lost.push(cmd.to_owned());
                }
                self.lines.push(cmd.to_owned());
            }
            Ok(String::new())
        }
    }

    #[test]
    fn shutdown_closes_admission_and_inflight_commands() {
        if crate::tests::child(
            "ERMINE_DNS_SHUTDOWN_TEST",
            "dns::tests::shutdown_closes_admission_and_inflight_commands",
        )
        .is_some()
        {
            return;
        }
        shutdown();
        assert!(submit("unused".into(), Request::Withdraw).is_err());
        assert!(!*crate::lock(&QUEUED));
        let mut commands = Commands {
            ndm: Ndmc("unused".into()),
            cleanup_deadline: None,
        };
        assert!(commands.run("show running-config").is_err());
    }

    #[test]
    fn ledger_slots_remove_lines_another_slot_wrote() {
        let slot0 = format!("ip name-server {OURS}:1053 tail.ts.net on OpkgTun0");
        let slot1 = "ip name-server 100.64.0.10:1054 tail.ts.net".to_owned();
        let user = "ip name-server 8.8.8.8".to_owned();
        let mut f = Fake {
            lines: vec![slot0, slot1.clone(), user.clone()],
            ..Fake::default()
        };
        cleanup_slots(&mut f, &[0]).unwrap();
        assert_eq!(f.lines, [slot1, user.clone()]);
        let text = "ndnproxy does not serve tail.ts.net".to_owned();
        crate::health::report(crate::health::Area::Unserved, Some(text));
        assert!(unserved());
        cleanup_slots(&mut f, &[1, 0]).unwrap();
        assert_eq!(f.lines, [user]);
        assert!(!unserved());
    }

    #[test]
    fn the_ndnproxy_conf_verifies_writes_without_ndm() {
        let conf = Conf::parse(include_str!("../fixtures/ndnproxymain-scoped.conf"));
        let t = Instant::now();
        let mut rules = OwnedRules {
            endpoint: ENDPOINT.into(),
            applied: d(&["example.ts.net", "corp.example"]),
            unseen: d(&["corp.example"]),
            verify_by: Some(t + VERIFY_WITHIN),
            ..OwnedRules::default()
        };
        assert_eq!(lacking(&conf, &rules, t), [] as [&str; 0]);
        assert_eq!(lacking(&conf, &rules, t + VERIFY_WITHIN), ["corp.example"]);
        rules.dormant = d(&["corp.example"]);
        assert_eq!(lacking(&conf, &rules, t + VERIFY_WITHIN), [] as [&str; 0]);
        seen(&conf, &mut rules, t);
        assert_eq!(rules.dormant, ["corp.example"]);
        assert!(
            status()
                .iter()
                .any(|s| s.contains("ndnproxy does not serve them: corp.example"))
        );
        let served = Conf::parse(
            "dns_server = 100.100.100.100:1053 example.ts.net\n\
             dns_server = 100.100.100.100:1053 corp.example\n\
             norebind_exclude corp.example\n",
        );
        seen(&served, &mut rules, t);
        assert!(rules.unseen.is_empty() && rules.dormant.is_empty());
        assert_eq!(rules.verify_by, None);
        assert!(
            status()
                .iter()
                .any(|s| s.contains("no rebind exclusion for example.ts.net"))
        );
        rules.unseen = d(&["example.ts.net"]);
        rules.verify_by = Some(t + VERIFY_WITHIN);
        seen(&Conf::parse(""), &mut rules, t);
        assert!(!status().iter().any(|s| s.contains("no rebind exclusion")));
    }

    fn applying_job(rules: OwnedRules, now: Instant) -> DnsJob {
        DnsJob {
            last: Some(intent(Request::Apply(registration(&["tail.ts.net"])))),
            inventory: Some(Box::new(rules)),
            again: now + NEVER,
            ..DnsJob::default()
        }
    }

    #[test]
    fn a_line_still_unseen_after_its_grace_wakes_the_job_once() {
        let conf = Conf::parse(include_str!("../fixtures/ndnproxymain-scoped.conf"));
        let t = Instant::now();
        let now = t + VERIFY_WITHIN;
        for (applied, dormant) in [
            (d(&["example.ts.net", "corp.example"]), d(&["corp.example"])),
            (d(&["example.ts.net"]), Vec::new()),
        ] {
            let mut rules = OwnedRules {
                endpoint: ENDPOINT.into(),
                applied,
                unseen: d(&["corp.example"]),
                dormant,
                verify_by: Some(now),
                ..OwnedRules::default()
            };
            assert_eq!(lacking(&conf, &rules, now), [] as [&str; 0]);
            seen(&conf, &mut rules, now);
            assert_eq!(rules.verify_by, None);
            let job = applying_job(rules, now);
            assert!(job.next_turn(now, true, None) > now);
        }
    }

    const CORP: &str = "ip name-server 100.100.100.100:1053 corp.example";
    const SECOND: Duration = Duration::from_secs(1);

    // Two served lines, one of them lost with a WAN, and an admin's lost line.
    fn lossy(now: Instant) -> (Fake, Registration, OwnedRules) {
        let mut f = with_static();
        let q = registration(&["tail.ts.net", "corp.example"]);
        let mut rules = OwnedRules::default();
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        let theirs = "ip name-server 9.9.9.9 admin.example".to_owned();
        f.lines.push(theirs.clone());
        f.lost = vec![TAIL.into(), theirs];
        f.log.clear();
        (f, q, rules)
    }

    fn unserved() -> bool {
        let mut lines = Vec::new();
        ermine_core::health::lines(&mut lines);
        lines
            .iter()
            .any(|w| w.contains("ndnproxy does not serve tail.ts.net"))
    }

    // Like the job: a pass when the conf or the time asks for one. Returns the seconds of the
    // writes to ndm.
    fn follow(f: &mut Fake, job: &mut DnsJob, from: Instant, secs: u64) -> Vec<u64> {
        let mut writes = Vec::new();
        for s in 0..secs {
            let now = from + SECOND * u32::try_from(s).unwrap();
            let conf = Conf::parse(&f.proxy_text());
            if !job.ndm_due(Some(&conf), 0, now) {
                continue;
            }
            let q = job.applying().unwrap().0.clone();
            let before = f.log.len();
            let rules = job.inventory.as_mut().unwrap();
            if apply(f, &q, rules, None, now).is_err() {
                rules.have = None;
                job.again = now + job.backoff.failed(now);
            } else {
                job.backoff.succeeded();
                job.again = now + NEVER;
            }
            if f.log[before..].iter().any(|c| !c.starts_with("show ")) {
                writes.push(s);
            }
        }
        writes
    }

    fn lossy_job(rules: OwnedRules, q: Registration, now: Instant) -> DnsJob {
        DnsJob {
            last: Some(intent(Request::Apply(q))),
            ..applying_job(rules, now)
        }
    }

    #[test]
    fn a_line_ndnproxy_lost_is_removed_and_added_once() {
        let t = Instant::now();
        let (mut f, q, rules) = lossy(t);
        let mut job = lossy_job(rules, q, t);
        assert_eq!(follow(&mut f, &mut job, t, 9), [] as [u64; 0]);
        assert_eq!(f.log, ["show rc ip name-server"]);
        let at = job.inventory.as_ref().unwrap().repair.at;
        assert_eq!(at, Some(t + REPAIR_FIRST));
        assert_eq!(job.next_turn(t + 9 * SECOND, true, None), t + REPAIR_FIRST);
        f.log.clear();
        let from = t + 9 * SECOND;
        assert_eq!(follow(&mut f, &mut job, from, 7200), [1]);
        assert_eq!(
            f.log,
            ["show rc ip name-server", &format!("no {TAIL}"), TAIL]
        );
        assert_eq!(f.lost, ["ip name-server 9.9.9.9 admin.example"]);
        let end = from + 7200 * SECOND;
        let rules = job.inventory.as_ref().unwrap();
        assert!(rules.dormant.is_empty() && rules.removed.is_empty() && !unserved());
        assert!(job.next_turn(end, true, None) > end + 3600 * SECOND);
        // Lost again much later: repaired as fast as the first time.
        f.lost.push(TAIL.into());
        assert_eq!(follow(&mut f, &mut job, end, 9), [] as [u64; 0]);
        assert!(!unserved());
        assert_eq!(follow(&mut f, &mut job, end + 9 * SECOND, 51), [1]);
        // Lost again at once: repaired later.
        f.lost.push(TAIL.into());
        assert_eq!(follow(&mut f, &mut job, end + 60 * SECOND, 60), [20]);
    }

    #[test]
    fn a_conf_that_never_takes_the_lines_gets_few_repairs_and_shows_in_the_health() {
        let t = Instant::now();
        let (mut f, q, rules) = lossy(t);
        f.stubborn = true;
        let mut job = lossy_job(rules, q, t);
        assert_eq!(follow(&mut f, &mut job, t, 14), [10]);
        assert!(!unserved());
        let from = t + 14 * SECOND;
        let day: Vec<u64> = follow(&mut f, &mut job, from, 86400)
            .into_iter()
            .map(|s| s + 14)
            .collect();
        assert_eq!(day[..8], [40, 80, 160, 320, 640, 1280, 2560, 5120]);
        assert_eq!(day.len(), 30, "{day:?}");
        assert!(day.windows(2).all(|w| w[1] - w[0] <= 3600));
        assert!(unserved());
        // The WAN is back: no wait for the end of the hour, and no health text once it helped.
        let now = from + 86400 * SECOND;
        f.stubborn = false;
        assert!(!job.take(None, crate::events::WAN, now));
        assert_eq!(follow(&mut f, &mut job, now, 60), [10]);
        assert!(!unserved() && !f.lost.iter().any(|l| l == TAIL));
    }

    #[test]
    fn a_due_repair_waits_while_ndm_fails() {
        let t = Instant::now();
        let (mut f, q, mut rules) = lossy(t);
        apply(&mut f, &q, &mut rules, None, t).unwrap();
        let now = t + REPAIR_FIRST;
        let mut job = lossy_job(rules, q, t);
        let conf = Conf::parse(&f.proxy_text());
        assert!(job.repair_due(now));
        let again = now + job.backoff.failed(now);
        assert!(!job.ndm_due(Some(&conf), 0, now) && job.next_turn(now, true, None) > now);
        assert!(job.ndm_due(Some(&conf), 0, again));
    }

    #[test]
    fn a_planned_repair_ends_with_the_tunnel_or_the_domain() {
        let t = Instant::now();
        for gone in [false, true] {
            let (mut f, mut q, mut rules) = lossy(t);
            apply(&mut f, &q, &mut rules, None, t).unwrap();
            assert_eq!(rules.repair.at, Some(t + REPAIR_FIRST));
            f.log.clear();
            let mut want = vec![];
            if gone {
                q = registration(&["corp.example"]);
                want.push(format!("no {TAIL}"));
            }
            f.tunnel_down = !gone;
            let now = t + REPAIR_FIRST;
            apply(&mut f, &q, &mut rules, None, now).unwrap();
            f.log.retain(|c| !c.starts_with("show "));
            assert_eq!((&f.log, rules.repair.at), (&want, None));
            assert_eq!(rules.dormant.is_empty(), gone);
        }
    }

    #[test]
    fn a_line_lost_before_the_start_is_repaired() {
        let t = Instant::now();
        let (mut f, q, _) = lossy(t);
        let mut rules = OwnedRules::default();
        apply(&mut f, &q, &mut rules, None, t).unwrap();
        assert_eq!(f.log, ["show rc ip name-server"]);
        let mut job = lossy_job(rules, q, t);
        assert!(job.next_turn(t, true, None) <= t + VERIFY_WITHIN);
        let writes = follow(&mut f, &mut job, t, 7200);
        assert_eq!(writes.len(), 1);
        assert!(writes[0] <= 30, "{writes:?}");
        assert_eq!(f.lost, ["ip name-server 9.9.9.9 admin.example"]);
    }

    #[test]
    fn wan_events_alone_do_not_make_repairs_frequent() {
        let t = Instant::now();
        let (mut f, q, rules) = lossy(t);
        f.stubborn = true;
        let mut job = lossy_job(rules, q, t);
        let mut writes = 0;
        for s in 0..600 {
            let now = t + s * SECOND;
            job.take(None, crate::events::WAN, now);
            writes += follow(&mut f, &mut job, now, 1).len();
        }
        assert_eq!(writes, 20);
    }

    #[test]
    fn a_line_the_admin_removed_while_ndnproxy_lacked_it_stays_removed() {
        let t = Instant::now();
        let (mut f, q, rules) = lossy(t);
        let mut job = lossy_job(rules, q, t);
        assert_eq!(follow(&mut f, &mut job, t, 5), [] as [u64; 0]);
        // No event: the conf did not have it.
        f.lines.retain(|l| l != TAIL);
        assert_eq!(
            follow(&mut f, &mut job, t + 5 * SECOND, 7200),
            [] as [u64; 0]
        );
        let rules = job.inventory.as_ref().unwrap();
        assert_eq!(rules.removed, ["tail.ts.net"]);
        assert!(rules.dormant.is_empty() && rules.repair.at.is_none());
        assert!(!f.lines.iter().any(|l| l == TAIL));
        assert!(f.lines.iter().any(|l| l == CORP));
    }

    #[test]
    fn a_line_the_admin_removes_during_a_repair_stays_removed() {
        let t = Instant::now();
        let (mut f, q, mut rules) = lossy(t);
        apply(&mut f, &q, &mut rules, None, t).unwrap();
        let mut have = rules.have.take().unwrap();
        let conf = Conf::parse(&f.proxy_text());
        f.lines.retain(|l| l != TAIL);
        assert!(take_out_lost(&mut f, &mut rules, &conf, &mut have).is_err());
        apply(&mut f, &q, &mut rules, None, t).unwrap();
        assert_eq!(rules.removed, ["tail.ts.net"]);
        assert!(!f.lines.iter().any(|l| l == TAIL));
    }

    #[test]
    fn a_repair_cut_short_is_no_removal_by_the_admin() {
        let dir = ermine_core::testing::TempDir::new("dns-repair-cut").unwrap();
        let file = dir.join("state.json");
        let state = Some(file.as_path());
        for (fail_add, mute_remove, restart) in [
            (true, false, true),
            (true, false, false),
            (false, true, true),
            (false, true, false),
        ] {
            let t = Instant::now();
            let (mut f, q, mut rules) = lossy(t);
            apply(&mut f, &q, &mut rules, state, t).unwrap();
            assert_eq!(rules.dormant, ["tail.ts.net"]);
            (f.fail_add, f.mute_remove) = (fail_add, mute_remove);
            let now = t + REPAIR_FIRST;
            assert!(apply(&mut f, &q, &mut rules, state, now).is_err());
            assert!(!f.lines.iter().any(|l| l == TAIL));
            (f.fail_add, f.mute_remove) = (false, false);
            if restart {
                rules = OwnedRules::default();
            }
            rules.have = None;
            apply(&mut f, &q, &mut rules, state, now).unwrap();
            assert_eq!(rules.removed, [] as [String; 0]);
            assert!(!ermine_core::state::sibling(&file, REMOVED_SUFFIX).exists());
            assert!(f.lines.iter().any(|l| l == TAIL) && !f.lost.iter().any(|l| l == TAIL));
        }
    }

    #[test]
    fn lines_ndnproxy_rightly_lacks_are_not_repaired() {
        let t = Instant::now();
        let full: String = (0..NDM_SERVERS).fold(String::new(), |mut out, n| {
            let _ = writeln!(out, "dns_server = 192.0.2.{n} .");
            out
        });
        for proxy in [None, Some(full)] {
            let (mut f, q, mut rules) = lossy(t);
            f.stubborn = true;
            f.tunnel_down = proxy.is_none();
            f.proxy = proxy;
            for s in [0, 10, 100, 1000, 10000] {
                apply(&mut f, &q, &mut rules, None, t + s * SECOND).unwrap();
                assert_eq!(rules.repair.at, None);
            }
            assert_eq!(f.log, ["show rc ip name-server"]);
            assert!(rules.dormant.iter().any(|d| d == "tail.ts.net") && !unserved());
            // The admin has the interface up again, and ndm still lacks the line.
            (f.tunnel_down, f.proxy) = (false, None);
            let mut job = lossy_job(rules, q, t);
            assert_eq!(follow(&mut f, &mut job, t + 10000 * SECOND, 15), [10]);
        }
    }

    #[test]
    fn a_tunnel_that_is_back_gets_its_lines_again() {
        let now = Instant::now();
        let mut f = with_static();
        let q = registration(&["tail.ts.net"]);
        let mut rules = OwnedRules::default();
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        // ndm lost its config: no lines, no tunnel for a moment.
        f.lines.clear();
        f.tunnel_gone = true;
        rules.forget_written();
        rules.missing = true;
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        assert!(rules.missing && f.lines.is_empty());
        f.tunnel_gone = false;
        let mut job = applying_job(rules, now);
        assert!(job.ndm_due(Some(&Conf::parse("")), crate::events::WAKE, now));
    }

    #[test]
    fn failing_ndm_paces_the_conf_demand_by_its_backoff() {
        let t = Instant::now();
        let rules = OwnedRules {
            endpoint: ENDPOINT.into(),
            applied: d(&["tail.ts.net"]),
            ..OwnedRules::default()
        };
        let mut job = applying_job(rules, t);
        let conf = Conf::parse("");
        job.again = t + job.backoff.failed(t);
        let first = job.again - t;
        let now = t + Duration::from_secs(1);
        assert!(!job.ndm_due(Some(&conf), 0, now));
        assert_eq!(job.next_turn(now, true, None), job.again);
        let at = job.again;
        assert!(job.ndm_due(Some(&conf), 0, at));
        job.again = at + job.backoff.failed(at);
        assert!(job.again - at > first);
        assert!(!job.ndm_due(Some(&conf), 0, at + first));
        assert_eq!(job.next_turn(at + first, true, None), job.again);
    }

    #[test]
    fn steady_state_reads_nothing_from_ndm() {
        if crate::tests::child(
            "ERMINE_DNS_STEADY_CHILD",
            "dns::tests::steady_state_reads_nothing_from_ndm",
        )
        .is_some()
        {
            return;
        }
        let mut f = with_static();
        let mut rules = OwnedRules::default();
        let now = Instant::now();
        apply(
            &mut f,
            &registration(&["tail.ts.net"]),
            &mut rules,
            None,
            now,
        )
        .unwrap();
        f.log.clear();
        apply(
            &mut f,
            &registration(&["tail.ts.net"]),
            &mut rules,
            None,
            now,
        )
        .unwrap();
        assert_eq!(f.log, [] as [String; 0]);
        let more = registration(&["tail.ts.net", "corp.example"]);
        apply(&mut f, &more, &mut rules, None, now).unwrap();
        let added = format!("ip name-server {ENDPOINT} corp.example");
        assert_eq!(f.log, [added.as_str()]);
        f.lines.retain(|l| *l != added);
        f.log.clear();
        apply(&mut f, &more, &mut rules, None, now).unwrap();
        apply(&mut f, &more, &mut rules, None, now).unwrap();
        assert_eq!(f.log, ["show rc ip name-server"]);
        assert_eq!(rules.removed, ["corp.example"]);
    }

    #[test]
    fn narrow_records_validate_ownership_domains_and_bindings_directly() {
        let record = |address, port, extra| {
            format!("config, name = name-server:\n address: {address}\n port: {port}\n{extra}")
        };
        let rc = [
            record(
                "100.100.100.100",
                "1053",
                " domain: tail.ts.net\n on: OpkgTun0\n",
            ),
            record(
                "100.100.100.100",
                "1053",
                " domain:\n interface: OpkgTun9\n",
            ),
            record("100.100.100.100", "1054", " domain: .\n"),
            record("100.100.100.100", "1055", " domain: \"\"\n"),
            record("100.100.100.100", "1056", ""),
            record("127.0.0.1", "1053", " domain: tail.ts.net\n"),
            record("100.100.100.100", "bad", " domain: tail.ts.net\n"),
            record("100.100.100.100", "1053", " domain: a;b\n"),
            record(
                "100.100.100.100",
                "1053",
                " domain: tail.ts.net\n on: bad;iface\n",
            ),
        ]
        .concat();
        assert_eq!(
            read(&mut crate::Script(|command| {
                assert_eq!(command, "show rc ip name-server");
                Ok(rc.clone())
            }))
            .unwrap(),
            [(
                format!("{OURS}:1053"),
                "tail.ts.net".to_owned(),
                Some("OpkgTun0".to_owned())
            )]
        );
    }

    #[test]
    fn helper_ledger_recovers_dns_lines() {
        if crate::tests::child(
            "ERMINE_DNS_DEFAULT_LEDGER_CHILD",
            "dns::tests::helper_ledger_recovers_dns_lines",
        )
        .is_some()
        {
            return;
        }
        let dir = ermine_core::testing::TempDir::new("dns-default-ledger").unwrap();
        ermine_net::cleanup::open(&dir.join("ledger"), "opkgtun0").unwrap();
        ermine_net::cleanup::dns().unwrap();
        let mut f = Fake {
            lines: d(&[
                "ip name-server 100.100.100.100:1053 tail.ts.net",
                "ip name-server 100.100.100.100:1053 tail.ts.net on OpkgTun0",
                "ip name-server 8.8.8.8",
            ]),
            ..Fake::default()
        };
        ermine_net::cleanup::dns_removed(|| cleanup_rules(&mut f).map_err(std::io::Error::other))
            .unwrap();
        assert!(!ermine_net::cleanup::has_dns());
        assert_eq!(f.lines, d(&["ip name-server 8.8.8.8"]));
    }

    #[test]
    fn web_ui_removals_persist_reload_and_expire_without_confusing_cleanup() {
        if crate::tests::child(
            "ERMINE_BOUND_DNS_CHILD",
            "dns::tests::web_ui_removals_persist_reload_and_expire_without_confusing_cleanup",
        )
        .is_some()
        {
            return;
        }
        set_main();
        let dir = ermine_core::testing::TempDir::new("dns-removed").unwrap();
        let file = dir.join("state.json");
        let state = Some(file.as_path());
        let mut f = with_static();
        let mut rules = OwnedRules::default();
        let q = registration(&["tail.ts.net"]);
        let now = Instant::now();
        f.lines.push(TAIL.into());
        apply(&mut f, &q, &mut rules, state, now).unwrap();
        let bound = format!("{TAIL} on OpkgTun0");
        assert_eq!(f.lines, [STATIC, &bound]);
        f.lines.truncate(1);
        apply(&mut f, &q, &mut rules, state, now).unwrap();
        assert_eq!(rules.removed, ["tail.ts.net"]);
        cleanup_rules(&mut f).unwrap();
        let mut restarted = OwnedRules::default();
        f.lines.push(TAIL.into());
        apply(&mut f, &q, &mut restarted, state, now).unwrap();
        assert_eq!(restarted.removed, ["tail.ts.net"]);
        assert_eq!(f.lines, [STATIC]);
        let other = registration(&["new.ts.net"]);
        apply(&mut f, &other, &mut restarted, state, now).unwrap();
        assert_eq!(restarted.removed, [] as [String; 0]);
        assert_eq!(load_removed(state).unwrap(), [] as [String; 0]);
        cleanup_rules(&mut f).unwrap();
        let mut restarted = OwnedRules::default();
        apply(&mut f, &q, &mut restarted, state, now).unwrap();
        assert_eq!(restarted.removed, [] as [String; 0]);
        assert_eq!(f.lines, [STATIC, &bound]);
    }

    #[test]
    fn lines_gone_with_the_tunnel_are_a_reset_not_a_removal() {
        let now = Instant::now();
        let mut f = with_static();
        let mut rules = OwnedRules::default();
        let q = registration(&["tail.ts.net"]);
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        f.lines.truncate(1);
        f.tunnel_gone = true;
        for _ in 0..2 {
            apply(&mut f, &q, &mut rules, None, now).unwrap();
            assert_eq!(rules.removed, [] as [String; 0]);
            assert_eq!(f.lines, [STATIC]);
        }
        f.tunnel_gone = false;
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        assert_eq!(f.lines, [STATIC, TAIL]);
        assert_eq!(rules.removed, [] as [String; 0]);
    }

    #[test]
    fn the_dns_commands_pass_the_tunnel_read_on() {
        use std::os::unix::fs::PermissionsExt as _;
        if crate::tests::child(
            "ERMINE_TUNNEL_CHILD",
            "dns::tests::the_dns_commands_pass_the_tunnel_read_on",
        )
        .is_some()
        {
            return;
        }
        set_main();
        let dir = ermine_core::testing::TempDir::new("tunnel").unwrap();
        let script = dir.join("ndmc");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut commands = Commands {
            ndm: Ndmc(script),
            cleanup_deadline: None,
        };
        assert_eq!(commands.tunnel_gone(), Ok(true));
        assert!(crate::look_asked());
    }

    #[test]
    fn lines_lost_with_a_tunnel_the_main_job_already_made_again_are_a_reset() {
        let now = Instant::now();
        let mut f = with_static();
        let mut rules = OwnedRules::default();
        let q = registration(&["tail.ts.net"]);
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        f.lines.truncate(1);
        crate::note_reset();
        f.tunnel_gone = false;
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        assert_eq!(rules.removed, [] as [String; 0]);
        assert_eq!(f.lines, [STATIC, TAIL]);
    }

    #[test]
    fn a_cached_turn_does_not_consume_the_loss_of_the_tunnel() {
        let now = Instant::now();
        let mut f = with_static();
        let mut rules = OwnedRules::default();
        let q = registration(&["tail.ts.net"]);
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        let cached = rules.have.clone().unwrap();
        crate::note_reset();
        track_removed(&mut f, &cached, &q, &mut rules, None, false).unwrap();
        f.lines.truncate(1);
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        assert_eq!(rules.removed, [] as [String; 0]);
    }

    #[test]
    fn an_unread_tunnel_records_nothing_and_retries() {
        let now = Instant::now();
        let mut f = with_static();
        let mut rules = OwnedRules::default();
        let q = registration(&["tail.ts.net"]);
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        f.lines.truncate(1);
        f.tunnel_err = true;
        assert!(apply(&mut f, &q, &mut rules, None, now).is_err());
        assert_eq!(rules.removed, [] as [String; 0]);
        f.tunnel_err = false;
        f.tunnel_gone = true;
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        assert_eq!(rules.removed, [] as [String; 0]);
    }

    #[test]
    fn lines_removed_while_the_tunnel_stays_are_the_admins() {
        let dir = ermine_core::testing::TempDir::new("dns-save-error").unwrap();
        let file = dir.join("state.json");
        let state = Some(file.as_path());
        let now = Instant::now();
        let mut f = with_static();
        let mut rules = OwnedRules::default();
        let q = registration(&["tail.ts.net"]);
        apply(&mut f, &q, &mut rules, state, now).unwrap();
        f.lines.truncate(1);
        let sidecar = ermine_core::state::sibling(&file, REMOVED_SUFFIX);
        std::fs::create_dir(&sidecar).unwrap();
        assert!(apply(&mut f, &q, &mut rules, state, now).is_err());
        assert_eq!(f.lines, [STATIC]);
        std::fs::remove_dir(sidecar).unwrap();
        apply(&mut f, &q, &mut rules, state, now).unwrap();
        assert_eq!(rules.removed, ["tail.ts.net"]);
        assert_eq!(load_removed(state).unwrap(), ["tail.ts.net"]);
        assert_eq!(f.lines, [STATIC]);
    }

    #[test]
    fn removals_follow_the_tailnets_offers() {
        let dir = ermine_core::testing::TempDir::new("dns-offers").unwrap();
        let file = dir.join("state.json");
        let state = Some(file.as_path());
        save_removed(state, &d(&["gone.ts.net", "tail.ts.net"])).unwrap();
        let mut rules = OwnedRules::default();
        let q = registration(&["tail.ts.net"]);
        apply(&mut Fake::default(), &q, &mut rules, state, Instant::now()).unwrap();
        assert_eq!(rules.removed, ["tail.ts.net"]);
        assert_eq!(load_removed(state).unwrap(), ["tail.ts.net"]);
        expire_removed(state, &[]).unwrap();
        assert_eq!(load_removed(state).unwrap(), [] as [String; 0]);
    }

    #[test]
    fn a_removal_during_the_pass_is_not_added_back_and_is_recorded_next() {
        let mut f = with_static();
        let q = registration(&["tail.ts.net"]);
        let mut rules = OwnedRules::default();
        let now = Instant::now();
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        f.lines.truncate(1);
        reconcile_fresh(&mut f, q.domains(), q.domains(), None).unwrap();
        assert_eq!(f.lines, [STATIC]);
        apply(&mut f, &q, &mut rules, None, now).unwrap();
        assert_eq!(rules.removed, ["tail.ts.net"]);
        assert_eq!(f.lines, [STATIC]);
    }

    #[test]
    fn dns_override_says_what_to_forward() {
        let q = registration(&["tail.ts.net", "64.100.in-addr.arpa"]);
        let on = Conf::parse("has_vpn_clients = off\nrpc_only = on\n");
        let off = Conf::parse("dns_tcp_port = 53\ndns_udp_port = 53\n");
        let text = overridden(&on, &Request::Apply(q.clone())).unwrap();
        assert!(
            text.ends_with("forward tail.ts.net to 100.100.100.100:1053"),
            "{text}"
        );
        assert_eq!(overridden(&off, &Request::Apply(q.clone())), None);
        assert_eq!(overridden(&on, &Request::Withdraw), None);
        note(Note::Overridden, Some(text.clone()));
        assert_eq!(lan_state(), Some(text));
        note(Note::Overridden, None);
        assert_eq!(lan_state(), None);
    }

    #[test]
    fn adds_removes_and_leaves_foreign_lines() {
        let mut f = Fake {
            lines: d(&[
                "ip name-server 8.8.8.8",
                "ip name-server 100.100.100.100:1053 old.ts.net",
                "ip name-server 100.100.100.100:5353 moved.example",
                "ip name-server 100.100.100.100:1053 keep.example",
                "ip name-server 100.100.100.100 plain.example",
            ]),
            ..Fake::default()
        };
        let want = d(&["keep.example", "new.ts.net", "bad;rm -rf.example"]);
        assert_eq!(reconcile_fresh(&mut f, &want, &[], None), Ok(()));
        let mut l = f.lines.clone();
        l.sort();
        assert_eq!(
            l,
            d(&[
                "ip name-server 100.100.100.100 plain.example",
                "ip name-server 100.100.100.100:1053 keep.example",
                "ip name-server 100.100.100.100:1053 new.ts.net",
                "ip name-server 8.8.8.8",
            ])
        );
        assert!(f.log.iter().all(|c| !c.contains(';')), "{:?}", f.log);
        assert!(!f.log.iter().any(|c| c.contains("save")));
        f.log.clear();
        assert_eq!(reconcile_fresh(&mut f, &want, &[], None), Ok(()));
        assert_eq!(f.log, ["show rc ip name-server"]);
        assert_eq!(reconcile_fresh(&mut f, &[], &[], None), Ok(()));
        f.lines.sort();
        assert_eq!(
            f.lines,
            d(&[
                "ip name-server 100.100.100.100 plain.example",
                "ip name-server 8.8.8.8"
            ])
        );
    }

    #[test]
    fn survives_ansi_and_reports_failures() {
        let mut f = Fake {
            ansi: true,
            lines: d(&["ip name-server 100.100.100.100:1053 gone.ts.net"]),
            ..Fake::default()
        };
        assert_eq!(
            reconcile_fresh(&mut f, &d(&["a.ts.net"]), &[], None),
            Ok(())
        );
        assert_eq!(
            f.lines,
            d(&["ip name-server 100.100.100.100:1053 a.ts.net"])
        );
        let mut f = Fake {
            reject: true,
            ..Fake::default()
        };
        let e = reconcile_fresh(&mut f, &d(&["a.ts.net"]), &[], None).expect_err("rejected");
        assert!(e.contains("invalid IP address"), "{e}");
        let mut f = Fake {
            fail: true,
            ..Fake::default()
        };
        assert_eq!(
            reconcile_fresh(&mut f, &d(&["a.ts.net"]), &[], None),
            Err("ndmc: timed out".into())
        );
    }

    #[test]
    fn binding_migration_adds_before_removing_and_keeps_old_lines_on_failure() {
        let want = d(&["tail.ts.net", "corp.example"]);
        for iface in [Some("OpkgTun0"), None] {
            let mut f = Fake {
                lines: vec![
                    format!("{TAIL} on OpkgTun9"),
                    format!("ip name-server {ENDPOINT} corp.example on OpkgTun9"),
                ],
                ..Fake::default()
            };
            let old = f.lines.clone();
            f.reject = true;
            assert!(reconcile_fresh(&mut f, &want, &want, iface).is_err());
            assert_eq!(f.lines, old);
            assert!(!f.log.iter().any(|l| l.starts_with("no ")));
            f.reject = false;
            f.log.clear();
            reconcile_fresh(&mut f, &want, &want, iface).unwrap();
            let add = f
                .log
                .iter()
                .rposition(|l| l.starts_with("ip name-server "))
                .unwrap();
            let remove = f
                .log
                .iter()
                .position(|l| l.starts_with("no ip name-server "))
                .unwrap();
            assert!(add < remove);
            assert_eq!(f.lines.len(), 2);
            assert!(
                f.lines
                    .iter()
                    .all(|l| l.contains(" on ") == iface.is_some())
            );
            reconcile_fresh(&mut f, &[], &[], iface).unwrap();
            assert_eq!(f.lines, Vec::<String>::new());
        }
    }

    #[test]
    fn default_upstreams_keep_ports_and_exclude_local_dns_and_ours() {
        let text = [
            "192.0.2.53 .",
            "127.0.0.1:40500 . # https://dns.quad9.net/dns-query@dnsm",
            "127.0.0.1:40500 .",
            "127.0.0.1:53 .",
            "[::1]:53 .",
            "192.168.1.1 .",
            "100.100.100.100:1053 .",
            "[::ffff:100.100.100.100]:1053 .",
            "[fd7a:115c:a1e0::53]:1053 .",
            "192.0.2.54 corp.example",
            "fe80::1 .",
            "fe80::1%11 .",
            "192.0.2.54:bad .",
            "192.0.2.54:0 .",
        ]
        .map(|l| format!("dns_server = {l}\n"))
        .concat();
        let conf = Conf::parse(&text);
        let local = ["192.168.1.1".parse().unwrap()];
        let want = vec![
            Upstream::Udp("192.0.2.53:53".parse().unwrap()),
            Upstream::Udp("127.0.0.1:40500".parse().unwrap()),
        ];
        assert_eq!(upstreams(&conf, Some(&local)), want);
        // Unknown local addresses: only non-53 proxies are safe.
        assert_eq!(upstreams(&conf, None), want[1..]);
        let plain = Conf::parse(include_str!("../fixtures/ndnproxymain-plain.conf"));
        assert_eq!(
            upstreams(&plain, Some(&local)),
            [Upstream::Udp("198.51.100.1:53".parse().unwrap())]
        );
        // ndm's 64-address list: 32 lines fit beside two ISP servers, fewer in a crowded list.
        assert_eq!(plain.foreign(owned), 2);
        assert_eq!(budget(plain.foreign(owned)), MAX_DOMAINS);
        assert_eq!(budget(40), 22);
        assert_eq!(budget(70), 0);
    }

    #[test]
    fn each_slot_owns_only_its_lines() {
        assert!(owned_by(0, "100.100.100.100:53"));
        assert!(owned_by(0, "100.100.100.100:0"));
        assert!(!owned_by(0, "100.64.0.7:1054"));
        assert!(owned_by(1, "100.64.0.7:1054"));
        assert!(!owned_by(1, "100.100.100.100:53"));
        assert!(!owned_by(1, "100.64.0.7:1055"));
        assert!(!owned_by(1, "192.168.1.1:1054"));
        assert!(owned_by(2, "100.127.1.2:1055"));
    }

    #[test]
    fn cleans_escapes() {
        assert_eq!(clean("\x1b[1;32mok\x1b[0m\r\n\x1b]x"), "ok\nx");
        assert_eq!(
            ours("\x1b[1mip name-server 100.100.100.100:1053 a.b\x1b[m\n"),
            [("100.100.100.100:1053".to_owned(), "a.b".to_owned(), None)]
        );
        assert_eq!(
            ours("ip name-server 100.100.100.100:x a.b\nname-server 1.1.1.1").len(),
            0
        );
        for iface in [None, Some("OpkgTun0")] {
            let binding = iface.map_or(String::new(), |i| format!(" on {i}"));
            assert_eq!(
                ours(&format!("ip name-server {OURS}:1053 a.b{binding}")),
                [(
                    format!("{OURS}:1053"),
                    "a.b".into(),
                    iface.map(str::to_owned)
                )]
            );
        }
    }

    #[test]
    fn domains_are_plain_hostnames() {
        for ok in ["tail.ts.net", "a-b.example", "x1.y2"] {
            assert!(valid_domain(ok), "{ok}");
        }
        let long = format!("{}.example", "a".repeat(64));
        for bad in [
            "", ".", "a..b", "-a.b", "a-.b", "a_b.c", "a b.c", "a;b.c", "a\nb.c", "$(x).c",
            "a`b`.c", "a\"b.c", "a/b.c", "\u{e9}.c", &long,
        ] {
            assert!(!valid_domain(bad), "{bad:?}");
        }
    }

    #[test]
    fn registers_forward_domains_only() {
        let route = |d: &str| ermine_dns::config::Route {
            suffix: Name::parse(d).expect("name"),
            upstreams: Vec::new(),
            exit: Vec::new(),
        };
        let mut cfg = DnsConfig {
            routes: vec![
                route("64.100.in-addr.arpa"),
                route("0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"),
                route("corp.example"),
                route("TAIL.ts.net"),
            ],
            ..DnsConfig::default()
        };
        let apex = Name::parse("tail.ts.net");
        assert_eq!(
            domains(&cfg, apex.as_ref(), &[]),
            d(&["tail.ts.net", "corp.example"])
        );
        let reverse = names(&["0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa", "65.100.in-addr.arpa"]);
        assert_eq!(
            pick(&cfg, apex.as_ref(), &reverse, MAX_DOMAINS, false),
            d(&[
                "tail.ts.net",
                "corp.example",
                "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",
                "65.100.in-addr.arpa"
            ])
        );
        cfg.routes
            .extend((0..MAX_DOMAINS).map(|n| route(&format!("split{n}.example"))));
        let got = pick(&cfg, apex.as_ref(), &reverse, MAX_DOMAINS, true);
        assert_eq!(got.len(), MAX_DOMAINS);
        assert_eq!(
            &got[..3],
            d(&["tail.ts.net", "corp.example", "split0.example"])
        );
    }

    #[test]
    fn reverse_zones_per_16_below_the_cap_one_zone_above() {
        let cfg = DnsConfig::default();
        let apex = Name::parse("tail.ts.net");
        let zones: Vec<String> = (64..128).map(|n| format!("{n}.100.in-addr.arpa")).collect();
        let few = names(&["66.100.in-addr.arpa", "64.100.in-addr.arpa"]);
        assert_eq!(
            pick(&cfg, apex.as_ref(), &few, 4, true),
            d(&["tail.ts.net", "66.100.in-addr.arpa", "64.100.in-addr.arpa"])
        );
        let many = names(&zones.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(
            pick(&cfg, apex.as_ref(), &many, 32, true),
            d(&["tail.ts.net", "100.in-addr.arpa"])
        );
        let truncated = pick(&cfg, apex.as_ref(), &many, 4, false);
        assert_eq!(
            truncated,
            d(&[
                "tail.ts.net",
                "64.100.in-addr.arpa",
                "65.100.in-addr.arpa",
                "66.100.in-addr.arpa"
            ])
        );
        assert_eq!(
            pick(&cfg, apex.as_ref(), &few, budget(62), true),
            [] as [String; 0]
        );
        assert_eq!(
            pick(&cfg, apex.as_ref(), &few, budget(60), true),
            d(&["tail.ts.net", "100.in-addr.arpa"])
        );
    }

    #[test]
    fn status_block_names_lines_filter_coverage_and_sources() {
        let proxy = DnsProxy {
            engine: Some("public".into()),
            profiles: vec![("Kids".into(), Vec::new()), ("ermine3".into(), Vec::new())],
            ..DnsProxy::default()
        };
        let filter = filter_text(&["dns-filter".into()], &proxy);
        *crate::lock(&BLOCK) = Block {
            filter: Some(filter),
            applying: true,
            lines: (3, 4),
            coverage: Some("lacking: kids (tail.ts.net)".into()),
        };
        let mut out = String::new();
        write_block(&mut out);
        assert_eq!(
            out,
            "  dns        lines 3/4 served (System and every profile)\n\
             \x20 dns-filter engine public, profiles 1/8\n\
             \x20 coverage   lacking: kids (tail.ts.net)\n\
             \x20 events     not started\n"
        );
    }

    #[test]
    fn coverage_reads_policy_instances_from_files() {
        let dir = ermine_core::testing::TempDir::new("coverage").unwrap();
        let ours = ENDPOINT;
        let want = d(&["example.ts.net"]);
        std::fs::write(
            conf::policy_path(&dir, "p0pol"),
            include_str!("../fixtures/ndnproxy-policy.conf"),
        )
        .unwrap();
        std::fs::write(
            conf::policy_path(&dir, "kids"),
            "dns_server = 198.51.100.1 .\n",
        )
        .unwrap();
        std::fs::write(
            conf::policy_path(&dir, "isp"),
            "dns_server = 198.51.100.1 .\n",
        )
        .unwrap();
        std::fs::write(
            conf::policy_path(&dir, "gone"),
            "dns_server = 198.51.100.1 .\n",
        )
        .unwrap();
        let mut c = Coverage::default();
        let mut reads = 0;
        let mut ndm = crate::Script(|command| {
            assert_eq!(command, "show rc ip policy");
            reads += 1;
            Ok(
                "config, name = policy:\n name: p0pol\nconfig, name = permit:\n \
                interface: OpkgTun0\nconfig, name = policy:\n name: kids\n\
                config, name = permit:\n interface: OpkgTun0\nconfig, name = policy:\n \
                name: isp\nconfig, name = permit:\n interface: ISP\n"
                    .into(),
            )
        });
        let confs = conf::policy_confs(&dir);
        assert!(c.stale(&confs));
        c.read(&mut ndm, confs.clone(), true);
        assert_eq!(
            c.gaps(&dir, ours, &want, Some("OpkgTun0")),
            ["kids (example.ts.net)"]
        );
        assert_eq!(c.gaps(&dir, ours, &want, None), [] as [String; 0]);
        assert!(!c.stale(&confs));
        std::fs::write(conf::policy_path(&dir, "new"), "").unwrap();
        assert!(c.stale(&conf::policy_confs(&dir)));
        assert_eq!(reads, 1);
    }

    #[test]
    fn withdraw_does_not_remove_manual_rules() {
        let withdraw = intent(Request::Withdraw);
        let mut f = Fake {
            lines: d(&[TAIL]),
            ..Fake::default()
        };
        assert!(execute(&mut f, &withdraw.request, &mut None).is_ok());
        assert_eq!(f.lines.len(), 1);
        assert!(execute(&mut f, &withdraw.request, &mut Some(Box::default())).is_ok());
        assert_eq!(f.lines, Vec::<String>::new());
    }

    #[test]
    fn withdraw_retries_journaled_cleanup_after_ndm_recovers() {
        let intent = intent(Request::Withdraw);
        let manual = "ip name-server 192.0.2.53 manual.example";
        let mut f = Fake {
            fail: true,
            dns_pending: true,
            lines: d(&[TAIL, manual]),
            ..Fake::default()
        };
        let mut inventory = None;
        assert!(execute(&mut f, &intent.request, &mut inventory).is_err());
        assert!(inventory.is_none());
        assert!(f.dns_pending);
        f.fail = false;
        f.reject = true;
        assert!(execute(&mut f, &intent.request, &mut inventory).is_err());
        assert!(inventory.is_none());
        assert!(f.dns_pending);
        f.reject = false;
        let _ = execute(&mut f, &intent.request, &mut inventory);
        assert!(!f.dns_pending);
        assert_eq!(f.lines, [manual]);
        f.log.clear();
        let _ = execute(&mut f, &intent.request, &mut None);
        assert!(
            f.log
                .iter()
                .all(|c| c.starts_with("show ") || c == super::super::helper::DNS_CLEANUP)
        );
    }
}
