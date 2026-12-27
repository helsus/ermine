//! Fallback chain for control and DERP names: system resolver, `--bootstrap-dns`, address cache,
//! DERP `/bootstrap-dns`, then public resolvers and built-in addresses. Later steps only give
//! addresses: TLS still checks the name.
use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::json::quote;
use crate::settings::UnderlayFamily;
use crate::small::invalid;

const SUFFIX: &str = ".dns";
const MAX_FILE: usize = 64 * 1024;
const MAX_NAMES: usize = 16;
const MAX_PER_NAME: usize = 6;
const MAX_NODES: usize = 32;
const MAX_STATUS: usize = 32;
const MAX_ADDRESSES: usize = 16;
// Step 1 runs alone this long (past one glibc retry), then the rest run beside it.
const HEAD_START: Duration = Duration::from_secs(6);
const TOTAL: Duration = Duration::from_secs(15);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const DERP_BUDGET: Duration = Duration::from_secs(4);
const DERP_ATTEMPT: Duration = Duration::from_secs(2);
const DERP_CANDIDATES: usize = 6;
const DERP_RESERVED: usize = 2;
const MAX_PENDING: usize = 4;

const PUBLIC_RESOLVERS: [&str; 9] = [
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9",
    "1.0.0.1",
    "8.8.4.4",
    "149.112.112.112",
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
    "2620:fe::fe",
];
const CONTROL: &str = "controlplane.tailscale.com";
const CONTROL_ADDRS: [&str; 8] = [
    "192.200.0.102",
    "192.200.0.103",
    "192.200.0.104",
    "192.200.0.113",
    "2606:b740:49::102",
    "2606:b740:49::109",
    "2606:b740:49::111",
    "2606:b740:49::113",
];
const DERP_NODES: [(&str, &str, &str); 10] = [
    ("derp1f.tailscale.com", "199.38.181.104", "2607:f740:f::bc"),
    (
        "derp2d.tailscale.com",
        "192.73.252.65",
        "2607:f740:0:3f::287",
    ),
    (
        "derp3e.tailscale.com",
        "172.237.72.43",
        "2600:3c15::2000:6cff:fee4:d799",
    ),
    (
        "derp4f.tailscale.com",
        "185.40.234.219",
        "2a00:dd80:20::a25",
    ),
    (
        "derp5e.tailscale.com",
        "172.105.179.230",
        "2400:8907::2000:ceff:fe8d:4f4e",
    ),
    (
        "derp7e.tailscale.com",
        "172.238.6.180",
        "2600:3c18::2000:60ff:fe0f:6e83",
    ),
    ("derp8e.tailscale.com", "176.58.92.144", "2a00:dd80:3a::b33"),
    (
        "derp11e.tailscale.com",
        "172.237.61.194",
        "2600:3c0d::2000:d2ff:fe43:1790",
    ),
    (
        "derp14b.tailscale.com",
        "176.58.93.248",
        "2a00:dd80:3c::807",
    ),
    (
        "derp15b.tailscale.com",
        "102.67.165.90",
        "2c0f:edb0:0:10::963",
    ),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    System,
    BootstrapDns,
    Cache,
    Derp,
    PublicDns,
    Builtin,
}

const LATER: [Step; 5] = [
    Step::BootstrapDns,
    Step::Cache,
    Step::Derp,
    Step::PublicDns,
    Step::Builtin,
];

impl Step {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::BootstrapDns => "bootstrap-dns",
            Self::Cache => "cache",
            Self::Derp => "derp",
            Self::PublicDns => "public-dns",
            Self::Builtin => "built-in",
        }
    }

    fn budget(self) -> Duration {
        match self {
            Self::BootstrapDns | Self::PublicDns => DNS_TIMEOUT,
            Self::Derp => DERP_BUDGET,
            Self::System | Self::Cache | Self::Builtin => Duration::ZERO,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub bootstrap_dns: Vec<IpAddr>,
    pub no_fallback: bool,
    /// Host of the control server, and its addresses for when no lookup works.
    pub server: String,
    pub server_ips: Vec<IpAddr>,
}

// Tailscale's nodes answer only for their own names; others would just learn the name.
fn builtin_for(host: &str) -> Vec<Node> {
    let host = host.to_ascii_lowercase();
    if host == "tailscale.com" || host.ends_with(".tailscale.com") {
        builtin_nodes()
    } else {
        Vec::new()
    }
}

impl Options {
    fn addresses_of(&self, host: &str) -> Option<Vec<IpAddr>> {
        if !self.server_ips.is_empty() && host.eq_ignore_ascii_case(&self.server) {
            Some(self.server_ips.clone())
        } else {
            let tailscale = host.eq_ignore_ascii_case(CONTROL);
            tailscale.then(|| parse_all(&CONTROL_ADDRS))
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Node {
    pub host: String,
    pub cert_name: String,
    pub port: u16,
    pub ips: Vec<IpAddr>,
}

pub type DerpFetch = for<'a> fn(
    &'a Node,
    IpAddr,
    &'a str,
    Instant,
) -> Pin<Box<dyn Future<Output = Found> + Send + 'a>>;
static DERP_FETCH: OnceLock<DerpFetch> = OnceLock::new();

pub fn set_derp_fetch(fetch: DerpFetch) {
    let _ = DERP_FETCH.set(fetch);
}

#[derive(Clone, Debug)]
pub struct Lookup {
    pub name: String,
    pub step: Option<Step>,
    pub at: SystemTime,
    pub failed: Vec<(Step, String)>,
    unconfirmed: bool,
}

impl Lookup {
    pub fn new(
        name: &str,
        step: Option<Step>,
        at: SystemTime,
        failed: Vec<(Step, String)>,
    ) -> Self {
        Self {
            name: name.to_owned(),
            step,
            at,
            failed,
            unconfirmed: step == Some(Step::Cache),
        }
    }

    pub fn summary(&self) -> String {
        let step = self.step.map_or("no address", Step::as_str);
        if self.failed.is_empty() {
            step.to_owned()
        } else {
            format!("{step} ({})", reasons(&self.failed))
        }
    }
}

fn reasons(failed: &[(Step, String)]) -> String {
    let mut out = String::new();
    for (step, why) in failed {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(step.as_str());
        out.push_str(": ");
        out.push_str(why);
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Cached {
    name: String,
    addrs: Vec<IpAddr>,
}

// `<state>.dns`:
// {"version":1,"names":[{"name","addrs"}],"derp":[{"host","cert_name","port","ips"}]}.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Disk {
    names: Vec<Cached>,
    derp: Vec<Node>,
}

fn slot<T: Default>(list: &mut Vec<T>, i: usize, max: usize) -> Option<&mut T> {
    if i >= max {
        return None;
    }
    if i >= list.len() {
        list.resize_with(i + 1, T::default);
    }
    list.get_mut(i)
}

fn parse(bytes: &[u8]) -> io::Result<Disk> {
    let flat = crate::state::flat_json(bytes)?;
    if crate::state::flat_get(&flat, "version") != Some("1") {
        return Err(invalid("unknown version"));
    }
    let mut disk = Disk::default();
    for (path, value) in &flat {
        let mut parts = path.split('.');
        let (list, index, field, item) = (parts.next(), parts.next(), parts.next(), parts.next());
        let Some(index) = index.and_then(|i| i.parse().ok()) else {
            continue;
        };
        let ip = || value.parse::<IpAddr>().ok();
        match (list, field, item.is_some()) {
            (Some("names"), Some(field), item) => {
                let Some(entry) = slot(&mut disk.names, index, MAX_NAMES) else {
                    continue;
                };
                match (field, item) {
                    ("name", false) => entry.name = value.to_string(),
                    ("addrs", true) if entry.addrs.len() < MAX_PER_NAME => entry.addrs.extend(ip()),
                    _ => (),
                }
            }
            (Some("derp"), Some(field), item) => {
                let Some(node) = slot(&mut disk.derp, index, MAX_NODES) else {
                    continue;
                };
                match (field, item) {
                    ("host", false) => node.host = value.to_string(),
                    ("cert_name", false) => node.cert_name = value.to_string(),
                    ("port", false) => node.port = value.parse().unwrap_or(0),
                    ("ips", true) if node.ips.len() < 4 => node.ips.extend(ip()),
                    _ => (),
                }
            }
            _ => (),
        }
    }
    disk.names
        .retain(|c| !c.name.is_empty() && !c.addrs.is_empty());
    disk.derp.retain(|n| n.port != 0 && !n.ips.is_empty());
    Ok(disk)
}

fn ip_list(out: &mut String, ips: &[IpAddr]) {
    out.push('[');
    for (i, ip) in ips.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{ip}\"");
    }
    out.push(']');
}

fn render(disk: &Disk) -> String {
    let mut out = String::from("{\"version\":1,\"names\":[");
    for (i, c) in disk.names.iter().enumerate() {
        out.push_str(if i > 0 { ",{\"name\":" } else { "{\"name\":" });
        quote(&mut out, &c.name);
        out.push_str(",\"addrs\":");
        ip_list(&mut out, &c.addrs);
        out.push('}');
    }
    out.push_str("],\"derp\":[");
    for (i, n) in disk.derp.iter().enumerate() {
        out.push_str(if i > 0 { ",{\"host\":" } else { "{\"host\":" });
        quote(&mut out, &n.host);
        if !n.cert_name.is_empty() {
            out.push_str(",\"cert_name\":");
            quote(&mut out, &n.cert_name);
        }
        let _ = write!(out, ",\"port\":{},\"ips\":", n.port);
        ip_list(&mut out, &n.ips);
        out.push('}');
    }
    out.push_str("]}\n");
    out
}

// The flash copy: names and addresses sorted, so a new order alone is no change.
fn canonical(disk: &Disk) -> Disk {
    let mut disk = disk.clone();
    for c in &mut disk.names {
        c.addrs.sort_unstable();
    }
    disk.names.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    for n in &mut disk.derp {
        n.ips.sort_unstable();
    }
    disk.derp.sort_unstable_by(|a, b| {
        (&a.host, &a.cert_name, a.port).cmp(&(&b.host, &b.cert_name, b.port))
    });
    disk
}

struct State {
    opts: Options,
    path: Option<PathBuf>,
    recent: Option<PathBuf>,
    cache: Disk,
    status: Vec<Lookup>,
    saved: Disk,
    // No flash write before this: the window runs from the file's time, across restarts.
    hold: Option<Instant>,
}

const EMPTY: Disk = Disk {
    names: Vec::new(),
    derp: Vec::new(),
};

/// Name servers for a lookup through an exit: the system's belong to the underlay.
pub(crate) fn exit_servers() -> Vec<IpAddr> {
    let opts = &crate::small::lock(&STATE).opts;
    let mut out = opts.bootstrap_dns.clone();
    if !opts.no_fallback {
        out.extend(parse_all(&PUBLIC_RESOLVERS));
    }
    out
}

static STATE: Mutex<State> = Mutex::new(State {
    opts: Options {
        bootstrap_dns: Vec::new(),
        no_fallback: false,
        server: String::new(),
        server_ips: Vec::new(),
    },
    path: None,
    recent: None,
    cache: EMPTY,
    status: Vec::new(),
    saved: EMPTY,
    hold: None,
});
const COALESCE: Duration = Duration::from_hours(24);
const RECENT: &str = "dns-recent";
// Held while writing the file, so the last writer writes the newest content.
static WRITE: Mutex<()> = Mutex::new(());
static PENDING: AtomicUsize = AtomicUsize::new(0);

fn lock() -> MutexGuard<'static, State> {
    crate::small::lock(&STATE)
}

pub fn cache_path(state: &Path) -> PathBuf {
    crate::state::sibling(state, SUFFIX)
}

/// Loads the cache: the tmpfs copy when this boot has one, else `<state>.dns`.
pub fn configure(state: &Path, opts: Options) {
    let saved = match crate::state::read_sibling(state, SUFFIX, MAX_FILE).and_then(|b| parse(&b)) {
        Ok(disk) => Some(disk),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::warn!("dns: ignoring {}: {e}", cache_path(state).display());
            None
        }
    };
    let recent = crate::persist::runtime_file(state, RECENT);
    let disk = recent
        .as_deref()
        .and_then(|p| crate::persist::read_runtime(p, MAX_FILE))
        .and_then(|b| parse(&b).ok())
        .or_else(|| saved.clone())
        .unwrap_or_default();
    let until = saved.as_ref().and_then(|_| hold(&cache_path(state)));
    let mut s = lock();
    s.cache = disk;
    s.saved = saved.map_or_default(|d| canonical(&d));
    s.path = Some(state.to_owned());
    s.recent = recent;
    s.hold = until;
    s.opts = opts;
}

fn hold(cache: &Path) -> Option<Instant> {
    let mtime = std::fs::metadata(cache).and_then(|m| m.modified()).ok()?;
    let left = SystemTime::now()
        .duration_since(mtime)
        .map_or(Some(COALESCE), |age| COALESCE.checked_sub(age))?;
    Some(Instant::now() + left)
}

/// Writes the cache to tmpfs, and a change also to `<state>.dns` once the window is over: a
/// rotating DNS answer must not cost a flash write each time.
pub fn flush() {
    let _write = crate::small::lock(&WRITE);
    let (state, recent, current, durable) = {
        let s = lock();
        let Some(state) = s.path.clone() else {
            return;
        };
        let current = render(&s.cache);
        let set = canonical(&s.cache);
        let due = s.hold.is_none_or(|t| Instant::now() >= t);
        let durable = (s.saved != set && due).then_some(set);
        (state, s.recent.clone(), current, durable)
    };
    if let Some(recent) = recent
        && let Err(e) = crate::persist::write_runtime(&recent, current.as_bytes())
    {
        tracing::warn!("dns: cannot write {}: {e}", recent.display());
    }
    let Some(set) = durable else { return };
    match crate::state::save_sibling(&state, SUFFIX, render(&set).as_bytes()) {
        Ok(()) => {
            let mut s = lock();
            s.saved = set;
            s.hold = Some(Instant::now() + COALESCE);
        }
        Err(e) => tracing::warn!("dns: cannot write {}: {e}", cache_path(&state).display()),
    }
}

pub fn set_derp_nodes(mut nodes: Vec<Node>) {
    nodes.truncate(MAX_NODES);
    {
        let mut s = lock();
        if s.cache.derp == nodes {
            return;
        }
        s.cache.derp = nodes;
        if s.path.is_none() {
            return;
        }
    }
    flush();
}

pub fn working(host: &str, ip: IpAddr) {
    if host.parse::<IpAddr>().is_ok() {
        return;
    }
    let changed = {
        let mut s = lock();
        if let Some(e) = s.status.iter_mut().find(|e| e.name == host) {
            e.unconfirmed = false;
        }
        s.path.is_some() && remember(&mut s.cache.names, host, ip)
    };
    if changed {
        flush();
    }
}

fn remember(names: &mut Vec<Cached>, host: &str, ip: IpAddr) -> bool {
    let Some(entry) = names.iter_mut().find(|c| c.name.eq_ignore_ascii_case(host)) else {
        names.insert(
            0,
            Cached {
                name: host.to_ascii_lowercase(),
                addrs: vec![ip],
            },
        );
        names.truncate(MAX_NAMES);
        return true;
    };
    if entry.addrs.first() == Some(&ip) {
        return false;
    }
    entry.addrs.retain(|a| *a != ip);
    entry.addrs.insert(0, ip);
    entry.addrs.truncate(MAX_PER_NAME);
    true
}

pub fn report() -> Vec<Lookup> {
    lock().status.clone()
}

fn reason(e: &io::Error) -> String {
    let text = e.to_string();
    let text = text
        .rfind(" (os error ")
        .map_or(text.as_str(), |at| &text[..at]);
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |c| {
        c.to_lowercase().chain(chars).collect::<String>()
    })
}

fn admit(family: UnderlayFamily, found: io::Result<Vec<IpAddr>>) -> Result<Vec<IpAddr>, String> {
    let found = found.map_err(|e| reason(&e))?;
    if found.is_empty() {
        return Err("no addresses".into());
    }
    let mut ips: Vec<IpAddr> = Vec::with_capacity(found.len());
    for ip in found {
        let ip = ip.to_canonical();
        if family.allows(ip.is_ipv6()) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        return Err("no address of an allowed family".into());
    }
    let v6_first = family.preferred_v6() == Some(true);
    crate::small::sort_by_key(&mut ips, |ip| ip.is_ipv6() != v6_first);
    ips.truncate(MAX_ADDRESSES);
    Ok(ips)
}

#[derive(Debug, Default)]
struct Outcome {
    answer: Option<(Step, Vec<IpAddr>)>,
    failed: Vec<(Step, String)>,
}

#[derive(Clone, Copy)]
struct Timing {
    head_start: Duration,
    total: Duration,
}

type Found = io::Result<Vec<IpAddr>>;
pub(crate) type StepLookup = Pin<Box<dyn Future<Output = Found> + Send>>;
pub(crate) type DnsStep = fn(String, Vec<IpAddr>, Instant) -> StepLookup;

fn ready(found: Found) -> StepLookup {
    Box::pin(std::future::ready(found))
}

async fn within<F: Future>(until: Instant, found: F) -> Option<F::Output> {
    tokio::time::timeout_at(until.into(), found).await.ok()
}

fn system_found(family: UnderlayFamily, found: Found, out: &mut Outcome) -> bool {
    match admit(family, found) {
        Ok(ips) => {
            out.answer = Some((Step::System, ips));
            out.failed.clear();
            true
        }
        Err(why) => {
            out.failed.insert(0, (Step::System, why));
            false
        }
    }
}

// Step 1 has a head start, then each later step runs beside it; when both are in, step 1
// wins. `later` gives None for a step that does not apply.
async fn chain(
    first: impl Future<Output = Found>,
    family: UnderlayFamily,
    timing: Timing,
    mut later: impl FnMut(Step, Instant) -> Option<StepLookup>,
) -> Outcome {
    let end = Instant::now() + timing.total;
    let mut out = Outcome::default();
    let mut first = std::pin::pin!(first);
    let mut pending = true;
    let head = Instant::now()
        .checked_add(timing.head_start)
        .unwrap_or(end)
        .min(end);
    if let Some(found) = within(head, first.as_mut()).await {
        pending = false;
        if system_found(family, found, &mut out) {
            return out;
        }
    }
    for step in LATER {
        let deadline = Instant::now()
            .checked_add(step.budget())
            .unwrap_or(end)
            .min(end);
        let Some(lookup) = later(step, deadline) else {
            continue;
        };
        let mut lookup = std::pin::pin!(within(deadline, lookup));
        let found = loop {
            if !pending {
                break lookup.as_mut().await;
            }
            tokio::select! {
                biased;
                found = first.as_mut() => {
                    pending = false;
                    if system_found(family, found, &mut out) {
                        return out;
                    }
                }
                found = lookup.as_mut() => break found,
            }
        };
        match admit(
            family,
            found.unwrap_or_else(|| Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"))),
        ) {
            Ok(ips) => {
                out.answer = Some((step, ips));
                if pending {
                    out.failed.insert(0, (Step::System, "still waiting".into()));
                }
                return out;
            }
            Err(why) => out.failed.push((step, why)),
        }
    }
    if pending {
        match within(end, first.as_mut()).await {
            Some(found) => {
                system_found(family, found, &mut out);
            }
            None => out.failed.insert(0, (Step::System, "timed out".into())),
        }
    }
    out
}

struct Pending;
impl Drop for Pending {
    fn drop(&mut self) {
        PENDING.fetch_sub(1, Relaxed);
    }
}

// Step 1 on its own thread: a blocked resolver must not hold up the rest.
async fn first_step(host: String, system: fn(&str) -> Found) -> Found {
    if PENDING.fetch_add(1, Relaxed) >= MAX_PENDING {
        PENDING.fetch_sub(1, Relaxed);
        return Err(io::Error::other(
            "earlier lookups still wait for the system resolver",
        ));
    }
    let guard = Pending;
    crate::rt::on_thread("er-lookup", 256 * 1024, move || {
        let _guard = guard;
        system(&host)
    })
    .await
}

fn parse_all(list: &[&str]) -> Vec<IpAddr> {
    list.iter().filter_map(|s| s.parse().ok()).collect()
}

fn builtin_nodes() -> Vec<Node> {
    DERP_NODES
        .iter()
        .map(|(host, v4, v6)| Node {
            host: (*host).to_owned(),
            cert_name: String::new(),
            port: 443,
            ips: parse_all(&[v4, v6]),
        })
        .collect()
}

fn shuffle<T>(v: &mut [T]) {
    let mut random = [0u8; 64];
    if ermine_crypto::random::fill(&mut random).is_err() {
        return;
    }
    for i in (1..v.len()).rev() {
        let j = usize::from(random[i % random.len()]) % (i + 1);
        v.swap(i, j);
    }
}

fn candidates(sources: [&[Node]; 2], family: UnderlayFamily) -> Vec<(&Node, IpAddr)> {
    let v6_first = family.preferred_v6() == Some(true);
    let [mut out, second] = sources.map(|nodes| {
        let mut by_family: [Vec<(&Node, IpAddr)>; 2] = [Vec::new(), Vec::new()];
        for node in nodes {
            for &ip in &node.ips {
                if family.allows(ip.is_ipv6()) {
                    by_family[usize::from(ip.is_ipv6() != v6_first)].push((node, ip));
                }
            }
        }
        for list in &mut by_family {
            shuffle(list);
        }
        let [a, b] = by_family;
        crate::small::interleave(a, b)
    });
    // Cached relays may all be gone: the second source always gets a turn.
    out.truncate(DERP_CANDIDATES - second.len().min(DERP_RESERVED));
    out.extend(second);
    out.truncate(DERP_CANDIDATES);
    out
}

async fn derp_step(
    host: &str,
    nodes: [&[Node]; 2],
    family: UnderlayFamily,
    deadline: Instant,
    fetch: DerpFetch,
) -> Found {
    let asked = candidates(nodes, family);
    if asked.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no DERP node to ask",
        ));
    }
    let mut last = io::Error::new(io::ErrorKind::TimedOut, "timed out");
    for (node, ip) in asked {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match fetch(node, ip, host, Instant::now() + left.min(DERP_ATTEMPT)).await {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => last = io::Error::other(format!("{} has no answer", node.host)),
            Err(e) => last = io::Error::other(format!("{} ({ip}): {}", node.host, reason(&e))),
        }
    }
    Err(last)
}

fn record(host: &str, out: &Outcome, took: Duration) {
    let step = out.answer.as_ref().map(|(step, _)| *step);
    let entry = Lookup::new(host, step, SystemTime::now(), out.failed.clone());
    let before = {
        let mut s = lock();
        let at = s.status.iter().position(|e| e.name == host);
        let before = at.map(|i| s.status[i].step);
        if let Some(i) = at {
            s.status[i] = entry.clone();
        } else {
            if s.status.len() >= MAX_STATUS {
                s.status.remove(0);
            }
            s.status.push(entry.clone());
        }
        before
    };
    let changed = match before {
        None => step != Some(Step::System),
        Some(before) => before != step,
    };
    if changed {
        tracing::info!(
            "dns: {host} from {} in {}ms",
            entry.summary(),
            took.as_millis()
        );
    }
}

pub(crate) async fn lookup(
    host: &str,
    system: fn(&str) -> Found,
    dns: DnsStep,
    deadline: Instant,
) -> io::Result<Vec<IpAddr>> {
    let family = crate::settings::underlay_family();
    let (opts, cached, nodes) = {
        let s = lock();
        let last = s.status.iter().find(|e| e.name == host);
        let cached = match s
            .cache
            .names
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(host))
        {
            None => Err("no entry"),
            Some(_) if last.is_some_and(|e| e.step == Some(Step::Cache) && e.unconfirmed) => {
                Err("cached addresses did not connect")
            }
            Some(c) => Ok(c.addrs.clone()),
        };
        (s.opts.clone(), cached, s.cache.derp.clone())
    };
    let servers = |list: &[IpAddr], deadline| {
        let list: Vec<IpAddr> = list
            .iter()
            .copied()
            .filter(|ip| family.allows(ip.is_ipv6()))
            .collect();
        if list.is_empty() {
            return ready(Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no server of an allowed family",
            )));
        }
        dns(host.to_owned(), list, deadline)
    };
    let start = Instant::now();
    let timing = Timing {
        head_start: HEAD_START,
        total: TOTAL.min(deadline.saturating_duration_since(start)),
    };
    let out = chain(
        first_step(host.to_owned(), system),
        family,
        timing,
        |step, deadline| match step {
            Step::System => None,
            Step::BootstrapDns => {
                (!opts.bootstrap_dns.is_empty()).then(|| servers(&opts.bootstrap_dns, deadline))
            }
            _ if opts.no_fallback => None,
            Step::Cache => Some(ready(
                cached
                    .clone()
                    .map_err(|why| io::Error::new(io::ErrorKind::NotFound, why)),
            )),
            Step::Derp => DERP_FETCH.get().map(|&fetch| -> StepLookup {
                let (host, nodes) = (host.to_owned(), nodes.clone());
                let more = builtin_for(&host);
                Box::pin(
                    async move { derp_step(&host, [&nodes, &more], family, deadline, fetch).await },
                )
            }),
            Step::PublicDns => Some(servers(&parse_all(&PUBLIC_RESOLVERS), deadline)),
            Step::Builtin => opts.addresses_of(host).map(|ips| ready(Ok(ips))),
        },
    )
    .await;
    record(host, &out, start.elapsed());
    match out.answer {
        Some((_, ips)) => Ok(ips),
        None => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no address for {host} ({})", reasons(&out.failed)),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        parse_all(list)
    }

    fn fast() -> Timing {
        Timing {
            head_start: Duration::from_millis(50),
            total: Duration::from_millis(400),
        }
    }

    use crate::testing::block_on as run;

    fn slot() -> (
        tokio::sync::oneshot::Sender<Found>,
        impl Future<Output = Found>,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let first = async move {
            match rx.await {
                Ok(found) => found,
                Err(_) => std::future::pending().await,
            }
        };
        (tx, first)
    }

    fn unreachable() -> io::Error {
        io::Error::from_raw_os_error(libc::ENETUNREACH)
    }

    #[test]
    fn system_answer_arriving_during_fallback_keeps_priority() {
        let (tx, first) = slot();
        let tx = Mutex::new(Some(tx));
        let out = run(chain(first, UnderlayFamily::Any, fast(), |_, _| {
            if let Some(tx) = tx.lock().ok().and_then(|mut tx| tx.take()) {
                let _ = tx.send(Ok(ips(&["192.0.2.1"])));
            }
            Some(ready(Ok(ips(&["192.0.2.2"]))))
        }));
        assert_eq!(out.answer, Some((Step::System, ips(&["192.0.2.1"]))));
    }

    #[test]
    fn a_silent_step_is_cut_off() {
        let start = Instant::now();
        let out = run(chain(
            std::future::ready(Err(unreachable())),
            UnderlayFamily::Any,
            fast(),
            |step, _| match step {
                Step::BootstrapDns => Some(Box::pin(std::future::pending())),
                Step::Builtin => Some(ready(Ok(ips(&["192.0.2.5"])))),
                _ => None,
            },
        ));
        assert_eq!(out.answer, Some((Step::Builtin, ips(&["192.0.2.5"]))));
        assert_eq!(out.failed[1], (Step::BootstrapDns, "timed out".into()));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn admit_filters_orders_and_dedups() {
        let found = || {
            Ok(ips(&[
                "2001:db8::1",
                "192.0.2.1",
                "::ffff:192.0.2.1",
                "192.0.2.2",
            ]))
        };
        assert_eq!(
            admit(UnderlayFamily::Any, found()),
            Ok(ips(&["192.0.2.1", "192.0.2.2", "2001:db8::1"]))
        );
        assert_eq!(
            admit(UnderlayFamily::PreferIpv6, found()),
            Ok(ips(&["2001:db8::1", "192.0.2.1", "192.0.2.2"]))
        );
        assert_eq!(
            admit(UnderlayFamily::Ipv6, found()),
            Ok(ips(&["2001:db8::1"]))
        );
        assert_eq!(
            admit(UnderlayFamily::Ipv6, Ok(ips(&["192.0.2.1"]))),
            Err("no address of an allowed family".into())
        );
        assert_eq!(
            admit(UnderlayFamily::Any, Err(unreachable())),
            Err("network is unreachable".into())
        );
    }

    #[test]
    fn chain_moves_on_and_lists_why() {
        let mut asked = Vec::new();
        let out = run(chain(
            std::future::ready(Err(unreachable())),
            UnderlayFamily::Ipv6,
            fast(),
            |step, _| {
                asked.push(step);
                match step {
                    Step::BootstrapDns => Some(ready(Ok(ips(&["192.0.2.1"])))),
                    Step::Cache => Some(ready(Ok(ips(&["2001:db8::7"])))),
                    _ => None,
                }
            },
        ));
        assert_eq!(asked, [Step::BootstrapDns, Step::Cache]);
        assert_eq!(out.answer, Some((Step::Cache, ips(&["2001:db8::7"]))));
        assert_eq!(
            out.failed,
            [
                (Step::System, "network is unreachable".into()),
                (Step::BootstrapDns, "no address of an allowed family".into()),
            ]
        );
    }

    #[test]
    fn system_answer_skips_the_rest() {
        let out = run(chain(
            std::future::ready(Ok(ips(&["192.0.2.9"]))),
            UnderlayFamily::Any,
            fast(),
            |_, _| panic!("later step ran"),
        ));
        assert_eq!(out.answer, Some((Step::System, ips(&["192.0.2.9"]))));
        assert_eq!(out.failed, []);
    }

    #[test]
    fn a_slow_system_resolver_still_answers_after_the_rest_fail() {
        let first = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok(ips(&["192.0.2.3"]))
        };
        let timing = Timing {
            total: Duration::from_secs(10),
            ..fast()
        };
        let start = Instant::now();
        let mut later = Vec::new();
        let out = run(chain(first, UnderlayFamily::Any, timing, |step, _| {
            later.push(step);
            Some(ready(Err(io::Error::other("down"))))
        }));
        assert_eq!(out.answer, Some((Step::System, ips(&["192.0.2.3"]))));
        assert_eq!(out.failed, []);
        assert_eq!(later, LATER);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_silent_system_resolver_is_bounded() {
        let start = Instant::now();
        let out = run(chain(
            std::future::pending(),
            UnderlayFamily::Any,
            fast(),
            |_, _| None,
        ));
        assert!(start.elapsed() >= Duration::from_millis(400));
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(out.answer, None);
        assert_eq!(out.failed, [(Step::System, "timed out".into())]);
    }

    #[test]
    fn a_later_answer_notes_the_pending_system_step() {
        let out = run(chain(
            std::future::pending(),
            UnderlayFamily::Any,
            fast(),
            |step, _| (step == Step::Cache).then(|| ready(Ok(ips(&["192.0.2.4"])))),
        ));
        assert_eq!(out.answer, Some((Step::Cache, ips(&["192.0.2.4"]))));
        assert_eq!(out.failed, [(Step::System, "still waiting".into())]);
    }

    #[test]
    fn cache_keeps_recent_addresses_first() {
        let mut names = Vec::new();
        let [a, b] = [ips(&["192.0.2.1"])[0], ips(&["2001:db8::1"])[0]];
        assert!(remember(&mut names, "Control.Example", a));
        assert!(!remember(&mut names, "control.example", a));
        assert!(remember(&mut names, "control.example", b));
        assert!(remember(&mut names, "control.example", a));
        assert_eq!(
            names,
            [Cached {
                name: "control.example".into(),
                addrs: vec![a, b]
            }]
        );
        for i in 0..20 {
            remember(&mut names, &format!("n{i}.example"), a);
        }
        assert_eq!(names.len(), MAX_NAMES);
        assert_eq!(names[0].name, "n19.example");
    }

    #[test]
    fn candidates_alternate_families_and_respect_the_policy() {
        let nodes = vec![
            Node {
                host: "a".into(),
                port: 443,
                ips: ips(&["192.0.2.1", "2001:db8::1"]),
                ..Node::default()
            },
            Node {
                host: "b".into(),
                port: 443,
                ips: ips(&["192.0.2.2", "2001:db8::2"]),
                ..Node::default()
            },
        ];
        let builtin = builtin_nodes();
        let list = candidates([&nodes, &builtin], UnderlayFamily::Any);
        assert_eq!(list.len(), DERP_CANDIDATES);
        assert!(
            list[..4]
                .iter()
                .all(|(n, _)| n.host == "a" || n.host == "b")
        );
        assert!(list[0].1.is_ipv4() && list[1].1.is_ipv6());
        let many: Vec<Node> = (0..4).flat_map(|_| nodes.clone()).collect();
        let asked = candidates([&many, &builtin], UnderlayFamily::Any);
        assert_eq!(asked.len(), DERP_CANDIDATES);
        let tail = asked.last().map(|(node, _)| &node.host);
        assert!(builtin.iter().any(|node| Some(&node.host) == tail));
        let v6 = candidates([&nodes, &[]], UnderlayFamily::Ipv6);
        assert_eq!(v6.len(), 2);
        assert!(v6.iter().all(|(_, ip)| ip.is_ipv6()));
        assert_eq!(builtin.len(), DERP_NODES.len());
        assert!(builtin.iter().all(|n| n.ips.len() == 2));
        assert_eq!(parse_all(&CONTROL_ADDRS).len(), CONTROL_ADDRS.len());
        assert_eq!(parse_all(&PUBLIC_RESOLVERS).len(), PUBLIC_RESOLVERS.len());
    }

    #[test]
    fn the_admins_addresses_serve_their_own_server() {
        let defaults = Options::default();
        assert_eq!(
            defaults.addresses_of(CONTROL),
            Some(parse_all(&CONTROL_ADDRS))
        );
        assert_eq!(defaults.addresses_of("head.example"), None);
        assert_eq!(builtin_for("head.example"), []);
        let own = Options {
            server: "head.example".into(),
            server_ips: ips(&["192.0.2.1"]),
            ..Options::default()
        };
        assert_eq!(own.addresses_of("Head.example"), Some(ips(&["192.0.2.1"])));
        assert_eq!(own.addresses_of("derp.example"), None);
    }

    #[test]
    fn derp_step_asks_tailscale_nodes_only_for_tailscale_names() {
        fn fetch<'a>(
            node: &'a Node,
            _: IpAddr,
            name: &'a str,
            _: Instant,
        ) -> Pin<Box<dyn Future<Output = Found> + Send + 'a>> {
            Box::pin(std::future::ready(found(node, name)))
        }
        fn found(node: &Node, name: &str) -> Found {
            if node.host.ends_with(".tailscale.com") && name == CONTROL {
                return Ok(ips(&["192.200.0.1"]));
            }
            Err(unreachable())
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        let got = run(derp_step(
            CONTROL,
            [&[], &builtin_for(CONTROL)],
            UnderlayFamily::Any,
            deadline,
            fetch,
        ));
        assert_eq!(got.ok(), Some(ips(&["192.200.0.1"])));
        let other = run(derp_step(
            "control.example",
            [&[], &[]],
            UnderlayFamily::Any,
            deadline,
            fetch,
        ));
        assert_eq!(
            other.map_err(|e| e.to_string()),
            Err("no DERP node to ask".into())
        );
        let mine = [Node {
            host: "derp.example".into(),
            port: 443,
            ips: ips(&["192.0.2.5"]),
            ..Node::default()
        }];
        let failed = run(derp_step(
            "control.example",
            [&mine, &[]],
            UnderlayFamily::Any,
            deadline,
            fetch,
        ));
        assert_eq!(
            failed.map_err(|e| e.to_string()),
            Err("derp.example (192.0.2.5): network is unreachable".into())
        );
    }

    #[test]
    fn summary_lists_failed_steps() {
        let entry = Lookup::new(
            "c",
            Some(Step::Cache),
            SystemTime::now(),
            vec![
                (Step::System, "network is unreachable".into()),
                (Step::BootstrapDns, "timed out".into()),
            ],
        );
        assert_eq!(
            entry.summary(),
            "cache (system: network is unreachable; bootstrap-dns: timed out)"
        );
    }

    #[test]
    fn the_file_round_trips_and_is_private() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testing::TempDir::new("lookups")?;
        let state = dir.join("state.json");
        let disk = Disk {
            names: vec![Cached {
                name: "control.example".into(),
                addrs: ips(&["192.0.2.1", "2001:db8::1"]),
            }],
            derp: vec![
                Node {
                    host: "derp.example".into(),
                    cert_name: String::new(),
                    port: 443,
                    ips: ips(&["192.0.2.2"]),
                },
                Node {
                    host: String::new(),
                    cert_name: "a\"b\\c".into(),
                    port: 8443,
                    ips: ips(&["2001:db8::2"]),
                },
            ],
        };
        let text = render(&disk);
        assert!(text.contains(r#""name":"control.example","addrs":["192.0.2.1","2001:db8::1"]"#));
        crate::state::save_sibling(&state, SUFFIX, text.as_bytes())?;
        let mode = std::fs::metadata(cache_path(&state))?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let read = parse(&crate::state::read_sibling(&state, SUFFIX, MAX_FILE)?)?;
        assert_eq!(read, disk);
        let hand = br#"{"version":1,"x":2,"names":[{"name":"n","addrs":["bad"]}],
            "derp":[{"host":"d","port":443,"ips":["10.0.0.1"],"extra":true}]}"#;
        let read = parse(hand)?;
        assert_eq!((read.names.len(), read.derp[0].ips.len()), (0, 1));
        assert!(parse(br#"{"version":2}"#).is_err());
        Ok(())
    }

    #[test]
    fn a_new_order_stays_on_tmpfs_and_a_new_set_is_coalesced() -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = crate::testing::TempDir::new("lookups-flash")?;
        let run = dir.join("run");
        std::fs::create_dir_all(&run)?;
        crate::persist::set_runtime(&run);
        let state = dir.join("state.json");
        let cache = cache_path(&state);
        let stamp = || std::fs::metadata(&cache).map(|m| (m.ino(), m.mtime(), m.mtime_nsec()));
        let [a, b, c] = [
            ips(&["192.0.2.9"])[0],
            ips(&["192.0.2.1"])[0],
            ips(&["2001:db8::1"])[0],
        ];
        let old = Disk {
            names: vec![Cached {
                name: "control.example".into(),
                addrs: vec![a, b],
            }],
            derp: Vec::new(),
        };
        crate::state::save_sibling(&state, SUFFIX, render(&old).as_bytes())?;
        configure(&state, Options::default());
        let first = stamp()?;
        working("control.example", b);
        flush();
        assert_eq!(stamp()?, first);
        let recent = crate::persist::runtime_file(&state, RECENT).expect("runtime file");
        assert!(std::fs::read_to_string(&recent)?.contains(r#""addrs":["192.0.2.1","192.0.2.9"]"#));
        working("control.example", c);
        flush();
        assert_eq!(stamp()?, first);
        configure(&state, Options::default());
        assert_eq!(lock().cache.names[0].addrs[0], c);
        flush();
        assert_eq!(stamp()?, first);
        let age = |secs: i64| -> io::Result<()> {
            let at = if secs >= 0 {
                SystemTime::now() - Duration::from_secs(secs.unsigned_abs())
            } else {
                SystemTime::now() + Duration::from_secs(secs.unsigned_abs())
            };
            std::fs::File::options()
                .write(true)
                .open(&cache)?
                .set_modified(at)
        };
        age(25 * 3600)?;
        configure(&state, Options::default());
        let first = stamp()?;
        working("control.example", a);
        let second = stamp()?;
        assert_ne!(second, first);
        assert!(
            std::fs::read_to_string(&cache)?
                .contains(r#""addrs":["192.0.2.1","192.0.2.9","2001:db8::1"]"#)
        );
        set_derp_nodes(vec![Node {
            host: "derp.example".into(),
            port: 443,
            ips: vec![a],
            ..Node::default()
        }]);
        flush();
        assert_eq!(stamp()?, second);
        age(-3600)?;
        configure(&state, Options::default());
        let ahead = stamp()?;
        flush();
        assert_eq!(stamp()?, ahead);
        age(25 * 3600)?;
        configure(&state, Options::default());
        flush();
        assert!(std::fs::read_to_string(&cache)?.contains("derp.example"));
        crate::state::save_sibling(&state, SUFFIX, b"{")?;
        configure(&state, Options::default());
        flush();
        assert!(std::fs::read_to_string(&cache)?.contains("derp.example"));
        Ok(())
    }
}
