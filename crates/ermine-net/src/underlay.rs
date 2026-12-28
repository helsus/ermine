//! `--underlay-interface` and `--underlay-exclude`: which interface ermine's own traffic uses. The
//! selector thread re-evaluates on netlink changes, at most every 500 ms, and publishes the result
//! in `ermine_core::settings`, where sockets, routing, endpoint discovery and status read it.
use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ermine_core::poll::{Stop, Wake, sooner};
use ermine_core::settings::{Selected, Selection, UnderlayFamily, Unused};
use ermine_core::small::lock;
use ipnet::IpNet;

pub use crate::follow::Guard;
use crate::netlink::{self, AF_INET, AF_INET6, RouteEntry};
const TABLE_MAIN: u32 = 254;

const IFF_UP: u32 = 0x1;
const IFF_RUNNING: u32 = 0x40;
const DEBOUNCE: Duration = Duration::from_millis(500);
const BACKSTOP: Duration = Duration::from_secs(30);
const ASK_EVERY: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub interfaces: Vec<String>,
    pub exclude: Vec<String>,
    pub tun: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    pub resolved: Vec<Option<String>>,
    pub denied: Vec<(String, Unused)>,
    /// A listed interface is up in the manager, but reading its device failed.
    pub unread: bool,
}

/// Asks the manager about `names` (its names, `wan`, or kernel devices); `devices` are the kernel
/// devices with addresses. `None` when it did not answer.
pub type Query = fn(names: &[String], devices: &[(String, Vec<IpAddr>)]) -> Option<View>;

static QUERY: OnceLock<Query> = OnceLock::new();
type Hook = Box<dyn Fn() + Send>;
static ON_CHANGE: Mutex<Vec<Hook>> = Mutex::new(Vec::new());

static KICK: Mutex<Option<Arc<Stop>>> = Mutex::new(None);
static KICKED: AtomicBool = AtomicBool::new(false);

pub fn kick() {
    KICKED.store(true, Ordering::Release);
    if let Some(stop) = &*lock(&KICK) {
        stop.wake.wake();
    }
}

pub fn set_query(query: Query) {
    let _ = QUERY.set(query);
}

pub fn on_change(hook: impl Fn() + Send + 'static) {
    lock(&ON_CHANGE).push(Box::new(hook));
}

pub(crate) fn usable(
    index: u32,
    links: &[(u32, u32, u32)],
    addresses: &[(u32, IpNet)],
    routes: &[RouteEntry],
    family: UnderlayFamily,
) -> Result<(bool, bool), Unused> {
    let flags = links
        .iter()
        .find(|l| l.0 == index)
        .ok_or(Unused::Missing)?
        .1;
    if flags & IFF_UP == 0 {
        return Err(Unused::Down);
    }
    if flags & IFF_RUNNING == 0 {
        return Err(Unused::NoCarrier);
    }
    let address = |v6: bool| {
        addresses
            .iter()
            .any(|(i, net)| *i == index && net.addr().is_ipv6() == v6 && global(net.addr()))
    };
    let default = |v6: bool| {
        routes.iter().any(|r| {
            r.oif == index
                && r.is_default()
                && r.prefix.addr().is_ipv6() == v6
                && !ermine_core::instance::owns_table(r.table)
        })
    };
    let (a4, a6) = (
        family.allows(false) && address(false),
        family.allows(true) && address(true),
    );
    if !a4 && !a6 {
        return Err(Unused::NoAddress);
    }
    let (v4, v6) = (a4 && default(false), a6 && default(true));
    if !v4 && !v6 {
        return Err(Unused::NoDefault);
    }
    Ok((v4, v6))
}

fn global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified(),
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unicast_link_local() && !v6.is_unspecified(),
    }
}

#[derive(Debug, Default)]
pub(crate) struct Inputs {
    pub links: Vec<(u32, u32, u32)>,
    pub addresses: Vec<(u32, IpNet)>,
    pub routes: Vec<RouteEntry>,
    pub listed: Vec<(String, Option<(u32, String)>)>,
    pub excluded: Vec<(String, Option<(u32, String)>)>,
    pub tunnels: Vec<u32>,
    pub denied: Vec<(u32, String, Unused)>,
    pub family: UnderlayFamily,
}

fn label(given: &str, found: Option<&(u32, String)>) -> String {
    match found {
        Some((_, name)) if name != given => format!("{given} ({name})"),
        _ => given.to_owned(),
    }
}

pub(crate) fn select(inputs: &Inputs, previous: Option<&Selected>) -> Selection {
    let excluded: Vec<u32> = inputs
        .excluded
        .iter()
        .filter_map(|(_, found)| found.as_ref().map(|f| f.0))
        .collect();
    let mut selected: Option<Selected> = None;
    let mut unused = Vec::new();
    for (position, (given, found)) in inputs.listed.iter().enumerate() {
        let verdict = match found {
            None => Err(Unused::Missing),
            Some((index, _)) if excluded.contains(index) => Err(Unused::Excluded),
            Some((index, _)) if inputs.tunnels.contains(index) => Err(Unused::Tunnel),
            Some((index, _)) => usable(
                *index,
                &inputs.links,
                &inputs.addresses,
                &inputs.routes,
                inputs.family,
            ),
        };
        let name = label(given, found.as_ref());
        match (verdict, found) {
            (Ok((v4, v6)), Some((ifindex, device))) => {
                if selected.is_none() {
                    selected = Some(Selected {
                        ifindex: *ifindex,
                        name: device.clone(),
                        position,
                        usable: true,
                        v4,
                        v6,
                    });
                } else {
                    unused.push((name, Unused::Standby));
                }
            }
            (Ok(_), None) => unused.push((name, Unused::Missing)),
            (Err(why), _) => unused.push((name, why)),
        }
    }
    // Nothing usable: keep the last choice while it is still listed and permitted, never
    // an unlisted, excluded or tunnel one.
    if selected.is_none()
        && let Some(previous) = previous
        && !excluded.contains(&previous.ifindex)
        && !inputs.tunnels.contains(&previous.ifindex)
        && inputs
            .listed
            .iter()
            .any(|(_, f)| f.as_ref().is_some_and(|f| f.0 == previous.ifindex))
    {
        selected = Some(Selected {
            usable: false,
            v4: false,
            v6: false,
            ..previous.clone()
        });
    }
    for (given, found) in &inputs.excluded {
        let name = label(given, found.as_ref());
        if !inputs.listed.iter().any(|(g, _)| g == given) {
            unused.push((name, Unused::Excluded));
        }
    }
    let mut denied = inputs.denied.clone();
    for (_, found) in &inputs.excluded {
        if let Some((index, name)) = found
            && !denied.iter().any(|d| d.0 == *index)
        {
            denied.push((*index, name.clone(), Unused::Excluded));
        }
    }
    // A list with nothing usable or kept blocks, as does an exclusion with no way around.
    let mut blocked = selected.is_none() && !inputs.listed.is_empty();
    let mut vpn = Vec::new();
    if inputs.listed.is_empty() {
        let way;
        (way, vpn) = way_out(inputs, &excluded);
        (selected, blocked) = match way {
            Around::Unneeded => (None, false),
            Around::Via(via) => (Some(via), false),
            Around::Blocked => (None, true),
        };
    }
    // Endpoints only where replies leave: a peer reaching a standby interface would get
    // answers from the selected one.
    let endpoints =
        (!inputs.listed.is_empty()).then(|| selected.iter().map(|s| s.ifindex).collect());
    Selection {
        listed: inputs.listed.iter().map(|(g, _)| g.clone()).collect(),
        selected,
        unused,
        endpoints,
        denied,
        blocked,
        vpn,
    }
}

enum Around {
    Unneeded,
    Via(Selected),
    Blocked,
}

// No tunnel in a tunnel: steers main's default around unlisted VPNs while another way out exists.
// Second value: the VPNs that stay the underlay.
fn way_out(inputs: &Inputs, excluded: &[u32]) -> (Around, Vec<u32>) {
    let vpns: Vec<u32> = inputs
        .links
        .iter()
        .filter(|l| netlink::is_vpn_link(l.1, l.2) && !netlink::is_clat(l.0, &inputs.addresses))
        .filter(|l| !excluded.contains(&l.0) && !inputs.tunnels.contains(&l.0))
        .map(|l| l.0)
        .collect();
    let mut avoid = excluded.to_vec();
    avoid.extend(&vpns);
    match around(inputs, &avoid) {
        Around::Blocked if !vpns.is_empty() => match around(inputs, excluded) {
            // Main's default stays: the VPNs it leads through are the underlay, on the
            // route alone, not one that only reaches a site or has a side table's default.
            Around::Unneeded => {
                let best = main_best(inputs);
                let carries = |vpn: &u32| best.contains(vpn);
                (Around::Unneeded, vpns.into_iter().filter(carries).collect())
            }
            way => (way, Vec::new()),
        },
        way => (way, Vec::new()),
    }
}

fn defaults(inputs: &Inputs) -> impl Iterator<Item = &RouteEntry> {
    inputs.routes.iter().filter(|r| {
        r.is_default()
            && inputs.family.allows(r.prefix.addr().is_ipv6())
            && !ermine_core::instance::owns_table(r.table)
    })
}

// The links main's default and covering routes leave through.
fn main_best(inputs: &Inputs) -> Vec<u32> {
    let mut out = Vec::new();
    for v6 in [false, true] {
        let main = || {
            defaults(inputs)
                .filter(move |r| r.table == TABLE_MAIN && r.prefix.addr().is_ipv6() == v6)
        };
        let best = main().map(|r| r.metric).min();
        out.extend(main().filter(|r| Some(r.metric) == best).map(|r| r.oif));
    }
    out.extend(
        (inputs.routes.iter())
            .filter(|r| r.table == TABLE_MAIN && r.is_covering())
            .filter(|r| inputs.family.allows(r.prefix.addr().is_ipv6()))
            .map(|r| r.oif),
    );
    out
}

// No list, but main leads through an excluded device: the usable interface with the best default
// elsewhere. The caller fills in its name.
fn around(inputs: &Inputs, excluded: &[u32]) -> Around {
    let defaults = || defaults(inputs);
    if !main_best(inputs).iter().any(|oif| excluded.contains(oif)) {
        return Around::Unneeded;
    }
    let Some((_, ifindex, (v4, v6))) = defaults()
        .filter(|r| !excluded.contains(&r.oif) && !inputs.tunnels.contains(&r.oif))
        .filter_map(|r| {
            let families = usable(
                r.oif,
                &inputs.links,
                &inputs.addresses,
                &inputs.routes,
                inputs.family,
            )
            .ok()?;
            Some(((r.table != TABLE_MAIN, r.metric), r.oif, families))
        })
        .min_by_key(|c| (c.0, c.1))
    else {
        return Around::Blocked;
    };
    Around::Via(Selected {
        ifindex,
        name: String::new(),
        position: 0,
        usable: true,
        v4,
        v6,
    })
}

struct Selector {
    config: Config,
    previous: Option<Selected>,
    view: Option<(Instant, View)>,
    view_dirty: bool,
    view_failures: u32,
    carried: Vec<(u32, IpAddr)>,
}

impl Selector {
    fn new(config: Config) -> Self {
        Selector {
            config,
            previous: None,
            view: None,
            view_dirty: true,
            view_failures: 0,
            carried: Vec::new(),
        }
    }

    fn wanted(&self) -> bool {
        !self.config.interfaces.is_empty()
            || !self.config.exclude.is_empty()
            || QUERY.get().is_some()
    }

    fn device(&self, given: &str, at: usize) -> Option<(u32, String)> {
        if let Ok(index) = netlink::ifindex(given) {
            return Some((index, given.to_owned()));
        }
        let name = self.view.as_ref()?.1.resolved.get(at)?.clone()?;
        netlink::ifindex(&name).ok().map(|index| (index, name))
    }

    fn answered(&mut self, now: Instant, answer: Option<View>) {
        if let Some(view) = answer {
            self.view_dirty = view.unread;
            self.view_failures = if view.unread {
                self.view_failures.saturating_add(1)
            } else {
                0
            };
            self.view = Some((now, view));
        } else {
            // Keep the last answer and stay dirty: ask again after the backoff.
            let last = self.view.take().map_or_default(|(_, view)| view);
            self.view = Some((now, last));
            self.view_failures = self.view_failures.saturating_add(1);
        }
    }

    // Only on a link or address change or a kick, at most every 5 s. A name with no device gets one
    // with a link event.
    fn asks(&self, now: Instant) -> bool {
        self.view_dirty && self.next_ask().is_none_or(|at| now >= at)
    }

    fn next_ask(&self) -> Option<Instant> {
        let shift = self.view_failures.saturating_sub(1).min(3);
        let wait = (ASK_EVERY * (1 << shift)).min(BACKSTOP);
        self.view.as_ref().map(|(at, _)| *at + wait)
    }

    // Before the first evaluation succeeds: a list or exclusion blocks, nothing is known.
    fn unknown(&self) -> Option<Selection> {
        let listed = &self.config.interfaces;
        (!listed.is_empty() || !self.config.exclude.is_empty()).then(|| Selection {
            listed: listed.clone(),
            endpoints: (!listed.is_empty()).then(Vec::new),
            blocked: true,
            ..Selection::default()
        })
    }

    #[cold]
    fn evaluate(&mut self, now: Instant, ask: bool) -> io::Result<()> {
        let links = netlink::links()?;
        let addresses = netlink::addresses()?;
        let mut routes = netlink::routes(AF_INET)?;
        // A host without IPv6 has no IPv6 routes to dump.
        routes.extend(netlink::routes(AF_INET6).unwrap_or_default());
        if ask && let Some(query) = QUERY.get() {
            let names: Vec<String> = self
                .config
                .interfaces
                .iter()
                .chain(&self.config.exclude)
                .cloned()
                .collect();
            let devices = devices(&links, &addresses);
            self.answered(now, query(&names, &devices));
        }
        let find = |names: &[String], from: usize| -> Vec<(String, Option<(u32, String)>)> {
            (from..)
                .zip(names)
                .map(|(at, given)| (given.clone(), self.device(given, at)))
                .collect()
        };
        let listed = find(&self.config.interfaces, 0);
        let excluded = find(&self.config.exclude, listed.len());
        let mut tunnels = crate::routing::exit_tunnels();
        tunnels.extend(
            ours(&self.config.tun)
                .iter()
                .filter_map(|name| netlink::ifindex(name).ok()),
        );
        let denied = self.view.as_ref().map_or_default(|(_, view)| {
            view.denied
                .iter()
                .filter_map(|(name, why)| {
                    netlink::ifindex(name).ok().map(|i| (i, name.clone(), *why))
                })
                .collect()
        });
        let inputs = Inputs {
            links,
            addresses,
            routes,
            listed,
            excluded,
            tunnels,
            denied,
            family: ermine_core::settings::underlay_family(),
        };
        let mut selection = select(&inputs, self.previous.as_ref());
        if let Some(s) = selection.selected.as_mut().filter(|s| s.name.is_empty()) {
            if let Some(name) = netlink::interface_name(s.ifindex)? {
                s.name = format!("{name:?}");
            } else {
                (selection.selected, selection.blocked) = (None, true);
            }
        }
        let carried = carrying(&inputs, &selection);
        let lost = self.carried.iter().any(|a| !carried.contains(a));
        self.carried = carried;
        self.previous.clone_from(&selection.selected);
        // A new address on the same device (DHCP, PPP): connections from the old one are dead.
        if !publish(selection, lost) && lost {
            tracing::info!("underlay: an address of the underlay went away; reconnecting");
            ermine_core::selection::address_lost();
            changed();
        }
        Ok(())
    }
}

fn carrying(inputs: &Inputs, selection: &Selection) -> Vec<(u32, IpAddr)> {
    let by = |index: u32| match &selection.selected {
        Some(s) => s.ifindex == index,
        None => {
            !inputs.tunnels.contains(&index)
                && inputs
                    .routes
                    .iter()
                    .any(|r| r.oif == index && r.is_default())
        }
    };
    inputs
        .addresses
        .iter()
        .filter(|(index, net)| global(net.addr()) && by(*index))
        .map(|(index, net)| (*index, net.addr()))
        .collect()
}

// Our TUN, the other instances' from their slot locks, and tailscaled's.
fn ours(tun: &str) -> Vec<String> {
    let mut out = crate::routing::siblings(tun);
    out.push(tun.to_owned());
    out
}

// Kernel devices up with an address beyond the link, for the manager to map. One down or without
// carrier is unusable whatever it says (ndm's own `ezcfg0` holds an address while down).
fn devices(links: &[(u32, u32, u32)], addresses: &[(u32, IpNet)]) -> Vec<(String, Vec<IpAddr>)> {
    let running = |index: u32| {
        links
            .iter()
            .any(|l| l.0 == index && l.1 & (IFF_UP | IFF_RUNNING) == IFF_UP | IFF_RUNNING)
    };
    let mut out: Vec<(u32, Vec<IpAddr>)> = Vec::new();
    for (index, net) in addresses
        .iter()
        .filter(|(i, n)| global(n.addr()) && running(*i))
    {
        match out.iter_mut().find(|d| d.0 == *index) {
            Some(device) => device.1.push(net.addr()),
            None => out.push((*index, vec![net.addr()])),
        }
    }
    out.into_iter()
        .filter_map(|(index, ips)| {
            let name = netlink::interface_name(index).ok()??;
            Some((format!("{name:?}"), ips))
        })
        .collect()
}

#[cold]
// `lost`: an address in use went away.
fn publish(selection: Selection, lost: bool) -> bool {
    let before = ermine_core::settings::underlay_selection();
    let text = describe(&selection);
    if before.as_ref().map(describe).as_deref() != Some(text.as_str()) {
        tracing::info!("underlay: {text}");
    }
    let moved = ermine_core::selection::set_selection(selection);
    if moved {
        crate::routing::kick();
        if lost || ermine_core::underlay::binds() {
            changed();
        }
    }
    moved
}

pub(crate) fn changed() {
    for hook in &*lock(&ON_CHANGE) {
        hook();
    }
}

pub fn describe(s: &Selection) -> String {
    let family = ermine_core::settings::underlay_family();
    let mut out = match &s.selected {
        Some(sel) if s.listed.is_empty() => format!("{}, around the excluded", sel.name),
        Some(sel) => {
            let state = if sel.usable { "" } else { ", not usable, kept" };
            format!(
                "{} (listed {} of {}{state})",
                sel.name,
                sel.position + 1,
                s.listed.len()
            )
        }
        None => s.blocked_reason().unwrap_or("any interface").to_owned(),
    };
    if family != UnderlayFamily::Any {
        let _ = write!(out, ", family {}", family.as_str());
    }
    for (name, why) in &s.unused {
        let _ = write!(out, "; {name}: {}", why.as_str());
    }
    out
}

/// Evaluates once, then follows netlink changes on `er-underlay`. `None` when nothing
/// asks for a selection: no list, no exclusions, no manager.
pub fn spawn(config: Config) -> io::Result<Option<Guard>> {
    let mut selector = Selector::new(config);
    if !selector.wanted() {
        return Ok(None);
    }
    let names_need_it = selector
        .config
        .interfaces
        .iter()
        .chain(&selector.config.exclude)
        .any(|name| netlink::ifindex(name).is_err());
    if let Err(error) = selector.evaluate(Instant::now(), names_need_it) {
        tracing::warn!("underlay: {error}");
        if let Some(blocked) = selector.unknown() {
            publish(blocked, false);
        }
    }
    let stop = Arc::new(Stop::new()?);
    *lock(&KICK) = Some(Arc::clone(&stop));
    Guard::spawn("er-underlay", stop, move |stop| run(selector, stop)).map(Some)
}

// A failed dump leaves the last ask in the past: only a future one counts, or it spins.
fn next_due(now: Instant, retry: Option<Instant>, view: Option<Instant>) -> Option<Instant> {
    [retry, view.filter(|&at| at > now)]
        .into_iter()
        .flatten()
        .min()
}

// Drain before the swap: a kick after the drain stays readable for the next poll.
fn take_kick(wake: &Wake, readable: bool) -> bool {
    if readable {
        wake.drain();
    }
    KICKED.swap(false, Ordering::AcqRel)
}

#[cold]
fn run(mut selector: Selector, stop: &Stop) {
    let mut monitor = None;
    let mut buf = vec![0; 16 * 1024];
    let mut seen = netlink::LinkSet::new();
    let now = Instant::now();
    let mut last = now;
    let mut due = Some(now);
    let mut backstop = now + BACKSTOP;
    let mut spin = ermine_core::poll::Spin::new("er-underlay");
    let mut retry = ermine_core::backoff::Backoff::new(RETRY, BACKSTOP);
    let mut reopen = ermine_core::backoff::Backoff::new(RETRY, BACKSTOP);
    let mut reopen_at = now;
    while !stop.requested() {
        if monitor.is_none() && Instant::now() >= reopen_at {
            match netlink::monitor() {
                Ok(m) => {
                    monitor = Some(m);
                    seen = netlink::LinkSet::new();
                    selector.view_dirty = true;
                    due = Some(Instant::now());
                }
                Err(e) => {
                    tracing::warn!("underlay: no change notifications: {e}");
                    reopen_at = Instant::now() + reopen.step();
                }
            }
        }
        let now = Instant::now();
        let blind = monitor.is_none();
        if due.is_some_and(|d| now >= d) || blind && now >= backstop {
            let ask = selector.asks(now);
            let failed = selector
                .evaluate(now, ask)
                .inspect_err(|e| {
                    if !ermine_core::helper::stopping() {
                        tracing::warn!("underlay: {e}");
                    }
                })
                .is_err();
            last = now;
            backstop = now + BACKSTOP;
            if !failed {
                retry.reset();
            }
            let again = failed.then(|| now + retry.step());
            let view = (selector.view_dirty && QUERY.get().is_some()).then(|| selector.next_ask());
            due = next_due(now, again, view.flatten());
        }
        let until = if blind {
            Some(due.unwrap_or(backstop).min(backstop).min(reopen_at))
        } else {
            due
        };
        let waiting = Instant::now();
        let ready = crate::follow::wait(&stop.wake, monitor.as_ref(), until);
        let (relevant, links) = match &monitor {
            Some(m) if ready.events => netlink::drain_news(m, |_| false, &mut buf, &mut seen),
            _ => (false, false),
        };
        if ready.failed {
            monitor = None;
            reopen_at = Instant::now() + reopen.step();
        } else if ready.events {
            reopen.reset();
        }
        // The view changes with links and addresses, or as `kick` reports; not with routes.
        let kicked = take_kick(&stop.wake, ready.woken);
        spin.waited(waiting, ready.events || kicked);
        selector.view_dirty |= links || kicked;
        if relevant || kicked {
            let soon = (Instant::now() + Duration::from_millis(50)).max(last + DEBOUNCE);
            sooner(&mut due, soon);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::net;

    #[test]
    fn a_lost_address_reconnects_when_the_selection_moves_too() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static CALLS: AtomicU32 = AtomicU32::new(0);
        on_change(|| {
            CALLS.fetch_add(1, Ordering::Relaxed);
        });
        let vpn = |index| Selection {
            vpn: vec![index],
            ..Selection::default()
        };
        publish(Selection::default(), false);
        assert!(publish(vpn(7), false));
        assert_eq!(CALLS.load(Ordering::Relaxed), 0);
        assert!(publish(vpn(8), true));
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    }

    fn default(table: u32, oif: u32, v6: bool) -> RouteEntry {
        crate::testing::entry(if v6 { "::/0" } else { "0.0.0.0/0" }, table, oif, 100)
    }
    const UP: u32 = IFF_UP | IFF_RUNNING;

    fn host() -> Inputs {
        Inputs {
            links: vec![(2, UP, 1), (3, UP, 512), (4, UP, 1), (9, UP, 0xfffe)],
            addresses: vec![
                (2, net("192.168.77.40/24")),
                (2, net("fe80::1/64")),
                (2, net("2001:db8::140/64")),
                (3, net("10.64.0.7/32")),
                (4, net("192.168.1.1/24")),
                (9, net("100.64.0.1/32")),
            ],
            routes: vec![
                default(254, 2, false),
                default(16386, 2, false),
                default(16386, 2, true),
                default(16390, 3, false),
                default(254, 9, false),
            ],
            listed: vec![
                ("eth3".into(), Some((2, "eth3".into()))),
                ("ppp0".into(), Some((3, "ppp0".into()))),
            ],
            excluded: Vec::new(),
            tunnels: vec![9],
            denied: Vec::new(),
            family: UnderlayFamily::Any,
        }
    }

    #[test]
    fn the_carried_addresses_are_the_selections_else_the_defaults_devices() {
        let h = host();
        let ip = |s: &str| net(s).addr();
        let selected = select(&h, None);
        assert_eq!(
            carrying(&h, &selected),
            vec![(2, ip("192.168.77.40/24")), (2, ip("2001:db8::140/64"))]
        );
        let any = Selection::default();
        let mut found = carrying(&h, &any);
        found.sort();
        assert_eq!(
            found,
            vec![
                (2, ip("192.168.77.40/24")),
                (2, ip("2001:db8::140/64")),
                (3, ip("10.64.0.7/32")),
            ]
        );
    }

    #[test]
    fn the_first_usable_listed_interface_wins_and_others_say_why() {
        let mut h = host();
        let s = select(&h, None);
        let sel = s.selected.clone().unwrap_or_else(|| Selected {
            ifindex: 0,
            name: String::new(),
            position: 9,
            usable: false,
            v4: false,
            v6: false,
        });
        assert_eq!((sel.ifindex, sel.position, sel.usable), (2, 0, true));
        assert!(sel.v4 && sel.v6);
        assert_eq!(s.unused, [("ppp0".to_owned(), Unused::Standby)]);
        assert_eq!(s.endpoints, Some(vec![2]));
        h.links[0].1 = IFF_UP;
        let s = select(&h, s.selected.as_ref());
        assert_eq!(s.selected.as_ref().map(|s| s.ifindex), Some(3));
        assert_eq!(s.unused, [("eth3".to_owned(), Unused::NoCarrier)]);
        assert_eq!(s.endpoints, Some(vec![3]));
        h.links[0].1 = UP;
        assert_eq!(
            select(&h, s.selected.as_ref()).selected.map(|s| s.ifindex),
            Some(2)
        );
    }

    #[test]
    fn an_exclusion_alone_steers_around_the_excluded_default() {
        let mut h = host();
        h.listed.clear();
        h.excluded = vec![("eth3".into(), Some((2, "eth3".into())))];
        let s = select(&h, None);
        let sel = s.selected.as_ref().map(|s| (s.ifindex, s.v4, s.v6));
        assert_eq!(sel, Some((3, true, false)));
        assert_eq!(s.endpoints, None);
        assert_eq!(s.denied, [(2, "eth3".to_owned(), Unused::Excluded)]);
        h.excluded = vec![("ppp0".into(), Some((3, "ppp0".into())))];
        let s = select(&h, None);
        assert_eq!((s.selected, s.blocked), (None, false));
        h.excluded = vec![("eth3".into(), Some((2, "eth3".into())))];
        h.routes.retain(|r| r.oif != 3);
        let s = select(&h, None);
        assert_eq!((s.selected.clone(), s.blocked), (None, true));
        assert!(describe(&s).starts_with("blocked: no usable interface outside the excluded"));
    }

    #[test]
    fn nothing_usable_keeps_the_last_choice_never_an_unlisted_one() {
        let mut h = host();
        let first = select(&h, None).selected;
        h.links[0].1 = 0;
        h.routes.retain(|r| r.oif != 3);
        let s = select(&h, first.as_ref());
        let kept = s.selected.as_ref().map(|s| (s.ifindex, s.usable));
        assert_eq!(kept, Some((2, false)));
        assert_eq!(
            s.unused,
            [
                ("eth3".to_owned(), Unused::Down),
                ("ppp0".to_owned(), Unused::NoDefault)
            ]
        );
        assert!(!s.blocked);
        let s = select(&h, None);
        assert_eq!((s.selected.clone(), s.blocked), (None, true));
        assert_eq!(s.endpoints, Some(Vec::new()));
        assert!(describe(&s).starts_with("blocked: none of the listed interfaces is usable;"));
        let mut h = host();
        h.listed = vec![("wan2".into(), None)];
        let s = select(&h, first.as_ref());
        assert_eq!((s.selected, s.blocked), (None, true));
    }

    #[test]
    fn a_last_choice_now_excluded_or_a_tunnel_is_not_kept() {
        let mut h = host();
        let first = select(&h, None).selected;
        assert_eq!(first.as_ref().map(|s| s.ifindex), Some(2));
        h.routes.retain(|r| r.oif != 3);
        h.excluded = vec![("wan".into(), Some((2, "eth3".into())))];
        let s = select(&h, first.as_ref());
        assert_eq!((s.selected, s.blocked), (None, true));
        h.excluded.clear();
        h.tunnels.push(2);
        let s = select(&h, first.as_ref());
        assert_eq!((s.selected, s.blocked), (None, true));
    }

    #[test]
    fn family_policy_needs_an_address_and_a_default_of_that_family() {
        let mut h = host();
        h.family = UnderlayFamily::Ipv6;
        let s = select(&h, None);
        let sel = s.selected.as_ref().map(|s| (s.ifindex, s.v4, s.v6));
        assert_eq!(sel, Some((2, false, true)));
        assert_eq!(s.unused, [("ppp0".to_owned(), Unused::NoAddress)]);
        h.routes.retain(|r| !r.prefix.addr().is_ipv6());
        assert_eq!(
            usable(2, &h.links, &h.addresses, &h.routes, h.family),
            Err(Unused::NoDefault)
        );
        h.routes.push(default(52, 2, true));
        h.routes
            .push(default(crate::routing::TABLE_UNDERLAY, 2, true));
        assert_eq!(
            usable(2, &h.links, &h.addresses, &h.routes, h.family),
            Err(Unused::NoDefault)
        );
    }

    #[test]
    fn excluded_and_tunnels_are_never_candidates_or_endpoints() {
        let mut h = host();
        h.listed
            .insert(0, ("ermine0".into(), Some((9, "ermine0".into()))));
        h.excluded = vec![
            ("eth3".into(), Some((2, "eth3".into()))),
            ("br0".into(), Some((4, "br0".into()))),
            ("gone0".into(), None),
        ];
        let s = select(&h, None);
        assert_eq!(s.selected.as_ref().map(|s| s.ifindex), Some(3));
        assert_eq!(
            s.unused,
            [
                ("ermine0".to_owned(), Unused::Tunnel),
                ("eth3".to_owned(), Unused::Excluded),
                ("br0".to_owned(), Unused::Excluded),
                ("gone0".to_owned(), Unused::Excluded),
            ]
        );
        assert_eq!(s.endpoints, Some(vec![3]));
        let denied: Vec<u32> = s.denied.iter().map(|d| d.0).collect();
        assert_eq!(denied, [2, 4]);
        h.listed.clear();
        let s = select(&h, None);
        assert_eq!(s.selected.map(|s| s.ifindex), Some(3));
        assert_eq!(s.endpoints, None);
        assert_eq!(s.denied.len(), 2);
    }

    #[test]
    fn a_multipath_default_with_an_excluded_hop_is_steered_around() {
        let mut h = host();
        h.listed.clear();
        h.routes = vec![default(254, 2, false), default(254, 4, false)];
        assert_eq!(select(&h, None).selected, None);
        h.excluded = vec![("eth1".into(), Some((4, "eth1".into())))];
        let s = select(&h, None);
        assert_eq!(s.selected.map(|s| s.ifindex), Some(2));
        assert!(!s.blocked);
    }

    #[test]
    fn a_default_through_another_vpn_is_steered_around_unless_it_is_the_only_one() {
        const P2P: u32 = 0x10;
        let mut h = Inputs {
            links: vec![
                (3, UP | P2P, 512),
                (5, UP | P2P, 0xfffe),
                (9, UP | P2P, 0xfffe),
            ],
            addresses: vec![
                (3, net("9.9.9.86/32")),
                (5, net("fd00:52::/64")),
                (9, net("100.64.0.1/32")),
            ],
            routes: vec![default(254, 3, false), default(254, 5, true)],
            tunnels: vec![9],
            family: UnderlayFamily::Any,
            ..Inputs::default()
        };
        let s = select(&h, None);
        let via = s.selected.as_ref().map(|s| (s.ifindex, s.v4, s.v6));
        assert_eq!(via, Some((3, true, false)));
        assert!(!s.blocked);
        assert_eq!(s.vpn, [0_u32; 0]);
        h.routes = vec![default(254, 9, false), default(16386, 3, false)];
        let s = select(&h, None);
        assert_eq!((s.selected, s.vpn), (None, Vec::new()));
        // The VPN is the only way out: it stays the underlay, nothing blocks. A second
        // VPN that only reaches a site stays a tunnel.
        h.links.push((6, UP | P2P, 0xfffe));
        h.addresses.push((6, net("fd00:6::1/64")));
        h.routes = vec![default(254, 5, true)];
        let s = select(&h, None);
        assert_eq!((s.selected, s.blocked), (None, false));
        assert_eq!(s.vpn, [5]);
        h.routes = vec![default(254, 5, true), default(16386, 6, true)];
        assert_eq!(select(&h, None).vpn, [5]);
        h.addresses.retain(|a| a.0 != 5);
        h.routes = vec![default(254, 5, true)];
        assert_eq!(select(&h, None).vpn, [5]);
        h.addresses.push((5, net("10.5.0.2/32")));
        assert_eq!(select(&h, None).vpn, [5]);
        h.addresses.retain(|a| a.0 != 5);
        h.addresses.push((5, net("fd00:52::/64")));
        h.excluded = vec![("ppp0".into(), Some((3, "ppp0".into())))];
        h.routes = vec![default(254, 3, false), default(16386, 5, true)];
        let s = select(&h, None);
        assert_eq!(s.selected.as_ref().map(|s| s.ifindex), Some(5));
        assert_eq!(s.vpn, [0_u32; 0]);
        h.excluded.clear();
        h.routes = vec![default(254, 5, true)];
        h.listed = vec![("t2s2".into(), Some((5, "t2s2".into())))];
        let s = select(&h, None);
        assert_eq!(s.selected.map(|s| s.ifindex), Some(5));
    }

    #[test]
    fn a_clat_is_not_steered_around() {
        let mut h = host();
        h.listed.clear();
        h.links.push((5, UP | 0x10, 0xfffe));
        h.addresses.push((5, net("192.0.0.1/32")));
        h.routes = vec![default(254, 2, true), default(254, 5, false)];
        assert_eq!(select(&h, None), Selection::default());
    }

    #[test]
    fn a_vpn_with_covering_routes_is_steered_around_unless_it_is_the_only_way() {
        const P2P: u32 = 0x10;
        let vpn = |prefix| crate::testing::entry(prefix, 254, 5, 0);
        let mut h = host();
        h.listed.clear();
        h.links.push((5, UP | P2P, 0xfffe));
        h.addresses.push((5, net("10.8.0.2/24")));
        h.routes = vec![default(254, 2, false), vpn("0.0.0.0/1"), vpn("128.0.0.0/1")];
        assert_eq!(select(&h, None).selected.map(|s| s.ifindex), Some(2));
        h.family = UnderlayFamily::Ipv6;
        assert_eq!(select(&h, None).selected, None);
        h.family = UnderlayFamily::Any;
        // The WAN has no address, then no default: the VPN stays the way out.
        h.addresses.retain(|a| a.0 != 2);
        for _ in 0..2 {
            let s = select(&h, None);
            assert_eq!((s.selected, s.blocked, s.vpn), (None, false, vec![5]));
            h.routes.retain(|r| r.oif != 2);
        }
        h.excluded = vec![("vpn0".into(), Some((5, "vpn0".into())))];
        let s = select(&h, None);
        assert_eq!((s.selected, s.blocked), (None, true));
        // A route to a site is no way out.
        h.routes = vec![default(254, 2, false), vpn("10.0.0.0/8")];
        let s = select(&h, None);
        assert_eq!((s.selected, s.blocked), (None, false));
    }

    #[test]
    fn a_restriction_blocks_until_the_first_evaluation_succeeds() {
        let mut s = Selector::new(Config::default());
        assert_eq!(s.unknown(), None);
        s.config.exclude = vec!["wan".into()];
        let u = s.unknown();
        assert_eq!(
            u.as_ref().map(|u| (u.blocked, u.endpoints.clone())),
            Some((true, None))
        );
        s.config.interfaces = vec!["eth1".into()];
        let u = s.unknown();
        assert_eq!(
            u.as_ref().map(|u| (u.blocked, u.endpoints.clone())),
            Some((true, Some(Vec::new())))
        );
        assert!(u.is_some_and(|u| u.selected.is_none()));
    }

    #[test]
    fn an_unresolved_name_waits_for_a_link_change_not_the_clock() {
        let mut s = Selector::new(Config::default());
        let t0 = Instant::now();
        s.answered(t0, Some(View::default()));
        let later = t0 + BACKSTOP;
        assert!(!s.asks(later));
        s.view_dirty = true;
        assert!(s.asks(later));
        let unread = View {
            unread: true,
            ..View::default()
        };
        s.answered(t0, Some(unread));
        assert!(!s.asks(t0) && s.asks(later));
    }

    #[test]
    fn a_failed_query_is_retried_with_backoff() {
        let mut s = Selector::new(Config::default());
        let t0 = Instant::now();
        let view = View {
            resolved: vec![Some("eth3".into())],
            denied: Vec::new(),
            ..View::default()
        };
        s.answered(t0, Some(view.clone()));
        assert!(!s.view_dirty);
        assert_eq!(s.next_ask(), Some(t0 + ASK_EVERY));
        s.view_dirty = true;
        let waits: Vec<Duration> = (0..5)
            .map(|_| {
                s.answered(t0, None);
                s.next_ask().map_or(Duration::ZERO, |at| at - t0)
            })
            .collect();
        assert!(s.view_dirty);
        assert_eq!(s.view.as_ref().map(|n| &n.1), Some(&view));
        let secs: Vec<u64> = waits.iter().map(Duration::as_secs).collect();
        assert_eq!(secs, [5, 10, 20, 30, 30]);
        s.answered(t0, Some(view));
        assert!(!s.view_dirty);
        assert_eq!(s.next_ask(), Some(t0 + ASK_EVERY));
    }

    #[test]
    fn a_failed_dump_with_an_ask_overdue_waits_for_its_retry() {
        let now = Instant::now();
        let past = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        let retry = Some(now + RETRY);
        assert_eq!(next_due(now, retry, Some(past)), retry);
        assert_eq!(
            next_due(now, None, Some(now + ASK_EVERY)),
            Some(now + ASK_EVERY)
        );
        assert_eq!(next_due(now, retry, Some(now + ASK_EVERY)), retry);
        assert_eq!(next_due(now, None, None), None);
    }

    #[test]
    fn a_kick_is_taken_once_and_the_wake_blocks_again() {
        use ermine_core::poll::{PollFd, PollFlags, Timespec, poll};
        let wake = Wake::new().unwrap();
        let ready = |wake: &Wake| {
            let mut fds = [PollFd::new(wake.fd(), PollFlags::IN)];
            let zero = Timespec::default();
            poll(&mut fds, Some(&zero)).unwrap_or(0) > 0
        };
        KICKED.store(true, Ordering::Release);
        wake.wake();
        assert!(ready(&wake));
        assert!(take_kick(&wake, true));
        // A wake left readable would make the loop spin.
        assert!(!ready(&wake));
        assert!(!take_kick(&wake, false));
    }

    #[test]
    fn a_resolved_name_is_labelled_with_its_device() {
        let mut h = host();
        h.listed = vec![
            ("ISP".into(), Some((2, "eth3".into()))),
            ("wan2".into(), None),
        ];
        let s = select(&h, None);
        assert_eq!(s.selected.map(|s| s.name), Some("eth3".to_owned()));
        assert_eq!(s.unused, [("wan2".to_owned(), Unused::Missing)]);
        assert_eq!(s.listed, ["ISP", "wan2"]);
        let text = describe(&select(&host(), None));
        assert_eq!(text, "eth3 (listed 1 of 2); ppp0: standby");
    }
}
