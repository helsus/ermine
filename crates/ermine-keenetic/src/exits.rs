//! `--keenetic-exits`: one `OpkgTunN` per exit node, for connection policies.
// RAM config only. An interface is never removed: without its peer it is down and keeps its mapping
// and bindings.
use super::health::{self, Area, Backoff};
use super::{Init, NAME_LIMIT, Ndmc, Runner, clean, valid_name};
use crate::rewrites::Rewrites;
use ermine_control::{Peer, Snapshot};
use ermine_core::poll::sooner;
use ermine_core::state::sibling;
use ermine_dns::config::Upstream;
use ermine_io::tun::exit_nat::{self, Flow};
use ermine_net::firewall::tables::Tables;
use ermine_net::netlink::{
    self, AF_INET, AF_INET6, IfName, Op, RouteKind, Rule, RuleAction, Special,
};
use ipnet::IpNet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[path = "exit_dns.rs"]
mod exit_dns;
use crate::kdns::backend::{ExitNat, NatTarget};
use crate::kdns::plan;
#[path = "exit_host.rs"]
mod remote;
pub use remote::{DOMAIN as HELPER_DOMAIN, recover as helper_recover, serve as helper_session};

pub const MAX_EXITS: usize = 8;
// The highest OpkgTun number of an exit; at most `BANDS` of them are mapped at a time.
pub(super) const MAX_N: u32 = 99;
const MAX_NETWORK: usize = 16;
// The manager's sleep step without an eventfd.
const TICK: Duration = Duration::from_millis(500);
// Leaves the engine time to probe a lost exit.
const LOST_CHECK: Duration = Duration::from_secs(5);
const CONTACT_SLACK: Duration = Duration::from_millis(50);
// An exit lost again soon after a return stays down for twice this, doubling per return until it
// was up for `FLAP_FORGET`.
const FLAP_HOLD: Duration = Duration::from_secs(10);
const FLAP_HOLD_MAX: Duration = Duration::from_mins(5);
const FLAP_FORGET: Duration = Duration::from_mins(10);
// A burst is told once, this long after its last change, at most `NOTE_CAP` after its first.
const NOTE_SETTLE: Duration = Duration::from_millis(200);
const NOTE_CAP: Duration = Duration::from_secs(1);
// Lost NAT rules come back at once, but at most this often until the burst settles.
const NAT_PACE: Duration = Duration::from_millis(250);
// Without ndm's netfilter hook, polls NAT table sizes; without a netlink monitor, keeps the kernel
// side.
const NAT_POLL: Duration = Duration::from_millis(500);
const MONITORLESS_KEEP: Duration = Duration::from_secs(5);
// News of the exit watch: the kernel side moved, or ndm's policies did. `NOTE_CHECK` and
// `NOTE_CHURN` stay inside: the policies may have changed, or one's table was rewritten.
const NOTE_KERNEL: u8 = 1;
const NOTE_POLICY: u8 = 2;
const NOTE_CHECK: u8 = 4;
const NOTE_CHURN: u8 = 8;
// A change in no known policy counts only if it lasts this long, which ndm's probe does not.
const POLICY_CONFIRM: Duration = Duration::from_secs(2);
// ndm's probe: every 25 s it adds and deletes rules for this mark and a route in table 4096.
const PROBE_MARK: u32 = 0x0fff_faaa;
const PROBE_PREFS: [u32; 2] = [100, 101];
const PROBE_PREFIX: IpNet = IpNet::new_assert(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)),
    32,
);
// Not again so soon: if the entry was just removed, something else refuses the packets.
// A forged packet can cost another LAN host its entry, so this also bounds the removals.
const FORGET_REPEAT: Duration = Duration::from_secs(10);
// Between two looks at the refused flows, 16 at a time: the helper takes 64 a second.
const FORGET_PACE: Duration = Duration::from_millis(250);
// Ahead of ndm's policy rules, from 100: the policy's own routes but the default, then the exit.
// For `PREF_LAN` see `lan_rules`.
pub(crate) const PREF_LAN: u32 = 96;
pub(crate) const PREF_LAN_END: u32 = 97;
const PREF_POLICY: u32 = 98;
const PREF_EXIT: u32 = 99;
// After every tunnel rule, before main. Two per instance.
const PREF_SOURCE: u32 = 32000;
const TABLE_BASE: u32 = 5300;
// Longer than the engine's handshake probe with its retries.
const CONTACT_WINDOW: Duration = Duration::from_secs(45);
const TABLE_MAIN: u32 = 254;
// Target of DNS without a resolver: it enters the tunnel and ends there.
const NO_RESOLVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);
const NO_RESOLVER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53);
// IPv6 only: all exits translate to one address, and conntrack ignores the ingress device, so
// disjoint source ports keep exit A out of a flow through exit B.
const BANDS: u32 = 16;
const BAND_BASE: u32 = 1024;
const BAND_SIZE: u32 = (65536 - BAND_BASE) / BANDS;
const _: () = assert!(MAX_EXITS <= BANDS as usize && BANDS <= MAX_N);

pub fn ports(n: u32) -> (u16, u16) {
    let low = BAND_BASE + band(n) * BAND_SIZE;
    (
        u16::try_from(low).unwrap_or(u16::MAX),
        u16::try_from(low + BAND_SIZE - 1).unwrap_or(u16::MAX),
    )
}

fn band(n: u32) -> u32 {
    n.saturating_sub(1) % BANDS
}

/// Hands the engine a device: peer id, IPv6 port band, own IPv4 address. False before the first
/// network map.
pub type Attach<'a> = &'a dyn Fn(i64, (u16, u16), Ipv4Addr, ermine_io::tun::ExitQueue) -> bool;

struct Config {
    names: Vec<String>,
    ndmc: PathBuf,
    main: String,
    mapping: PathBuf,
    boot_marks: super::marks::Marks,
    server: String,
}

static CONFIG: OnceLock<Config> = OnceLock::new();
static DNS_PROFILES: Mutex<Vec<(String, Vec<u16>)>> = Mutex::new(Vec::new());
pub(crate) fn exit_policies() -> Vec<String> {
    let bound = ermine_dns::config::exit_bound();
    bound_profiles(&crate::lock(&DNS_PROFILES), &bound)
}
fn bound_profiles(profiles: &[(String, Vec<u16>)], bound: &[u16]) -> Vec<String> {
    profiles
        .iter()
        .filter(|(_, ports)| !ports.is_empty() && ports.iter().all(|port| bound.contains(port)))
        .map(|(name, _)| name.clone())
        .collect()
}

static LATEST: Mutex<Option<Arc<Snapshot>>> = Mutex::new(None);
static WAKE: OnceLock<ermine_core::poll::Wake> = OnceLock::new();
const ASK_FRESH: u8 = 1;
// ndm's config, a link, an exit listener or an exit's own address may have changed.
const ASK_DNS: u8 = 2;
static ASKED: AtomicU8 = AtomicU8::new(0);

pub fn wake() {
    if let Some(wake) = WAKE.get() {
        wake.wake();
    }
}

fn ask(what: u8) {
    if configured() {
        ASKED.fetch_or(what, Ordering::AcqRel);
        wake();
    }
}

pub(crate) fn refresh() {
    crate::events::settle_generations();
    ask(ASK_FRESH);
}

fn keep_asked() {
    ask(ASK_DNS);
}

// None: no deadline. True when one of `fds` had input.
fn sleep_until(
    wake: Option<&ermine_core::poll::Wake>,
    fds: &[std::os::fd::BorrowedFd<'_>],
    until: Option<Instant>,
) -> bool {
    use ermine_core::poll::{PollFd, PollFlags, poll, timespec};
    let left = until.map(|u| u.saturating_duration_since(Instant::now()));
    let Some(wake) = wake else {
        std::thread::sleep(left.unwrap_or(TICK).min(TICK));
        return false;
    };
    let spec = left.map(timespec);
    let mut polled = vec![PollFd::new(wake.fd(), PollFlags::IN)];
    polled.extend(
        fds.iter()
            .map(|f| PollFd::from_borrowed_fd(*f, PollFlags::IN)),
    );
    if poll(&mut polled, spec.as_ref()).is_err() {
        std::thread::sleep(TICK);
    }
    wake.drain();
    polled[1..].iter().any(|f| !f.revents().is_empty())
}

static REPORT: Mutex<Published> = Mutex::new(Published {
    own: Report {
        rows: Vec::new(),
        exits: (0, 0),
        notes: Vec::new(),
    },
    dns: Vec::new(),
    dns_rows: Vec::new(),
});

#[derive(Clone, Default)]
struct Report {
    rows: Vec<Row>,
    exits: (usize, usize),
    notes: Vec<String>,
}

#[derive(Clone, Debug, Default)]
struct Row {
    iface: String,
    text: String,
    up: Option<bool>,
    // The data plane tracks IPv6 through this exit.
    ipv6: Option<i64>,
}
impl Row {
    fn ipv6(&self) -> &'static str {
        match self.ipv6.map(exit_nat::ipv6) {
            Some(Some(true)) => ", IPv4 and IPv6",
            Some(Some(false)) => ", IPv4 only (no IPv6 through the exit)",
            Some(None) => ", IPv4, IPv6 not tried yet",
            None => "",
        }
    }
}

struct Published {
    own: Report,
    dns: Vec<String>,
    dns_rows: Vec<DnsRow>,
}

#[derive(Clone, Debug)]
pub struct DnsRow {
    pub n: u32,
    pub port: u16,
    pub backend: &'static str,
    pub reason: String,
    pub path: &'static str,
}

pub fn configure(names: Vec<String>, device: &str, state: &Path, server: &str) {
    let off =
        |why: String| health::report(Area::Exits, Some(format!("--keenetic-exits is off: {why}")));
    let (Some(main), Some(ndmc)) = (super::managed(), super::detect()) else {
        off(super::unmanaged_reason(device));
        return;
    };
    let mapping = sibling(state, ".exits");
    super::probe::get();
    ermine_dns::config::enable_exit_dns();
    ermine_dns::config::on_exit_bound(keep_asked);
    let _ = CONFIG.set(Config {
        names,
        ndmc,
        main: main.to_owned(),
        mapping,
        boot_marks: super::marks::Marks::of(state),
        server: server.to_owned(),
    });
}

pub fn configured() -> bool {
    CONFIG.get().is_some()
}

pub fn observe(snapshot: &Arc<Snapshot>) {
    if configured() {
        *crate::lock(&LATEST) = Some(Arc::clone(snapshot));
        wake();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Spec {
    id: i64,
    n: u32,
    ifindex: u32,
    up: bool,
    address6: Option<Ipv6Addr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Policy {
    name: String,
    mark: u32,
    table4: u32,
    table6: u32,
    default: Option<String>,
    permits: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Steer {
    mark: u32,
    table4: u32,
    table6: u32,
    n: u32,
}

impl Steer {
    // A policy without its own table uses main.
    fn policy_table(&self, family: u8) -> u32 {
        let t = if family == AF_INET6 {
            self.table6
        } else {
            self.table4
        };
        if t == 0 { TABLE_MAIN } else { t }
    }
}

fn parse_policies(state: &str, config: &str) -> Vec<Policy> {
    let mut out: Vec<Policy> = Vec::new();
    let (mut in_v4, mut is_default) = (false, false);
    for line in state.lines().map(str::trim) {
        if let Some(name) = line
            .strip_prefix("policy, name = ")
            .and_then(|l| l.strip_suffix(':'))
        {
            // A description follows the name.
            let name = name.split(',').next().unwrap_or(name);
            out.push(Policy {
                name: name.to_owned(),
                ..Policy::default()
            });
            in_v4 = false;
            continue;
        }
        let Some(policy) = out.last_mut() else {
            continue;
        };
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "mark" => policy.mark = u32::from_str_radix(value, 16).unwrap_or(0),
            "table4" => policy.table4 = value.parse().unwrap_or(0),
            "table6" => {
                policy.table6 = value.parse().unwrap_or(0);
                in_v4 = false;
            }
            "route4" => in_v4 = true,
            "destination" => is_default = in_v4 && value == "0.0.0.0/0",
            "interface" if is_default => {
                policy.default.get_or_insert_with(|| value.to_owned());
                is_default = false;
            }
            _ => {}
        }
    }
    for (name, permits) in super::kdns::conf::policies(config) {
        if let Some(policy) = out.iter_mut().find(|p| p.name == name) {
            policy.permits = permits;
        }
    }
    out
}

fn exit_hosts(specs: &[Spec]) -> Vec<(u32, IpAddr, IfName)> {
    let Some(snapshot) = crate::lock(&LATEST).clone() else {
        return Vec::new();
    };
    let tunnels: Vec<u32> = specs.iter().map(|s| s.ifindex).collect();
    specs
        .iter()
        .filter_map(|s| Some((s.n, snapshot.peers.iter().find(|p| p.id == s.id)?)))
        .flat_map(|(n, peer)| {
            ermine_net::routing::exit_hosts_of(&peer.public_key, &tunnels, keep_asked)
                .into_iter()
                .map(move |(ip, iif)| (n, ip, iif))
        })
        .collect()
}

// As in ndm, each policy uses its first permit that works.
fn steers(policies: &[Policy], specs: &[Spec]) -> Vec<Steer> {
    let mut out = Vec::new();
    for policy in policies.iter().filter(|p| p.mark != 0 && p.table4 != 0) {
        for permit in &policy.permits {
            let exit = permit
                .strip_prefix("OpkgTun")
                .and_then(|n| n.parse::<u32>().ok())
                .and_then(|n| specs.iter().find(|s| s.n == n));
            match exit {
                Some(spec) if spec.up => {
                    out.push(Steer {
                        mark: policy.mark,
                        table4: policy.table4,
                        table6: policy.table6,
                        n: spec.n,
                    });
                    break;
                }
                None if policy.default.as_ref() == Some(permit) => break,
                _ => {}
            }
        }
    }
    out
}

fn table(n: u32) -> u32 {
    TABLE_BASE + n
}

// ndm refuses `up` on an address another interface has. Never seen outside the router: the engine
// sends the node's address.
fn local_address(n: u32) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, u8::try_from(n).unwrap_or(99))
}

// Reachable only through the exit.
fn public(ip: Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || crate::tailnet_v4(ip))
}

// ndnproxy would answer a DNAT to the router's own address. Unreadable counts as local.
pub(crate) fn local(ip: IpAddr) -> bool {
    !matches!(
        std::net::UdpSocket::bind((ip, 0)),
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable
    )
}

fn public6(ip: Ipv6Addr) -> bool {
    !(ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || matches!(ip.segments(), [0x2001, 0xdb8, ..]))
}

// The tailnet's first resolver of the family that only an exit can reach.
fn upstream<T>(snapshot: &Snapshot, usable: impl Fn(IpAddr) -> Option<T>) -> Option<T> {
    let resolvers = &snapshot.self_node.dns.as_ref()?.resolvers;
    let (ip, found) = resolvers.iter().find_map(|r| match r {
        Upstream::Udp(addr) => Some((addr.ip(), usable(addr.ip())?)),
        Upstream::Https(_) | Upstream::Unsupported => None,
    })?;
    (!local(ip)).then_some(found)
}

fn upstream4(snapshot: &Snapshot) -> Option<Ipv4Addr> {
    upstream(snapshot, |ip| match ip {
        IpAddr::V4(ip) => public(ip).then_some(ip),
        IpAddr::V6(_) => None,
    })
}

fn upstream6(snapshot: &Snapshot) -> Option<Ipv6Addr> {
    upstream(snapshot, |ip| match ip {
        IpAddr::V6(ip) => public6(ip).then_some(ip),
        IpAddr::V4(_) => None,
    })
}

// Ends an exit's table: IPv6 the exit cannot carry, or IPv4 while its route is missing, must not
// take the WAN.
fn unreachable(table: u32, family: u8) -> Special {
    Special {
        prefix: default_route(family),
        table,
        kind: RouteKind::Unreachable,
    }
}

fn default_route(family: u8) -> IpNet {
    let any = if family == AF_INET6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    IpNet::new(any, 0).unwrap_or_default()
}

fn source_pref() -> u32 {
    PREF_SOURCE + 2 * u32::from(ermine_core::instance::slot())
}

// The `192.0.2.N` of all exits, without `NO_RESOLVER`.
const EXIT_SOURCES: IpNet = IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 25);
const _: () = assert!(MAX_N < 128);

// A reply without a socket has the exit's source but no mark (the RST to a late segment): no
// default route for it. IPv4 has one pair of rules for all exits, IPv6 one for the node's address.
fn source_rules(specs: &[Spec], family: u8) -> Vec<Rule> {
    let mut sources: Vec<(IpNet, Option<IfName>)> = if family == AF_INET6 {
        specs
            .iter()
            .filter_map(|s| exit_source(s, family))
            .map(|ip| (IpNet::from(ip), None))
            .collect()
    } else if specs.is_empty() {
        Vec::new()
    } else {
        vec![(EXIT_SOURCES, IfName::new(b"lo"))]
    };
    sources.dedup();
    let mut out = Vec::new();
    for (source, iif) in sources {
        let lookup = Rule {
            pref: source_pref(),
            fwmark: 0,
            mask: 0,
            table: TABLE_MAIN,
            action: RuleAction::Lookup,
            family,
            dst: None,
            no_default: true,
            src: Some(source),
            iif,
        };
        let end = Rule {
            pref: lookup.pref + 1,
            table: 0,
            action: RuleAction::Unreachable,
            no_default: false,
            ..lookup
        };
        out.extend([lookup, end]);
    }
    out
}

// IPv4: the device's address, which the engine maps to the node's.
fn exit_source(spec: &Spec, family: u8) -> Option<IpAddr> {
    if family == AF_INET6 {
        spec.address6.map(IpAddr::V6)
    } else {
        Some(IpAddr::V4(local_address(spec.n)))
    }
}

// The policy's other routes first, or an exit would take its LAN too.
fn steer_rules(steers: &[Steer], family: u8) -> Vec<Rule> {
    let mut out = Vec::new();
    for s in steers {
        // Also for a family the exit cannot carry: its table blocks it.
        let base = Rule {
            pref: PREF_POLICY,
            fwmark: s.mark,
            mask: u32::MAX,
            table: s.policy_table(family),
            action: RuleAction::Lookup,
            family,
            dst: None,
            no_default: true,
            src: None,
            iif: None,
        };
        out.push(base);
        out.push(Rule {
            pref: PREF_EXIT,
            table: table(s.n),
            no_default: false,
            ..base
        });
    }
    out
}

// An exit node in our LAN whose own policy uses it: steering would hand its traffic back. From its
// link, it takes the policy's table as if there were no exit.
fn lan_rules(
    steers: &[Steer],
    hosts: &[(u32, IpAddr, IfName)],
    family: u8,
    routes: &[netlink::RouteEntry],
    specs: &[Spec],
) -> Vec<Rule> {
    let mut out = Vec::new();
    for s in steers {
        let table = s.policy_table(family);
        for &(n, ip, iif) in hosts {
            if n == s.n && ip.is_ipv4() == (family == AF_INET) {
                let host = Rule {
                    pref: PREF_LAN,
                    fwmark: s.mark,
                    mask: u32::MAX,
                    table,
                    action: RuleAction::Lookup,
                    family,
                    dst: None,
                    src: Some(IpNet::from(ip)),
                    iif: Some(iif),
                    no_default: false,
                };
                // Without a WAN default or SNAT, never back into the exit.
                let end = Rule {
                    pref: PREF_LAN_END,
                    table: 0,
                    action: RuleAction::Unreachable,
                    ..host
                };
                let tailnet = Rule {
                    src: Some(if family == AF_INET {
                        ermine_net::firewall::TAILNET_V4
                    } else {
                        ermine_net::firewall::TAILNET_V6
                    }),
                    ..end
                };
                // The table's default may lead into the exit too.
                let into_exit = specs.iter().find(|spec| spec.n == n).is_some_and(|spec| {
                    routes.iter().any(|r| {
                        r.table == table
                            && r.is_unicast()
                            && r.prefix.prefix_len() == 0
                            && r.oif == spec.ifindex
                    })
                });
                out.push(Rule {
                    no_default: into_exit,
                    ..host
                });
                out.push(end);
                if !out.contains(&tailnet) {
                    out.push(tailnet);
                }
            }
        }
    }
    out
}
fn lan_ops(wanted: &[Rule], rules: &[Rule], marks: &[u32]) -> Vec<Op> {
    let stale = rules
        .iter()
        .filter(|r| {
            matches!(r.pref, PREF_LAN | PREF_LAN_END)
                && r.iif.is_some()
                && r.mask == u32::MAX
                && (r.action == RuleAction::Unreachable) == (r.pref == PREF_LAN_END)
                && r.src.as_ref().is_some_and(|n| {
                    n.prefix_len() == n.max_prefix_len()
                        || *n == ermine_net::firewall::TAILNET_V4
                        || *n == ermine_net::firewall::TAILNET_V6
                })
                && marks.contains(&r.fwmark)
                && !wanted.contains(r)
        })
        .map(|r| Op::RuleDel(*r));
    let new = wanted
        .iter()
        .filter(|r| !rules.contains(r))
        .map(|r| Op::RuleAdd(*r));
    stale.chain(new).collect()
}

fn owned_marks(rules: &[Rule], owned: &[u32]) -> Vec<u32> {
    rules
        .iter()
        .filter(|r| r.pref == PREF_EXIT && owned.iter().any(|n| table(*n) == r.table))
        .map(|r| r.fwmark)
        .collect()
}

fn our_fallback(route: &netlink::RouteEntry) -> bool {
    route.is(RouteKind::Unreachable) && route.metric == RouteKind::Unreachable.metric()
}

// Any metric: for IPv6 the kernel turns 0 into 1024.
fn our_device_route(route: &netlink::RouteEntry) -> bool {
    route.is_unicast()
}

// What brings one family's rules and tables to `specs` and `steers`. Removes only exact matches of
// an interface in `owned`. `addresses` are for IPv4 only.
fn kernel_ops(
    specs: &[Spec],
    steers: &[Steer],
    owned: &[u32],
    family: u8,
    rules: &[Rule],
    routes: &[netlink::RouteEntry],
    addresses: &[(u32, IpNet)],
) -> Vec<Op> {
    let v6 = family == AF_INET6;
    let default = default_route(family);
    let wanted = steer_rules(steers, family);
    let mut ops = Vec::new();
    for spec in specs {
        let t = table(spec.n);
        let in_table = |r: &&netlink::RouteEntry| r.table == t && r.prefix == default;
        // For IPv4, an exit that is off has an empty table: ndm decides.
        let closed = v6 || spec.up;
        let fallback = routes.iter().filter(in_table).any(our_fallback);
        if closed && !fallback {
            ops.push(Op::SpecialAdd(unreachable(t, family)));
        }
        let source = exit_source(spec, family).filter(|_| spec.up);
        let device = routes.iter().filter(in_table).find(|r| our_device_route(r));
        // The kernel refuses an IPv4 source no interface has; ndm sets it with `up`.
        let on_device = |source: &IpAddr| {
            v6 || addresses
                .iter()
                .any(|(i, net)| *i == spec.ifindex && net.addr() == *source)
        };
        let route = source.filter(on_device).map(|source| Op::RouteReplaceFrom {
            prefix: default,
            ifindex: spec.ifindex,
            table: t,
            source,
        });
        match device {
            None => ops.extend(route),
            Some(r) if route.is_none() || r.oif != spec.ifindex => {
                ops.push(Op::RouteDeleteTable {
                    prefix: default,
                    ifindex: r.oif,
                    table: t,
                });
                ops.extend(route);
            }
            Some(r) if r.source != source => ops.extend(route),
            _ => {}
        }
        if !closed && fallback {
            ops.push(Op::SpecialDelete(unreachable(t, family)));
        }
    }
    let sources = source_rules(specs, family);
    ops.extend(
        sources
            .iter()
            .chain(&wanted)
            .filter(|r| !rules.contains(r))
            .map(|r| Op::RuleAdd(*r)),
    );
    let marks = owned_marks(rules, owned);
    let exit = |r: &&Rule| {
        r.pref == PREF_EXIT && owned.iter().any(|n| table(*n) == r.table) && !wanted.contains(r)
    };
    let policy = |r: &&Rule| {
        r.pref == PREF_POLICY && r.no_default && marks.contains(&r.fwmark) && !wanted.contains(r)
    };
    let stale_source = |r: &&Rule| {
        (r.pref == source_pref() || r.pref == source_pref() + 1)
            && r.src.is_some()
            && !sources.contains(r)
    };
    ops.extend(rules.iter().filter(stale_source).map(|r| Op::RuleDel(*r)));
    ops.extend(rules.iter().filter(exit).map(|r| Op::RuleDel(*r)));
    ops.extend(rules.iter().filter(policy).map(|r| Op::RuleDel(*r)));
    for n in owned {
        if specs.iter().any(|s| s.n == *n) {
            continue;
        }
        for route in routes {
            if route.table != table(*n) || route.prefix != default {
                continue;
            }
            if our_fallback(route) {
                ops.push(Op::SpecialDelete(unreachable(route.table, family)));
            } else if our_device_route(route) {
                ops.push(Op::RouteDeleteTable {
                    prefix: route.prefix,
                    ifindex: route.oif,
                    table: route.table,
                });
            }
        }
    }
    ops
}

// As `-S` prints it after `-A POSTROUTING `: to the device's own address, like ndm's masquerade,
// so either may translate a connection.
fn snat_rules(spec: Spec) -> Vec<String> {
    let n = spec.n;
    vec![format!(
        "-o opkgtun{n} -j SNAT --to-source {}",
        local_address(n)
    )]
}

// To the node's address, in the exit's port band. ICMP has no ports here.
fn snat6_rules(n: u32, address: Ipv6Addr) -> Vec<String> {
    let (low, high) = ports(n);
    vec![
        format!("-o opkgtun{n} -p tcp -j SNAT --to-source [{address}]:{low}-{high}"),
        format!("-o opkgtun{n} -p udp -j SNAT --to-source [{address}]:{low}-{high}"),
        format!("-o opkgtun{n} -p ipv6-icmp -j SNAT --to-source {address}"),
    ]
}

// Ahead of ndm's redirect to its resolver, which uses the WAN, or answers REFUSED if the policy has
// no default route.
fn redirect_rules(mark: u32, address: &str, host: &str, to: &str) -> Vec<String> {
    ["udp", "tcp"].into_iter().map(|proto| format!(
        "{address}-p {proto} {host}-m mark --mark {mark:#x} -m {proto} --dport 53 -j DNAT --to-destination {to}"
    )).collect()
}
fn listener_rules(mark: u32, e: &ExitNat, to: &str) -> Vec<String> {
    let mac = |m: &plan::Mac| format!("-m mac ! --mac-source {} ", crate::kdns::env::mac(*m, true));
    match &e.target {
        NatTarget::Off => Vec::new(),
        NatTarget::Policy(except) => {
            let host: String = except.iter().map(mac).collect();
            redirect_rules(mark, "", &host, to)
        }
    }
}

fn dns_redirects(
    listing: &str,
    steers: &[Steer],
    specs: &[Spec],
    hosts: &[(u32, IpAddr, IfName)],
    resolver: Option<IpAddr>,
    exit_dns: &[ExitNat],
    v6: bool,
) -> Vec<String> {
    let fallback = if v6 {
        IpAddr::V6(NO_RESOLVER6)
    } else {
        IpAddr::V4(NO_RESOLVER)
    };
    let to = resolver.unwrap_or(fallback);
    let planned = |s: &Steer| exit_dns.iter().find(|e| e.n == s.n);
    let mut pairs: Vec<(&str, u32)> = Vec::new();
    for line in listing.lines().map(str::trim).filter(|_| !v6) {
        let Some(rest) = line.strip_prefix("-A _NDM_HOTSPOT_DNSREDIR -d ") else {
            continue;
        };
        if !rest.contains(" --dport 53 ") {
            continue;
        }
        let Some(mark) = mark_of(rest) else { continue };
        let Some((address, _)) = rest.split_once(' ') else {
            continue;
        };
        if steers
            .iter()
            .any(|s| s.mark == mark && planned(s).is_none())
            && !pairs.contains(&(address, mark))
        {
            pairs.push((address, mark));
        }
    }
    let mut out = Vec::new();
    for s in steers {
        if let Some(e) = planned(s) {
            let to = if v6 {
                format!("[{}]:{}", ermine_dns::SERVICE_V6, e.port)
            } else {
                format!("{}:{}", ermine_dns::SERVICE_V4, e.port)
            };
            out.extend(listener_rules(s.mark, e, &to));
        } else if v6 {
            let carried = specs
                .iter()
                .any(|spec| spec.n == s.n && spec.address6.is_some());
            let to = resolver.filter(|_| carried).unwrap_or(fallback);
            out.extend(redirect_rules(s.mark, "", "", &to.to_string()));
        }
    }
    for (address, mark) in pairs {
        out.extend(redirect_rules(
            mark,
            &format!("-d {address} "),
            "",
            &to.to_string(),
        ));
    }
    // Restore inserts at the head, so exceptions go last.
    for rule in lan_rules(
        steers,
        hosts,
        if v6 { AF_INET6 } else { AF_INET },
        &[],
        specs,
    ) {
        let (Some(src), Some(iif)) = (rule.src, rule.iif) else {
            continue;
        };
        if !out.iter().any(|r| mark_of(r) == Some(rule.fwmark)) {
            continue;
        }
        let iif = format!("{iif:?}");
        for proto in ["udp", "tcp"] {
            let bypass = format!(
                "-s {src} -i {iif} -p {proto} -m mark --mark {:#x} -m {proto} --dport 53 -j RETURN",
                rule.fwmark
            );
            if !out.contains(&bypass) {
                out.push(bypass);
            }
        }
    }
    out
}

fn mark_of(line: &str) -> Option<u32> {
    let (_, rest) = line.split_once("-m mark --mark 0x")?;
    let hex = rest.split([' ', '/']).next()?;
    u32::from_str_radix(hex, 16).ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Device(u32),
    Mark(u32),
}

fn rule_owner(line: &str) -> Option<Owner> {
    if let Some(rest) = line.strip_prefix("-A POSTROUTING -o opkgtun") {
        let (n, tail) = rest.split_once(' ')?;
        let ours = [
            "-p tcp -j SNAT ",
            "-p udp -j SNAT ",
            "-p icmp -j SNAT ",
            "-p ipv6-icmp -j SNAT ",
            "-j SNAT ",
        ]
        .iter()
        .any(|shape| tail.starts_with(shape));
        let n = n.parse().ok().filter(|n| (1..=MAX_N).contains(n))?;
        return ours.then_some(Owner::Device(n));
    }
    let rest = line.strip_prefix("-A PREROUTING ")?;
    (rest.contains(" --dport 53 -j DNAT --to-destination ")
        || (rest.starts_with("-s ")
            && rest.contains(" -i ")
            && rest.ends_with(" --dport 53 -j RETURN")))
    .then(|| mark_of(rest))
    .flatten()
    .map(Owner::Mark)
}

// `iptables-restore` lines that bring a table's `-S` to `wanted`, ahead of all that could match.
// `-D` takes the first copy, so a misplaced or doubled rule goes entirely and comes back on top.
fn firewall_ops(
    listing: &str,
    owned: &[u32],
    marks: &[u32],
    wanted: &[(&str, &String)],
) -> Vec<String> {
    let lines: Vec<&str> = listing.lines().map(str::trim).collect();
    let mut ops = Vec::new();
    let mut inserts = Vec::new();
    for chain in ["POSTROUTING", "PREROUTING"] {
        let head = format!("-A {chain} ");
        let want: Vec<String> = wanted
            .iter()
            .filter(|(c, _)| *c == chain)
            .map(|(_, rule)| format!("{head}{rule}"))
            .collect();
        let in_chain = || lines.iter().copied().filter(|l| l.starts_with(&head));
        let mut kept: Vec<&str> = Vec::new();
        let mut leading = true;
        let mut redirected = false;
        let mut reversed = false;
        for line in in_chain() {
            let whose = rule_owner(line);
            let ours = match whose {
                Some(Owner::Device(n)) => owned.contains(&n),
                Some(Owner::Mark(m)) => marks.contains(&m),
                None => false,
            };
            if !ours {
                leading &= whose.is_some();
                continue;
            }
            reversed |= redirected && line.ends_with(" -j RETURN");
            redirected |= line.contains(" -j DNAT ");
            let single = in_chain().filter(|l| *l == line).count() == 1;
            if leading && single && want.iter().any(|w| w == line) {
                kept.push(line);
            } else {
                ops.push(line.replacen("-A", "-D", 1));
            }
        }
        // Head inserts must leave LAN exemptions ahead of every redirect.
        if reversed
            || want
                .iter()
                .any(|r| r.contains(" -j DNAT ") && !kept.contains(&r.as_str()))
        {
            kept.retain(|line| {
                if line.ends_with(" -j RETURN") {
                    ops.push(line.replacen("-A", "-D", 1));
                    false
                } else {
                    true
                }
            });
        }
        for rule in &want {
            if !kept.contains(&rule.as_str()) {
                inserts.push(rule.replacen(&head, &format!("-I {chain} 1 "), 1));
            }
        }
    }
    ops.append(&mut inserts);
    ops
}

fn nat_listing(tool: &str) -> Result<String, String> {
    if ermine_core::helper::remote() {
        return Err("firewall listing requires helper role".into());
    }
    super::exec(tool, &[tool, "-w", "-t", "nat", "-S"], None)
}

// All at once: a connection opened in between would keep its wrong translation.
fn nat_restore(tool: &str, ops: &[String]) -> Result<(), String> {
    if ermine_core::helper::remote() {
        return Err("firewall restore requires helper role".into());
    }
    let mut script = "*nat\n".to_owned();
    for op in ops {
        let _ = writeln!(script, "{op}");
    }
    script.push_str("COMMIT\n");
    let restore = format!("{tool}-restore");
    let mut argv = vec![restore.as_str(), "--noflush"];
    // iptables before 1.6.2 has no lock wait.
    argv.extend(ermine_net::firewall::restore_wait());
    super::exec(&restore, &argv, Some(script.as_bytes())).map(drop)
}

fn keep_nat(
    tool: &str,
    listing: &str,
    owned: &[u32],
    marks: &[u32],
    post: &[String],
    pre: &[String],
    (tables, verified): (&mut Option<Tables>, bool),
) -> Result<(), String> {
    let wanted: Vec<(&str, &String)> = post
        .iter()
        .map(|r| ("POSTROUTING", r))
        .chain(pre.iter().map(|r| ("PREROUTING", r)))
        .collect();
    keep_nat_with(
        listing,
        owned,
        marks,
        &wanted,
        (
            || tables.as_mut().map(|t| (t.changed(), t.entries())),
            verified,
        ),
        |ops| nat_restore(tool, ops),
        || nat_listing(tool),
    )
}

fn entries_added(ops: &[String]) -> i64 {
    ops.iter()
        .map(|op| if op.starts_with("-D ") { -1 } else { 1 })
        .sum()
}

fn keep_nat_with(
    listing: &str,
    owned: &[u32],
    marks: &[u32],
    wanted: &[(&str, &String)],
    (mut moved, verified): (impl FnMut() -> Option<(bool, u32)>, bool),
    mut restore: impl FnMut(&[String]) -> Result<(), String>,
    mut list: impl FnMut() -> Result<String, String>,
) -> Result<(), String> {
    let deadline = Instant::now() + super::TIMEOUT;
    let mut current = listing.to_owned();
    let mut attempt = 0;
    loop {
        attempt += 1;
        let result = (|| {
            let ops = firewall_ops(&current, owned, marks, wanted);
            if !ops.is_empty() {
                // No second listing if nothing moved since the first and this set was read back
                // before.
                let before = moved();
                restore(&ops)?;
                // The entry count shows a rewrite that landed right after our commit.
                let alone = match (before, moved()) {
                    (Some((false, was)), Some((_, now))) => {
                        i64::from(now) == i64::from(was) + entries_added(&ops)
                    }
                    _ => false,
                };
                if !(alone && verified) {
                    current = list()?;
                    if !firewall_ops(&current, owned, marks, wanted).is_empty() {
                        return Err("exit NAT differs after apply".into());
                    }
                }
            }
            if moved().is_some_and(|(moved, _)| moved) {
                Err("exit NAT changed during verification".into())
            } else {
                Ok(())
            }
        })();
        if result.is_ok() || attempt == 4 || Instant::now() >= deadline {
            return result;
        }
        // ndm may have replaced the rules named by our deletes.
        std::thread::sleep(Duration::from_millis(if cfg!(test) { 1 } else { 250 }));
        current = list()?;
    }
}

pub(crate) fn apply(ops: &[Op]) -> Result<(), String> {
    if ops.is_empty() {
        return Ok(());
    }
    let (_keep, cancel) = ermine_net::firewall::cancel_pair().map_err(|e| e.to_string())?;
    netlink::apply(ops, cancel, Duration::from_secs(2)).map_err(|e| e.to_string())
}

// Steered now, or by a rule still there.
fn all_marks(rules: &[Rule], steers: &[Steer], owned: &[u32], leftover: &[u32]) -> Vec<u32> {
    let mut marks = owned_marks(rules, owned);
    marks.extend(steers.iter().map(|s| s.mark));
    marks.extend_from_slice(leftover);
    ermine_core::small::sorted_dedup(marks)
}

fn active_marks(steers: &[Steer]) -> Vec<u32> {
    ermine_core::small::sorted_dedup(steers.iter().map(|s| s.mark).collect())
}

// Lists a NAT table only after it or what we want changed: a listing is an exec.
struct NatWatch {
    tables: Option<Tables>,
    changed: bool,
    wanted: String,
    // Marks of a failed keep: their rules may be gone, but not what depends on them.
    leftover: Vec<u32>,
    v6: bool,
    available: bool,
}

impl NatWatch {
    fn record(&mut self, marks: &[u32]) -> Result<(), String> {
        if self.leftover == marks {
            return Ok(());
        }
        ermine_net::cleanup::set_marks(self.v6, marks).map_err(|e| e.to_string())?;
        self.leftover = marks.to_vec();
        Ok(())
    }
    fn new(v6: bool) -> Self {
        Self {
            tables: Tables::new(v6, &["nat"]),
            changed: true,
            wanted: String::new(),
            leftover: ermine_net::cleanup::marks(v6),
            v6,
            available: true,
        }
    }

    fn poll(&mut self) -> bool {
        let new = self.tables.as_mut().is_some_and(Tables::changed);
        self.changed |= new;
        new
    }

    // Polls first, so the next poll shows a rewrite during the listing.
    fn keep(
        &mut self,
        wanted: String,
        list: impl FnOnce(&mut Option<Tables>, bool) -> Result<(), String>,
    ) -> Result<(), String> {
        self.poll();
        if !self.changed && self.tables.is_some() && wanted == self.wanted {
            return Ok(());
        }
        self.changed = false;
        // This set was kept before, and read back as written.
        let verified = wanted == self.wanted;
        let done = list(&mut self.tables, verified);
        if done.is_ok() {
            self.wanted = wanted;
        } else {
            self.changed = true;
        }
        done
    }
}

// Watches what can undo an exit's kernel side. An identical rewrite of a known policy's table
// counts too: only that shows a permit change.
struct ExitWatch {
    hook: Option<Rewrites>,
    monitor: Option<netlink::Monitor>,
    links: Vec<u32>,
    own_tables: Vec<u32>,
    policy_tables: Vec<u32>,
    policy_marks: Vec<u32>,
    rule_tables: Vec<u32>,
    seen: Option<PolicyView>,
    confirm: Option<Instant>,
    dump: Box<dyn FnMut() -> Option<PolicyDump>>,
    pending: u8,
    first: Option<Instant>,
    last: Option<Instant>,
    // The NAT rules are gone, and when they last came back ahead of a burst's end.
    wiped: bool,
    restored: Option<Instant>,
    // Without the hook, the next size check; without the monitor, the next keep.
    poll_nat: Option<Instant>,
    poll_keep: Option<Instant>,
    buf: Vec<u8>,
}

type PolicyDump = (Vec<Rule>, Vec<netlink::RouteEntry>);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PolicyView {
    rules: Vec<Rule>,
    routes: Vec<netlink::RouteEntry>,
}

fn kernel_policies() -> Option<PolicyDump> {
    let mut rules = netlink::rules(AF_INET).ok()?;
    rules.extend(netlink::rules(AF_INET6).unwrap_or_default());
    let mut routes = netlink::routes(AF_INET).ok()?;
    routes.extend(netlink::routes(AF_INET6).unwrap_or_default());
    Some((rules, routes))
}

impl ExitWatch {
    fn new() -> Self {
        let hook = Rewrites::new();
        let monitor = netlink::monitor()
            .inspect_err(|e| tracing::warn!("exit: no netlink notifications: {e}"))
            .ok();
        Self::with(hook, monitor)
    }

    fn with(hook: Option<Rewrites>, monitor: Option<netlink::Monitor>) -> Self {
        Self {
            hook,
            monitor,
            links: Vec::new(),
            own_tables: Vec::new(),
            policy_tables: Vec::new(),
            policy_marks: Vec::new(),
            rule_tables: Vec::new(),
            seen: None,
            confirm: None,
            dump: Box::new(kernel_policies),
            pending: 0,
            first: None,
            last: None,
            wiped: false,
            restored: None,
            poll_nat: None,
            poll_keep: None,
            buf: vec![0; 16 * 1024],
        }
    }

    fn watch(&mut self, specs: &[Spec], policies: &[Policy], owned: &[u32]) {
        self.links = specs.iter().map(|s| s.ifindex).collect();
        self.own_tables = owned.iter().map(|n| table(*n)).collect();
        let tables: Vec<u32> = policies
            .iter()
            .flat_map(|p| [p.table4, p.table6])
            .filter(|t| *t != 0)
            .collect();
        let marks: Vec<u32> = policies
            .iter()
            .map(|p| p.mark)
            .filter(|m| *m != 0)
            .collect();
        let (now, open) = (Instant::now(), !self.links.is_empty());
        let known = tables == self.policy_tables && marks == self.policy_marks;
        (self.policy_tables, self.policy_marks) = (tables, marks);
        if open && (!known || self.seen.is_none()) {
            self.confirm = None;
            self.seen = (self.dump)().map(|dump| self.view(dump));
        }
        if !open {
            (self.pending, self.first, self.last, self.confirm) = (0, None, None, None);
            self.wiped = false;
        }
        let arm = |slot: Option<Instant>, on: bool, every: Duration| {
            (on && open).then(|| slot.unwrap_or(now + every))
        };
        self.poll_nat = arm(self.poll_nat, self.hook.is_none(), NAT_POLL);
        self.poll_keep = arm(self.poll_keep, self.monitor.is_none(), MONITORLESS_KEEP);
    }

    fn fds(&self) -> Vec<BorrowedFd<'_>> {
        self.hook
            .as_ref()
            .map(AsFd::as_fd)
            .into_iter()
            .chain(self.monitor.as_ref().map(AsFd::as_fd))
            .collect()
    }

    fn next(&self) -> Option<Instant> {
        let mut at = self.poll_nat;
        sooner(&mut at, self.poll_keep);
        sooner(&mut at, self.confirm);
        sooner(&mut at, self.restore_due());
        if let (Some(first), Some(last)) = (self.first, self.last) {
            sooner(&mut at, Some((last + NOTE_SETTLE).min(first + NOTE_CAP)));
        }
        at
    }

    fn ours(rule: &Rule) -> bool {
        matches!(rule.pref, PREF_LAN..=PREF_EXIT)
            || (PREF_SOURCE..PREF_SOURCE + 2 * u32::from(ermine_core::instance::SLOTS))
                .contains(&rule.pref)
    }

    // A rule with a mark, but not the routing thread's, which use the bypass mask.
    fn policy_rule(rule: &Rule) -> bool {
        rule.fwmark != 0 && !Self::ours(rule) && rule.mask != ermine_core::instance::BYPASS_MASK
    }

    fn classify(&self, change: netlink::Change) -> u8 {
        use netlink::Change;
        match change {
            Change::Link { index, .. } | Change::Address { index, .. }
                if self.links.contains(&index) =>
            {
                NOTE_KERNEL
            }
            Change::Route(Some(r)) if self.own_tables.contains(&r.table) => NOTE_KERNEL,
            Change::Route(Some(r))
                if self.policy_tables.contains(&r.table) && !PROBE_PREFIX.contains(&r.prefix) =>
            {
                NOTE_CHECK | NOTE_CHURN
            }
            Change::Route(Some(r))
                if self.policy_tables.contains(&r.table) || self.rule_tables.contains(&r.table) =>
            {
                NOTE_CHECK
            }
            Change::Rule(Some(r)) if Self::ours(&r) => NOTE_KERNEL,
            Change::Rule(Some(r)) if Self::policy_rule(&r) => NOTE_CHECK,
            // Ours are always readable; ndm's blackhole rules are not.
            Change::Rule(None) => NOTE_CHECK,
            Change::Lost => NOTE_KERNEL | NOTE_CHECK,
            Change::Link { .. } | Change::Address { .. } | Change::Route(_) | Change::Rule(_) => 0,
        }
    }

    // Without ndm's probe route.
    fn view(&self, (rules, routes): PolicyDump) -> PolicyView {
        let rules: Vec<Rule> = rules.into_iter().filter(Self::policy_rule).collect();
        let routes = routes
            .into_iter()
            .filter(|r| !PROBE_PREFIX.contains(&r.prefix))
            .filter(|r| {
                self.policy_tables.contains(&r.table) || rules.iter().any(|x| x.table == r.table)
            })
            .collect();
        PolicyView { rules, routes }
    }

    fn moved(&self, seen: &PolicyView, view: &PolicyView) -> u8 {
        let mut out = 0;
        for (a, b) in [(seen, view), (view, seen)] {
            for r in a.rules.iter().filter(|r| !b.rules.contains(r)) {
                let owned =
                    self.policy_marks.contains(&r.fwmark) || self.policy_tables.contains(&r.table);
                if owned && r.fwmark == PROBE_MARK && PROBE_PREFS.contains(&r.pref) {
                    continue;
                }
                // A rule into an empty table steers nothing yet; its routes tell when they come.
                if !owned && !a.routes.iter().any(|x| x.table == r.table) {
                    continue;
                }
                out |= if owned { NOTE_POLICY } else { NOTE_CHECK };
            }
            for r in a.routes.iter().filter(|r| !b.routes.contains(r)) {
                out |= if self.policy_tables.contains(&r.table) {
                    NOTE_POLICY
                } else {
                    NOTE_CHECK
                };
            }
        }
        out
    }

    fn check(&mut self, now: Instant) -> u8 {
        let Some(dump) = (self.dump)() else {
            self.confirm = None;
            return NOTE_KERNEL | NOTE_POLICY;
        };
        let view = self.view(dump);
        self.rule_tables = view.rules.iter().map(|r| r.table).collect();
        let moved = self
            .seen
            .as_ref()
            .map_or(NOTE_POLICY, |seen| self.moved(seen, &view));
        let lasted = self.confirm.is_some_and(|at| now >= at);
        if moved & NOTE_POLICY != 0 || moved != 0 && lasted {
            (self.seen, self.confirm) = (Some(view), None);
            return NOTE_KERNEL | NOTE_POLICY;
        }
        if moved == 0 {
            self.confirm = None;
        } else {
            self.confirm.get_or_insert(now + POLICY_CONFIRM);
        }
        0
    }

    fn rebase(&mut self) {
        let view = (self.dump)().map(|dump| self.view(dump));
        if let Some(view) = &view {
            self.rule_tables = view.rules.iter().map(|r| r.table).collect();
        }
        (self.seen, self.confirm) = (view, None);
    }

    fn drain(&mut self, nat: &mut NatWatch, nat6: &mut NatWatch, now: Instant) -> u8 {
        let mut bits = 0;
        if let Some(hook) = &self.hook {
            let touched = hook.drain();
            let lost = touched.nat(false) && nat.poll() || touched.nat(true) && nat6.poll();
            bits |= self.nat_lost(lost);
        }
        if let Some(monitor) = &self.monitor {
            let mut buf = std::mem::take(&mut self.buf);
            netlink::drain_changes(monitor, &mut buf, &mut |c| {
                bits |= self.classify(c);
            });
            self.buf = buf;
        }
        if self.poll_nat.is_some_and(|at| now >= at) {
            bits |= self.nat_lost(nat.poll() | nat6.poll());
            self.poll_nat = Some(now + NAT_POLL);
        }
        if self.poll_keep.is_some_and(|at| now >= at) {
            bits |= NOTE_KERNEL;
            self.poll_keep = Some(now + MONITORLESS_KEEP);
        }
        let settled = self.settle(bits, now);
        self.checked(settled, now)
    }

    fn nat_lost(&mut self, lost: bool) -> u8 {
        self.wiped |= lost && !self.links.is_empty();
        if lost { NOTE_KERNEL } else { 0 }
    }

    // DNS of the policies fails without the NAT rules, so they don't wait for the burst to settle.
    fn restore_due(&self) -> Option<Instant> {
        self.wiped
            .then(|| self.restored.map_or_else(Instant::now, |at| at + NAT_PACE))
    }

    fn checked(&mut self, bits: u8, now: Instant) -> u8 {
        if bits & NOTE_CHURN != 0 {
            self.rebase();
            return bits & !(NOTE_CHECK | NOTE_CHURN) | NOTE_KERNEL | NOTE_POLICY;
        }
        if bits & NOTE_CHECK != 0 || self.confirm.is_some_and(|at| now >= at) {
            bits & !NOTE_CHECK | self.check(now)
        } else {
            bits
        }
    }

    fn settle(&mut self, bits: u8, now: Instant) -> u8 {
        if bits != 0 && !self.links.is_empty() {
            self.pending |= bits;
            self.first.get_or_insert(now);
            self.last = Some(now);
        }
        match (self.first, self.last) {
            (Some(first), Some(last)) if now >= (last + NOTE_SETTLE).min(first + NOTE_CAP) => {
                (self.first, self.last) = (None, None);
                std::mem::take(&mut self.pending)
            }
            _ => 0,
        }
    }
}

// Tables, then DNS and SNAT, then removals: DNS never outlives the rule that keeps it in the
// tunnel. A failure of the tables does not stop the NAT repair; removals wait for both.
fn keep_v4(
    want: &Keep,
    steers: &[Steer],
    owned: &[u32],
    queue: u32,
    watch: &mut NatWatch,
) -> Result<(), String> {
    let rules = netlink::rules(AF_INET).map_err(|e| e.to_string())?;
    let routes = netlink::routes(AF_INET).map_err(|e| e.to_string())?;
    let addresses = netlink::addresses().map_err(|e| e.to_string())?;
    let marks = all_marks(&rules, steers, owned, &watch.leftover);
    watch.record(&marks)?;
    let lan = lan_rules(steers, &want.hosts, AF_INET, &routes, &want.specs);
    let mut ops = lan_ops(&lan, &rules, &marks);
    ops.extend(kernel_ops(
        &want.specs,
        steers,
        owned,
        AF_INET,
        &rules,
        &routes,
        &addresses,
    ));
    let (gone, mut new): (Vec<Op>, Vec<Op>) =
        ops.into_iter().partition(|op| waits_for_nat(op, &[]));
    // The main device's length, not ndm's default. 0 keeps the kernel's.
    for spec in &want.specs {
        if queue != 0 && ermine_io::tun::tx_queue_len(&format!("opkgtun{}", spec.n)) != Some(queue)
        {
            new.push(Op::LinkTxQueueLen {
                ifindex: spec.ifindex,
                len: queue,
            });
        }
    }
    let added = apply(&new);
    let wanted = nat_fingerprint(want, steers, owned, &marks, false);
    let nat = watch.keep(wanted, |tables, verified| {
        let listing = nat_listing("iptables")?;
        let post: Vec<String> = want.specs.iter().flat_map(|s| snat_rules(*s)).collect();
        let pre = dns_redirects(
            &listing,
            steers,
            &want.specs,
            &want.hosts,
            want.upstream.map(IpAddr::V4),
            &want.exit_dns,
            false,
        );
        keep_nat(
            "iptables",
            &listing,
            owned,
            &marks,
            &post,
            &pre,
            (tables, verified),
        )
    });
    let removed = if added.is_ok() && nat.is_ok() {
        apply(&gone)
    } else {
        Ok(())
    };
    nat.and(added).and(removed)?;
    watch.record(&active_marks(steers))
}

fn ip6tables() -> bool {
    static FOUND: OnceLock<bool> = OnceLock::new();
    *FOUND.get_or_init(|| super::probe::on_path("ip6tables"))
}

fn carried_v6(specs: &[Spec], available: bool) -> std::borrow::Cow<'_, [Spec]> {
    if available {
        specs.into()
    } else {
        specs
            .iter()
            .map(|s| Spec {
                address6: None,
                ..*s
            })
            .collect()
    }
}

// None: a kernel without IPv6 or its policy rules, where nothing can leave over IPv6.
fn rules6(read: std::io::Result<Vec<Rule>>) -> Result<Option<Vec<Rule>>, String> {
    match read {
        Ok(rules) => Ok(Some(rules)),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP)
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e.to_string()),
    }
}

// Missing IPv6 NAT closes IPv6; IPv4 and cleanup go on.
fn keep_v6(
    want: &Keep,
    steers: &[Steer],
    owned: &[u32],
    watch: &mut NatWatch,
) -> Result<(), String> {
    let Some(rules) = rules6(netlink::rules(AF_INET6))? else {
        watch.available = false;
        return Ok(());
    };
    let routes = netlink::routes(AF_INET6).map_err(|e| e.to_string())?;
    let marks = all_marks(&rules, steers, owned, &watch.leftover);
    watch.record(&marks)?;
    // Closed before DNS is redirected. The full pass below reports a failure.
    let closed: Vec<Op> = kernel_ops(&want.specs, steers, owned, AF_INET6, &rules, &routes, &[])
        .into_iter()
        .filter(|op| matches!(op, Op::SpecialAdd(_) | Op::RuleAdd(_)))
        .collect();
    let _ = apply(&closed);
    let wanted = nat_fingerprint(want, steers, owned, &marks, true);
    let mut available = watch.available;
    let nat = watch.keep(wanted, |tables, verified| {
        if !ip6tables() {
            available = false;
            return Ok(());
        }
        let listing = ermine_net::firewall::ipv6_nat_listing().map_err(|e| e.to_string())?;
        available = listing.is_some();
        let Some(listing) = listing else {
            return Ok(());
        };
        let post: Vec<String> = want
            .specs
            .iter()
            .filter_map(|s| Some(snat6_rules(s.n, s.address6?)))
            .flatten()
            .collect();
        let pre = dns_redirects(
            &listing,
            steers,
            &want.specs,
            &want.hosts,
            want.upstream6.map(IpAddr::V6),
            &want.exit_dns,
            true,
        );
        keep_nat(
            "ip6tables",
            &listing,
            owned,
            &marks,
            &post,
            &pre,
            (tables, verified),
        )
    });
    watch.available = available;
    let carried = carried_v6(&want.specs, nat.is_ok() && available);
    let specs = carried.as_ref();
    let lan = lan_rules(steers, &want.hosts, AF_INET6, &routes, specs);
    let mut ops = lan_ops(&lan, &rules, &marks);
    ops.extend(kernel_ops(
        specs,
        steers,
        owned,
        AF_INET6,
        &rules,
        &routes,
        &[],
    ));
    let (gone, new): (Vec<Op>, Vec<Op>) = ops.into_iter().partition(|op| waits_for_nat(op, specs));
    let applied = apply(&new);
    // Without ip6tables there is no NAT rule to wait for.
    let removed = if applied.is_ok() && (nat.is_ok() || !ip6tables()) {
        apply(&gone)
    } else {
        Ok(())
    };
    nat.and(applied).and(removed)?;
    watch.record(&active_marks(steers))
}

// Deletions that wait for NAT, except the route of an exit without SNAT and an old LAN lookup,
// which Linux 4.9 takes for a duplicate of the new one.
fn waits_for_nat(op: &Op, specs: &[Spec]) -> bool {
    op.is_delete()
        && !matches!(op, Op::RuleDel(r) if r.pref == PREF_LAN)
        && !matches!(op, Op::RouteDeleteTable { table: t, .. }
            if specs.iter().any(|s| table(s.n) == *t))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Mapped {
    n: u32,
    name: String,
    identity: String,
    init: Init,
}

// Durable: a saved ndm config brings the interfaces back after a reboot.
pub(super) fn mapped(state: &Path) -> Vec<u32> {
    let text = std::fs::read_to_string(sibling(state, ".exits")).unwrap_or_default();
    parse_mapping(&text).iter().map(|m| m.n).collect()
}

pub(super) fn mapped_devices() -> Vec<String> {
    CONFIG
        .get()
        .and_then(|config| std::fs::read_to_string(&config.mapping).ok())
        .map_or_default(|text| {
            parse_mapping(&text)
                .iter()
                .map(|m| format!("opkgtun{}", m.n))
                .collect()
        })
}

fn parse_mapping(text: &str) -> Vec<Mapped> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let n = parts.next()?.parse().ok()?;
            let name = parts.next()?;
            let identity = parts.next()?;
            let init = Init::parse(parts.next().unwrap_or_default());
            ((1..=MAX_N).contains(&n) && valid_name(name) && !identity.is_empty()).then(|| Mapped {
                n,
                name: name.to_owned(),
                identity: identity.to_owned(),
                init,
            })
        })
        .collect()
}

fn store_mapping(path: &Path, mapping: &[Mapped]) -> std::io::Result<()> {
    let mut text = String::new();
    for m in mapping {
        let init = m.init.field();
        let tab = if init.is_empty() { "" } else { "\t" };
        let _ = writeln!(text, "{}\t{}\t{}{tab}{init}", m.n, m.name, m.identity);
    }
    super::write_durable(path, &text)
}

const DEFAULT_SERVER: &str = "https://controlplane.tailscale.com";

// Lowercase scheme and host, without a trailing slash or default port. Empty means the default
// server.
fn norm_server(server: &str) -> String {
    let server = server.trim();
    if server.is_empty() {
        return DEFAULT_SERVER.to_owned();
    }
    let Some((scheme, rest)) = server.split_once("://") else {
        return server.trim_end_matches('/').to_ascii_lowercase();
    };
    let (host, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let scheme = scheme.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    let port = if scheme == "https" { ":443" } else { ":80" };
    let host = host.strip_suffix(port).unwrap_or(&host);
    format!("{scheme}://{host}{}", path.trim_end_matches('/'))
}

fn tailnet(snapshot: &Snapshot) -> &str {
    let name = snapshot.self_node.dns_name.trim_end_matches('.');
    name.split_once('.').map_or("", |(_, t)| t)
}

pub(super) fn network_name(snapshot: &Snapshot) -> Option<String> {
    let network = tailnet(snapshot)
        .split('.')
        .next()
        .filter(|n| !n.is_empty())?;
    Some(sanitized(network).chars().take(MAX_NETWORK).collect())
}

fn offers_default(peer: &Peer, v6: bool) -> bool {
    peer.allowed_ips
        .iter()
        .any(|r| r.prefix_len() == 0 && r.addr().is_ipv6() == v6)
}

fn label(peer: &Peer) -> &str {
    let fqdn = peer.name.trim_end_matches('.');
    fqdn.split('.')
        .next()
        .filter(|l| !l.is_empty())
        .unwrap_or(&peer.host)
}

fn named<'a>(snapshot: &'a Snapshot, name: &str) -> Result<&'a Peer, &'static str> {
    let by_id = |id: i64| snapshot.peers.iter().find(|p| p.id == id);
    (name.parse().ok().and_then(by_id)).map_or_else(|| snapshot.exit_named(name), Ok)
}

fn sanitized(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect()
}

// The exit's own address, only for its name: on the interface, the router would take the peer's
// traffic as local.
fn tailnet_address(peer: &Peer) -> Option<Ipv4Addr> {
    peer.allowed_ips.iter().find_map(|r| match r.addr() {
        IpAddr::V4(ip) if r.prefix_len() == 32 && crate::tailnet_v4(ip) => Some(ip),
        _ => None,
    })
}

// `<network>: Exit <label> <address>`, safe for a quoted ndm description; the id tells apart a
// taken label.
fn entry_name(peer: &Peer, tailnet: &str, taken: &[String]) -> String {
    let network = tailnet.split('.').next().unwrap_or_default();
    let prefix = if network.is_empty() {
        "Exit ".to_owned()
    } else {
        let short: String = sanitized(network).chars().take(MAX_NETWORK).collect();
        format!("{short}: Exit ")
    };
    let safe = sanitized(label(peer));
    let room = |suffix: &str| NAME_LIMIT.saturating_sub(prefix.len() + suffix.len());
    let fit = |suffix: &str| {
        let cut: String = safe.chars().take(room(suffix)).collect();
        format!("{prefix}{cut}{suffix}")
    };
    let address = tailnet_address(peer).map_or(String::new(), |ip| format!(" {ip}"));
    let plain = fit(&address);
    if !taken.contains(&plain) {
        return plain;
    }
    let with_address = format!("-{}{address}", peer.id);
    let suffix = if room(&with_address) >= 1 {
        with_address
    } else {
        format!("-{}", peer.id)
    };
    let out = fit(&suffix);
    debug_assert!(valid_name(&out), "{out}");
    out
}

pub(crate) fn block<'a>(config: &'a str, iface: &str) -> Vec<&'a str> {
    let head = format!("interface {iface}");
    config
        .lines()
        .skip_while(|l| l.trim_end() != head)
        .take_while(|l| l.trim() != "!")
        .map(str::trim)
        .collect()
}

fn interfaces(config: &str) -> Vec<u32> {
    config
        .lines()
        .filter_map(|l| l.trim_end().strip_prefix("interface OpkgTun")?.parse().ok())
        .collect()
}

// Before the device opens. MTU, MSS and name stay as the admin set them, unless the MTU is above
// the device's.
fn setup_commands(
    config: &str,
    n: u32,
    name: &str,
    previous: &str,
    fresh: bool,
    mtu: u16,
) -> Vec<String> {
    let iface = format!("OpkgTun{n}");
    let iface = iface.as_str();
    let lines = block(config, iface);
    let has = |line: &str| lines.contains(&line);
    let starts = |prefix: &str| lines.iter().any(|l| l.starts_with(prefix));
    let mut out = Vec::new();
    if lines.is_empty() {
        out.push(format!("interface {iface}"));
    }
    let current = super::description(lines.iter().copied());
    if current.is_none_or(|c| c == previous && c != name) {
        out.push(format!("interface {iface} description \"{name}\""));
    }
    let above = lines
        .iter()
        .find_map(|l| l.strip_prefix("ip mtu ")?.parse::<u16>().ok())
        .is_some_and(|m| m > mtu);
    let mut wanted = vec!["security-level public".to_owned()];
    if fresh || above {
        wanted.push(format!("ip mtu {mtu}"));
    }
    if fresh {
        wanted.push("ip tcp adjust-mss pmtu".to_owned());
    }
    wanted.push(format!("ip address {} 255.255.255.255", local_address(n)));
    for line in wanted {
        if !has(&line) {
            out.push(format!("interface {iface} {line}"));
        }
    }
    // Keeps a priority set in the web UI.
    if !starts("ip global") {
        out.push(format!("interface {iface} ip global auto"));
    }
    out
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct Keep {
    exit_dns: Vec<ExitNat>,
    specs: Vec<Spec>,
    hosts: Vec<(u32, IpAddr, IfName)>,
    policies: Vec<Policy>,
    upstream: Option<Ipv4Addr>,
    upstream6: Option<Ipv6Addr>,
}

fn nat_fingerprint(
    want: &Keep,
    steers: &[Steer],
    owned: &[u32],
    marks: &[u32],
    v6: bool,
) -> String {
    let upstream = if v6 {
        want.upstream6.map(IpAddr::V6)
    } else {
        want.upstream.map(IpAddr::V4)
    };
    format!(
        "{:?}",
        (
            &want.specs,
            steers,
            upstream,
            &want.exit_dns,
            &want.hosts,
            owned,
            marks
        )
    )
}

trait Host {
    fn open(&mut self, peer: &Peer, n: u32) -> Result<u32, String>;
    // Removes what `owned` has beyond `specs`. Returns whether IPv6 NAT is available.
    fn keep(&mut self, want: Keep, owned: &[u32]) -> Result<bool, String>;
    fn fds(&self) -> Vec<BorrowedFd<'_>> {
        Vec::new()
    }
    fn next(&self) -> Option<Instant> {
        None
    }
    fn notes(&mut self) -> u8 {
        0
    }
    fn tables(&mut self) -> Result<Vec<u32>, String>;
    fn devices(&mut self) -> Vec<u32>;
    fn held(&mut self, n: u32) -> bool {
        crate::in_use(&format!("opkgtun{n}"))
    }
    fn contact(&mut self, id: i64) -> Option<Duration>;
    fn set_link(&mut self, ifindex: u32, up: bool) -> Result<(), String>;
    fn forget(&mut self, flows: &[Flow]) -> Result<bool, String>;
    fn link_up(&mut self, n: u32) -> bool {
        link_up(n)
    }
}

#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
struct Open {
    id: i64,
    n: u32,
    ifindex: u32,
    down: bool,
    lost: bool,
    // Turned off by the admin: no `up` in ndm's config.
    off: bool,
    pending: bool,
    // We raised it from down, which may hide the admin's `down`: read ndm once more.
    confirm: bool,
    v6: bool,
    since: Instant,
    flap: Flap,
}

// Each return of a lost exit costs an ndm read and a link flip, so only the first is immediate.
#[derive(Clone, Debug, Default)]
struct Flap {
    count: u8,
    lost_at: Option<Instant>,
    back_at: Option<Instant>,
    held: bool,
}

impl Flap {
    fn hold(&self) -> Duration {
        if self.count == 0 {
            return Duration::ZERO;
        }
        (FLAP_HOLD * (1 << self.count.min(5))).min(FLAP_HOLD_MAX)
    }
    fn until(&self) -> Option<Instant> {
        Some(self.lost_at? + self.hold())
    }
    fn lost(&mut self, now: Instant) {
        if self
            .back_at
            .is_none_or(|at| now.duration_since(at) >= FLAP_FORGET)
        {
            self.count = 0;
        }
        self.lost_at = Some(now);
        self.held = false;
    }
    fn back(&mut self, now: Instant) {
        self.count = self.count.saturating_add(1);
        self.back_at = Some(now);
        self.held = false;
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Plan {
    peers: Vec<(String, String, bool)>,
    address: Ipv4Addr,
    address6: Option<Ipv6Addr>,
    upstream: Option<Ipv4Addr>,
    upstream6: Option<Ipv6Addr>,
    // What the DNS of the exits is planned from.
    dns: crate::kdns::plan::Facts,
    proxies: Vec<Option<u16>>,
}

#[derive(Debug, PartialEq, Eq)]
struct Assigned {
    id: i64,
    n: u32,
    name: String,
    previous: String,
}

#[allow(clippy::struct_excessive_bools)] // Independent flags of one thread's state.
struct Manager<'a> {
    kdns: exit_dns::ExitDns,
    stop: &'a AtomicBool,
    names: Vec<String>,
    ipv6_available: bool,
    main: Option<u32>,
    // Normalized.
    server: String,
    mtu: u16,
    boot: String,
    policies_stale: bool,
    repass: bool,
    kept: bool,
    path: PathBuf,
    boot_marks: super::marks::Marks,
    mapping: Vec<Mapped>,
    opened: Vec<Open>,
    address6: Option<Ipv6Addr>,
    upstream: Option<Ipv4Addr>,
    upstream6: Option<Ipv6Addr>,
    policies: Vec<Policy>,
    clean: bool,
    applied: Option<Plan>,
    row_paths: Vec<(u32, &'static str)>,
    report: Report,
    error: Option<String>,
    retry: Option<Duration>,
    policy_error: Option<String>,
    policy_backoff: Backoff,
    forgotten: Vec<(Flow, Instant)>,
    forget_off: bool,
    forget_due: Option<Instant>,
    forget_error: String,
}

impl<'a> Manager<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        stop: &'a AtomicBool,
        names: Vec<String>,
        main: Option<u32>,
        server: &str,
        mtu: u16,
        boot: String,
        path: PathBuf,
        boot_marks: super::marks::Marks,
        mapping: Vec<Mapped>,
    ) -> Self {
        Self {
            kdns: exit_dns::ExitDns::new(),
            stop,
            names,
            ipv6_available: false,
            main,
            server: norm_server(server),
            mtu,
            boot,
            policies_stale: true,
            repass: false,
            kept: false,
            path,
            boot_marks,
            mapping,
            opened: Vec::new(),
            address6: None,
            upstream: None,
            upstream6: None,
            policies: Vec::new(),
            clean: false,
            applied: None,
            row_paths: Vec::new(),
            report: Report::default(),
            error: None,
            retry: None,
            policy_error: None,
            policy_backoff: Backoff::new(),
            forgotten: Vec::new(),
            forget_off: false,
            forget_due: None,
            forget_error: String::new(),
        }
    }
}

impl Manager<'_> {
    fn identity(&self, id: i64) -> String {
        format!("{} {id}", self.server)
    }

    fn winner(&self, id: i64) -> Option<u32> {
        let identity = self.identity(id);
        self.mapping
            .iter()
            .find(|m| m.identity == identity)
            .map(|m| m.n)
    }

    fn wanted<'a>(&mut self, snapshot: &'a Snapshot) -> Vec<&'a Peer> {
        let mut peers: Vec<&Peer> = Vec::new();
        let mut notes = Vec::new();
        for name in &self.names {
            match named(snapshot, name) {
                Err(why) => notes.push(format!("{name}: {why}")),
                Ok(p) if !offers_default(p, false) => {
                    notes.push(format!("{name}: offers no IPv4 default route"));
                }
                Ok(p) if !peers.iter().any(|q| q.id == p.id) => peers.push(p),
                Ok(_) => {}
            }
        }
        for p in snapshot.peers.iter().filter(|p| offers_default(p, false)) {
            if !peers.iter().any(|q| q.id == p.id) {
                notes.push(format!("{}: not selected, id {}", label(p), p.id));
            }
        }
        // An open device never closes and keeps its place.
        let mut room = MAX_EXITS.saturating_sub(self.opened.len());
        peers.retain(|p| {
            let n = self.winner(p.id);
            if self.opened.iter().any(|o| Some(o.n) == n) {
                return true;
            }
            if room == 0 {
                notes.push(format!("{}: skipped, at most {MAX_EXITS} exits", label(p)));
                return false;
            }
            room -= 1;
            true
        });
        self.report.notes = notes;
        peers
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn owned(&self, host: &mut (impl Host + ?Sized)) -> Vec<u32> {
        let devices = host.devices();
        self.mapping
            .iter()
            .map(|m| m.n)
            .filter(|n| {
                self.opened.iter().any(|o| o.n == *n) || !devices.contains(n) || !host.held(*n)
            })
            .collect()
    }

    // Names and interfaces for the peers. Records a new mapping before use, so a crash leaves no
    // interface without an owner. None if it cannot.
    fn assign(
        &mut self,
        snapshot: &Snapshot,
        peers: &[&Peer],
        config: &str,
        tables: &[u32],
        devices: &[u32],
    ) -> Option<Vec<Assigned>> {
        let existing = interfaces(config);
        let mut out = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let before = self.mapping.clone();
        let winners: Vec<u32> = peers.iter().filter_map(|p| self.winner(p.id)).collect();
        let (opened, clean) = (&self.opened, self.clean);
        self.mapping.retain(|m| {
            !clean
                || winners.contains(&m.n)
                || existing.contains(&m.n)
                || opened.iter().any(|o| o.n == m.n)
        });
        for peer in peers {
            let won = self.winner(peer.id);
            let held = self.mapping.iter().filter(|m| Some(m.n) != won);
            let taken: Vec<String> = held.map(|m| m.name.clone()).chain(names.clone()).collect();
            let name = entry_name(peer, tailnet(snapshot), &taken);
            names.push(name.clone());
            if let Some(m) = self.mapping.iter_mut().find(|m| Some(m.n) == won) {
                out.push(Assigned {
                    id: peer.id,
                    n: m.n,
                    previous: m.name.clone(),
                    name,
                });
                continue;
            }
            let free = (1..=MAX_N).find(|n| {
                Some(*n) != self.main
                    && !existing.contains(n)
                    && !devices.contains(n)
                    && !tables.contains(&table(*n))
                    && !self
                        .mapping
                        .iter()
                        .any(|m| m.n == *n || band(m.n) == band(*n))
            });
            let Some(n) = free else {
                self.report.notes.push(format!(
                    "{}: no free OpkgTun; remove the unused connections",
                    label(peer)
                ));
                continue;
            };
            self.mapping.push(Mapped {
                n,
                name: name.clone(),
                identity: self.identity(peer.id),
                init: Init::Unknown,
            });
            out.push(Assigned {
                id: peer.id,
                n,
                previous: name.clone(),
                name,
            });
        }
        if self.mapping != before
            && let Err(e) = store_mapping(&self.path, &self.mapping)
        {
            self.report
                .notes
                .push(format!("{}: {e}", self.path.display()));
            self.mapping = before;
            return None;
        }
        Some(out)
    }

    fn specs(&self) -> Vec<Spec> {
        self.opened
            .iter()
            .map(|o| Spec {
                id: o.id,
                n: o.n,
                ifindex: o.ifindex,
                up: !o.down && !o.lost && !o.off && !o.pending,
                address6: self.address6.filter(|_| o.v6),
            })
            .collect()
    }

    fn read_policies(&mut self, ndm: &mut dyn Runner, now: Instant) {
        if !self.policies_stale || self.opened.is_empty() || !self.policy_backoff.due(now) {
            return;
        }
        crate::memo::fresh("show rc ip policy");
        let read = ndm
            .run("show ip policy")
            .and_then(|state| Ok((state, crate::memo::Memo(ndm).run("show rc ip policy")?)));
        match read {
            Ok((state, config)) => {
                self.policies = parse_policies(&clean(&state), &config);
                self.policies_stale = false;
                self.policy_backoff.succeeded();
                self.policy_error = None;
            }
            Err(e) => {
                let wait = self.policy_backoff.failed(now);
                self.policy_error = Some(format!(
                    "policies unread, the last ones kept: {}; retrying in {} s",
                    super::first_line(&e),
                    wait.as_secs()
                ));
            }
        }
    }

    fn keep(
        &mut self,
        ndm: &mut dyn Runner,
        host: &mut (impl Host + ?Sized),
        now: Instant,
    ) -> Result<(), String> {
        self.kept = true;
        self.read_policies(ndm, now);
        let snapshot = crate::lock(&LATEST).clone();
        if let Some(snapshot) = snapshot {
            self.kdns
                .plan(ndm, &snapshot, &self.specs(), &self.policies, now)?;
        }
        let result = self.restore(host);
        if result.is_ok() {
            self.clean = true;
            self.kdns.kept(ndm);
            // A flow forgotten while its NAT rule was missing has a wrong entry again.
            self.forgotten.clear();
            self.leave_out_forgotten();
        }
        if self.row_paths != self.kdns.row_paths() {
            self.repass = true;
        }
        result.and_then(|()| self.kdns.owed().map_or(Ok(()), Err))
    }

    fn restore(&mut self, host: &mut (impl Host + ?Sized)) -> Result<(), String> {
        let specs = self.specs();
        self.kdns.retain_routes(&specs, &self.policies);
        let want = Keep {
            exit_dns: self.kdns.nat.clone(),
            hosts: Vec::new(),
            specs: specs.clone(),
            policies: self.policies.clone(),
            upstream: self.upstream,
            upstream6: self.upstream6,
        };
        let owned = self.owned(host);
        self.kdns.quiesce()?;
        let result = host.keep(want, &owned);
        let available = result.as_ref().copied().unwrap_or(false);
        if self.ipv6_available != available {
            self.ipv6_available = available;
            self.applied = None;
            self.repass = true;
        }
        result?;
        self.kdns.activate();
        *crate::lock(&DNS_PROFILES) = self.kdns.covered_profiles(&self.policies, &specs);
        Ok(())
    }

    // Follows peers and links. `up` and `down` are the admin's: reads ndm only if the link may show
    // a change or, for an exit that is off, with `backstop` (`ermine status`).
    fn follow_contact(
        &mut self,
        ndm: &mut dyn Runner,
        host: &mut (impl Host + ?Sized),
        now: Instant,
        backstop: bool,
    ) {
        let mut changed = false;
        for i in 0..self.opened.len() {
            let Open {
                id,
                n,
                ifindex,
                down,
                lost,
                off,
                pending,
                confirm,
                since,
                ..
            } = self.opened[i].clone();
            if pending {
                continue;
            }
            if off && lost {
                self.opened[i].lost = false;
            }
            let lost = lost && !off;
            let flag = host.link_up(n);
            // We hold it down, whatever raised it.
            if (down || lost) && flag {
                let _ = host.set_link(ifindex, false);
            }
            if down {
                continue;
            }
            let iface = format!("OpkgTun{n}");
            // Empty after `no interface`: the exit goes on, on the device that we hold.
            let read = |ndm: &mut dyn Runner| {
                super::fresh_interface_config(ndm, &iface)
                    .ok()
                    .filter(|text| !text.is_empty())
                    .map(|text| block(&text, &iface).contains(&"up"))
            };
            // ndm's `up` may leave the flag unchanged.
            if !lost && (off == flag || confirm || off && backstop) {
                let Some(up) = read(ndm) else { continue };
                self.opened[i].confirm = false;
                if up == off {
                    self.switched(i, !up);
                    changed = true;
                }
                if up && !flag && host.set_link(ifindex, true).is_ok() {
                    self.opened[i].confirm = true;
                }
                if !up && flag {
                    let _ = host.set_link(ifindex, false);
                }
            }
            if self.opened[i].off {
                continue;
            }
            let Some(silent) = host.contact(id) else {
                continue;
            };
            let alive = silent < CONTACT_WINDOW || now.duration_since(since) < CONTACT_WINDOW;
            if alive != lost {
                if lost && std::mem::take(&mut self.opened[i].flap.held) {
                    changed = true;
                }
                continue;
            }
            if !alive {
                if host.set_link(ifindex, false).is_ok() {
                    self.opened[i].lost = true;
                    self.opened[i].flap.lost(now);
                    changed = true;
                }
                continue;
            }
            // Back too soon after an earlier return.
            if self.opened[i].flap.until().is_some_and(|until| now < until) {
                if !std::mem::replace(&mut self.opened[i].flap.held, true) {
                    changed = true;
                }
                continue;
            }
            let Some(up) = read(ndm) else { continue };
            if !up {
                self.switched(i, true);
                self.opened[i].flap.held = false;
            } else if host.set_link(ifindex, true).is_ok() {
                self.opened[i].confirm = true;
                self.opened[i].flap.back(now);
            } else {
                continue;
            }
            self.opened[i].lost = false;
            changed = true;
        }
        if changed {
            self.applied = None;
            self.repass = true;
        }
    }

    fn due(&self) -> Option<Instant> {
        let repeat = || Some(self.forgotten.first()?.1 + FORGET_REPEAT);
        let mut due = self.forget_due.or_else(repeat);
        if self.policies_stale && !self.opened.is_empty() {
            sooner(&mut due, self.policy_backoff.next());
        }
        sooner(&mut due, self.kdns.grace_due());
        due
    }

    fn contact_due(&self, host: &mut (impl Host + ?Sized), now: Instant) -> Option<Instant> {
        let mut due = None;
        for o in &self.opened {
            if o.pending || o.down || o.off {
                continue;
            }
            if o.lost {
                let at = match o.flap.until() {
                    Some(until) if o.flap.held && until > now => until,
                    _ => now + LOST_CHECK,
                };
                sooner(&mut due, Some(at));
                continue;
            }
            let Some(silent) = host.contact(o.id) else {
                continue;
            };
            let grace = o.since + CONTACT_WINDOW;
            let at = match CONTACT_WINDOW.checked_sub(silent) {
                Some(left) if !left.is_zero() => (now + left).max(grace) + CONTACT_SLACK,
                _ if now < grace => grace + CONTACT_SLACK,
                _ => now + LOST_CHECK,
            };
            sooner(&mut due, Some(at));
        }
        due
    }

    // The engine refused these connections: conntrack holds a translation of older rules. Without
    // the entry, the next packet meets the rules again.
    fn forget_refused(&mut self, host: &mut (impl Host + ?Sized), now: Instant) {
        // Without conntrack they stay queued, and nothing wakes us.
        if self.forget_off || self.forget_due.is_some_and(|at| now < at) {
            return;
        }
        let flows = exit_nat::take_refused();
        self.forget_due = (!flows.is_empty()).then(|| now + FORGET_PACE);
        self.forget(host, &flows, now);
        self.leave_out_forgotten();
    }

    // Or flows that stay refused could fill the queue.
    fn leave_out_forgotten(&self) {
        exit_nat::leave_out(self.forgotten.iter().map(|(flow, _)| *flow));
    }

    fn forget(&mut self, host: &mut (impl Host + ?Sized), flows: &[Flow], now: Instant) {
        if self.forget_off {
            return;
        }
        self.forgotten
            .retain(|(_, at)| now.duration_since(*at) < FORGET_REPEAT);
        let mut new: Vec<Flow> = Vec::new();
        for flow in flows {
            if new.len() < exit_nat::REFUSED_MAX
                && !new.contains(flow)
                && !self.forgotten.iter().any(|(known, _)| known == flow)
            {
                new.push(*flow);
            }
        }
        if new.is_empty() {
            return;
        }
        // Also after an error: it may be of one flow, or come after the removal.
        let result = host.forget(&new);
        self.forgotten
            .extend(new.into_iter().map(|flow| (flow, now)));
        match result {
            Ok(true) => self.forget_error.clear(),
            Ok(false) => {
                self.forget_off = true;
                self.forget_due = None;
                self.forgotten.clear();
                tracing::warn!(
                    "exit: no conntrack netlink in this kernel: a connection whose packets \
                     an exit device refuses stays dropped until its conntrack entry expires"
                );
            }
            Err(e) => {
                if e != self.forget_error && !helper_closing(&e) {
                    tracing::warn!("exit: conntrack: {e}");
                }
                self.forget_error = e;
            }
        }
    }

    fn switched(&mut self, i: usize, off: bool) {
        self.opened[i].off = off;
        if let Err(e) = self.set_init(self.opened[i].n, &Init::Set) {
            tracing::warn!("exit: {e}");
        }
    }

    fn init(&self, m: &Mapped) -> Init {
        self.boot_marks
            .effective(&format!("OpkgTun{}", m.n), &m.init)
    }

    fn set_init(&mut self, n: u32, init: &Init) -> Result<(), String> {
        let Some(i) = self.mapping.iter().position(|m| m.n == n) else {
            return Ok(());
        };
        self.boot_marks
            .put(&format!("OpkgTun{n}"), init)
            .map_err(|e| format!("OpkgTun{n}: boot mark: {e}"))?;
        let durable = super::marks::durable(init, &self.mapping[i].init);
        if self.mapping[i].init == durable {
            return Ok(());
        }
        let mut mapping = self.mapping.clone();
        mapping[i].init = durable;
        store_mapping(&self.path, &mapping).map_err(|e| format!("{}: {e}", self.path.display()))?;
        self.mapping = mapping;
        Ok(())
    }

    fn read_config(
        &self,
        ndm: &mut dyn Runner,
        host: &mut (impl Host + ?Sized),
    ) -> Result<String, String> {
        let mut wanted = host.devices();
        for m in self.mapping.iter().filter(|m| !wanted.contains(&m.n)) {
            crate::memo::fresh(&format!("show rc interface OpkgTun{}", m.n));
        }
        wanted.extend(self.mapping.iter().map(|m| m.n));
        wanted.extend(self.main);
        wanted.sort_unstable();
        wanted.dedup();
        let ndm = &mut crate::memo::Memo(ndm);
        let mut config = String::new();
        for n in wanted {
            config.push_str(&super::interface_config(ndm, &format!("OpkgTun{n}"))?);
        }
        Ok(config)
    }

    fn reconcile(
        &mut self,
        ndm: &mut dyn Runner,
        host: &mut (impl Host + ?Sized),
        snapshot: &Snapshot,
        now: Instant,
    ) -> bool {
        self.repass = false;
        let peers = self.wanted(snapshot);
        let (Some(address), address6) = super::picked(&snapshot.addresses) else {
            self.error = None;
            return false;
        };
        self.address6 = address6;
        self.upstream = upstream4(snapshot);
        self.upstream6 = upstream6(snapshot);
        let plan = Plan {
            peers: peers
                .iter()
                .map(|p| {
                    let identity = self.identity(p.id);
                    (identity, p.name.clone(), offers_default(p, true))
                })
                .collect(),
            address,
            address6: self.address6,
            upstream: self.upstream,
            upstream6: self.upstream6,
            dns: exit_dns::facts(snapshot),
            proxies: peers.iter().map(|p| p.dns_proxy).collect(),
        };
        if self.applied.as_ref() == Some(&plan) && self.row_paths == self.kdns.row_paths() {
            self.error = None;
            return true;
        }
        let ok = self.pass(ndm, host, snapshot, &peers, now);
        if ok {
            self.applied = Some(plan);
            self.error = None;
        } else if self.error.is_none() {
            self.error = self.report.notes.last().cloned();
        }
        ok
    }

    fn configure(
        &mut self,
        ndm: &mut dyn Runner,
        a: &Assigned,
        config: &str,
        held: bool,
    ) -> Result<(), String> {
        let n = a.n;
        let iface = format!("OpkgTun{n}");
        if held {
            return Err(format!("{iface}: held by another process, left alone"));
        }
        if !self.opened.iter().any(|o| o.n == n) && self.opened.iter().any(|o| band(o.n) == band(n))
        {
            return Err(format!(
                "{iface}: its port band is in use by another open exit"
            ));
        }
        let created = block(config, &iface).is_empty();
        // One empty answer is no proof.
        if created && !super::tunnel_lost(ndm, &iface)? {
            return Err(format!("{iface}: ndm gave an empty answer"));
        }
        if created {
            self.set_init(n, &Init::Unknown)?;
        }
        let fresh = created
            || self
                .mapping
                .iter()
                .any(|m| m.n == n && self.init(m) == Init::Unknown);
        let commands = setup_commands(config, n, &a.name, &a.previous, fresh, self.mtu);
        if !created {
            for c in &commands {
                tracing::warn!("exit: {c}");
            }
        }
        let mut writes = crate::memo::Memo(ndm);
        commands
            .iter()
            .try_for_each(|c| writes.run(c).map(drop))
            .map_err(|e| {
                // The admin deleted it while its device is open here.
                if created && self.opened.iter().any(|o| o.n == n) {
                    super::lose_tunnel(&iface)
                } else {
                    format!("{iface}: {e}")
                }
            })
    }

    fn rename(&mut self, n: u32, name: &str) -> Result<(), String> {
        let mut mapping = self.mapping.clone();
        if let Some(m) = mapping.iter_mut().find(|m| m.n == n) {
            name.clone_into(&mut m.name);
        }
        store_mapping(&self.path, &mapping).map_err(|e| format!("OpkgTun{n}: {e}"))?;
        self.mapping = mapping;
        Ok(())
    }

    // Opens the device if needed. Returns its place in `opened`.
    fn adopt(
        &mut self,
        host: &mut (impl Host + ?Sized),
        peer: &Peer,
        n: u32,
        now: Instant,
    ) -> Result<usize, String> {
        let v6 = offers_default(peer, true);
        if let Some(i) = self.opened.iter().position(|o| o.n == n) {
            self.opened[i].id = peer.id;
            self.opened[i].v6 = v6;
            return Ok(i);
        }
        let ifindex = host.open(peer, n).map_err(|e| format!("OpkgTun{n}: {e}"))?;
        self.opened.push(Open {
            id: peer.id,
            n,
            ifindex,
            down: false,
            lost: false,
            off: false,
            pending: true,
            confirm: false,
            v6,
            since: now,
            flap: Flap::default(),
        });
        Ok(self.opened.len() - 1)
    }

    fn raise(
        &mut self,
        ndm: &mut dyn Runner,
        host: &mut (impl Host + ?Sized),
        i: usize,
        config: &str,
        now: Instant,
    ) -> Result<(), String> {
        let (n, ifindex) = (self.opened[i].n, self.opened[i].ifindex);
        let iface = format!("OpkgTun{n}");
        let failed = |e: String| format!("{iface}: {e}");
        let was = host.link_up(n);
        let lines = block(config, &iface);
        let up = lines.contains(&"up");
        // Whether ermine may write ndm's `up`.
        let (raise, init) = if lines.is_empty() {
            (true, Init::Set)
        } else {
            let mapped = self.mapping.iter().find(|m| m.n == n);
            mapped
                .map_or_default(|m| self.init(m))
                .admit(up, &self.boot)
        };
        let off = !raise && !up;
        if raise {
            // The intent first: `up` may succeed and the mark fail.
            self.set_init(n, &Init::Raising(self.boot.clone()))
                .map_err(failed)?;
            crate::memo::Memo(ndm)
                .run(&format!("interface {iface} up"))
                .map_err(failed)?;
        }
        if !off {
            host.set_link(ifindex, true).map_err(failed)?;
        }
        let o = &mut self.opened[i];
        o.down = false;
        o.pending = false;
        o.off = off;
        o.confirm = !off && !was;
        o.lost = false;
        o.flap.held = false;
        o.since = now;
        self.set_init(n, &init)
    }

    fn pass(
        &mut self,
        ndm: &mut dyn Runner,
        host: &mut (impl Host + ?Sized),
        snapshot: &Snapshot,
        peers: &[&Peer],
        now: Instant,
    ) -> bool {
        self.error = None;
        let config = match self.read_config(ndm, host) {
            Ok(text) => text,
            Err(e) => {
                let e = format!("ndm: {}", super::first_line(&e));
                self.report.notes.push(e.clone());
                self.error = Some(e);
                return false;
            }
        };
        self.applied = None;
        let tables = match host.tables() {
            Ok(tables) => tables,
            Err(e) => {
                self.report.notes.push(format!("exit routes: {e}"));
                return false;
            }
        };
        let devices = host.devices();
        let Some(assigned) = self.assign(snapshot, peers, &config, &tables, &devices) else {
            return false;
        };
        let mut ok = assigned.len() == peers.len();
        let mut first: Option<String> = None;
        let mut failed = |notes: &mut Vec<String>, what: String| {
            first.get_or_insert_with(|| what.clone());
            notes.push(what);
            ok = false;
        };
        let mut ready = Vec::new();
        for a in &assigned {
            if self.stopping() {
                return false;
            }
            let Some(peer) = peers.iter().find(|p| p.id == a.id) else {
                continue;
            };
            let open = self.opened.iter().any(|o| o.n == a.n);
            let held = !open && devices.contains(&a.n) && host.held(a.n);
            if let Err(e) = self.configure(ndm, a, &config, held) {
                failed(&mut self.report.notes, e);
                continue;
            }
            // The exit runs even if its name cannot be saved.
            if a.previous != a.name
                && let Err(e) = self.rename(a.n, &a.name)
            {
                failed(&mut self.report.notes, e);
            }
            match self.adopt(host, peer, a.n, now) {
                Ok(i) if self.opened[i].pending || self.opened[i].down => ready.push(i),
                Ok(_) => {}
                Err(e) => failed(&mut self.report.notes, e),
            }
        }
        for i in ready {
            if self.stopping() {
                return false;
            }
            if let Err(e) = self.raise(ndm, host, i, &config, now) {
                failed(&mut self.report.notes, e);
            }
        }
        for o in &mut self.opened {
            if o.down || assigned.iter().any(|a| a.n == o.n) {
                continue;
            }
            match host.set_link(o.ifindex, false) {
                Ok(()) => o.down = true,
                Err(e) => failed(&mut self.report.notes, format!("OpkgTun{}: {e}", o.n)),
            }
        }
        if let Err(e) = self.keep(ndm, host, now) {
            failed(&mut self.report.notes, format!("exit: {e}"));
        }
        self.write_rows(&config, peers);
        self.error = first;
        ok
    }

    fn schedule(&mut self, backoff: &mut Backoff, ok: bool, now: Instant) -> Option<Instant> {
        if ok || self.error.is_none() {
            backoff.succeeded();
            self.retry = None;
            None
        } else {
            let wait = backoff.failed(now);
            self.retry = Some(wait);
            Some(now + wait)
        }
    }

    fn issue(&self) -> Option<String> {
        let pass = self.error.as_ref().map(|e| match self.retry {
            Some(wait) if !super::restart_requested() => {
                format!("{e}; retrying in {} s", wait.as_secs())
            }
            _ => e.clone(),
        });
        let texts: Vec<String> = pass.into_iter().chain(self.policy_error.clone()).collect();
        (!texts.is_empty()).then(|| format!("--keenetic-exits: {}", texts.join("; ")))
    }

    fn sweep(&mut self, host: &mut (impl Host + ?Sized)) {
        if let Err(e) = ermine_dns::config::quiesce_exit_scopes(&[]) {
            tracing::warn!("exit DNS: {e}; retaining exit routing");
            return;
        }
        let owned = self.owned(host);
        let result = host.keep(Keep::default(), &owned);
        self.clean = result.is_ok();
        if let Err(e) = result
            && !helper_closing(&e)
        {
            tracing::warn!("exit: on stop: {e}; the network helper's ledger removes what is left");
        }
    }

    fn forget_absent(&mut self, ndm: &mut dyn Runner) {
        let before = self.mapping.len();
        let opened = &self.opened;
        self.mapping.retain(|m| {
            opened.iter().any(|o| o.n == m.n)
                || !matches!(
                    super::interface_config(ndm, &format!("OpkgTun{}", m.n)),
                    Ok(config) if config.is_empty()
                )
        });
        if self.mapping.len() != before
            && let Err(e) = store_mapping(&self.path, &self.mapping)
        {
            tracing::warn!("exit: on stop: {}: {e}", self.path.display());
        }
    }

    fn write_rows(&mut self, config: &str, peers: &[&Peer]) {
        self.row_paths = self.kdns.row_paths();
        let mut rows = Vec::new();
        let (mut n_up, mut offered) = (0, 0);
        for m in &self.mapping {
            let iface = format!("OpkgTun{}", m.n);
            let id = m
                .identity
                .rsplit(' ')
                .next()
                .and_then(|i| i.parse::<i64>().ok());
            let peer = peers.iter().find(|p| self.winner(p.id) == Some(m.n));
            let ours = id.is_some_and(|id| self.winner(id) == Some(m.n));
            offered += usize::from(peer.is_some());
            let exit = |p: &Peer| format!("\"{}\" exit {} id {}", m.name, label(p), p.id);
            let mut ipv6 = None;
            let (text, up) = match peer {
                Some(p) if self.opened.iter().any(|o| o.n == m.n && o.off) => (
                    format!("{}: down in ndm, set in the web UI", exit(p)),
                    Some(false),
                ),
                Some(p) if self.opened.iter().any(|o| o.n == m.n && o.lost) => {
                    let held = self
                        .opened
                        .iter()
                        .find(|o| o.n == m.n && o.flap.held)
                        .map(|o| o.flap.hold().as_secs());
                    let state = held.map_or_else(
                        || "no contact, link down".to_owned(),
                        |s| format!("contact keeps dropping, link held {s} s from the last loss"),
                    );
                    (format!("{}: {state}", exit(p)), Some(false))
                }
                Some(p) => {
                    n_up += 1;
                    let via = self
                        .kdns
                        .plans
                        .iter()
                        .find(|plan| plan.n == m.n)
                        .map_or_else(
                            || {
                                if self.kdns.serves(m.n) {
                                    "DNS plan pending".to_owned()
                                } else {
                                    "no hosts yet".to_owned()
                                }
                            },
                            |plan| plan.path.describe(label(p)),
                        );
                    let families = if !offers_default(p, true) || self.address6.is_none() {
                        ", IPv4"
                    } else if self.ipv6_available {
                        ipv6 = Some(p.id);
                        ""
                    } else {
                        ", IPv4, IPv6 closed (NAT unavailable)"
                    };
                    (format!("{}: up, {via}{families}", exit(p)), Some(true))
                }
                None if ours => (
                    format!(
                        "\"{}\": not offered, kept down; remove: drop its policy permits, `no interface {iface}`, `system configuration save`",
                        m.name
                    ),
                    Some(false),
                ),
                None => (format!("\"{}\": another account's, unused", m.name), None),
            };
            rows.push(Row {
                iface,
                text,
                up,
                ipv6,
            });
        }
        for n in interfaces(config) {
            if Some(n) != self.main && !self.mapping.iter().any(|m| m.n == n) {
                rows.push(Row {
                    iface: format!("OpkgTun{n}"),
                    text: "owner unknown, unused".to_owned(),
                    ..Row::default()
                });
            }
        }
        self.report.rows = rows;
        self.report.exits = (n_up, offered);
    }
}

fn link_state(n: u32) -> Option<(u32, bool)> {
    Some((netlink::ifindex(&format!("opkgtun{n}")).ok()?, link_up(n)))
}
fn validate_links(
    specs: &[Spec],
    mut state: impl FnMut(u32) -> Option<(u32, bool)>,
) -> Result<(), String> {
    if specs
        .iter()
        .any(|s| state(s.n).is_none_or(|(i, up)| i != s.ifindex || (s.up && !up)))
    {
        Err("exit link changed; replan DNS".into())
    } else {
        Ok(())
    }
}

fn link_up(n: u32) -> bool {
    link_up_named(&format!("opkgtun{n}"))
}

pub(super) fn link_up_named(device: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{device}/flags"))
        .ok()
        .and_then(|flags| u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|flags| flags & 1 != 0)
}

fn opkgtun_devices() -> Vec<u32> {
    let Ok(dir) = std::fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    dir.flatten()
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_prefix("opkgtun")?
                .parse()
                .ok()
        })
        .collect()
}

#[allow(clippy::too_many_lines)] // Ordered startup, reconciliation and shutdown.
pub fn run(
    stop: &AtomicBool,
    mtu: u16,
    offload: bool,
    queue: u32,
    attach: Attach<'_>,
    contact: &dyn Fn(i64) -> Option<Duration>,
) {
    let Some(config) = CONFIG.get() else { return };
    let main = config
        .main
        .strip_prefix("OpkgTun")
        .and_then(|n| n.parse().ok());
    let mut manager = Manager::new(
        stop,
        config.names.clone(),
        main,
        &config.server,
        mtu,
        super::boot_id(),
        config.mapping.clone(),
        config.boot_marks.clone(),
        std::fs::read_to_string(&config.mapping)
            .map_or_default(|text| parse_mapping(&text))
            .into_iter()
            .filter(|m| Some(m.n) != main)
            .collect(),
    );
    let mut ndm = Ndmc(config.ndmc.clone());
    if let Err(e) = crate::worker::ensure() {
        tracing::warn!("exit DNS: no ndm event thread: {e}");
    }
    let mut host = match remote::Remote::new(config, mtu, offload, queue, attach, contact) {
        Ok(remote) => remote,
        Err(error) => {
            health::report(
                Area::Exits,
                Some(format!("--keenetic-exits is off: exit helper: {error}")),
            );
            return;
        }
    };
    manager.sweep(&mut host);
    let mut backoff = Backoff::new();
    let mut keep_backoff = Backoff::new();
    let (mut retry, mut keep_due) = (None, Some(Instant::now()));
    let mut contact_due: Option<Instant> = None;
    let mut last_error = String::new();
    let mut spin = ermine_core::poll::Spin::new("er-exits");
    if WAKE.get().is_none()
        && let Ok(created) = ermine_core::poll::Wake::new()
    {
        let _ = WAKE.set(created);
    }
    exit_nat::on_refused(wake);
    if let Err(e) = crate::worker::add("exits", Box::new(Asker)) {
        tracing::warn!("exit DNS: no ndm events: {e}");
    }
    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        let mut until = keep_due;
        let mapped = crate::lock(&LATEST).is_some();
        sooner(&mut until, pass_due(manager.repass, retry, mapped, now));
        sooner(&mut until, contact_due);
        sooner(&mut until, manager.due());
        sooner(&mut until, host.next());
        let started = Instant::now();
        let input = sleep_until(WAKE.get(), &host.fds(), until);
        spin.waited(started, input);
        if stop.load(Ordering::Acquire) {
            break;
        }
        let now = Instant::now();
        let asked = ASKED.swap(0, Ordering::AcqRel);
        let fresh = asked & ASK_FRESH != 0;
        let notes = host.notes();
        if fresh || notes & NOTE_POLICY != 0 {
            manager.policies_stale = true;
        }
        // Ahead of the pass, whose ndmc waits while ndm is busy with this rewrite. Links first, so
        // the routes match their new state.
        if notes != 0 || fresh || contact_due.is_some_and(|at| now >= at) {
            manager.follow_contact(&mut ndm, &mut host, now, fresh);
        }
        let policies_due = manager.policies_stale
            && !manager.opened.is_empty()
            && manager.policy_backoff.next().is_some_and(|at| now >= at);
        let grace = manager.kdns.grace_due().is_some_and(|at| now >= at);
        if notes != 0 || asked != 0 || policies_due || grace {
            sooner(&mut keep_due, Some(now));
        }
        manager.forget_refused(&mut host, Instant::now());
        manager.kept = false;
        let snapshot = crate::lock(&LATEST).clone();
        if let Some(snapshot) = snapshot
            && retry.is_none_or(|at| now >= at)
        {
            let ok = manager.reconcile(&mut ndm, &mut host, &snapshot, now);
            retry = manager.schedule(&mut backoff, ok, now);
            health::report(Area::Exits, manager.issue());
            publish(&manager);
        }
        if manager.kept {
            keep_due = None;
        }
        if keep_due.is_some_and(|at| now >= at) {
            let kept = manager.keep(&mut ndm, &mut host, now);
            keep_due = if kept.is_ok() {
                keep_backoff.succeeded();
                None
            } else {
                Some(now + keep_backoff.failed(now))
            };
            health::report(Area::Exits, manager.issue());
            publish(&manager);
            let error = kept.err().unwrap_or_default();
            if error != last_error && !error.is_empty() {
                tracing::warn!("exit: {error}");
            }
            last_error = error;
        }
        contact_due = manager.contact_due(&mut host, Instant::now());
    }
    if let Err(e) = manager.kdns.stop(&mut ndm) {
        tracing::warn!("exit DNS: {e}; retaining exit routing");
        return;
    }
    manager.sweep(&mut host);
    manager.forget_absent(&mut ndm);
}

fn pass_due(repass: bool, retry: Option<Instant>, mapped: bool, now: Instant) -> Option<Instant> {
    if !mapped {
        None
    } else if repass && retry.is_none() {
        Some(now)
    } else {
        retry
    }
}

fn publish(manager: &Manager<'_>) {
    let mut report = crate::lock(&REPORT);
    report.own.clone_from(&manager.report);
    report.dns.clone_from(&manager.kdns.lines);
    report.dns_rows = manager.kdns.rows();
}

struct Asker;
impl crate::worker::Job for Asker {
    fn wants(&self) -> crate::events::Trig {
        crate::events::CONFIG_CHANGE | crate::events::LINK
    }
    fn turn(&mut self, why: crate::events::Trig) -> Option<Instant> {
        crate::events::settle_generations();
        if why != 0 {
            ask(ASK_DNS);
        }
        Some(Instant::now() + crate::NEVER)
    }
}

pub(crate) fn helper_closing(error: &str) -> bool {
    error.contains("Broken pipe") || error.contains("closed for shutdown")
}

pub(crate) fn summary() -> Option<String> {
    if !configured() {
        return None;
    }
    let report = crate::lock(&REPORT);
    let ours: Vec<bool> = report.own.rows.iter().filter_map(|r| r.up).collect();
    let up = ours.iter().filter(|&&up| up).count();
    Some(match ours.len() {
        0 if report.own.notes.is_empty() => "exits pending".to_owned(),
        n if n == up => format!("{n} exit{}", if n == 1 { "" } else { "s" }),
        n => format!("{up}/{n} exits up"),
    })
}

pub fn write_status(out: &mut String) {
    if !configured() {
        return;
    }
    let report = crate::lock(&REPORT);
    if report.own.rows.is_empty() && report.own.notes.is_empty() {
        let _ = writeln!(out, "  {:<10} pending, no network map", "exits");
    }
    for row in &report.own.rows {
        let device = row.iface.to_ascii_lowercase();
        let count = |name: &str| {
            std::fs::read_to_string(format!("/sys/class/net/{device}/statistics/{name}"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };
        let _ = writeln!(
            out,
            "  {:<10} {}{}, pkts in {} out {}",
            row.iface,
            row.text,
            row.ipv6(),
            count("rx_packets"),
            count("tx_packets")
        );
    }
    for note in report.own.notes.iter().chain(&report.dns) {
        let _ = writeln!(out, "  {:<10} {note}", "note");
    }
}

pub fn counts() -> Option<(usize, usize)> {
    configured().then(|| crate::lock(&REPORT).own.exits)
}

pub fn dns_rows() -> Vec<DnsRow> {
    crate::lock(&REPORT).dns_rows.clone()
}

#[cfg(test)]
fn dns_rules(listing: &str, steers: &[Steer], resolver: Option<Ipv4Addr>) -> Vec<String> {
    dns_redirects(
        listing,
        steers,
        &[],
        &[],
        resolver.map(IpAddr::V4),
        &[],
        false,
    )
}
#[cfg(test)]
fn dns6_rules(steers: &[Steer], specs: &[Spec], resolver: Option<Ipv6Addr>) -> Vec<String> {
    dns_redirects("", steers, specs, &[], resolver.map(IpAddr::V6), &[], true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wake_ends_the_managers_sleep() -> Result<(), Box<dyn std::error::Error>> {
        let wake = Arc::new(ermine_core::poll::Wake::new()?);
        let waker = Arc::clone(&wake);
        let start = Instant::now();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            waker.wake();
        });
        sleep_until(Some(&wake), &[], Some(start + Duration::from_secs(10)));
        assert!(start.elapsed() < Duration::from_secs(5));
        thread.join().map_err(|_| "waker panicked")?;
        let start = Instant::now();
        sleep_until(Some(&wake), &[], Some(start + Duration::from_millis(30)));
        assert!(start.elapsed() >= Duration::from_millis(20));
        Ok(())
    }

    #[test]
    fn the_exit_watch_tells_policy_moves_apart_and_settles_bursts() {
        use netlink::Change;
        let mut w = ExitWatch::with(None, None);
        w.dump = Box::new(|| Some((Vec::new(), Vec::new())));
        let policy = Policy {
            table4: 4096,
            table6: 4097,
            ..Policy::default()
        };
        w.watch(&[spec(3, true)], &[policy], &[3]);
        let route = |table| {
            let mut r = route(table, libc::RTN_UNREACHABLE, 9, 0, AF_INET);
            r.table = table;
            Change::Route(Some(r))
        };
        let rule = |pref, fwmark, mask| {
            Change::Rule(Some(Rule {
                pref,
                fwmark,
                mask,
                table: 4096,
                action: RuleAction::Lookup,
                family: AF_INET,
                dst: None,
                src: None,
                iif: None,
                no_default: false,
            }))
        };
        let index = spec(3, true).ifindex;
        let link = |index| Change::Link {
            index,
            flags: 0,
            gone: false,
        };
        assert_eq!(w.classify(link(index)), NOTE_KERNEL);
        assert_eq!(w.classify(link(index + 1)), 0);
        assert_eq!(w.classify(route(4097)), NOTE_CHECK | NOTE_CHURN);
        assert_eq!(w.classify(route(table(3))), NOTE_KERNEL);
        assert_eq!(w.classify(route(254)), 0);
        // Ours, ndm's policy, the routing thread's bypass, a rule without a mark.
        assert_eq!(w.classify(rule(PREF_EXIT, 0xaaa, u32::MAX)), NOTE_KERNEL);
        assert_eq!(w.classify(rule(source_pref(), 0, 0)), NOTE_KERNEL);
        assert_eq!(w.classify(rule(100, 0x0fff_faaa, u32::MAX)), NOTE_CHECK);
        let bypass = ermine_core::instance::BYPASS_MASK;
        assert_eq!(w.classify(rule(5210, 0x80000, bypass)), 0);
        assert_eq!(w.classify(rule(1000, 0, 0)), 0);
        assert_eq!(w.classify(Change::Rule(None)), NOTE_CHECK);
        assert_eq!(w.classify(Change::Lost), NOTE_KERNEL | NOTE_CHECK);
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut told = Vec::new();
        for i in 0..1200 {
            let bits = if i % 5 == 0 && i < 400 {
                NOTE_POLICY
            } else {
                0
            };
            let got = w.settle(bits, t + ms(i));
            if got != 0 {
                told.push((i, got));
            }
        }
        assert_eq!(told, [(595, NOTE_POLICY)]);
        assert!(w.first.is_none() && w.poll_nat.is_some());
        let t = t + Duration::from_secs(10);
        let n = (0..3000)
            .filter(|i| w.settle(NOTE_KERNEL, t + ms(*i)) != 0)
            .count();
        assert!((2..=3).contains(&n), "{n}");
        w.watch(&[], &[], &[]);
        assert_eq!(w.settle(NOTE_KERNEL, t + Duration::from_secs(60)), 0);
        assert_eq!(w.settle(0, t + Duration::from_secs(70)), 0);
    }

    // Over one known policy (mark 0xffffaab, tables 4100 and 4102) with ~40 routes; the cell holds
    // the kernel state.
    fn policy_watch() -> (ExitWatch, std::rc::Rc<std::cell::RefCell<PolicyDump>>) {
        let known = Policy {
            name: "Ta".into(),
            mark: 0x0fff_faab,
            table4: 4100,
            table6: 4102,
            ..Policy::default()
        };
        let mut routes: Vec<_> = (0..40u8)
            .map(|i| policy_route(4100, &format!("10.0.{i}.0/24"), 3))
            .collect();
        routes.push(policy_route(4100, "0.0.0.0/0", 2));
        routes.push(policy_route(254, "0.0.0.0/0", 2));
        let rules = vec![
            policy_rule(102, 0x0fff_faab, 4100, AF_INET),
            policy_rule(102, 0x0fff_faab, 4102, AF_INET6),
        ];
        let state = std::rc::Rc::new(std::cell::RefCell::new((rules, routes)));
        let mut w = ExitWatch::with(None, None);
        let shared = std::rc::Rc::clone(&state);
        w.dump = Box::new(move || Some(shared.borrow().clone()));
        w.watch(&[spec(3, true)], &[known], &[3]);
        (w, state)
    }

    fn policy_rule(pref: u32, fwmark: u32, table: u32, family: u8) -> Rule {
        Rule {
            pref,
            fwmark,
            mask: u32::MAX,
            table,
            action: RuleAction::Lookup,
            family,
            dst: None,
            src: None,
            iif: None,
            no_default: false,
        }
    }

    fn policy_route(table: u32, prefix: &str, oif: u32) -> netlink::RouteEntry {
        netlink::RouteEntry {
            prefix: prefix.parse().expect("prefix"),
            table,
            rtn: libc::RTN_UNICAST,
            oif,
            metric: 0,
            source: None,
        }
    }

    fn policy_reads(
        w: &mut ExitWatch,
        state: &std::cell::RefCell<PolicyDump>,
        changes: &mut dyn FnMut(u64, &mut PolicyDump) -> Option<netlink::Change>,
        until: u64,
    ) -> Vec<u64> {
        let t = Instant::now();
        let mut reads = Vec::new();
        for ms in 0..until {
            let change = changes(ms, &mut state.borrow_mut());
            let bits = change.map_or(0, |c| w.classify(c));
            let now = t + Duration::from_millis(ms);
            let settled = w.settle(bits, now);
            if w.checked(settled, now) & NOTE_POLICY != 0 {
                reads.push(ms);
            }
        }
        reads
    }

    #[test]
    fn ndms_probe_costs_no_policy_read() {
        let rule = |r: Rule| netlink::Change::Rule(Some(r));
        let route = |r| netlink::Change::Route(Some(r));
        let blackhole = netlink::Change::Rule(None);
        // ndm's probe, inside one burst and across two, in an unknown policy's table and a known
        // one's.
        for (gap, slot) in [30, 600, 2500]
            .into_iter()
            .flat_map(|g| [(g, 4096), (g, 4100)])
        {
            let probe = policy_rule(100, PROBE_MARK, slot, AF_INET);
            let probe_route = policy_route(slot, "2001:db8::/64", 7);
            let (mut w, state) = policy_watch();
            let mut changes = |ms: u64, s: &mut PolicyDump| match ms {
                10 => {
                    s.0.push(probe);
                    Some(rule(probe))
                }
                11 => Some(blackhole),
                12 => {
                    s.1.push(probe_route);
                    Some(route(probe_route))
                }
                m if m == 10 + gap => {
                    s.0.retain(|r| *r != probe);
                    Some(rule(probe))
                }
                m if m == 11 + gap => Some(blackhole),
                m if m == 12 + gap => {
                    s.1.retain(|r| *r != probe_route);
                    Some(route(probe_route))
                }
                _ => None,
            };
            let reads = policy_reads(&mut w, &state, &mut changes, 6000);
            assert!(reads.is_empty(), "gap {gap} table {slot}: {reads:?}");
        }
        let (mut w, state) = policy_watch();
        let other = policy_rule(110, 0x1234, 4200, AF_INET);
        let other_route = policy_route(4200, "10.9.0.0/16", 4);
        let mut changes = |ms: u64, s: &mut PolicyDump| match ms {
            10 => {
                s.0.push(other);
                s.1.push(other_route);
                Some(rule(other))
            }
            1200 => {
                s.0.retain(|r| *r != other);
                s.1.retain(|r| *r != other_route);
                Some(rule(other))
            }
            _ => None,
        };
        assert_eq!(policy_reads(&mut w, &state, &mut changes, 6000), [0u64; 0]);
    }

    #[test]
    fn a_new_policy_is_read_once_it_lasted() {
        let (mut w, state) = policy_watch();
        let new = policy_rule(104, 0x0fff_faac, 4104, AF_INET);
        let lan = policy_route(4104, "192.168.1.0/24", 3);
        let default = policy_route(4104, "0.0.0.0/0", 2);
        let mut changes = |ms: u64, s: &mut PolicyDump| match ms {
            10 => {
                s.0.push(new);
                Some(netlink::Change::Rule(Some(new)))
            }
            400 => {
                s.1.push(lan);
                Some(netlink::Change::Route(Some(lan)))
            }
            405 => {
                s.1.push(default);
                Some(netlink::Change::Route(Some(default)))
            }
            _ => None,
        };
        let reads = policy_reads(&mut w, &state, &mut changes, 8000);
        assert!(
            reads.len() == 1 && (2400..3500).contains(&reads[0]),
            "{reads:?}"
        );
        w.watch(&[spec(3, true)], &two_policies(), &[3]);
        assert_eq!(
            policy_reads(&mut w, &state, &mut |_, _| None, 4000),
            [0u64; 0]
        );
    }

    fn two_policies() -> [Policy; 2] {
        [
            Policy {
                mark: 0x0fff_faab,
                table4: 4100,
                table6: 4102,
                ..Policy::default()
            },
            Policy {
                mark: 0x0fff_faac,
                table4: 4104,
                ..Policy::default()
            },
        ]
    }

    // ndm rewrites `table` route by route, 5 ms apart, from `at` ms. With `changed` the default
    // comes back elsewhere.
    fn rewrite(
        table: u32,
        at: u64,
        changed: bool,
    ) -> impl FnMut(u64, &mut PolicyDump) -> Option<netlink::Change> {
        move |ms: u64, s: &mut PolicyDump| {
            let i = usize::try_from(ms.checked_sub(at)? / 5).ok()?;
            if !ms.is_multiple_of(5) || i >= 2 * 41 {
                return None;
            }
            if i < 41 {
                let at = s.1.iter().position(|r| r.table == table)?;
                let gone = s.1.remove(at);
                return Some(netlink::Change::Route(Some(gone)));
            }
            let mut back = policy_route(table, &format!("10.0.{}.0/24", i - 41), 3);
            if i == 81 {
                back = policy_route(table, "0.0.0.0/0", if changed { 9 } else { 2 });
            }
            s.1.push(back);
            Some(netlink::Change::Route(Some(back)))
        }
    }

    #[test]
    fn a_permit_change_is_read_once_its_rewrite_settles_even_if_the_tables_match() {
        let (mut w, state) = policy_watch();
        let mut bursts = [
            rewrite(4100, 10, false),
            rewrite(4100, 3010, false),
            rewrite(4100, 6010, false),
        ];
        let mut changes = |ms: u64, s: &mut PolicyDump| bursts.iter_mut().find_map(|b| b(ms, s));
        let reads = policy_reads(&mut w, &state, &mut changes, 9000);
        assert_eq!(reads.len(), 3, "{reads:?}");
        for (read, burst) in reads.iter().zip([10, 3010, 6010]) {
            assert!((burst + 415..=burst + 1000).contains(read), "{reads:?}");
        }
        let (mut w, state) = policy_watch();
        let reads = policy_reads(&mut w, &state, &mut rewrite(4100, 10, true), 3000);
        assert!(reads.len() == 1 && reads[0] < 1500, "{reads:?}");
        assert_eq!(
            policy_reads(&mut w, &state, &mut |_, _| None, 4000),
            [0u64; 0]
        );
    }

    #[test]
    fn a_policy_created_then_given_a_permit_is_read_after_each() {
        let (mut w, state) = policy_watch();
        let new = policy_rule(104, 0x0fff_faac, 4104, AF_INET);
        let mut changes = |ms: u64, s: &mut PolicyDump| {
            if ms == 10 {
                s.0.push(new);
                return Some(netlink::Change::Rule(Some(new)));
            }
            let i = ms.checked_sub(400)?;
            if !i.is_multiple_of(5) || i / 5 > 40 {
                return None;
            }
            let r = policy_route(4104, &format!("10.0.{}.0/24", i / 5), 3);
            s.1.push(r);
            Some(netlink::Change::Route(Some(r)))
        };
        let reads = policy_reads(&mut w, &state, &mut changes, 6000);
        assert_eq!(reads.len(), 1, "{reads:?}");
        w.watch(&[spec(3, true)], &two_policies(), &[3]);
        let reads = policy_reads(&mut w, &state, &mut rewrite(4104, 100, false), 3000);
        assert!(
            reads.len() == 1 && (515..=1100).contains(&reads[0]),
            "{reads:?}"
        );
    }

    #[test]
    fn a_new_address_of_an_exit_asks_for_a_keep() {
        let _ = CONFIG.set(Config {
            names: Vec::new(),
            ndmc: PathBuf::new(),
            main: String::new(),
            mapping: PathBuf::new(),
            boot_marks: crate::marks::Marks::of(Path::new("")),
            server: String::new(),
        });
        let exit = peer(1, "exit-a.tail.net.", true);
        let key = exit.public_key;
        observe(&Arc::new(snapshot(vec![exit])));
        exit_hosts(&[spec(1, true)]);
        for last in [5, 6] {
            assert_eq!(ASKED.swap(0, Ordering::AcqRel), 0);
            let at = (IpAddr::from([192, 168, 1, last]), Instant::now());
            ermine_net::routing::note_exit_path(key, vec![at]);
            assert_eq!(ASKED.swap(0, Ordering::AcqRel), ASK_DNS);
        }
    }

    #[test]
    fn deadlines_follow_contact() {
        let (_dir, mut m) = manager(&[], "deadlines");
        let mut host = FakeHost::default();
        let since = Instant::now();
        let now = since + Duration::from_secs(100);
        assert_eq!(m.contact_due(&mut host, now), None);
        m.opened.push(Open {
            ifindex: 101,
            since,
            ..open()
        });
        assert_eq!(m.contact_due(&mut host, now), None);
        host.silent = Some(Duration::from_secs(5));
        assert_eq!(
            m.contact_due(&mut host, now),
            Some(now + Duration::from_secs(40) + CONTACT_SLACK)
        );
        host.silent = Some(Duration::from_secs(50));
        assert_eq!(m.contact_due(&mut host, now), Some(now + LOST_CHECK));
        m.opened[0].lost = true;
        assert_eq!(m.contact_due(&mut host, now), Some(now + LOST_CHECK));
        m.opened[0].off = true;
        assert_eq!(m.contact_due(&mut host, now), None);
    }

    #[test]
    fn policies_are_read_once_until_something_moves_them() {
        let (_dir, mut m) = manager(&[], "policies-once");
        m.opened.push(open());
        let mut ndm = Ndm::default();
        let now = Instant::now();
        m.read_policies(&mut ndm, now);
        m.read_policies(&mut ndm, now);
        assert!(!m.policies_stale);
        m.policies_stale = true;
        m.read_policies(&mut ndm, now);
        assert!(!m.policies_stale);
    }

    #[test]
    fn nat_cleanup_refreshes_deletes_after_ndm_rebuilds_the_table() {
        use std::cell::Cell;
        let old = "-A POSTROUTING -o opkgtun4 -j SNAT --to-source 100.64.0.9";
        let new = "-A POSTROUTING -o opkgtun4 -p udp -j SNAT --to-source 100.64.0.9:1-2";
        let calls = Cell::new(0);
        let mut writes = Vec::new();
        keep_nat_with(
            old,
            &[4],
            &[],
            &[],
            (|| None, false),
            |ops| {
                writes.push(ops.to_vec());
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Err("rule disappeared".into())
                } else {
                    Ok(())
                }
            },
            || {
                Ok(if calls.get() == 1 {
                    new.into()
                } else {
                    String::new()
                })
            },
        )
        .unwrap();
        assert_eq!(
            writes,
            [
                vec![old.replacen("-A", "-D", 1)],
                vec![new.replacen("-A", "-D", 1)]
            ]
        );
    }

    #[test]
    fn exit_nat_lists_again_only_after_a_rewrite() {
        use std::cell::Cell;
        let rule = "-A POSTROUTING -o opkgtun4 -j SNAT --to-source 100.64.0.9";
        // A new wanted set reads back once; a known one only after a rewrite, also one that lands
        // right after the commit.
        for (raced, verified, left) in [
            (false, true, 9),
            (true, true, 9),
            (false, false, 9),
            (false, true, 4),
        ] {
            let (lists, polls) = (Cell::new(0), Cell::new(0));
            keep_nat_with(
                rule,
                &[4],
                &[],
                &[],
                (
                    || {
                        polls.set(polls.get() + 1);
                        Some((
                            raced && polls.get() == 1,
                            if polls.get() == 1 { 10 } else { left },
                        ))
                    },
                    verified,
                ),
                |_| Ok(()),
                || {
                    lists.set(lists.get() + 1);
                    Ok(String::new())
                },
            )
            .unwrap();
            assert_eq!(
                lists.get(),
                u32::from(raced || !verified || left != 9),
                "{raced} {verified} {left}"
            );
        }
    }

    #[test]
    fn nat_cleanup_rechecks_success_and_reports_persistent_rebuilds() {
        use std::cell::Cell;
        let rule = "-A POSTROUTING -o opkgtun4 -j SNAT --to-source 100.64.0.9";
        for settles in [true, false] {
            let writes = Cell::new(0);
            let result = keep_nat_with(
                rule,
                &[4],
                &[],
                &[],
                (|| None, false),
                |_| {
                    writes.set(writes.get() + 1);
                    Ok(())
                },
                || {
                    Ok(if settles && writes.get() >= 2 {
                        String::new()
                    } else {
                        rule.into()
                    })
                },
            );
            assert_eq!(result.is_ok(), settles);
            assert_eq!(writes.get(), if settles { 2 } else { 4 });
        }
    }

    #[test]
    fn status_uses_the_selected_peer_dns_plan() {
        let snap = snapshot(vec![peer(1, "a.tail.net.", true)]);
        let (_dir, mut m) = manager(&[], "peer-dns-status");
        exit_a(&mut m);
        m.write_rows("", &[&snap.peers[0]]);
        assert!(m.report.rows[0].text.contains("no hosts yet"));
        m.kdns.plans.push(plan::ExitPlan {
            path: plan::ExitPath::Peer("100.64.1.1:80".parse().expect("address")),
            ..exit_plan(0xa0, plan::Choice::Nat(NatTarget::Policy(vec![])))
        });
        m.write_rows("", &[&snap.peers[0]]);
        assert!(m.report.rows[0].text.contains("PeerAPI DoH of a"));
    }

    #[test]
    fn unavailable_nat_keeps_ipv6_closed() {
        let open = [Spec {
            address6: Some("fd7a::2".parse().expect("ip")),
            ..spec(1, true)
        }];
        for available in [false, true] {
            let specs = carried_v6(&open, available);
            let ops = kernel(&specs, &[steer(0xa0, 1)], &[1], AF_INET6, &[], &[]);
            assert!(ops.contains(&Op::SpecialAdd(unreachable(table(1), AF_INET6))));
            assert_eq!(
                ops.iter()
                    .any(|op| matches!(op, Op::RouteReplaceFrom { .. })),
                available
            );
        }
    }

    #[test]
    fn new_lan_hosts_change_both_nat_fingerprints() {
        let specs = [spec(1, true)];
        let on = [steer(0xa0, 1)];
        let exit_dns = [ExitNat {
            n: 1,
            port: 1101,
            target: NatTarget::Policy(vec![]),
        }];
        let empty = Keep {
            specs: specs.to_vec(),
            exit_dns: exit_dns.to_vec(),
            ..Keep::default()
        };
        for v6 in [false, true] {
            let hosts = [(
                1,
                if v6 { "fd00::5" } else { "192.168.1.5" }
                    .parse()
                    .expect("host"),
                IfName::new(b"br0").expect("link"),
            )];
            let learned = Keep {
                hosts: hosts.to_vec(),
                ..empty.clone()
            };
            assert_ne!(
                nat_fingerprint(&empty, &on, &[1], &[0xa0], v6),
                nat_fingerprint(&learned, &on, &[1], &[0xa0], v6),
            );
            assert_ne!(
                dns_redirects("", &on, &specs, &[], None, &exit_dns, v6),
                dns_redirects("", &on, &specs, &hosts, None, &exit_dns, v6),
            );
        }
    }

    #[test]
    fn status_follows_host_ipv6_nat_availability() {
        let mut p = peer(1, "a.tail.net.", true);
        p.allowed_ips.push("::/0".parse().expect("default"));
        let snap = snapshot(vec![p]);
        let (_dir, mut m) = v6_manager("ipv6-status");
        let mut host = FakeHost::default();
        for available in [false, true, false] {
            host.no_ipv6_nat = !available;
            m.restore(&mut host).expect("restore");
            m.write_rows("", &[&snap.peers[0]]);
            let row = &m.report.rows[0];
            let closed = row.text.ends_with(", IPv4, IPv6 closed (NAT unavailable)");
            assert_eq!(closed, !available, "{row:?}");
            let known = if available {
                ", IPv4, IPv6 not tried yet"
            } else {
                ""
            };
            assert_eq!(row.ipv6(), known);
        }
    }

    #[test]
    fn an_exit_without_ipv6_keeps_its_route_and_shows_ipv4_only() {
        let mut p = peer(1, "a.tail.net.", true);
        p.allowed_ips.push("::/0".parse().expect("default"));
        let snap = snapshot(vec![p]);
        let (_dir, mut m) = v6_manager("ipv6-none");
        let mut host = FakeHost::default();
        m.restore(&mut host).expect("restore");
        let peer = &snap.peers[0];
        exit_nat::set_ipv6(peer.id, Some(false));
        m.write_rows("", &[peer]);
        let row = m.report.rows[0].clone();
        assert_eq!(row.ipv6(), ", IPv4 only (no IPv6 through the exit)");
        // The data plane refuses the hosts' IPv6, so it has to get there.
        m.adopt(&mut host, peer, 1, Instant::now()).expect("adopt");
        assert!(m.opened[0].v6);
        exit_nat::set_ipv6(peer.id, Some(true));
        assert_eq!(row.ipv6(), ", IPv4 and IPv6");
    }

    #[test]
    fn changed_dns_matchers_keep_lan_exemptions_first() {
        let on = [steer(0xa0, 1)];
        let br0 = IfName::new(b"br0").expect("name");
        for v6 in [false, true] {
            let hosts = [(
                1,
                if v6 { "fd00::5" } else { "192.168.1.5" }
                    .parse()
                    .expect("host"),
                br0,
            )];
            let mut exits = [ExitNat {
                n: 1,
                port: 1101,
                target: NatTarget::Policy(vec![]),
            }];
            let old = dns_redirects("", &on, &[], &hosts, None, &exits, v6);
            exits[0].target = NatTarget::Policy(vec![[2, 0, 0, 0, 0, 9]]);
            let new = dns_redirects("", &on, &[], &hosts, None, &exits, v6);
            assert_eq!(old.iter().filter(|r| r.ends_with(" -j RETURN")).count(), 4);
            let wanted = wanted_of("PREROUTING", &new);
            let apply = |listing: &str, ops: &[String]| {
                let mut lines: Vec<String> = listing.lines().map(str::to_owned).collect();
                for op in ops {
                    if let Some(rule) = op.strip_prefix("-I PREROUTING 1 ") {
                        lines.insert(0, format!("-A PREROUTING {rule}"));
                    } else {
                        let line = op.replacen("-D", "-A", 1);
                        let i = lines
                            .iter()
                            .position(|l| *l == line)
                            .expect("existing rule");
                        lines.remove(i);
                    }
                }
                lines.join("\n")
            };
            let mut listing = String::new();
            for rule in old.iter().rev() {
                let _ = writeln!(listing, "-A PREROUTING {rule}");
            }
            let ops = firewall_ops(&listing, &[1], &[0xa0], &wanted);
            let after = apply(&listing, &ops);
            assert!(after.lines().take(4).all(|l| l.ends_with(" -j RETURN")));
            assert_eq!(
                firewall_ops(&after, &[1], &[0xa0], &wanted),
                Vec::<String>::new()
            );
            let reversed = after.lines().rev().collect::<Vec<_>>().join("\n");
            let repair = firewall_ops(&reversed, &[1], &[0xa0], &wanted);
            assert_ne!(repair, Vec::<String>::new());
            assert_eq!(
                firewall_ops(&apply(&reversed, &repair), &[1], &[0xa0], &wanted),
                Vec::<String>::new()
            );
        }
    }

    #[test]
    fn routing_must_match_the_dns_plan_before_effects() {
        let planned = [spec(1, true), spec(2, false)];
        assert!(validate_links(&planned, |n| Some((40 + n, true))).is_ok());
        assert!(validate_links(&planned, |_| None).is_err());
        assert!(validate_links(&planned, |n| Some((41 + n, true))).is_err());
        assert!(validate_links(&planned, |n| Some((40 + n, false))).is_err());
        assert!(validate_links(&planned[1..], |n| Some((40 + n, false))).is_ok());
    }

    #[test]
    fn planned_exit_dns_uses_its_listener_and_respects_profile_coverage() {
        let on = [steer(0x0fff_faaa, 1), steer(0x0fff_fbbb, 2)];
        let exits = [
            ExitNat {
                n: 1,
                port: 1101,
                target: NatTarget::Policy(vec![[2, 0, 0, 0, 0, 9]]),
            },
            ExitNat {
                n: 2,
                port: 1102,
                target: NatTarget::Policy(vec![]),
            },
        ];
        let rules = dns_redirects("", &on, &[], &[], None, &exits, false);
        assert_eq!(rules.len(), 4);
        for (i, rule) in rules.iter().enumerate() {
            assert!(rule.ends_with(if i < 2 {
                "100.100.100.100:1101"
            } else {
                "100.100.100.100:1102"
            }));
            assert_eq!(
                rule_owner(&format!("-A PREROUTING {rule}")),
                Some(Owner::Mark(on[i / 2].mark))
            );
        }
        assert!(rules[0].contains("-m mac ! --mac-source 02:00:00:00:00:09 "));
        assert!(!rules[2].contains("--mac-source"));
        let six = dns_redirects("", &on, &[], &[], None, &exits, true);
        assert!(six[0].ends_with("[fd7a:115c:a1e0::53]:1101"));
        assert!(six[2].ends_with("[fd7a:115c:a1e0::53]:1102"));
        let covered = [ExitNat {
            target: NatTarget::Off,
            ..exits[0].clone()
        }];
        assert_eq!(
            dns_redirects("", &on[..1], &[], &[], None, &covered, false),
            Vec::<String>::new()
        );
    }

    pub(super) fn peer(id: i64, name: &str, default: bool) -> Peer {
        let mut allowed_ips: Vec<IpNet> = vec!["100.64.1.1/32".parse().expect("net")];
        if default {
            allowed_ips.push("0.0.0.0/0".parse().expect("net"));
        }
        Peer {
            dns_proxy: None,
            addresses: Vec::new(),
            subdomains: false,
            jailed: false,
            self_alias: (None, None),
            hybrid: ermine_control::HybridSupport::default(),
            id,
            public_key: ermine_crypto::keys::NodePrivateKey::random().public_key(),
            disco_key: None,
            allowed_ips,
            endpoints: Vec::new(),
            keepalive_secs: 0,
            home_derp: None,
            key_expiry: None,
            primary_routes: Vec::new(),
            tags: Vec::new(),
            name: name.to_owned(),
            host: "host".to_owned(),
        }
    }

    pub(super) fn exit_plan(mark: u32, backend: plan::Choice) -> plan::ExitPlan {
        plan::ExitPlan {
            n: 1,
            port: 1101,
            mark,
            path: plan::ExitPath::None,
            backend,
            reason: String::new(),
        }
    }

    pub(super) fn snapshot(peers: Vec<Peer>) -> Snapshot {
        Snapshot {
            identity: Arc::new(ermine_control::Identity::new(
                ermine_crypto::keys::NodePrivateKey::random(),
                ermine_crypto::keys::DiscoKeyPair::random(),
            )),
            addresses: vec!["100.64.0.2/32".parse().expect("net")],
            peers: peers.into(),
            expires_at: None,
            filter: Arc::default(),
            derp_map: Arc::default(),
            tka_head: None,
            tka: None,
            self_node: ermine_control::SelfInfo {
                dns_name: "router.tail.net.".to_owned(),
                ..Default::default()
            },
        }
    }

    #[test]
    fn the_main_tunnel_is_named_after_the_tailnet() {
        let mut snap = snapshot(Vec::new());
        assert_eq!(network_name(&snap).as_deref(), Some("tail"));
        snap.self_node.dns_name = "router.tail1234567890abcdefgh.ts.net.".to_owned();
        assert_eq!(network_name(&snap).as_deref(), Some("tail1234567890ab"));
        snap.self_node.dns_name = "router".to_owned();
        assert_eq!(network_name(&snap), None);
        snap.self_node.dns_name = String::new();
        assert_eq!(network_name(&snap), None);
    }

    #[derive(Default)]
    struct Ndm {
        config: String,
        state: String,
        rc: String,
        log: Vec<String>,
        fail: Option<String>,
    }
    impl Runner for Ndm {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            match cmd {
                "show ip policy" => return Ok(self.state.clone()),
                "show rc ip policy" => return Ok(self.rc.clone()),
                _ => {}
            }
            if let Some(iface) = cmd.strip_prefix("show rc interface ") {
                return crate::tests::rc_of(&self.config, iface);
            }
            if self.fail.as_deref() == Some(cmd) {
                return Err("refused".to_owned());
            }
            self.log.push(cmd.to_owned());
            Ok(String::new())
        }
    }

    // Records the commands that start with the prefix.
    struct Reads(Ndm, Vec<String>, &'static str);
    impl Runner for Reads {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            if cmd.starts_with(self.2) {
                self.1.push(cmd.to_owned());
            }
            self.0.run(cmd)
        }
    }

    #[derive(Default)]
    #[allow(clippy::struct_excessive_bools)]
    struct FakeHost {
        opened: Vec<String>,
        kept: Vec<Vec<Spec>>,
        refuse: bool,
        refuse_keep: bool,
        no_ipv6_nat: bool,
        tables: Vec<u32>,
        devices: Vec<u32>,
        held: Vec<u32>,
        owned: Vec<Vec<u32>>,
        silent: Option<Duration>,
        links: Vec<(u32, bool)>,
        up: Vec<u32>,
        refuse_link: bool,
        forgot: Vec<Vec<Flow>>,
        no_conntrack: bool,
        refuse_forget: bool,
    }
    impl FakeHost {
        fn ifindex(&self, n: u32) -> Option<u32> {
            let at = self
                .opened
                .iter()
                .position(|d| *d == format!("opkgtun{n}"))?;
            Some(101 + u32::try_from(at).ok()?)
        }
        fn switch(&mut self, n: u32, up: bool) {
            let i = self.ifindex(n).expect("opened");
            self.flip(i, up);
        }
        fn flip(&mut self, i: u32, up: bool) {
            self.up.retain(|u| *u != i);
            if up {
                self.up.push(i);
            }
        }
    }
    impl Host for FakeHost {
        fn link_up(&mut self, n: u32) -> bool {
            self.ifindex(n).is_some_and(|i| self.up.contains(&i))
        }
        fn held(&mut self, n: u32) -> bool {
            self.held.contains(&n)
        }
        fn open(&mut self, _: &Peer, n: u32) -> Result<u32, String> {
            if self.refuse {
                return Err("no".to_owned());
            }
            self.opened.push(format!("opkgtun{n}"));
            if !self.devices.contains(&n) {
                self.devices.push(n);
            }
            Ok(100 + u32::try_from(self.opened.len()).unwrap_or(0))
        }
        fn keep(&mut self, want: Keep, owned: &[u32]) -> Result<bool, String> {
            self.kept.push(want.specs);
            self.owned.push(owned.to_vec());
            if self.refuse_keep {
                return Err("no".to_owned());
            }
            Ok(!self.no_ipv6_nat)
        }
        fn tables(&mut self) -> Result<Vec<u32>, String> {
            Ok(self.tables.clone())
        }
        fn devices(&mut self) -> Vec<u32> {
            self.devices.clone()
        }
        fn contact(&mut self, _: i64) -> Option<Duration> {
            self.silent
        }
        fn set_link(&mut self, ifindex: u32, up: bool) -> Result<(), String> {
            if self.refuse_link {
                return Err("no".to_owned());
            }
            self.links.push((ifindex, up));
            self.flip(ifindex, up);
            Ok(())
        }
        fn forget(&mut self, flows: &[Flow]) -> Result<bool, String> {
            self.forgot.push(flows.to_vec());
            if self.refuse_forget {
                return Err("no".to_owned());
            }
            Ok(!self.no_conntrack)
        }
    }

    pub(super) fn flow(a: u16) -> Flow {
        Flow {
            proto: 17,
            src: Ipv4Addr::new(8, 8, 8, 8).into(),
            dst: Ipv4Addr::new(100, 64, 0, 2).into(),
            a,
            b: 40000,
        }
    }

    #[test]
    fn a_refused_connection_is_forgotten_once_in_a_while() {
        let (_dir, mut m) = manager(&[], "forget");
        let mut host = FakeHost::default();
        let now = Instant::now();
        m.forget(&mut host, &[], now);
        assert_eq!(host.forgot.len(), 0);
        m.forget(&mut host, &[flow(1), flow(2), flow(1)], now);
        assert_eq!(host.forgot, [vec![flow(1), flow(2)]]);
        m.forget(&mut host, &[flow(1), flow(2)], now + FORGET_REPEAT / 2);
        assert_eq!(host.forgot.len(), 1);
        m.forget(&mut host, &[flow(2), flow(3)], now + FORGET_REPEAT / 2);
        assert_eq!(host.forgot[1], [flow(3)]);
        m.forget(&mut host, &[flow(1), flow(3)], now + FORGET_REPEAT);
        assert_eq!(host.forgot[2], [flow(1)]);
        host.refuse_forget = true;
        m.forget(&mut host, &[flow(4)], now);
        host.refuse_forget = false;
        m.forget(&mut host, &[flow(4)], now + FORGET_REPEAT / 2);
        assert_eq!(host.forgot[3..], [[flow(4)]]);
        m.forget(&mut host, &[flow(4)], now + FORGET_REPEAT);
        assert_eq!(host.forgot[3..], [[flow(4)], [flow(4)]]);
        // ndm's rewrite took the NAT rules for a moment.
        m.keep(&mut Ndm::default(), &mut host, now + FORGET_REPEAT)
            .expect("keep");
        m.forget(&mut host, &[flow(4)], now + FORGET_REPEAT);
        assert_eq!(host.forgot.len(), 6);
    }

    // A forged packet can name the entry of another LAN host.
    #[test]
    fn no_number_of_other_flows_gets_one_forgotten_sooner() {
        let (_dir, mut m) = manager(&[], "forget-flood");
        let mut host = FakeHost::default();
        let start = Instant::now();
        let others: Vec<Flow> = (1..2000).map(flow).collect();
        let mut others = others.chunks(exit_nat::REFUSED_MAX - 1);
        let mut asked = Vec::new();
        for turn in 0..=80 {
            let now = start + turn * FORGET_PACE;
            let others = others.next().unwrap_or_default();
            m.forget(&mut host, &[&[flow(0)], others].concat(), now);
            let last = host.forgot.pop().unwrap_or_default();
            assert!(others.iter().all(|other| last.contains(other)));
            if last.contains(&flow(0)) {
                asked.push(now.duration_since(start));
            }
            assert!(m.forgotten.len() <= 640);
        }
        assert_eq!(asked, [0, 1, 2].map(|n| n * FORGET_REPEAT));
    }

    #[test]
    fn a_flow_that_stays_refused_wakes_us_once_in_a_while() {
        static WAKES: AtomicU8 = AtomicU8::new(0);
        let wakes = || WAKES.load(Ordering::Relaxed);
        let refused = |port: u8| {
            let mut packet = [0; 28];
            (packet[0], packet[9], packet[23]) = (0x45, 17, port);
            exit_nat::note_refused(&packet);
            exit_nat::reply_flow(&packet).expect("flow")
        };
        let (_dir, mut m) = manager(&[], "forget-wakes");
        let mut host = FakeHost::default();
        let start = Instant::now();
        exit_nat::on_refused(|| {
            WAKES.fetch_add(1, Ordering::Relaxed);
        });
        m.forget_refused(&mut host, start);
        assert_eq!((m.due(), wakes()), (None, 0));
        let first = refused(1);
        for ms in 0..250 {
            m.forget_refused(&mut host, start + Duration::from_millis(ms));
            refused(1);
        }
        assert_eq!((m.due(), wakes()), (Some(start + FORGET_PACE), 1));
        assert_eq!(host.forgot, [[first]]);
        // The last flow needs no wake-up.
        let last = refused(2);
        m.forget_refused(&mut host, start + FORGET_PACE);
        assert_eq!(host.forgot, [[first], [last]]);
        assert_eq!((m.due(), wakes()), (Some(start + 2 * FORGET_PACE), 1));
        m.forget_refused(&mut host, start + 2 * FORGET_PACE);
        assert_eq!((m.due(), wakes()), (Some(start + FORGET_REPEAT), 1));
        refused(2);
        assert_eq!(wakes(), 1);
        host.no_conntrack = true;
        refused(3);
        m.forget_refused(&mut host, start + 3 * FORGET_PACE);
        assert!(m.forget_off && m.due().is_none());
    }

    #[test]
    fn flows_that_stay_refused_leave_room_for_another() {
        let refused = |port: u8| {
            let mut packet = [0; 28];
            (packet[0], packet[9], packet[23]) = (0x45, 17, port);
            exit_nat::note_refused(&packet);
            exit_nat::reply_flow(&packet).expect("flow")
        };
        let (_dir, mut m) = manager(&[], "forget-room");
        let mut host = FakeHost::default();
        let start = Instant::now();
        let stay = || (1..=16).map(refused).collect::<Vec<_>>();
        let first = stay();
        m.forget_refused(&mut host, start);
        assert_eq!(host.forgot, [&first[..]]);
        stay();
        let other = refused(17);
        m.forget_refused(&mut host, start + FORGET_PACE);
        assert_eq!(host.forgot[1..], [[other]]);
        // Their turn comes again after a while; until then they wake nobody.
        stay();
        m.forget_refused(&mut host, start + 2 * FORGET_PACE);
        assert_eq!(m.due(), Some(start + FORGET_REPEAT));
        m.forget_refused(&mut host, start + FORGET_REPEAT);
        stay();
        m.forget_refused(&mut host, start + FORGET_REPEAT + FORGET_PACE);
        assert_eq!(host.forgot[2..], [&first[..]]);
        // At once after a repair of the firewall.
        let now = start + FORGET_REPEAT + 2 * FORGET_PACE;
        m.keep(&mut Ndm::default(), &mut host, now).expect("keep");
        stay();
        m.forget_refused(&mut host, now);
        assert_eq!(host.forgot[3..], [&first[..]]);
    }

    #[test]
    fn a_kernel_without_conntrack_netlink_is_asked_once() {
        let (_dir, mut m) = manager(&[], "forget-off");
        let mut host = FakeHost {
            no_conntrack: true,
            ..FakeHost::default()
        };
        let now = Instant::now();
        m.forget(&mut host, &[flow(1)], now);
        assert!(m.forget_off);
        host.no_conntrack = false;
        m.forget(&mut host, &[flow(2)], now);
        m.forget_refused(&mut host, now + FORGET_REPEAT);
        assert_eq!(host.forgot, [[flow(1)]]);
    }

    static NOT_STOPPED: AtomicBool = AtomicBool::new(false);

    fn manager(names: &[&str], name: &str) -> (ermine_core::testing::TempDir, Manager<'static>) {
        let dir = ermine_core::testing::TempDir::new(&format!("exits-{name}")).expect("dir");
        let m = manager_at(names, dir.join("state"));
        (dir, m)
    }

    fn exit_a(m: &mut Manager) {
        m.mapping.push(Mapped {
            n: 1,
            name: "a".into(),
            identity: m.identity(1),
            init: Init::Unknown,
        });
    }

    fn v6_manager(name: &str) -> (ermine_core::testing::TempDir, Manager<'static>) {
        let (dir, mut m) = manager(&[], name);
        m.address6 = Some("fd7a::2".parse().expect("address"));
        exit_a(&mut m);
        (dir, m)
    }

    fn manager_at(names: &[&str], path: PathBuf) -> Manager<'static> {
        let marks = crate::marks::Marks::at(path.with_extension("init"));
        let names = names.iter().map(|&n| n.to_owned()).collect();
        let mut m = Manager::new(
            &NOT_STOPPED,
            names,
            Some(0),
            "https://c",
            1280,
            "b1".to_owned(),
            path,
            marks,
            Vec::new(),
        );
        m.clean = true;
        m
    }

    #[test]
    fn unchanged_mapping_does_not_rewrite_storage() -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let dir = ermine_core::testing::TempDir::new("exits-unchanged").expect("dir");
        let path = dir.join("state");
        let entries = [Mapped {
            n: 1,
            name: "Exit".into(),
            identity: "server 1".into(),
            init: Init::Unknown,
        }];
        store_mapping(&path, &entries)?;
        let inode = std::fs::metadata(&path)?.ino();
        store_mapping(&path, &entries)?;
        let after = std::fs::metadata(&path)?.ino();
        assert_eq!(inode, after, "unchanged mapping rewrote its file");
        Ok(())
    }

    #[test]
    fn a_new_exit_gets_its_interface_in_order() {
        let (_dir, mut m) = manager(&["exit-a"], "order");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Ndm {
            config: "interface OpkgTun0\n    up\n!\n".to_owned(),
            ..Ndm::default()
        };
        let mut host = FakeHost::default();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, Instant::now()));
        assert_eq!(host.opened, ["opkgtun1"]);
        assert_eq!(
            ndm.log,
            [
                "interface OpkgTun1",
                "interface OpkgTun1 description \"tail: Exit exit-a 100.64.1.1\"",
                "interface OpkgTun1 security-level public",
                "interface OpkgTun1 ip mtu 1280",
                "interface OpkgTun1 ip tcp adjust-mss pmtu",
                "interface OpkgTun1 ip address 192.0.2.1 255.255.255.255",
                "interface OpkgTun1 ip global auto",
                "interface OpkgTun1 up",
            ]
        );
        let text = std::fs::read_to_string(&m.path).expect("mapping");
        assert_eq!(
            parse_mapping(&text),
            vec![Mapped {
                n: 1,
                name: "tail: Exit exit-a 100.64.1.1".to_owned(),
                identity: "https://c 7".to_owned(),
                init: Init::Set,
            }]
        );
        ndm.log.clear();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, Instant::now()));
        assert_eq!(ndm.log, Vec::<String>::new());
    }

    #[test]
    fn passes_share_interface_reads_until_a_write_or_status() {
        crate::memo::enable();
        let (_dir, mut m) = manager(&["exit-a"], "memo");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Reads(
            Ndm {
                config: "interface OpkgTun0\n    up\n!\n".to_owned(),
                ..Ndm::default()
            },
            Vec::new(),
            "show rc interface",
        );
        let mut host = FakeHost::default();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, Instant::now()));
        assert_ne!(ndm.1, Vec::<String>::new());
        ndm.0.config.push_str("interface OpkgTun1\n    description \"tail: Exit exit-a 100.64.1.1\"\n    security-level public\n    ip address 192.0.2.1 255.255.255.255\n    ip mtu 1280\n    ip tcp adjust-mss pmtu\n    ip global auto\n    up\n!\n");
        ndm.0.log.clear();
        let peers = [&snap.peers[0]];
        let mut again = |m: &mut Manager<'_>, ndm: &mut Reads| {
            ndm.1.clear();
            m.pass(ndm, &mut host, &snap, &peers, Instant::now());
            std::mem::take(&mut ndm.1)
        };
        assert_eq!(again(&mut m, &mut ndm), ["show rc interface OpkgTun1"]);
        assert_eq!(ndm.0.log, Vec::<String>::new());
        assert_eq!(again(&mut m, &mut ndm), Vec::<String>::new());
        // Events cause no read of interface configs; `ermine status` does.
        crate::events::raise(crate::events::NETFILTER | crate::events::LINK);
        assert_eq!(again(&mut m, &mut ndm), Vec::<String>::new());
        crate::events::raise(crate::events::STATUS);
        assert!(again(&mut m, &mut ndm).len() >= 2);
    }

    #[test]
    fn existing_config_and_a_web_ui_name_stay() {
        let config = "interface OpkgTun3\n    description \"Mine\"\n    security-level public\n    ip address 192.0.2.3 255.255.255.255\n    ip mtu 1280\n    ip tcp adjust-mss pmtu\n    ip global 900\n    up\n!\n";
        let setup = setup_commands(config, 3, "Exit x", "Exit x", false, 1280);
        assert_eq!(setup, Vec::<String>::new());
        let setup = setup_commands(config, 3, "Exit y", "Exit x", false, 1280);
        assert_eq!(setup, Vec::<String>::new());
        let ours = config.replace("Mine", "Exit x");
        assert_eq!(
            setup_commands(&ours, 3, "Exit y", "Exit x", false, 1280),
            ["interface OpkgTun3 description \"Exit y\""]
        );
        // A lower MTU and no MSS clamp are the admin's; a higher MTU and a moved address are not.
        let lower = config
            .replace("ip mtu 1280", "ip mtu 1200")
            .replace("    ip tcp adjust-mss pmtu\n", "");
        assert_eq!(
            setup_commands(&lower, 3, "Exit x", "Exit x", false, 1280),
            Vec::<String>::new()
        );
        let moved = config
            .replace("ip mtu 1280", "ip mtu 1500")
            .replace("192.0.2.3", "192.0.2.9");
        assert_eq!(
            setup_commands(&moved, 3, "Exit x", "Exit x", false, 1280),
            [
                "interface OpkgTun3 ip mtu 1280",
                "interface OpkgTun3 ip address 192.0.2.3 255.255.255.255",
            ]
        );
        assert_eq!(
            setup_commands(&lower, 3, "Exit x", "Exit x", true, 1280),
            [
                "interface OpkgTun3 ip mtu 1280",
                "interface OpkgTun3 ip tcp adjust-mss pmtu",
            ]
        );
    }

    #[test]
    fn taken_and_unknown_interfaces_are_never_used() {
        let (_dir, mut m) = manager(&[], "taken");
        m.mapping.push(Mapped {
            n: 2,
            name: "Exit a".to_owned(),
            identity: "https://other 5".to_owned(),
            init: Init::Unknown,
        });
        let config = "interface OpkgTun0\n!\ninterface OpkgTun1\n    description \"tail: Exit exit-a 100.64.1.1\"\n!\ninterface OpkgTun2\n!\n";
        let snap = snapshot(vec![peer(5, "exit-a.tail.net.", true)]);
        let peers: Vec<&Peer> = snap.peers.iter().collect();
        let got = m
            .assign(&snap, &peers, config, &[5303], &[])
            .expect("recorded");
        // Neither a description nor another account's id 5 proves ownership.
        assert_eq!(
            got,
            vec![Assigned {
                id: 5,
                n: 4,
                name: "tail: Exit exit-a 100.64.1.1".to_owned(),
                previous: "tail: Exit exit-a 100.64.1.1".to_owned(),
            }]
        );
        m.write_rows(config, &peers);
        let row = |iface: &str| {
            m.report
                .rows
                .iter()
                .find(|r| r.iface == iface)
                .map(|r| r.text.clone())
                .expect("row")
        };
        assert_eq!(row("OpkgTun1"), "owner unknown, unused");
        assert!(
            row("OpkgTun2").contains("another account"),
            "{}",
            row("OpkgTun2")
        );
        assert!(
            row("OpkgTun4").starts_with("\"tail: Exit exit-a 100.64.1.1\" exit exit-a id "),
            "{}",
            row("OpkgTun4")
        );
    }

    #[test]
    fn a_renamed_tailnet_keeps_its_exits() {
        let (_dir, mut m) = manager(&[], "renamed");
        m.mapping.push(Mapped {
            n: 3,
            name: "tail: Exit exit-a 100.64.1.1".to_owned(),
            identity: "https://c 7".to_owned(),
            init: Init::Unknown,
        });
        let mut snap = snapshot(vec![peer(7, "exit-a.next.net.", true)]);
        snap.self_node.dns_name = "router.next.net.".to_owned();
        let peers: Vec<&Peer> = snap.peers.iter().collect();
        let got = m.assign(&snap, &peers, "", &[], &[]).expect("recorded");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].n, 3);
        assert_eq!(m.mapping.len(), 1);
        assert_eq!(m.mapping[0].identity, "https://c 7");
        snap.self_node.dns_name = "router.third.net.".to_owned();
        let got = m.assign(&snap, &peers, "", &[], &[]).expect("recorded");
        assert_eq!(got[0].n, 3);
        assert_eq!(m.mapping.len(), 1);
    }

    #[test]
    fn a_server_spelled_with_a_slash_is_the_same_server() {
        let same = |a: &str, b: &str| norm_server(a) == norm_server(b);
        assert!(same("https://c", "https://c/"));
        assert!(same("HTTPS://C.Example:443/", "https://c.example"));
        assert!(same("http://c:80", "http://c"));
        assert!(same("", "https://controlplane.tailscale.com"));
        assert!(!same("https://c:8443", "https://c"));
    }

    #[test]
    fn another_server_is_another_exit() {
        let (_dir, mut m) = manager(&[], "server");
        m.mapping = parse_mapping("1\ttail: Exit exit-a 100.64.1.1\thttps://c 7\n");
        assert_eq!((m.winner(7), m.winner(8)), (Some(1), None));
        m.server = "https://d".to_owned();
        assert_eq!(m.winner(7), None);
    }

    #[test]
    fn a_peer_without_an_interface_never_shifts_another() {
        let (_dir, mut m) = manager(&[], "full");
        m.mapping.push(Mapped {
            n: 9,
            name: "tail: Exit b 100.64.1.1".to_owned(),
            identity: "https://c 2".to_owned(),
            init: Init::Unknown,
        });
        let mut config = String::new();
        for n in (0..=MAX_N).filter(|n| *n != 9) {
            let _ = writeln!(config, "interface OpkgTun{n}\n!");
        }
        let snap = snapshot(vec![
            peer(1, "a.tail.net.", true),
            peer(2, "b.tail.net.", true),
        ]);
        let peers: Vec<&Peer> = snap.peers.iter().collect();
        let got = m
            .assign(&snap, &peers, &config, &[], &[])
            .expect("recorded");
        assert_eq!(
            got,
            vec![Assigned {
                id: 2,
                n: 9,
                name: "tail: Exit b 100.64.1.1".to_owned(),
                previous: "tail: Exit b 100.64.1.1".to_owned(),
            }]
        );
        assert!(
            m.report.notes.iter().any(|n| n.contains("no free")),
            "{:?}",
            m.report.notes
        );
    }

    #[test]
    fn exits_beyond_the_limit_are_skipped_and_told() {
        let names: Vec<String> = (1..=10).map(|i| format!("p{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (_dir, mut m) = manager(&names, "limit");
        let mut many: Vec<Peer> = (1..=10)
            .map(|i| peer(i, &format!("p{i}.tail.net."), i != 2))
            .collect();
        let got = |peers: Vec<&Peer>| peers.iter().map(|p| p.id).collect::<Vec<_>>();
        let snap = snapshot(many.clone());
        assert_eq!(got(m.wanted(&snap)), [1, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(
            m.report.notes,
            [
                "p2: offers no IPv4 default route",
                "p10: skipped, at most 8 exits"
            ]
        );
        many.remove(0);
        assert_eq!(got(m.wanted(&snapshot(many))), [3, 4, 5, 6, 7, 8, 9, 10]);
        assert!(
            m.report
                .notes
                .contains(&"p1: not in the network map".into())
        );
    }

    #[test]
    fn an_open_exit_is_not_cut_for_a_new_one() {
        let names: Vec<String> = (1..=8).map(|i| format!("p{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (_dir, mut m) = manager(&names, "limit-open");
        let node = |id, i| peer(id, &format!("p{i}.tail.net."), true);
        let mut nodes: Vec<Peer> = (1..=8).map(|i| node(i, i)).collect();
        let (mut ndm, mut host) = (Ndm::default(), FakeHost::default());
        m.reconcile(
            &mut ndm,
            &mut host,
            &snapshot(nodes.clone()),
            Instant::now(),
        );
        assert_eq!(m.opened.len(), 8);
        nodes[2] = node(30, 3);
        let snap = snapshot(nodes);
        let ids: Vec<i64> = m.wanted(&snap).iter().map(|p| p.id).collect();
        assert_eq!(ids, [1, 2, 4, 5, 6, 7, 8]);
        assert!(
            m.report
                .notes
                .contains(&"p3: skipped, at most 8 exits".into())
        );
        m.reconcile(&mut ndm, &mut host, &snap, Instant::now());
        assert_eq!(m.opened.len(), 8);
    }

    #[test]
    fn a_change_of_the_exit_dns_alone_is_planned() {
        let (_dir, mut m) = manager(&["exit-a"], "exit-dns");
        let mut ndm = Ndm::default();
        let mut host = FakeHost::default();
        let now = Instant::now();
        let dns = |port, url: &str| {
            let mut p = peer(7, "exit-a.tail.net.", true);
            p.dns_proxy = Some(port);
            let mut snap = snapshot(vec![p]);
            snap.self_node.dns = Some(Arc::new(ermine_dns::config::DnsConfig {
                resolvers: vec![Upstream::Https(Arc::new(
                    ermine_dns::config::Https::parse(url, Vec::new()).expect("url"),
                ))],
                ..Default::default()
            }));
            snap
        };
        let mut plans = |snap: &Snapshot| {
            let before = host.kept.len();
            assert!(m.reconcile(&mut ndm, &mut host, snap, now));
            host.kept.len() > before
        };
        assert!(plans(&dns(1000, "https://a.example/dns-query")));
        assert!(!plans(&dns(1000, "https://a.example/dns-query")));
        assert!(plans(&dns(1000, "https://b.example/dns-query")));
        assert!(plans(&dns(2000, "https://b.example/dns-query")));
    }

    #[test]
    fn a_peer_gone_goes_down_and_comes_back_up() {
        let (_dir, mut m) = manager(&["exit-a"], "down");
        let present = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Ndm::default();
        let mut host = FakeHost::default();
        let now = Instant::now();
        assert!(m.reconcile(&mut ndm, &mut host, &present, now));
        ndm.config = "interface OpkgTun1\n    description \"tail: Exit exit-a 100.64.1.1\"\n    security-level public\n    ip mtu 1280\n    ip tcp adjust-mss pmtu\n    ip address 192.0.2.1 255.255.255.255\n    ip global 175\n    up\n!\n".to_owned();
        ndm.log.clear();
        host.links.clear();
        let unapproved = snapshot(vec![peer(7, "exit-a.tail.net.", false)]);
        assert!(m.reconcile(&mut ndm, &mut host, &unapproved, now));
        assert_eq!(ndm.log, Vec::<String>::new());
        assert_eq!(host.links, [(101, false)]);
        assert_eq!(m.opened.len(), 1);
        assert!(m.reconcile(&mut ndm, &mut host, &present, now));
        assert_eq!(ndm.log, Vec::<String>::new());
        assert_eq!(host.links, [(101, false), (101, true)]);
        assert_eq!(host.opened.len(), 1);
    }

    #[test]
    fn one_empty_answer_changes_nothing() {
        let (_dir, mut m) = manager(&["exit-a"], "empty");
        let mut ndm = Ndm {
            config: "interface OpkgTun1\n    ip global 500\n!\n".to_owned(),
            ..Ndm::default()
        };
        let a = Assigned {
            id: 7,
            n: 1,
            name: "exit-a".to_owned(),
            previous: "exit-a".to_owned(),
        };
        assert!(m.configure(&mut ndm, &a, "", false).is_err());
        assert_eq!(ndm.log, [""; 0]);
        assert!(!crate::restart_requested());
    }

    #[test]
    fn an_exit_deleted_in_ndm_stops_ermine_for_a_new_start() {
        let (_dir, mut m) = manager(&["exit-a"], "deleted");
        let present = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Ndm::default();
        let mut host = FakeHost::default();
        let now = Instant::now();
        assert!(m.reconcile(&mut ndm, &mut host, &present, now));
        ndm.fail = Some(ndm.log[0].clone());
        m.applied = None;
        assert!(!m.reconcile(&mut ndm, &mut host, &present, now));
        assert!(crate::restart_requested());
        m.retry = Some(Duration::from_secs(3));
        let issue = m.issue().unwrap_or_default();
        assert!(
            issue.contains("OpkgTun1 is missing") && !issue.contains("retrying"),
            "{issue}"
        );
    }

    #[test]
    fn a_web_ui_switch_reads_only_that_interface() {
        crate::memo::enable();
        let (_dir, mut m) = manager(&["exit-a", "exit-b"], "switch-reads");
        let snap = snapshot(vec![
            peer(7, "exit-a.tail.net.", true),
            peer(8, "exit-b.tail.net.", true),
        ]);
        let mut ndm = Reads(Ndm::default(), Vec::new(), "");
        let mut host = FakeHost::default();
        let now = Instant::now();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        let applied = |log: &[String], down: u32| {
            let mut out = "interface OpkgTun0\n    up\n!\n".to_owned();
            for n in [1, 2] {
                let pre = format!("interface OpkgTun{n} ");
                let _ = writeln!(out, "interface OpkgTun{n}");
                for l in log.iter().filter_map(|l| l.strip_prefix(&pre)) {
                    if !(l == "up" && n == down) {
                        let _ = writeln!(out, "    {l}");
                    }
                }
                out.push_str("!\n");
            }
            out
        };
        let written = ndm.0.log.clone();
        ndm.0.config = applied(&written, 0);
        crate::events::raise(crate::events::STATUS);
        m.applied = None;
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        m.follow_contact(&mut ndm, &mut host, now, false);
        m.follow_contact(&mut ndm, &mut host, now, false);
        ndm.1.clear();
        ndm.0.config = applied(&written, 1);
        host.switch(1, false);
        crate::events::raise(crate::events::LINK | crate::events::NETFILTER);
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        assert_eq!(ndm.1, ["show rc interface OpkgTun1"]);
    }

    #[test]
    fn a_raise_over_a_link_already_up_is_not_read_back() {
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let now = Instant::now();
        let mut ndm = Reads(Ndm::default(), Vec::new(), "");
        let mut host = FakeHost::default();
        let (_dir, mut m) = manager(&["exit-a"], "raise");
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        assert!(m.opened[0].confirm);
        let up = "interface OpkgTun1\n    description \"tail: Exit exit-a 100.64.1.1\"\n    security-level public\n    ip mtu 1280\n    ip tcp adjust-mss pmtu\n    ip address 192.0.2.1 255.255.255.255\n    ip global 175\n    up\n!\n";
        ndm.0.config = up.to_owned();
        let text = std::fs::read_to_string(&m.path).expect("mapping");
        let mut m = manager_at(&["exit-a"], m.path.clone());
        m.mapping = parse_mapping(&text);
        host = FakeHost {
            up: vec![101],
            ..FakeHost::default()
        };
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        assert!(!m.opened[0].confirm);
        ndm.1.clear();
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert_eq!(ndm.1, Vec::<String>::new());
    }

    #[test]
    fn a_kernel_without_ipv6_rules_does_not_fail_the_exits() {
        let read = |errno| rules6(Err(std::io::Error::from_raw_os_error(errno)));
        assert_eq!(read(libc::EAFNOSUPPORT), Ok(None));
        assert_eq!(read(libc::EOPNOTSUPP), Ok(None));
        assert!(read(libc::EPERM).is_err());
    }

    #[test]
    fn an_exit_that_is_not_raised_yet_does_not_count_as_up() {
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut host = FakeHost {
            refuse_link: true,
            ..FakeHost::default()
        };
        let (_dir, mut m) = manager(&["exit-a"], "unraised");
        m.reconcile(&mut Ndm::default(), &mut host, &snap, Instant::now());
        assert!(m.opened[0].pending && !m.specs()[0].up);
    }

    #[test]
    fn a_web_ui_down_stays_down_also_across_a_restart() {
        let (_dir, mut m) = manager(&["exit-a"], "admin");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Ndm::default();
        let mut host = FakeHost::default();
        let now = Instant::now();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        assert!(ndm.log.contains(&"interface OpkgTun1 up".to_owned()));
        let up = "interface OpkgTun1\n    description \"tail: Exit exit-a 100.64.1.1\"\n    security-level public\n    ip mtu 1280\n    ip tcp adjust-mss pmtu\n    ip address 192.0.2.1 255.255.255.255\n    ip global 175\n    up\n!\n";
        let down = up.replace("    up\n", "");
        ndm.config = up.to_owned();
        let reads = |ndm: &Ndm| ndm.log.len();
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert!(!m.opened[0].confirm);
        let before = reads(&ndm);
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert_eq!(reads(&ndm), before);
        ndm.config.clone_from(&down);
        host.switch(1, false);
        ndm.log.clear();
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert!(!m.specs()[0].up);
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        assert_eq!(ndm.log, Vec::<String>::new());
        assert!(
            m.report.rows[0].text.contains("down in ndm"),
            "{:?}",
            m.report.rows
        );
        let text = std::fs::read_to_string(&m.path).expect("mapping");
        assert_eq!(parse_mapping(&text)[0].init, Init::Set);
        // A reboot clears the boot marks on tmpfs.
        let last = std::cell::RefCell::new(String::from("b1"));
        let restart = |host: &mut FakeHost, ndm: &mut Ndm, boot: &str| {
            if *last.borrow() != boot {
                let _ = std::fs::remove_file(m.path.with_extension("init"));
                *last.borrow_mut() = boot.to_owned();
            }
            let text = std::fs::read_to_string(&m.path).expect("mapping");
            let mut m = manager_at(&["exit-a"], m.path.clone());
            m.mapping = parse_mapping(&text);
            m.boot = boot.to_owned();
            *host = FakeHost::default();
            ndm.log.clear();
            assert!(m.reconcile(ndm, host, &snap, now));
            m
        };
        let mut m = restart(&mut host, &mut ndm, "b1");
        assert_eq!(ndm.log, Vec::<String>::new());
        assert_eq!(host.links, Vec::new());
        ndm.config = up.to_owned();
        host.switch(1, true);
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert!(m.specs()[0].up);
        ndm.config.clone_from(&down);
        restart(&mut host, &mut ndm, "b2");
        assert_eq!(ndm.log, Vec::<String>::new());
        // An unsaved `up` is raised until a boot shows it saved.
        let mut mapping = parse_mapping(&std::fs::read_to_string(&m.path).expect("mapping"));
        mapping[0].init = Init::Unknown;
        store_mapping(&m.path, &mapping).expect("stored");
        restart(&mut host, &mut ndm, "b2");
        assert!(ndm.log.contains(&"interface OpkgTun1 up".to_owned()));
        restart(&mut host, &mut ndm, "b3");
        assert!(ndm.log.contains(&"interface OpkgTun1 up".to_owned()));
        ndm.config = up.to_owned();
        restart(&mut host, &mut ndm, "b3");
        let init = || {
            parse_mapping(&std::fs::read_to_string(&m.path).expect("mapping"))[0]
                .init
                .clone()
        };
        // Flash keeps `seen` without the boot; tmpfs has this boot's mark.
        assert_eq!(init(), Init::Seen(String::new()));
        let marks = crate::marks::Marks::at(m.path.with_extension("init"));
        assert_eq!(marks.get("OpkgTun1"), Some(Init::Seen("b3".to_owned())));
        restart(&mut host, &mut ndm, "b4");
        assert_eq!(ndm.log, Vec::<String>::new());
        assert_eq!(init(), Init::Set);
    }

    #[test]
    fn a_reboot_with_nothing_changed_writes_no_flash() {
        use std::os::unix::fs::MetadataExt;
        let up = "interface OpkgTun1\n    description \"tail: Exit exit-a 100.64.1.1\"\n    security-level public\n    ip mtu 1280\n    ip tcp adjust-mss pmtu\n    ip address 192.0.2.1 255.255.255.255\n    ip global 175\n    up\n!\n";
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let (_dir, mut first) = manager(&["exit-a"], "reboot");
        let path = first.path.clone();
        let restart = |m: &mut Manager<'_>| {
            let mut ndm = Ndm {
                config: up.to_owned(),
                ..Ndm::default()
            };
            assert!(m.reconcile(&mut ndm, &mut FakeHost::default(), &snap, Instant::now()));
            let meta = std::fs::metadata(&path).expect("mapping");
            (meta.ino(), meta.mtime(), meta.mtime_nsec())
        };
        first.mapping.push(Mapped {
            n: 1,
            name: "tail: Exit exit-a 100.64.1.1".into(),
            identity: first.identity(7),
            init: Init::Set,
        });
        store_mapping(&first.path, &first.mapping).expect("stored");
        let before = restart(&mut first);
        for boot in ["b2", "b3"] {
            let _ = std::fs::remove_file(first.path.with_extension("init"));
            let mut m = manager_at(&["exit-a"], first.path.clone());
            m.mapping = parse_mapping(&std::fs::read_to_string(&m.path).expect("mapping"));
            m.boot = boot.to_owned();
            assert_eq!(restart(&mut m), before, "{boot}");
        }
    }

    #[test]
    fn a_stale_mark_does_not_keep_a_new_entry_down() {
        let (_dir, mut m) = manager(&["exit-a"], "stale");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let identity = m.identity(7);
        m.mapping.push(Mapped {
            n: 1,
            name: "tail: Exit exit-a 100.64.1.1".into(),
            identity,
            init: Init::Set,
        });
        let mut ndm = Ndm::default();
        let mut host = FakeHost {
            refuse: true,
            ..FakeHost::default()
        };
        let now = Instant::now();
        assert!(!m.reconcile(&mut ndm, &mut host, &snap, now));
        ndm.config = "interface OpkgTun1\n    description \"tail: Exit exit-a 100.64.1.1\"\n    security-level public\n    ip address 192.0.2.1 255.255.255.255\n    ip global 175\n!\n".to_owned();
        ndm.log.clear();
        host.refuse = false;
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        assert!(
            ndm.log.contains(&"interface OpkgTun1 up".to_owned()),
            "{:?}",
            ndm.log
        );
        assert!(
            ndm.log
                .contains(&"interface OpkgTun1 ip mtu 1280".to_owned())
        );
    }

    #[test]
    fn an_entry_lost_then_switched_off_comes_back() {
        let (_dir, mut m) = manager(&["exit-a"], "lostoff");
        let present = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let gone = snapshot(vec![peer(7, "exit-a.tail.net.", false)]);
        let mut ndm = Ndm::default();
        let mut host = FakeHost::default();
        let now = Instant::now();
        assert!(m.reconcile(&mut ndm, &mut host, &present, now));
        let up = "interface OpkgTun1\n    description \"tail: Exit exit-a 100.64.1.1\"\n    security-level public\n    ip mtu 1280\n    ip tcp adjust-mss pmtu\n    ip address 192.0.2.1 255.255.255.255\n    ip global 175\n    up\n!\n";
        ndm.config = up.to_owned();
        m.follow_contact(&mut ndm, &mut host, now, false);
        let later = now + CONTACT_WINDOW;
        host.silent = Some(CONTACT_WINDOW);
        m.follow_contact(&mut ndm, &mut host, later, false);
        assert!(m.opened[0].lost);
        assert!(m.reconcile(&mut ndm, &mut host, &gone, later));
        ndm.config = up.replace("    up\n", "");
        host.switch(1, false);
        assert!(m.reconcile(&mut ndm, &mut host, &present, later));
        assert!(m.opened[0].off && !m.opened[0].lost);
        ndm.config = up.to_owned();
        host.switch(1, true);
        host.silent = Some(Duration::ZERO);
        m.follow_contact(&mut ndm, &mut host, later, false);
        assert!(m.specs()[0].up);
    }

    #[test]
    fn an_entry_off_is_read_for_status() {
        let (_dir, mut m) = manager(&["exit-a"], "backstop");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Ndm::default();
        let mut host = FakeHost::default();
        let now = Instant::now();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        ndm.config = "interface OpkgTun1\n!\n".to_owned();
        host.switch(1, false);
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert!(m.opened[0].off);
        // ndm left the flag down: no event, so seen at `ermine status`.
        ndm.config = "interface OpkgTun1\n    up\n!\n".to_owned();
        for _ in 0..30 {
            m.follow_contact(&mut ndm, &mut host, now, false);
        }
        assert!(m.opened[0].off);
        m.follow_contact(&mut ndm, &mut host, now, true);
        assert!(!m.opened[0].off);
        ndm.config = String::new();
        host.switch(1, false);
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert!(!m.opened[0].off);
    }

    #[test]
    fn failures_retry_and_open_devices_fill_the_cap() {
        let (_dir, mut m) = manager(&["exit-a"], "retry");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Ndm::default();
        let mut host = FakeHost {
            refuse: true,
            ..FakeHost::default()
        };
        assert!(!m.reconcile(&mut ndm, &mut host, &snap, Instant::now()));
        assert!(!ndm.log.iter().any(|l| l == "interface OpkgTun1 up"));
        host.refuse = false;
        host.refuse_keep = true;
        assert!(!m.reconcile(&mut ndm, &mut host, &snap, Instant::now()));
        host.refuse_keep = false;
        assert!(m.reconcile(&mut ndm, &mut host, &snap, Instant::now()));
        assert_eq!(host.opened, ["opkgtun1"]);
        host.refuse_link = true;
        let gone = snapshot(Vec::new());
        assert!(!m.reconcile(&mut ndm, &mut host, &gone, Instant::now()));
        m.opened = (0..MAX_EXITS)
            .map(|i| Open {
                id: 0,
                n: 50 + u32::try_from(i).expect("small"),
                down: true,
                ..open()
            })
            .collect();
        assert_eq!(m.wanted(&snap).len(), 0);
    }

    #[test]
    fn an_index_another_process_holds_is_never_used() {
        let (_dir, mut m) = manager(&["exit-a"], "held");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let peers: Vec<&Peer> = snap.peers.iter().collect();
        let got = m.assign(&snap, &peers, "", &[], &[1]).expect("recorded");
        assert_eq!(got[0].n, 2);
        // Another process has a mapped index open: left alone.
        let mut ndm = Ndm::default();
        let mut host = FakeHost {
            devices: vec![2],
            held: vec![2],
            ..FakeHost::default()
        };
        assert!(!m.reconcile(&mut ndm, &mut host, &snap, Instant::now()));
        assert!(
            ndm.log.iter().all(|c| !c.contains("OpkgTun2")),
            "{:?}",
            ndm.log
        );
        assert_eq!(host.opened, Vec::<String>::new());
        assert!(
            m.error
                .as_deref()
                .is_some_and(|e| e.contains("held by another process")),
            "{:?}",
            m.error
        );
        m.sweep(&mut host);
        assert!(
            host.owned.iter().all(|o| !o.contains(&2)),
            "{:?}",
            host.owned
        );
    }

    #[test]
    fn a_refused_command_backs_off_and_a_success_clears_it() {
        let (_dir, mut m) = manager(&["exit-a"], "refused");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Ndm {
            fail: Some("interface OpkgTun1 up".to_owned()),
            ..Ndm::default()
        };
        let mut host = FakeHost::default();
        let mut backoff = Backoff::new();
        let now = Instant::now();
        let mut waits = Vec::new();
        for _ in 0..3 {
            let ok = m.reconcile(&mut ndm, &mut host, &snap, now);
            assert!(!ok);
            waits.push(m.schedule(&mut backoff, ok, now).map(|at| at - now));
        }
        assert_eq!(waits, [3, 6, 12].map(|s| Some(Duration::from_secs(s))));
        let issue = m.issue().expect("issue");
        assert!(
            issue.starts_with("--keenetic-exits: OpkgTun1: refused; retrying in 12 s"),
            "{issue}"
        );
        assert_eq!(host.opened, ["opkgtun1"]);
        ndm.fail = None;
        let ok = m.reconcile(&mut ndm, &mut host, &snap, now);
        assert!(ok);
        assert_eq!(m.schedule(&mut backoff, ok, now), None);
        assert_eq!(m.issue(), None);
        assert_eq!(host.opened, ["opkgtun1"]);
    }

    #[test]
    fn a_repass_waits_for_a_map() {
        let now = Instant::now();
        assert_eq!(pass_due(true, None, false, now), None);
        assert_eq!(pass_due(true, None, true, now), Some(now));
        let later = now + Duration::from_secs(3);
        assert_eq!(pass_due(true, Some(later), true, now), Some(later));
        assert_eq!(pass_due(false, None, true, now), None);
    }

    #[test]
    fn unreadable_policies_keep_the_last_and_back_off() {
        let (_dir, mut m) = manager(&[], "policies");
        m.opened.push(open());
        m.policies = vec![Policy::default()];
        let reads = std::cell::Cell::new(0);
        let mut ndm = crate::Script(|_| {
            reads.set(reads.get() + 1);
            Err("ndmc: timed out".to_owned())
        });
        let now = Instant::now();
        m.read_policies(&mut ndm, now);
        assert_eq!(reads.get(), 1);
        assert_eq!(m.policies.len(), 1);
        assert!(m.issue().is_some_and(|i| i.contains("policies unread")));
        m.read_policies(&mut ndm, now + Duration::from_secs(2));
        assert_eq!(reads.get(), 1);
        m.read_policies(&mut ndm, now + Duration::from_secs(3));
        assert_eq!(reads.get(), 2);
    }

    #[test]
    fn a_list_selects_by_id_and_names_what_it_left_out() {
        let (_dir, mut m) = manager(&["7"], "ids");
        let snap = snapshot(vec![
            peer(7, "exit-a.tail.net.", true),
            peer(8, "exit-b.tail.net.", true),
            peer(9, "laptop.tail.net.", false),
        ]);
        let chosen = m.wanted(&snap);
        assert_eq!(chosen.iter().map(|p| p.id).collect::<Vec<_>>(), [7]);
        assert_eq!(m.report.notes, ["exit-b: not selected, id 8"]);
    }

    #[test]
    fn entry_names_fit_and_differ() {
        let long = "x".repeat(60);
        for (name, want) in [
            ("exit-a.tail.net.", "tail: Exit exit-a 100.64.1.1"),
            ("a b;\"c.tail.net.", "tail: Exit a-b--c 100.64.1.1"),
            (
                &format!("{long}.net."),
                &format!("tail: Exit {} 100.64.1.1", "x".repeat(26)),
            ),
        ] {
            let got = entry_name(&peer(1, name, true), "tail.net", &[]);
            assert_eq!(got, want);
            assert!(valid_name(&got), "{got}");
        }
        let taken = ["tail: Exit exit-a 100.64.1.1".to_owned()];
        let got = entry_name(&peer(12, "exit-a.other.", true), "tail.net", &taken);
        assert_eq!(got, "tail: Exit exit-a-12 100.64.1.1");
        assert!(valid_name(&got));
        assert_eq!(
            entry_name(&peer(1, "exit-a.", true), "", &[]),
            "Exit exit-a 100.64.1.1"
        );
        let long = format!("{}.ts.net", "n".repeat(40));
        let got = entry_name(&peer(1, "exit-a.", true), &long, &[]);
        assert_eq!(
            got,
            format!("{}: Exit exit-a 100.64.1.1", "n".repeat(MAX_NETWORK))
        );
        // The exit's own address, not one of its routes.
        let own = |name: &str, id| {
            let mut p = peer(id, name, true);
            p.allowed_ips = ["192.168.7.0/24", "100.64.0.9/32", "fd7a:115c:a1e0::9/128"]
                .map(|net| net.parse().expect("net"))
                .to_vec();
            p
        };
        let got = entry_name(&own("exit-a.", 1), "tail.net", &[]);
        assert_eq!(got, "tail: Exit exit-a 100.64.0.9");
        let got = entry_name(&own(&format!("{}.", "x".repeat(99)), 1), "tail.net", &[]);
        assert!(valid_name(&got) && got.ends_with(" 100.64.0.9"), "{got}");
        let p = own("exit-a.", 6_316_846_283_915_349);
        let tailnet = "abcdefghijklmnopqrst.ts.net";
        let plain = entry_name(&p, tailnet, &[]);
        let got = entry_name(&p, tailnet, &[plain]);
        assert!(
            valid_name(&got) && got.contains("6316846283915349"),
            "{got}"
        );
    }

    pub(super) fn spec(n: u32, up: bool) -> Spec {
        Spec {
            id: i64::from(n),
            n,
            ifindex: 40 + n,
            up,
            address6: None,
        }
    }

    fn open() -> Open {
        Open {
            id: 1,
            n: 1,
            ifindex: 1,
            down: false,
            lost: false,
            off: false,
            pending: false,
            confirm: false,
            v6: false,
            since: Instant::now(),
            flap: Flap::default(),
        }
    }

    fn steer(mark: u32, n: u32) -> Steer {
        Steer {
            mark,
            table4: 4096,
            table6: 4098,
            n,
        }
    }

    pub(super) fn policy(name: &str, default: Option<&str>, permits: &[&str]) -> Policy {
        Policy {
            name: name.to_owned(),
            mark: 0x0fff_faaa,
            table4: 4096,
            table6: 4098,
            default: default.map(str::to_owned),
            permits: permits.iter().map(|p| (*p).to_owned()).collect(),
        }
    }

    #[test]
    fn policies_parse_with_order_and_only_enabled_permits() {
        let state = "\u{1b}[K\n   policy, name = Ta: \n  mark: ffffaaa\n  table4: 4096\n\n  route4: \n    route: \n  destination: 192.168.1.0/24\n  gateway: 0.0.0.0\n  interface: Home\n  metric: 1000\n\n    route: \n  destination: 0.0.0.0/0\n  gateway: 198.51.100.1\n  interface: ISP\n  metric: 1000\n\n  table6: 4098\n\n  route6: \n   route6: \n  destination: ::/0\n  gateway: ::\n  interface: Other\n\n   policy, name = Tb: \n  mark: ffffaab\n  table4: 4100\n  table6: 4102\n";
        let rc = "   config, name = policy: \n  name: Ta\n\n  config, name = permit: \n  enabled: yes\n  interface: OpkgTun1\n\n  config, name = permit: \n  no: yes\n  enabled: no\n  interface: OpkgTun2\n\n  config, name = permit: \n  enabled: yes\n  interface: ISP\n\n   config, name = policy: \n  name: Tb\n\n  config, name = permit: \n  enabled: yes\n  interface: OpkgTun2\n";
        let got = parse_policies(state, rc);
        assert_eq!(
            got,
            [
                policy("Ta", Some("ISP"), &["OpkgTun1", "ISP"]),
                Policy {
                    name: "Tb".to_owned(),
                    mark: 0x0fff_faab,
                    table4: 4100,
                    table6: 4102,
                    default: None,
                    permits: vec!["OpkgTun2".to_owned()],
                },
            ]
        );
    }

    #[test]
    fn a_policy_description_is_not_part_of_its_name() {
        let state = "policy, name = Policy0, description = Via exit:\n mark: ffffaaa\n";
        let rc = "config, name = policy:\n name: Policy0\n config, name = description, final = yes:\n description: Via exit\n config, name = permit:\n enabled: yes\n interface: OpkgTun1\n";
        let got = parse_policies(state, rc);
        assert_eq!(got[0].name, "Policy0");
        assert_eq!(got[0].permits, ["OpkgTun1"]);
    }

    #[test]
    fn a_policy_goes_to_its_first_permit_that_works() {
        let specs = [spec(1, true), spec(2, false)];
        let n = |permits: &[&str], default: Option<&str>| {
            steers(&[policy("T", default, permits)], &specs)
                .first()
                .map(|s| s.n)
        };
        assert_eq!(n(&["OpkgTun1", "ISP"], Some("ISP")), Some(1));
        assert_eq!(n(&["OpkgTun2", "OpkgTun1"], None), Some(1));
        assert_eq!(n(&["OpkgTun2", "ISP"], Some("ISP")), None);
        assert_eq!(n(&["ISP", "OpkgTun1"], Some("ISP")), None);
        assert_eq!(n(&["PPPoE0", "OpkgTun1"], Some("ISP")), Some(1));
        assert_eq!(n(&["OpkgTun7"], None), None);
        let unknown = Policy {
            mark: 0,
            ..policy("T", None, &["OpkgTun1"])
        };
        assert_eq!(steers(&[unknown], &specs), Vec::new());
    }

    fn kernel(
        specs: &[Spec],
        steers: &[Steer],
        owned: &[u32],
        family: u8,
        rules: &[Rule],
        routes: &[netlink::RouteEntry],
    ) -> Vec<Op> {
        let addresses: Vec<(u32, IpNet)> = specs
            .iter()
            .map(|s| (s.ifindex, IpNet::from(IpAddr::V4(local_address(s.n)))))
            .collect();
        kernel_ops(specs, steers, owned, family, rules, routes, &addresses)
    }

    fn route(table: u32, rtn: u8, oif: u32, metric: u32, family: u8) -> netlink::RouteEntry {
        netlink::RouteEntry {
            prefix: default_route(family),
            table,
            rtn,
            oif,
            metric,
            source: (rtn == libc::RTN_UNICAST).then(|| {
                if family == AF_INET6 {
                    "fd7a::2".parse().expect("ip")
                } else {
                    IpAddr::V4(local_address(table - TABLE_BASE))
                }
            }),
        }
    }

    #[test]
    fn rules_and_routes_of_one_family() {
        let up = spec(1, true);
        let on = [steer(0xaaa, 1)];
        let new = kernel(&[up], &on, &[1], AF_INET, &[], &[]);
        assert_eq!(new.len(), 6);
        assert_eq!(new[0], Op::SpecialAdd(unreachable(5301, AF_INET)));
        let new = &new[1..];
        assert!(matches!(
            new[0],
            Op::RouteReplaceFrom {
                table: 5301,
                ifindex: 41,
                source,
                ..
            } if source == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        ));
        assert!(matches!(new[1], Op::RuleAdd(r) if r.pref == PREF_SOURCE && r.no_default));
        assert!(matches!(
            new[2],
            Op::RuleAdd(r) if r.pref == PREF_SOURCE + 1 && r.action == RuleAction::Unreachable
        ));
        assert!(matches!(
            new[3],
            Op::RuleAdd(r) if r.pref == 98 && r.table == 4096 && r.no_default && r.mask == u32::MAX
        ));
        assert!(matches!(
            new[4],
            Op::RuleAdd(r) if r.pref == 99 && r.table == 5301 && !r.no_default && r.fwmark == 0xaaa
        ));

        let device = route(5301, libc::RTN_UNICAST, 41, 0, AF_INET);
        let fallback = route(5301, libc::RTN_UNREACHABLE, 0, u32::MAX - 1, AF_INET);
        let both = [fallback, device];
        let rules = steer_rules(&on, AF_INET);
        let sources = source_rules(&[up], AF_INET);
        let all = [&rules[..], &sources[..]].concat();
        let done = kernel(&[up], &on, &[1], AF_INET, &all, &both);
        assert_eq!(done, Vec::<Op>::new());
        // A route with no address or an old one gets the current source.
        let old = netlink::RouteEntry {
            source: None,
            ..device
        };
        let fixed = kernel(&[up], &on, &[1], AF_INET, &all, &[fallback, old]);
        assert!(matches!(fixed[..], [Op::RouteReplaceFrom { .. }]));
        // A device down leaves no route and no fallback, so ndm's rule decides.
        let down = kernel(&[spec(1, false)], &[], &[1], AF_INET, &all, &both);
        assert!(down.iter().all(|op| op.is_delete()));
        assert!(matches!(down[0], Op::RouteDeleteTable { table: 5301, .. }));
        assert_eq!(down[1], Op::SpecialDelete(unreachable(5301, AF_INET)));
        assert!(matches!(down[2], Op::RuleDel(r) if r.pref == 99));
        assert!(matches!(down[3], Op::RuleDel(r) if r.pref == 98));
        let other = Rule {
            table: 16386,
            ..rules[1]
        };
        assert_eq!(
            kernel(&[], &[], &[1], AF_INET, &[other], &[]),
            Vec::<Op>::new()
        );
        assert_eq!(
            kernel(&[], &[], &[2], AF_INET, &rules, &[device]),
            Vec::<Op>::new()
        );
        let gone = kernel(&[], &[], &[], AF_INET, &sources, &[]);
        assert_eq!(
            gone,
            sources.iter().map(|r| Op::RuleDel(*r)).collect::<Vec<_>>()
        );
        let theirs: Vec<Rule> = sources
            .iter()
            .map(|r| Rule {
                pref: r.pref + 2,
                ..*r
            })
            .collect();
        assert_eq!(
            kernel(&[], &[], &[], AF_INET, &theirs, &[]),
            Vec::<Op>::new()
        );
        // A route that is not a default was never ours.
        assert_eq!(kernel(&[], &[], &[1], AF_INET, &rules, &[device]).len(), 3);
        let stray = netlink::RouteEntry {
            prefix: "10.0.0.1/32".parse().expect("net"),
            ..device
        };
        assert_eq!(
            kernel(&[], &[], &[1], AF_INET, &[], &[stray]),
            Vec::<Op>::new()
        );
    }

    #[test]
    fn ipv4_stops_in_the_table_while_an_exit_that_is_up_has_no_route() {
        let up = spec(1, true);
        let on = [steer(0xaaa, 1)];
        let rules = [steer_rules(&on, AF_INET), source_rules(&[up], AF_INET)].concat();
        let device = route(5301, libc::RTN_UNICAST, 41, 0, AF_INET);
        let fallback = route(5301, libc::RTN_UNREACHABLE, 0, u32::MAX - 1, AF_INET);
        let closed = Op::SpecialAdd(unreachable(5301, AF_INET));
        let own: IpNet = "192.0.2.1/32".parse().expect("net");
        let ops = |spec: Spec, routes: &[netlink::RouteEntry], addresses: &[(u32, IpNet)]| {
            kernel_ops(&[spec], &on, &[1], AF_INET, &rules, routes, addresses)
        };
        let new = ops(up, &[], &[(41, own)]);
        assert_eq!(new.len(), 2);
        assert_eq!(new[0], closed);
        assert!(matches!(new[1], Op::RouteReplaceFrom { ifindex: 41, .. }));
        assert_eq!(ops(up, &[], &[]), [closed]);
        assert_eq!(ops(up, &[], &[(42, own)]), [closed]);
        assert_eq!(ops(up, &[fallback], &[]), Vec::<Op>::new());
        let back = ops(up, &[fallback], &[(41, own)]);
        assert!(matches!(back[..], [Op::RouteReplaceFrom { .. }]));
        assert_eq!(ops(up, &[fallback, device], &[(41, own)]), Vec::<Op>::new());
        let off = ops(spec(1, false), &[fallback, device], &[(41, own)]);
        assert!(matches!(off[0], Op::RouteDeleteTable { table: 5301, .. }));
        assert_eq!(off[1], Op::SpecialDelete(unreachable(5301, AF_INET)));
        assert_eq!(
            ops(spec(1, false), &[fallback], &[]),
            [Op::SpecialDelete(unreachable(5301, AF_INET))]
        );
        assert_eq!(ops(spec(1, false), &[], &[]), Vec::<Op>::new());
        let swept = kernel_ops(&[], &[], &[1], AF_INET, &[], &[fallback, device], &[]);
        assert_eq!(swept.len(), 2);
        assert_eq!(swept[0], Op::SpecialDelete(unreachable(5301, AF_INET)));
        assert!(matches!(swept[1], Op::RouteDeleteTable { table: 5301, .. }));
        let foreign = kernel_ops(&[], &[], &[2], AF_INET, &[], &[fallback, device], &[]);
        assert_eq!(foreign, Vec::<Op>::new());
        let theirs = route(5301, libc::RTN_UNREACHABLE, 0, 0, AF_INET);
        assert_eq!(
            kernel_ops(&[], &[], &[1], AF_INET, &[], &[theirs], &[]),
            Vec::<Op>::new()
        );
    }

    #[test]
    fn exit_sources_share_one_rule_pair_and_replace_the_older_ones() {
        let up = spec(1, true);
        let on = [steer(0xaaa, 1)];
        let device = route(5301, libc::RTN_UNICAST, 41, 0, AF_INET);
        let fallback = route(5301, libc::RTN_UNREACHABLE, 0, u32::MAX - 1, AF_INET);
        let rules = steer_rules(&on, AF_INET);
        let sources = source_rules(&[up], AF_INET);
        assert_eq!(sources.len(), 2);
        assert_eq!(
            source_rules(&[up, spec(2, false), spec(99, true)], AF_INET),
            sources
        );
        assert_eq!(source_rules(&[], AF_INET), []);
        for r in &sources {
            assert_eq!(r.src, Some("192.0.2.0/25".parse().expect("net")));
            assert_eq!(r.iif, IfName::new(b"lo"));
        }
        assert_eq!(
            (sources[0].pref, sources[0].action, sources[0].no_default),
            (PREF_SOURCE, RuleAction::Lookup, true)
        );
        assert_eq!(
            (sources[1].pref, sources[1].action),
            (PREF_SOURCE + 1, RuleAction::Unreachable)
        );
        for n in 1..=MAX_N {
            assert!(EXIT_SOURCES.contains(&IpAddr::V4(local_address(n))), "{n}");
        }
        assert!(!EXIT_SOURCES.contains(&IpAddr::V4(NO_RESOLVER)));
        let node = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let before = netlink::RouteEntry {
            source: Some(node),
            ..device
        };
        let old = |source: IpAddr| -> Vec<Rule> {
            sources
                .iter()
                .map(|r| Rule {
                    src: Some(IpNet::from(source)),
                    iif: None,
                    ..*r
                })
                .collect()
        };
        let pair = old(node);
        let had = [&rules[..], &pair[..]].concat();
        let moved = kernel(&[up], &on, &[1], AF_INET, &had, &[fallback, before]);
        let own = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert!(matches!(
            moved[0],
            Op::RouteReplaceFrom { table: 5301, ifindex: 41, source, .. } if source == own
        ));
        assert_eq!(
            moved[1..],
            [
                Op::RuleAdd(sources[0]),
                Op::RuleAdd(sources[1]),
                Op::RuleDel(pair[0]),
                Op::RuleDel(pair[1]),
            ]
        );
        let per_exit = [old(own), old(IpAddr::V4(local_address(2)))].concat();
        let had = [&rules[..], &per_exit[..]].concat();
        let both = [fallback, device];
        let upgraded = kernel(&[up], &on, &[1, 2], AF_INET, &had, &both);
        let mut expected = vec![Op::RuleAdd(sources[0]), Op::RuleAdd(sources[1])];
        expected.extend(per_exit.iter().map(|r| Op::RuleDel(*r)));
        assert_eq!(upgraded, expected);
        let now = [&rules[..], &sources[..]].concat();
        assert_eq!(
            kernel(&[up], &on, &[1, 2], AF_INET, &now, &both),
            Vec::<Op>::new()
        );
        let theirs: Vec<Rule> = sources
            .iter()
            .chain(&per_exit)
            .map(|r| Rule {
                pref: r.pref + 2,
                ..*r
            })
            .collect();
        let with = [&now[..], &theirs[..]].concat();
        assert_eq!(
            kernel(&[up], &on, &[1], AF_INET, &with, &both),
            Vec::<Op>::new()
        );
        let six = |n| Spec {
            address6: Some("fd7a::2".parse().expect("ip")),
            ..spec(n, true)
        };
        let v6 = source_rules(&[six(1), six(2)], AF_INET6);
        assert_eq!(v6.len(), 2);
        assert!(v6.iter().all(|r| r.iif.is_none()));
        assert_eq!(v6[0].src, Some("fd7a::2/128".parse().expect("net")));
    }

    #[test]
    fn ipv6_the_exit_cannot_carry_stops_in_its_table() {
        for (family, any) in [(AF_INET, "0.0.0.0/0"), (AF_INET6, "::/0")] {
            let closing = Special {
                prefix: any.parse().expect("prefix"),
                table: 5301,
                kind: RouteKind::Unreachable,
            };
            assert_eq!(unreachable(5301, family), closing);
        }
        let on = [steer(0xaaa, 1)];
        let closed = kernel(&[spec(1, true)], &on, &[1], AF_INET6, &[], &[]);
        assert_eq!(closed[0], Op::SpecialAdd(unreachable(5301, AF_INET6)));
        assert!(
            !closed
                .iter()
                .any(|op| matches!(op, Op::RouteReplaceFrom { .. }))
        );
        let open = Spec {
            address6: Some("fd7a::2".parse().expect("ip")),
            ..spec(1, true)
        };
        let fallback = route(5301, libc::RTN_UNREACHABLE, 0, u32::MAX - 1, AF_INET6);
        // The kernel's own entry in an empty table is not our fallback.
        let null = route(5301, libc::RTN_UNREACHABLE, 0, u32::MAX, AF_INET6);
        let ops = kernel(&[spec(1, false)], &[], &[1], AF_INET6, &[], &[null]);
        assert_eq!(ops, [Op::SpecialAdd(unreachable(5301, AF_INET6))]);
        assert_eq!(
            kernel(&[], &[], &[1], AF_INET6, &[], &[null]),
            Vec::<Op>::new()
        );
        let ops = kernel(&[open], &on, &[1], AF_INET6, &[], &[fallback]);
        assert!(matches!(ops[0], Op::RouteReplaceFrom { table: 5301, .. }));
        assert_eq!(ops.len(), 5);
        // The kernel's metric for IPv6. When the offer ends, the route goes.
        let device = route(5301, libc::RTN_UNICAST, 41, 1024, AF_INET6);
        let mut rules = steer_rules(&on, AF_INET6);
        rules.extend(source_rules(&[open], AF_INET6));
        assert!(rules.iter().all(|r| r.family == AF_INET6));
        let both = [fallback, device];
        assert_eq!(
            kernel(&[open], &on, &[1], AF_INET6, &rules, &both),
            Vec::<Op>::new()
        );
        let gone = kernel(&[spec(1, true)], &on, &[1], AF_INET6, &rules, &both);
        assert_eq!(gone.len(), 3);
        assert!(matches!(gone[0], Op::RouteDeleteTable { .. }));
        assert!(
            gone[1..]
                .iter()
                .all(|op| matches!(op, Op::RuleDel(r) if r.src.is_some()))
        );
        let swept = kernel(&[], &[], &[1], AF_INET6, &[], &both);
        assert_eq!(swept.len(), 2);
        assert_eq!(swept[0], Op::SpecialDelete(unreachable(5301, AF_INET6)));
    }

    const LISTING: &str = "-P PREROUTING ACCEPT\n-A _NDM_HOTSPOT_DNSREDIR -d 192.168.1.1/32 -i br0 -p udp -m mark --mark 0xffffaaa -m pkttype --pkt-type unicast -m udp --dport 53 -j REDIRECT --to-ports 41100\n-A _NDM_HOTSPOT_DNSREDIR -d 192.168.1.1/32 -i br0 -p tcp -m mark --mark 0xffffaaa -m pkttype --pkt-type unicast -m tcp --dport 53 -j REDIRECT --to-ports 41100\n-A _NDM_HOTSPOT_DNSREDIR -d 192.168.1.1/32 -i br0 -p udp -m mark --mark 0xffffaaa -m pkttype --pkt-type unicast -m udp --dport 1900 -j REDIRECT --to-ports 41100\n-A _NDM_HOTSPOT_DNSREDIR -d 10.1.30.1/32 -i br1 -p udp -m mark --mark 0xffffaab -m pkttype --pkt-type unicast -m udp --dport 53 -j REDIRECT --to-ports 41101\n";

    #[test]
    fn dns_of_a_steered_policy_goes_to_the_resolver_or_stops_in_the_tunnel() {
        let on = [steer(0x0fff_faaa, 1)];
        let one = Ipv4Addr::new(1, 1, 1, 1);
        assert_eq!(
            dns_rules(LISTING, &on, Some(one)),
            [
                "-d 192.168.1.1/32 -p udp -m mark --mark 0xffffaaa -m udp --dport 53 -j DNAT --to-destination 1.1.1.1",
                "-d 192.168.1.1/32 -p tcp -m mark --mark 0xffffaaa -m tcp --dport 53 -j DNAT --to-destination 1.1.1.1",
            ]
        );
        assert!(dns_rules(LISTING, &on, None)[0].ends_with("--to-destination 192.0.2.254"));
        assert_eq!(dns_rules(LISTING, &[], Some(one)), Vec::<String>::new());
        let resolver: Ipv6Addr = "2606:4700::1111".parse().expect("ip");
        let closed = dns6_rules(&on, &[spec(1, true)], Some(resolver));
        assert_eq!(
            closed[0],
            "-p udp -m mark --mark 0xffffaaa -m udp --dport 53 -j DNAT --to-destination 2001:db8::53"
        );
        let open = Spec {
            address6: Some("fd7a::2".parse().expect("ip")),
            ..spec(1, true)
        };
        assert!(
            dns6_rules(&on, &[open], Some(resolver))[1].ends_with("to-destination 2606:4700::1111")
        );
        assert!(dns6_rules(&on, &[open], None)[0].ends_with("to-destination 2001:db8::53"));
        let bare = [Steer { table6: 0, ..on[0] }];
        assert_eq!(dns6_rules(&bare, &[spec(1, true)], Some(resolver)).len(), 2);
    }

    fn wanted_of<'a>(chain: &'a str, rules: &'a [String]) -> Vec<(&'a str, &'a String)> {
        rules.iter().map(|r| (chain, r)).collect()
    }

    #[test]
    fn firewall_rules_come_back_and_stale_ones_go() {
        let rules = snat_rules(spec(1, true));
        assert_eq!(rules, ["-o opkgtun1 -j SNAT --to-source 192.0.2.1"]);
        assert_eq!(
            snat_rules(spec(42, true)),
            ["-o opkgtun42 -j SNAT --to-source 192.0.2.42"]
        );
        let six = snat6_rules(2, "fd7a:115c:a1e0::3".parse().expect("ip"));
        assert_eq!(
            six,
            [
                "-o opkgtun2 -p tcp -j SNAT --to-source [fd7a:115c:a1e0::3]:5056-9087",
                "-o opkgtun2 -p udp -j SNAT --to-source [fd7a:115c:a1e0::3]:5056-9087",
                "-o opkgtun2 -p ipv6-icmp -j SNAT --to-source fd7a:115c:a1e0::3",
            ]
        );

        let dns = dns_rules(
            LISTING,
            &[steer(0x0fff_faaa, 1)],
            Some(Ipv4Addr::new(1, 1, 1, 1)),
        );
        let mut wanted = wanted_of("POSTROUTING", &rules);
        wanted.extend(wanted_of("PREROUTING", &dns));
        let wiped = "-P PREROUTING ACCEPT\n-A PREROUTING -j _NDM_DNS_REDIRECT\n";
        let ops = firewall_ops(wiped, &[1], &[0x0fff_faaa], &wanted);
        assert_eq!(ops.len(), 3);
        assert_eq!(
            ops[0],
            "-I POSTROUTING 1 -o opkgtun1 -j SNAT --to-source 192.0.2.1"
        );
        assert!(ops[1].starts_with("-I PREROUTING 1 -d 192.168.1.1/32 -p udp "));
        let mut present = String::new();
        for (chain, rule) in wanted.iter().rev() {
            let _ = writeln!(present, "-A {chain} {rule}");
        }
        present.push_str(wiped);
        assert_eq!(
            firewall_ops(&present, &[1], &[0x0fff_faaa], &wanted),
            Vec::<String>::new()
        );
        let old = "-A PREROUTING -d 192.168.1.1/32 -p tcp -m mark --mark 0xffffaaa -m tcp --dport 53 -j DNAT --to-destination 9.9.9.9\n-A PREROUTING -d 192.168.1.1/32 -p tcp -m mark --mark 0xffffaaa -m tcp --dport 80 -j DNAT --to-destination 9.9.9.9\n-A PREROUTING -d 192.168.1.1/32 -p udp -m mark --mark 0xbbb -m udp --dport 53 -j DNAT --to-destination 9.9.9.9\n-A POSTROUTING -o opkgtun2 -p tcp -j SNAT --to-source 100.64.0.9:5056-9087\n-A POSTROUTING -o opkgtun2 -p ipv6-icmp -j SNAT --to-source fd7a::9\n-A POSTROUTING -o opkgtun0 -p tcp -j SNAT --to-source 100.64.0.9\n-A POSTROUTING -o eth3 -j SNAT --to-source 1.1.1.1\n-A POSTROUTING -o opkgtun2 -j SNAT --to-source 100.64.0.9\n";
        assert_eq!(
            firewall_ops(old, &[2], &[0x0fff_faaa], &[]),
            [
                "-D POSTROUTING -o opkgtun2 -p tcp -j SNAT --to-source 100.64.0.9:5056-9087",
                "-D POSTROUTING -o opkgtun2 -p ipv6-icmp -j SNAT --to-source fd7a::9",
                "-D POSTROUTING -o opkgtun2 -j SNAT --to-source 100.64.0.9",
                "-D PREROUTING -d 192.168.1.1/32 -p tcp -m mark --mark 0xffffaaa -m tcp --dport 53 -j DNAT --to-destination 9.9.9.9",
            ]
        );
        assert_eq!(firewall_ops(old, &[3], &[1], &[]), Vec::<String>::new());
    }

    #[test]
    fn older_snat_rules_are_replaced_in_one_restore() {
        use std::cell::RefCell;
        let old = [
            "-o opkgtun1 -p tcp -j SNAT --to-source 100.64.0.2:1024-5055",
            "-o opkgtun1 -p udp -j SNAT --to-source 100.64.0.2:1024-5055",
            "-o opkgtun1 -p icmp -j SNAT --to-source 100.64.0.2",
            "-o opkgtun1 -j SNAT --to-source 100.64.0.2",
        ];
        let ndm = [
            "-A POSTROUTING -j _NDM_MASQ",
            "-A _NDM_MASQ -s 192.168.1.0/24 ! -o br0 -j MASQUERADE",
        ];
        let mut lines = vec!["-P POSTROUTING ACCEPT".to_owned()];
        lines.extend(old.iter().map(|rule| format!("-A POSTROUTING {rule}")));
        lines.extend(ndm.iter().map(|&line| line.to_owned()));
        let start = lines.join("\n");
        let table = RefCell::new(lines);
        let writes = RefCell::new(Vec::new());
        let rules = snat_rules(spec(1, true));
        let wanted = wanted_of("POSTROUTING", &rules);
        let keep = |listing: &str| {
            keep_nat_with(
                listing,
                &[1],
                &[],
                &wanted,
                (|| None, false),
                |ops| {
                    writes.borrow_mut().push(ops.to_vec());
                    let mut table = table.borrow_mut();
                    for op in ops {
                        if let Some(rule) = op.strip_prefix("-D ") {
                            let line = format!("-A {rule}");
                            let at = table.iter().position(|l| *l == line).ok_or("no rule")?;
                            table.remove(at);
                        } else if let Some(rule) = op.strip_prefix("-I POSTROUTING 1 ") {
                            table.insert(1, format!("-A POSTROUTING {rule}"));
                        } else {
                            return Err(format!("unexpected {op}"));
                        }
                    }
                    Ok(())
                },
                || Ok(table.borrow().join("\n")),
            )
        };
        keep(&start).expect("migrated");
        let mut ops: Vec<String> = old
            .iter()
            .map(|rule| format!("-D POSTROUTING {rule}"))
            .collect();
        ops.push("-I POSTROUTING 1 -o opkgtun1 -j SNAT --to-source 192.0.2.1".to_owned());
        assert_eq!(*writes.borrow(), [ops]);
        let after = table.borrow().join("\n");
        assert_eq!(
            table.borrow()[1..],
            [
                "-A POSTROUTING -o opkgtun1 -j SNAT --to-source 192.0.2.1",
                ndm[0],
                ndm[1]
            ]
        );
        keep(&after).expect("kept");
        assert_eq!(writes.borrow().len(), 1);
    }

    #[test]
    fn snat_stays_ahead_of_what_would_shadow_it() {
        let rules = snat_rules(spec(1, true));
        let post = wanted_of("POSTROUTING", &rules);
        let line = |r: &(&str, &String)| format!("-A {} {}\n", r.0, r.1);
        let mut shadowed = "-A POSTROUTING -o opkgtun1 -j MASQUERADE\n".to_owned();
        for r in &post {
            shadowed.push_str(&line(r));
        }
        let ops = firewall_ops(&shadowed, &[1], &[], &post);
        assert_eq!(
            ops,
            [
                "-D POSTROUTING -o opkgtun1 -j SNAT --to-source 192.0.2.1",
                "-I POSTROUTING 1 -o opkgtun1 -j SNAT --to-source 192.0.2.1"
            ]
        );
        // `-D` would take the first copy, maybe the one in the right place.
        let mut doubled = String::new();
        for r in &post {
            doubled.push_str(&line(r));
        }
        doubled.push_str(&line(&post[0]));
        let ops = firewall_ops(&doubled, &[1], &[], &post);
        assert_eq!(ops.len(), 3);
        assert!(ops[0].starts_with("-D") && ops[1] == ops[0] && ops[2].starts_with("-I"));
        // Another instance's rule shadows nothing: two instances must not take turns moving up.
        let mut beside =
            "-A POSTROUTING -o opkgtun7 -p tcp -j SNAT --to-source 100.64.0.9:1-2\n".to_owned();
        for r in &post {
            beside.push_str(&line(r));
        }
        assert_eq!(
            firewall_ops(&beside, &[1], &[], &post),
            Vec::<String>::new()
        );
    }

    #[test]
    fn ipv6_port_bands_do_not_overlap_between_open_exits() {
        assert!((1..=MAX_N).all(|n| !snat_rules(spec(n, true))[0].contains(':')));
        assert_eq!(ports(1), (1024, 5055));
        assert_eq!(ports(16), (61504, 65535));
        assert_eq!(ports(17), ports(1));
        for a in 1..=16 {
            for b in (a + 1)..=16 {
                assert!(ports(a).1 < ports(b).0, "{a} {b}");
            }
        }
        let (_dir, mut m) = manager(&[], "band");
        for n in 1..=16 {
            m.mapping.push(Mapped {
                n,
                name: format!("Exit m{n}"),
                identity: format!("https://c {}", 100 + n),
                init: Init::Unknown,
            });
        }
        let mut config = String::new();
        for n in 1..=16 {
            let _ = writeln!(config, "interface OpkgTun{n}\n!");
        }
        let snap = snapshot(vec![peer(5, "exit-a.tail.net.", true)]);
        let peers: Vec<&Peer> = snap.peers.iter().collect();
        assert_eq!(m.assign(&snap, &peers, &config, &[], &[]), Some(Vec::new()));
        assert!(m.report.notes.iter().any(|n| n.contains("no free")));
        let freed = config.replacen("interface OpkgTun2\n!\n", "", 1);
        // Not while what a failed sweep left may still need it.
        m.clean = false;
        let kept = m.assign(&snap, &peers, &freed, &[], &[]).expect("recorded");
        assert_eq!(kept, Vec::new());
        m.clean = true;
        let got = m.assign(&snap, &peers, &freed, &[], &[]).expect("recorded");
        assert_eq!(got[0].n, 2);
    }

    #[test]
    fn only_a_peer_offering_it_gets_ipv6() {
        let (_dir, mut m) = manager(&["a", "b"], "six");
        let mut both = peer(1, "a.tail.net.", true);
        both.allowed_ips.push("::/0".parse().expect("net"));
        let mut snap = snapshot(vec![both, peer(2, "b.tail.net.", true)]);
        snap.addresses
            .push("fd7a:115c:a1e0::3/128".parse().expect("net"));
        let mut ndm = Ndm::default();
        let mut host = FakeHost::default();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, Instant::now()));
        let specs = m.specs();
        assert!(specs[0].address6.is_some());
        assert_eq!(specs[1].address6, None);
    }

    #[test]
    fn a_silent_peer_takes_the_link_down_until_it_answers() {
        let (_dir, mut m) = manager(&["exit-a"], "contact");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Ndm::default();
        let mut host = FakeHost::default();
        let now = Instant::now();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        ndm.config = "interface OpkgTun1\n    up\n!\n".to_owned();
        host.links.clear();
        let later = now + CONTACT_WINDOW;
        host.silent = Some(CONTACT_WINDOW);
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert_eq!(host.links, Vec::new());
        host.silent = None;
        m.follow_contact(&mut ndm, &mut host, later, false);
        assert_eq!(host.links, Vec::new());
        host.silent = Some(CONTACT_WINDOW);
        m.follow_contact(&mut ndm, &mut host, later, false);
        assert_eq!(host.links, [(101, false)]);
        assert!(!m.specs()[0].up);
        assert_eq!(m.applied, None);
        m.follow_contact(&mut ndm, &mut host, later, false);
        assert_eq!(host.links.len(), 1);
        assert!(m.reconcile(&mut ndm, &mut host, &snap, later));
        assert!(
            m.report.rows[0].text.contains("no contact, link down"),
            "{:?}",
            m.report.rows
        );
        host.silent = Some(Duration::from_secs(1));
        ndm.config = "interface OpkgTun1\n    security-level public\n!\n".to_owned();
        m.follow_contact(&mut ndm, &mut host, later, false);
        assert_eq!(host.links.len(), 1);
        assert!(!m.opened[0].lost && m.opened[0].off);
        m.opened[0].lost = true;
        m.opened[0].off = false;
        ndm.config = "interface OpkgTun1\n    up\n!\n".to_owned();
        m.follow_contact(&mut ndm, &mut host, later, false);
        assert_eq!(host.links[1], (101, true));
        assert!(m.specs()[0].up);
        m.opened[0].down = true;
        host.silent = Some(CONTACT_WINDOW);
        m.follow_contact(&mut ndm, &mut host, later, false);
        assert_eq!(host.links[2], (101, false));
        m.follow_contact(&mut ndm, &mut host, later, false);
        assert_eq!(host.links.len(), 3);
    }

    #[test]
    fn a_flapping_exit_is_held_down_longer_each_time() {
        let (_dir, mut m) = manager(&["exit-a"], "flap");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Reads(Ndm::default(), Vec::new(), "show ");
        let mut host = FakeHost::default();
        let start = Instant::now();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, start));
        ndm.0.config = "interface OpkgTun1\n    up\n!\n".to_owned();
        let s = Duration::from_secs;
        let mut now = start + CONTACT_WINDOW;
        // The peer goes silent, then answers at once: how long the link stayed down, and the ndm
        // reads.
        let round =
            |m: &mut Manager<'_>, ndm: &mut Reads, host: &mut FakeHost, now: &mut Instant| {
                ndm.1.clear();
                host.silent = Some(CONTACT_WINDOW);
                m.follow_contact(ndm, host, *now, false);
                assert!(m.opened[0].lost);
                let lost = *now;
                host.silent = Some(Duration::ZERO);
                loop {
                    m.follow_contact(ndm, host, *now, false);
                    if !m.opened[0].lost {
                        break;
                    }
                    assert!(m.opened[0].flap.held);
                    let due = m.contact_due(host, *now).expect("due");
                    assert!(due > *now);
                    *now = due;
                }
                let reads = ndm.1.len();
                let down = now.duration_since(lost);
                *now += s(60);
                (down, reads)
            };
        let downs: Vec<_> = (0..7)
            .map(|_| round(&mut m, &mut ndm, &mut host, &mut now))
            .collect();
        let secs: Vec<u64> = downs.iter().map(|(d, _)| d.as_secs()).collect();
        assert_eq!(secs, [0, 20, 40, 80, 160, 300, 300]);
        assert!(downs.iter().all(|(_, reads)| *reads == 2), "{downs:?}");
        host.silent = Some(CONTACT_WINDOW);
        m.follow_contact(&mut ndm, &mut host, now, false);
        host.silent = Some(Duration::ZERO);
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        assert!(
            m.report.rows[0]
                .text
                .contains("contact keeps dropping, link held 300 s from the last loss"),
            "{:?}",
            m.report.rows
        );
        now += s(300);
        m.follow_contact(&mut ndm, &mut host, now, false);
        assert!(!m.opened[0].lost);
        now += FLAP_FORGET;
        assert_eq!(
            round(&mut m, &mut ndm, &mut host, &mut now).0,
            Duration::ZERO
        );
    }

    #[test]
    fn a_rename_that_failed_is_retried_and_a_failed_pass_is_not_remembered() {
        let (_dir, mut m) = manager(&["exit-a"], "rename");
        let snap = snapshot(vec![peer(7, "exit-a.tail.net.", true)]);
        let mut ndm = Ndm::default();
        let mut host = FakeHost::default();
        let now = Instant::now();
        assert!(m.reconcile(&mut ndm, &mut host, &snap, now));
        ndm.config = "interface OpkgTun1\n    description \"tail: Exit exit-a 100.64.1.1\"\n    security-level public\n    ip mtu 1280\n    ip tcp adjust-mss pmtu\n    ip address 192.0.2.1 255.255.255.255\n    ip global 175\n    up\n!\n".to_owned();
        ndm.log.clear();
        let renamed = snapshot(vec![peer(7, "new.tail.net.", true)]);
        m.names = vec!["new".to_owned()];
        let describe = "interface OpkgTun1 description \"tail: Exit new 100.64.1.1\"".to_owned();
        ndm.fail = Some(describe.clone());
        assert!(!m.reconcile(&mut ndm, &mut host, &renamed, now));
        ndm.fail = None;
        assert!(m.reconcile(&mut ndm, &mut host, &renamed, now));
        assert_eq!(ndm.log, [describe]);
        ndm.log.clear();
        m.names = vec!["exit-a".to_owned()];
        host.refuse_link = true;
        assert!(!m.reconcile(&mut ndm, &mut host, &snapshot(Vec::new()), now));
        assert_eq!(m.applied, None);
    }

    #[test]
    fn a_rename_that_was_not_saved_is_made_again() {
        let (dir, mut m) = manager(&[], "unsaved-rename");
        exit_a(&mut m);
        let file = std::mem::replace(&mut m.path, dir.join("gone/state"));
        std::fs::write(dir.join("gone"), "").expect("write");
        assert!(m.rename(1, "b").is_err());
        assert_eq!(m.mapping[0].name, "a");
        m.path = file;
        assert!(m.rename(1, "b").is_ok());
        assert_eq!(m.mapping[0].name, "b");
    }

    #[test]
    fn a_stop_during_setup_forgets_what_ndm_never_made() {
        static STOP: AtomicBool = AtomicBool::new(false);
        let (_dir, mut m) = manager(&["a", "b", "c"], "stop-in-setup");
        m.stop = &STOP;
        let snap = snapshot(vec![
            peer(1, "a.tail.net.", true),
            peer(2, "b.tail.net.", true),
            peer(3, "c.tail.net.", true),
        ]);
        let mut inner = Ndm {
            config: "interface OpkgTun0\n    up\n!\n".to_owned(),
            ..Ndm::default()
        };
        let mut ndm = crate::Script(|cmd| {
            let out = inner.run(cmd)?;
            if let Some(n) = cmd.strip_prefix("interface OpkgTun")
                && !n.contains(' ')
            {
                let _ = write!(inner.config, "interface OpkgTun{n}\n!\n");
            }
            if cmd == "interface OpkgTun1 ip global auto" {
                STOP.store(true, Ordering::Release);
            }
            Ok(out)
        });
        let mut host = FakeHost::default();
        assert!(!m.reconcile(&mut ndm, &mut host, &snap, Instant::now()));
        let recorded = parse_mapping(&std::fs::read_to_string(&m.path).unwrap_or_default());
        assert_eq!(recorded.iter().map(|e| e.n).collect::<Vec<_>>(), [1, 2, 3]);
        m.forget_absent(&mut ndm);
        let kept = parse_mapping(&std::fs::read_to_string(&m.path).unwrap_or_default());
        assert_eq!(kept.iter().map(|e| e.n).collect::<Vec<_>>(), [1]);
        assert!(
            !inner
                .log
                .iter()
                .any(|c| c.contains("OpkgTun2") || c.contains("OpkgTun3"))
        );
    }

    #[test]
    fn sweep_asks_for_nothing_and_records_the_result() {
        let (_dir, mut m) = manager(&[], "sweep");
        let mut host = FakeHost::default();
        m.sweep(&mut host);
        assert_eq!(host.kept, [Vec::<Spec>::new()]);
        assert!(m.clean);
        host.refuse_keep = true;
        m.sweep(&mut host);
        assert!(!m.clean);
    }

    #[test]
    fn resolver_must_be_public_or_explicit() {
        for ip in [
            "10.0.0.1",
            "100.100.100.100",
            "127.0.0.1",
            "192.168.1.1",
            "192.0.2.1",
        ] {
            assert!(!public(ip.parse().expect("ip")), "{ip}");
        }
        assert!(public(Ipv4Addr::new(9, 9, 9, 9)));
        assert!(public(Ipv4Addr::new(100, 128, 0, 1)));
    }

    #[test]
    fn lan_exit_stays_out_of_its_own_exit() -> Result<(), Box<dyn std::error::Error>> {
        let br0 = IfName::new(b"br0").ok_or("name")?;
        let host: IpAddr = "192.168.1.5".parse()?;
        let on = [steer(0xa0, 1), steer(0xb0, 2)];
        let hosts = [(1, host, br0)];
        let rules = lan_rules(&on, &hosts, AF_INET, &[], &[]);
        assert_eq!(rules.len(), 3);
        assert!(
            rules[1..]
                .iter()
                .all(|r| (r.pref, r.action, r.fwmark, r.iif)
                    == (PREF_LAN_END, RuleAction::Unreachable, 0xa0, Some(br0)))
        );
        assert_eq!(rules[1].src, rules[0].src);
        assert_eq!(rules[2].src, Some(ermine_net::firewall::TAILNET_V4));
        assert_eq!((rules[0].pref, rules[0].fwmark), (PREF_LAN, 0xa0));
        assert_eq!(rules[0].iif, Some(br0));
        assert_eq!(rules[0].src, Some(IpNet::from(host)));
        assert!(!rules[0].no_default && rules[0].table == on[0].table4);
        const { assert!(PREF_LAN < PREF_LAN_END && PREF_LAN_END < PREF_POLICY) };
        assert_eq!(lan_rules(&on, &hosts, AF_INET6, &[], &[]).len(), 0);
        let bare = [Steer { table6: 0, ..on[0] }];
        let six = [(hosts[0].0, "fd00::5".parse().expect("ip"), hosts[0].2)];
        let plain = lan_rules(&bare, &six, AF_INET6, &[], &[]);
        assert_eq!((plain[0].pref, plain[0].table), (PREF_LAN, TABLE_MAIN));
        let looped = netlink::RouteEntry {
            source: None,
            prefix: default_route(AF_INET6),
            table: TABLE_MAIN,
            rtn: 1,
            oif: spec(1, true).ifindex,
            metric: 0,
        };
        let stopped = lan_rules(&bare, &six, AF_INET6, &[looped], &[spec(1, true)]);
        assert!(stopped[0].no_default && stopped[0].action == RuleAction::Lookup);
        assert!(
            stopped[1..]
                .iter()
                .all(|r| r.action == RuleAction::Unreachable)
        );
        assert_eq!(lan_ops(&rules, &[], &[0xa0]).len(), 3);
        assert_eq!(lan_ops(&rules, &rules, &[0xa0]).len(), 0);
        assert_eq!(lan_ops(&[], &rules, &[0xa0]).len(), 3);
        assert_eq!(lan_ops(&[], &rules, &[0xb0]).len(), 0);
        let theirs = Rule {
            iif: None,
            ..rules[0]
        };
        assert_eq!(lan_ops(&[], &[theirs], &[0xa0]).len(), 0);
        let theirs = Rule {
            action: RuleAction::Lookup,
            table: 100,
            ..rules[1]
        };
        assert_eq!(lan_ops(&[], &[theirs], &[0xa0]).len(), 0);
        // Cleanup waits for NAT, but an exit without SNAT loses its route at once.
        let route = |n| Op::RouteDeleteTable {
            prefix: default_route(AF_INET6),
            ifindex: 7,
            table: table(n),
        };
        assert!(!waits_for_nat(&route(1), &[spec(1, true)]));
        assert!(waits_for_nat(&route(2), &[spec(1, true)]));
        let steering = Rule {
            pref: PREF_EXIT,
            ..rules[0]
        };
        assert!(waits_for_nat(&Op::RuleDel(steering), &[spec(1, true)]));
        assert!(!waits_for_nat(&Op::RuleDel(rules[0]), &[]));
        assert!(waits_for_nat(&Op::RuleDel(rules[1]), &[]));
        assert!(!waits_for_nat(&Op::RuleAdd(rules[0]), &[spec(1, true)]));
        Ok(())
    }
}
