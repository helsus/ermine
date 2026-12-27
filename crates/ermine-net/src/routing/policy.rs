//! Table 52 policy routing and exit-node routes.
#[cfg(test)]
use crate::testing::{del_table, net as test_net, replace_route, replace_table};
use std::io;
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};

use ipnet::IpNet;

use std::os::fd::OwnedFd;

use super::{FWMARK, FWMASK, NETLINK_TIMEOUT};
use crate::netlink::{
    self, AF_INET, AF_INET6, IfName, Op, RouteEntry, RouteKind, Rule, RuleAction, Special,
};
use crate::{adopt, firewall};
use ermine_crypto::keys::{ExportableKey, NodePublicKey};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ermine_core::instance::owns_table;
use ermine_core::settings::STEER_BLOCKED;
pub(super) use ermine_core::settings::TABLE_MAIN;
use ermine_core::small::lock;

pub(super) fn table() -> u32 {
    ermine_core::instance::table()
}
fn at(base: u32) -> u32 {
    ermine_core::instance::pref(base)
}
fn base_of(pref: u32) -> u32 {
    pref.wrapping_sub(ermine_core::instance::pref(0))
}
fn underlay_at(base: u32) -> u32 {
    ermine_core::instance::underlay_pref(base)
}
fn underlay_base_of(pref: u32) -> u32 {
    pref.wrapping_add(PREF_UNDERLAY_LOCAL)
        .wrapping_sub(ermine_core::instance::underlay_pref(PREF_UNDERLAY_LOCAL))
}
const PREF_LAN_TO: u32 = 5255;
const PREF_LAN_BLOCK: u32 = 5256;
const PREF_LAN_ROUTES: u32 = 5257;
const PREF_LAN_OUT: u32 = 5258;
const PREF_LAN_PINNED: u32 = 5259;
const PREF_LAN_END: u32 = 5260;
// Ahead of tailscaled's rules, 5210 to 5270: marked traffic when main's default is our tunnel.
pub(super) const PREF_UNDERLAY_LOCAL: u32 = 5200;
pub(super) const PREF_UNDERLAY: u32 = 5205;
pub(super) const PREF_UNDERLAY_END: u32 = 5206;
pub(super) const PREF_MARK_MAIN: u32 = 5210;
pub(super) const PREF_MARK_DEFAULT: u32 = 5230;
pub(super) const PREF_MARK_UNREACHABLE: u32 = 5250;
pub(super) const PREF_TABLE: u32 = 5270;
pub(super) const TABLE_DEFAULT: u32 = 253;
const TABLE_LOCAL: u32 = 255;
/// The selected underlay's default route, copied when no table leads through it.
pub const TABLE_UNDERLAY: u32 = 5280;
pub(super) fn table_underlay() -> u32 {
    ermine_core::instance::underlay_table()
}

static EXIT_TUNNELS: Mutex<Vec<u32>> = Mutex::new(Vec::new());

// Key, addresses with when each last answered, last noted.
type ExitPath = (NodePublicKey, Vec<(IpAddr, Instant)>, Instant);
static EXIT_PATHS: Mutex<Vec<ExitPath>> = Mutex::new(Vec::new());
static ON_EXIT_HOSTS: OnceLock<fn()> = OnceLock::new();
static EXIT_READY: AtomicBool = AtomicBool::new(false);

pub fn note_exit_ready(ready: bool) {
    if EXIT_READY.swap(ready, Ordering::AcqRel) != ready {
        super::kick();
    }
}
pub(super) fn exit_ready() -> bool {
    EXIT_READY.load(Ordering::Acquire)
}
// Covers a while on DERP, but ends before DHCP gives the address to another host.
const EXIT_PATH_KEPT: Duration = Duration::from_secs(120);

pub fn note_exit_path(
    key: NodePublicKey,
    addresses: impl IntoIterator<Item = (IpAddr, Instant), IntoIter: Clone>,
) {
    let addresses = addresses.into_iter();
    let mut list = lock(&EXIT_PATHS);
    let known = list.iter().position(|e| e.0 == key);
    let old = known.map(|i| list.remove(i).1);
    let changed = old
        .as_ref()
        .is_none_or(|old| !answering(old.iter().copied()).eq(answering(addresses.clone())));
    // The old list is filled again: this runs each tick.
    let mut kept = old.unwrap_or_default();
    kept.clear();
    kept.extend(addresses);
    list.push((key, kept, Instant::now()));
    drop(list);
    if changed {
        super::kick();
        if let Some(notify) = ON_EXIT_HOSTS.get() {
            notify();
        }
    }
}
pub fn retain_exit_paths(keep: impl Fn(&NodePublicKey) -> bool) {
    lock(&EXIT_PATHS).retain(|e| keep(&e.0) && e.2.elapsed() < EXIT_PATH_KEPT);
}
/// When the first address expires that still answered at `since`.
pub(super) fn next_path_expiry(since: Instant) -> Option<Instant> {
    lock(&EXIT_PATHS)
        .iter()
        .flat_map(|(_, addresses, _)| addresses.iter().map(|(_, at)| *at + EXIT_PATH_KEPT))
        .filter(|at| *at > since)
        .min()
}
// Each by when it answered, or a copy would outlive the peer's own view of it.
fn answering(addresses: impl Iterator<Item = (IpAddr, Instant)>) -> impl Iterator<Item = IpAddr> {
    addresses
        .filter(|(_, answered)| answered.elapsed() < EXIT_PATH_KEPT)
        .map(|(ip, _)| ip)
}
/// `changed` runs under the engine lock when an exit's addresses change later: it may only wake a
/// thread.
pub fn exit_hosts_of(key: &NodePublicKey, tunnels: &[u32], changed: fn()) -> Vec<(IpAddr, IfName)> {
    let _ = ON_EXIT_HOSTS.set(changed);
    let found = (lock(&EXIT_PATHS).iter())
        .find(|e| e.0 == *key)
        .map(|e| answering(e.1.iter().copied()).collect::<Vec<_>>());
    let Some(addresses) = found else {
        return Vec::new();
    };
    let Ok(links) = netlink::addresses() else {
        return Vec::new();
    };
    named_hosts(exit_lan_hosts(&addresses, &links, tunnels)).unwrap_or_default()
}
fn named_hosts(hosts: Vec<(IpAddr, u32)>) -> io::Result<Vec<(IpAddr, IfName)>> {
    hosts
        .into_iter()
        .filter_map(|(ip, index)| {
            netlink::interface_name(index)
                .map(|name| name.map(|name| (ip, name)))
                .transpose()
        })
        .collect()
}
// The exit peer's addresses on our own links that answered a ping, even if the selected path
// doesn't use one. The pong rules out a host elsewhere with the same private address.
fn exit_lan_hosts(
    addresses: &[IpAddr],
    links: &[(u32, IpNet)],
    tunnels: &[u32],
) -> Vec<(IpAddr, u32)> {
    let on_link = |ip: &IpAddr| {
        links
            .iter()
            .find(|(index, net)| !tunnels.contains(index) && net.contains(ip) && net.addr() != *ip)
    };
    addresses
        .iter()
        .filter_map(|ip| on_link(ip).map(|(index, _)| (*ip, *index)))
        .collect()
}
// The same behind a router on a LAN: main routes to the exit, not by a default, over a link that is
// no uplink.
fn exit_routed_hosts(
    addresses: &[IpAddr],
    routes: &[RouteEntry],
    tunnels: &[u32],
) -> Vec<(IpAddr, u32)> {
    let main = || routes.iter().filter(|r| r.table == TABLE_MAIN);
    let uplink = |oif: u32| main().any(|r| r.is_default() && r.oif == oif);
    let link = |ip: &IpAddr| {
        main()
            .filter(|r| r.prefix.contains(ip))
            .max_by_key(|r| (r.prefix.prefix_len(), std::cmp::Reverse(r.metric)))
            .filter(|r| r.is_unicast() && r.prefix.prefix_len() != 0 && r.oif != 0)
            .map(|r| r.oif)
            .filter(|oif| !tunnels.contains(oif) && !uplink(*oif))
    };
    addresses
        .iter()
        .filter_map(|ip| link(ip).map(|oif| (*ip, oif)))
        .collect()
}
fn exit_route(r: &RouteEntry) -> bool {
    r.table == TABLE_MAIN
        && r.prefix.prefix_len() != 0
        && lock(&EXIT_PATHS)
            .iter()
            .flat_map(|(_, addresses, _)| addresses)
            .any(|(ip, _)| r.prefix.contains(ip))
}
// Our exit is a peer on our LAN and we are its gateway: its traffic takes our underlay, or it would
// loop. A tailnet source stops here.
fn exit_lan_rules(family: u8, hosts: &[(IpAddr, IfName)], pin: Underlay) -> Vec<Rule> {
    let mut out = Vec::new();
    let tailnet = if family == AF_INET {
        firewall::TAILNET_V4
    } else {
        firewall::TAILNET_V6
    };
    let lookup = Rule {
        pref: at(PREF_LAN_OUT),
        table: TABLE_MAIN,
        ..base_rules(family)[3]
    };
    for &(ip, iif) in hosts
        .iter()
        .filter(|(ip, _)| ip.is_ipv4() == (family == AF_INET))
    {
        let host = IpNet::from(ip);
        out.push(Rule {
            pref: at(PREF_LAN_TO),
            dst: Some(host),
            no_default: true,
            ..lookup
        });
        let block = Rule {
            pref: at(PREF_LAN_BLOCK),
            table: 0,
            action: RuleAction::Unreachable,
            src: Some(tailnet),
            iif: Some(iif),
            ..lookup
        };
        adopt(&mut out, [block]);
        let from = Rule {
            src: Some(host),
            iif: Some(iif),
            ..lookup
        };
        let end = Rule {
            pref: at(PREF_LAN_END),
            table: 0,
            action: RuleAction::Unreachable,
            ..from
        };
        out.push(Rule {
            pref: at(PREF_LAN_ROUTES),
            table: table(),
            no_default: true,
            ..from
        });
        // Without a WAN default, the traffic must not go to table 52, back into the exit.
        out.push(if pin == Underlay::Main {
            from
        } else {
            Rule {
                no_default: true,
                ..from
            }
        });
        if let Underlay::Table(table) = pin {
            out.push(Rule {
                pref: at(PREF_LAN_PINNED),
                table,
                ..from
            });
        }
        out.push(end);
    }
    out
}

fn guard_bypasses(rules: &[Rule], siblings: &[u8]) -> Vec<Rule> {
    let stopped = |r: &Rule, pref| {
        rules.iter().any(|end| {
            end.pref == pref
                && end.action == RuleAction::Unreachable
                && end.table == 0
                && end.dst.is_none()
                && end.family == r.family
                && end.src == r.src
                && end.iif == r.iif
                && end.fwmark == r.fwmark
                && end.mask == r.mask
        })
    };
    rules
        .iter()
        .filter(|r| {
            r.action == RuleAction::Lookup
                && r.dst.is_none()
                && r.iif.is_some()
                && r.src.is_some_and(|n| n.prefix_len() == n.max_prefix_len())
        })
        .filter(|r| {
            let sibling = r.fwmark == 0
                && r.mask == 0
                && r.no_default
                && siblings.iter().any(|&slot| {
                    r.pref == ermine_core::instance::pref_of(slot, PREF_LAN_ROUTES)
                        && r.table == ermine_core::instance::table_of(slot)
                        && stopped(r, ermine_core::instance::pref_of(slot, PREF_LAN_END))
                });
            let exit = crate::manager::get().is_some_and(|m| {
                let (lan, end) = m.exit_lan;
                r.pref == lan && r.mask == u32::MAX && stopped(r, end)
            });
            sibling || exit
        })
        .copied()
        .collect()
}

pub(super) fn startup_bypasses() -> Vec<(IpNet, String, u32, u32)> {
    let siblings: Vec<_> = ermine_core::instance::others()
        .iter()
        .map(|(slot, _)| *slot)
        .collect();
    let rules = [AF_INET, AF_INET6]
        .into_iter()
        .flat_map(|family| guard_bypasses(&netlink::rules(family).unwrap_or_default(), &siblings))
        .collect();
    named_bypasses(rules)
}

fn named_bypasses(rules: Vec<Rule>) -> Vec<(IpNet, String, u32, u32)> {
    rules
        .into_iter()
        .filter_map(|r| {
            let name = r.iif?;
            Some((
                r.src?,
                std::str::from_utf8(name.bytes()).ok()?.to_owned(),
                r.fwmark,
                r.mask,
            ))
        })
        .collect()
}

pub fn add_exit_tunnel(ifindex: u32) {
    let mut list = lock(&EXIT_TUNNELS);
    if adopt(&mut list, [ifindex]) {
        drop(list);
        super::kick();
    }
}

pub(super) fn base_rules(family: u8) -> [Rule; 4] {
    let marked = Rule {
        pref: at(PREF_MARK_MAIN),
        fwmark: FWMARK,
        mask: FWMASK,
        table: TABLE_MAIN,
        action: RuleAction::Lookup,
        family,
        dst: None,
        no_default: false,
        src: None,
        iif: None,
    };
    [
        marked,
        Rule {
            pref: at(PREF_MARK_DEFAULT),
            table: TABLE_DEFAULT,
            ..marked
        },
        Rule {
            pref: at(PREF_MARK_UNREACHABLE),
            action: RuleAction::Unreachable,
            table: 0,
            ..marked
        },
        Rule {
            pref: at(PREF_TABLE),
            fwmark: 0,
            mask: 0,
            table: table(),
            ..marked
        },
    ]
}

fn publish_sources(view: &View, tunnels: &[u32], wans: &[u32]) {
    let Ok(addresses) = view.addresses() else {
        return;
    };
    // Both families, even without policy routing: its default makes a link a WAN too.
    let Ok(v4) = view.routes(AF_INET) else {
        return;
    };
    let mut routes = v4.to_vec();
    routes.extend_from_slice(view.routes(AF_INET6).unwrap_or_default());
    let lan = super::held(&super::LAN_IFACES).map(|mut names| {
        names.extend(super::held(&super::LAN_SEGMENTS).unwrap_or_default());
        links(&names)
    });
    super::remote::offer(super::classify::classify(
        &routes,
        addresses,
        tunnels,
        lan.as_deref(),
        wans,
        table(),
    ));
}

#[derive(Default)]
pub(super) struct View {
    addresses: std::cell::OnceCell<Vec<(u32, IpNet)>>,
    routes: [std::cell::OnceCell<Vec<RouteEntry>>; 2],
    #[cfg(test)]
    dumps: std::cell::Cell<[u32; 3]>,
}

impl View {
    pub(super) fn addresses(&self) -> io::Result<&[(u32, IpNet)]> {
        if self.addresses.get().is_none() {
            let dump = netlink::addresses()?;
            #[cfg(test)]
            self.count(0);
            let _ = self.addresses.set(dump);
        }
        Ok(self.addresses.get().map_or(&[][..], Vec::as_slice))
    }

    pub(super) fn routes(&self, family: u8) -> io::Result<&[RouteEntry]> {
        let cell = &self.routes[usize::from(family == AF_INET6)];
        if cell.get().is_none() {
            let dump = netlink::routes(family)?;
            #[cfg(test)]
            self.count(1 + usize::from(family == AF_INET6));
            let _ = cell.set(dump);
        }
        Ok(cell.get().map_or(&[][..], Vec::as_slice))
    }

    #[cfg(test)]
    fn count(&self, i: usize) {
        let mut n = self.dumps.get();
        n[i] += 1;
        self.dumps.set(n);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Underlay {
    #[default]
    Main,
    Table(u32),
    Blocked,
}

impl Underlay {
    const fn pin(self) -> u32 {
        match self {
            Self::Main => 0,
            Self::Table(table) => table,
            Self::Blocked => u32::MAX,
        }
    }
}

fn best_default(routes: &[RouteEntry], table: u32) -> Option<&RouteEntry> {
    routes
        .iter()
        .filter(|r| r.table == table && r.is_default())
        .min_by_key(|r| r.metric)
}

/// Whether the best default of `table`, and any covering route, leaves through `oif` alone. A
/// multipath route is listed once per hop.
fn leads(routes: &[RouteEntry], table: u32, oif: u32) -> bool {
    best_default(routes, table).is_some_and(|best| {
        (routes.iter())
            .filter(|r| r.table == table)
            .filter(|r| r.is_covering() || r.is_default() && r.metric == best.metric)
            .all(|r| r.oif == oif)
    })
}

pub(super) fn underlay(routes: &[RouteEntry], tunnels: &[u32]) -> Underlay {
    let best = best_default(routes, TABLE_MAIN);
    if best.is_none_or(|r| !tunnels.contains(&r.oif)) {
        return Underlay::Main;
    }
    // One lookup cannot skip a table's best route, so a worse default in main, or in a
    // table the tunnel leads, is no use.
    routes
        .iter()
        .filter(|r| ![TABLE_MAIN, TABLE_DEFAULT].contains(&r.table) && !owns_table(r.table))
        .filter(|r| r.is_default())
        .filter(|r| {
            best_default(routes, r.table)
                .is_some_and(|b| b.metric == r.metric && !tunnels.contains(&b.oif))
        })
        .min_by_key(|r| (r.metric, r.table))
        .map_or(Underlay::Blocked, |r| Underlay::Table(r.table))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Steered {
    Via(Underlay),
    Copy,
    None,
}

pub(super) fn steered(routes: &[RouteEntry], oif: u32) -> Steered {
    if leads(routes, TABLE_MAIN, oif) {
        return Steered::Via(Underlay::Main);
    }
    let ours = |t: u32| [TABLE_MAIN, TABLE_DEFAULT, TABLE_LOCAL].contains(&t) || owns_table(t);
    let mut best = None;
    for r in routes
        .iter()
        .filter(|r| r.is_default() && r.oif == oif && !ours(r.table))
    {
        if best.is_none_or(|table| r.table < table) && leads(routes, r.table, oif) {
            best = Some(r.table);
        }
    }
    if let Some(table) = best {
        return Steered::Via(Underlay::Table(table));
    }
    if routes
        .iter()
        .filter(|r| r.is_default())
        .any(|r| r.oif == oif && !owns_table(r.table))
    {
        Steered::Copy
    } else {
        Steered::None
    }
}

// Slot 0's rules match every slot's mark. If main's default serves a later slot's selection, that
// slot looks up main itself, ahead of them, and stops there.
pub(super) fn own_way(slot: u8, via: Underlay) -> Underlay {
    match via {
        Underlay::Main if slot != 0 => Underlay::Table(TABLE_MAIN),
        via => via,
    }
}

pub(super) fn copy_source(
    defaults: &[(RouteEntry, Option<IpAddr>)],
    oif: u32,
) -> Option<(u32, Option<IpAddr>)> {
    defaults
        .iter()
        .filter(|(r, _)| r.oif == oif && !owns_table(r.table))
        .min_by_key(|(r, _)| (r.metric, r.table))
        .map(|(_, gateway)| (oif, *gateway))
}

pub(super) fn copy_ops(
    defaults: &[(RouteEntry, Option<IpAddr>)],
    family: u8,
    want: Option<(u32, Option<IpAddr>)>,
) -> Vec<Op> {
    let prefix = default_route(family);
    let have: Vec<(u32, Option<IpAddr>)> = defaults
        .iter()
        .filter(|(r, _)| r.table == table_underlay())
        .map(|(r, gateway)| (r.oif, *gateway))
        .collect();
    let mut ops: Vec<Op> = have
        .iter()
        .filter(|h| Some(**h) != want)
        .map(|&(ifindex, _)| Op::RouteDeleteTable {
            prefix,
            ifindex,
            table: table_underlay(),
        })
        .collect();
    if let Some((ifindex, gateway)) = want
        && !have.contains(&(ifindex, gateway))
    {
        ops.push(Op::RouteReplaceVia {
            prefix,
            ifindex,
            gateway,
            table: table_underlay(),
        });
    }
    ops
}

// `chosen`: an option or the selector decides. Otherwise main's covering routes still count:
// they may be the only way out.
pub(super) fn underlay_rules(family: u8, underlay: Underlay, chosen: bool) -> Vec<Rule> {
    let out = Rule {
        pref: underlay_at(PREF_UNDERLAY),
        fwmark: ermine_core::instance::mark(),
        mask: ermine_core::instance::mark_mask(),
        ..base_rules(family)[0]
    };
    let local = Rule {
        pref: underlay_at(PREF_UNDERLAY_LOCAL),
        action: if chosen {
            RuleAction::LookupSpecific
        } else {
            RuleAction::Lookup
        },
        no_default: !chosen,
        ..out
    };
    match underlay {
        Underlay::Main => Vec::new(),
        // Should the table lose its default, main's is the tunnel: stop here, not there.
        Underlay::Table(table) => vec![
            local,
            Rule { table, ..out },
            Rule {
                pref: underlay_at(PREF_UNDERLAY_END),
                table: 0,
                action: RuleAction::Unreachable,
                ..out
            },
        ],
        Underlay::Blocked => vec![
            local,
            Rule {
                table: 0,
                action: RuleAction::Unreachable,
                ..out
            },
        ],
    }
}

// Slot N > 0: what leaves from its own tailnet address takes its table, ahead of every
// instance's catch-all lookup, or replies would leave through another instance's tunnel.
pub(super) fn from_rules(view: &View, family: u8, ifindex: u32) -> io::Result<Vec<Rule>> {
    if ermine_core::instance::slot() == 0 {
        return Ok(Vec::new());
    }
    Ok(own_rules(family, view.addresses()?, ifindex))
}
pub(super) fn tunnel_own(ifindex: u32) -> io::Result<Vec<IpNet>> {
    Ok(own_of(&netlink::addresses()?, ifindex))
}
fn own_of(addresses: &[(u32, IpNet)], ifindex: u32) -> Vec<IpNet> {
    ermine_core::small::sorted_dedup(
        addresses
            .iter()
            .filter(|(index, net)| {
                *index == ifindex
                    && firewall::tailnet_ip(&net.addr())
                    && !netlink::is_service(net.addr())
            })
            .map(|(_, net)| IpNet::from(net.addr()))
            .collect(),
    )
}
fn own_rules(family: u8, addresses: &[(u32, IpNet)], ifindex: u32) -> Vec<Rule> {
    addresses
        .iter()
        .filter(|(index, net)| {
            *index == ifindex && same_family(net, family) && firewall::tailnet_ip(&net.addr())
        })
        .map(|(_, net)| Rule {
            pref: ermine_core::instance::PREF_FROM,
            src: Some(IpNet::from(net.addr())),
            ..base_rules(family)[3]
        })
        .collect()
}

fn stale_from_ops(have: &[Rule], want: &[Rule]) -> Vec<Op> {
    have.iter()
        .filter(|r| {
            r.pref == ermine_core::instance::PREF_FROM
                && r.table == table()
                && r.action == RuleAction::Lookup
                && r.fwmark == 0
                && r.dst.is_none()
                && r.iif.is_none()
                && r.src.is_some_and(|n| n.prefix_len() == n.max_prefix_len())
                && !want.contains(r)
        })
        .map(|r| Op::RuleDel(*r))
        .collect()
}

// Copies peer addresses from main to our table, ahead of other slots' catch-all lookups. Not
// subnets: they could beat a LAN route, and ndm's whole tailnet range a WAN's.
pub(super) fn mirror_ops(routes: &[RouteEntry], ifindex: u32, on: bool) -> (Vec<Op>, Vec<IpNet>) {
    if !on {
        return (Vec::new(), Vec::new());
    }
    let ours = |r: &&RouteEntry, table: u32| {
        r.table == table
            && r.is_unicast()
            && r.oif == ifindex
            && r.prefix.prefix_len() > 0
            && firewall::tailnet_net(&r.prefix)
    };
    let listed = |table: u32| {
        let mut out: Vec<IpNet> = routes
            .iter()
            .filter(|r| ours(r, table))
            .map(|r| r.prefix)
            .collect();
        ermine_core::small::sort(&mut out);
        out
    };
    let (mut want, have) = (listed(TABLE_MAIN), listed(table()));
    want.retain(|n| n.prefix_len() == n.max_prefix_len());
    let copy = |prefix, add: bool| {
        if add {
            Op::RouteReplaceTable {
                prefix,
                ifindex,
                table: table(),
            }
        } else {
            Op::RouteDeleteTable {
                prefix,
                ifindex,
                table: table(),
            }
        }
    };
    let mut ops: Vec<Op> = want
        .iter()
        .filter(|p| have.binary_search(p).is_err())
        .map(|&p| copy(p, true))
        .collect();
    ops.extend(
        have.iter()
            .filter(|p| want.binary_search(p).is_err())
            .map(|&p| copy(p, false)),
    );
    (ops, want)
}

// ndm's address on the tunnel covers the tailnet range, but a WAN behind carrier-grade NAT has hosts
// there too. A peer may route the whole range.
fn range_op(routes: &[RouteEntry], peers: &[IpNet], ifindex: u32) -> Option<Op> {
    let found = !peers.contains(&firewall::TAILNET_V4)
        && routes.iter().any(|r| {
            r.table == TABLE_MAIN
                && r.oif == ifindex
                && r.prefix == firewall::TAILNET_V4
                && r.is_unicast()
        });
    found.then_some(Op::RouteDeleteTable {
        prefix: firewall::TAILNET_V4,
        ifindex,
        table: TABLE_MAIN,
    })
}

// Route changes the routing thread acts on, besides defaults: our table's, and with routes in
// main the peer routes `mirror_ops` copies.
pub(super) fn wakes(r: &RouteEntry) -> bool {
    r.table == table()
        || exit_route(r)
        || (r.table == TABLE_MAIN
            && ermine_core::settings::routes_in_main()
            && firewall::tailnet_net(&r.prefix))
}
pub(super) fn unscanned_families(wanted: &[IpNet], scanned: &[u8]) -> Vec<u8> {
    [(AF_INET, false), (AF_INET6, true)]
        .into_iter()
        .filter(|(family, v6)| {
            !scanned.contains(family) && wanted.iter().any(|p| p.addr().is_ipv6() == *v6)
        })
        .map(|(family, _)| family)
        .collect()
}

fn ipv6_off(ifindex: u32) -> bool {
    netlink::interface_name(ifindex).is_ok_and(|name| {
        name.is_some_and(|name| {
            std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{name:?}/disable_ipv6"))
                .is_ok_and(|off| off.trim() == "1")
        })
    })
}

fn less_lan(peers: &[IpNet], lan: &[IpNet]) -> Vec<IpNet> {
    let free = peers.iter().filter(|p| !lan.contains(p));
    free.copied().collect()
}

pub(super) fn lost_peer_routes(
    wanted: &[IpNet],
    present: &[(u32, IpNet)],
    ifindex: u32,
) -> Vec<Op> {
    let mut present = present.to_vec();
    ermine_core::small::sort(&mut present);
    wanted
        .iter()
        .filter(|p| (present.binary_search(&(netlink::tunnel_table(**p), **p))).is_err())
        .map(|&prefix| Op::RouteReplace { prefix, ifindex })
        .collect()
}

pub(super) fn stale_underlay_ops(have: &[Rule], want: &[Rule]) -> Vec<Op> {
    have.iter()
        .filter(|r| {
            matches!(
                underlay_base_of(r.pref),
                PREF_UNDERLAY_LOCAL | PREF_UNDERLAY | PREF_UNDERLAY_END
            )
        })
        .filter(|r| {
            r.fwmark == ermine_core::instance::mark()
                && r.mask == ermine_core::instance::mark_mask()
                && !want.contains(r)
        })
        // Scoped by source or link, it is an admin's.
        .filter(|r| r.src.is_none() && r.dst.is_none() && r.iif.is_none())
        .map(|r| Op::RuleDel(*r))
        .collect()
}

pub(super) fn default_route(family: u8) -> IpNet {
    if family == AF_INET {
        IpNet::V4(ipnet::Ipv4Net::default())
    } else {
        IpNet::V6(ipnet::Ipv6Net::default())
    }
}

pub(super) fn same_family(net: &IpNet, family: u8) -> bool {
    net.addr().is_ipv4() == (family == AF_INET)
}

// Ops that leave exactly one copy of each wanted rule. The deletes go first, so old kernels without
// EEXIST on duplicate rules also keep one copy.
pub(super) fn rule_ops(have: &[Rule], want: &[Rule]) -> Vec<Op> {
    let mut ops = Vec::new();
    for rule in want {
        let copies = have.iter().filter(|r| *r == rule).count();
        if copies != 1 {
            ops.extend(std::iter::repeat_n(Op::RuleDel(*rule), copies));
            ops.push(Op::RuleAdd(*rule));
        }
    }
    ops
}

#[cold]
fn exit_hosts(view: &View, tunnels: &[u32]) -> io::Result<Vec<(IpAddr, IfName)>> {
    let paths = lock(&EXIT_PATHS).clone();
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let links = view.addresses()?;
    let mut hosts = Vec::new();
    for (_, addresses, _) in &paths {
        let mut addresses: Vec<_> = answering(addresses.iter().copied()).collect();
        let near = exit_lan_hosts(&addresses, links, tunnels);
        addresses.retain(|ip| !near.iter().any(|(host, _)| host == ip));
        hosts.extend(near);
        for family in [AF_INET, AF_INET6] {
            let ips: Vec<IpAddr> = addresses
                .iter()
                .filter(|ip| ip.is_ipv6() == (family == AF_INET6))
                .copied()
                .collect();
            if !ips.is_empty()
                && let Ok(routes) = view.routes(family)
            {
                hosts.extend(exit_routed_hosts(&ips, routes, tunnels));
            }
        }
    }
    named_hosts(hosts)
}

// An accepted route over the exit's address: only replies from the underlay may take it from
// that route, or new connections to the remote host would reach the exit on our LAN.
fn scope_lan_replies(rules: Vec<Rule>, routes: &[RouteEntry], wans: &[IfName]) -> Vec<Rule> {
    let remote = |host: &IpNet| {
        routes.iter().any(|r| {
            r.table == table()
                && r.is_unicast()
                && r.prefix.prefix_len() != 0
                && r.prefix.contains(&host.addr())
        })
    };
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        if rule.pref == at(PREF_LAN_TO) && rule.dst.as_ref().is_some_and(remote) {
            out.extend(wans.iter().map(|&wan| Rule {
                iif: Some(wan),
                ..rule
            }));
        } else {
            out.push(rule);
        }
    }
    out
}

// Links with a default route, now or since we started: a link that lost it can still carry
// replies by a more specific one.
fn underlay_links(
    routes: &[RouteEntry],
    tunnels: &[u32],
    seen: &mut Vec<u32>,
) -> io::Result<Vec<IfName>> {
    seen.extend(
        routes
            .iter()
            .filter(|r| r.table != table() && r.is_default())
            .map(|r| r.oif)
            .filter(|oif| !tunnels.contains(oif)),
    );
    seen.sort_unstable();
    seen.dedup();
    seen.retain(|index| !tunnels.contains(index));
    let (mut links, mut gone) = (Vec::new(), Vec::new());
    for &index in seen.iter() {
        match netlink::interface_name(index)? {
            Some(name) => links.push(name),
            None => gone.push(index),
        }
    }
    // A link that is gone never returns under its index.
    seen.retain(|index| !gone.contains(index));
    Ok(links)
}

// Kernel 4.9 sees a new rule differing only in suppress_prefixlength as a duplicate, so
// the add would do nothing and the delete would leave no rule: that delete goes first.
fn replacements_first(ops: &[Op]) -> Vec<Op> {
    let replaced = |op: &Op| {
        matches!(op, Op::RuleDel(old) if ops.iter().any(|new| matches!(new,
            Op::RuleAdd(new)
                if Rule { no_default: old.no_default, action: old.action, ..*new } == *old)))
    };
    let (mut first, rest): (Vec<Op>, Vec<Op>) = ops.iter().copied().partition(replaced);
    first.extend(rest);
    first
}

fn stale_lan_ops(have: &[Rule], want: &[Rule]) -> Vec<Op> {
    have.iter()
        .filter(|r| (PREF_LAN_TO..=PREF_LAN_END).contains(&base_of(r.pref)))
        // Only our shapes: an admin's rule may have the same number.
        .filter(|r| {
            let host = |n: &IpNet| n.prefix_len() == n.max_prefix_len();
            let source =
                |n: &IpNet| host(n) || *n == firewall::TAILNET_V4 || *n == firewall::TAILNET_V6;
            let lookup = r.action == RuleAction::Lookup;
            let from = r.iif.is_some() && r.src.as_ref().is_some_and(source);
            r.fwmark == 0
                && r.mask == 0
                && match base_of(r.pref) {
                    PREF_LAN_TO => {
                        lookup
                            && r.table == TABLE_MAIN
                            && r.no_default
                            && r.dst.as_ref().is_some_and(host)
                    }
                    PREF_LAN_BLOCK | PREF_LAN_END => from && r.action == RuleAction::Unreachable,
                    PREF_LAN_ROUTES => from && lookup && r.table == table() && r.no_default,
                    PREF_LAN_OUT => from && lookup && r.table == TABLE_MAIN,
                    _ => from && lookup,
                }
        })
        .filter(|r| !want.contains(r))
        .map(|r| Op::RuleDel(*r))
        .collect()
}

// Exit routes of one family in table 52: throws for allowed LANs, and whether the tunnel default is
// missing. An unreachable default stays under it: the kernel drops the tunnel's with the link.
pub(super) fn exit_route_ops(
    table52: &[RouteEntry],
    ifindex: u32,
    family: u8,
    lan: &[IpNet],
) -> (Vec<Op>, bool) {
    let mut ops = Vec::new();
    let special = |prefix, kind| Special {
        prefix,
        table: table(),
        kind,
    };
    for &net in lan.iter().filter(|n| same_family(n, family)) {
        if !table52
            .iter()
            .any(|r| r.is(RouteKind::Throw) && r.prefix == net)
        {
            ops.push(Op::SpecialAdd(special(net, RouteKind::Throw)));
        }
    }
    for r in table52.iter().filter(|r| r.is(RouteKind::Throw)) {
        if !lan.contains(&r.prefix) {
            ops.push(Op::SpecialDelete(special(r.prefix, RouteKind::Throw)));
        }
    }
    let default = default_route(family);
    let tunnel = table52
        .iter()
        .any(|r| r.is_unicast() && r.prefix == default && r.oif == ifindex);
    if tunnel
        && !table52
            .iter()
            .any(|r| r.is(RouteKind::Unreachable) && r.prefix == default)
    {
        ops.push(Op::SpecialAdd(special(default, RouteKind::Unreachable)));
    }
    (ops, !tunnel)
}

#[derive(Debug)]
pub(super) struct Routing {
    pub(super) ifindex: u32,
    pub(super) families: Vec<u8>,
    pub(super) exit: bool,
    pub(super) allow_lan: bool,
    pub(super) segments: Vec<String>,
    pub(super) segment_links: Vec<u32>,
    pub(super) lan: Vec<IpNet>,
    pub(super) default: [TunnelDefault; 2],
    pub(super) underlay: [Underlay; 2],
    pub(super) underlay_rules: Vec<Rule>,
    pub(super) lan_rules: Vec<Rule>,
    pub(super) wans: Vec<u32>,
    pub(super) from: Vec<Rule>,
    pub(super) mirrored: Vec<IpNet>,
    pub(super) copied: [Option<u32>; 2],
    // Lost peer routes are being added back. Logged once.
    pub(super) peers_lost: bool,
    // The last dump had the unreachable default. Replacing an IPv6 one with itself is an event,
    // which would start the next pass.
    pub(super) blocks: [bool; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TunnelDefault {
    Waiting,
    Installed,
    // Installed once but not clean now: a later failure blocks.
    Repair,
    // Lost, and can't be added again: an unreachable default stands in.
    Blocked,
    // The tunnel takes no IPv6: the startup guard keeps the family blocked.
    NoIpv6,
}

impl Routing {
    pub(super) fn new(ifindex: u32, families: Vec<u8>, exit: bool, allow_lan: bool) -> Self {
        Self {
            ifindex,
            families,
            exit,
            allow_lan,
            segments: Vec::new(),
            segment_links: Vec::new(),
            lan: Vec::new(),
            default: [TunnelDefault::Waiting; 2],
            underlay: [Underlay::Main; 2],
            underlay_rules: Vec::new(),
            lan_rules: Vec::new(),
            wans: Vec::new(),
            from: Vec::new(),
            mirrored: Vec::new(),
            copied: [None; 2],
            peers_lost: false,
            blocks: [false; 2],
        }
    }

    pub(super) fn exit_installed(&self) -> bool {
        self.families.iter().all(|&family| {
            matches!(
                self.default[usize::from(family == AF_INET6)],
                TunnelDefault::Installed | TunnelDefault::NoIpv6
            )
        })
    }

    pub(super) fn installed_defaults(&self) -> [bool; 2] {
        self.default.map(|state| state == TunnelDefault::Installed)
    }

    pub(super) fn own_startup_bypasses(&self) -> Vec<(IpNet, String, u32, u32)> {
        named_bypasses(guard_bypasses(
            &self.lan_rules,
            &[ermine_core::instance::slot()],
        ))
    }

    fn observe_default(&mut self, family: u8, routes: &[RouteEntry]) {
        let present = routes
            .iter()
            .any(|r| r.table == table() && r.oif == self.ifindex && r.is_default());
        let state = &mut self.default[usize::from(family == AF_INET6)];
        if !present && *state == TunnelDefault::Installed {
            *state = TunnelDefault::Repair;
        }
    }

    // Fails closed: an installed tunnel default that can't be added again is replaced by an
    // unreachable one until it can.
    #[cold]
    #[allow(clippy::too_many_lines)] // One reconciliation, with caches committed after the batch.
    pub(super) fn reconcile(&mut self, cancel: &OwnedFd) -> Result<(), netlink::Error> {
        let view = View::default();
        let mut dumps = Vec::new();
        for &family in &self.families {
            dumps.push((family, view.routes(family)?));
        }
        if self.exit {
            let routes: Vec<&RouteEntry> = dumps.iter().flat_map(|(_, r)| *r).collect();
            self.lan = self.exit_lan(&view, &routes)?;
        }
        let mut ops = Vec::new();
        let mut missing = Vec::new();
        let tunnels = self.tunnels();
        let mut from = Vec::new();
        let hosts = if self.exit {
            exit_hosts(&view, &tunnels)?
        } else {
            Vec::new()
        };
        let mut lan_rules = Vec::new();
        let mut mirrored = Vec::new();
        let mut present = Vec::new();
        let snapshot = ermine_core::selection::snapshot();
        let steer = snapshot.steer();
        let mut underlay = self.underlay;
        let mut pins = Vec::new();
        let mut copied = self.copied;
        for (family, routes) in &dumps {
            let family = *family;
            if self.exit {
                self.observe_default(family, routes);
            }
            present.extend(
                routes
                    .iter()
                    .filter(|r| r.oif == self.ifindex && r.is_unicast())
                    .map(|r| (r.table, r.prefix)),
            );
            let (pin, copy, want) = Self::pin(family, routes, &tunnels, steer)?;
            copied[usize::from(family == AF_INET6)] = want;
            underlay[usize::from(family == AF_INET6)] = pin;
            ops.extend(copy);
            let (copy, peers) = mirror_ops(
                routes,
                self.ifindex,
                ermine_core::settings::routes_in_main(),
            );
            ops.extend(copy);
            mirrored.extend(peers);
            ops.extend(range_op(
                routes,
                super::peer_routes().of(self.ifindex),
                self.ifindex,
            ));
            let have = netlink::rules(family)?;
            let mut want = base_rules(family).to_vec();
            let allowed = ermine_core::settings::underlay_family().allows(family == AF_INET6);
            let pinned = underlay_rules(family, pin, steer != 0 || !allowed);
            want.extend_from_slice(&pinned);
            pins.extend(pinned);
            let lan = scope_lan_replies(
                exit_lan_rules(family, &hosts, pin),
                routes,
                &underlay_links(routes, &tunnels, &mut self.wans)?,
            );
            want.extend_from_slice(&lan);
            lan_rules.extend(lan);
            let own = from_rules(&view, family, self.ifindex)?;
            want.extend_from_slice(&own);
            from.extend(own);
            ops.extend(rule_ops(&have, &want));
            ops.extend(stale_underlay_ops(&have, &want));
            ops.extend(stale_lan_ops(&have, &want));
            ops.extend(stale_from_ops(&have, &want));
            if self.exit {
                let table52: Vec<RouteEntry> = routes
                    .iter()
                    .filter(|r| r.table == table())
                    .copied()
                    .collect();
                self.blocks[usize::from(family == AF_INET6)] = (table52.iter())
                    .any(|r| r.is(RouteKind::Unreachable) && r.prefix == default_route(family));
                let (more, default_missing) =
                    exit_route_ops(&table52, self.ifindex, family, &self.lan);
                ops.extend(more);
                if default_missing {
                    missing.push(family);
                }
            }
        }
        if lan_rules != self.lan_rules {
            if hosts.is_empty() {
                tracing::info!("exit node: no longer behind this router");
            } else {
                tracing::info!(
                    "exit node is behind this router, its own traffic uses the underlay: {hosts:?}"
                );
            }
            adopt(&mut self.lan_rules, lan_rules.iter().copied());
        }
        adopt(&mut self.mirrored, mirrored.iter().copied());
        if !ops.is_empty() {
            netlink::apply(&replacements_first(&ops), cancel, NETLINK_TIMEOUT)?;
        }
        // Caches and pins follow applied rules only.
        for (family, pin) in [AF_INET, AF_INET6].into_iter().zip(underlay) {
            self.log_underlay(family, pin, steer);
        }
        (self.copied, self.underlay, self.underlay_rules) = (copied, underlay, pins);
        ermine_core::selection::commit_routes(&snapshot, underlay.map(Underlay::pin));
        self.mirrored = mirrored;
        self.lan_rules = lan_rules;
        self.from = from;
        let defaults = self.exit_defaults(&missing, cancel);
        let peers = self.restore_peer_routes(&present, cancel);
        defaults.and(peers)?;
        publish_sources(&view, &tunnels, &self.wans);
        Ok(())
    }

    // Adds back peer routes of the engine that someone removed (a route flush, the TUN going down).
    // Holds the engine's lock, so a delete in flight stays deleted.
    pub(super) fn restore_peer_routes(
        &mut self,
        present: &[(u32, IpNet)],
        cancel: &OwnedFd,
    ) -> Result<(), netlink::Error> {
        let peers = super::peer_routes();
        // An allowed LAN's throw takes the place of a peer route to the same prefix.
        let wanted = less_lan(peers.of(self.ifindex), &self.lan);
        let wanted = wanted.as_slice();
        let read = |families: &[u8], present: &mut Vec<(u32, IpNet)>| {
            for &family in families {
                present.extend(
                    netlink::routes(family)?
                        .iter()
                        .filter(|r| r.oif == self.ifindex && r.is_unicast())
                        .map(|r| (r.table, r.prefix)),
                );
            }
            Ok::<_, netlink::Error>(())
        };
        // A family without policy routing keeps its peer routes in main, unseen by the loop.
        let mut present = present.to_vec();
        read(&unscanned_families(wanted, &self.families), &mut present)?;
        let lost_of = |present: &[(u32, IpNet)]| {
            let mut lost = lost_peer_routes(wanted, present, self.ifindex);
            // Without IPv6 on the tunnel its routes cannot come back: not a fault to retry.
            if lost.iter().any(Op::is_ipv6_route) && ipv6_off(self.ifindex) {
                lost.retain(|op| !op.is_ipv6_route());
            }
            lost
        };
        let mut lost = lost_of(&present);
        if !lost.is_empty() {
            // The engine may have added them after the loop's reading.
            present.clear();
            read(&unscanned_families(wanted, &[]), &mut present)?;
            lost = lost_of(&present);
        }
        if lost.is_empty() {
            self.peers_lost = false;
            return Ok(());
        }
        let result = netlink::apply(&lost, cancel, NETLINK_TIMEOUT);
        if !self.peers_lost {
            let n = lost.len();
            match &result {
                Ok(()) => tracing::info!("routing: {n} peer routes were removed; added back"),
                Err(e) => {
                    tracing::warn!("routing: {n} peer routes were removed: {e}; retrying");
                }
            }
        }
        self.peers_lost = true;
        // The TUN may be down: the next reconcile tries again, the rest stays applied.
        match result {
            Err(netlink::Error::Cancelled) => Err(netlink::Error::Cancelled),
            _ => Ok(()),
        }
    }

    fn exit_defaults(&mut self, missing: &[u8], cancel: &OwnedFd) -> Result<(), netlink::Error> {
        self.exit_defaults_with(missing, exit_ready(), |ops| {
            netlink::apply(ops, cancel, NETLINK_TIMEOUT)
        })
    }

    fn exit_defaults_with(
        &mut self,
        missing: &[u8],
        ready: bool,
        mut apply: impl FnMut(&[Op]) -> Result<(), netlink::Error>,
    ) -> Result<(), netlink::Error> {
        for &family in &self.families {
            let state = &mut self.default[usize::from(family == AF_INET6)];
            if !missing.contains(&family) {
                *state = TunnelDefault::Installed;
            } else if *state == TunnelDefault::Installed {
                *state = TunnelDefault::Repair;
            }
        }
        let mut first = Ok(());
        for &family in missing {
            let state = &mut self.default[usize::from(family == AF_INET6)];
            if *state == TunnelDefault::Waiting && !ready {
                continue;
            }
            let prefix = default_route(family);
            let tunnel = Op::RouteReplaceTable {
                prefix,
                ifindex: self.ifindex,
                table: table(),
            };
            let block = Special {
                prefix,
                table: table(),
                kind: RouteKind::Unreachable,
            };
            let first_try = matches!(*state, TunnelDefault::Waiting | TunnelDefault::NoIpv6);
            let result = match apply(&[tunnel]) {
                Err(netlink::Error::Cancelled) => return Err(netlink::Error::Cancelled),
                Err(error) if first_try && error.no_ipv6() => {
                    *state = TunnelDefault::NoIpv6;
                    Ok(())
                }
                Err(error) if first_try => Err(error),
                installed => {
                    if let Err(error) = &installed
                        && *state != TunnelDefault::Blocked
                    {
                        tracing::error!(
                            "exit node: {error}; internet traffic blocked until it is back"
                        );
                    }
                    let added = if self.blocks[usize::from(family == AF_INET6)] {
                        Ok(())
                    } else {
                        apply(&[Op::SpecialAdd(block)])
                    };
                    *state = match (installed.is_ok(), added.is_ok()) {
                        (true, true) => TunnelDefault::Installed,
                        (true, false) => TunnelDefault::Repair,
                        (false, true) => TunnelDefault::Blocked,
                        (false, false) => *state,
                    };
                    added
                }
            };
            if first.is_ok() {
                first = result;
            }
        }
        first
    }

    fn tunnels(&self) -> Vec<u32> {
        let mut tunnels = vec![self.ifindex];
        tunnels.extend_from_slice(&lock(&EXIT_TUNNELS));
        tunnels.extend(
            ermine_core::instance::others()
                .iter()
                .filter_map(|(_, name)| netlink::ifindex(name).ok()),
        );
        tunnels
    }

    // Prefixes thrown out of table 52: link-local, and allowed LANs. Without `allow_lan`, the
    // router's segments: replies to what they forward, and its own DHCP and DNS, reach them.
    fn exit_lan(&mut self, view: &View, routes: &[&RouteEntry]) -> io::Result<Vec<IpNet>> {
        self.segment_links = links(&self.segments);
        let lan = if self.allow_lan {
            lan_prefixes_of(view.addresses()?, self.ifindex)
        } else {
            let mut lan = segment_routes(routes, &self.segment_links);
            lan.retain(|net| !super::peer_routes().of(self.ifindex).contains(net));
            lan
        };
        Ok(exit_throws(lan))
    }

    pub(super) fn segment_moved(&self, r: &RouteEntry) -> bool {
        r.table == TABLE_MAIN && self.segment_links.contains(&r.oif)
    }

    // Where marked traffic of `family` goes: blocked outside the family policy, else through the
    // selected interface `steer`, else past a tunnel default in main. Also keeps TABLE_UNDERLAY.
    #[cold]
    fn pin(
        family: u8,
        routes: &[RouteEntry],
        tunnels: &[u32],
        steer: u32,
    ) -> Result<(Underlay, Vec<Op>, Option<u32>), netlink::Error> {
        let v6 = family == AF_INET6;
        let steering = steer != 0 && !tunnels.contains(&steer);
        let (pin, want) =
            if !ermine_core::settings::underlay_family().allows(v6) || steer == STEER_BLOCKED {
                (Underlay::Blocked, None)
            } else if steering {
                match steered(routes, steer) {
                    Steered::Via(pin) => (own_way(ermine_core::instance::slot(), pin), None),
                    Steered::None => (Underlay::Blocked, None),
                    Steered::Copy => {
                        let defaults = netlink::default_gateways(family)?;
                        match copy_source(&defaults, steer) {
                            Some(want) => (Underlay::Table(table_underlay()), Some(want)),
                            None => (Underlay::Blocked, None),
                        }
                    }
                }
            } else {
                (underlay(routes, tunnels), None)
            };
        let held = routes
            .iter()
            .any(|r| r.table == table_underlay() && r.is_default());
        let ops = if want.is_some() || held {
            copy_ops(&netlink::default_gateways(family)?, family, want)
        } else {
            Vec::new()
        };
        Ok((pin, ops, want.map(|w| w.0)))
    }

    #[cold]
    fn log_underlay(&self, family: u8, pin: Underlay, steer: u32) {
        let v6 = family != AF_INET;
        if self.families.contains(&family) && self.underlay[usize::from(v6)] != pin {
            let name = if v6 { "IPv6" } else { "IPv4" };
            match pin {
                Underlay::Main if steer != 0 => {
                    tracing::info!("underlay: {name} leaves by main's default, through #{steer}");
                }
                Underlay::Main => {
                    tracing::info!("underlay: {name} follows the main table again");
                }
                Underlay::Table(table) if steer != 0 => {
                    tracing::info!("underlay: {name} leaves through #{steer} by table {table}");
                }
                Underlay::Table(table) => tracing::info!(
                    "underlay: main's {name} default is the tunnel; ermine's own traffic uses table {table}"
                ),
                Underlay::Blocked if !ermine_core::settings::underlay_family().allows(v6) => {
                    tracing::info!("underlay: {name} is off by --underlay-family");
                }
                Underlay::Blocked if steer == STEER_BLOCKED => tracing::info!(
                    "underlay: no permitted interface is usable; ermine's own {name} traffic is blocked"
                ),
                Underlay::Blocked if steer != 0 => tracing::info!(
                    "underlay: no {name} default through #{steer}; ermine's own {name} traffic is blocked"
                ),
                Underlay::Blocked => tracing::info!(
                    "underlay: main's {name} default is the tunnel and no other route exists; ermine's own traffic is blocked"
                ),
            }
        }
    }

    #[cold]
    pub(super) fn teardown_ops(&self) -> Vec<Op> {
        let mut ops: Vec<Op> = self.lan_rules.iter().copied().map(Op::RuleDel).collect();
        ops.extend(self.from.iter().copied().map(Op::RuleDel));
        ops.extend(self.underlay_rules.iter().copied().map(Op::RuleDel));
        ops.extend(self.mirrored.iter().map(|&prefix| Op::RouteDeleteTable {
            prefix,
            ifindex: self.ifindex,
            table: table(),
        }));
        for &family in &self.families {
            let slot = usize::from(family != AF_INET);
            if let Some(ifindex) = self.copied[slot] {
                ops.push(Op::RouteDeleteTable {
                    prefix: default_route(family),
                    ifindex,
                    table: table_underlay(),
                });
            }
            ops.extend(base_rules(family).map(Op::RuleDel));
            if !self.exit {
                continue;
            }
            let prefix = default_route(family);
            ops.push(Op::RouteDeleteTable {
                prefix,
                ifindex: self.ifindex,
                table: table(),
            });
            let lan = self.lan.iter().filter(|n| same_family(n, family));
            let throws = lan.map(|&prefix| (prefix, RouteKind::Throw));
            for (prefix, kind) in throws.chain([(prefix, RouteKind::Unreachable)]) {
                ops.push(Op::SpecialDelete(Special {
                    prefix,
                    table: table(),
                    kind,
                }));
            }
        }
        ops
    }
}

#[cold]
pub(super) fn probe_policy() -> (bool, bool) {
    (
        netlink::rules(AF_INET).is_ok(),
        netlink::rules(AF_INET6).is_ok(),
    )
}

// Link-local stays off the exit: a resolver at 169.254.1.1 (pasta) and cloud metadata are there.
// Allowed LANs join it.
pub(super) fn exit_throws(mut lan: Vec<IpNet>) -> Vec<IpNet> {
    lan.extend([
        IpNet::new_assert(IpAddr::from([169, 254, 0, 0]), 16),
        IpNet::new_assert(IpAddr::from([0xfe80_u16, 0, 0, 0, 0, 0, 0, 0]), 10),
    ]);
    ermine_core::small::sorted_dedup(lan)
}

pub(super) fn lan_prefixes(tunnel: u32) -> io::Result<Vec<IpNet>> {
    Ok(lan_prefixes_of(&netlink::addresses()?, tunnel))
}

/// Who may reach control through us while an exit starts, as an exit behind us needs its map: the
/// connected prefixes and what main routes behind a LAN router.
pub(super) fn control_sources(tunnel: u32) -> io::Result<Vec<IpNet>> {
    let mut out = lan_prefixes(tunnel)?;
    for family in [AF_INET, AF_INET6] {
        if let Ok(routes) = netlink::routes(family) {
            out.extend(lan_routes(&routes, tunnel));
        }
    }
    Ok(ermine_core::small::sorted_dedup(out))
}

fn lan_routes(routes: &[RouteEntry], tunnel: u32) -> Vec<IpNet> {
    let main = || {
        routes
            .iter()
            .filter(|r| r.table == TABLE_MAIN && r.is_unicast())
    };
    main()
        .filter(|r| {
            r.oif != 0
                && r.oif != tunnel
                && !main().any(|d| d.is_default() && d.oif == r.oif)
                && !firewall::tailnet_net(&r.prefix)
                && !matches!(r.prefix.addr(), IpAddr::V6(v6) if v6.is_unicast_link_local())
        })
        .map(|r| r.prefix.trunc())
        .collect()
}

// Whether this is a host address beyond the tunnel, the tailnet and the link.
fn connected(&(index, net): &(u32, IpNet), tunnel: u32) -> bool {
    let ip = net.addr();
    index != tunnel
        && !ip.is_loopback()
        && !firewall::tailnet_ip(&ip)
        && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
}

fn lan_prefixes_of(addresses: &[(u32, IpNet)], tunnel: u32) -> Vec<IpNet> {
    ermine_core::small::sorted_dedup(
        addresses
            .iter()
            .copied()
            .filter(|address| connected(address, tunnel))
            .map(|(_, net)| net.trunc())
            .collect(),
    )
}

fn links(devices: &[String]) -> Vec<u32> {
    devices
        .iter()
        .filter_map(|name| netlink::ifindex(name).ok())
        .collect()
}

// Main's routes out of the segments: their connected prefixes and what is behind them. A link that
// goes down loses them, so a throw never sends its traffic on to main's default.
fn segment_routes(routes: &[&RouteEntry], links: &[u32]) -> Vec<IpNet> {
    ermine_core::small::sorted_dedup(
        routes
            .iter()
            .filter(|r| {
                r.table == TABLE_MAIN
                    && r.is_unicast()
                    && links.contains(&r.oif)
                    && r.prefix.prefix_len() > 0
                    && !firewall::tailnet_net(&r.prefix)
                    && !matches!(r.prefix.addr(), IpAddr::V6(v6) if v6.is_unicast_link_local())
            })
            .map(|r| r.prefix.trunc())
            .collect(),
    )
}

pub(super) fn startup_segments(devices: &[String]) -> io::Result<Vec<IpNet>> {
    let links = links(devices);
    if links.is_empty() {
        return Ok(Vec::new());
    }
    let mut routes = netlink::routes(AF_INET)?;
    if let Ok(v6) = netlink::routes(AF_INET6) {
        routes.extend(v6);
    }
    Ok(segment_routes(&routes.iter().collect::<Vec<_>>(), &links))
}

fn uplink_links() -> io::Result<Vec<u32>> {
    // A kernel without IPv6 has no IPv6 routes to dump. Without IPv4 uplinks the WAN would
    // pass for a LAN: the caller keeps its last list instead.
    let mut routes = netlink::routes(AF_INET)?;
    routes.extend(netlink::routes(AF_INET6).unwrap_or_default());
    Ok(ermine_core::small::sorted_dedup(
        (routes.iter())
            .filter(|r| r.is_default() && r.oif != 0)
            .map(|r| r.oif)
            .collect(),
    ))
}

/// The names of the links with a default route, less the tunnel.
pub(super) fn uplinks(tunnel: u32) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for link in uplink_links()?.into_iter().filter(|&link| link != tunnel) {
        out.extend(netlink::interface_name(link)?.map(|name| format!("{name:?}")));
    }
    out.retain(|name| firewall::writable(name));
    Ok(out)
}

/// What an exit client masquerades without `--snat-lan`: the connected prefixes, less an uplink's
/// public ones, now or (`wans`) before.
pub(super) fn exit_sources(tunnel: u32, wans: &[u32]) -> io::Result<Vec<IpNet>> {
    let mut uplinks = uplink_links()?;
    uplinks.extend_from_slice(wans);
    let addresses = netlink::addresses()?;
    Ok(exit_sources_of(&addresses, &uplinks, tunnel))
}

fn exit_sources_of(addresses: &[(u32, IpNet)], uplinks: &[u32], tunnel: u32) -> Vec<IpNet> {
    let private = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local(),
    };
    let ours = addresses
        .iter()
        .filter(|address| connected(address, tunnel));
    // The host's own addresses always (a socket bound to the public one); the connected prefixes
    // unless public on an uplink.
    ermine_core::small::sorted_dedup(
        ours.clone()
            .map(|&(_, net)| IpNet::from(net.addr()))
            .chain(
                ours.filter(|&&(index, net)| private(net.addr()) || !uplinks.contains(&index))
                    .map(|(_, net)| net.trunc()),
            )
            .collect(),
    )
}

pub(super) type WirePath = ([u8; 32], Vec<(IpAddr, u64)>, u64);
/// The host's clock: the stamps go to another process, where an `Instant` means nothing.
fn uptime_ns() -> u64 {
    let text = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
    parse_uptime(&text).unwrap_or(0)
}
/// Nanoseconds, from seconds with two decimals, without pulling in a float parser.
fn parse_uptime(text: &str) -> Option<u64> {
    let (seconds, hundredths) = text.split(' ').next()?.split_once('.')?;
    let hundredths =
        seconds.parse::<u64>().ok()?.checked_mul(100)? + hundredths.parse::<u64>().ok()?;
    hundredths.checked_mul(10_000_000)
}
pub(super) fn paths() -> Vec<WirePath> {
    let clock = uptime_ns();
    let now = Instant::now();
    let stamp = |at| {
        clock.saturating_sub(
            u64::try_from(now.saturating_duration_since(at).as_nanos()).unwrap_or(u64::MAX),
        )
    };
    lock(&EXIT_PATHS)
        .iter()
        .map(|(key, addresses, at)| {
            (
                *key.bytes(),
                addresses.iter().map(|(ip, at)| (*ip, stamp(*at))).collect(),
                stamp(*at),
            )
        })
        .collect()
}
pub fn tunnels() -> Vec<u32> {
    lock(&EXIT_TUNNELS).clone()
}
pub(super) fn install_paths(paths: Vec<WirePath>, tunnels: Vec<u32>) {
    let now = Instant::now();
    let clock = uptime_ns();
    let age = |stamp| Duration::from_nanos(clock.saturating_sub(stamp));
    let next: Vec<ExitPath> = paths
        .into_iter()
        .filter_map(|(key, addresses, elapsed)| {
            Some((
                NodePublicKey::from_bytes(key),
                addresses
                    .into_iter()
                    .filter_map(|(ip, elapsed)| Some((ip, now.checked_sub(age(elapsed))?)))
                    .collect(),
                now.checked_sub(age(elapsed))?,
            ))
        })
        .collect();
    let mut list = lock(&EXIT_PATHS);
    let changed = list.len() != next.len()
        || list.iter().any(|old| {
            !next.iter().any(|new| {
                old.0 == new.0
                    && answering(old.1.iter().copied()).eq(answering(new.1.iter().copied()))
            })
        });
    *list = next;
    drop(list);
    if changed {
        super::kick();
    }
    let mut list = lock(&EXIT_TUNNELS);
    if *list != tunnels {
        *list = tunnels;
        drop(list);
        super::kick();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{ip, net};
    use ermine_core::settings::TABLE;

    #[test]
    fn uptime_is_read_to_the_hundredth() {
        assert_eq!(
            parse_uptime("350735.47 234388.90\n"),
            Some(350_735_470_000_000)
        );
        assert_eq!(parse_uptime("0.05 0.00\n"), Some(50_000_000));
        assert_eq!(parse_uptime(""), None);
        assert!(uptime_ns() > 0);
    }

    #[test]
    fn a_pass_dumps_each_table_once() -> io::Result<()> {
        let view = View::default();
        for _ in 0..3 {
            view.addresses()?;
            from_rules(&view, AF_INET, 7)?;
            from_rules(&view, AF_INET6, 7)?;
            exit_hosts(&view, &[7])?;
            lan_prefixes_of(view.addresses()?, 7);
            view.routes(AF_INET)?;
        }
        let v6 = view.routes(AF_INET6).is_ok();
        view.routes(AF_INET6).ok();
        assert_eq!(view.dumps.get(), [1, 1, u32::from(v6)]);
        Ok(())
    }

    #[test]
    fn own_addresses_are_the_tailnet_hosts_of_the_tunnel() {
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        let addresses = [
            (4, net("100.64.0.7/10")),
            (4, net("fd7a:115c:a1e0::7/48")),
            (4, net("192.168.1.1/24")),
            (4, net("100.100.100.100/32")),
            (4, net("fd7a:115c:a1e0::53/128")),
            (5, net("100.64.0.9/32")),
        ];
        assert_eq!(
            own_of(&addresses, 4),
            [net("100.64.0.7/32"), net("fd7a:115c:a1e0::7/128")]
        );
        assert_eq!(own_of(&addresses, 9), []);
    }

    #[test]
    fn exit_sources_skip_the_public_side_of_an_uplink_but_not_the_host() {
        let addresses = [
            (1, net("192.168.1.1/24")),
            (1, net("2001:db8:1::1/64")),
            (2, net("203.0.113.7/24")),
            (2, net("2001:db8:ff::7/64")),
            (2, net("fe80::1/64")),
            (3, net("10.0.0.2/24")),
            (3, net("100.64.0.9/32")),
            (4, net("100.101.102.103/32")),
            (5, net("127.0.0.1/8")),
        ];
        assert_eq!(
            exit_sources_of(&addresses, &[2, 3, 4], 4),
            [
                net("10.0.0.0/24"),
                net("10.0.0.2/32"),
                net("192.168.1.0/24"),
                net("192.168.1.1/32"),
                net("203.0.113.7/32"),
                net("2001:db8:1::/64"),
                net("2001:db8:1::1/128"),
                net("2001:db8:ff::7/128")
            ]
        );
    }

    #[test]
    fn lost_default_is_invalidated_before_later_dump_or_apply_failure() {
        let mut routing = Routing::new(7, vec![AF_INET, AF_INET6], true, false);
        routing.default[0] = TunnelDefault::Installed;
        routing.observe_default(AF_INET, &[]);
        assert_eq!(routing.installed_defaults(), [false; 2]);
        assert_eq!(routing.default[0], TunnelDefault::Repair);
        routing.observe_default(AF_INET6, &[]);
        assert_eq!(routing.default[1], TunnelDefault::Waiting);
    }

    #[test]
    fn waiting_ipv6_does_not_skip_ipv4_default_repair() {
        let mut routing = Routing::new(7, vec![AF_INET, AF_INET6], true, false);
        let missing = [AF_INET, AF_INET6];
        assert!(routing.exit_defaults_with(&missing, true, |ops| {
            if matches!(ops[0], Op::RouteReplaceTable { prefix, .. } if prefix.addr().is_ipv6()) {
                Err(io::Error::from(io::ErrorKind::Unsupported).into())
            } else {
                Ok(())
            }
        }).is_err());
        assert_eq!(
            routing.default,
            [TunnelDefault::Installed, TunnelDefault::Waiting]
        );

        let tunnel = replace_table(default_route(AF_INET), 7, table());
        let block = Special {
            prefix: default_route(AF_INET),
            table: table(),
            kind: RouteKind::Unreachable,
        };
        for works in [true, false, true] {
            let mut applied = Vec::new();
            routing
                .exit_defaults_with(&missing, false, |ops| {
                    applied.extend_from_slice(ops);
                    if !works && ops == [tunnel] {
                        Err(io::Error::from(io::ErrorKind::NotFound).into())
                    } else {
                        Ok(())
                    }
                })
                .unwrap();
            let state = if works {
                TunnelDefault::Installed
            } else {
                TunnelDefault::Blocked
            };
            assert_eq!(applied, [tunnel, Op::SpecialAdd(block)]);
            assert_eq!(routing.default, [state, TunnelDefault::Waiting]);
        }
    }

    #[test]
    fn a_tunnel_without_ipv6_settles_with_ipv6_blocked() {
        let mut routing = Routing::new(7, vec![AF_INET, AF_INET6], true, false);
        let mut pass = |v6: Option<i32>| {
            let result =
                routing.exit_defaults_with(&[AF_INET, AF_INET6], true, |ops| match (ops[0], v6) {
                    (op @ Op::RouteReplaceTable { prefix, .. }, Some(errno))
                        if prefix.addr().is_ipv6() =>
                    {
                        let source = io::Error::from_raw_os_error(errno);
                        Err(netlink::Error::Op { op, source })
                    }
                    _ => Ok(()),
                });
            (
                result.is_ok(),
                routing.exit_installed(),
                routing.installed_defaults(),
            )
        };
        assert_eq!(pass(Some(libc::ENOBUFS)), (false, false, [true, false]));
        assert_eq!(pass(Some(libc::EACCES)), (true, true, [true, false]));
        assert_eq!(pass(None), (true, true, [true, true]));
    }

    #[test]
    fn failed_default_repair_keeps_startup_guard() {
        let mut routing = Routing::new(7, vec![AF_INET, AF_INET6], true, false);
        routing.default[0] = TunnelDefault::Installed;
        let tunnel = replace_table(default_route(AF_INET), 7, table());
        let block = Op::SpecialAdd(Special {
            prefix: default_route(AF_INET),
            table: table(),
            kind: RouteKind::Unreachable,
        });
        let mut applied = Vec::new();
        let result = routing.exit_defaults_with(&[AF_INET, AF_INET6], true, |ops| {
            applied.extend_from_slice(ops);
            if ops == [tunnel] || ops == [block] {
                Err(io::Error::from_raw_os_error(libc::ENOBUFS).into())
            } else {
                Ok(())
            }
        });
        assert!(
            matches!(result, Err(netlink::Error::Io(e)) if e.raw_os_error() == Some(libc::ENOBUFS))
        );
        assert_eq!(&applied[..2], &[tunnel, block]);
        assert_eq!(applied.len(), 4);
        assert_eq!(routing.installed_defaults(), [false, true]);
        assert_eq!(routing.default[0], TunnelDefault::Repair);
        assert!(!routing.exit_installed());

        routing
            .exit_defaults_with(&[AF_INET], false, |_| Ok(()))
            .unwrap();
        assert_eq!(routing.installed_defaults(), [true, true]);
        assert!(routing.exit_installed());
    }

    #[test]
    fn cancelled_default_repair_invalidates_missing_families() {
        let mut routing = Routing::new(7, vec![AF_INET, AF_INET6], true, false);
        routing.default = [TunnelDefault::Installed; 2];
        assert!(matches!(
            routing.exit_defaults_with(&[AF_INET, AF_INET6], false, |_| {
                Err(netlink::Error::Cancelled)
            }),
            Err(netlink::Error::Cancelled)
        ));
        assert_eq!(routing.default, [TunnelDefault::Repair; 2]);
        assert_eq!(routing.installed_defaults(), [false; 2]);
        assert!(!routing.exit_installed());
    }

    #[test]
    fn startup_requires_every_policy_family_default() {
        let mut routing = Routing::new(7, vec![AF_INET, AF_INET6], true, false);
        assert!(!routing.exit_installed());
        routing.default[0] = TunnelDefault::Installed;
        assert_eq!(routing.installed_defaults(), [true, false]);
        assert!(!routing.exit_installed());
        routing.default[1] = TunnelDefault::Blocked;
        assert!(!routing.exit_installed());
        routing.default[1] = TunnelDefault::Installed;
        assert_eq!(routing.installed_defaults(), [true, true]);
        assert!(routing.exit_installed());
        routing.families = vec![AF_INET];
        routing.default[1] = TunnelDefault::Waiting;
        assert!(routing.exit_installed());
    }

    #[test]
    fn startup_preserves_only_complete_host_scoped_exit_bypasses() -> Result<(), &'static str> {
        crate::testing::manage();
        let sibling = Rule {
            pref: ermine_core::instance::pref_of(2, PREF_LAN_ROUTES),
            table: ermine_core::instance::table_of(2),
            src: Some(IpNet::from(ip("192.168.1.2"))),
            iif: Some(IfName::new(b"br-lan").ok_or("name")?),
            no_default: true,
            ..base_rules(AF_INET)[3]
        };
        let end = Rule {
            pref: ermine_core::instance::pref_of(2, PREF_LAN_END),
            action: RuleAction::Unreachable,
            table: 0,
            ..sibling
        };
        assert_eq!(guard_bypasses(&[sibling, end], &[2]), [sibling]);
        assert_eq!(guard_bypasses(&[sibling, end], &[1]).len(), 0);
        assert_eq!(guard_bypasses(&[sibling], &[2]).len(), 0);
        let scoped = Rule {
            dst: Some(IpNet::from(ip("203.0.113.1"))),
            ..sibling
        };
        assert_eq!(guard_bypasses(&[scoped, end], &[2]).len(), 0);
        let subnet = Rule {
            src: Some(net("192.168.1.0/24")),
            ..sibling
        };
        assert_eq!(guard_bypasses(&[subnet, end], &[2]).len(), 0);
        let ndm = Rule {
            pref: 96,
            fwmark: 0xa0,
            mask: u32::MAX,
            table: TABLE_MAIN,
            no_default: false,
            ..sibling
        };
        let end = Rule {
            pref: 97,
            fwmark: ndm.fwmark,
            mask: ndm.mask,
            ..end
        };
        assert_eq!(guard_bypasses(&[ndm, end], &[]), [ndm]);
        assert_eq!(
            guard_bypasses(
                &[
                    ndm,
                    Rule {
                        fwmark: 0xb0,
                        ..end
                    }
                ],
                &[]
            )
            .len(),
            0
        );
        Ok(())
    }

    #[test]
    fn ipc_transit_does_not_extend_exit_path_lifetime() {
        let key = NodePublicKey::from_bytes([0x9f; 32]);
        note_exit_path(key, Vec::new());
        let wire = paths();
        let host = rustix::system::sysinfo().uptime.unsigned_abs();
        let stamp = wire.iter().find(|p| p.0 == [0x9f; 32]).map_or(0, |p| p.2);
        assert!(
            (u128::from(stamp) / 1_000_000_000).abs_diff(u128::from(host)) < 10,
            "the helper process cannot read the stamp {stamp}"
        );
        std::thread::sleep(Duration::from_millis(80));
        install_paths(wire, Vec::new());
        let list = ermine_core::small::lock(&EXIT_PATHS);
        let at = list.iter().find(|p| p.0 == key).map(|p| p.2).expect("path");
        assert!(
            at.elapsed() >= Duration::from_millis(40),
            "IPC reset the path's last-answer timestamp"
        );
    }

    #[test]
    fn an_exit_path_that_answers_again_starts_a_pass() -> io::Result<()> {
        static TOLD: AtomicBool = AtomicBool::new(false);
        let key = NodePublicKey::from_bytes([0x9e; 32]);
        let ip = IpAddr::from([192, 168, 1, 5]);
        let long_ago = Instant::now()
            .checked_sub(EXIT_PATH_KEPT + Duration::from_secs(1))
            .ok_or_else(|| io::Error::other("clock"))?;
        let asked = super::super::take_asked;
        let told = || TOLD.swap(false, Ordering::AcqRel);
        exit_hosts_of(&key, &[], || TOLD.store(true, Ordering::Release));
        note_exit_path(key, vec![(ip, long_ago)]);
        asked();
        told();
        note_exit_path(key, vec![(ip, Instant::now())]);
        assert!(asked(), "its rules were dropped and are not put back");
        assert!(told(), "the exits thread keeps the old address");
        note_exit_path(key, vec![(ip, Instant::now())]);
        assert!(!asked());
        assert!(!told());
        let fresh = paths();
        note_exit_path(key, vec![(ip, long_ago)]);
        asked();
        install_paths(fresh, tunnels());
        assert!(asked(), "nor in the helper");
        Ok(())
    }

    #[test]
    fn link_local_stays_off_the_exit() {
        assert_eq!(
            exit_throws(Vec::new()),
            [net("169.254.0.0/16"), net("fe80::/10")]
        );
        assert_eq!(
            exit_throws(vec![net("192.168.1.0/24"), net("169.254.0.0/16")]),
            [
                net("169.254.0.0/16"),
                net("192.168.1.0/24"),
                net("fe80::/10")
            ]
        );
        let (ops, _) = exit_route_ops(&[], 7, AF_INET, &exit_throws(Vec::new()));
        assert!(ops.iter().any(
            |op| matches!(op, Op::SpecialAdd(s) if s.prefix == net("169.254.0.0/16") && s.kind == RouteKind::Throw)
        ));
    }

    #[test]
    fn an_exit_behind_a_lan_router_is_found_by_its_route() {
        let route = |prefix: &str, oif| crate::testing::entry(prefix, TABLE_MAIN, oif, 0);
        let mut routes = vec![
            route("0.0.0.0/0", 1),
            route("10.0.0.0/8", 1),
            route("10.98.0.0/24", 2),
            route("10.98.7.0/24", 2),
            route("10.98.9.0/24", 9),
            route("10.98.8.0/24", 3),
        ];
        let found = |routes: &[RouteEntry], at: &str| exit_routed_hosts(&[ip(at)], routes, &[9]);
        assert_eq!(found(&routes, "10.98.7.5"), [(ip("10.98.7.5"), 2)]);
        for at in ["203.0.113.9", "10.1.2.3", "10.98.9.5", "2001:db8::1"] {
            assert_eq!(found(&routes, at), [], "{at}");
        }
        routes.push(RouteEntry {
            rtn: 7, // unreachable
            ..route("10.98.8.5/32", 0)
        });
        assert_eq!(found(&routes, "10.98.8.5"), []);
        assert_eq!(found(&routes, "10.98.8.6"), [(ip("10.98.8.6"), 3)]);
        routes.retain(|r| r.prefix != net("10.98.7.0/24"));
        routes.push(RouteEntry {
            table: 52,
            ..route("10.98.7.0/24", 2)
        });
        assert_eq!(found(&routes, "10.98.7.5"), []);
    }

    #[test]
    fn control_is_open_to_what_is_routed_behind_the_lan_only() {
        let route = |prefix: &str, oif, table| crate::testing::entry(prefix, table, oif, 0);
        let routes = [
            route("0.0.0.0/0", 1, TABLE_MAIN),
            route("10.0.0.0/8", 1, TABLE_MAIN),
            route("10.98.7.0/24", 2, TABLE_MAIN),
            route("10.98.8.0/24", 2, 52),
            route("10.98.9.0/24", 9, TABLE_MAIN),
            route("100.64.0.0/10", 3, TABLE_MAIN),
        ];
        assert_eq!(lan_routes(&routes, 9), [net("10.98.7.0/24")]);
    }

    #[test]
    fn exit_on_our_link_is_found_by_its_answering_addresses() {
        let links = [(2, net("192.168.1.1/24")), (9, net("10.8.0.1/24"))];
        for (addresses, expected) in [
            (
                vec![ip("203.0.113.9"), ip("192.168.1.5")],
                vec![(ip("192.168.1.5"), 2)],
            ),
            (vec![ip("203.0.113.9")], vec![]),
            (vec![ip("10.8.0.5")], vec![]),
            (vec![ip("192.168.1.1")], vec![]),
        ] {
            assert_eq!(
                exit_lan_hosts(&addresses, &links, &[9]),
                expected,
                "{addresses:?}"
            );
        }
    }

    #[test]
    fn exit_lan_rules_scope_to_the_interface_and_follow_the_underlay() -> Result<(), &'static str> {
        let br0 = IfName::new(b"br0");
        let hosts = [(ip("192.168.1.5"), br0.ok_or("name")?)];
        let rules = exit_lan_rules(AF_INET, &hosts, Underlay::Main);
        assert_eq!(exit_lan_rules(AF_INET6, &hosts, Underlay::Main).len(), 0);
        let from: Vec<_> = rules
            .iter()
            .filter(|r| r.src == Some(net("192.168.1.5/32")))
            .collect();
        assert!(from.iter().all(|r| r.iif == br0));
        assert_eq!((from[0].table, from[0].no_default), (TABLE, true));
        assert_eq!((from[1].table, from[1].no_default), (TABLE_MAIN, false));
        assert_eq!(from[2].action, RuleAction::Unreachable);
        assert!(rules.iter().any(|r| r.dst == Some(net("192.168.1.5/32"))
            && r.no_default
            && r.src.is_none()
            && r.iif.is_none()));
        assert!(rules.iter().any(|r| r.src == Some(firewall::TAILNET_V4)
            && r.iif == br0
            && r.action == RuleAction::Unreachable));
        let rules = exit_lan_rules(AF_INET, &hosts, Underlay::Table(16386));
        let from: Vec<_> = rules
            .iter()
            .filter(|r| r.src == Some(net("192.168.1.5/32")))
            .collect();
        assert!(from[1].no_default);
        assert_eq!(from[2].table, 16386);
        assert_eq!(from[3].action, RuleAction::Unreachable);
        let rules = exit_lan_rules(AF_INET, &hosts, Underlay::Blocked);
        assert_eq!(
            rules.last().map(|r| r.action),
            Some(RuleAction::Unreachable)
        );
        Ok(())
    }

    #[test]
    fn exit_lan_rules_cover_ipv6_hosts() -> Result<(), &'static str> {
        let br0 = IfName::new(b"br0").ok_or("name")?;
        let hosts = [(ip("192.168.1.5"), br0), (ip("fd00::5"), br0)];
        let rules = exit_lan_rules(AF_INET6, &hosts, Underlay::Main);
        let from = IpNet::from(ip("fd00::5"));
        assert!(rules.iter().all(|r| r.family == AF_INET6));
        for (pref, dst, src) in [
            (PREF_LAN_TO, Some(from), None),
            (PREF_LAN_END, None, Some(from)),
            (PREF_LAN_BLOCK, None, Some(firewall::TAILNET_V6)),
        ] {
            assert!(
                rules
                    .iter()
                    .any(|r| (r.pref, r.dst, r.src) == (pref, dst, src))
            );
        }
        Ok(())
    }

    // Both live in table 52, where each replaces the other.
    #[test]
    fn an_allowed_lan_and_a_peer_route_to_it_settle() {
        let peers = [net("192.168.1.0/24"), net("100.64.0.2/32")];
        let lan = [net("192.168.1.0/24")];
        let thrown = RouteEntry {
            rtn: 9,
            ..crate::testing::entry("192.168.1.0/24", TABLE, 0, 0)
        };
        assert_eq!(exit_route_ops(&[thrown], 9, AF_INET, &lan).0, []);
        assert_eq!(less_lan(&peers, &lan), [net("100.64.0.2/32")]);
        assert_eq!(less_lan(&peers, &[]), peers);
    }

    #[test]
    fn removed_peer_routes_are_added_back_in_the_engines_table() {
        let wanted = [
            net("100.64.0.2/32"),
            net("100.64.0.3/32"),
            net("fd7a:115c:a1e0::2/128"),
        ];
        let t4 = netlink::tunnel_table(wanted[0]);
        let t6 = netlink::tunnel_table(wanted[2]);
        let present = [(t4, wanted[0]), (t4 + 1, wanted[1])];
        assert_eq!(
            lost_peer_routes(&wanted, &present, 9),
            vec![replace_route(wanted[1], 9), replace_route(wanted[2], 9),]
        );
        let all = [(t4, wanted[0]), (t4, wanted[1]), (t6, wanted[2])];
        assert_eq!(lost_peer_routes(&wanted, &all, 9), Vec::<Op>::new());

        assert_eq!(unscanned_families(&wanted, &[AF_INET]), vec![AF_INET6]);
        assert_eq!(
            unscanned_families(&wanted, &[AF_INET, AF_INET6]),
            Vec::<u8>::new()
        );
        assert_eq!(unscanned_families(&wanted[..2], &[]), vec![AF_INET]);

        let mut peers = super::super::peer_routes();
        peers.set(9, [net("100.64.0.2/24")]);
        peers.set(10, [net("100.64.0.9/32")]);
        assert_eq!(peers.of(9), [net("100.64.0.0/24")]);
        peers.set(9, []);
        assert_eq!(peers.of(9), &[] as &[IpNet]);
        assert_eq!(peers.of(10), [net("100.64.0.9/32")]);
        peers.set(10, []);
    }

    #[test]
    fn peer_routes_in_main_are_copied_to_our_table_ahead_of_other_slots() {
        let route = |prefix: &str, table, oif| crate::testing::entry(prefix, table, oif, 0);
        let routes = [
            route("100.64.0.0/10", TABLE_MAIN, 7),
            route("100.64.0.5/32", TABLE_MAIN, 7),
            route("fd7a:115c:a1e0::5/128", TABLE_MAIN, 7),
            route("10.0.0.0/8", TABLE_MAIN, 7),
            route("100.64.0.6/32", TABLE_MAIN, 8),
            route("100.64.0.0/10", table(), 7),
            route("100.64.0.9/32", table(), 7),
            route("0.0.0.0/0", table(), 7),
        ];
        let (ops, peers) = mirror_ops(&routes, 7, true);
        let copy = |prefix: &str| replace_table(net(prefix), 7, table());
        assert_eq!(
            ops,
            [
                copy("100.64.0.5/32"),
                copy("fd7a:115c:a1e0::5/128"),
                del_table(test_net("100.64.0.0/10"), 7, table()),
                del_table(test_net("100.64.0.9/32"), 7, table()),
            ]
        );
        assert_eq!(peers, [net("100.64.0.5/32"), net("fd7a:115c:a1e0::5/128")]);
        assert_eq!(mirror_ops(&routes, 7, false), (Vec::new(), Vec::new()));
        assert!(wakes(&route("100.64.0.9/32", table(), 7)));
    }

    #[test]
    fn the_whole_tailnet_range_leaves_main_to_the_wan() {
        let route = |prefix: &str, oif| crate::testing::entry(prefix, TABLE_MAIN, oif, 0);
        let (ours, isp) = (route("100.64.0.0/10", 7), route("100.64.0.0/10", 1));
        let range = del_table(test_net("100.64.0.0/10"), 7, TABLE_MAIN);
        assert_eq!(range_op(&[isp, ours], &[], 7), Some(range));
        assert_eq!(range_op(&[isp, route("100.64.0.5/32", 7)], &[], 7), None);
        assert_eq!(range_op(&[ours], &[ours.prefix], 7), None);
    }

    #[test]
    fn a_link_that_lost_its_default_still_counts() -> io::Result<()> {
        let default = crate::testing::entry("0.0.0.0/0", TABLE_MAIN, 1, 0);
        let mut seen = Vec::new();
        assert_eq!(underlay_links(&[default], &[], &mut seen)?.len(), 1);
        assert_eq!(underlay_links(&[], &[], &mut seen)?.len(), 1);
        assert_eq!(seen, [1]);
        let gone = crate::testing::entry("0.0.0.0/0", TABLE_MAIN, 1_000_000, 0);
        assert_eq!(underlay_links(&[gone], &[], &mut seen)?.len(), 1);
        assert_eq!(seen, [1]);
        Ok(())
    }

    #[test]
    fn segment_throws_are_mains_routes_out_of_them() {
        let route = |prefix, oif, table, rtn| RouteEntry {
            rtn,
            ..crate::testing::entry(prefix, table, oif, 0)
        };
        let routes = [
            route("192.168.1.0/24", 3, TABLE_MAIN, 1),
            route("10.5.0.0/16", 3, TABLE_MAIN, 1),
            route("2a02:db8:0:7f::/64", 3, TABLE_MAIN, 1),
            route("fe80::/64", 3, TABLE_MAIN, 1),
            route("0.0.0.0/0", 3, TABLE_MAIN, 1),
            route("100.64.0.0/10", 3, TABLE_MAIN, 1),
            route("10.1.30.0/24", 4, TABLE_MAIN, 1),
            route("192.168.77.0/24", 2, TABLE_MAIN, 1),
            route("192.168.2.0/24", 3, 16386, 1),
            route("192.168.3.0/24", 3, TABLE_MAIN, 2),
        ];
        assert_eq!(
            segment_routes(&routes.iter().collect::<Vec<_>>(), &[3, 4]),
            [
                net("10.1.30.0/24"),
                net("10.5.0.0/16"),
                net("192.168.1.0/24"),
                net("2a02:db8:0:7f::/64")
            ]
        );
    }

    #[test]
    fn lan_replies_yield_to_an_accepted_route() -> Result<(), &'static str> {
        let (Some(lan), Some(wan)) = (IfName::new(b"br0"), IfName::new(b"eth3")) else {
            return Err("interface name");
        };
        let rules = exit_lan_rules(AF_INET, &[(ip("192.168.1.5"), lan)], Underlay::Main);
        let route = |net: &str, table| crate::testing::entry(net, table, 9, 0);
        let replies = |rules: &[Rule]| -> Vec<Option<IfName>> {
            let to = rules.iter().filter(|r| r.pref == PREF_LAN_TO);
            to.map(|r| r.iif).collect()
        };
        let free = [
            route("0.0.0.0/0", TABLE),
            route("192.168.1.0/24", TABLE_MAIN),
        ];
        assert_eq!(
            replies(&scope_lan_replies(rules.clone(), &free, &[wan])),
            [None]
        );
        let taken = [route("192.168.1.0/24", TABLE)];
        let scoped = scope_lan_replies(rules.clone(), &taken, &[wan]);
        assert_eq!(replies(&scoped), [Some(wan)]);
        assert_eq!(scoped.len(), rules.len());
        assert_eq!(replies(&scope_lan_replies(rules, &taken, &[])), Vec::new());
        Ok(())
    }

    #[test]
    fn exit_lan_rules_stay_clear_of_the_marked_rules_and_table_52() {
        const { assert!(PREF_MARK_UNREACHABLE < PREF_LAN_TO && PREF_LAN_END < PREF_TABLE) };
        let stale = Rule {
            pref: PREF_LAN_OUT,
            table: TABLE_MAIN,
            src: Some(net("192.168.1.5/32")),
            iif: IfName::new(b"br0"),
            ..base_rules(AF_INET)[3]
        };
        assert_eq!(stale_lan_ops(&[stale], &[]), [Op::RuleDel(stale)]);
        assert_eq!(stale_lan_ops(&[stale], &[stale]), []);
        for admin in [
            Rule {
                pref: PREF_TABLE,
                ..stale
            },
            Rule {
                iif: None,
                table: 100,
                ..stale
            },
            Rule {
                src: Some(net("192.168.20.0/24")),
                table: 100,
                ..stale
            },
            Rule {
                table: 100,
                ..stale
            },
            Rule {
                pref: PREF_LAN_END,
                table: 100,
                ..stale
            },
        ] {
            assert_eq!(stale_lan_ops(&[admin], &[]), [], "{admin:?}");
        }
        let new = Rule {
            no_default: true,
            ..stale
        };
        let other = Rule {
            pref: PREF_TABLE,
            ..stale
        };
        let ordered =
            replacements_first(&[Op::RuleAdd(new), Op::RuleDel(other), Op::RuleDel(stale)]);
        assert_eq!(ordered[..2], [Op::RuleDel(stale), Op::RuleAdd(new)]);
        let [plain, specific] =
            [false, true].map(|chosen| underlay_rules(AF_INET, Underlay::Blocked, chosen)[0]);
        let ordered = replacements_first(&[Op::RuleAdd(specific), Op::RuleDel(plain)]);
        assert_eq!(ordered, [Op::RuleDel(plain), Op::RuleAdd(specific)]);
    }

    #[test]
    fn own_source_rules_take_only_our_tailnet_addresses_and_clean_only_ours() {
        let addresses = [
            (7, net("100.64.0.9/32")),
            (7, net("fd7a:115c:a1e0::9/128")),
            (7, net("192.168.1.1/24")),
            (8, net("100.64.0.10/32")),
        ];
        let v4 = own_rules(AF_INET, &addresses, 7);
        assert_eq!(v4.len(), 1);
        assert_eq!(
            (v4[0].pref, v4[0].src, v4[0].table),
            (
                ermine_core::instance::PREF_FROM,
                Some(net("100.64.0.9/32")),
                table()
            )
        );
        let v6 = own_rules(AF_INET6, &addresses, 7);
        assert_eq!(v6[0].src, Some(net("fd7a:115c:a1e0::9/128")));
        let theirs = Rule {
            table: 5203,
            ..v4[0]
        };
        let admin = Rule {
            src: Some(net("100.64.0.0/10")),
            ..v4[0]
        };
        assert_eq!(
            stale_from_ops(&[v4[0], theirs, admin], &[]),
            vec![Op::RuleDel(v4[0])]
        );
        assert_eq!(stale_from_ops(&v4, &v4), Vec::new());
    }

    #[test]
    fn a_blocked_selection_blocks_marked_traffic_even_with_a_default() -> Result<(), netlink::Error>
    {
        let main = [crate::testing::entry("0.0.0.0/0", TABLE_MAIN, 2, 10)];
        let (pin, ops, copied) = Routing::pin(AF_INET, &main, &[9], STEER_BLOCKED)?;
        assert_eq!((pin, ops, copied), (Underlay::Blocked, Vec::new(), None));
        let rules = underlay_rules(AF_INET, pin, true);
        assert_eq!(
            rules.last().map(|r| r.action),
            Some(RuleAction::Unreachable)
        );
        Ok(())
    }

    #[test]
    fn a_later_slot_served_by_main_never_takes_slot_0s_way_out() {
        assert_eq!(own_way(0, Underlay::Main), Underlay::Main);
        assert_eq!(own_way(0, Underlay::Table(16387)), Underlay::Table(16387));
        assert_eq!(own_way(2, Underlay::Table(16387)), Underlay::Table(16387));
        let pin = own_way(1, Underlay::Main);
        assert_eq!(pin, Underlay::Table(TABLE_MAIN));
        let rules = underlay_rules(AF_INET, pin, true);
        let tail: Vec<_> = rules[1..].iter().map(|r| (r.table, r.action)).collect();
        assert_eq!(
            tail,
            [
                (TABLE_MAIN, RuleAction::Lookup),
                (0, RuleAction::Unreachable)
            ]
        );
    }

    #[test]
    fn the_selected_interface_takes_the_table_its_default_is_best_in() {
        let route = |table, oif, metric| crate::testing::entry("0.0.0.0/0", table, oif, metric);
        let main = [route(TABLE_MAIN, 11, 0), route(TABLE_MAIN, 12, 10)];
        assert_eq!(steered(&main, 11), Steered::Via(Underlay::Main));
        // ppp0 (12) is second in main but best in ndm's per-WAN table.
        let wan = [
            route(TABLE_MAIN, 11, 0),
            route(TABLE_MAIN, 12, 10),
            route(16387, 12, 0),
        ];
        assert_eq!(steered(&wan, 12), Steered::Via(Underlay::Table(16387)));
        let second = [route(TABLE_MAIN, 11, 0), route(TABLE_MAIN, 12, 10)];
        assert_eq!(steered(&second, 12), Steered::Copy);
        let ours = [
            route(TABLE_MAIN, 11, 0),
            route(TABLE, 12, 0),
            route(TABLE_UNDERLAY, 12, 0),
        ];
        assert_eq!(steered(&ours, 12), Steered::None);
        // Both hops of a multipath default carry traffic.
        for both in [
            [route(TABLE_MAIN, 11, 0), route(TABLE_MAIN, 12, 0)],
            [route(16387, 11, 0), route(16387, 12, 0)],
        ] {
            assert_eq!(steered(&both, 11), Steered::Copy);
            assert_eq!(steered(&both, 12), Steered::Copy);
        }
        assert_eq!(steered(&main, 13), Steered::None);
    }

    #[test]
    fn covering_routes_elsewhere_take_a_default_away() {
        let route = |prefix, table, oif| crate::testing::entry(prefix, table, oif, 0);
        for covering in ["0.0.0.0/1", "0.0.0.0/7", "2000::/3"] {
            let any = if covering.contains(':') {
                "::/0"
            } else {
                "0.0.0.0/0"
            };
            let main = [route(any, TABLE_MAIN, 2), route(covering, TABLE_MAIN, 3)];
            assert_eq!(steered(&main, 2), Steered::Copy, "{covering}");
            let own = [route(any, TABLE_MAIN, 2), route(covering, TABLE_MAIN, 2)];
            assert_eq!(steered(&own, 2), Steered::Via(Underlay::Main));
        }
        let site = [
            route("0.0.0.0/0", TABLE_MAIN, 2),
            route("10.0.0.0/8", TABLE_MAIN, 3),
        ];
        assert_eq!(steered(&site, 2), Steered::Via(Underlay::Main));
        // Nothing chosen: such a route may be the only way out, so only defaults are skipped.
        let local = underlay_rules(AF_INET, Underlay::Blocked, false)[0];
        assert!(local.no_default && local.action == RuleAction::Lookup);
    }

    #[test]
    fn the_copied_default_follows_the_selection() {
        let gw = Some(ip("192.168.77.1"));
        let entry = |table, oif, metric| crate::testing::entry("0.0.0.0/0", table, oif, metric);
        let defaults = [
            (entry(TABLE_MAIN, 12, 10), Some(ip("10.0.0.1"))),
            (entry(16387, 12, 5), Some(ip("10.0.0.2"))),
            (entry(TABLE_MAIN, 11, 0), gw),
        ];
        assert_eq!(copy_source(&defaults, 12), Some((12, Some(ip("10.0.0.2")))));
        assert_eq!(copy_source(&defaults, 13), None);
        let ops = copy_ops(&defaults, AF_INET, Some((11, gw)));
        assert_eq!(
            ops,
            [Op::RouteReplaceVia {
                prefix: net("0.0.0.0/0"),
                ifindex: 11,
                gateway: gw,
                table: TABLE_UNDERLAY,
            }]
        );
        let mut held = defaults.to_vec();
        held.push((entry(TABLE_UNDERLAY, 11, 0), gw));
        assert_eq!(copy_ops(&held, AF_INET, Some((11, gw))), []);
        let moved = copy_ops(&held, AF_INET, Some((12, None)));
        assert_eq!(moved.len(), 2);
        assert_eq!(
            moved[0],
            del_table(test_net("0.0.0.0/0"), 11, TABLE_UNDERLAY)
        );
        assert_eq!(copy_ops(&held, AF_INET, None).len(), 1);
    }
}
