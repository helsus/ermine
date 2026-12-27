//! Built-in firewall: the model of the wanted rules, backends, periodic check and reapply.
mod iptables;
pub use iptables::{ipv6_nat_listing, restore_wait, run};
pub(crate) use iptables::{legacy_in_use, nft_variant};
mod nft;
pub mod tables;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};

use ipnet::IpNet;

use crate::routing;

pub const TAILNET_V4: IpNet = IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10);
pub const TAILNET_V6: IpNet = IpNet::new_assert(
    IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0)),
    48,
);
pub fn tailnet_net(net: &IpNet) -> bool {
    TAILNET_V4.contains(net) || TAILNET_V6.contains(net)
}
pub fn tailnet_ip(ip: &IpAddr) -> bool {
    TAILNET_V4.contains(ip) || TAILNET_V6.contains(ip)
}
/// `ChromeOS` VMs and containers: never a tailnet address, plus the host's gateway in Crostini.
pub const CHROMEOS_VM_V4: IpNet = IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(100, 115, 92, 0)), 23);
/// tailscaled's subnet-route mark: set on forwarded tunnel traffic, masqueraded on egress.
pub(super) const FORWARD_MARK: u32 = 0x40000;
pub(super) const MARK_MASK: u32 = routing::FWMASK;

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Startup {
    pub lan: Vec<IpNet>,
    pub control_sources: Vec<IpNet>,
    pub control: Vec<SocketAddr>,
    pub installed: [bool; 2],
    pub tunnels: Vec<String>,
    pub bypasses: Vec<(IpNet, String, u32, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct Desired {
    pub iface: String,
    pub listen_port: u16,
    pub relay_port: Option<u16>,
    pub tailnet: [IpNet; 2],
    pub advertised: Vec<IpNet>,
    pub exit_node: bool,
    pub masquerade_v4: bool,
    pub masquerade_v6: bool,
    // --snat-lan: only these sources reach the tailnet under our address, empty for any.
    pub lan_sources: Option<Vec<IpNet>>,
    // Uses an exit node: forwarded LAN traffic leaves through it under our address.
    pub exit_client: bool,
    // Without --snat-lan, the sources an exit client masquerades into the tunnel; empty for none.
    #[serde(skip)]
    pub exit_sources: Vec<IpNet>,
    // The subnets peers offer, which an exit client's LAN NAT without --snat-lan leaves out.
    #[serde(skip)]
    pub accepted: Vec<IpNet>,
    // --snat-lan or an exit client on a Keenetic, whose own NAT also masquerades the segments into
    // the tunnel: drop what ours leaves out.
    #[serde(skip)]
    pub lan_drops: bool,
    // In ndm's zone: the private segments' devices. What they forward into the tunnel is
    // accepted and masqueraded, any source; nothing else of ours accepts.
    #[serde(skip)]
    pub lan_ifaces: Option<Vec<String>>,
    // Forwarded tunnel traffic to the advertised routes leaves under the router's address;
    // false keeps the peer's (`--snat-subnet-routes=false`).
    #[serde(skip, default = "yes")]
    pub snat_routes: bool,
    pub cgnat_drop: bool,
    // TUNs of other instances on this host, which judge their own tailnet sources. The helper
    // reads them itself.
    #[serde(skip)]
    pub others: Vec<String>,
    // --snat-lan for any source: the links with a default route, where only private sources
    // pass for the LAN.
    #[serde(skip)]
    pub uplinks: Vec<String>,
    #[serde(skip)]
    pub own: Vec<IpNet>,
    // An ndm interface: tunnel traffic we allow returns to ndm's chains, so its ACLs
    // and security levels still apply.
    #[serde(skip)]
    pub managed: bool,
    // The devices of exits, as `prefix+`.
    #[serde(skip)]
    pub exit_ifaces: Option<String>,
    // Runtime only: cleanup needs the chain names, not their contents.
    #[serde(skip)]
    pub startup: Option<Startup>,
    #[serde(skip)]
    pub guard_only: bool,
    // `--firewall-scope own`: only our own nf_tables tables, nothing in others.
    #[serde(skip)]
    pub own_scope: bool,
}

fn yes() -> bool {
    true
}

impl Desired {
    fn is_exit(&self, name: &str) -> bool {
        let prefix = self.exit_ifaces.as_deref().map(|p| p.trim_end_matches('+'));
        prefix.is_some_and(|p| name.starts_with(p))
    }

    pub(super) fn masquerade(&self, family: Family) -> bool {
        match family {
            Family::V4 => self.masquerade_v4,
            Family::V6 => self.masquerade_v6,
        }
    }

    pub fn new(iface: &str, listen_port: u16, options: &routing::Options) -> Self {
        let snat = !options.no_snat_subnet_routes;
        let routes = options.advertise_exit_node
            || options.uses_exit_node()
            || snat && !options.advertise_routes.is_empty();
        let lan = |v4: bool| {
            options.snat_lan.as_ref().is_some_and(|nets| {
                nets.is_empty() || nets.iter().any(|n| n.addr().is_ipv4() == v4)
            })
        };
        Self {
            iface: iface.to_owned(),
            listen_port,
            // Opened like the WireGuard port, or a default-drop INPUT chain eats every Bind.
            relay_port: ermine_core::settings::relay_willing()
                .then(ermine_core::settings::relay_server_port)
                .flatten(),
            tailnet: [TAILNET_V4, TAILNET_V6],
            advertised: options.advertise_routes.clone(),
            exit_node: options.advertise_exit_node,
            masquerade_v4: routes || lan(true),
            masquerade_v6: routes || lan(false),
            lan_sources: options.snat_lan.clone(),
            exit_client: options.uses_exit_node() && !options.lan_nat_closed,
            exit_sources: options.exit_lan.clone().unwrap_or_default(),
            accepted: Vec::new(),
            lan_drops: (options.uses_exit_node() || options.snat_lan.is_some())
                && (options.lan_segments.is_some() || options.lan_ifaces.is_some()),
            lan_ifaces: options.lan_ifaces.clone().filter(|_| options.managed),
            snat_routes: snat,
            cgnat_drop: true,
            others: Vec::new(),
            uplinks: Vec::new(),
            own: Vec::new(),
            managed: options.managed,
            exit_ifaces: options.exit_ifaces.clone(),
            startup: None,
            guard_only: false,
            own_scope: options.firewall_own,
        }
    }

    /// `--snat-lan` without a scope of its own.
    pub fn any_lan(&self) -> bool {
        self.lan_sources.as_ref().is_some_and(Vec::is_empty) && self.lan_ifaces.is_none()
    }

    pub fn lan_for_exit_only(&self) -> bool {
        self.exit_client && self.lan_sources.is_none()
    }

    fn check(&self) -> io::Result<()> {
        let valid = |name: &str| {
            !name.is_empty()
                && name.len() < 16
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        let ok = valid(&self.iface)
            && self.others.iter().all(|n| valid(n))
            && self.uplinks.iter().all(|n| writable(n))
            && self.lan_ifaces.iter().flatten().all(|n| valid(n))
            && (self.exit_ifaces.iter()).all(|n| valid(n.strip_suffix('+').unwrap_or(n)))
            && self.startup.as_ref().is_none_or(|s| {
                s.tunnels.iter().all(|n| valid(n)) && s.bypasses.iter().all(|(_, n, _, _)| valid(n))
            });
        if ok {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface name",
            ))
        }
    }
}

/// Whether a rule can hold a foreign link's name as it is: no quoting, no option, and no trailing
/// `+`, which is a wildcard.
pub(crate) fn writable(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\"'\\".contains(&b))
        && !name.starts_with(['-', '!'])
        && !name.ends_with('+')
}

static IPV6_UNFILTERED: AtomicBool = AtomicBool::new(false);

/// The health warning lives in the main process; the helper's copy travels with its status.
pub(crate) fn note_ipv6_unfiltered(on: bool) {
    IPV6_UNFILTERED.store(on, Ordering::Relaxed);
    ermine_core::health::set(ermine_core::health::Warnable::Ipv6Unfiltered, on);
}
pub(crate) fn ipv6_unfiltered() -> bool {
    IPV6_UNFILTERED.load(Ordering::Relaxed)
}

#[derive(Debug, thiserror::Error)]
#[error("rules gone again right after the commit: a rewrite raced it")]
struct Raced;

pub(crate) fn raced_error() -> io::Error {
    io::Error::other(Raced)
}
pub fn is_raced(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Raced>)
}

/// `program` as found on PATH, looked up once: a bare name makes every exec search PATH, which is
/// long on Keenetic. A miss is looked up again next time.
pub fn resolved(program: &str) -> std::path::PathBuf {
    use std::sync::Mutex;
    static FOUND: Mutex<Vec<(String, std::path::PathBuf)>> = Mutex::new(Vec::new());
    if program.contains('/') {
        return program.into();
    }
    let mut found = ermine_core::small::lock(&FOUND);
    if let Some((_, path)) = found.iter().find(|(name, _)| name == program) {
        return path.clone();
    }
    let Some(path) = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(program))
            .find(|path| path.is_file())
    }) else {
        return program.into();
    };
    found.push((program.to_owned(), path.clone()));
    path
}

static RULES_MISSING: AtomicBool = AtomicBool::new(false);

pub(crate) fn note_rules_missing(on: bool) {
    RULES_MISSING.store(on, Ordering::Relaxed);
    ermine_core::health::set(ermine_core::health::Warnable::FirewallMissing, on);
}
pub(crate) fn rules_missing() -> bool {
    RULES_MISSING.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dirty(u8);

impl Dirty {
    pub const ALL: Self = Self(0b1111);

    pub fn table(family: Family, table: &str) -> Self {
        let family = match family {
            Family::V4 => 0,
            Family::V6 => 2,
        };
        Self(1 << (family + u8::from(table == "nat")))
    }

    pub(super) fn has(self, family: Family, table: &str) -> bool {
        self.0 & Self::table(family, table).0 != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub fn nat(self, v6: bool) -> bool {
        self.has(if v6 { Family::V6 } else { Family::V4 }, "nat")
    }
}

impl std::fmt::Display for Dirty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut sep = "";
        for family in families(true) {
            for table in ["filter", "nat"] {
                if self.has(family, table) {
                    write!(f, "{sep}{} {table}", family.name())?;
                    sep = ", ";
                }
            }
        }
        Ok(())
    }
}

impl std::ops::BitOr for Dirty {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl std::ops::BitOrAssign for Dirty {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

pub trait Backend {
    fn name(&self) -> &'static str;
    fn apply(&mut self, d: &Desired, cancel: &OwnedFd) -> io::Result<()>;
    fn present(&mut self, d: &Desired) -> io::Result<bool>;
    /// Restores only what a rewrite of the `dirty` tables took, and says which tables it
    /// wrote; empty when nothing was missing. `None` asks for a full apply.
    fn repair(
        &mut self,
        _d: &Desired,
        _dirty: Dirty,
        _cancel: &OwnedFd,
    ) -> io::Result<Option<Dirty>> {
        Ok(None)
    }
    /// While on, the caller repairs again within 100 ms: a backend that pauses between retries
    /// then retries once and returns a raced error.
    fn hurry(&mut self, _on: bool) {}
    fn remove(&mut self, d: &Desired) -> io::Result<()>;
}

fn forced() -> String {
    std::env::var("ERMINE_FIREWALL").unwrap_or_default()
}

fn iptables_backend() -> io::Result<Box<dyn Backend + Send>> {
    Ok(Box::new(iptables::Iptables::probe()?))
}
#[cfg(test)]
pub(crate) fn iptables_without_save() -> io::Result<Box<dyn Backend + Send>> {
    Ok(Box::new(iptables::Iptables::probe()?.without_save()))
}

fn nft_backend(d: &Desired, forced: bool) -> io::Result<Box<dyn Backend + Send>> {
    Ok(Box::new(nft::Nft::probe(d, forced)?))
}

/// iptables when it already manages the firewall, else `nf_tables` if it supports `d`, else
/// iptables. `ERMINE_FIREWALL=nft|iptables` forces one.
#[cold]
pub fn backend(d: &Desired) -> io::Result<Box<dyn Backend + Send>> {
    choose(d, legacy_in_use())
}

fn choose(d: &Desired, legacy: bool) -> io::Result<Box<dyn Backend + Send>> {
    if ermine_core::helper::remote() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    d.check()?;
    // ndm's zone is iptables: an nf_tables accept would not end ndm's FORWARD and its policy drop,
    // and no backend would append our accepts there.
    if d.managed {
        if forced() == "nft" || d.own_scope {
            tracing::warn!(
                "firewall: nf_tables and --firewall-scope own do not work on an interface of {}; using iptables",
                crate::manager::name()
            );
        }
        return iptables_backend();
    }
    // Own tables only: iptables would write into the filter and nat tables of others.
    if d.own_scope {
        if forced() == "iptables" {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "--firewall-scope own needs nf_tables, not ERMINE_FIREWALL=iptables",
            ));
        }
        return nft_backend(d, false);
    }
    match forced().as_str() {
        "iptables" => return iptables_backend(),
        "nft" => return nft_backend(d, true),
        _ => (),
    }
    // An iptables that writes nf_tables cannot reach the legacy tables either.
    if legacy
        && !iptables::nft_variant()
        && let Ok(backend) = iptables_backend()
    {
        return Ok(backend);
    }
    match nft_backend(d, false) {
        Ok(nft) => Ok(nft),
        Err(error) => iptables_backend()
            .map_err(|e| io::Error::new(e.kind(), format!("{e}; nf_tables: {error}"))),
    }
}

fn unsupported(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Unsupported
        || matches!(
            error.raw_os_error(),
            Some(libc::ENOENT | libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EINVAL)
        )
}

#[cold]
pub fn apply(
    backend: &mut Box<dyn Backend + Send>,
    d: &Desired,
    cancel: &OwnedFd,
) -> io::Result<()> {
    apply_with(backend, d, cancel, iptables_backend)
}

fn apply_with(
    backend: &mut Box<dyn Backend + Send>,
    d: &Desired,
    cancel: &OwnedFd,
    fallback: impl FnOnce() -> io::Result<Box<dyn Backend + Send>>,
) -> io::Result<()> {
    crate::cleanup::firewall(backend.name(), d)?;
    let first = match backend.apply(d, cancel) {
        // A chain read a moment ago is gone: look again.
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => backend.apply(d, cancel),
        result => result,
    };
    let error = match first {
        Err(error)
            if backend.name() == "nft"
                && forced().is_empty()
                && !d.own_scope
                && unsupported(&error) =>
        {
            error
        }
        other => return other,
    };
    let mut other = fallback().map_err(|e| io::Error::new(e.kind(), format!("{error}; {e}")))?;
    tracing::warn!("firewall: nf_tables: {error}; using {}", other.name());
    crate::cleanup::firewall(other.name(), d)?;
    // The old rules stay while the new ones go in, the startup guard until they hold.
    let held = other.apply(d, cancel);
    if d.startup.is_some() && held.is_err() {
        return held;
    }
    // A failed removal stays journaled for teardown and recovery.
    if backend.remove(d).is_ok() {
        crate::cleanup::firewall_removed(backend.name(), d)?;
    }
    // The replacement owns its rules even when its first apply fails.
    *backend = other;
    // The old rules may have been in its way.
    held.or_else(|_| backend.apply(d, cancel))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }

    fn contains(self, net: &IpNet) -> bool {
        net.addr().is_ipv4() == (self == Self::V4)
    }
}

fn families(v6: bool) -> impl Iterator<Item = Family> {
    [Family::V4, Family::V6]
        .into_iter()
        .take(1 + usize::from(v6))
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Match<'a> {
    Iif(bool, &'a str),
    Oif(bool, &'a str),
    Saddr(IpNet),
    Daddr(IpNet),
    UdpDport(u16),
    UdpPorts(u16, u16),
    TcpDport(u16),
    Icmpv6Type(u8),
    Bypass,
    PolicyMark(u32, u32),
    Established,
    EstablishedReply,
    ReplyDaddr(IpNet),
    ReplyDaddrNot(IpNet),
    OrigDaddr(IpNet),
    Marked,
    /// An ICMP error of this protocol (1 or 58) back to a tracked flow's originator: conntrack's
    /// RELATED in the reply direction.
    IcmpRelated(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Accept,
    Drop,
    Return,
    Masquerade,
    Mark,
}

#[derive(Debug)]
pub(super) struct Rule<'a> {
    pub matches: Vec<Match<'a>>,
    pub verdict: Verdict,
}

#[derive(Debug)]
#[allow(dead_code)] // fields are read by one backend each
pub(super) struct Chain<'a> {
    pub name: &'static str,
    pub builtin: &'static str,
    pub table: &'static str,
    pub hook: u32,
    pub priority: i32,
    pub rules: Vec<Rule<'a>>,
}

fn rule(matches: Vec<Match<'_>>, verdict: Verdict) -> Rule<'_> {
    Rule { matches, verdict }
}

fn startup_rules<'a>(d: &'a Desired, family: Family, forward: bool) -> Vec<Rule<'a>> {
    use Match::{Bypass, Daddr, Icmpv6Type, Iif, Oif, PolicyMark, Saddr, TcpDport, UdpPorts};
    use Verdict::{Drop, Return};
    let Some(startup) = &d.startup else {
        return Vec::new();
    };
    if startup.installed[usize::from(family == Family::V6)] {
        return Vec::new();
    }
    let mut rules = vec![
        rule(vec![Bypass], Return),
        rule(vec![Oif(true, "lo")], Return),
    ];
    if !forward {
        match family {
            Family::V4 => rules.push(rule(vec![UdpPorts(68, 67)], Return)),
            Family::V6 => {
                rules.push(rule(vec![UdpPorts(546, 547)], Return));
                for kind in 133..=136 {
                    rules.push(rule(vec![Icmpv6Type(kind)], Return));
                }
            }
        }
    }
    let lan = || startup.lan.iter().filter(|n| family.contains(n));
    let exits = |rules: &mut Vec<Rule<'a>>, names: &'a [String]| {
        for name in names {
            if forward && name != &d.iface {
                rules.push(rule(vec![Iif(true, name)], Return));
            }
            rules.push(rule(vec![Oif(true, name)], Return));
        }
    };
    if forward {
        rules.extend(uplink_rules(d, family, Return));
    }
    exits(&mut rules, std::slice::from_ref(&d.iface));
    exits(&mut rules, &d.others);
    // The leak guard's drops, ahead of the exits only the guard has. ermine's exit OpkgTuns
    // pass them as in the leak guard, but by name: any OpkgTun would open the guard.
    if !forward && d.managed {
        let (ours, foreign): (Vec<_>, Vec<_>) =
            startup.tunnels.iter().partition(|name| d.is_exit(name));
        for name in ours {
            rules.push(rule(vec![Oif(true, name)], Return));
        }
        rules.extend(lan().map(|&net| rule(vec![Daddr(net), icmp_related(family)], Return)));
        rules.extend(own_drops(d, family));
        for name in foreign {
            rules.push(rule(vec![Oif(true, name)], Return));
        }
    } else {
        exits(&mut rules, &startup.tunnels);
    }
    for &net in lan() {
        rules.push(rule(vec![Daddr(net)], Return));
    }
    if forward {
        for (source, name, mark, mask) in &startup.bypasses {
            if family.contains(source) {
                let mut matches = vec![Saddr(*source), Iif(true, name)];
                if *mask != 0 {
                    matches.push(PolicyMark(*mark, *mask));
                }
                rules.push(rule(matches, Return));
            }
        }
        for to in &startup.control {
            let host = IpNet::from(to.ip());
            if family.contains(&host) {
                for &source in startup
                    .control_sources
                    .iter()
                    .filter(|n| family.contains(n))
                {
                    rules.push(rule(
                        vec![Saddr(source), Daddr(host), TcpDport(to.port())],
                        Return,
                    ));
                    rules.push(rule(
                        vec![Saddr(host), Daddr(source), Match::EstablishedReply],
                        Return,
                    ));
                }
            }
        }
    }
    rules.push(rule(Vec::new(), Drop));
    rules
}

fn filter_chain<'a>(
    name: &'static str,
    builtin: &'static str,
    hook: u32,
    rules: Vec<Rule<'a>>,
) -> Chain<'a> {
    Chain {
        name,
        builtin,
        table: "filter",
        hook,
        priority: 0,
        rules,
    }
}

fn icmp_related(family: Family) -> Match<'static> {
    Match::IcmpRelated(match family {
        Family::V4 => 1,
        Family::V6 => 58,
    })
}

// The RST of a closed exit socket has no mark: it would leave by the WAN with the tailnet address.
// ICMP errors pass, for path MTU discovery.
fn snat_leak_guard(d: &Desired, family: Family) -> Vec<Rule<'_>> {
    use Match::{Oif, ReplyDaddrNot};
    use Verdict::Return;
    let mut rules = vec![rule(vec![Oif(true, "lo")], Return)];
    let exits = d.exit_ifaces.as_deref();
    rules.extend(exits.map(|exits| rule(vec![Oif(true, exits)], Return)));
    rules.push(rule(vec![Oif(true, d.iface.as_str())], Return));
    rules.push(rule(vec![icmp_related(family)], Return));
    for name in &d.others {
        rules.push(rule(vec![Oif(true, name.as_str())], Return));
    }
    let drops = own_drops(d, family);
    // One match for other flows, unless Headscale gave us an address outside the range.
    let inside = |net: &IpNet| d.tailnet.iter().any(|t| t.contains(net));
    if !drops.is_empty() && d.own.iter().all(inside) {
        let nets = d.tailnet.iter().copied().filter(|t| family.contains(t));
        rules.extend(nets.map(|net| rule(vec![ReplyDaddrNot(net)], Return)));
    }
    rules.extend(drops);
    rules
}

fn own_drops(d: &Desired, family: Family) -> Vec<Rule<'_>> {
    use Match::{OrigDaddr, ReplyDaddr};
    let mut rules = Vec::new();
    // Only our own address: the rest of 100.64.0.0/10 may be the WAN's. The original destination
    // tells flows a peer opened to us.
    for net in d.own.iter().copied().filter(|net| family.contains(net)) {
        rules.push(rule(vec![ReplyDaddr(net)], Verdict::Drop));
        for &tailnet in d.tailnet.iter().filter(|t| family.contains(t)) {
            rules.push(rule(
                vec![ReplyDaddr(tailnet), OrigDaddr(net)],
                Verdict::Drop,
            ));
        }
    }
    rules
}

/// The sources masqueraded into the tunnel: `--snat-lan`'s, else an exit client's. `None` is
/// any source: a bare `--snat-lan`, or ndm's segments, whose accepts give the scope.
pub(super) fn lan_sources(d: &Desired) -> Option<&[IpNet]> {
    if d.lan_ifaces.is_some() {
        return None;
    }
    match d.lan_sources.as_deref() {
        Some([]) => None,
        Some(nets) => Some(nets),
        None if d.exit_client => Some(&d.exit_sources),
        None => Some(&[]),
    }
}

// `--snat-subnet-routes=false`: tunnel traffic to the advertised routes keeps its tailnet source.
// Accepted in ndm's zone, so its `ip nat` of the tailnet range, there for an exit node, is
// skipped too.
fn routes_unnatted(d: &Desired, family: Family) -> Vec<Rule<'_>> {
    use Match::{Daddr, Marked, Oif, Saddr};
    let keep = if d.managed {
        Verdict::Accept
    } else {
        Verdict::Return
    };
    let mut rules = Vec::new();
    for &to in d.advertised.iter().filter(|n| family.contains(n)) {
        rules.push(rule(vec![Marked, Daddr(to)], keep));
        if d.managed {
            for net in d.tailnet.iter().copied().filter(|n| family.contains(n)) {
                rules.push(rule(
                    vec![Oif(false, d.iface.as_str()), Saddr(net), Daddr(to)],
                    keep,
                ));
            }
        }
    }
    rules
}

// ndm deletes the filter chain that sets the mark and rarely touches nat. A flow first seen
// without SNAT would keep none for its conntrack lifetime.
fn managed_snat(d: &Desired, family: Family) -> Vec<Rule<'_>> {
    use Match::{Daddr, Oif, Saddr};
    let mut rules = Vec::new();
    for net in d.tailnet.iter().copied().filter(|n| family.contains(n)) {
        let from = || vec![Oif(false, d.iface.as_str()), Saddr(net)];
        if d.exit_node {
            rules.push(rule(from(), Verdict::Masquerade));
            continue;
        }
        if !d.snat_routes {
            continue;
        }
        for &to in d.advertised.iter().filter(|n| family.contains(n)) {
            let mut matches = from();
            matches.push(Daddr(to));
            rules.push(rule(matches, Verdict::Masquerade));
        }
    }
    rules
}

// Without --snat-lan the LAN may not use the tailnet or peers' subnets: a drop, as ndm may
// masquerade it. Replies pass.
fn lan_drop_rules(d: &Desired, family: Family, allow: Verdict) -> Vec<Rule<'_>> {
    use Match::{Daddr, EstablishedReply, Oif, Saddr};
    // Any source: the accepts of the segments' devices give the scope.
    if !d.lan_drops || d.lan_sources.as_ref().is_some_and(Vec::is_empty) {
        return Vec::new();
    }
    let out = || Oif(true, d.iface.as_str());
    let mut rules = Vec::new();
    for &net in d
        .lan_sources
        .iter()
        .flatten()
        .filter(|n| family.contains(n))
    {
        rules.push(rule(vec![out(), Saddr(net)], allow));
    }
    rules.push(rule(vec![out(), EstablishedReply], allow));
    let subnets = d.accepted.iter().filter(|_| d.lan_sources.is_none());
    for net in d.tailnet.iter().chain(subnets).copied() {
        if family.contains(&net) {
            rules.push(rule(vec![out(), Daddr(net)], Verdict::Drop));
        }
    }
    rules
}

const PRIVATE: [IpNet; 4] = [
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
];

// The WAN's neighbours could route to the tailnet through us, under our address. Private sources
// stay: a host with one link is its LAN's gateway through its uplink.
fn uplink_rules(d: &Desired, family: Family, allow: Verdict) -> Vec<Rule<'_>> {
    use Match::{EstablishedReply, Iif, Oif, Saddr};
    let mut rules = Vec::new();
    if d.uplinks.is_empty() {
        return rules;
    }
    let out = || Oif(true, d.iface.as_str());
    for uplink in &d.uplinks {
        let from = || vec![Iif(true, uplink.as_str()), out()];
        for net in PRIVATE.into_iter().filter(|n| family.contains(n)) {
            let mut matches = from();
            matches.push(Saddr(net));
            rules.push(rule(matches, allow));
        }
        let mut replies = from();
        replies.push(EstablishedReply);
        rules.push(rule(replies, allow));
        rules.push(rule(from(), Verdict::Drop));
    }
    rules
}

fn forward_rules(d: &Desired, family: Family, allow: Verdict) -> Vec<Rule<'_>> {
    use Match::{Daddr, Established, Iif, Marked, Oif, OrigDaddr, Saddr};
    use Verdict::{Drop, Mark};
    let iface = d.iface.as_str();
    let mut forward = lan_drop_rules(d, family, allow);
    // The guard is for the traffic of the exit, not for the routes served here.
    if let Some(guard) = &d.startup
        && !guard.installed[usize::from(family == Family::V6)]
    {
        for &net in d.advertised.iter().filter(|n| family.contains(n)) {
            forward.push(rule(vec![Iif(true, iface), Daddr(net)], Mark));
            forward.push(rule(vec![Iif(true, iface), Daddr(net)], allow));
        }
    }
    forward.extend(startup_rules(d, family, true));
    if d.exit_node {
        forward.push(rule(vec![Iif(true, iface)], Mark));
    } else {
        for &net in d.advertised.iter().filter(|n| family.contains(n)) {
            forward.push(rule(vec![Iif(true, iface), Daddr(net)], Mark));
        }
    }
    forward.push(rule(vec![Marked], allow));
    for net in d.tailnet.iter().copied().filter(|n| family.contains(n)) {
        if d.cgnat_drop || net != TAILNET_V4 {
            forward.push(rule(vec![Oif(true, iface), Saddr(net)], Drop));
        }
    }
    forward.extend(uplink_rules(d, family, allow));
    forward.push(rule(vec![Oif(true, iface)], allow));
    forward.push(rule(vec![Iif(true, iface), Established], allow));
    // Our address translated, as for a published container port. Never under a manager.
    if !d.managed && crate::manager::get().is_none() {
        for &own in d.own.iter().filter(|n| family.contains(n)) {
            forward.push(rule(vec![Iif(true, iface), OrigDaddr(own)], allow));
        }
    }
    forward.push(rule(vec![Iif(true, iface)], Drop));
    // Last, so that tunnel traffic skips the conntrack matches.
    if let Some(exits) = &d.exit_ifaces {
        forward.push(rule(vec![Iif(true, exits)], Verdict::Return));
        forward.push(rule(vec![Oif(true, exits)], Verdict::Return));
    }
    // Another tailnet may give us the same address.
    for other in &d.others {
        forward.push(rule(vec![Iif(true, other.as_str())], Verdict::Return));
    }
    forward.extend(forged_replies(d, family));
    forward
}

// lo is trusted for tailnet sources (the router's own address, 100.100.100.100). A CGNAT address
// from the WAN is not looped back.
fn lo_rules(d: &Desired, family: Family) -> Vec<Rule<'_>> {
    let mut rules: Vec<_> = d
        .tailnet
        .iter()
        .copied()
        .filter(|n| family.contains(n))
        .map(|net| {
            rule(
                vec![Match::Iif(true, "lo"), Match::Saddr(net)],
                Verdict::Accept,
            )
        })
        .collect();
    rules.push(rule(vec![Match::Iif(true, "lo")], Verdict::Return));
    rules
}

// conntrack ignores interfaces: only a tunnel may answer flows from our address.
fn forged_replies(d: &Desired, family: Family) -> impl Iterator<Item = Rule<'_>> {
    use Match::{EstablishedReply, Iif, OrigDaddr, ReplyDaddr};
    let own = d.own.iter().copied().filter(move |n| family.contains(n));
    own.flat_map(|own| {
        // This host at its own published container port.
        let published = vec![ReplyDaddr(own), OrigDaddr(own)];
        let from = vec![
            Iif(false, d.iface.as_str()),
            EstablishedReply,
            ReplyDaddr(own),
        ];
        let published = (!d.managed).then(|| rule(published, Verdict::Return));
        published.into_iter().chain([rule(from, Verdict::Drop)])
    })
}

// Nothing but the tunnel may use a tailnet source.
fn tailnet_drops(d: &Desired, family: Family) -> Vec<Rule<'_>> {
    use Match::{EstablishedReply, Iif, Saddr};
    use Verdict::{Drop, Return};
    let from = |net| vec![Iif(false, d.iface.as_str()), Saddr(net)];
    let mut rules = Vec::new();
    for net in d.tailnet.iter().copied().filter(|n| family.contains(n)) {
        if net == TAILNET_V4 {
            if !d.cgnat_drop {
                continue;
            }
            rules.push(rule(from(CHROMEOS_VM_V4), Return));
            // The WAN may be in the CGNAT range too. Its flows reply to our WAN address.
            let mut replies = from(net);
            replies.push(EstablishedReply);
            rules.push(rule(replies, Return));
        }
        rules.push(rule(from(net), Drop));
    }
    rules
}

fn postrouting_rules(d: &Desired, family: Family) -> Vec<Rule<'_>> {
    use Match::{Daddr, Marked, Oif, Saddr};
    use Verdict::{Masquerade, Return};
    let iface = d.iface.as_str();
    let tailnet = d.tailnet.iter().copied().filter(|n| family.contains(n));
    // The router's address for forwarded tunnel traffic, and with --snat-lan for LAN traffic into
    // the tunnel.
    // An exit client without --snat-lan translates neither traffic to peers or their subnets nor
    // the advertised routes.
    let mut rules = Vec::new();
    if !d.snat_routes {
        rules.extend(routes_unnatted(d, family));
    }
    if d.snat_routes || d.exit_node {
        rules.push(rule(vec![Marked], Masquerade));
    }
    if d.managed {
        rules.extend(managed_snat(d, family));
    }
    if d.exit_client || d.lan_sources.is_some() {
        let exit_only = d.lan_for_exit_only();
        let own = d.advertised.iter().copied().filter(|n| family.contains(n));
        let own = own.filter(|_| exit_only || !d.snat_routes);
        let subnets = d.accepted.iter().copied().filter(|n| family.contains(n));
        for net in tailnet.clone().chain(subnets).filter(|_| exit_only) {
            rules.push(rule(vec![Oif(true, iface), Daddr(net)], Return));
        }
        for net in tailnet.chain(own) {
            rules.push(rule(vec![Oif(true, iface), Saddr(net)], Return));
        }
        match lan_sources(d) {
            Some(nets) => {
                for net in nets.iter().copied().filter(|n| family.contains(n)) {
                    rules.push(rule(vec![Oif(true, iface), Saddr(net)], Masquerade));
                }
            }
            None => rules.push(rule(vec![Oif(true, iface)], Masquerade)),
        }
    }
    rules
}

#[cold]
pub(super) fn chains(d: &Desired, family: Family) -> Vec<Chain<'_>> {
    use Match::{EstablishedReply, Iif, UdpDport};
    use Verdict::{Accept, Return};
    let iface = d.iface.as_str();
    // What we allow on an ndm interface goes on to ndm's ACLs, not past them.
    let allow = if d.managed { Return } else { Accept };
    let mut input = lo_rules(d, family);
    // Another instance's chain drops what is not from its TUN: ours must not drop its traffic.
    for other in &d.others {
        input.push(rule(vec![Iif(true, other.as_str())], Return));
    }
    input.push(rule(vec![Iif(true, iface)], allow));
    // Ahead of the CGNAT drop, unlike tailscaled: a peer behind carrier-grade NAT comes from
    // 100.64.0.0/10, and WireGuard and the relay authenticate what they take.
    for port in std::iter::once(d.listen_port).chain(d.relay_port) {
        input.push(rule(vec![Iif(false, iface), UdpDport(port)], Accept));
    }
    // The IPv6 flows of exits have our address too.
    if let Some(exits) = &d.exit_ifaces {
        input.push(rule(vec![Iif(true, exits), EstablishedReply], Return));
    }
    input.extend(forged_replies(d, family));
    input.extend(tailnet_drops(d, family));
    let forward = forward_rules(d, family, allow);
    let mut output = startup_rules(d, family, false);
    if d.managed {
        output.extend(snat_leak_guard(d, family));
    }
    output.push(rule(Vec::new(), Return));
    let mut chains = vec![
        filter_chain("input", "INPUT", 1, input),
        filter_chain("forward", "FORWARD", 2, forward),
        filter_chain("output", "OUTPUT", 3, output),
    ];
    if d.guard_only {
        chains.retain(|c| c.name == "output" || c.name == "forward");
        chains[0].rules = startup_rules(d, family, true);
        chains[0].rules.push(rule(Vec::new(), Return));
        return chains;
    }
    if d.masquerade(family) {
        // Kernels before 4.18 only NAT when a prerouting nat chain exists.
        chains.push(Chain {
            name: "prerouting",
            builtin: "PREROUTING",
            table: "nat",
            hook: 0,
            priority: -100,
            rules: Vec::new(),
        });
        chains.push(Chain {
            name: "postrouting",
            builtin: "POSTROUTING",
            table: "nat",
            hook: 4,
            priority: 100,
            rules: postrouting_rules(d, family),
        });
    }
    chains
}

#[cfg(test)]
fn script(d: &Desired) -> String {
    let mut out = String::new();
    for (family, name) in [(Family::V4, "# IPv4\n"), (Family::V6, "# IPv6\n")] {
        out.push_str(name);
        for table in ["filter", "nat"] {
            out.push_str(&iptables::script(d, family, table, false));
            out.push_str(&iptables::hooks(d, family, table));
        }
    }
    out
}

pub fn cancel_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (reader, writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    Ok((writer, reader))
}

pub(crate) fn cleanup(name: &str, desired: &Desired) -> io::Result<()> {
    if ermine_core::helper::remote() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    match name {
        "iptables" => iptables_backend()?.remove(desired),
        "nft" => nft::Nft::recovery()?.remove(desired),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const EXIT_INNER: &str = "ERMINE_EXIT_NETNS_TEST";

    #[test]
    fn exit_rules_load_into_the_kernel() -> io::Result<()> {
        if std::env::var_os(EXIT_INNER).is_some() {
            return exit_rules_in_namespace();
        }
        ermine_core::testing::in_user_namespace(
            "firewall::tests::exit_rules_load_into_the_kernel",
            EXIT_INNER,
            "1",
            "exit rules namespace test",
        )
    }

    fn exit_rules_in_namespace() -> io::Result<()> {
        let mut d = Desired::new("ermine0", 41641, &routing::Options::default());
        d.exit_node = true;
        d.own_scope = true;
        let Ok(mut nft) = nft_backend(&d, true) else {
            eprintln!("skipping: no nf_tables in the namespace");
            return Ok(());
        };
        let (cancel, _cancelled) = cancel_pair()?;
        // A tailnet with many subnets: one rule each, in one batch.
        let mut many = d.clone();
        many.exit_client = true;
        many.masquerade_v4 = true;
        many.accepted = (0..1000_u32)
            .map(|n| IpNet::new_assert(Ipv4Addr::from(0x0a00_0000 + n * 512).into(), 24))
            .collect();
        nft.apply(&many, &cancel)?;
        assert!(nft.present(&many)?);
        nft.apply(&d, &cancel)?;
        assert!(nft.present(&d)?);
        nft.remove(&d)?;
        beside_an_owned_table(&mut *nft, &cancel)
    }

    // Keeps a table as firewalld does: changes by others fail with EPERM.
    fn beside_an_owned_table(nft: &mut dyn Backend, cancel: &OwnedFd) -> io::Result<()> {
        use io::{BufRead as _, Read as _, Write as _};
        let d = Desired::new("ermine0", 41641, &routing::Options::default());
        assert!(!d.own_scope);
        let mut owner = match std::process::Command::new("nft")
            .arg("-i")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        {
            Ok(owner) => owner,
            Err(error) => {
                eprintln!("skipping: nft: {error}");
                return Ok(());
            }
        };
        let mut commands = owner.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
        writeln!(commands, "add table inet firewalld {{ flags owner; }}")?;
        writeln!(
            commands,
            "add chain inet firewalld guard {{ type filter hook forward priority 10; }}"
        )?;
        writeln!(commands, "list ruleset")?;
        let mut shown = io::BufReader::new(owner.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?);
        // By reference: nft dies once its output closes.
        let ready = shown
            .by_ref()
            .lines()
            .map_while(Result::ok)
            .any(|l| l.contains("policy accept"));
        let result = nft.apply(&d, cancel).and_then(|()| nft.present(&d));
        let alive = owner.try_wait()?.is_none();
        drop(commands);
        owner.wait()?;
        assert!(ready && alive, "nft -i did not hold the table");
        assert!(result?);
        nft.remove(&d)
    }

    fn iptables(args: &[&str]) -> bool {
        std::process::Command::new("iptables")
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn nft(command: &str) -> io::Result<String> {
        let out = std::process::Command::new("nft").arg(command).output()?;
        let error = String::from_utf8_lossy(&out.stderr);
        (out.status.success())
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
            .ok_or_else(|| io::Error::other(format!("nft {command}: {error}")))
    }

    const FLUSHED_INNER: &str = "ERMINE_FLUSHED_NFT_NETNS_TEST";

    #[test]
    fn nft_rules_flushed_by_others_are_missed() -> io::Result<()> {
        if std::env::var_os(FLUSHED_INNER).is_none() {
            if !resolved("nft").is_absolute() {
                eprintln!("skipping flushed nft rules test: no nft");
                return Ok(());
            }
            return ermine_core::testing::in_user_namespace(
                "firewall::tests::nft_rules_flushed_by_others_are_missed",
                FLUSHED_INNER,
                "1",
                "flushed nft rules test",
            );
        }
        let d = desired();
        let Ok(mut backend) = nft_backend(&d, true) else {
            eprintln!("skipping: no nf_tables in the namespace");
            return Ok(());
        };
        nft("add table inet host; \
             add chain inet host forward { type filter hook forward priority 0; }")?;
        let (_keep, cancel) = cancel_pair()?;
        for chain in [
            "inet host forward",
            "inet host ermine-forward",
            "ip ermine forward",
        ] {
            backend.apply(&d, &cancel)?;
            assert!(backend.present(&d)?, "{chain}");
            nft(&format!("flush chain {chain}"))?;
            assert!(!backend.present(&d)?, "{chain}");
        }
        backend.apply(&d, &cancel)?;
        // Without the family check the IPv4 rules, which come first, drop all IPv6.
        let rules = nft("list chain inet host ermine-forward")?;
        assert!(rules.contains("meta nfproto ipv4"), "{rules}");
        backend.remove(&d)
    }

    const HOOKED_INNER: &str = "ERMINE_HOOKED_IPTABLES_NETNS_TEST";

    // iptables cannot list its tables with our nft rules in them, so the guard's could not hold.
    #[test]
    fn the_startup_guard_stays_on_nft_once_in_the_iptables_tables() -> io::Result<()> {
        if std::env::var_os(HOOKED_INNER).is_none() {
            if !resolved("nft").is_absolute() || !iptables::nft_variant() {
                eprintln!("skipping hooked iptables tables test: needs nft and iptables-nft");
                return Ok(());
            }
            return ermine_core::testing::in_user_namespace(
                "firewall::tests::the_startup_guard_stays_on_nft_once_in_the_iptables_tables",
                HOOKED_INNER,
                "1",
                "hooked iptables tables test",
            );
        }
        let mut d = desired();
        d.startup = Some(Startup::default());
        if nft_backend(&d, true).is_err() {
            eprintln!("skipping: no nf_tables in the namespace");
            return Ok(());
        }
        assert!(iptables(&["-A", "FORWARD", "-j", "ACCEPT"]));
        nft("add table inet host; \
             add chain inet host input { type filter hook input priority 0; }")?;
        let (_keep, cancel) = cancel_pair()?;
        let mut backend = nft_backend(&d, false)?;
        apply(&mut backend, &d, &cancel)?;
        nft("delete table inet host")?;
        d.listen_port += 1;
        apply(&mut backend, &d, &cancel)?;
        assert!(backend.present(&d)?);
        let rules = nft("list ruleset")?;
        assert!(!rules.contains("jump ERMINE-"), "{rules}");
        backend.remove(&d)
    }

    const LATE_INNER: &str = "ERMINE_LATE_IPTABLES_NETNS_TEST";

    #[test]
    fn iptables_nft_tables_made_later_end_the_nft_backend() -> io::Result<()> {
        const TEST: &str = "firewall::tests::iptables_nft_tables_made_later_end_the_nft_backend";
        if std::env::var_os(LATE_INNER).is_none() {
            return ermine_core::testing::in_user_namespace(
                TEST,
                LATE_INNER,
                "1",
                "late iptables-nft namespace test",
            );
        }
        let d = Desired::new("ermine0", 41641, &routing::Options::default());
        let (cancel, cancelled) = cancel_pair()?;
        // The two reruns below already have the tables.
        if !forced().is_empty() || !iptables::nft_variant() {
            let Ok(mut nft) = nft_backend(&d, true) else {
                return Ok(());
            };
            apply(&mut nft, &d, &cancelled)?;
            assert_eq!(nft.name(), "nft");
            assert!(nft.present(&d)?);
            return nft.remove(&d);
        }
        let Ok(mut backend) = nft_backend(&d, false) else {
            eprintln!("skipping: no nf_tables in the namespace");
            return Ok(());
        };
        apply(&mut backend, &d, &cancelled)?;
        assert!(iptables(&["-A", "FORWARD", "-j", "ACCEPT"]));
        let mut own = d.clone();
        own.own_scope = true;
        apply(&mut backend, &own, &cancelled)?;
        assert_eq!(backend.name(), "nft");
        ermine_core::testing::run_child(TEST, "ERMINE_FIREWALL", "nft")?;
        ermine_core::testing::run_child(TEST, "PATH", "/nonexistent")?;
        assert!(!backend.present(&d)?);
        apply(&mut backend, &d, &cancelled)?;
        assert_eq!(backend.name(), "iptables");
        assert!(backend.present(&d)?);
        assert!(iptables(&["-S"]));
        drop(cancel);
        backend.remove(&d)
    }

    const PUBLISHED_INNER: &str = "ERMINE_PUBLISHED_PORT_NETNS_TEST";

    // A thread in its own network namespace, with one veth to ours.
    struct Space(std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>);
    impl Space {
        fn new(link: &str, config: &'static [&'static str]) -> io::Result<Self> {
            let (jobs, work) = std::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>();
            std::thread::spawn(move || work.into_iter().for_each(|job| job()));
            let space = Self(jobs);
            let task = space.run(|| {
                #[allow(unsafe_code)]
                // SAFETY: plain system call; only this thread moves.
                let moved = unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0;
                moved.then(|| std::fs::read_link("/proc/thread-self"))
            })?;
            let task = task.ok_or(io::ErrorKind::PermissionDenied)??;
            let task = task.file_name().unwrap_or_default().to_string_lossy();
            ip(&format!(
                "link add {link} type veth peer name peer netns {task}"
            ))?;
            space.run(|| config.iter().try_for_each(|line| ip(line)))??;
            Ok(space)
        }
        fn run<T: Send + 'static>(
            &self,
            job: impl FnOnce() -> T + Send + 'static,
        ) -> io::Result<T> {
            let (tell, told) = std::sync::mpsc::channel();
            let job = move || {
                let _ = tell.send(job());
            };
            let _ = self.0.send(Box::new(job));
            told.recv().map_err(io::Error::other)
        }
        fn connects(&self, to: &str, millis: u64) -> io::Result<bool> {
            let to: SocketAddr = to.parse().map_err(io::Error::other)?;
            let limit = std::time::Duration::from_millis(millis);
            self.run(move || std::net::TcpStream::connect_timeout(&to, limit).is_ok())
        }
        fn reaches(&self, to: &str) -> io::Result<bool> {
            self.connects(to, 20_000)
        }
        // A short wait: it always runs out.
        fn is_kept_from(&self, to: &str) -> io::Result<bool> {
            Ok(!self.connects(to, 300)?)
        }
    }

    fn ip(line: &str) -> io::Result<()> {
        let out = std::process::Command::new("ip")
            .args(line.split_whitespace())
            .output()?;
        let error = String::from_utf8_lossy(&out.stderr);
        (out.status.success())
            .then_some(())
            .ok_or_else(|| io::Error::other(format!("ip {line}: {error}")))
    }

    #[test]
    fn a_published_container_port_is_open_to_the_tunnel() -> io::Result<()> {
        if std::env::var_os(PUBLISHED_INNER).is_some() {
            return published_port_in_namespace();
        }
        for tool in ["ip", "nft"] {
            if !resolved(tool).is_absolute() {
                eprintln!("skipping published port namespace test: no {tool}");
                return Ok(());
            }
        }
        ermine_core::testing::in_user_namespace(
            "firewall::tests::a_published_container_port_is_open_to_the_tunnel",
            PUBLISHED_INNER,
            "1",
            "published port namespace test",
        )
    }

    fn published_port_in_namespace() -> io::Result<()> {
        let peer = Space::new(
            "ermine0",
            &[
                "addr add 100.64.0.2/32 dev peer",
                "link set peer up",
                "route add 100.64.0.7/32 dev peer",
                "route add 10.9.0.0/24 via 100.64.0.7 dev peer onlink",
            ],
        )?;
        let container = Space::new(
            "docker0",
            &[
                "addr add 10.9.0.2/24 dev peer",
                "link set peer up",
                "route add default via 10.9.0.1",
            ],
        )?;
        // Another tailnet, where this host has the same address.
        let other = Space::new(
            "ermine1",
            &[
                "addr add 198.18.1.1/32 dev peer",
                "link set peer up",
                "route add 100.64.0.7/32 dev peer",
            ],
        )?;
        for line in [
            "addr add 100.64.0.7/32 dev ermine0",
            "link set ermine0 up",
            "route add 100.64.0.2/32 dev ermine0",
            "addr add 10.9.0.1/24 dev docker0",
            "link set docker0 up",
            "link set ermine1 up",
            "route add 198.18.1.1/32 dev ermine1",
        ] {
            ip(line)?;
        }
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
        let publish = "add table ip publish; \
            add chain ip publish pre { type nat hook prerouting priority -100; }; \
            add rule ip publish pre ip daddr 100.64.0.7 tcp dport 8080 dnat to 10.9.0.2:80; \
            add chain ip publish out { type nat hook output priority -100; }; \
            add rule ip publish out ip daddr 100.64.0.7 tcp dport 8080 dnat to 10.9.0.2:80; \
            add chain ip publish post { type nat hook postrouting priority 90; }; \
            add rule ip publish post oifname ermine1 snat to 100.64.0.7";
        let published = std::process::Command::new("nft").arg(publish).status()?;
        assert!(published.success());
        let _listener = container.run(|| std::net::TcpListener::bind("10.9.0.2:80"))??;
        let (port, direct) = ("100.64.0.7:8080", "10.9.0.2:80");
        assert!(peer.reaches(port)? && peer.reaches(direct)?);
        let _service = other.run(|| std::net::TcpListener::bind("198.18.1.1:80"))??;
        let host_reaches = || {
            let limit = std::time::Duration::from_secs(5);
            std::net::TcpStream::connect_timeout(&port.parse().unwrap(), limit).is_ok()
        };
        assert!(host_reaches() && container.reaches("198.18.1.1:80")?);

        let mut d = Desired::new("ermine0", 41641, &routing::Options::default());
        own_of(&mut d);
        d.others = vec!["ermine1".into()];
        let (_keep, cancel) = cancel_pair()?;
        for backend in [nft_backend(&d, true), iptables_backend()] {
            let mut backend = match backend {
                Ok(backend) => backend,
                Err(error) => {
                    eprintln!("skipping a backend: {error}");
                    continue;
                }
            };
            backend.apply(&d, &cancel)?;
            assert!(backend.present(&d)?, "{}", backend.name());
            assert!(peer.reaches(port)?, "{}", backend.name());
            assert!(peer.is_kept_from(direct)?, "{}", backend.name());
            assert!(host_reaches(), "{}", backend.name());
            assert!(
                container.reaches("198.18.1.1:80")?,
                "{} with another instance",
                backend.name()
            );
            backend.remove(&d)?;
        }
        Ok(())
    }

    const FORGED_INNER: &str = "ERMINE_FORGED_REPLY_NETNS_TEST";

    #[test]
    fn forged_replies_do_not_join_tunnel_flows() -> io::Result<()> {
        if std::env::var_os(FORGED_INNER).is_some() {
            return forged_replies_in_namespace();
        }
        for tool in ["ip", "nft"] {
            if !resolved(tool).is_absolute() {
                eprintln!("skipping forged reply namespace test: no {tool}");
                return Ok(());
            }
        }
        ermine_core::testing::in_user_namespace(
            "firewall::tests::forged_replies_do_not_join_tunnel_flows",
            FORGED_INNER,
            "1",
            "forged reply namespace test",
        )
    }

    // `wan` forges the answer of `server` before the real one.
    fn first_answer(
        client: &std::net::UdpSocket,
        tunnel: &Space,
        wan: &Space,
        server: &'static str,
    ) -> io::Result<String> {
        let limit = Some(std::time::Duration::from_secs(10));
        let real = tunnel.run(move || std::net::UdpSocket::bind(server))??;
        let forger = wan.run(move || std::net::UdpSocket::bind(server))??;
        real.set_read_timeout(limit)?;
        client.set_read_timeout(limit)?;
        client.send_to(b"ask", server)?;
        let mut buffer = [0; 16];
        let (_, seen) = real.recv_from(&mut buffer)?;
        forger.send_to(b"forged", seen)?;
        real.send_to(b"real", seen)?;
        let (n, _) = client.recv_from(&mut buffer)?;
        Ok(String::from_utf8_lossy(&buffer[..n]).into_owned())
    }

    // The peer, the exit, the LAN and the WAN around this host.
    fn forged_reply_network() -> io::Result<[Space; 4]> {
        let peer = Space::new(
            "ermine0",
            &[
                "addr add 198.18.0.5/32 dev peer",
                "addr add 2001:db8:5::5/128 dev peer nodad",
                "link set peer up",
                "route add default via 100.64.0.7 dev peer onlink",
                "route add default via fd7a:115c:a1e0::7 dev peer onlink",
            ],
        )?;
        let exit = Space::new(
            "opkgtun1",
            &[
                "addr add 2001:db8:6::6/128 dev peer nodad",
                "link set peer up",
                "route add default via 2001:db8:60::1 dev peer onlink",
            ],
        )?;
        let lan = Space::new(
            "lan0",
            &[
                "addr add 192.168.1.10/24 dev peer",
                "addr add 2001:db8:1::10/64 dev peer nodad",
                "link set peer up",
                "route add default via 192.168.1.1",
                "route add default via 2001:db8:1::1",
            ],
        )?;
        let wan = Space::new(
            "wan0",
            &[
                "addr add 203.0.113.66/24 dev peer",
                "addr add 198.18.0.5/32 dev peer",
                "addr add 2001:db8:3::66/64 dev peer nodad",
                "addr add 2001:db8:5::5/128 dev peer nodad",
                "addr add 2001:db8:6::6/128 dev peer nodad",
                "link set peer up",
                "route add default via 203.0.113.1",
                "route add default via 2001:db8:3::1",
            ],
        )?;
        for line in [
            "addr add 100.64.0.7/32 dev ermine0",
            "addr add fd7a:115c:a1e0::7/128 dev ermine0 nodad",
            "link set ermine0 up",
            "route add 198.18.0.5/32 dev ermine0 src 100.64.0.7",
            "route add 2001:db8:5::5/128 dev ermine0 src fd7a:115c:a1e0::7",
            "addr add 2001:db8:60::1/128 dev opkgtun1 nodad",
            "link set opkgtun1 up",
            "route add 2001:db8:6::6/128 dev opkgtun1",
            "addr add 192.168.1.1/24 dev lan0",
            "addr add 2001:db8:1::1/64 dev lan0 nodad",
            "link set lan0 up",
            "addr add 203.0.113.1/24 dev wan0",
            "addr add 2001:db8:3::1/64 dev wan0 nodad",
            "link set wan0 up",
        ] {
            ip(line)?;
        }
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
        std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1")?;
        std::fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", "2")?;
        // As for the exits on a Keenetic.
        nft("add table ip6 exits; \
             add chain ip6 exits post { type nat hook postrouting priority 90; }; \
             add rule ip6 exits post oifname opkgtun1 snat to fd7a:115c:a1e0::7")?;
        Ok([peer, exit, lan, wan])
    }

    fn forged_replies_in_namespace() -> io::Result<()> {
        let [peer, exit, lan, wan] = forged_reply_network()?;
        let v4 = "198.18.0.5:9999";
        let v6 = "[2001:db8:5::5]:9999";
        let ask = |own: bool, server: &'static str| {
            let any = if server == v4 { "0.0.0.0:0" } else { "[::]:0" };
            let client = if own {
                std::net::UdpSocket::bind(any)?
            } else {
                lan.run(move || std::net::UdpSocket::bind(any))??
            };
            first_answer(&client, &peer, &wan, server)
        };
        let flows = [(true, v4), (false, v4), (true, v6), (false, v6)];
        // Retries until the neighbours are resolved.
        for (own, server) in flows {
            let mut last = Ok(String::new());
            let wins = ermine_core::testing::within(std::time::Duration::from_secs(10), || {
                last = ask(own, server);
                last.as_ref().is_ok_and(|heard| heard == "forged")
            });
            assert!(wins, "{own} {server} {last:?}");
        }

        crate::testing::manage();
        let options = routing::Options {
            snat_lan: Some(Vec::new()),
            ..routing::Options::default()
        };
        let mut d = Desired::new("ermine0", 41641, &options);
        own_of(&mut d);
        let (_keep, cancel) = cancel_pair()?;
        for backend in [nft_backend(&d, true), iptables_backend()] {
            let mut backend = match backend {
                Ok(backend) => backend,
                Err(error) => {
                    eprintln!("skipping a backend: {error}");
                    continue;
                }
            };
            let name = backend.name();
            for managed in [false, true] {
                d.managed = managed;
                d.exit_ifaces = managed.then(|| "opkgtun+".into());
                backend.apply(&d, &cancel)?;
                assert!(backend.present(&d)?, "{name}");
                for (own, server) in flows {
                    assert_eq!(ask(own, server)?, "real", "{name} {own} {server}");
                }
            }
            // The IPv6 flows of exits have our address too.
            let server = "[2001:db8:6::6]:9999";
            let clients = [
                lan.run(|| std::net::UdpSocket::bind("[::]:0"))??,
                std::net::UdpSocket::bind("[::]:0")?,
            ];
            for client in clients {
                let heard = first_answer(&client, &exit, &wan, server);
                assert_eq!(heard?, "real", "{name} {client:?}");
            }
            backend.remove(&d)?;
        }
        Ok(())
    }

    const NATIVE_INNER: &str = "ERMINE_NATIVE_DROP_NETNS_TEST";

    #[test]
    fn a_native_input_drop_beside_iptables_nft_keeps_the_nft_backend() -> io::Result<()> {
        if std::env::var_os(NATIVE_INNER).is_some() {
            return native_drop_in_namespace();
        }
        if ["ip", "nft"].iter().any(|t| !resolved(t).is_absolute()) || !iptables::nft_variant() {
            eprintln!("skipping native drop namespace test: needs ip, nft and iptables-nft");
            return Ok(());
        }
        ermine_core::testing::in_user_namespace(
            "firewall::tests::a_native_input_drop_beside_iptables_nft_keeps_the_nft_backend",
            NATIVE_INNER,
            "1",
            "native drop namespace test",
        )
    }

    fn native_drop_in_namespace() -> io::Result<()> {
        let peer = Space::new(
            "ermine0",
            &[
                "addr add 100.64.0.2/32 dev peer",
                "link set peer up",
                "route add 100.64.0.7/32 dev peer",
            ],
        )?;
        for line in [
            "addr add 100.64.0.7/32 dev ermine0",
            "link set ermine0 up",
            "route add 100.64.0.2/32 dev ermine0",
        ] {
            ip(line)?;
        }
        let _listener = std::net::TcpListener::bind("100.64.0.7:80")?;
        let d = Desired::new("ermine0", 41641, &routing::Options::default());
        let (_keep, cancel) = cancel_pair()?;
        // In the second round the iptables tables are there before the backend is chosen.
        for table in ["inet host", "ip filter"] {
            let rules = format!(
                "add table {table}; \
                 add chain {table} input {{ type filter hook input priority 0; policy drop; }}"
            );
            let status = std::process::Command::new("nft").arg(rules).status()?;
            assert!(status.success());
            assert!(peer.is_kept_from("100.64.0.7:80")?);
            // Legacy tables, which this iptables cannot write, change nothing.
            let mut backend = choose(&d, true)?;
            apply(&mut backend, &d, &cancel)?;
            assert!(peer.reaches("100.64.0.7:80")?, "{table}");
            assert!(iptables(&["-A", "FORWARD", "-j", "ACCEPT"]));
            apply(&mut backend, &d, &cancel)?;
            assert!(peer.reaches("100.64.0.7:80")?, "{table}");
            assert_eq!(backend.name(), "nft");
            assert!(backend.present(&d)?);
            backend.remove(&d)?;
            let gone = std::process::Command::new("nft")
                .arg(format!("delete table {table}"))
                .status()?;
            assert!(gone.success());
        }
        Ok(())
    }

    #[test]
    fn translated_flows_to_the_own_address_pass_except_on_ndm() {
        let mut d = desired();
        d.advertised.clear();
        let accepts = |d: &Desired| script(d).matches("--ctorigdst").count();
        assert_eq!(accepts(&d), 0);
        own_of(&mut d);
        assert_eq!(accepts(&d), 6);
        for (family, own) in [
            (Family::V4, "100.64.0.7"),
            (Family::V6, "fd7a:115c:a1e0::7"),
        ] {
            let text = iptables::script(&d, family, "filter", false);
            let pair = format!(
                "-A ERMINE-FORWARD -i ermine0 -m conntrack --ctorigdst {own} -j ACCEPT\n\
                 -A ERMINE-FORWARD -i ermine0 -j DROP\n"
            );
            assert!(text.contains(&pair), "{text}");
        }
        d.managed = true;
        let text = script(&d);
        let mut forward = text.lines().filter(|l| l.starts_with("-A ERMINE-FORWARD"));
        assert!(!forward.any(|l| l.contains("--ctorigdst")), "{text}");
    }

    #[test]
    fn snat_lan_takes_only_private_sources_and_replies_from_an_uplink() {
        let mut d = Desired::new("ermine0", 41641, &routing::Options::default());
        d.lan_sources = Some(Vec::new());
        assert!(d.any_lan());
        d.uplinks = vec!["wan0".into()];
        let script = iptables::script(&d, Family::V4, "filter", false);
        let at = |text: &str| {
            script
                .find(text)
                .unwrap_or_else(|| panic!("{text}\n{script}"))
        };
        let dropped = at("-i wan0 -o ermine0 -j DROP");
        let replies = at("-i wan0 -o ermine0 -m conntrack");
        assert!(at("-i wan0 -o ermine0 -s 192.168.0.0/16 -j ACCEPT") < replies);
        assert!(replies < dropped);
        // Other links skip the conntrack match: the next rule accepts them.
        assert!(!script.contains("FORWARD -o ermine0 -m conntrack"));
        assert!(
            script.contains("-i wan0 -o ermine0 -j DROP\n-A ERMINE-FORWARD -o ermine0 -j ACCEPT\n")
        );
        assert!(iptables::script(&d, Family::V6, "filter", false).contains("-s fc00::/7"));
    }

    #[test]
    fn foreign_link_names_are_written_as_they_are_or_left_out() {
        let mut d = Desired::new("opkgtun0", 41641, &routing::Options::default());
        for name in ["wg@home", "vpn+x", "wg#1", "a,b"] {
            assert!(writable(name), "{name}");
            d.uplinks = vec![name.into()];
            assert!(d.check().is_ok(), "{name}");
        }
        for name in [
            "",
            "wg+",
            "-o",
            "!wg",
            "a\"b",
            "a'b",
            "a\\b",
            "a b",
            "w\u{fffd}",
        ] {
            assert!(!writable(name), "{name}");
        }
    }

    #[test]
    fn tools_are_found_on_path_once() {
        let sh = resolved("sh");
        assert!(sh.is_absolute() && sh.ends_with("sh"), "{}", sh.display());
        assert_eq!(resolved("sh"), sh);
        assert_eq!(
            resolved("ermine-absent-tool"),
            std::path::Path::new("ermine-absent-tool")
        );
        assert_eq!(resolved("/bin/true"), std::path::Path::new("/bin/true"));
    }

    pub(super) fn desired_for_tail() -> Desired {
        Desired::new("opkgtun0", 41641, &routing::Options::default())
    }

    fn own_of(d: &mut Desired) {
        d.own = vec![
            "100.64.0.7/32".parse().unwrap(),
            "fd7a:115c:a1e0::7/128".parse().unwrap(),
        ];
    }

    #[test]
    fn ndm_output_guard_drops_only_flows_natted_to_the_own_address() {
        let mut d = Desired::new("opkgtun0", 41641, &routing::Options::default());
        own_of(&mut d);
        let output = |d: &Desired, family| {
            chains(d, family)
                .into_iter()
                .find(|c| c.name == "output")
                .map_or(0, |c| c.rules.len())
        };
        assert_eq!(output(&d, Family::V4), 1, "only ndm zones get the guard");
        d.managed = true;
        d.exit_ifaces = Some("opkgtun+".into());
        assert_eq!(output(&d, Family::V4), 8);
        assert_eq!(output(&d, Family::V6), 8);
        let rules = snat_leak_guard(&d, Family::V4);
        assert_eq!(rules.last().map(|r| r.verdict), Some(Verdict::Drop));
        // Other flows leave after one match, just ahead of the drops.
        let skip = rules
            .iter()
            .position(|r| r.verdict == Verdict::Drop)
            .unwrap()
            - 1;
        assert_eq!(rules[skip].verdict, Verdict::Return);
        assert!(matches!(rules[skip].matches[..], [Match::ReplyDaddrNot(n)] if n == TAILNET_V4));
        // The startup guard ends in a drop: no such return there.
        let mut held = d.clone();
        held.startup = Some(Startup::default());
        let guard = chains(&held, Family::V4).remove(2).rules;
        let end = guard.iter().position(|r| r.matches.is_empty()).unwrap();
        assert_eq!(guard[end].verdict, Verdict::Drop);
        let has =
            |test: fn(&Match<'_>) -> bool| guard[..end].iter().any(|r| r.matches.iter().any(test));
        assert!(has(|m| matches!(m, Match::ReplyDaddr(_))));
        assert!(!has(|m| matches!(m, Match::ReplyDaddrNot(_))));
        let own4: IpNet = "100.64.0.7/32".parse().unwrap();
        assert!(rules.iter().any(|r| r.verdict == Verdict::Drop
            && matches!(r.matches[..], [Match::ReplyDaddr(n)] if n == own4)));
        // A flow a peer opened to our address replies to the peer: the original destination tells.
        assert!(rules.iter().any(|r| r.verdict == Verdict::Drop
            && matches!(r.matches[..],
                [Match::ReplyDaddr(t), Match::OrigDaddr(n)] if t == TAILNET_V4 && n == own4)));
        assert!(
            !rules
                .iter()
                .any(|r| r.matches.iter().any(|m| matches!(m, Match::Saddr(..))))
        );
        let v6 = snat_leak_guard(&d, Family::V6);
        let own6: IpNet = "fd7a:115c:a1e0::7/128".parse().unwrap();
        assert!(
            v6.iter()
                .any(|r| matches!(r.matches[..], [Match::ReplyDaddr(n)] if n == own6))
        );
        assert!(v6.iter().any(|r| matches!(
            r.matches[..],
            [Match::ReplyDaddr(t), Match::OrigDaddr(n)] if t == TAILNET_V6 && n == own6
        )));
        d.own.push("10.9.0.7/32".parse().unwrap());
        assert!(
            snat_leak_guard(&d, Family::V4)
                .iter()
                .all(|r| !matches!(r.matches[..], [Match::ReplyDaddrNot(_)])),
            "an own address outside the range reaches its drop"
        );
        d.own.clear();
        assert!(
            !snat_leak_guard(&d, Family::V4)
                .iter()
                .any(|r| r.verdict == Verdict::Drop)
        );
    }

    #[test]
    fn the_input_chain_trusts_lo_only_for_tailnet_sources() {
        let d = desired();
        for family in [Family::V4, Family::V6] {
            let input = chains(&d, family).remove(0);
            let net = if family == Family::V4 {
                TAILNET_V4
            } else {
                TAILNET_V6
            };
            let first: Vec<_> = input.rules.iter().take(2).collect();
            assert_eq!(first[0].verdict, Verdict::Accept);
            assert!(matches!(
                first[0].matches[..],
                [Match::Iif(true, "lo"), Match::Saddr(n)] if n == net
            ));
            assert_eq!(first[1].verdict, Verdict::Return);
            assert!(matches!(first[1].matches[..], [Match::Iif(true, "lo")]));
        }
    }

    #[test]
    fn replies_from_carrier_grade_nat_pass_the_input_drop() {
        let mut d = desired();
        d.advertised.clear();
        let input = chains(&d, Family::V4).remove(0);
        let at = |test: &dyn Fn(&Rule<'_>) -> bool| input.rules.iter().position(test);
        let from_cgnat = |r: &Rule<'_>| {
            r.matches
                .iter()
                .any(|m| matches!(m, Match::Saddr(n) if *n == TAILNET_V4))
        };
        let est = at(&|r| {
            from_cgnat(r)
                && r.matches
                    .iter()
                    .any(|m| matches!(m, Match::EstablishedReply))
        });
        let drop = at(&|r| from_cgnat(r) && r.verdict == Verdict::Drop);
        assert!(est.is_some() && est < drop);
        assert_eq!(input.rules[est.unwrap()].verdict, Verdict::Return);
        assert!(
            !input
                .rules
                .iter()
                .any(|r| r.matches.iter().any(|m| matches!(m, Match::OrigDaddr(_))))
        );
        // Only replies of flows we opened pass.
        own_of(&mut d);
        let input = chains(&d, Family::V4).remove(0);
        let est = input
            .rules
            .iter()
            .position(|r| {
                r.verdict == Verdict::Return
                    && r.matches
                        .iter()
                        .any(|m| matches!(m, Match::EstablishedReply))
            })
            .unwrap();
        assert!(
            !input
                .rules
                .iter()
                .any(|r| r.matches.iter().any(|m| matches!(m, Match::Established)))
        );
        let own4: IpNet = "100.64.0.7/32".parse().unwrap();
        let at = input
            .rules
            .iter()
            .position(|r| {
                r.verdict == Verdict::Drop
                    && r.matches
                        .iter()
                        .any(|m| matches!(m, Match::ReplyDaddr(x) if *x == own4))
                    && r.matches.iter().any(|m| matches!(m, Match::Iif(false, _)))
            })
            .unwrap();
        assert!(at < est);
        assert!(
            input.rules[at - 1].verdict == Verdict::Return
                && matches!(
                    input.rules[at - 1].matches[..],
                    [Match::ReplyDaddr(r), Match::OrigDaddr(o)] if r == own4 && o == own4
                )
        );
        d.cgnat_drop = false;
        let input = chains(&d, Family::V4).remove(0);
        assert!(!input.rules.iter().any(|r| {
            r.verdict == Verdict::Return
                && r.matches
                    .iter()
                    .any(|m| matches!(m, Match::EstablishedReply))
        }));
    }

    struct Egress<'a> {
        src: IpAddr,
        dst: IpAddr,
        tcp: Option<u16>,
        mark: u32,
        iif: &'a str,
        oif: &'a str,
    }

    fn blocked(d: &Desired, p: &Egress<'_>) -> bool {
        let family = if p.dst.is_ipv4() {
            Family::V4
        } else {
            Family::V6
        };
        startup_rules(d, family, !p.iif.is_empty())
            .iter()
            .find(|r| {
                r.matches.iter().all(|m| match *m {
                    Match::Iif(eq, name) => (p.iif == name) == eq,
                    Match::Oif(eq, name) => (p.oif == name) == eq,
                    Match::Saddr(net) => net.contains(&p.src),
                    Match::Daddr(net) => net.contains(&p.dst),
                    Match::TcpDport(port) => p.tcp == Some(port),
                    Match::Bypass => p.mark & MARK_MASK == routing::FWMARK,
                    Match::PolicyMark(value, mask) => p.mark & mask == value,
                    _ => false,
                })
            })
            .is_some_and(|r| r.verdict == Verdict::Drop)
    }

    #[test]
    fn startup_blocks_data_but_keeps_marked_control_and_tunnels() -> io::Result<()> {
        let mut d = desired();
        d.startup = Some(Startup::default());
        d.others = vec!["ermine1".into()];
        for (src, dst) in [
            ("192.0.2.2", "203.0.113.1"),
            ("2001:db8:1::2", "2001:db8:2::1"),
        ] {
            let mut p = Egress {
                src: src.parse().map_err(io::Error::other)?,
                dst: dst.parse().map_err(io::Error::other)?,
                tcp: Some(443),
                mark: 0,
                iif: "",
                oif: "wan0",
            };
            assert!(blocked(&d, &p));
            p.iif = "lan0";
            assert!(blocked(&d, &p));
            for slot in 0..ermine_core::instance::SLOTS {
                p.mark = ermine_core::instance::mark_of(slot);
                assert!(!blocked(&d, &p));
            }
            p.mark = FORWARD_MARK;
            assert!(blocked(&d, &p));
            p.mark = 0;
            p.iif = "ermine0";
            assert!(blocked(&d, &p));
            p.iif = "ermine1";
            assert!(!blocked(&d, &p));
            p.iif = "lan0";
            for name in ["lo", "ermine0", "ermine1"] {
                p.oif = name;
                assert!(!blocked(&d, &p));
            }
        }
        Ok(())
    }

    #[test]
    fn the_startup_guard_keeps_the_uplink_out_of_the_tunnel() {
        let mut d = desired();
        d.startup = Some(Startup::default());
        d.lan_sources = Some(Vec::new());
        d.uplinks = vec!["wan0".into()];
        for (iif, src, dst, stopped) in [
            ("wan0", "203.0.113.5", "100.64.0.9", true),
            ("wan0", "2001:db8::5", "fd7a:115c:a1e0::9", true),
            ("wan0", "192.168.1.2", "100.64.0.9", false),
            ("lan0", "203.0.113.5", "100.64.0.9", false),
        ] {
            let p = Egress {
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                tcp: Some(443),
                mark: 0,
                iif,
                oif: "ermine0",
            };
            assert_eq!(blocked(&d, &p), stopped, "{iif} {src}");
        }
    }

    #[test]
    fn the_startup_guard_serves_the_advertised_routes() {
        let mut d = desired();
        d.advertised = vec!["192.168.1.0/24".parse().unwrap()];
        d.startup = Some(Startup {
            lan: d.advertised.clone(),
            ..Startup::default()
        });
        let script = iptables::script(&d, Family::V4, "filter", false);
        let at = |text: &str| {
            script
                .find(text)
                .unwrap_or_else(|| panic!("{text}\n{script}"))
        };
        let from = "-A ERMINE-FORWARD -i ermine0 -d 192.168.1.0/24 -j";
        assert!(at(&format!("{from} MARK")) < at(&format!("{from} ACCEPT")));
        assert!(
            at(&format!("{from} ACCEPT")) < at("-A ERMINE-FORWARD -d 192.168.1.0/24 -j RETURN")
        );
        d.startup = Some(Startup {
            installed: [true; 2],
            ..Startup::default()
        });
        let script = iptables::script(&d, Family::V4, "filter", false);
        assert!(!script.contains(&format!("{from} ACCEPT")));
    }

    #[test]
    fn startup_control_exception_is_forwarded_tcp_to_the_configured_origin() -> io::Result<()> {
        let parse = |s: &str| s.parse().map_err(io::Error::other);
        let mut d = desired();
        d.startup = Some(Startup {
            control_sources: vec!["192.168.1.0/24".parse().map_err(io::Error::other)?],
            control: vec!["203.0.113.1:8443".parse().map_err(io::Error::other)?],
            ..Startup::default()
        });
        let mut p = Egress {
            src: parse("192.168.1.2")?,
            dst: parse("203.0.113.1")?,
            tcp: Some(8443),
            mark: 0,
            iif: "lan0",
            oif: "wan0",
        };
        assert!(!blocked(&d, &p));
        p.iif = "";
        assert!(blocked(&d, &p));
        p.iif = "lan0";
        p.tcp = None;
        assert!(blocked(&d, &p));
        p.tcp = Some(443);
        assert!(blocked(&d, &p));
        p.tcp = Some(8443);
        p.dst = parse("203.0.113.2")?;
        assert!(blocked(&d, &p));
        p.dst = parse("203.0.113.1")?;
        p.src = parse("198.51.100.2")?;
        assert!(blocked(&d, &p));
        Ok(())
    }

    #[test]
    fn startup_lan_and_ipv6_fallback_do_not_open_other_destinations() -> io::Result<()> {
        let mut d = desired();
        d.startup = Some(Startup {
            lan: vec![
                "192.168.1.0/24".parse().map_err(io::Error::other)?,
                "ff02::/16".parse().map_err(io::Error::other)?,
            ],
            ..Startup::default()
        });
        let mut p = Egress {
            src: "192.168.1.2".parse().map_err(io::Error::other)?,
            dst: "192.168.1.1".parse().map_err(io::Error::other)?,
            tcp: None,
            mark: 0,
            iif: "",
            oif: "lan0",
        };
        assert!(!blocked(&d, &p));
        p.dst = "192.168.2.1".parse().map_err(io::Error::other)?;
        assert!(blocked(&d, &p));
        d.startup
            .as_mut()
            .ok_or_else(|| io::Error::other("missing guard"))?
            .installed[0] = true;
        assert!(!blocked(&d, &p));
        p.dst = "2001:db8::1".parse().map_err(io::Error::other)?;
        assert!(blocked(&d, &p));
        p.dst = "ff02::1:ff00:1".parse().map_err(io::Error::other)?;
        assert!(!blocked(&d, &p));
        Ok(())
    }

    // Otherwise the router's own tailnet address could leave through the exceptions.
    #[test]
    fn the_startup_guard_drops_own_address_flows_before_its_exceptions() -> io::Result<()> {
        let mut d = Desired::new("opkgtun0", 41641, &routing::Options::default());
        own_of(&mut d);
        d.managed = true;
        d.exit_ifaces = Some("opkgtun+".into());
        d.others = vec!["opkgtun1".into()];
        d.startup = Some(Startup {
            lan: vec!["192.168.1.0/24".parse().map_err(io::Error::other)?],
            tunnels: vec!["opkgtun2".into(), "nwg0".into()],
            ..Startup::default()
        });
        for guard_only in [true, false] {
            d.guard_only = guard_only;
            let text = iptables::script(&d, Family::V4, "filter", false);
            let at = |line: &str| {
                text.lines()
                    .position(|l| l == line)
                    .ok_or_else(|| io::Error::other(format!("{line} missing:\n{text}")))
            };
            let own = at("-A ERMINE-OUTPUT -m conntrack --ctrepldst 100.64.0.7 -j DROP")?;
            assert!(at("-A ERMINE-OUTPUT -o opkgtun0 -j RETURN")? < own);
            assert!(at("-A ERMINE-OUTPUT -o opkgtun1 -j RETURN")? < own);
            // ermine's exit OpkgTuns, as the leak guard; a foreign VPN stays behind the drops,
            // and so does any other OpkgTun while the guard holds.
            assert!(at("-A ERMINE-OUTPUT -o opkgtun2 -j RETURN")? < own);
            assert!(own < at("-A ERMINE-OUTPUT -o nwg0 -j RETURN")?);
            assert!(own < at("-A ERMINE-OUTPUT -o opkgtun+ -j RETURN")?);
            assert!(own < at("-A ERMINE-OUTPUT -d 192.168.1.0/24 -j RETURN")?);
            let icmp = at(
                "-A ERMINE-OUTPUT -d 192.168.1.0/24 -p icmp -m conntrack --ctstate RELATED --ctdir REPLY -j RETURN",
            )?;
            assert!(icmp < own);
        }
        Ok(())
    }

    #[test]
    fn startup_preserves_other_exit_devices_and_scoped_forwarding() -> io::Result<()> {
        let mut d = desired();
        d.startup = Some(Startup {
            tunnels: vec!["opkgtun1".into()],
            bypasses: vec![(
                "192.168.1.2/32".parse().map_err(io::Error::other)?,
                "br-lan".into(),
                0xa0,
                u32::MAX,
            )],
            ..Startup::default()
        });
        let mut p = Egress {
            src: "192.168.1.2".parse().map_err(io::Error::other)?,
            dst: "203.0.113.1".parse().map_err(io::Error::other)?,
            tcp: None,
            mark: 0,
            iif: "br-lan",
            oif: "opkgtun1",
        };
        assert!(!blocked(&d, &p));
        p.oif = "wan0";
        assert!(blocked(&d, &p));
        p.mark = 0xa0;
        assert!(!blocked(&d, &p));
        p.iif = "tun0";
        assert!(blocked(&d, &p));
        p.iif = "br-lan";
        p.src = "192.168.1.3".parse().map_err(io::Error::other)?;
        assert!(blocked(&d, &p));
        Ok(())
    }

    pub fn desired() -> Desired {
        let options = routing::Options {
            advertise_routes: vec![IpNet::new_assert(Ipv4Addr::new(192, 168, 1, 0).into(), 24)],
            ..routing::Options::default()
        };
        Desired::new("ermine0", 41641, &options)
    }

    fn nat_rules(d: &Desired, family: Family, test: fn(&Rule<'_>) -> bool) -> usize {
        chains(d, family)
            .into_iter()
            .find(|c| c.name == "postrouting")
            .map_or(0, |c| c.rules.iter().filter(|r| test(r)).count())
    }

    // Path MTU discovery: only ICMP errors back to a flow's originator pass.
    #[test]
    fn the_leak_guard_lets_icmp_errors_through() {
        let options = routing::Options {
            exit_node: Some("exit".to_owned()),
            managed: true,
            ..routing::Options::default()
        };
        let mut d = Desired::new("opkgtun0", 41641, &options);
        own_of(&mut d);
        for (family, proto) in [(Family::V4, 1), (Family::V6, 58)] {
            let rules = snat_leak_guard(&d, family);
            let icmp = rules
                .iter()
                .position(|r| matches!(r.matches[..], [Match::IcmpRelated(p)] if p == proto));
            let drop = rules.iter().position(|r| r.verdict == Verdict::Drop);
            assert!(icmp.is_some() && icmp < drop, "{rules:?}");
        }
    }

    #[test]
    fn the_wireguard_port_is_open_to_carrier_grade_nat() {
        let mut d = desired();
        d.relay_port = Some(40000);
        let input = chains(&d, Family::V4).remove(0);
        let at = |test: &dyn Fn(&Rule<'_>) -> bool| input.rules.iter().position(test);
        let drop = at(&|r| r.verdict == Verdict::Drop);
        for port in [41641, 40000] {
            let open = at(&|r| {
                r.matches
                    .iter()
                    .any(|m| matches!(m, Match::UdpDport(p) if *p == port))
            });
            assert!(open.is_some() && open < drop, "{port}");
        }
    }

    #[test]
    fn routes_without_snat_keep_the_tailnet_source() {
        let home = IpNet::new_assert(Ipv4Addr::new(192, 168, 1, 0).into(), 24);
        let options = |exit: bool, managed: bool| routing::Options {
            advertise_routes: vec![home],
            advertise_exit_node: exit,
            no_snat_subnet_routes: true,
            managed,
            ..routing::Options::default()
        };
        let postrouting = |d: &Desired| -> Vec<(Vec<String>, Verdict)> {
            chains(d, Family::V4)
                .into_iter()
                .find(|c| c.name == "postrouting")
                .map_or_default(|c| {
                    c.rules
                        .iter()
                        .map(|r| {
                            (
                                r.matches.iter().map(|m| format!("{m:?}")).collect(),
                                r.verdict,
                            )
                        })
                        .collect()
                })
        };
        let d = Desired::new("ermine0", 41641, &options(false, false));
        assert!(!d.snat_routes && !d.masquerade_v4);
        assert_eq!(postrouting(&d), []);
        let d = Desired::new("ermine0", 41641, &options(true, false));
        let rules = postrouting(&d);
        assert_eq!(rules[0].1, Verdict::Return);
        assert!(rules[0].0.iter().any(|m| m.contains("192.168.1.0/24")));
        assert_eq!(rules[1], (vec!["Marked".to_owned()], Verdict::Masquerade));
        let d = Desired::new("opkgtun0", 41641, &options(true, true));
        let rules = postrouting(&d);
        let kept: Vec<_> = rules
            .iter()
            .take_while(|r| r.1 == Verdict::Accept)
            .collect();
        assert_eq!(kept.len(), 2, "{rules:?}");
        assert!(
            kept.iter()
                .all(|r| r.0.iter().any(|m| m.contains("192.168.1.0/24")))
        );
        let routes = managed_snat(&d, Family::V4);
        assert_eq!(routes.len(), 1);
        assert!(
            !routes[0]
                .matches
                .iter()
                .any(|m| matches!(m, Match::Daddr(_)))
        );
    }

    #[test]
    fn an_ndm_zone_never_gets_nf_tables() {
        let mut d = desired();
        d.managed = true;
        if let Ok(backend) = backend(&d) {
            assert_eq!(backend.name(), "iptables");
        }
    }

    #[test]
    fn an_ndm_interface_leaves_tunnel_traffic_to_ndm() {
        let options = routing::Options {
            advertise_exit_node: true,
            managed: true,
            ..routing::Options::default()
        };
        let d = Desired::new("opkgtun0", 41641, &options);
        let tunnel = |m: &Match<'_>| {
            matches!(
                m,
                Match::Iif(true, "opkgtun0") | Match::Oif(true, "opkgtun0") | Match::Marked
            )
        };
        for chain in chains(&d, Family::V4)
            .iter()
            .filter(|c| c.table == "filter")
        {
            for r in &chain.rules {
                if r.matches.iter().any(tunnel) {
                    assert!(
                        matches!(r.verdict, Verdict::Return | Verdict::Drop | Verdict::Mark),
                        "{r:?}"
                    );
                }
            }
        }
        assert!(chains(&d, Family::V4)[0].rules.iter().any(|r| matches!(
            r.matches[..],
            [Match::Iif(false, _), Match::UdpDport(41641)]
        ) && r.verdict == Verdict::Accept));
        {
            let s = script(&d);
            assert!(s.contains("-A ERMINE-INPUT -i opkgtun0 -j RETURN"), "{s}");
            assert!(
                s.contains("-A ERMINE-POSTROUTING ! -o opkgtun0 -s 100.64.0.0/10 -j MASQUERADE"),
                "{s}"
            );
            assert!(
                !s.contains("-i opkgtun0 -j ACCEPT") && !s.contains("-o opkgtun0 -j ACCEPT"),
                "{s}"
            );
        }
        let plain = Desired::new(
            "opkgtun0",
            41641,
            &routing::Options {
                managed: false,
                ..options
            },
        );
        assert!(script(&plain).contains("-A ERMINE-INPUT -i opkgtun0 -j ACCEPT"));
    }

    #[test]
    fn cgnat_drop_rule_follows_the_control_attribute() {
        fn drops(d: &Desired, family: Family, chain: &str) -> usize {
            let chains = chains(d, family);
            let chain = chains.iter().find(|c| c.name == chain);
            chain.map_or(0, |c| {
                let spoofed = |r: &&Rule<'_>| {
                    r.verdict == Verdict::Drop
                        && matches!(
                            r.matches[..],
                            [Match::Iif(false, _) | Match::Oif(true, _), Match::Saddr(_)]
                        )
                };
                c.rules.iter().filter(spoofed).count()
            })
        }
        let mut d = desired();
        for on in [true, false] {
            d.cgnat_drop = on;
            for chain in ["input", "forward"] {
                assert_eq!(
                    drops(&d, Family::V4, chain),
                    usize::from(on),
                    "{chain}, on: {on}"
                );
                assert_eq!(drops(&d, Family::V6, chain), 1, "{chain}, on: {on}");
            }
        }
        assert!(!script(&d).contains("-s 100.64.0.0/10 -j DROP"));
        let back: Desired = ermine_core::wire::decode(&ermine_core::wire::encode(&d)).unwrap();
        assert!(!back.cgnat_drop);
    }

    #[test]
    fn chromeos_vms_fall_through_ahead_of_the_cgnat_drop() {
        fn chromeos_vm(r: &Rule<'_>) -> bool {
            r.matches
                .iter()
                .any(|m| matches!(m, Match::Saddr(n) if *n == CHROMEOS_VM_V4))
        }
        let chromeos = |d: &Desired, family: Family| {
            let input = chains(d, family).remove(0);
            let at = input
                .rules
                .iter()
                .position(|r| chromeos_vm(r) && r.verdict == Verdict::Return);
            let drop = input.rules.iter().position(|r| r.verdict == Verdict::Drop);
            (at, drop)
        };
        let mut d = desired();
        d.advertised.clear();
        let (at, drop) = chromeos(&d, Family::V4);
        assert_eq!(at.map(|at| at + 2), drop);
        assert_eq!(chromeos(&d, Family::V6).0, None);
        assert!(
            chains(&d, Family::V4)
                .iter()
                .filter(|c| c.name != "input")
                .all(|c| !c.rules.iter().any(chromeos_vm))
        );
        d.cgnat_drop = false;
        assert_eq!(chromeos(&d, Family::V4), (None, None));
    }

    #[test]
    fn snat_lan_translates_what_goes_to_the_tailnet() {
        fn to_tailnet(r: &Rule<'_>) -> bool {
            r.matches.iter().any(|m| matches!(m, Match::Daddr(_)))
        }
        fn masquerades(r: &Rule<'_>) -> bool {
            r.verdict == Verdict::Masquerade
        }
        fn from_anywhere(r: &Rule<'_>) -> bool {
            r.verdict == Verdict::Masquerade
                && r.matches.iter().all(|m| matches!(m, Match::Oif(..)))
        }
        let lan = |nets: Vec<IpNet>, exit: Option<String>| {
            let options = routing::Options {
                snat_lan: Some(nets),
                exit_node: exit,
                ..routing::Options::default()
            };
            Desired::new("ermine0", 41641, &options)
        };
        let any = lan(Vec::new(), None);
        assert!(any.masquerade_v4 && any.masquerade_v6);
        assert_eq!(nat_rules(&any, Family::V4, to_tailnet), 0);
        assert_eq!(nat_rules(&any, Family::V4, from_anywhere), 1);
        let home = IpNet::new_assert(Ipv4Addr::new(192, 168, 1, 0).into(), 24);
        let scoped = lan(vec![home], None);
        assert!(scoped.masquerade_v4 && !scoped.masquerade_v6);
        assert_eq!(nat_rules(&scoped, Family::V4, to_tailnet), 0);
        assert_eq!(nat_rules(&scoped, Family::V4, from_anywhere), 0);
        assert_eq!(
            chains(&scoped, Family::V6)
                .iter()
                .filter(|c| c.name == "postrouting")
                .count(),
            0
        );
        let exit = lan(vec![home], Some("exit".to_owned()));
        assert_eq!(exit.lan_sources, Some(vec![home]));
        assert_eq!(nat_rules(&exit, Family::V4, from_anywhere), 0);
        assert!(exit.masquerade_v6);
        assert_eq!(nat_rules(&exit, Family::V6, from_anywhere), 0);
        let options = routing::Options {
            exit_node: Some("exit".to_owned()),
            ..routing::Options::default()
        };
        let mut client = Desired::new("ermine0", 41641, &options);
        assert_eq!(nat_rules(&client, Family::V4, to_tailnet), 1);
        assert_eq!(nat_rules(&client, Family::V4, masquerades), 1);
        client.exit_sources = vec![home];
        assert_eq!(nat_rules(&client, Family::V4, from_anywhere), 0);
        assert_eq!(nat_rules(&client, Family::V4, masquerades), 2);
        assert_eq!(nat_rules(&client, Family::V6, masquerades), 1);
        let options = routing::Options {
            exit_node: Some("exit".to_owned()),
            exit_lan: Some(vec![home]),
            ..routing::Options::default()
        };
        let named = Desired::new("ermine0", 41641, &options);
        assert_eq!(named.exit_sources, [home]);
        let options = routing::Options {
            exit_node: Some("exit".to_owned()),
            lan_nat_closed: true,
            ..routing::Options::default()
        };
        let closed = Desired::new("ermine0", 41641, &options);
        for family in [Family::V4, Family::V6] {
            assert_eq!(nat_rules(&closed, family, from_anywhere), 0);
            assert_eq!(
                nat_rules(&closed, family, |r| r.verdict == Verdict::Masquerade),
                1
            );
        }
        let options = routing::Options {
            advertise_exit_node: true,
            advertise_routes: vec![home],
            ..routing::Options::default()
        };
        let offer = Desired::new("ermine0", 41641, &options);
        assert_eq!(nat_rules(&offer, Family::V4, from_anywhere), 0);
        assert_eq!(
            nat_rules(&offer, Family::V4, |r| r.verdict == Verdict::Masquerade),
            1
        );
    }

    #[test]
    fn the_lan_answers_peers_ahead_of_its_drops() {
        let options = routing::Options {
            exit_node: Some("exit".to_owned()),
            lan_segments: Some(vec!["br0".to_owned()]),
            ..routing::Options::default()
        };
        let text = script(&Desired::new("ermine0", 41641, &options));
        for net in ["100.64.0.0/10", "fd7a:115c:a1e0::/48"] {
            let replies = "-o ermine0 -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY";
            let pair = format!(
                "-A ERMINE-FORWARD {replies} -j ACCEPT\n\
                 -A ERMINE-FORWARD -o ermine0 -d {net} -j DROP\n"
            );
            assert!(text.contains(&pair), "{pair}{text}");
        }
    }

    #[test]
    fn snat_lan_keeps_the_addresses_of_routes_without_snat() {
        let options = routing::Options {
            snat_lan: Some(Vec::new()),
            no_snat_subnet_routes: true,
            advertise_routes: vec!["192.168.1.0/24".parse().unwrap()],
            ..routing::Options::default()
        };
        let text = script(&Desired::new("ermine0", 41641, &options));
        let pair = "-A ERMINE-POSTROUTING -o ermine0 -s 192.168.1.0/24 -j RETURN\n\
                    -A ERMINE-POSTROUTING -o ermine0 -j MASQUERADE\n";
        assert!(text.contains(pair), "{text}");
    }

    #[test]
    fn an_exit_client_leaves_accepted_subnets_untranslated() {
        let site: IpNet = "10.5.0.0/16".parse().unwrap();
        let site6: IpNet = "fd00:5::/64".parse().unwrap();
        let client = |snat_lan: Option<Vec<IpNet>>, segments: Option<Vec<String>>| {
            let options = routing::Options {
                exit_node: Some("exit".to_owned()),
                lan_segments: segments,
                snat_lan,
                ..routing::Options::default()
            };
            let mut d = Desired::new("ermine0", 41641, &options);
            d.exit_sources = vec!["192.168.1.0/24".parse().unwrap()];
            d.accepted = vec![site, site6];
            d
        };
        let find = |d: &Desired, family, chain: &str, verdict| {
            chains(d, family)
                .iter()
                .find(|c| c.name == chain)
                .and_then(|c| {
                    c.rules.iter().position(|r| {
                        r.verdict == verdict
                            && matches!(r.matches[..], [Match::Oif(true, _), Match::Daddr(n)]
                                if n == site || n == site6)
                    })
                })
        };
        let plain = client(None, None);
        let ndm = client(None, Some(vec!["br0".to_owned()]));
        let open = client(Some(Vec::new()), Some(vec!["br0".to_owned()]));
        for family in [Family::V4, Family::V6] {
            for d in [&plain, &ndm] {
                assert!(find(d, family, "postrouting", Verdict::Return).is_some());
            }
            assert_eq!(find(&open, family, "postrouting", Verdict::Return), None);
            let tailnet = |d: &Desired| {
                chains(d, family)
                    .iter()
                    .filter(|c| c.name == "forward")
                    .flat_map(|c| &c.rules)
                    .any(|r| {
                        r.verdict == Verdict::Drop
                            && matches!(r.matches[..], [Match::Oif(true, _), Match::Daddr(n)]
                                if d.tailnet.contains(&n))
                    })
            };
            let only = |segments: Option<Vec<String>>| {
                let options = routing::Options {
                    lan_segments: segments,
                    snat_lan: Some(Vec::new()),
                    ..routing::Options::default()
                };
                Desired::new("ermine0", 41641, &options)
            };
            assert!(tailnet(&ndm) && !tailnet(&open) && !tailnet(&plain));
            assert!(!tailnet(&only(Some(vec!["br0".to_owned()]))));
            assert!(find(&ndm, family, "forward", Verdict::Drop).is_some());
            for d in [&plain, &open] {
                assert_eq!(find(d, family, "forward", Verdict::Drop), None);
            }
        }
        let translated = |r: &Rule<'_>| {
            r.verdict == Verdict::Masquerade && matches!(r.matches[0], Match::Oif(..))
        };
        let nat = chains(&plain, Family::V4);
        let nat = nat.iter().find(|c| c.name == "postrouting").unwrap();
        let at = find(&plain, Family::V4, "postrouting", Verdict::Return);
        assert!(at < nat.rules.iter().position(translated));
    }

    #[test]
    fn ndm_segments_masquerade_any_source_in_both_families() {
        let home: IpNet = "192.168.1.0/24".parse().unwrap();
        for (snat_lan, exit_node) in [(Some(Vec::new()), None), (None, Some("exit".to_owned()))] {
            let options = routing::Options {
                snat_lan,
                exit_node,
                advertise_routes: vec![home, "fd00:1::/64".parse().unwrap()],
                lan_ifaces: Some(vec!["br0".to_owned()]),
                managed: true,
                ..routing::Options::default()
            };
            let mut d = Desired::new("opkgtun0", 41641, &options);
            assert!(d.masquerade_v4 && d.masquerade_v6);
            assert_eq!(d.lan_ifaces.as_deref(), Some(&["br0".to_owned()][..]));
            d.exit_sources = vec![home];
            for family in [Family::V4, Family::V6] {
                let rules = chains(&d, family)
                    .into_iter()
                    .find(|c| c.name == "postrouting")
                    .map_or_default(|c| c.rules);
                let last = rules.last().expect("rules");
                assert_eq!(last.verdict, Verdict::Masquerade);
                assert!(matches!(last.matches[..], [Match::Oif(true, "opkgtun0")]));
                let returns = rules.iter().filter(|r| r.verdict == Verdict::Return);
                let kept = if d.lan_sources.is_some() { 1 } else { 3 };
                assert_eq!(returns.count(), kept, "{family:?}");
            }
            let outside = Desired::new(
                "ermine0",
                41641,
                &routing::Options {
                    managed: false,
                    ..options
                },
            );
            assert_eq!(outside.lan_ifaces, None);
        }
        let mut d = desired();
        d.lan_ifaces = Some(vec!["br0 -j".to_owned()]);
        assert!(d.check().is_err());
    }

    #[test]
    fn script_lists_rules() {
        let mut d = desired();
        d.exit_client = true;
        d.exit_sources = vec!["10.0.0.0/24".parse().unwrap()];
        let text = script(&d);
        for line in [
            "-A ERMINE-INPUT ! -i ermine0 -s 100.64.0.0/10 -j DROP",
            "-A ERMINE-FORWARD -i ermine0 -d 192.168.1.0/24 -j MARK --set-xmark 0x40000/0xff0000",
            "-A ERMINE-FORWARD -m mark --mark 0x40000/0xff0000 -j ACCEPT",
            "-A ERMINE-INPUT ! -i ermine0 -p udp -m udp --dport 41641 -j ACCEPT",
            "-A ERMINE-POSTROUTING -m mark --mark 0x40000/0xff0000 -j MASQUERADE",
            "-A ERMINE-POSTROUTING -o ermine0 -d fd7a:115c:a1e0::/48 -j RETURN",
            "-A ERMINE-POSTROUTING -o ermine0 -s fd7a:115c:a1e0::/48 -j RETURN",
            "-A ERMINE-POSTROUTING -o ermine0 -s 192.168.1.0/24 -j RETURN",
            "-A ERMINE-POSTROUTING -o ermine0 -s 10.0.0.0/24 -j MASQUERADE",
            "-A FORWARD -j ERMINE-FORWARD",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
        assert_eq!(text.matches("192.168.1.0/24").count(), 2);
        let mut bad = desired();
        bad.iface = "x\n-A".into();
        assert!(bad.check().is_err());
    }

    #[test]
    fn the_devices_of_exits_are_a_name_with_one_wildcard() {
        let mut d = desired();
        d.exit_ifaces = Some("opkgtun+".to_owned());
        assert!(d.check().is_ok());
        for bad in ["x -j ACCEPT", "x\n-A", "+", "x++"] {
            d.exit_ifaces = Some(bad.to_owned());
            assert!(d.check().is_err(), "{bad:?}");
        }
    }

    use std::sync::{Arc, Mutex};

    struct Fake(&'static str, i32, Arc<Mutex<Vec<&'static str>>>);
    impl Backend for Fake {
        fn name(&self) -> &'static str {
            self.0
        }
        fn apply(&mut self, _: &Desired, _: &OwnedFd) -> io::Result<()> {
            self.2
                .lock()
                .map_err(|_| io::Error::other("poisoned"))?
                .push(self.0);
            match self.1 {
                0 => Ok(()),
                errno => Err(io::Error::from_raw_os_error(errno)),
            }
        }
        fn present(&mut self, _: &Desired) -> io::Result<bool> {
            Ok(false)
        }
        fn remove(&mut self, _: &Desired) -> io::Result<()> {
            self.2
                .lock()
                .map_err(|_| io::Error::other("poisoned"))?
                .push("remove");
            Ok(())
        }
    }

    fn fallback_case(
        startup: bool,
        old_error: i32,
        new_error: i32,
        name: &str,
        trace: &[&str],
    ) -> io::Result<()> {
        let mut d = desired();
        d.startup = startup.then(Startup::default);
        let (_keep, cancel) = cancel_pair()?;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut backend: Box<dyn Backend + Send> =
            Box::new(Fake("nft", old_error, Arc::clone(&calls)));
        let result = apply_with(&mut backend, &d, &cancel, || {
            Ok(Box::new(Fake("iptables", new_error, Arc::clone(&calls))))
        });
        assert_eq!(
            result.is_ok(),
            old_error == libc::EOPNOTSUPP && new_error == 0,
            "startup: {startup}, {old_error}, {new_error}"
        );
        assert_eq!(backend.name(), name);
        assert_eq!(
            *calls.lock().map_err(|_| io::Error::other("poisoned"))?,
            trace
        );
        Ok(())
    }

    #[test]
    fn unsupported_nft_apply_falls_back() -> io::Result<()> {
        const NO_NFT: i32 = libc::EOPNOTSUPP;
        for (startup, old, new, name, trace) in [
            (
                false,
                NO_NFT,
                0,
                "iptables",
                &["nft", "iptables", "remove"][..],
            ),
            (false, libc::EPERM, 0, "nft", &["nft"]),
            (
                false,
                NO_NFT,
                libc::EPERM,
                "iptables",
                &["nft", "iptables", "remove", "iptables"],
            ),
            // The startup guard keeps the old one until the new one succeeds.
            (true, NO_NFT, 0, "iptables", &["nft", "iptables", "remove"]),
            (true, NO_NFT, libc::EPERM, "nft", &["nft", "iptables"]),
        ] {
            fallback_case(startup, old, new, name, trace)?;
        }
        Ok(())
    }

    // Another program replaced a table between the dump and the batch.
    #[test]
    fn a_chain_gone_once_is_no_reason_to_fall_back() -> io::Result<()> {
        let (_keep, cancel) = cancel_pair()?;
        let mut gone = false;
        let mut backend: Box<dyn Backend + Send> = Box::new(crate::testing::FakeBackend {
            name: "nft",
            apply: move || {
                if std::mem::replace(&mut gone, true) {
                    return Ok(());
                }
                Err(io::Error::from_raw_os_error(libc::ENOENT))
            },
            present: || Ok(false),
            repair: |_| Ok(None),
        });
        apply_with(&mut backend, &desired(), &cancel, || {
            Err(io::Error::other("no fallback wanted"))
        })?;
        assert_eq!(backend.name(), "nft");
        Ok(())
    }

    #[test]
    fn other_instances_tunnels_pass_before_the_spoof_drop() {
        let mut d = desired();
        d.others = vec!["ermine1".to_owned(), "tailscale0".to_owned()];
        assert!(d.check().is_ok());
        let text = script(&d);
        let at = |line: &str| text.find(line).unwrap_or_else(|| panic!("{line} missing"));
        let drop = at("-s 100.64.0.0/10 -j DROP");
        assert!(at("-A ERMINE-INPUT -i ermine1 -j RETURN") < drop);
        assert!(at("-A ERMINE-INPUT -i tailscale0 -j RETURN") < drop);
        d.others = vec!["bad/name".to_owned()];
        assert!(d.check().is_err());
    }
}
