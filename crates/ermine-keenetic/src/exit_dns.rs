//! Exit DNS: each served exit gets a listener, a path for "." and a backend that sends the DNS of
//! its hosts to the listener.
use super::{Policy, Runner, Snapshot, Spec, label, steers, tailnet_address};
use crate::kdns::backend::{self, ExitNat, NatTarget, Profile, ProfileWant};
use crate::kdns::env::{self, DnsProxy};
use crate::kdns::plan::{self, Capability, Choice, Engine, Env, ExitFact, ExitPlan, Facts, Mac};
use ermine_dns::config::ExitScope;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const BIND_GRACE: Duration = Duration::from_secs(5);
// For this long, config events are taken as the echo of our own profile writes.
const OWN_ECHO: Duration = Duration::from_secs(3);

struct Counting<'a> {
    inner: &'a mut dyn Runner,
    writes: usize,
}
impl Runner for Counting<'_> {
    fn tunnel_gone(&mut self) -> Result<bool, String> {
        self.inner.tunnel_gone()
    }
    fn run(&mut self, command: &str) -> Result<String, String> {
        if !command.starts_with("show ") {
            self.writes += 1;
        }
        self.inner.run(command)
    }
}

#[derive(Clone, Default)]
struct Read {
    components: Vec<String>,
    proxy: DnsProxy,
    hotspot: Vec<(Mac, String)>,
    lan: Vec<ipnet::IpNet>,
}

fn lan_prefixes(
    ndm: &mut dyn Runner,
    addresses: &[(u32, ipnet::IpNet)],
    devices: &mut crate::underlay::Devices,
    mut ifindex: impl FnMut(&str) -> Result<u32, String>,
) -> Result<Vec<ipnet::IpNet>, String> {
    let mut out = Vec::new();
    for iface in crate::underlay::parse(&ndm.run("show interface")?)
        .iter()
        .filter(|i| {
            i.up && i.link
                && matches!(i.security.as_str(), "private" | "protected")
                && !i.id.starts_with("OpkgTun")
        })
    {
        let index = if let Some((index, _)) = addresses
            .iter()
            .find(|(_, net)| Some(net.addr()) == iface.address.map(std::net::IpAddr::V4))
        {
            *index
        } else {
            devices
                .get(ndm, &iface.id, &mut |name| ifindex(name).ok())?
                .ok_or_else(|| format!("{}: no system-name or device", iface.id))?
                .1
        };
        for (_, prefix) in addresses
            .iter()
            .filter(|(i, p)| *i == index && p.prefix_len() != 0)
        {
            let prefix = prefix.trunc();
            if !out.contains(&prefix) {
                out.push(prefix);
            }
        }
    }
    Ok(out)
}

#[derive(Default)]
pub(super) struct ExitDns {
    slot: u8,
    read_at: Option<(usize, usize)>,
    read: Option<Read>,
    served: Vec<(u32, u32)>,
    pub(super) plans: Vec<ExitPlan>,
    pub(super) scopes: Vec<ExitScope>,
    profiles: Vec<Profile>,
    pub(super) nat: Vec<ExitNat>,
    pub(super) lines: Vec<String>,
    error: Option<String>,
    planned_at: Vec<(u16, Instant)>,
    last_plan: Option<Instant>,
    // Until then, config events are the echo of our own writes.
    echo_until: Option<Instant>,
    // An event of that time may be someone else's: read once afterwards.
    reread: bool,
}

// No policy host is in a tunnel.
fn lan_segments(proxy: &DnsProxy) -> impl Iterator<Item = &(String, plan::Filter)> {
    let segments = proxy.segments.iter();
    segments.filter(|(s, _)| !s.starts_with("OpkgTun"))
}

pub(super) fn facts(snapshot: &Snapshot) -> Facts {
    let Some(dns) = snapshot.self_node.dns.as_ref() else {
        return Facts::default();
    };
    Facts {
        globals: dns.resolvers.clone(),
        flagged: dns.exit_resolvers.clone(),
        fallback: dns.fallback.clone(),
    }
}

impl ExitDns {
    pub(super) fn new() -> Self {
        Self {
            slot: ermine_core::instance::slot(),
            ..Self::default()
        }
    }

    fn read_ndm(&mut self, ndm: &mut dyn Runner) -> Result<(), String> {
        let ndm = &mut crate::memo::Memo(ndm);
        let at = crate::events::settled_generations();
        let components = self.read.as_ref().map_or_else(
            || crate::probe::get().components.clone(),
            |r| r.components.clone(),
        );
        let read = (|| -> Result<Read, String> {
            Ok(Read {
                // Only a firmware update changes these.
                components,
                proxy: env::read_proxy(ndm)?,
                hotspot: env::read_hotspot(ndm)?,
                lan: lan_prefixes(
                    ndm,
                    &ermine_net::netlink::addresses().map_err(|e| e.to_string())?,
                    &mut crate::lock(&crate::underlay::DEVICES),
                    |name| ermine_net::netlink::ifindex(name).map_err(|e| e.to_string()),
                )?,
            })
        })();
        match read {
            Ok(read) => {
                self.read = Some(read);
                self.read_at = Some(at);
                self.error = None;
                Ok(())
            }
            // After a failed read, the last one still counts.
            Err(e) => {
                self.read_at = None;
                Err(format!("ndm unread: {}", crate::first_line(&e)))
            }
        }
    }

    fn env_of(&self, read: &Read) -> Env {
        let ours = |name: &str| backend::profile_exit(self.slot, name).is_some();
        let mut env = Env {
            capability: env::capability(&read.components, &read.proxy),
            user_profiles: read.proxy.profiles.iter().filter(|(p, _)| !ours(p)).count(),
            hosts: read
                .proxy
                .hosts
                .iter()
                .filter(|(_, f)| match f {
                    plan::Filter::Profile(p) => !ours(p),
                    plan::Filter::Preset(_) => true,
                })
                .cloned()
                .collect(),
            segments: lan_segments(&read.proxy).cloned().collect(),
        };
        // ndm keeps the assignments of an engine that is off, but nothing filters by them.
        if env.capability == Capability::Present(Engine::Off) {
            env.hosts.clear();
            env.segments.clear();
        }
        env
    }

    pub(super) fn plan(
        &mut self,
        ndm: &mut dyn Runner,
        snapshot: &Snapshot,
        specs: &[Spec],
        policies: &[Policy],
        now: Instant,
    ) -> Result<(), String> {
        if !ermine_core::instance::holds_service() {
            return Ok(());
        }
        self.last_plan = Some(now);
        for _ in 0..2 {
            if self.plan_once(ndm, snapshot, specs, policies, now)? {
                return Ok(());
            }
        }
        Err("DNS filter assignments keep changing; retrying".into())
    }

    #[allow(clippy::too_many_lines)] // Keep one planning pass together.
    fn plan_once(
        &mut self,
        ndm: &mut dyn Runner,
        snapshot: &Snapshot,
        specs: &[Spec],
        policies: &[Policy],
        now: Instant,
    ) -> Result<bool, String> {
        let steers = steers(policies, specs);
        let served: Vec<_> = specs
            .iter()
            .filter(|s| s.up)
            .filter_map(|spec| Some((spec.n, steers.iter().find(|s| s.n == spec.n)?.mark)))
            .collect();
        // Read only after an event that is not the echo of our writes.
        let at = crate::events::settled_generations();
        if served == self.served
            && self.echo_until.is_some_and(|until| now < until)
            && self.read_at.is_some_and(|(_, links)| links == at.1)
        {
            self.reread |= self.read_at != Some(at);
            self.read_at = Some(at);
        } else if std::mem::take(&mut self.reread) {
            self.read_at = None;
        }
        if (served != self.served || self.read_at != Some(at))
            && let Err(e) = self.read_ndm(ndm)
        {
            self.error = Some(e.clone());
            return Err(e);
        }
        self.served.clone_from(&served);
        let mut read = self.read.take().unwrap_or_default();
        let env = self.env_of(&read);
        let mut list = Vec::new();
        for &(n, mark) in &served {
            let Some(spec) = specs.iter().find(|s| s.n == n) else {
                continue;
            };
            let Some(peer) = snapshot.peers.iter().find(|p| p.id == spec.id) else {
                continue;
            };
            let names: Vec<&str> = policies
                .iter()
                .filter(|p| steers.iter().any(|s| s.n == n && s.mark == p.mark))
                .map(|p| p.name.as_str())
                .collect();
            list.push(ExitFact {
                n,
                mark,
                label: label(peer).to_owned(),
                hosts: read
                    .hotspot
                    .iter()
                    .filter(|(_, policy)| names.contains(&policy.as_str()))
                    .map(|(m, _)| *m)
                    .collect(),
                peer: tailnet_address(peer)
                    .zip(peer.dns_proxy)
                    .map(SocketAddr::from),
            });
        }
        let (plans, mut lines) = plan::decide_exits(&facts(snapshot), &env, self.slot, &list);
        let bound = ermine_dns::config::exit_bound();
        self.planned_at
            .retain(|(port, _)| plans.iter().any(|p| p.port == *port));
        for p in &plans {
            if !self.planned_at.iter().any(|(port, _)| *port == p.port) {
                self.planned_at.push((p.port, now));
            }
        }
        for (port, since) in &self.planned_at {
            if !bound.contains(port) && now.duration_since(*since) >= BIND_GRACE {
                lines.push(format!(
                    "listener :{port} is not bound; DNS of its exit's hosts fails until it is"
                ));
            }
        }
        self.scopes = plans
            .iter()
            .map(|p| ExitScope {
                port: p.port,
                mark: p.mark,
                proxy_dns: list.iter().any(|e| e.n == p.n && e.peer.is_some()),
                root: p.path.root(),
                lan: read.lan.clone(),
            })
            .collect();
        let written = self.write_profiles(ndm, &plans, &mut read.proxy);
        let moved = self.env_of(&read) != env;
        self.read = Some(read);
        if !written || moved {
            self.read_at = None;
            self.plans.clear();
            self.nat.clear();
            self.scopes.clear();
            return Ok(false);
        }
        let nat: Vec<ExitNat> = plans
            .iter()
            .map(|p| {
                let target = match &p.backend {
                    Choice::Filter(_, except) => {
                        if let Some(profile) = self.profiles.iter().find(|a| a.exit() == p.n) {
                            return ExitNat::served(profile, p.port, except);
                        }
                        // Its hosts keep the redirect until the profile verifies.
                        NatTarget::Policy(except.clone())
                    }
                    Choice::Nat(target) => target.clone(),
                };
                ExitNat {
                    n: p.n,
                    port: p.port,
                    target,
                }
            })
            .collect();
        if let Some(e) = &self.error {
            lines.push(e.clone());
        }
        for line in lines.iter().filter(|l| !self.lines.contains(l)) {
            tracing::info!("exit DNS: {line}");
        }
        self.lines = lines;
        self.plans = plans;
        self.nat = nat;
        Ok(true)
    }

    fn write_profiles(
        &mut self,
        ndm: &mut dyn Runner,
        plans: &[ExitPlan],
        have: &mut DnsProxy,
    ) -> bool {
        let mut ndm = Counting {
            inner: ndm,
            writes: 0,
        };
        let done = 'done: {
            for p in plans {
                let Choice::Filter(hosts, _) = &p.backend else {
                    continue;
                };
                let want = ProfileWant {
                    n: p.n,
                    port: p.port,
                    hosts: hosts.clone(),
                };
                self.profiles.retain(|a| a.exit() != p.n);
                match backend::apply(&mut ndm, self.slot, &want, have) {
                    Ok(Some(applied)) => self.profiles.push(applied),
                    Ok(None) => break 'done false,
                    Err(e) => {
                        self.error = Some(crate::first_line(&e));
                        self.read_at = None;
                    }
                }
            }
            true
        };
        if ndm.writes > 0 {
            self.wrote();
        }
        done
    }

    fn wrote(&mut self) {
        self.echo_until = Some(Instant::now() + OWN_ECHO);
    }

    pub(super) fn grace_due(&self) -> Option<Instant> {
        let bound = ermine_dns::config::exit_bound();
        self.planned_at
            .iter()
            .filter(|(port, _)| !bound.contains(port))
            .map(|(_, since)| *since + BIND_GRACE)
            .chain(self.echo_until.filter(|_| self.reread))
            .filter(|at| self.last_plan.is_none_or(|last| *at > last))
            .min()
    }

    fn filtered(&self, n: u32) -> bool {
        self.plans
            .iter()
            .any(|p| p.n == n && matches!(p.backend, Choice::Filter(..)))
    }
    pub(super) fn covered_profiles(
        &self,
        policies: &[Policy],
        specs: &[Spec],
    ) -> Vec<(String, Vec<u16>)> {
        let mut out = Vec::new();
        let steers = steers(policies, specs);
        let held = |n, host: Mac| {
            self.filtered(n) && self.profiles.iter().any(|p| p.exit() == n && p.holds(host))
        };
        let active = |mark| {
            steers
                .iter()
                .find(|s| s.mark == mark)
                .and_then(|s| self.nat.iter().find(|e| e.n == s.n))
        };
        // Served by its own filter's profile, not the policy's.
        let filtered_elsewhere = |host: Mac| {
            self.read.as_ref().is_some_and(|r| {
                lan_segments(&r.proxy).next().is_some()
                    || r.proxy.hosts.iter().any(|(h, _)| *h == host)
            })
        };
        for policy in policies {
            let Some(e) = active(policy.mark) else {
                continue;
            };
            let served = |h: &Mac| held(e.n, *h) || filtered_elsewhere(*h);
            let hosts: Vec<Mac> = self
                .read
                .iter()
                .flat_map(|r| &r.hotspot)
                .filter(|(_, name)| *name == policy.name)
                .map(|(host, _)| *host)
                .collect();
            let covered = match &e.target {
                NatTarget::Policy(except) => except.iter().all(served),
                NatTarget::Off => !hosts.is_empty() && hosts.iter().all(served),
            };
            if covered {
                out.push((policy.name.clone(), vec![e.port]));
            }
        }
        for p in &self.profiles {
            if let Some(e) = self.nat.iter().find(|e| e.n == p.exit())
                && steers.iter().any(|s| s.n == p.exit())
                && self.filtered(p.exit())
            {
                out.push((backend::profile_name(self.slot, p.exit()), vec![e.port]));
            }
        }
        let Some(read) = &self.read else { return out };
        let mut seen = Vec::new();
        for (_, filter) in &read.proxy.hosts {
            let name = match filter {
                plan::Filter::Preset(n) | plan::Filter::Profile(n) => n,
            };
            if seen.contains(&filter) || read.proxy.segments.iter().any(|(_, f)| f == filter) {
                continue;
            }
            seen.push(filter);
            let mut ports = Vec::new();
            let covered = read
                .proxy
                .hosts
                .iter()
                .filter(|(_, f)| f == filter)
                .all(|(host, _)| {
                    let Some(e) = read
                        .hotspot
                        .iter()
                        .find(|(h, _)| h == host)
                        .and_then(|(_, name)| policies.iter().find(|p| p.name == *name))
                        .and_then(|p| active(p.mark))
                    else {
                        return false;
                    };
                    if !ports.contains(&e.port) {
                        ports.push(e.port);
                    }
                    held(e.n, *host)
                        || matches!(&e.target, NatTarget::Policy(except) if !except.contains(host))
                });
            if covered && !ports.is_empty() {
                ports.sort_unstable();
                out.push((name.clone(), ports));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    pub(super) fn kept(&mut self, ndm: &mut dyn Runner) {
        let mut present: Vec<u32> = self
            .read
            .iter()
            .flat_map(|r| &r.proxy.profiles)
            .filter_map(|(name, _)| backend::profile_exit(self.slot, name))
            .chain(self.profiles.iter().map(Profile::exit))
            .collect();
        present.sort_unstable();
        present.dedup();
        let mut proxy = None;
        for n in present {
            if self.filtered(n) {
                continue;
            }
            let mut counted = Counting {
                inner: &mut *ndm,
                writes: 0,
            };
            let result = backend::remove(&mut counted, self.slot, n, &mut proxy);
            if counted.writes > 0 {
                self.wrote();
            }
            match result {
                Ok(()) => {
                    self.profiles.retain(|a| a.exit() != n);
                    if let Some(r) = &mut self.read {
                        let name = backend::profile_name(self.slot, n);
                        r.proxy.profiles.retain(|(p, _)| *p != name);
                        let gone = plan::Filter::Profile(name);
                        r.proxy.hosts.retain(|(_, filter)| *filter != gone);
                    }
                }
                Err(e) => {
                    self.error = Some(crate::first_line(&e));
                    self.read_at = None;
                }
            }
        }
    }

    /// The error of a profile write or removal that a later keep must retry.
    pub(super) fn owed(&self) -> Option<String> {
        self.error.clone().filter(|_| self.read_at.is_none())
    }

    pub(super) fn quiesce(&self) -> Result<(), String> {
        ermine_dns::config::quiesce_exit_scopes(&self.scopes).map_err(|e| e.to_string())
    }

    pub(super) fn retain_routes(&mut self, specs: &[Spec], policies: &[Policy]) {
        let routes = steers(policies, specs);
        self.plans
            .retain(|p| routes.iter().any(|r| r.n == p.n && r.mark == p.mark));
        self.scopes.retain(|s| {
            self.plans
                .iter()
                .any(|p| p.port == s.port && p.mark == s.mark)
        });
        self.nat
            .retain(|e| self.plans.iter().any(|p| p.n == e.n && p.port == e.port));
    }

    pub(super) fn activate(&self) {
        ermine_dns::config::set_exit_scopes(self.scopes.clone());
    }

    pub(super) fn stop(&mut self, ndm: &mut dyn Runner) -> Result<(), String> {
        self.scopes.clear();
        self.quiesce()?;
        self.plans.clear();
        self.nat.clear();
        self.error = None;
        self.kept(ndm);
        if let Some(e) = &self.error {
            tracing::warn!("exit DNS: {e}; the network helper's ledger removes what is left");
        }
        Ok(())
    }

    pub(super) fn serves(&self, n: u32) -> bool {
        self.served.iter().any(|(exit, _)| *exit == n)
    }

    pub(super) fn row_paths(&self) -> Vec<(u32, &'static str)> {
        self.plans.iter().map(|p| (p.n, p.path.name())).collect()
    }

    pub(super) fn rows(&self) -> Vec<super::DnsRow> {
        self.plans
            .iter()
            .map(|p| super::DnsRow {
                n: p.n,
                port: p.port,
                backend: p.backend.tag(),
                reason: p.reason.clone(),
                path: p.path.name(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::exit_plan;
    use super::*;

    #[test]
    fn failed_planning_does_not_allow_routing_to_advance() {
        let mut failed = crate::Script(|_: &str| Err("ndm unavailable".into()));
        let (policy, spec) = fixture();
        let mut dns = ExitDns::new();
        dns.scopes = vec![ExitScope {
            port: 1101,
            mark: policy.mark,
            proxy_dns: false,
            root: ermine_dns::config::ExitRoot::None,
            lan: vec![],
        }];
        let old = dns.scopes.clone();
        let snapshot = super::super::tests::snapshot(vec![]);
        assert!(
            dns.plan(&mut failed, &snapshot, &[spec], &[policy], Instant::now())
                .is_err()
        );
        assert_eq!(dns.scopes, old);
    }

    #[test]
    fn a_profile_that_could_not_be_removed_is_owed() {
        let mut dns = ExitDns::new();
        let mut read = Read::default();
        let name = backend::profile_name(0, 1);
        read.proxy.profiles.push((name.clone(), Vec::new()));
        let assigned = ([2, 0, 0, 0, 0, 1], plan::Filter::Profile(name));
        read.proxy.hosts.push(assigned);
        dns.read = Some(read);
        dns.read_at = Some(crate::events::settled_generations());
        let mut busy = crate::Script(|_: &str| Err("ndmc: timed out".into()));
        dns.kept(&mut busy);
        assert_eq!(dns.owed(), Some("ndmc: timed out".into()));
        dns.kept(&mut crate::Script(|_: &str| Ok(String::new())));
        assert!(dns.read.is_some_and(|r| r.proxy.hosts.is_empty()));
    }

    #[test]
    fn repair_retires_scopes_whose_mark_no_longer_reaches_the_exit() {
        let (policy, spec) = fixture();
        let mut dns = ExitDns::new();
        dns.plans = vec![exit_plan(
            policy.mark,
            Choice::Nat(NatTarget::Policy(vec![])),
        )];
        dns.scopes = vec![ExitScope {
            port: 1101,
            mark: policy.mark,
            proxy_dns: false,
            root: ermine_dns::config::ExitRoot::None,
            lan: vec![],
        }];
        dns.nat = vec![ExitNat {
            n: 1,
            port: 1101,
            target: NatTarget::Policy(vec![]),
        }];
        dns.retain_routes(&[spec], std::slice::from_ref(&policy));
        assert_eq!(dns.scopes.len(), 1);
        assert_eq!(dns.nat.len(), 1);
        dns.retain_routes(&[Spec { up: false, ..spec }], &[policy]);
        assert_eq!(dns.scopes, []);
        assert_eq!(dns.nat, []);
        assert_eq!(dns.plans, []);
    }
    const HOST: Mac = [2, 0, 0, 0, 0, 1];
    const OTHER: Mac = [2, 0, 0, 0, 0, 2];

    #[test]
    fn trusted_prefixes_follow_lan_interfaces_and_exclude_wan_and_exit_tunnels() {
        let mut ndm = crate::Script(|cmd: &str| {
            match cmd {
            "show interface" => Ok("interface, name = Home:\n id: Bridge0\n address: 192.168.1.1\n traits: Ip\n state: up\n link: up\n security-level: private\ninterface, name = Guest:\n id: Bridge1\n address: 192.168.2.1\n traits: Ip\n state: up\n link: up\n security-level: protected\ninterface, name = ISP:\n id: ISP\n address: 192.0.2.1\n traits: Ip\n state: up\n link: up\n security-level: public\ninterface, name = Exit:\n id: OpkgTun1\n address: 100.64.0.1\n traits: Ip\n state: up\n link: up\n security-level: private\n".into()),
            _ => Err(format!("unexpected: {cmd}")),
        }
        });
        let addresses = [
            (1, "192.168.1.1/24"),
            (1, "2001:db8:1::1/64"),
            (2, "192.168.2.1/24"),
            (2, "2001:db8:2::1/64"),
            (3, "192.0.2.1/24"),
            (3, "2001:db8:3::1/64"),
            (4, "100.64.0.1/32"),
            (4, "2001:db8:4::1/64"),
        ]
        .map(|(i, p)| (i, p.parse().unwrap()));
        let mut devices = crate::underlay::Devices::default();
        assert_eq!(
            lan_prefixes(&mut ndm, &addresses, &mut devices, |_| panic!(
                "address matched"
            ))
            .unwrap(),
            [
                "192.168.1.0/24",
                "2001:db8:1::/64",
                "192.168.2.0/24",
                "2001:db8:2::/64",
            ]
            .map(|p| p.parse::<ipnet::IpNet>().unwrap())
        );
        assert!(lan_prefixes(&mut ndm, &[], &mut devices, |_| panic!("no system-name")).is_err());
    }

    #[test]
    fn ipv6_only_lan_prefixes_use_the_ndm_system_name() {
        let mut ndm = crate::Script(|cmd: &str| {
            match cmd {
            "show interface" => Ok("interface, name = Home:\n id: Bridge0\n traits: Ip6\n state: up\n link: up\n security-level: private\n".into()),
            "show interface Bridge0 system-name" => Ok("system-name: br0".into()),
            _ => Err(format!("unexpected: {cmd}")),
        }
        });
        let addresses = [
            (7, "2001:db8:1::1/64".parse().unwrap()),
            (8, "2001:db8:2::1/64".parse().unwrap()),
        ];
        let mut devices = crate::underlay::Devices::default();
        assert_eq!(
            lan_prefixes(&mut ndm, &addresses, &mut devices, |name| {
                assert_eq!(name, "br0");
                Ok(7)
            })
            .unwrap(),
            ["2001:db8:1::/64".parse::<ipnet::IpNet>().unwrap()]
        );
        assert!(
            lan_prefixes(&mut ndm, &addresses, &mut devices, |_| Err(
                "no index".into()
            ))
            .is_err()
        );
    }

    fn counting(
        reads: &std::cell::Cell<usize>,
    ) -> crate::Script<impl FnMut(&str) -> Result<String, String> + '_> {
        crate::Script(|command: &str| {
            if command.starts_with("show ") {
                reads.set(reads.get() + 1);
            }
            Ok(String::new())
        })
    }

    fn fixture() -> (Policy, Spec) {
        use super::super::tests::{policy, spec};
        (policy("ExitPolicy", None, &["OpkgTun1"]), spec(1, true))
    }

    #[test]
    fn our_own_writes_coming_back_are_not_read_back() {
        use super::super::tests::{peer, snapshot};
        let (policy, spec) = fixture();
        let snapshot = snapshot(vec![peer(1, "exit", true)]);
        let mut dns = ExitDns::new();
        dns.read = Some(Read::default());
        dns.served = vec![(spec.n, policy.mark)];
        dns.read_at = Some(crate::events::settled_generations());
        let now = Instant::now();
        dns.echo_until = Some(now + OWN_ECHO);
        let reads = std::cell::Cell::new(0);
        let mut ndm = counting(&reads);
        let plan = |dns: &mut ExitDns, ndm: &mut dyn Runner| {
            let _ = dns.plan_once(ndm, &snapshot, &[spec], std::slice::from_ref(&policy), now);
        };
        let raise = |t| {
            crate::events::raise(t);
            crate::events::settle_generations();
        };
        raise(crate::events::NDNPROXY | crate::events::NETFILTER);
        plan(&mut dns, &mut ndm);
        assert_eq!(reads.get(), 0);
        raise(crate::events::LINK);
        plan(&mut dns, &mut ndm);
        assert!(reads.get() > 0);
        let read = reads.get();
        dns.echo_until = None;
        raise(crate::events::NDNPROXY);
        plan(&mut dns, &mut ndm);
        assert!(reads.get() > read);
    }

    #[test]
    fn a_profile_write_is_not_read_back_in_its_echo() {
        use super::super::tests::{peer, snapshot};
        let (policy, spec) = fixture();
        let snapshot = snapshot(vec![peer(1, "exit", true)]);
        let mut dns = ExitDns::new();
        dns.read = Some(Read {
            components: vec!["dns-filter".into()],
            ..Read::default()
        });
        let (mut reads, mut writes) = (0, Vec::new());
        let mut ndm = crate::Script(|command: &str| {
            if command == "show running-config" {
                reads += 1;
                return Ok(format!(
                    "ip hotspot\n    host 02:00:00:00:00:01 policy ExitPolicy\n!\ndns-proxy\n    filter engine public\n{}!\n",
                    writes.concat()
                ));
            }
            if let Some(line) = command.strip_prefix("dns-proxy ") {
                writes.push(format!("    {line}\n"));
            }
            Ok(String::new())
        });
        let now = Instant::now();
        let policies = std::slice::from_ref(&policy);
        assert!(
            dns.plan_once(&mut ndm, &snapshot, &[spec], policies, now)
                .unwrap()
        );
        crate::events::raise(crate::events::NDNPROXY);
        crate::events::settle_generations();
        assert!(
            dns.plan_once(&mut ndm, &snapshot, &[spec], policies, now)
                .unwrap()
        );
        assert_eq!((writes.len(), reads), (3, 3));
        assert!(dns.profiles[0].holds(HOST));
    }

    #[test]
    fn a_change_during_our_echo_is_read_once_afterwards() {
        use super::super::tests::{peer, snapshot};
        let (policy, spec) = fixture();
        let snapshot = snapshot(vec![peer(1, "exit", true)]);
        let now = Instant::now();
        let end = now + OWN_ECHO;
        let mut dns = ExitDns::new();
        dns.read = Some(Read::default());
        dns.served = vec![(spec.n, policy.mark)];
        dns.read_at = Some(crate::events::settled_generations());
        dns.echo_until = Some(end);
        let reads = std::cell::Cell::new(0);
        let mut ndm = counting(&reads);
        crate::events::raise(crate::events::NDNPROXY);
        crate::events::settle_generations();
        let mut plan = |dns: &mut ExitDns, at| {
            let policies = std::slice::from_ref(&policy);
            let _ = dns.plan_once(&mut ndm, &snapshot, &[spec], policies, at);
        };
        plan(&mut dns, now);
        assert_eq!(reads.get(), 0);
        assert_eq!(dns.grace_due(), Some(end));
        plan(&mut dns, end);
        let read = reads.get();
        assert!(read > 0);
        plan(&mut dns, end);
        assert_eq!(reads.get(), read);
    }

    #[test]
    fn events_that_have_not_settled_cost_no_read() {
        use super::super::tests::{peer, snapshot};
        let (policy, spec) = fixture();
        let snapshot = snapshot(vec![peer(1, "exit", true)]);
        let mut dns = ExitDns::new();
        dns.read = Some(Read::default());
        dns.served = vec![(spec.n, policy.mark)];
        dns.read_at = Some(crate::events::settled_generations());
        let reads = std::cell::Cell::new(0);
        let mut ndm = counting(&reads);
        for _ in 0..5 {
            crate::events::raise(crate::events::NETFILTER);
            let _ = dns.plan_once(
                &mut ndm,
                &snapshot,
                &[spec],
                std::slice::from_ref(&policy),
                Instant::now(),
            );
        }
        assert_eq!(reads.get(), 0);
        crate::events::settle_generations();
        for _ in 0..5 {
            let _ = dns.plan_once(
                &mut ndm,
                &snapshot,
                &[spec],
                std::slice::from_ref(&policy),
                Instant::now(),
            );
        }
        let read = reads.get();
        assert!((1..=4).contains(&read), "{read} reads");
    }

    #[test]
    fn changed_filter_assignments_stop_profile_writes() {
        let mut writes: Vec<String> = vec![];
        let mut ndm = crate::Script(|command: &str| {
            if command == "show running-config" {
                return Ok("dns-proxy\n    filter engine public\n    filter assign host preset 02:00:00:00:00:01 adguard-default\n!\n".into());
            }
            writes.push(command.into());
            Ok(String::new())
        });
        let mut dns = ExitDns::new();
        let mut proxy = env::dns_proxy("dns-proxy\n    filter engine public\n!\n");
        assert!(!dns.write_profiles(
            &mut ndm,
            &[exit_plan(1, Choice::Filter(vec![HOST], vec![]))],
            &mut proxy,
        ));
        assert!(writes.is_empty(), "{writes:?}");
        assert!(dns.profiles.is_empty());
        assert!(dns.read_at.is_none());
        assert_eq!(
            proxy.hosts,
            [(HOST, plan::Filter::Preset("adguard-default".into()))]
        );
    }

    #[test]
    fn replanning_preserves_new_host_and_segment_filters_before_redirects() {
        use super::super::tests::{peer, snapshot};
        let (policy, spec) = fixture();
        let snapshot = snapshot(vec![peer(1, "exit", true)]);
        for (assignment, target) in [
            (
                "    filter assign host preset 02:00:00:00:00:01 adguard-default\n",
                NatTarget::Policy(vec![HOST]),
            ),
            (
                "    filter assign interface preset Home adguard-default\n",
                NatTarget::Off,
            ),
        ] {
            for public in [false, true] {
                for change in [2, 3, 4] {
                    if !public && change == 4 {
                        continue;
                    }
                    let mut dns = ExitDns::new();
                    dns.read = Some(Read {
                        components: if public {
                            vec!["dns-filter".into()]
                        } else {
                            vec![]
                        },
                        ..Read::default()
                    });
                    dns.served = vec![(spec.n, policy.mark)];
                    dns.read_at = Some(crate::events::settled_generations());
                    dns.nat = vec![ExitNat {
                        n: 1,
                        port: 1101,
                        target: NatTarget::Policy(vec![]),
                    }];
                    let mut reads = 1;
                    let mut writes: Vec<String> = vec![];
                    let mut ndm = crate::Script(|command: &str| match command {
                        "show running-config" => {
                            reads += 1;
                            Ok(format!(
                                "ip hotspot\n    host 02:00:00:00:00:01 policy ExitPolicy\n!\ndns-proxy\n    filter engine public\n{}!\n",
                                if reads >= change { assignment } else { "" }
                            ))
                        }
                        "show version" => Ok(if public {
                            "components:\n    dns-filter".into()
                        } else {
                            String::new()
                        }),
                        c if c.starts_with("show ") => Ok(String::new()),
                        _ => {
                            writes.push(command.into());
                            Ok(String::new())
                        }
                    });
                    for _ in 0..4 {
                        let done = dns
                            .plan_once(
                                &mut ndm,
                                &snapshot,
                                &[spec],
                                std::slice::from_ref(&policy),
                                Instant::now(),
                            )
                            .unwrap();
                        if !done {
                            assert_eq!(dns.nat, []);
                        } else if dns.nat[0].target == target {
                            break;
                        } else {
                            crate::events::raise(crate::events::STATUS);
                            crate::events::settle_generations();
                        }
                    }
                    assert!(
                        writes.iter().all(|c| !c.contains("assign host")),
                        "{writes:?}"
                    );
                    assert_eq!(dns.nat[0].target, target);
                }
            }
        }
    }

    #[test]
    fn assignments_count_only_while_the_engine_is_on() {
        for (assignment, on) in [
            (
                "    filter assign host profile 02:00:00:00:00:01 Kids\n",
                NatTarget::Policy(vec![HOST]),
            ),
            (
                "    filter assign interface profile Home Kids\n",
                NatTarget::Off,
            ),
        ] {
            for (engine, target, bypass) in [
                ("", NatTarget::Policy(vec![]), false),
                ("    filter engine public\n", on.clone(), true),
                ("    filter engine nextdns\n", on.clone(), true),
            ] {
                let read = Read {
                    components: vec!["dns-filter".into()],
                    proxy: env::dns_proxy(&format!("dns-proxy\n{engine}{assignment}!\n")),
                    ..Read::default()
                };
                assert_eq!(read.proxy.hosts.len() + read.proxy.segments.len(), 1);
                let exit = ExitFact {
                    n: 1,
                    mark: 0x0fff_faaa,
                    label: "exit".into(),
                    hosts: vec![HOST],
                    peer: None,
                };
                let env = ExitDns::new().env_of(&read);
                let (plans, lines) = plan::decide_exits(&Facts::default(), &env, 0, &[exit]);
                assert_eq!(
                    plans[0].backend,
                    Choice::Nat(target),
                    "{engine}{assignment}"
                );
                assert_eq!(lines.iter().any(|l| l.contains("bypasses exit")), bypass);
            }
        }
    }

    #[test]
    fn a_tunnel_filter_keeps_the_redirect() {
        use super::super::tests::{peer, snapshot};
        let (policy, spec) = fixture();
        let snapshot = snapshot(vec![peer(1, "exit", true)]);
        let mut ndm = crate::Script(|command: &str| {
            Ok(match command {
                "show running-config" => "ip hotspot\n    host 02:00:00:00:00:01 policy ExitPolicy\n!\ndns-proxy\n    filter engine public\n    filter assign interface preset OpkgTun0 adguard-default\n!\n",
                _ => "",
            }
            .into())
        });
        let mut dns = ExitDns::new();
        // No dns-filter component, so no profile.
        dns.read = Some(Read::default());
        dns.plan_once(&mut ndm, &snapshot, &[spec], &[policy], Instant::now())
            .unwrap();
        let read = dns.read.as_ref().unwrap();
        assert_eq!(read.proxy.segments.len(), 1);
        assert_eq!(dns.nat[0].target, NatTarget::Policy(vec![]));
    }

    #[test]
    fn coverage_requires_each_host_and_current_backend() {
        let filter = plan::Filter::Profile("Kids".into());
        let (policy, spec) = fixture();
        let mut dns = ExitDns::new();
        dns.read = Some(Read {
            proxy: DnsProxy {
                hosts: vec![(HOST, filter.clone()), (OTHER, filter.clone())],
                ..DnsProxy::default()
            },
            hotspot: vec![(HOST, policy.name.clone()), (OTHER, policy.name.clone())],
            ..Read::default()
        });
        for (target, names) in [
            (NatTarget::Policy(vec![]), vec!["ExitPolicy", "Kids"]),
            // OTHER has a filter of its own.
            (NatTarget::Policy(vec![OTHER]), vec!["ExitPolicy"]),
            // An unfiltered host left out of the redirect would use the policy's profile.
            (NatTarget::Policy(vec![[2, 0, 0, 0, 0, 3]]), vec!["Kids"]),
            (NatTarget::Off, vec!["ExitPolicy"]),
        ] {
            dns.nat = vec![ExitNat {
                n: 1,
                port: 1101,
                target,
            }];
            let expected: Vec<_> = names
                .into_iter()
                .map(|n| (n.to_owned(), vec![1101]))
                .collect();
            assert_eq!(
                dns.covered_profiles(std::slice::from_ref(&policy), &[spec]),
                expected
            );
        }
        dns.nat[0].target = NatTarget::Policy(vec![]);
        assert_eq!(
            dns.covered_profiles(std::slice::from_ref(&policy), &[Spec { up: false, ..spec }]),
            Vec::<(String, Vec<u16>)>::new()
        );
        let read = dns.read.as_mut().unwrap();
        read.proxy.segments.push(("Home".into(), filter));
        assert_eq!(
            dns.covered_profiles(&[policy], &[spec]),
            [("ExitPolicy".into(), vec![1101])]
        );
    }

    #[test]
    fn a_segment_filter_covers_a_policy_only_if_it_has_hosts() {
        let (policy, spec) = fixture();
        let mut dns = ExitDns::new();
        dns.nat = vec![ExitNat {
            n: 1,
            port: 1101,
            target: NatTarget::Off,
        }];
        let covered = |dns: &ExitDns| {
            !dns.covered_profiles(std::slice::from_ref(&policy), &[spec])
                .is_empty()
        };
        let proxy = DnsProxy {
            segments: vec![(
                "Home".into(),
                plan::Filter::Preset("adguard-default".into()),
            )],
            ..DnsProxy::default()
        };
        dns.read = Some(Read {
            proxy: proxy.clone(),
            hotspot: vec![(HOST, policy.name.clone())],
            ..Read::default()
        });
        assert!(
            covered(&dns),
            "the filtered host never uses the policy's profile"
        );
        dns.read = Some(Read {
            proxy: proxy.clone(),
            ..Read::default()
        });
        assert!(!covered(&dns));
        let mut tunnel = proxy;
        tunnel.segments[0].0 = "OpkgTun0".into();
        dns.read = Some(Read {
            proxy: tunnel,
            hotspot: vec![(HOST, policy.name.clone())],
            ..Read::default()
        });
        assert!(!covered(&dns));
        dns.read = Some(Read {
            hotspot: vec![(HOST, policy.name.clone())],
            ..Read::default()
        });
        assert!(!covered(&dns));
    }

    #[test]
    fn verified_filter_receipts_cover_policy_exceptions() {
        let (policy, spec) = fixture();
        let profile = backend::apply(
            &mut backend::tests::Ndm::default(),
            0,
            &ProfileWant {
                n: 1,
                port: 1101,
                hosts: vec![HOST],
            },
            &mut DnsProxy::default(),
        )
        .unwrap()
        .unwrap();
        let mut dns = ExitDns::new();
        dns.nat = vec![ExitNat::served(&profile, 1101, &[])];
        dns.profiles.push(profile);
        dns.plans = vec![exit_plan(policy.mark, Choice::Filter(vec![HOST], vec![]))];
        assert_eq!(
            dns.covered_profiles(std::slice::from_ref(&policy), &[spec]),
            [
                ("ExitPolicy".into(), vec![1101]),
                ("ermine1".into(), vec![1101])
            ]
        );
        dns.profiles.clear();
        dns.nat = vec![ExitNat {
            n: 1,
            port: 1101,
            target: NatTarget::Policy(vec![HOST]),
        }];
        assert_eq!(
            dns.covered_profiles(std::slice::from_ref(&policy), &[spec]),
            Vec::<(String, Vec<u16>)>::new()
        );
        dns.read = Some(Read {
            proxy: DnsProxy {
                hosts: vec![(HOST, plan::Filter::Preset("adguard-default".into()))],
                ..DnsProxy::default()
            },
            ..Read::default()
        });
        assert!(
            dns.covered_profiles(std::slice::from_ref(&policy), &[spec])
                .iter()
                .any(|(name, _)| name == "ExitPolicy")
        );
        dns.plans.clear();
        dns.nat.clear();
        dns.read = None;
        assert_eq!(
            dns.covered_profiles(&[policy], &[spec]),
            Vec::<(String, Vec<u16>)>::new()
        );
    }
}
