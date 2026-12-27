//! Control maps and exit scopes, taken into the running resolver.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use tokio::sync::mpsc;

use super::super::forward::{Client, Resolver as Engine};
use super::super::zone::Zone;
use super::listen::Entry;
use super::{
    Cfg, DIRTY, Event, LATEST, Latest, REGISTER_V6, SERVICE_V4, SERVICE_V6, Service, own_service,
    service_entry, service_port, wake,
};
use crate::Hosts;
use crate::config::{DnsConfig, Https, Upstream};
use crate::router;

/// As tailscaled's `magicDNSAddrs`: a peer may not speak IPv6, so AAAA needs an IPv6-only
/// side or the `magicdns-aaaa` attribute.
fn served<'a>(view: &Hosts<'_>, nets: &'a [ipnet::IpNet]) -> impl Iterator<Item = IpAddr> + 'a {
    let has = |nets: &[ipnet::IpNet], v6| nets.iter().any(|n| n.addr().is_ipv6() == v6);
    let v6_only = has(view.addresses, true) && !has(view.addresses, false);
    let v4_only = !v6_only && !view.peer_aaaa && has(nets, false);
    nets.iter()
        .map(ipnet::IpNet::addr)
        .filter(move |ip| !(if ip.is_ipv6() { v4_only } else { v6_only }))
}

// What the last map gave, as a hash: a copy of every name would cost as much as the zone.
static APPLIED: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

fn digest(view: &Hosts<'_>) -> u64 {
    use std::hash::{BuildHasher as _, Hash as _, Hasher as _};
    static KEYS: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();
    let mut state = KEYS.get_or_init(Default::default).build_hasher();
    (view.config, view.self_name, view.addresses).hash(&mut state);
    (view.register_v6, view.peer_aaaa, view.exit_dns).hash(&mut state);
    (&view.peers, &view.subdomains).hash(&mut state);
    state.finish()
}

/// Rebuilds config and zone from a control snapshot; false when nothing DNS uses changed.
#[cold]
pub fn apply(view: &Hosts<'_>) -> bool {
    {
        let now = Some(digest(view));
        let mut applied = crate::lock(&APPLIED);
        if *applied == now {
            return false;
        }
        *applied = now;
    }
    REGISTER_V6.store(view.register_v6, Ordering::Relaxed);
    let built = build(view);
    *crate::lock(&LATEST) = Some(Box::new(built));
    DIRTY.store(true, Ordering::Release);
    wake();
    true
}

fn build(view: &Hosts<'_>) -> Latest {
    let mut cfg = view.config.cloned().unwrap_or_default();
    // The host's own servers are behind the exit node, or outside it.
    if let Some(at) = view.exit_dns
        && cfg.resolvers.is_empty()
    {
        cfg.fallback = vec![Upstream::Https(Arc::new(Https::proxy(at)))];
    }
    let all =
        || std::iter::once((view.self_name, view.addresses)).chain(view.peers.iter().copied());
    let hosts: Vec<(&str, Vec<IpAddr>)> = all()
        .map(|(name, nets)| (name, served(view, nets).collect()))
        .collect();
    let mut zone = Zone::new(&cfg, hosts.iter().map(|(n, a)| (*n, a.as_slice())));
    for (name, nets) in all().rev() {
        zone.add_reverse(name, nets.iter().map(ipnet::IpNet::addr));
    }
    cfg.extra = Vec::new();
    zone.cover_subdomains(&view.subdomains);
    let own = view.addresses.iter().map(ipnet::IpNet::addr).collect();
    (cfg, zone, own)
}

pub fn service_addresses(view: &Hosts<'_>) -> Vec<ipnet::IpNet> {
    service_addresses_for(
        view,
        crate::serves_service(),
        crate::config::exit_dns_enabled(),
    )
}

fn service_addresses_for(
    view: &Hosts<'_>,
    holds_service: bool,
    exit_dns: bool,
) -> Vec<ipnet::IpNet> {
    // Peer names are served whenever control sent a DNS config, as tailscaled does.
    let names = !view.self_name.is_empty();
    if !(view.config.is_some_and(|c| names || c.serving()) || exit_dns) || !holds_service {
        return Vec::new();
    }
    let mut out = Vec::new();
    if view.addresses.iter().any(|a| a.addr().is_ipv4()) {
        out.push(ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert(SERVICE_V4, 32)));
    }
    if view.addresses.iter().any(|a| a.addr().is_ipv6()) {
        out.push(ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
            SERVICE_V6, 128,
        )));
    }
    out
}

impl Service {
    /// Takes new exit scopes: closes what carried a retired mark, then fits the listeners.
    async fn take_scopes(
        &mut self,
        events: &mut mpsc::Receiver<Event>,
        held: &mut Vec<(Client, Vec<u8>)>,
    ) -> bool {
        let (generation, published) = crate::config::exit_scopes();
        if generation == self.scope_generation {
            return false;
        }
        if self.scopes.iter().any(|old| {
            !published
                .iter()
                .any(|s| s.port == old.port && s.mark == old.mark)
        }) {
            if let Some(e) = self.engine.as_mut() {
                e.abort(Instant::now(), &mut self.net);
            }
            self.net.retire_marked().await;
            // What the retired tasks left behind closes too; queries wait for the new scopes.
            while let Ok(event) = events.try_recv() {
                match event {
                    Event::Query(client, query) => held.push((client, query)),
                    Event::Resolv(want, result) => self.hooks.written(want, result, Instant::now()),
                    Event::Tcp { .. } | Event::Drain(_) | Event::Doh(_) => {}
                }
            }
        }
        self.scope_generation = generation;
        self.scopes = published;
        let scopes = &self.scopes;
        let retired: Vec<u16> = self
            .net
            .listeners
            .extract_if(.., |e| {
                e.exit
                    && !(ermine_core::instance::holds_service()
                        && scopes.iter().any(|s| s.port == e.want.port()))
            })
            .map(|e| e.want.port())
            .collect();
        // Their queries would otherwise go out unscoped, through the WAN.
        for c in self
            .net
            .conns
            .extract_if(.., |c| retired.contains(&c.client.dst.port()))
        {
            c.task.abort();
        }
        held.retain(|(c, _)| !retired.contains(&c.dst.port()));
        if ermine_core::instance::holds_service() {
            for scope in &*self.scopes {
                for ip in [IpAddr::V4(SERVICE_V4), IpAddr::V6(SERVICE_V6)] {
                    for tcp in [false, true] {
                        let addr = SocketAddr::new(ip, scope.port);
                        if self
                            .net
                            .listeners
                            .iter()
                            .any(|e| e.want == addr && e.tcp == tcp)
                        {
                            continue;
                        }
                        let mut entry = Entry::new(addr, tcp, None, Instant::now());
                        entry.exit = true;
                        self.net.listeners.push(entry);
                    }
                }
            }
        }
        if self.engine.is_none() && !self.scopes.is_empty() {
            self.engine = Some(Engine::new(DnsConfig::default(), Zone::default()));
        }
        true
    }

    fn take_map(&mut self) -> bool {
        if !DIRTY.swap(false, Ordering::Acquire) {
            return false;
        }
        let Some(b) = crate::lock(&LATEST).take() else {
            return false;
        };
        let (cfg, zone, addresses) = *b;
        self.cfg = Some(Cfg::new(&cfg, &zone));
        if !ermine_core::instance::holds_service() {
            let router = self.hooks.router_owns_port();
            let wanted = if crate::accept_dns() {
                own_service(&addresses, service_port(router))
            } else {
                Vec::new()
            };
            let have: Vec<SocketAddr> = self
                .net
                .listeners
                .iter()
                .filter(|e| e.service && !e.tcp)
                .map(|e| e.want)
                .collect();
            if wanted != have {
                self.net.listeners.retain(|e| !e.service);
                for &addr in &wanted {
                    for tcp in [false, true] {
                        self.net
                            .listeners
                            .push(service_entry(addr, tcp, self.start, router));
                    }
                }
                self.own = self.owned();
            }
        }
        // The peer API follows the node's addresses; a moved one closes its connections.
        let peers: Vec<IpAddr> = (addresses.iter().copied())
            .filter(|ip| crate::exit_iface().is_some() && super::super::zone::in_tailnet(*ip))
            .collect();
        let held = |e: &Entry| e.peer && peers.contains(&e.want.ip());
        let have = self.net.listeners.iter().filter(|e| e.peer);
        if have.clone().count() != peers.len() || !have.clone().all(held) {
            self.net.listeners.retain(|e| !e.peer || held(e));
            for c in self.net.peers.drain(..) {
                c.task.abort();
            }
            for &ip in &peers {
                if !self
                    .net
                    .listeners
                    .iter()
                    .any(|e| e.peer && e.want.ip() == ip)
                {
                    self.net.listeners.push(Entry::peer(ip, self.start));
                }
            }
        }
        if let Some(e) = self.engine.as_mut() {
            e.update(cfg, zone);
        } else {
            self.engine = Some(Engine::new(cfg, zone));
        }
        let now = Instant::now();
        for e in &mut self.net.listeners {
            e.reset(now);
        }
        true
    }

    pub(super) async fn refresh(
        &mut self,
        events: &mut mpsc::Receiver<Event>,
        held: &mut Vec<(Client, Vec<u8>)>,
    ) {
        let scopes = self.take_scopes(events, held).await;
        let changed = self.take_map() || scopes;
        let now = Instant::now();
        if router::CHANGED.swap(false, Ordering::AcqRel) {
            self.rebind = Some(now);
        }
        if changed {
            if let Some(e) = self.engine.as_mut() {
                e.set_own(self.own.clone());
                e.set_scopes(&self.scopes);
                self.net.doh.warm(e.https_upstreams(), now);
            }
            self.net.serving.send_if_modified(|serving| {
                let was = *serving;
                *serving = self.engine.is_some();
                was != *serving
            });
            self.rebind = Some(now);
            crate::config::acknowledge_exit_scopes(self.scope_generation);
        }
        self.net.drains.expire(now);
        if self.rebind.is_some_and(|at| now >= at) {
            // A written resolv.conf brings a rebind.
            if let Some(e) = self.engine.as_mut() {
                e.host_servers(crate::accept::original_servers());
            }
            for e in &mut self.net.listeners {
                e.bind(now);
            }
            let listeners = &self.net.listeners;
            crate::config::set_exit_bound(
                self.scopes
                    .iter()
                    .filter(|s| {
                        [false, true].iter().all(|tcp| {
                            listeners.iter().any(|e| {
                                e.exit
                                    && e.want == SocketAddr::new(IpAddr::V4(SERVICE_V4), s.port)
                                    && e.tcp == *tcp
                                    && e.bound.is_some()
                            })
                        })
                    })
                    .map(|s| s.port)
                    .collect(),
            );
            let port = |v6| {
                let open = |e: &&Entry| e.peer && e.bound.is_some() && e.want.is_ipv6() == v6;
                listeners.iter().find(open).map_or(0, |e| e.want.port())
            };
            crate::set_peer_ports(port(false), port(true));
            self.hooks.tick(&self.net.listeners, self.cfg.as_ref(), now);
            // Listener retries and resolv.conf failures; the router wakes us itself.
            let retry = self.hooks.retry_at();
            // Without IPv6 the node never gets the address; a new map binds at once.
            let v6 = REGISTER_V6.load(Ordering::Relaxed);
            self.rebind = self
                .net
                .listeners
                .iter()
                .filter(|e| v6 || e.want.is_ipv4() || !(e.service || e.exit))
                .filter_map(Entry::retry_at)
                .chain(retry)
                .min();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_map_without_dns_changes_is_not_applied_again() {
        let addresses = ["100.64.0.1/32".parse().unwrap()];
        let peer = ["100.64.0.2/32".parse().unwrap()];
        let moved = ["100.64.0.3/32".parse().unwrap()];
        let view = |name, allowed| Hosts {
            self_name: "me.ts.net.",
            addresses: &addresses,
            peers: vec![(name, allowed)],
            ..Hosts::default()
        };
        assert!(apply(&view("a.ts.net.", &peer)));
        assert!(!apply(&view("a.ts.net.", &peer)));
        assert!(apply(&view("b.ts.net.", &peer)));
        assert!(apply(&view("b.ts.net.", &moved)));
        let cfg = DnsConfig::default();
        assert!(apply(&Hosts {
            config: Some(&cfg),
            ..view("b.ts.net.", &moved)
        }));
        assert!(apply(&Hosts {
            config: Some(&cfg),
            exit_dns: Some(([100, 64, 0, 3], 8080).into()),
            ..view("b.ts.net.", &moved)
        }));
    }

    #[test]
    fn peers_answer_aaaa_and_names_below_theirs_only_when_told() {
        let nets = |list: &[&str]| -> Vec<ipnet::IpNet> {
            list.iter().map(|n| n.parse().unwrap()).collect()
        };
        let (dual, v6) = (
            nets(&["100.64.0.2/32", "fd7a:115c:a1e0::2/128"]),
            nets(&["fd7a:115c:a1e0::3/128"]),
        );
        let (me, me_v6) = (nets(&["100.64.0.1/32"]), nets(&["fd7a:115c:a1e0::1/128"]));
        let mut view = Hosts {
            self_name: "me.tail.ts.net.",
            addresses: &me,
            peers: vec![("dual.tail.ts.net.", &dual), ("v6.tail.ts.net.", &v6)],
            ..Hosts::default()
        };
        let of = |view: &Hosts<'_>, name: &str| {
            let name = crate::msg::Name::parse(name).unwrap();
            build(view).1.find(&name).cloned().unwrap_or_default()
        };
        let ips =
            |list: &[&str]| -> Vec<IpAddr> { list.iter().map(|ip| ip.parse().unwrap()).collect() };
        assert_eq!(of(&view, "dual.tail.ts.net"), ips(&["100.64.0.2"]));
        // Reverse lookups know every address.
        let zones = build(&view).1.reverse_zones();
        assert!(zones.iter().any(|z| z.label_count() == 14), "{zones:?}");
        assert_eq!(of(&view, "v6.tail.ts.net"), ips(&["fd7a:115c:a1e0::3"]));
        assert_eq!(of(&view, "a.b.dual.tail.ts.net"), ips(&[]));
        view.subdomains = vec!["dual.tail.ts.net."];
        assert_eq!(of(&view, "a.b.dual.tail.ts.net"), ips(&["100.64.0.2"]));
        assert_eq!(of(&view, "a.v6.tail.ts.net"), ips(&[]));
        view.peer_aaaa = true;
        assert_eq!(
            of(&view, "dual.tail.ts.net"),
            ips(&["100.64.0.2", "fd7a:115c:a1e0::2"])
        );
        (view.peer_aaaa, view.addresses) = (false, &me_v6);
        assert_eq!(of(&view, "dual.tail.ts.net"), ips(&["fd7a:115c:a1e0::2"]));
        // A name without an address of the right family still exists.
        view.peers.push(("v4.tail.ts.net.", &me));
        let v4 = crate::msg::Name::parse("v4.tail.ts.net").unwrap();
        assert_eq!(build(&view).1.find(&v4), Some(&Vec::new()));
    }

    #[test]
    fn the_exit_nodes_proxy_takes_names_without_a_tailnet_resolver() {
        let of = |json: &str, exit: Option<SocketAddr>| {
            let wire: crate::config::WireDns = serde_json::from_str(json).unwrap();
            let config = wire.convert();
            let built = build(&Hosts {
                config: Some(&config),
                exit_dns: exit,
                ..Hosts::default()
            });
            assert_eq!(built.0.routes, config.routes);
            (built.0.resolvers, built.0.fallback)
        };
        let udp = |ip: [u8; 4]| vec![Upstream::Udp((ip, 53).into())];
        let split = r#"{"Routes":{"corp.example":[{"Addr":"10.0.0.53"}]},
                        "FallbackResolvers":[{"Addr":"192.0.2.53"}]}"#;
        for at in ["100.64.0.9:8080", "100.64.0.8:8081"] {
            let (none, list) = of(split, at.parse().ok());
            let [Upstream::Https(h)] = &list[..] else {
                panic!("{list:?}")
            };
            assert_eq!((none, h.url()), (vec![], format!("http://{at}/dns-query")));
        }
        assert_eq!(of(split, None), (vec![], udp([192, 0, 2, 53])));
        let global = r#"{"Resolvers":[{"Addr":"192.0.2.54"}]}"#;
        let kept = of(global, "100.64.0.9:8080".parse().ok());
        assert_eq!(kept, (udp([192, 0, 2, 54]), vec![]));
    }

    #[test]
    fn exit_listeners_have_addresses_without_control_dns() {
        let addresses = [
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ];
        let hosts = Hosts {
            addresses: &addresses,
            ..Hosts::default()
        };
        assert_eq!(service_addresses_for(&hosts, true, true).len(), 2);
        assert_eq!(service_addresses_for(&hosts, true, false), []);
        assert_eq!(service_addresses_for(&hosts, false, true), []);
    }

    /// A live map with `MagicDNS` off still owns names: service address and router entry follow.
    #[test]
    fn names_without_proxied_still_need_the_resolver() {
        let cfg = serde_json::from_str::<crate::config::WireDns>(
            r#"{"Resolvers":[{"Addr":"https://dns.example/x","UseWithExitNode":true}],
                "ExitNodeFilteredSet":[".ts.net"]}"#,
        )
        .expect("json")
        .convert();
        let me: Vec<ipnet::IpNet> = vec!["100.65.0.7/32".parse().expect("net")];
        let peer: Vec<ipnet::IpNet> = vec!["100.64.0.48/32".parse().expect("net")];
        let view = Hosts {
            config: Some(&cfg),
            self_name: "me.tail.ts.net.",
            addresses: &me,
            peers: vec![("peer.tail.ts.net.", peer.as_slice())],
            ..Hosts::default()
        };
        let (cfg, zone, _) = build(&view);
        let info = Cfg::new(&cfg, &zone);
        assert!(info.serving && info.names && !info.proxied);
        // MagicDNSEnabled in status is control's Proxied.
        let on = serde_json::from_str::<crate::config::WireDns>(r#"{"Proxied":true}"#)
            .expect("json")
            .convert();
        assert!(Cfg::new(&on, &Zone::new(&on, [])).proxied);
        assert_eq!(service_addresses_for(&view, true, false).len(), 1);
        assert_eq!(service_addresses(&view), []);
        let none = Hosts {
            config: None,
            ..view
        };
        assert_eq!(service_addresses_for(&none, true, false), []);
    }
}
