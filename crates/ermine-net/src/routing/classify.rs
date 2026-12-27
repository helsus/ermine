//! The source classes of the router's own services, from what a routing pass saw.
use std::net::IpAddr;

use ermine_core::source::{Class, Table};
use ipnet::IpNet;

use crate::firewall;
use crate::netlink::RouteEntry;

const MAX_ROUTE_NETS: usize = 1024;

/// Classes by prefix and link: a link with a default route outside table `ours` is Wan; the
/// rest is Lan, or only the links in `lan` if that is known (Keenetic). Without `lan`, a link
/// of `wans` stays Wan when it loses its default route.
pub(super) fn classify(
    routes: &[RouteEntry],
    addresses: &[(u32, IpNet)],
    tunnels: &[u32],
    lan: Option<&[u32]>,
    wans: &[u32],
    ours: u32,
) -> Table {
    let wan: Vec<u32> = ermine_core::small::sorted_dedup(
        routes
            .iter()
            .filter(|r| r.table != ours && r.is_default() && !tunnels.contains(&r.oif))
            .map(|r| r.oif)
            .collect(),
    );
    let loopback = |index: u32| {
        addresses
            .iter()
            .any(|&(i, net)| i == index && net.addr().is_loopback())
    };
    let class_of = |index: u32| -> Option<Class> {
        if tunnels.contains(&index) {
            Some(Class::Tunnel)
        } else if loopback(index) {
            Some(Class::Local)
        } else if wan.contains(&index) || lan.is_none() && wans.contains(&index) {
            Some(Class::Wan)
        } else {
            match lan {
                Some(lan) => lan.contains(&index).then_some(Class::Lan),
                None => Some(Class::Lan),
            }
        }
    };
    let mut table = Table::default();
    for &(index, net) in addresses {
        table.own.push(net.addr());
        let Some(class) = class_of(index) else {
            continue;
        };
        if !table.links.iter().any(|&(i, _)| i == index) {
            table.links.push((index, class));
        }
        if class != Class::Local && !link_local(net.addr()) {
            table.nets.push((net.trunc(), class));
        }
    }
    // What is routed behind a link, in main or a per-WAN table, and subnets in ours. Covering
    // routes (0.0.0.0/1, 2000::/3) are not a link's sources. WAN routes go first: a WAN route lost
    // past the cap could admit WAN sources.
    let mut taken = 0;
    for wan_pass in [true, false] {
        for r in routes {
            let floor = if r.prefix.addr().is_ipv4() { 8 } else { 16 };
            if !r.is_unicast() || r.prefix.prefix_len() < floor || taken >= MAX_ROUTE_NETS {
                continue;
            }
            if let Some(class) = class_of(r.oif)
                && (class == Class::Wan) == wan_pass
                && class != Class::Local
                && (r.table != ours || class == Class::Tunnel)
                && !link_local(r.prefix.addr())
            {
                table.nets.push((r.prefix.trunc(), class));
                taken += 1;
            }
        }
    }
    table.nets.push((firewall::TAILNET_V4, Class::Tunnel));
    table.nets.push((firewall::TAILNET_V6, Class::Tunnel));
    table.links.sort_unstable_by_key(|&(i, _)| i);
    table.own = ermine_core::small::sorted_dedup(table.own);
    table.nets.sort_unstable_by_key(|&(n, c)| (n, c as u8));
    table.nets.dedup();
    table
}

fn link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{entry, ip, net};

    const MAIN: u32 = 254;
    const OURS: u32 = 52;
    const TUN: u32 = 9;
    const LAN: u32 = 2;
    const WAN: u32 = 3;

    fn addresses() -> Vec<(u32, IpNet)> {
        vec![
            (1, net("127.0.0.1/8")),
            (LAN, net("192.168.1.1/24")),
            (WAN, net("192.168.77.40/24")),
            (TUN, net("100.64.0.5/32")),
            (LAN, net("fe80::1/64")),
        ]
    }

    #[test]
    fn private_wan_is_refused_whichever_table_holds_its_default() {
        let routes = [
            entry("0.0.0.0/0", 100, WAN, 0),
            entry("0.0.0.0/0", MAIN, TUN, 0),
            entry("0.0.0.0/0", OURS, TUN, 0),
            entry("192.168.1.0/24", MAIN, LAN, 0),
            entry("10.9.0.0/16", MAIN, LAN, 0),
        ];
        let t = classify(&routes, &addresses(), &[TUN], Some(&[LAN]), &[], OURS);
        assert!(t.admit(ip("192.168.1.9"), Some(LAN)));
        assert!(t.admit(ip("10.9.1.1"), Some(LAN)));
        assert!(!t.admit(ip("192.168.77.7"), Some(WAN)));
        assert!(!t.admit(ip("192.168.77.7"), None));
        assert!(t.admit(ip("100.64.1.2"), Some(TUN)));
        assert!(!t.admit(ip("100.64.1.2"), Some(WAN)));
        assert!(t.admit(ip("192.168.77.40"), Some(WAN)));
        assert!(t.admit(ip("127.0.0.1"), Some(1)));
    }

    #[test]
    fn a_wan_that_lost_its_default_is_still_no_lan() {
        let routes = [
            entry("192.168.77.0/24", MAIN, WAN, 0),
            entry("10.9.0.0/16", MAIN, WAN, 0),
        ];
        let t = classify(&routes, &addresses(), &[TUN], None, &[WAN], OURS);
        assert!(!t.admit(ip("192.168.77.7"), Some(WAN)));
        assert!(!t.admit(ip("10.9.0.7"), Some(WAN)));
        assert!(t.admit(ip("192.168.1.9"), Some(LAN)));
        // ndm's list decides where there is one.
        let t = classify(&routes, &addresses(), &[TUN], Some(&[WAN]), &[WAN], OURS);
        assert!(t.admit(ip("192.168.77.7"), Some(WAN)));
    }

    #[test]
    fn keenetic_lan_is_only_what_ndm_listed() {
        let routes = [entry("0.0.0.0/0", 100, WAN, 0)];
        let t = classify(&routes, &addresses(), &[TUN], Some(&[]), &[], OURS);
        assert!(!t.admit(ip("192.168.1.9"), Some(LAN)));
        let t = classify(&routes, &addresses(), &[TUN], Some(&[LAN]), &[], OURS);
        assert!(t.admit(ip("192.168.1.9"), Some(LAN)));
        assert!(!t.admit(ip("fe80::9"), Some(LAN)));
    }

    #[test]
    fn a_tunnel_default_does_not_make_the_tunnel_wan() {
        let routes = [
            entry("0.0.0.0/0", MAIN, TUN, 0),
            entry("0.0.0.0/0", OURS, TUN, 0),
        ];
        let t = classify(&routes, &addresses(), &[TUN], None, &[], OURS);
        assert!(t.admit(ip("100.64.1.2"), Some(TUN)));
        assert!(t.links.contains(&(TUN, Class::Tunnel)));
    }

    #[test]
    fn covering_routes_are_not_sources_and_our_subnets_are_tunnel() {
        let vpn = 7;
        let routes = [
            entry("0.0.0.0/0", MAIN, WAN, 0),
            entry("0.0.0.0/1", MAIN, vpn, 0),
            entry("128.0.0.0/1", MAIN, vpn, 0),
            entry("2000::/3", MAIN, vpn, 0),
            entry("10.99.0.0/24", OURS, TUN, 0),
            entry("10.98.0.0/24", OURS, LAN, 0),
        ];
        let t = classify(&routes, &addresses(), &[TUN], None, &[], OURS);
        assert!(t.admit(ip("192.168.1.9"), Some(LAN)));
        assert!(!t.admit(ip("192.168.77.7"), Some(WAN)));
        assert!(!t.admit(ip("8.8.8.8"), None));
        assert!(!t.admit(ip("2001:db8::1"), None));
        assert!(t.admit(ip("10.99.0.7"), Some(TUN)));
        assert!(!t.admit(ip("10.98.0.7"), None));
    }

    #[test]
    fn route_nets_are_capped() {
        let routes: Vec<_> = (0..4000u32)
            .map(|i| entry(&format!("10.{}.{}.0/24", i >> 8, i & 255), MAIN, LAN, 0))
            .collect();
        let mut routes = routes;
        routes.push(entry("0.0.0.0/0", MAIN, WAN, 0));
        routes.insert(0, entry("10.0.0.0/8", MAIN, LAN, 0));
        routes.push(entry("10.200.0.0/16", MAIN, WAN, 0));
        let t = classify(&routes, &addresses(), &[TUN], None, &[], OURS);
        assert!(t.nets.len() <= MAX_ROUTE_NETS + addresses().len() + 2);
        assert!(ermine_core::wire::encode(&t).len() < ermine_core::helper::MAX_FRAME);
        assert!(t.admit(ip("192.168.1.9"), Some(LAN)));
        assert!(!t.admit(ip("10.200.1.1"), None));
    }
}
