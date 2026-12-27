//! Who may use the local services (`--dns-listen`, `--metrics-listen`).
use ipnet::IpNet;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

// Linux gives `lo` this index in every network namespace.
const LOOPBACK: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Class {
    Local,
    Tunnel,
    Lan,
    Wan,
}

impl Class {
    fn admitted(self) -> bool {
        self != Self::Wan
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Table {
    pub nets: Vec<(IpNet, Class)>,
    pub links: Vec<(u32, Class)>,
    pub own: Vec<IpAddr>,
}

static TABLE: Mutex<Option<Table>> = Mutex::new(None);
// usize: 32-bit MIPS has no 64-bit atomics.
static REFUSED: AtomicUsize = AtomicUsize::new(0);

pub fn publish(t: Table) {
    *crate::small::lock(&TABLE) = Some(t);
}

pub fn refused() -> u64 {
    REFUSED.load(Ordering::Relaxed) as u64
}

pub fn count_refused() {
    REFUSED.fetch_add(1, Ordering::Relaxed);
}

pub fn admit(src: IpAddr, ingress: Option<u32>) -> bool {
    match &*crate::small::lock(&TABLE) {
        // Private and CGNAT addresses can be the WAN's: only the host itself until links are known.
        None => src.to_canonical().is_loopback() || ingress == Some(LOOPBACK),
        Some(t) => t.admit(src, ingress),
    }
}

/// A tailnet source that came in on the tunnel itself: nothing else speaks for a peer.
pub fn from_tunnel(src: IpAddr, ingress: Option<u32>) -> bool {
    (crate::small::lock(&TABLE).as_ref()).is_some_and(|t| t.from_tunnel(src, ingress))
}

/// The host itself, which can stand for many clients: loopback, an own address, or ezcfg0.
pub fn is_host(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    let own = |t: &Table| t.own.contains(&ip);
    ip.is_loopback() || is_ezcfg(ip) || crate::small::lock(&TABLE).as_ref().is_some_and(own)
}

fn is_ezcfg(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(a) if a.octets()[..3] == [198, 51, 100])
}

impl Table {
    pub fn from_tunnel(&self, src: IpAddr, ingress: Option<u32>) -> bool {
        let src = src.to_canonical();
        let class = |c| c == Class::Tunnel;
        let nets = self.nets.iter().filter(|(n, _)| n.contains(&src));
        nets.max_by_key(|(n, _)| n.prefix_len())
            .is_some_and(|&(_, c)| class(c))
            && ingress.is_some_and(|i| self.links.iter().any(|&(l, c)| l == i && class(c)))
    }

    pub fn admit(&self, src: IpAddr, ingress: Option<u32>) -> bool {
        let src = src.to_canonical();
        if src.is_loopback() || self.own.contains(&src) {
            return true;
        }
        let link = ingress.and_then(|i| self.links.iter().find(|&&(l, _)| l == i));
        if is_ezcfg(src) {
            return link.is_none_or(|&(_, c)| c == Class::Local);
        }
        let Some(class) = self
            .nets
            .iter()
            .filter(|(n, _)| n.contains(&src))
            .max_by_key(|(n, _)| n.prefix_len())
            .map(|&(_, c)| c)
        else {
            return false;
        };
        if !class.admitted() {
            return false;
        }
        // A link we do not know is not held against the source.
        link.is_none_or(|&(_, c)| c == class || c == Class::Local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }
    fn net(s: &str) -> IpNet {
        s.parse().expect("net")
    }
    fn table() -> Table {
        Table {
            nets: vec![
                (net("192.168.1.0/24"), Class::Lan),
                (net("192.168.77.0/24"), Class::Wan),
                (net("100.64.0.0/10"), Class::Tunnel),
                (net("fd7a:115c:a1e0::/48"), Class::Tunnel),
                (net("10.0.0.0/8"), Class::Wan),
                (net("10.1.0.0/16"), Class::Lan),
            ],
            links: vec![
                (1, Class::Local),
                (2, Class::Lan),
                (3, Class::Wan),
                (4, Class::Tunnel),
            ],
            own: vec![ip("192.168.77.40"), ip("192.168.1.1")],
        }
    }

    #[test]
    fn a_source_is_admitted_by_its_class_and_link() {
        let t = table();
        for (case, addr, link, admitted) in [
            ("WAN neighbour", "192.168.77.7", None, false),
            ("WAN neighbour", "192.168.77.7", Some(3), false),
            ("LAN host", "192.168.1.9", None, true),
            ("LAN host", "192.168.1.9", Some(2), true),
            ("LAN host on the WAN", "192.168.1.9", Some(3), false),
            ("Internet", "8.8.8.8", None, false),
            ("longest match", "10.1.2.3", None, true),
            ("shorter match", "10.2.0.1", None, false),
            ("loopback", "127.0.0.1", Some(1), true),
            ("loopback", "::1", None, true),
            ("own address", "192.168.77.40", Some(3), true),
            ("local ezcfg", "198.51.100.11", None, true),
            ("local ezcfg", "198.51.100.11", Some(1), true),
            ("ezcfg on the LAN", "198.51.100.11", Some(2), false),
            ("ezcfg on the WAN", "198.51.100.11", Some(3), false),
            ("tailnet", "100.64.0.2", Some(4), true),
            ("tailnet on the WAN", "100.64.0.2", Some(3), false),
            ("tailnet on the LAN", "100.64.0.2", Some(2), false),
            ("tailnet on an unknown link", "100.64.0.2", Some(99), true),
            ("tailnet", "fd7a:115c:a1e0::2", Some(4), true),
            ("tailnet on the WAN", "fd7a:115c:a1e0::2", Some(3), false),
            ("mapped LAN host", "::ffff:192.168.1.9", Some(2), true),
            ("mapped WAN neighbour", "::ffff:192.168.77.7", None, false),
            ("mapped loopback", "::ffff:127.0.0.1", None, true),
        ] {
            assert_eq!(t.admit(ip(addr), link), admitted, "{case} {addr} {link:?}");
        }
    }

    #[test]
    fn publish_switches_policy() {
        // The only test that touches the global table.
        for (addr, link, admitted) in [
            ("127.0.0.1", None, true),
            ("::1", None, true),
            ("100.64.0.5", Some(LOOPBACK), true),
            ("198.51.100.11", Some(LOOPBACK), true),
            ("100.64.0.2", Some(3), false),
            ("192.168.77.7", Some(3), false),
            ("192.168.77.7", None, false),
        ] {
            assert_eq!(admit(ip(addr), link), admitted, "{addr} {link:?}");
        }
        assert!(!is_host(ip("192.168.1.1")));
        publish(table());
        assert!(!admit(ip("192.168.77.7"), None));
        for (addr, host) in [
            ("192.168.1.1", true),
            ("::ffff:192.168.1.1", true),
            ("127.0.0.1", true),
            ("::1", true),
            ("198.51.100.11", true),
            ("192.168.1.9", false),
            ("100.64.0.2", false),
        ] {
            assert_eq!(is_host(ip(addr)), host, "{addr}");
        }
        *TABLE.lock().expect("lock") = None;
    }

    #[test]
    fn only_a_tailnet_source_on_the_tunnel_link_is_from_the_tunnel() {
        let t = table();
        for (case, addr, link, from) in [
            ("tailnet", "100.64.0.2", Some(4), true),
            ("tailnet", "fd7a:115c:a1e0::2", Some(4), true),
            ("mapped tailnet", "::ffff:100.64.0.2", Some(4), true),
            ("tailnet on the WAN", "100.64.0.2", Some(3), false),
            ("tailnet on the LAN", "100.64.0.2", Some(2), false),
            ("tailnet on lo", "100.64.0.2", Some(1), false),
            ("tailnet on an unknown link", "100.64.0.2", Some(99), false),
            ("tailnet without a link", "100.64.0.2", None, false),
            ("LAN host on the tunnel", "192.168.1.9", Some(4), false),
            ("loopback", "127.0.0.1", Some(4), false),
            ("own address", "192.168.1.1", Some(4), false),
            ("Internet", "8.8.8.8", Some(4), false),
        ] {
            assert_eq!(t.from_tunnel(ip(addr), link), from, "{case} {addr}");
        }
    }
}
