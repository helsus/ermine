//! Peer lookup by address: host routes first, then subnet and exit prefixes.
use std::cell::Cell;
use std::cmp::Reverse;
use std::net::IpAddr;
use std::ops::Range;

use ipnet::IpNet;

use ermine_net::firewall::{tailnet_ip, tailnet_net};

use super::{Cache, NodePublicKey};

const LINEAR_PREFIX_LIMIT: usize = 8;

struct PrefixGroup {
    routes: Range<usize>,
    mask: IpAddr,
}

#[derive(Default)]
struct Prefixes {
    routes: Vec<(IpNet, NodePublicKey)>,
    groups: Vec<PrefixGroup>,
}

// An exit's default route, or another wide one, does not own the tailnet address of a peer
// that is not in the map: access rules may still name it as a source.
#[inline]
fn owns(net: &IpNet, ip: &IpAddr) -> bool {
    !tailnet_ip(ip) || tailnet_net(net)
}

impl Prefixes {
    fn new(mut routes: Vec<(IpNet, NodePublicKey)>) -> Self {
        if routes.len() <= LINEAR_PREFIX_LIMIT {
            ermine_core::small::sort_by_key(&mut routes, |(net, _)| Reverse(net.prefix_len()));
            return Self {
                routes,
                groups: Vec::new(),
            };
        }

        for (net, _) in &mut routes {
            *net = net.trunc();
        }
        ermine_core::small::sort_by_key(&mut routes, |(net, _)| {
            (net.addr().is_ipv6(), Reverse(net.prefix_len()), net.addr())
        });
        let mut end = 0;
        let groups = routes
            .chunk_by(|(a, _), (b, _)| {
                a.addr().is_ipv6() == b.addr().is_ipv6() && a.prefix_len() == b.prefix_len()
            })
            .map(|group| {
                let start = end;
                end += group.len();
                PrefixGroup {
                    routes: start..end,
                    mask: group[0].0.netmask(),
                }
            })
            .collect();
        Self { routes, groups }
    }

    #[inline(never)]
    fn find(&self, ip: &IpAddr) -> Option<(IpNet, NodePublicKey)> {
        if self.groups.is_empty() {
            return self
                .routes
                .iter()
                .find(|(net, _)| net.contains(ip) && owns(net, ip))
                .copied();
        }
        for group in &self.groups {
            let network = match (*ip, group.mask) {
                (IpAddr::V4(addr), IpAddr::V4(mask)) => {
                    IpAddr::V4((addr.to_bits() & mask.to_bits()).into())
                }
                (IpAddr::V6(addr), IpAddr::V6(mask)) => {
                    IpAddr::V6((addr.to_bits() & mask.to_bits()).into())
                }
                _ => continue,
            };
            let routes = &self.routes[group.routes.clone()];
            let first = routes.partition_point(|(net, _)| net.addr() < network);
            if let Some(&(net, key)) = routes.get(first)
                && net.addr() == network
                && owns(&net, ip)
            {
                return Some((net, key));
            }
        }
        None
    }
}

pub(super) struct Table {
    hosts: Cache<IpAddr, NodePublicKey>,
    prefixes: Prefixes,
    // Recent addresses no peer owns, apart from `hosts` so they cannot evict its hits.
    unowned: [Cell<Option<IpAddr>>; 4],
    next_unowned: Cell<usize>,
    local: Vec<IpNet>,
}

impl Table {
    pub(super) fn new(local: Vec<IpNet>) -> Self {
        Self {
            hosts: Cache::new(),
            prefixes: Prefixes::default(),
            unowned: Default::default(),
            next_unowned: Cell::new(0),
            local,
        }
    }

    #[inline]
    pub(super) fn peer(&self, ip: &IpAddr) -> Option<NodePublicKey> {
        if let Some(key) = self.hosts.recent(ip) {
            return Some(key);
        }
        if self.unowned.iter().any(|e| e.get() == Some(*ip)) {
            return None;
        }
        self.search(ip)
    }

    #[cold]
    fn search(&self, ip: &IpAddr) -> Option<NodePublicKey> {
        if let Some(key) = self.hosts.miss(ip) {
            return Some(key);
        }
        let Some((_, key)) = self.prefixes.find(ip) else {
            let next = self.next_unowned.get();
            self.unowned[next].set(Some(*ip));
            self.next_unowned.set((next + 1) % self.unowned.len());
            return None;
        };
        self.hosts.remember(*ip, key);
        Some(key)
    }

    fn forget_unowned(&self) {
        for entry in &self.unowned {
            entry.set(None);
        }
    }

    /// Whether only a default route, or none, leads to `ip`.
    pub(super) fn by_default(&self, ip: &IpAddr) -> bool {
        !self.hosts.contains_key(ip)
            && (self.prefixes.find(ip)).is_none_or(|(net, _)| net.prefix_len() == 0)
    }

    #[inline]
    pub(super) fn forwards(&self, ip: &IpAddr) -> bool {
        self.local.iter().any(|net| net.contains(ip))
    }

    /// Whether a peer's packet to `ip` may go through: as `forwards`, but a default route
    /// leaves out this host's own networks and the private ranges, as tailscaled's does.
    #[inline]
    pub(super) fn delivers(&self, ip: &IpAddr) -> bool {
        self.local.iter().any(|net| {
            net.contains(ip) && (net.prefix_len() > 0 || ermine_net::lans::default_forwards(ip))
        })
    }

    pub(super) fn local(&self) -> &[IpNet] {
        &self.local
    }

    pub(super) fn set_prefixes(&mut self, prefixes: Vec<(IpNet, NodePublicKey)>) {
        self.prefixes = Prefixes::new(prefixes);
        self.hosts.forget();
        self.forget_unowned();
    }
}

impl std::ops::Deref for Table {
    type Target = Cache<IpAddr, NodePublicKey>;
    fn deref(&self) -> &Self::Target {
        &self.hosts
    }
}
impl std::ops::DerefMut for Table {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.forget_unowned();
        &mut self.hosts
    }
}

#[cfg(test)]
impl<const N: usize> From<[(IpAddr, NodePublicKey); N]> for Table {
    fn from(entries: [(IpAddr, NodePublicKey); N]) -> Self {
        let mut table = Self::new(Vec::new());
        table.hosts.extend(entries);
        table
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::node;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn a_default_route_is_told_from_the_rest() -> Result<()> {
        let (a, exit) = (node([1; 32]), node([2; 32]));
        let mut table = Table::from([("2001:db8:1::1".parse()?, a)]);
        assert!(table.by_default(&"2001:db8::1".parse()?));
        table.set_prefixes(vec![
            ("::/0".parse()?, exit),
            ("2001:db8:2::/48".parse()?, exit),
        ]);
        for (ip, want) in [
            ("2001:db8:1::1", false),
            ("2001:db8:2::1", false),
            ("2001:db8:1::2", true),
        ] {
            let ip = ip.parse()?;
            assert!(table.peer(&ip).is_some());
            assert_eq!(table.by_default(&ip), want, "{ip}");
        }
        Ok(())
    }

    #[test]
    fn a_cached_miss_ends_with_a_host_or_a_prefix() -> Result<()> {
        let (a, b) = (node([1; 32]), node([2; 32]));
        let (host, routed): (IpAddr, IpAddr) = ("100.64.0.2".parse()?, "10.1.0.5".parse()?);
        let mut table = Table::new(Vec::new());
        for _ in 0..2 {
            assert_eq!(table.peer(&host), None);
            assert_eq!(table.peer(&routed), None);
        }
        assert!(table.unowned.iter().any(|e| e.get() == Some(host)));
        table.insert(host, a);
        assert_eq!(table.peer(&host), Some(a));
        assert_eq!(table.peer(&routed), None);
        table.set_prefixes(vec![("10.1.0.0/24".parse()?, b)]);
        assert_eq!(table.peer(&routed), Some(b));
        table.remove(&host);
        assert_eq!(table.peer(&host), None);
        Ok(())
    }

    #[test]
    fn misses_do_not_evict_cached_hits() -> Result<()> {
        let a = node([1; 32]);
        let dest: IpAddr = "10.1.0.5".parse()?;
        let mut table = Table::new(Vec::new());
        table.set_prefixes(vec![("10.0.0.0/8".parse()?, a)]);
        assert_eq!(table.peer(&dest), Some(a));
        for n in 0..64u8 {
            assert_eq!(table.peer(&IpAddr::from([192, 0, 2, n])), None);
        }
        table.prefixes = Prefixes::default();
        assert_eq!(table.peer(&dest), Some(a));
        Ok(())
    }

    #[test]
    fn hosts_win_then_longest_prefix() -> Result<()> {
        let (a, b, exit) = (node([1; 32]), node([2; 32]), node([3; 32]));
        let mut table = Table::from([("100.64.0.2".parse()?, a)]);
        table.set_prefixes(vec![
            ("0.0.0.0/0".parse()?, exit),
            ("10.0.0.0/8".parse()?, a),
            ("10.1.0.0/24".parse()?, b),
        ]);
        assert_eq!(table.peer(&"100.64.0.2".parse()?), Some(a));
        assert_eq!(table.peer(&"10.1.0.5".parse()?), Some(b));
        assert_eq!(table.peer(&"10.2.0.5".parse()?), Some(a));
        assert_eq!(table.peer(&"8.8.8.8".parse()?), Some(exit));
        assert_eq!(table.peer(&"2001:db8::1".parse()?), None);
        assert!(!table.forwards(&"10.1.0.5".parse()?));
        let table = Table::new(vec!["10.1.0.0/24".parse()?, "::/0".parse()?]);
        assert!(table.forwards(&"10.1.0.5".parse()?));
        assert!(table.forwards(&"2001:db8::1".parse()?));
        assert!(!table.forwards(&"10.2.0.5".parse()?));
        let exit = Table::new(vec![
            "10.1.0.0/24".parse()?,
            "0.0.0.0/0".parse()?,
            "::/0".parse()?,
        ]);
        assert!(exit.delivers(&"8.8.8.8".parse()?));
        assert!(exit.delivers(&"10.1.0.5".parse()?));
        assert!(!exit.delivers(&"10.2.0.5".parse()?));
        assert!(!exit.delivers(&"fe80::1".parse()?));
        assert!(exit.forwards(&"10.2.0.5".parse()?));
        Ok(())
    }

    #[test]
    fn indexed_lookup_matches_stable_longest_prefix_scan() -> Result<()> {
        let routes = [
            ("192.0.2.1/0", 1),
            ("2001:db8::1/0", 2),
            ("10.0.0.0/8", 3),
            ("10.1.2.99/24", 4),
            ("10.1.2.0/24", 5),
            ("10.1.2.0/24", 6),
            ("10.1.2.129/25", 7),
            ("10.1.3.0/24", 8),
            ("10.250.2.0/24", 9),
            ("2001:db8:1::/48", 10),
            ("2001:db8:1:2::42/64", 11),
            ("2001:db8:1:2::/64", 12),
            ("2001:db8:1:2:8000::/65", 13),
            ("2001:db8:2::/48", 14),
            ("2001:db8:2::/128", 15),
        ]
        .map(|(net, peer)| net.parse().map(|net| (net, node([peer; 32]))))
        .into_iter()
        .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut reference = routes.clone();
        reference.sort_by_key(|(net, _): &(IpNet, NodePublicKey)| Reverse(net.prefix_len()));
        let mut table = Table::new(Vec::new());
        table.set_prefixes(routes);
        assert!(!table.prefixes.groups.is_empty());

        for ip in [
            "0.0.0.0",
            "10.1.1.255",
            "10.1.2.0",
            "10.1.2.127",
            "10.1.2.128",
            "10.1.2.255",
            "10.1.3.0",
            "10.1.4.0",
            "10.250.2.0",
            "255.255.255.255",
            "::",
            "::ffff:10.1.2.1",
            "2001:db8:1:1::1",
            "2001:db8:1:2::",
            "2001:db8:1:2:7fff:ffff:ffff:ffff",
            "2001:db8:1:2:8000::",
            "2001:db8:2::",
            "2001:db8:2::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let ip = ip.parse()?;
            let expected = reference
                .iter()
                .find(|(net, _)| net.contains(&ip))
                .map(|&(_, peer)| peer);
            assert_eq!(table.peer(&ip), expected, "{ip}");
        }
        Ok(())
    }

    #[test]
    fn prefix_lookup_tracks_replacements_and_host_precedence() -> Result<()> {
        let (subnet, specific, host) = (node([1; 32]), node([2; 32]), node([3; 32]));
        let broad = "10.0.0.0/8".parse()?;
        let dest = "10.1.0.5".parse()?;
        let other = "10.2.0.5".parse()?;
        let ipv6 = "2001:db8::1".parse()?;
        let mut table = Table::new(Vec::new());
        table.set_prefixes(vec![(broad, subnet)]);
        for _ in 0..2 {
            assert_eq!(table.peer(&dest), Some(subnet));
            assert_eq!(table.peer(&other), Some(subnet));
            assert_eq!(table.peer(&ipv6), None);
        }

        table.insert(dest, host);
        assert_eq!(table.peer(&dest), Some(host));
        table.remove(&dest);
        assert_eq!(table.peer(&dest), Some(subnet));

        table.set_prefixes(vec![
            (broad, subnet),
            ("10.1.0.0/24".parse()?, specific),
            ("2001:db8::/32".parse()?, subnet),
        ]);
        for _ in 0..2 {
            assert_eq!(table.peer(&dest), Some(specific));
            assert_eq!(table.peer(&other), Some(subnet));
            assert_eq!(table.peer(&ipv6), Some(subnet));
        }

        table.set_prefixes(vec![(broad, specific)]);
        assert_eq!(table.peer(&dest), Some(specific));
        assert_eq!(table.peer(&other), Some(specific));
        assert_eq!(table.peer(&ipv6), None);
        Ok(())
    }
}
