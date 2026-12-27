//! Answers for the tailnet zone: peer names, extra records, reverse lookups.
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::config::DnsConfig;
use crate::msg::{A, AAAA, NOERROR, NXDOMAIN, Name, PTR, Query, Reply, SOA};

#[derive(Default)]
pub struct Zone {
    names: BTreeMap<Box<[u8]>, Vec<IpAddr>>,
    // Wire names: a `Name` is 256 bytes inline.
    reverse: BTreeMap<IpAddr, Box<[u8]>>,
    apex: Option<Name>,
    /// The tailnet domain of this node's name, `MagicDNS` on or off.
    suffix: Option<Name>,
    search: Vec<Name>,
    subdomains: BTreeSet<Box<[u8]>>,
}

pub enum Verdict {
    Reply(usize),
    Forward,
}

const V6_REVERSE: &str = "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa";

/// `host.tail.ts.net.` -> `tail.ts.net`, as tailscaled's `MagicDNSSuffixOfNodeName`.
fn suffix_of(name: &str) -> Option<Name> {
    let (_, rest) = name.trim_end_matches('.').split_once('.')?;
    Name::parse(rest).filter(|n| n.label_count() > 0)
}

pub(super) fn in_tailnet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64,
        IpAddr::V6(a) => a.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// A reverse name in 100/8 outside the tailnet's 100.64/10.
pub(super) fn public_100(name: &Name) -> bool {
    matches!(parse_reverse(name), Some(IpAddr::V4(a)) if a.octets()[0] == 100 && !in_tailnet(a.into()))
}

/// A name that only a local network can answer: one label, a local-only suffix, or the
/// reverse zone of a private, shared, loopback or link-local range.
pub(super) fn local_only(name: &Name) -> bool {
    let labels: Vec<&[u8]> = name.labels().collect();
    let last = |n: usize| labels.len().checked_sub(n).map(|at| labels[at]);
    let number = |n: usize, radix| {
        let text = std::str::from_utf8(last(n)?).ok()?;
        u8::from_str_radix(text, radix).ok()
    };
    match (last(2), last(1)) {
        (None, top) => top.is_some(),
        (_, Some(b"local" | b"lan" | b"internal" | b"localhost"))
        | (Some(b"home"), Some(b"arpa")) => true,
        (Some(b"in-addr"), Some(b"arpa")) => match (number(3, 10), number(4, 10)) {
            (Some(10 | 127), _) => true,
            (Some(a), Some(b)) => matches!(
                (a, b),
                (172, 16..=31) | (192, 168) | (169, 254) | (100, 64..=127)
            ),
            _ => false,
        },
        (Some(b"ip6"), Some(b"arpa")) => {
            matches!((number(3, 16), number(4, 16)), (Some(15), Some(12 | 13)))
                || (number(3, 16), number(4, 16), number(5, 16).map(|n| n >> 2))
                    == (Some(15), Some(14), Some(2))
        }
        _ => false,
    }
}

fn parse_reverse(name: &Name) -> Option<IpAddr> {
    let n = name.label_count();
    if n != 6 && n != 34 {
        return None;
    }
    let mut labels: [&[u8]; 34] = [&[]; 34];
    for (slot, l) in labels.iter_mut().zip(name.labels()) {
        *slot = l;
    }
    if n == 6 && labels[4] == b"in-addr" && labels[5] == b"arpa" {
        let mut o = [0u8; 4];
        for (i, l) in labels[..4].iter().enumerate() {
            // parse() takes a leading plus.
            let digits = std::str::from_utf8(l).ok().filter(|l| !l.starts_with('+'));
            o[3 - i] = digits?.parse().ok()?;
        }
        return Some(Ipv4Addr::from(o).into());
    }
    if n == 34 && labels[32] == b"ip6" && labels[33] == b"arpa" {
        let mut b = [0u8; 16];
        for (i, l) in labels[..32].iter().enumerate() {
            let [c] = **l else { return None };
            let v = u8::try_from(char::from(c).to_digit(16)?).ok()?;
            let at = 31 - i;
            b[at / 2] |= if at % 2 == 0 { v << 4 } else { v };
        }
        return Some(Ipv6Addr::from(b).into());
    }
    None
}

/// Go's `strconv.ParseUint(s, 0, 32)`: base prefixes, octal leading zero, `_` separators.
fn go_u32(s: &[u8]) -> Option<u32> {
    let (base, digits) = match s {
        [] => return None,
        [b'0', p, d @ ..] if !d.is_empty() && matches!(p | 0x20, b'x' | b'b' | b'o') => (
            match p | 0x20 {
                b'x' => 16,
                b'b' => 2,
                _ => 8,
            },
            d,
        ),
        [b'0', d @ ..] => (8, d),
        _ => (10, s),
    };
    let mut n: u32 = 0;
    for &c in digits {
        if c != b'_' {
            let d = char::from(c).to_digit(base)?;
            n = n.checked_mul(base)?.checked_add(d)?;
        }
    }
    (!s.contains(&b'_') || underscores_ok(s)).then_some(n)
}

/// Go's `underscoreOK`: `_` only between digits, or between a base prefix and a digit.
fn underscores_ok(s: &[u8]) -> bool {
    let (mut saw, mut at, mut hex) = (b'^', 0, false);
    if s.len() >= 2 && s[0] == b'0' && matches!(s[1] | 0x20, b'b' | b'o' | b'x') {
        (at, saw, hex) = (2, b'0', s[1] | 0x20 == b'x');
    }
    for &c in &s[at..] {
        if c.is_ascii_digit() || (hex && (b'a'..=b'f').contains(&(c | 0x20))) {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
    }
    saw != b'_'
}

/// The address of a 4via6 name, as tailscaled's `resolveViaDomain`:
/// `<a>-<b>-<c>-<d>-via-<site>`, alone or before `.<label>...ts.net` / `.<label>...tailscale.net`
/// (at least one label below the suffix). The site is a Go base-0 u32.
fn via6(name: &Name) -> Option<Ipv6Addr> {
    if name.as_bytes().len() < 15 {
        return None;
    }
    let mut labels = name.labels();
    let first = labels.next()?;
    let n = name.label_count() - 1;
    if n > 0 {
        let mut tail = labels.skip(n.checked_sub(2).filter(|_| n >= 3)?);
        let end = (tail.next()?, tail.next()?);
        if ![(&b"ts"[..], &b"net"[..]), (b"tailscale", b"net")].contains(&end) {
            return None;
        }
    }
    let at = first.windows(5).position(|w| w == b"-via-")?;
    let mut octets = [0u8; 4];
    let mut parts = first[..at].split(|&b| b == b'-');
    for o in &mut octets {
        let p = parts.next()?;
        let ok = (1..=3).contains(&p.len())
            && p.iter().all(u8::is_ascii_digit)
            && (p.len() == 1 || p[0] != b'0');
        *o = std::str::from_utf8(p).ok().filter(|_| ok)?.parse().ok()?;
    }
    parts.next().is_none().then_some(())?;
    let site = go_u32(&first[at + 5..])?;
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0x0b, 0x1a]);
    b[8..12].copy_from_slice(&site.to_be_bytes());
    b[12..].copy_from_slice(&octets);
    Some(Ipv6Addr::from(b))
}

impl Zone {
    /// `hosts`: FQDN and addresses of this node first, then every peer.
    pub fn new<'a>(
        cfg: &DnsConfig,
        hosts: impl IntoIterator<Item = (&'a str, &'a [IpAddr])>,
    ) -> Self {
        let mut z = Self {
            search: cfg.domains.clone(),
            ..Self::default()
        };
        // Like tailscaled, peer names are served whether or not MagicDNS (Proxied) is on;
        // Proxied only makes the tailnet domain authoritative.
        for (i, (name, ips)) in hosts.into_iter().enumerate() {
            if i == 0 {
                z.suffix = suffix_of(name);
            }
            z.add_all(name, ips);
        }
        z.apex = cfg
            .proxied
            .then(|| z.suffix.or_else(|| cfg.domains.first().copied()))
            .flatten();
        for e in &cfg.extra {
            z.add(e.name, e.ip);
        }
        z
    }
    fn add_all(&mut self, name: &str, ips: &[IpAddr]) {
        if let Some(n) = Name::parse(name).filter(|n| n.label_count() > 0) {
            self.names.entry(n.as_bytes().into()).or_default();
            for ip in ips {
                self.add(n, *ip);
            }
        }
    }
    /// The host's own addresses answer reverse lookups with its name, over any extra record.
    pub fn add_reverse(&mut self, name: &str, ips: impl Iterator<Item = IpAddr>) {
        if let Some(n) = Name::parse(name).filter(|n| n.label_count() > 0) {
            for ip in ips {
                if in_tailnet(ip) {
                    self.reverse.insert(ip, n.as_bytes().into());
                }
            }
        }
    }
    fn add(&mut self, name: Name, ip: IpAddr) {
        let e = self.names.entry(name.as_bytes().into()).or_default();
        if !e.contains(&ip) {
            e.push(ip);
        }
        if in_tailnet(ip) {
            self.reverse
                .entry(ip)
                .or_insert_with(|| name.as_bytes().into());
        }
    }
    pub fn suffix(&self) -> Option<&Name> {
        self.apex.as_ref().or(self.suffix.as_ref())
    }
    pub fn reverse_zones(&self) -> Vec<Name> {
        let mut out = Vec::new();
        if self.reverse.keys().any(IpAddr::is_ipv6) {
            out.extend(Name::parse(V6_REVERSE));
        }
        // One zone per IPv4 /16, busiest first: a router with a line cap keeps the top ones
        // or folds them into `100.in-addr.arpa`.
        let mut v4: BTreeMap<u8, usize> = BTreeMap::new();
        for ip in self.reverse.keys() {
            if let IpAddr::V4(a) = ip {
                *v4.entry(a.octets()[1]).or_default() += 1;
            }
        }
        let mut by_count: Vec<(u8, usize)> = v4.into_iter().collect();
        by_count.sort_by_key(|&(o, n)| (std::cmp::Reverse(n), o));
        out.extend(
            by_count
                .iter()
                .filter_map(|(o, _)| Name::parse(&format!("{o}.100.in-addr.arpa"))),
        );
        out
    }
    pub fn cover_subdomains(&mut self, hosts: &[&str]) {
        self.subdomains = (hosts.iter())
            .filter_map(|h| Name::parse(h))
            .map(|n| n.as_bytes().into())
            .collect();
    }
    pub(super) fn find(&self, name: &Name) -> Option<&Vec<IpAddr>> {
        if let Some(e) = self.names.get(name.as_bytes()) {
            return Some(e);
        }
        if name.label_count() == 1 {
            return self
                .search
                .iter()
                .filter_map(|d| name.join(d))
                .find_map(|n| self.names.get(n.as_bytes()));
        }
        if self.subdomains.is_empty() {
            return None;
        }
        let mut rest = name.as_bytes();
        while let Some(parent) = rest.get(1 + usize::from(*rest.first()?)..) {
            if self.subdomains.contains(parent) {
                return self.names.get(parent);
            }
            rest = parent;
        }
        None
    }
    pub fn answer(&self, q: &Query, pkt: &[u8], out: &mut [u8]) -> Verdict {
        if matches!(q.qtype, A | AAAA | 255)
            && let Some(via) = via6(&q.name)
            && let Some(mut r) = Reply::new(q, pkt, out, NOERROR)
        {
            r.authoritative();
            if q.qtype != A {
                r.addr(via.into());
            }
            return Verdict::Reply(r.finish());
        }
        let reverse = parse_reverse(&q.name).filter(|ip| in_tailnet(*ip));
        let ptr = reverse.and_then(|ip| self.reverse.get(&ip));
        let addresses = reverse.is_none().then(|| self.find(&q.name)).flatten();
        // The apex itself exists even without addresses: NODATA, not NXDOMAIN.
        let at_apex = self.apex.as_ref().is_some_and(|a| *a == q.name);
        let known = ptr.is_some() || addresses.is_some() || at_apex;
        if !known && reverse.is_none() && !self.apex.as_ref().is_some_and(|a| q.name.is_under(a)) {
            return Verdict::Forward;
        }
        let code = if known { NOERROR } else { NXDOMAIN };
        let Some(mut r) = Reply::new(q, pkt, out, code) else {
            return Verdict::Forward;
        };
        r.authoritative();
        if q.qtype == PTR
            && let Some(n) = ptr
        {
            r.rr(PTR, n);
        }
        if let Some(addresses) = addresses {
            for (ty, v6) in [(A, false), (AAAA, true)] {
                if q.qtype == ty || q.qtype == 255 {
                    for &ip in addresses.iter().filter(|ip| ip.is_ipv6() == v6) {
                        r.addr(ip);
                    }
                }
            }
        }
        if q.qtype == SOA && self.apex.as_ref().is_some_and(|a| *a == q.name) {
            r.soa();
        }
        if r.answers() == 0
            && let Some(zone) = self.negative_zone(&q.name, reverse)
        {
            let at = 12 + q.name.as_bytes().len() - zone.as_bytes().len();
            if let Ok(at) = u16::try_from(at) {
                r.authority_soa(at);
            }
        }
        Verdict::Reply(r.finish())
    }
    // The one of `reverse_zones` that holds `name`.
    fn negative_zone(&self, name: &Name, reverse: Option<IpAddr>) -> Option<Name> {
        let zone = match reverse {
            None => self.apex,
            Some(IpAddr::V4(a)) => {
                let o = a.octets()[1];
                let net = |low| IpAddr::V4(Ipv4Addr::new(100, o, low, low));
                (self.reverse.range(net(0)..=net(255)).next())
                    .and_then(|_| Name::parse(&format!("{o}.100.in-addr.arpa")))
            }
            Some(IpAddr::V6(_)) => (self.reverse.keys().next_back())
                .filter(|ip| ip.is_ipv6())
                .and_then(|_| Name::parse(V6_REVERSE)),
        };
        zone.filter(|z| name.is_under(z))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reverse(text: &str) -> Option<IpAddr> {
        parse_reverse(&Name::parse(text)?)
    }

    #[test]
    fn a_host_keeps_its_reverse_name_over_an_extra_record() {
        let ip: IpAddr = "fd7a:115c:a1e0::2".parse().unwrap();
        let name = |n| Name::parse(n).unwrap();
        let extra = crate::config::Extra {
            name: name("svc.example"),
            ip,
        };
        let cfg = DnsConfig {
            extra: vec![extra],
            ..DnsConfig::default()
        };
        let mut zone = Zone::new(&cfg, [("a.tail.ts.net", &[][..])]);
        zone.add_reverse("a.tail.ts.net", [ip].into_iter());
        assert_eq!(*zone.reverse[&ip], *name("a.tail.ts.net").as_bytes());
        assert_eq!(zone.find(&name("svc.example")), Some(&vec![ip]));
    }

    #[test]
    fn reverse_names_parse_without_surprises() {
        assert_eq!(
            reverse("4.3.2.1.in-addr.arpa"),
            Some(Ipv4Addr::new(1, 2, 3, 4).into())
        );
        let v6 = format!("1.{}0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa", "0.".repeat(19));
        assert_eq!(reverse(&v6), Some("fd7a:115c:a1e0::1".parse().expect("ip")));
        for bad in [
            "in-addr.arpa",
            "3.2.1.in-addr.arpa",
            "5.4.3.2.1.in-addr.arpa",
            "256.3.2.1.in-addr.arpa",
            "a.3.2.1.in-addr.arpa",
            "+4.3.2.1.in-addr.arpa",
            "4.3.2.1.in-addr.example",
            &v6.replacen("1.", "g.", 1),
            &v6.replacen("1.", "11.", 1),
            &v6.replace("ip6.arpa", "ip6.example"),
            &v6.replacen("0.", "", 1),
        ] {
            assert_eq!(reverse(bad), None, "{bad}");
        }
    }
}
