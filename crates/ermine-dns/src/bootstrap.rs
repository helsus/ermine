//! Addresses of `DoH` and `DoT` hosts without a lookup: control's bootstrap, an IP literal,
//! a known public provider.
use std::net::{IpAddr, Ipv4Addr};

use crate::config::Https;

pub(crate) const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}
// Host, path, then bootstrap addresses in dialing order.
const KNOWN: &str = "\
cloudflare-dns.com /dns-query 1.1.1.1 1.0.0.1 2606:4700:4700::1111 2606:4700:4700::1001
security.cloudflare-dns.com /dns-query 1.1.1.2 1.0.0.2 2606:4700:4700::1112 2606:4700:4700::1002
family.cloudflare-dns.com /dns-query 1.1.1.3 1.0.0.3 2606:4700:4700::1113 2606:4700:4700::1003
dns.google /dns-query 8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844
dns.quad9.net /dns-query 9.9.9.9 149.112.112.112 2620:fe::fe 2620:fe::9
dns11.quad9.net /dns-query 9.9.9.11 149.112.112.11 2620:fe::11 2620:fe::fe:11
dns10.quad9.net /dns-query 9.9.9.10 149.112.112.10 2620:fe::10 2620:fe::fe:10
dns.mullvad.net /dns-query 194.242.2.2 2a07:e340::2
adblock.dns.mullvad.net /dns-query 194.242.2.3 2a07:e340::3
base.dns.mullvad.net /dns-query 194.242.2.4 2a07:e340::4
extended.dns.mullvad.net /dns-query 194.242.2.5 2a07:e340::5
family.dns.mullvad.net /dns-query 194.242.2.6 2a07:e340::6
all.dns.mullvad.net /dns-query 194.242.2.9 2a07:e340::9
wikimedia-dns.org /dns-query 185.71.138.138 2001:67c:930::1
freedns.controld.com /p0 76.76.2.0 76.76.10.0 2606:1a40:: 2606:1a40:1::
freedns.controld.com /p1 76.76.2.1 76.76.10.1 2606:1a40::1 2606:1a40:1::1
freedns.controld.com /p2 76.76.2.2 76.76.10.2 2606:1a40::2 2606:1a40:1::2
freedns.controld.com /p3 76.76.2.3 76.76.10.3 2606:1a40::3 2606:1a40:1::3
freedns.controld.com /family 76.76.2.4 76.76.10.4 2606:1a40::4 2606:1a40:1::4
private.canadianshield.cira.ca /dns-query 149.112.121.10 149.112.122.10 2620:10a:80bb::10 2620:10a:80bc::10
protected.canadianshield.cira.ca /dns-query 149.112.121.20 149.112.122.20 2620:10a:80bb::20 2620:10a:80bc::20
family.canadianshield.cira.ca /dns-query 149.112.121.30 149.112.122.30 2620:10a:80bb::30 2620:10a:80bc::30";

pub(crate) fn known() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    KNOWN.lines().filter_map(|line| {
        let mut fields = line.splitn(3, ' ');
        Some((fields.next()?, fields.next()?, fields.next()?))
    })
}

pub(crate) fn addresses(ips: &str) -> impl Iterator<Item = IpAddr> + '_ {
    ips.split_ascii_whitespace()
        .filter_map(|ip| ip.parse().ok())
}

pub(crate) const NEXTDNS: &str = "dns.nextdns.io";
pub(crate) const NEXTDNS_V6: [[u8; 4]; 2] = [[0x2a, 0x07, 0xa8, 0xc0], [0x2a, 0x07, 0xa8, 0xc1]];
pub(crate) const CONTROLD: &str = "dns.controld.com";

pub fn known_addrs(h: &Https) -> Vec<IpAddr> {
    if !h.bootstrap.is_empty() {
        return h.bootstrap.clone();
    }
    if let Ok(ip) = h.host.parse::<IpAddr>() {
        return vec![ip];
    }
    // The provider's addresses for this path, else those of any path on the host.
    let on_host = || known().filter(|(host, _, _)| *host == h.host.as_ref());
    let exact = on_host().find(|(_, path, _)| *path == h.path.as_ref());
    if let Some((_, _, ips)) = exact.or_else(|| on_host().next()) {
        return addresses(ips).collect();
    }
    if &*h.host == NEXTDNS {
        let id = h.path[1..].split(['/', '?']).next().unwrap_or_default();
        let bytes: Option<Vec<u8>> = id
            .len()
            .is_multiple_of(2)
            .then(|| {
                (0..id.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&id[i..i + 2], 16).ok())
                    .collect()
            })
            .flatten();
        if let Some(b) = bytes.filter(|b| (1..=12).contains(&b.len())) {
            let mut out = vec![v4(45, 90, 28, 0), v4(45, 90, 30, 0)];
            for p in NEXTDNS_V6 {
                let mut a = [0u8; 16];
                a[..4].copy_from_slice(&p);
                a[16 - b.len()..].copy_from_slice(&b);
                out.push(IpAddr::from(a));
            }
            return out;
        }
    }
    if &*h.host == CONTROLD {
        return addresses("76.76.2.22 76.76.10.22 2606:1a40::22 2606:1a40:1::22").collect();
    }
    Vec::new()
}
