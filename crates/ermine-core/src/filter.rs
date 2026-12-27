//! Fail-closed packet filter for control's grant-only ACL rules.
use ipnet::IpNet;
use std::{collections::BTreeMap, net::IpAddr, ops::RangeInclusive};

pub type BTreeFilter = BTreeMap<String, Vec<Rule>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpProto(i64);
impl From<i64> for IpProto {
    fn from(value: i64) -> Self {
        Self(value)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Rule {
    pub src: SrcMatch,
    pub protos: Vec<IpProto>,
    pub dst: Vec<DstMatch>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SrcMatch {
    /// Sorted and apart, as [`merge`] leaves them: a group can have thousands of addresses.
    pub pfxs: Vec<IpNet>,
    /// Capabilities that match too. The control client puts their holders' addresses in `pfxs`;
    /// nothing matches a name here.
    pub caps: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DstMatch {
    pub ports: RangeInclusive<u16>,
    pub ips: Vec<IpNet>,
}
#[derive(Clone, Copy, Debug)]
pub struct PacketInfo {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ip_proto: IpProto,
    pub port: Option<u16>,
}

pub fn merge(nets: &mut Vec<IpNet>) {
    *nets = IpNet::aggregate(nets);
    nets.shrink_to_fit();
}
fn covers(nets: &[IpNet], ip: IpAddr) -> bool {
    let after = nets.partition_point(|n| n.addr() <= ip);
    after.checked_sub(1).is_some_and(|i| nets[i].contains(&ip))
}

pub trait FilterExt {
    fn can_access(&self, info: &PacketInfo) -> bool;
}
impl FilterExt for BTreeFilter {
    fn can_access(&self, info: &PacketInfo) -> bool {
        // As in Tailscale, any grant for the IP pair allows ICMP, whatever its protocol and ports.
        // The echo identifier is not a port.
        let icmp = match info.ip_proto.0 {
            1 => info.src.is_ipv4() && info.dst.is_ipv4(),
            58 => info.src.is_ipv6() && info.dst.is_ipv6(),
            _ => false,
        };
        self.values().flatten().any(|rule| {
            (icmp || rule.protos.contains(&info.ip_proto))
                && covers(&rule.src.pfxs, info.src)
                && rule.dst.iter().any(|dst| {
                    (icmp
                        || if matches!(info.ip_proto.0, 6 | 17 | 132) {
                            info.port.is_some_and(|port| dst.ports.contains(&port))
                        } else {
                            dst.ports == (0..=u16::MAX)
                        })
                        && dst.ips.iter().any(|net| net.contains(&info.dst))
                })
        })
    }
}

/// Merges a map update into named rule sets: access rules or grants.
pub fn apply_update<T>(
    filter: &mut BTreeMap<String, Vec<T>>,
    base: Option<Vec<T>>,
    clear: bool,
    named: impl IntoIterator<Item = (String, Option<Vec<T>>)>,
) {
    if clear {
        filter.clear();
    } else if let Some(base) = base {
        filter.insert("base".into(), base);
    }
    for (name, rules) in named {
        if name == "*" && rules.is_none() {
            continue;
        }
        match rules {
            Some(rules) if !rules.is_empty() => {
                filter.insert(name, rules);
            }
            _ => {
                filter.remove(&name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_list_is_searched_as_a_whole() {
        let mut nets: Vec<IpNet> = [
            "fd7a::9/128",
            "100.64.0.9/32",
            "10.0.0.0/8",
            "10.1.0.0/16",
            "100.64.0.8/32",
            "fd7a:1::/64",
            "192.168.1.7/24",
        ]
        .iter()
        .map(|n| n.parse().unwrap())
        .collect();
        merge(&mut nets);
        assert_eq!(nets.len(), 5, "{nets:?}");
        for (ip, inside) in [
            ("9.255.255.255", false),
            ("10.0.0.0", true),
            ("10.1.2.3", true),
            ("10.255.255.255", true),
            ("11.0.0.0", false),
            ("100.64.0.7", false),
            ("100.64.0.8", true),
            ("100.64.0.9", true),
            ("100.64.0.10", false),
            ("192.168.1.1", true),
            ("::", false),
            ("fd7a::9", true),
            ("fd7a::a", false),
            ("fd7a:1::ffff", true),
            ("ffff::", false),
        ] {
            assert_eq!(covers(&nets, ip.parse().unwrap()), inside, "{ip}");
        }
        assert!(!covers(&[], "10.0.0.1".parse().unwrap()));
    }
    #[test]
    fn rules_require_source_protocol_destination_and_port() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut filter = BTreeFilter::new();
        filter.insert(
            "base".into(),
            vec![Rule {
                src: SrcMatch {
                    pfxs: vec!["100.64.0.1/32".parse()?],
                    caps: vec![],
                },
                protos: vec![6.into()],
                dst: vec![DstMatch {
                    ports: 443..=443,
                    ips: vec!["100.64.0.2/32".parse()?],
                }],
            }],
        );
        let info = PacketInfo {
            src: "100.64.0.1".parse()?,
            dst: "100.64.0.2".parse()?,
            ip_proto: 6.into(),
            port: Some(443),
        };
        assert!(filter.can_access(&info));
        assert!(!filter.can_access(&PacketInfo {
            port: Some(80),
            ..info
        }));
        assert!(!filter.can_access(&PacketInfo {
            ip_proto: 17.into(),
            ..info
        }));
        assert!(!filter.can_access(&PacketInfo {
            src: "100.64.0.3".parse()?,
            ..info
        }));
        let rule = &mut filter.get_mut("base").ok_or("missing rule")?[0];
        rule.src = SrcMatch {
            pfxs: vec![],
            caps: vec!["cap".into()],
        };
        assert!(!filter.can_access(&info));
        Ok(())
    }

    #[test]
    fn icmp_matches_address_pairs_and_other_portless_protocols_require_all_ports()
    -> Result<(), Box<dyn std::error::Error>> {
        for (src, dst, wrong_src, wrong_dst, proto) in [
            ("100.64.0.1", "100.64.0.2", "100.64.0.3", "100.64.0.4", 1),
            ("fd7a::1", "fd7a::2", "fd7a::3", "fd7a::4", 58),
        ] {
            let mut filter = BTreeFilter::new();
            filter.insert(
                "base".into(),
                vec![Rule {
                    src: SrcMatch {
                        pfxs: vec![format!("{src}/{}", if proto == 1 { 32 } else { 128 }).parse()?],
                        caps: vec![],
                    },
                    protos: vec![6.into()],
                    dst: vec![DstMatch {
                        ports: 443..=443,
                        ips: vec![format!("{dst}/{}", if proto == 1 { 32 } else { 128 }).parse()?],
                    }],
                }],
            );
            let info = PacketInfo {
                src: src.parse()?,
                dst: dst.parse()?,
                ip_proto: proto.into(),
                port: None,
            };
            assert!(filter.can_access(&info));
            assert!(!filter.can_access(&PacketInfo {
                src: wrong_src.parse()?,
                ..info
            }));
            assert!(!filter.can_access(&PacketInfo {
                dst: wrong_dst.parse()?,
                ..info
            }));
            assert!(!filter.can_access(&PacketInfo {
                ip_proto: 17.into(),
                port: Some(443),
                ..info
            }));
            assert!(!filter.can_access(&PacketInfo {
                ip_proto: 6.into(),
                port: Some(12345),
                ..info
            }));
            let wrong_family_proto = if proto == 1 { 58 } else { 1 };
            filter.get_mut("base").ok_or("missing rule")?[0].protos =
                vec![wrong_family_proto.into()];
            assert!(!filter.can_access(&PacketInfo {
                ip_proto: wrong_family_proto.into(),
                ..info
            }));
            let rule = &mut filter.get_mut("base").ok_or("missing rule")?[0];
            rule.protos = vec![6.into(), 17.into()];
            assert!(filter.can_access(&PacketInfo {
                ip_proto: 17.into(),
                port: Some(443),
                ..info
            }));
            assert!(!filter.can_access(&PacketInfo {
                ip_proto: 17.into(),
                port: Some(80),
                ..info
            }));
            let rule = &mut filter.get_mut("base").ok_or("missing rule")?[0];
            rule.protos = vec![132.into()];
            for (port, allowed) in [(Some(443), true), (Some(80), false), (None, false)] {
                let sctp = PacketInfo {
                    ip_proto: 132.into(),
                    port,
                    ..info
                };
                assert_eq!(filter.can_access(&sctp), allowed, "{port:?}");
            }
            let rule = &mut filter.get_mut("base").ok_or("missing rule")?[0];
            rule.protos = vec![47.into()];
            rule.dst[0].ports = 0..=0;
            let portless = PacketInfo {
                ip_proto: 47.into(),
                port: None,
                ..info
            };
            assert!(!filter.can_access(&portless));
            filter.get_mut("base").ok_or("missing rule")?[0].dst[0].ports = 0..=u16::MAX;
            assert!(filter.can_access(&portless));
        }
        Ok(())
    }
}
