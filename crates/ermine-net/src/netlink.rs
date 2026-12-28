//! Minimal rtnetlink client for interface addresses, link state, routes and rules.
#[cfg(test)]
use crate::testing::{
    add_address, del_address, del_route, encoded, net as test_net, replace_route, replace_table,
};
use ermine_core::poll::{PollFd, PollFlags, Timespec, poll, timespec};
use ermine_core::small::invalid;
use ermine_core::underlay::{Family, source_for};
use ipnet::IpNet;
use rustix::net::{self, AddressFamily, RecvFlags, SocketFlags, SocketType, netdevice};
use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_OVERRUN: u16 = 4;
/// What a proxy monitor forwards when the kernel dropped notifications.
pub(crate) const OVERRUN: [u8; NLMSG_HDRLEN] = {
    let mut message = [0; NLMSG_HDRLEN];
    let (len, kind) = (16_u32.to_ne_bytes(), NLMSG_OVERRUN.to_ne_bytes());
    let mut at = 0;
    while at < len.len() {
        message[at] = len[at];
        at += 1;
    }
    message[4] = kind[0];
    message[5] = kind[1];
    message
};
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const IFLA_IFNAME: u16 = 3;
const ARPHRD_RAWIP: u32 = 519;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_DELADDR: u16 = 21;
const RTM_DELLINK: u16 = 17;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNETCONF: u16 = 80;
const NLMSG_DONE: u16 = 3;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_INTR: u16 = 0x10;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_CACHEINFO: u16 = 6;
const IFA_LABEL: u16 = 3;
const IFA_FLAGS: u16 = 8;
const IFA_F_NODAD: u32 = 0x02;
const IFLA_TXQLEN: u16 = 13;
const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTNH_F_ONLINK: u32 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_MULTIPATH: u16 = 9;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const RTA_MARK: u16 = 16;
const RTA_VIA: u16 = 18;
const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const SUPPRESS_COVERING: u32 = SPECIFIC as u32 - 1;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FIB_RULE_INVERT: u32 = 2;
const RTN_UNREACHABLE: u8 = 7;
const RTN_THROW: u8 = 9;
const MONITOR_GROUPS: u32 = 0x1 | 0x10 | 0x40 | 0x80 | 0x100 | IPV6_GROUPS;
// IPv6 routes and rules.
const IPV6_GROUPS: u32 = 0x400 | 0x4_0000;
// Forwarding and rp_filter writes, IPv4 and IPv6.
const NETCONF_GROUPS: u32 = 0x80_0000 | 0x100_0000;
const DUMP_TIMEOUT: Duration = Duration::from_secs(5);
const DUMP_LEN: usize = 64 * 1024;
const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_BLACKHOLE: u8 = 6;
const FR_ACT_UNREACHABLE: u8 = 7;
const RT_TABLE_UNSPEC: u8 = 0;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
const IFF_UP: u32 = 1;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;
const RT_SCOPE_NOWHERE: u8 = 255;
const RTN_UNICAST: u8 = 1;

// Messages per send; their acks must fit the default receive buffer.
const CHUNK: usize = 64;
const RECV_LEN: usize = 8192;

const SERVICE_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const SERVICE_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);
fn encode_address(prefix: IpNet, ifindex: u32, add: bool, out: &mut Vec<u8>) {
    // Host scope: never a source. Own label: ndm's write replaces the
    // first address labelled as the device, which must be the node's.
    let service = add && prefix.addr() == IpAddr::V4(SERVICE_V4);
    let scope = if service {
        RT_SCOPE_HOST
    } else {
        RT_SCOPE_UNIVERSE
    };
    out.extend_from_slice(&[family(prefix), prefix.prefix_len(), 0, scope]);
    out.extend_from_slice(&ifindex.to_ne_bytes());
    addr_attr(out, IFA_LOCAL, prefix.addr());
    addr_attr(out, IFA_ADDRESS, prefix.addr());
    if let Some(label) = service.then(|| service_label(ifindex)).flatten() {
        attr(out, IFA_LABEL, &label);
    }
    if add && prefix.addr() == IpAddr::V6(SERVICE_V6) {
        // Deprecated (preferred_lft 0), so source selection never picks
        // it; no DAD, so the resolver can bind it at once.
        attr(out, IFA_FLAGS, &IFA_F_NODAD.to_ne_bytes());
        let mut info = [0u8; 16];
        info[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
        attr(out, IFA_CACHEINFO, &info);
    }
}

// `<device>:s`, NUL-terminated. None when it exceeds IFNAMSIZ. Asks the kernel for the name: /sys
// may show another network namespace.
fn service_label(ifindex: u32) -> Option<Vec<u8>> {
    let name = interface_name(ifindex).ok()??;
    let mut label = name.bytes().to_vec();
    label.extend_from_slice(b":s\0");
    (label.len() <= 16).then_some(label)
}
pub(crate) fn is_service(ip: IpAddr) -> bool {
    ip == IpAddr::V4(SERVICE_V4) || ip == IpAddr::V6(SERVICE_V6)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Op {
    AddAddress {
        prefix: IpNet,
        ifindex: u32,
    },
    DelAddress {
        prefix: IpNet,
        ifindex: u32,
    },
    LinkUp {
        ifindex: u32,
    },
    LinkDown {
        ifindex: u32,
    },
    LinkTxQueueLen {
        ifindex: u32,
        len: u32,
    },
    RouteReplace {
        prefix: IpNet,
        ifindex: u32,
    },
    RouteDelete {
        prefix: IpNet,
        ifindex: u32,
    },
    RouteReplaceTable {
        prefix: IpNet,
        ifindex: u32,
        table: u32,
    },
    RouteDeleteTable {
        prefix: IpNet,
        ifindex: u32,
        table: u32,
    },
    RouteReplaceFrom {
        prefix: IpNet,
        ifindex: u32,
        table: u32,
        source: IpAddr,
    },
    RouteReplaceVia {
        prefix: IpNet,
        ifindex: u32,
        gateway: Option<IpAddr>,
        table: u32,
    },
    SpecialAdd(Special),
    SpecialDelete(Special),
    RuleAdd(Rule),
    RuleDel(Rule),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Special {
    pub prefix: IpNet,
    pub table: u32,
    pub kind: RouteKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RouteKind {
    Throw,
    /// Lowest preference, so a device route of the same prefix wins.
    Unreachable,
}

impl RouteKind {
    fn rtn(self) -> u8 {
        match self {
            Self::Throw => RTN_THROW,
            Self::Unreachable => RTN_UNREACHABLE,
        }
    }
    // One below u32::MAX: every IPv6 table has the kernel's own unreachable default there, and
    // replacing that one panics Linux 4.9 (BUG_ON in fib6_purge_rt).
    pub fn metric(self) -> u32 {
        match self {
            Self::Throw => 0,
            Self::Unreachable => u32::MAX - 1,
        }
    }
}

/// The shortest prefix that is not a covering route.
const SPECIFIC: u8 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RouteEntry {
    pub prefix: IpNet,
    pub table: u32,
    pub rtn: u8,
    pub oif: u32,
    pub metric: u32,
    pub source: Option<IpAddr>,
}

impl RouteEntry {
    pub fn is(&self, kind: RouteKind) -> bool {
        self.rtn == kind.rtn()
    }
    pub fn is_unicast(&self) -> bool {
        self.rtn == RTN_UNICAST
    }
    pub(crate) fn is_default(&self) -> bool {
        self.is_unicast() && self.prefix.prefix_len() == 0
    }
    /// Takes a large part of the internet from the default: `OpenVPN`'s 0.0.0.0/1 or `2000::/4`.
    pub(crate) fn is_covering(&self) -> bool {
        self.is_unicast() && (1..SPECIFIC).contains(&self.prefix.prefix_len())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Rule {
    pub pref: u32,
    pub fwmark: u32,
    pub mask: u32,
    pub table: u32,
    pub action: RuleAction,
    pub family: u8,
    pub dst: Option<IpNet>,
    pub src: Option<IpNet>,
    pub iif: Option<IfName>,
    /// `suppress_prefixlength 0`: a default route in the table does not count.
    pub no_default: bool,
}

#[derive(Clone, Copy, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct IfName([u8; 16]);
impl fmt::Debug for IfName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(self.bytes()))
    }
}
impl IfName {
    pub fn new(name: &[u8]) -> Option<Self> {
        let name = name.split(|&b| b == 0).next()?;
        if name.is_empty() || name.len() > 15 {
            return None;
        }
        let mut out = [0; 16];
        out[..name.len()].copy_from_slice(name);
        Some(Self(out))
    }
    pub fn bytes(&self) -> &[u8] {
        self.0.split(|&b| b == 0).next().unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RuleAction {
    Lookup,
    Unreachable,
    /// `suppress_prefixlength 7`: default and covering routes in the table do not count.
    LookupSpecific,
}

impl Op {
    pub fn is_delete(self) -> bool {
        matches!(
            self,
            Self::DelAddress { .. }
                | Self::RouteDelete { .. }
                | Self::RouteDeleteTable { .. }
                | Self::SpecialDelete(_)
                | Self::RuleDel(_)
        )
    }

    // An existing service or tailnet IPv6 address is ndm's copy, or left over from a run of ours
    // whose ledger is gone. This run owns it and removes it on exit.
    fn reclaims(self, errno: i32) -> bool {
        let Self::AddAddress { prefix, .. } = self else {
            return false;
        };
        errno == libc::EEXIST
            && match prefix.addr() {
                IpAddr::V4(a) => a == SERVICE_V4,
                IpAddr::V6(a) => a.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
            }
    }

    pub(crate) fn is_ipv6_route(&self) -> bool {
        matches!(self, Self::RouteReplace { prefix, .. } if prefix.addr().is_ipv6())
    }

    fn no_ipv6(self, errno: i32) -> bool {
        matches!(errno, libc::EACCES | libc::EAFNOSUPPORT | libc::EOPNOTSUPP)
            && match self {
                Self::AddAddress { prefix, .. }
                | Self::DelAddress { prefix, .. }
                | Self::RouteReplace { prefix, .. }
                | Self::RouteDelete { prefix, .. } => prefix.addr().is_ipv6(),
                Self::SpecialAdd(special) | Self::SpecialDelete(special) => {
                    special.prefix.addr().is_ipv6()
                }
                _ => false,
            }
    }

    fn tolerates(self, errno: i32) -> bool {
        if self.no_ipv6(errno) {
            return true;
        }
        match self {
            Self::AddAddress { .. } | Self::RuleAdd(_) => errno == libc::EEXIST,
            // Main-table fallback adds without replacing; an existing route stays. A link
            // that is down (ndm's or the admin's) takes none: the link-up reconcile adds it.
            Self::RouteReplace { prefix, .. } => {
                errno == libc::ENETDOWN
                    || errno == libc::EEXIST && tunnel_table(prefix) == u32::from(RT_TABLE_MAIN)
            }
            Self::RouteReplaceFrom { .. } => errno == libc::ENETDOWN,
            Self::RouteDelete { .. } | Self::RouteDeleteTable { .. } | Self::SpecialDelete(_) => {
                errno == libc::ENOENT || errno == libc::ESRCH
            }
            Self::RuleDel(_) => errno == libc::ENOENT,
            Self::DelAddress { .. } => errno == libc::EADDRNOTAVAIL || errno == libc::ENODEV,
            _ => false,
        }
    }

    fn accepted(self, errno: i32) -> bool {
        errno == 0 || (self.is_delete() && self.tolerates(errno)) || self.reclaims(errno)
    }

    pub(crate) fn encode(self, seq: u32, out: &mut Vec<u8>) {
        let (kind, flags) = match self {
            Self::AddAddress { .. } => (RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL),
            Self::DelAddress { .. } => (RTM_DELADDR, 0),
            Self::LinkUp { .. } | Self::LinkDown { .. } | Self::LinkTxQueueLen { .. } => {
                (RTM_NEWLINK, 0)
            }
            // Never replace a route someone else put in main.
            Self::RouteReplace { prefix, .. }
                if tunnel_table(prefix) == u32::from(RT_TABLE_MAIN) =>
            {
                (RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL)
            }
            Self::RouteReplace { .. }
            | Self::RouteReplaceTable { .. }
            | Self::RouteReplaceFrom { .. }
            | Self::RouteReplaceVia { .. }
            | Self::SpecialAdd(_) => (RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE),
            Self::RouteDelete { .. } | Self::RouteDeleteTable { .. } | Self::SpecialDelete(_) => {
                (RTM_DELROUTE, 0)
            }
            Self::RuleAdd(_) => (RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL),
            Self::RuleDel(_) => (RTM_DELRULE, 0),
        };
        let start = header(out, kind, NLM_F_REQUEST | NLM_F_ACK | flags, seq);
        match self {
            Self::AddAddress { prefix, ifindex } => encode_address(prefix, ifindex, true, out),
            Self::DelAddress { prefix, ifindex } => encode_address(prefix, ifindex, false, out),
            Self::LinkUp { ifindex } | Self::LinkDown { ifindex } => {
                let flags = u32::from(matches!(self, Self::LinkUp { .. })) * IFF_UP;
                out.extend_from_slice(&[0; 4]);
                out.extend_from_slice(&ifindex.to_ne_bytes());
                out.extend_from_slice(&flags.to_ne_bytes());
                out.extend_from_slice(&IFF_UP.to_ne_bytes());
            }
            Self::LinkTxQueueLen { ifindex, len } => {
                out.extend_from_slice(&[0; 4]);
                out.extend_from_slice(&ifindex.to_ne_bytes());
                out.extend_from_slice(&[0; 8]);
                attr(out, IFLA_TXQLEN, &len.to_ne_bytes());
            }
            Self::RouteReplace { prefix, ifindex } | Self::RouteDelete { prefix, ifindex } => {
                route(out, self.is_delete(), prefix, ifindex, tunnel_table(prefix));
            }
            Self::RouteReplaceTable {
                prefix,
                ifindex,
                table,
            }
            | Self::RouteDeleteTable {
                prefix,
                ifindex,
                table,
            } => route(out, self.is_delete(), prefix, ifindex, table),
            Self::RouteReplaceFrom {
                prefix,
                ifindex,
                table,
                source,
            } => {
                route(out, false, prefix, ifindex, table);
                addr_attr(out, RTA_PREFSRC, source);
            }
            Self::RouteReplaceVia {
                prefix,
                ifindex,
                gateway,
                table,
            } => {
                route(out, false, prefix, ifindex, table);
                if let Some(gateway) = gateway {
                    // Scope universe: the gateway, not the destination, is on the link.
                    out[start + NLMSG_HDRLEN + 6] = RT_SCOPE_UNIVERSE;
                    // It may be in no prefix of the link, as with a /32 from DHCP. The main route
                    // proved it usable.
                    if gateway.is_ipv4() {
                        out[start + NLMSG_HDRLEN + 8..start + NLMSG_HDRLEN + 12]
                            .copy_from_slice(&RTNH_F_ONLINK.to_ne_bytes());
                    }
                    if gateway.is_ipv4() == prefix.addr().is_ipv4() {
                        addr_attr(out, RTA_GATEWAY, gateway);
                    } else {
                        // struct rtvia: the family, then the address.
                        let mut via = u16::from(family(gateway.into())).to_ne_bytes().to_vec();
                        via.extend_from_slice(&octets(gateway));
                        attr(out, RTA_VIA, &via);
                    }
                }
            }
            Self::SpecialAdd(special) | Self::SpecialDelete(special) => special.encode(out),
            Self::RuleAdd(rule) | Self::RuleDel(rule) => rule.encode(out),
        }
        finish(out, start);
    }
}

// struct rtmsg plus attributes; tables above 255 go in RTA_TABLE as iproute2 does.
fn route(out: &mut Vec<u8>, delete: bool, prefix: IpNet, ifindex: u32, table: u32) {
    let (protocol, scope) = match (delete, prefix) {
        (true, _) => (0, RT_SCOPE_NOWHERE),
        (false, IpNet::V4(_)) => (RTPROT_BOOT, RT_SCOPE_LINK),
        (false, IpNet::V6(_)) => (RTPROT_BOOT, RT_SCOPE_UNIVERSE),
    };
    route_header(out, prefix, table, protocol, scope, RTN_UNICAST);
    attr(out, RTA_OIF, &ifindex.to_ne_bytes());
}

fn route_header(out: &mut Vec<u8>, prefix: IpNet, table: u32, protocol: u8, scope: u8, rtn: u8) {
    out.extend_from_slice(&[
        family(prefix),
        prefix.prefix_len(),
        0,
        0,
        u8::try_from(table).unwrap_or(RT_TABLE_UNSPEC),
        protocol,
        scope,
        rtn,
    ]);
    out.extend_from_slice(&0u32.to_ne_bytes());
    if table > 255 {
        attr(out, RTA_TABLE, &table.to_ne_bytes());
    }
    if prefix.prefix_len() > 0 {
        addr_attr(out, RTA_DST, prefix.network());
    }
}

pub fn tunnel_table(prefix: IpNet) -> u32 {
    // A default route stays in table 52: main already has the ISP's.
    if prefix.prefix_len() > 0 && ermine_core::settings::routes_in_main() {
        return u32::from(RT_TABLE_MAIN);
    }
    ermine_core::settings::tunnel_table(prefix.addr().is_ipv4())
}

impl Special {
    fn encode(self, out: &mut Vec<u8>) {
        route_header(
            out,
            self.prefix,
            self.table,
            RTPROT_BOOT,
            RT_SCOPE_UNIVERSE,
            self.kind.rtn(),
        );
        attr(out, RTA_PRIORITY, &self.metric().to_ne_bytes());
    }

    /// All instances share main, where each slot's unreachable routes have their own metric: no
    /// instance adds or deletes another's.
    pub fn metric(self) -> u32 {
        match self.kind {
            RouteKind::Unreachable if self.table == u32::from(RT_TABLE_MAIN) => {
                self.kind.metric() - u32::from(ermine_core::instance::slot())
            }
            kind => kind.metric(),
        }
    }
}

impl Rule {
    fn encode(self, out: &mut Vec<u8>) {
        let (action, table) = match self.action {
            RuleAction::Lookup | RuleAction::LookupSpecific => (FR_ACT_TO_TBL, self.table),
            RuleAction::Unreachable => (FR_ACT_UNREACHABLE, 0),
        };
        let dst_len = self.dst.map_or(0, |d| d.prefix_len());
        let header_table = u8::try_from(table).unwrap_or(RT_TABLE_UNSPEC);
        let src_len = self.src.map_or(0, |s| s.prefix_len());
        out.extend_from_slice(&[self.family, dst_len, src_len, 0, header_table, 0, 0, action]);
        out.extend_from_slice(&0u32.to_ne_bytes());
        attr(out, FRA_PRIORITY, &self.pref.to_ne_bytes());
        if self.mask != 0 {
            attr(out, FRA_FWMARK, &self.fwmark.to_ne_bytes());
            attr(out, FRA_FWMASK, &self.mask.to_ne_bytes());
        }
        if self.action == RuleAction::LookupSpecific {
            attr(
                out,
                FRA_SUPPRESS_PREFIXLEN,
                &SUPPRESS_COVERING.to_ne_bytes(),
            );
        } else if self.no_default {
            attr(out, FRA_SUPPRESS_PREFIXLEN, &0u32.to_ne_bytes());
        }
        if table > 255 {
            attr(out, FRA_TABLE, &table.to_ne_bytes());
        }
        if let Some(dst) = self.dst {
            addr_attr(out, FRA_DST, dst.network());
        }
        if let Some(src) = self.src {
            addr_attr(out, FRA_SRC, src.network());
        }
        if let Some(iif) = self.iif {
            attr(out, FRA_IIFNAME, &iif.0);
        }
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let route = if self.is_delete() { "del" } else { "replace" };
        let action = if self.is_delete() { "del" } else { "add" };
        match self {
            Self::AddAddress { prefix, ifindex } | Self::DelAddress { prefix, ifindex } => {
                write!(f, "address {action} {prefix} dev #{ifindex}")
            }
            Self::LinkUp { ifindex } | Self::LinkDown { ifindex } => {
                let state = if matches!(self, Self::LinkUp { .. }) {
                    "up"
                } else {
                    "down"
                };
                write!(f, "link set dev #{ifindex} {state}")
            }
            Self::LinkTxQueueLen { ifindex, len } => {
                write!(f, "link set dev #{ifindex} txqueuelen {len}")
            }
            Self::RouteReplace { prefix, ifindex } | Self::RouteDelete { prefix, ifindex } => {
                write!(f, "route {route} {prefix} dev #{ifindex}")
            }
            Self::RouteReplaceTable {
                prefix,
                ifindex,
                table,
            }
            | Self::RouteDeleteTable {
                prefix,
                ifindex,
                table,
            }
            | Self::RouteReplaceVia {
                prefix,
                ifindex,
                table,
                gateway: None,
            } => write!(f, "route {route} {prefix} dev #{ifindex} table {table}"),
            Self::RouteReplaceFrom {
                prefix,
                ifindex,
                table,
                source,
            } => write!(
                f,
                "route {route} {prefix} dev #{ifindex} table {table} src {source}"
            ),
            Self::RouteReplaceVia {
                prefix,
                ifindex,
                table,
                gateway: Some(gateway),
            } => write!(
                f,
                "route replace {prefix} via {gateway} dev #{ifindex} table {table}"
            ),
            Self::SpecialAdd(s) | Self::SpecialDelete(s) => write!(
                f,
                "route {action} {:?} {} table {}",
                s.kind, s.prefix, s.table
            ),
            Self::RuleAdd(rule) | Self::RuleDel(rule) => {
                write!(f, "rule {action} pref {} family {}", rule.pref, rule.family)
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{op}: {source}")]
    Op {
        op: Op,
        #[source]
        source: io::Error,
    },
    #[error("netlink: {0}")]
    Io(#[from] io::Error),
    #[error("netlink timed out after {0:?}")]
    Timeout(Duration),
    #[error("netlink cancelled")]
    Cancelled,
}

impl Error {
    /// The route has no IPv6 to go to: `disable_ipv6`, or a kernel without it.
    pub(crate) fn no_ipv6(&self) -> bool {
        matches!(self, Self::Op { op: Op::RouteReplaceTable { prefix, .. }, source }
            if prefix.addr().is_ipv6()
                && matches!(source.raw_os_error(), Some(libc::EACCES | libc::EAFNOSUPPORT)))
    }
}

fn family(prefix: IpNet) -> u8 {
    match prefix {
        IpNet::V4(_) => AF_INET,
        IpNet::V6(_) => AF_INET6,
    }
}

fn octets(addr: IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn addr_attr(out: &mut Vec<u8>, kind: u16, addr: IpAddr) {
    match addr {
        IpAddr::V4(a) => attr(out, kind, &a.octets()),
        IpAddr::V6(a) => attr(out, kind, &a.octets()),
    }
}

pub fn attr(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let len = u16::try_from(4 + data.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(align(out.len()), 0);
}

/// The netlink header; `finish` fills in the length.
fn header(out: &mut Vec<u8>, kind: u16, flags: u16, seq: u32) -> usize {
    let start = out.len();
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    start
}

/// The netlink and nfnetlink headers; `finish` fills in the length.
pub(crate) fn nf_header(
    out: &mut Vec<u8>,
    kind: u16,
    flags: u16,
    seq: u32,
    family: u8,
    res_id: u16,
) -> usize {
    let start = header(out, kind, flags, seq);
    out.extend_from_slice(&[family, 0]);
    out.extend_from_slice(&res_id.to_be_bytes());
    start
}

pub(crate) fn finish(out: &mut [u8], start: usize) {
    let len = u32::try_from(out.len() - start).unwrap_or(u32::MAX);
    out[start..start + 4].copy_from_slice(&len.to_ne_bytes());
}

// nft insists on the flag; ctnetlink of 4.9 masks it off and newer kernels accept both.
pub(crate) const NLA_F_NESTED: u16 = 0x8000;
pub(crate) fn nest(out: &mut Vec<u8>, kind: u16, body: &mut dyn FnMut(&mut Vec<u8>)) {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
    body(out);
    let len = u16::try_from(out.len() - start).unwrap_or(u16::MAX);
    out[start..start + 2].copy_from_slice(&len.to_ne_bytes());
}

pub const fn align(len: usize) -> usize {
    (len + 3) & !3
}

pub fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn parse_messages(mut b: &[u8], each: &mut dyn FnMut(u16, u32, &[u8])) -> io::Result<()> {
    while !b.is_empty() {
        let len = read_u32(b, 0).and_then(|n| usize::try_from(n).ok());
        let len = len.filter(|&n| n >= NLMSG_HDRLEN && n <= b.len());
        let Some(len) = len else {
            return Err(invalid("malformed netlink message"));
        };
        let kind = u16::from_ne_bytes([b[4], b[5]]);
        let seq = read_u32(b, 8).unwrap_or(0);
        each(kind, seq, &b[NLMSG_HDRLEN..len]);
        b = b.get(align(len)..).unwrap_or_default();
    }
    Ok(())
}

/// The manager's IPv6 policy check: rules 100 and 101 on its mark and `2001:db8::/128` in its
/// table, gone at once. Monitors drop it unread.
/// The first policy's own IPv6 rules look alike; their IPv4 twins and routes still tell of it.
fn probe(kind: u16, body: &[u8]) -> bool {
    let Some((probe_mark, probe_table)) = crate::manager::get().map(|m| m.probe) else {
        return false;
    };
    let Some(h) = body.get(..12).filter(|h| h[0] == AF_INET6) else {
        return false;
    };
    match kind {
        RTM_NEWRULE | RTM_DELRULE => {
            let (mut pref, mut mark, mut table) = (0, 0, u32::from(h[4]));
            for (kind, data) in attrs(&body[12..]) {
                let value = u32_attr(data).unwrap_or(0);
                match kind {
                    FRA_PRIORITY => pref = value,
                    FRA_FWMARK => mark = value,
                    FRA_TABLE => table = value,
                    _ => (),
                }
            }
            mark == probe_mark
                && match (pref, h[7]) {
                    (100, FR_ACT_TO_TBL) => table == probe_table,
                    (101, FR_ACT_BLACKHOLE) => true,
                    _ => false,
                }
        }
        RTM_NEWROUTE | RTM_DELROUTE => parse_route(body).is_some_and(|r| {
            r.table == probe_table
                && r.prefix.addr() == Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)
                && r.prefix.prefix_len() == 128
        }),
        _ => false,
    }
}

/// `probe` in classic BPF, for messages as Linux 4.9 lays them out; anything else passes.
#[allow(clippy::cast_possible_truncation)] // A short program.
fn probe_filter((mark, table): (u32, u32)) -> Vec<libc::sock_filter> {
    let [word, half, byte, length] = [0x20, 0x28, 0x30, 0x80];
    let [and, to_x, from_x, equal, equal_x, at_least, ret] =
        [0x54, 0x07, 0x87, 0x15, 0x1d, 0x35, 0x06];
    let op = |code: u16, k, jt, jf| libc::sock_filter { code, jt, jf, k };
    let pass = op(ret, u32::MAX, 0, 0);
    // Loads are big-endian, netlink fields in host order: hence `to_be`.
    let low = if cfg!(target_endian = "big") { 3 } else { 0 };
    let kind = |kind: u16| (from_x, 0, u32::from(kind.to_be()));
    let attr = |at, len: u16, kind: u16| {
        let head = (u32::from(len.to_be()) << 16) | u32::from(kind.to_be());
        (word, at, head)
    };
    let v6 = (byte, 16, u32::from(AF_INET6));
    let table = [attr(28, 8, FRA_TABLE), (word, 32, table.to_be())];
    let rule = |pref: u32, action| {
        [
            kind(RTM_NEWRULE),
            v6,
            (byte, 23, u32::from(action)),
            attr(44, 8, FRA_PRIORITY),
            (word, 48, pref.to_be()),
            attr(52, 8, FRA_FWMARK),
            (word, 56, mark.to_be()),
        ]
    };
    let route = [
        kind(RTM_NEWROUTE),
        v6,
        (byte, 17, 128),
        attr(36, 20, RTA_DST),
        (word, 40, 0x2001_0db8),
        (word, 44, 0),
        (word, 48, 0),
        (word, 52, 0),
    ];
    let mut out = vec![
        // A load past the end would drop the datagram.
        op(length, 0, 0, 0),
        op(at_least, 60, 1, 0),
        pass,
        // One message only.
        op(to_x, 0, 0, 0),
        op(byte, low, 0, 0),
        op(equal_x, 0, 1, 0),
        pass,
        // The kind for `from_x`, a removal as its addition.
        op(half, 4, 0, 0),
        op(and, u32::from((!1_u16).to_be()), 0, 0),
        op(to_x, 0, 0, 0),
    ];
    for checks in [
        [&rule(100, FR_ACT_TO_TBL)[..], &table].concat(),
        rule(101, FR_ACT_BLACKHOLE).to_vec(),
        [&route[..], &table].concat(),
    ] {
        let mut next = 2 * checks.len() as u8 + 1;
        for (load, at, value) in checks {
            next -= 2;
            out.extend([op(load, at, 0, 0), op(equal, value, 0, next)]);
        }
        out.push(op(ret, 0, 0, 0));
    }
    out.push(pass);
    out
}

/// Keeps `probe` messages from waking the reader, which still knows them if the kernel refuses.
#[allow(unsafe_code)]
#[allow(clippy::cast_possible_truncation)] // Small sizes.
fn drop_probes(socket: &impl AsFd) -> bool {
    let Some(manager) = crate::manager::get() else {
        return true;
    };
    let mut filter = probe_filter(manager.probe);
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: the kernel copies `program` and the `len` instructions behind it during the call.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const program).cast(),
            size_of_val(&program) as libc::socklen_t,
        )
    };
    rc == 0
}

fn parse_acks(b: &[u8], mut ack: impl FnMut(u32, i32)) -> io::Result<()> {
    let mut short = false;
    parse_messages(b, &mut |kind, seq, body| {
        if kind == NLMSG_ERROR {
            match read_u32(body, 0) {
                Some(error) => ack(seq, error.cast_signed().saturating_neg()),
                None => short = true,
            }
        }
    })?;
    if short {
        return Err(invalid("short netlink ack"));
    }
    Ok(())
}

fn ack_index(acked: &mut [bool], base: u32, seq: u32) -> Option<usize> {
    let index = usize::try_from(seq.wrapping_sub(base)).ok()?;
    let done = acked.get_mut(index)?;
    (!std::mem::replace(done, true)).then_some(index)
}

/// Sends a batch that asks for an acknowledgement of its last message only.
pub(crate) fn exchange(
    socket: &OwnedFd,
    request: &[u8],
    seqs: std::ops::Range<u32>,
    cancel: std::os::fd::BorrowedFd<'_>,
    timeout: Duration,
) -> Result<(), Error> {
    // The kernel takes a batch in one piece. If it refuses the size here, the send shows it.
    if net::sockopt::set_socket_send_buffer_size_force(socket, 2 * request.len()).is_err() {
        let _ = net::sockopt::set_socket_send_buffer_size(socket, 2 * request.len());
    }
    // The kernel handles the request inside the send: the timeout limits only the reply.
    send(socket, request)?;
    replies(
        socket,
        cancel,
        timeout,
        &mut vec![0; RECV_LEN],
        |datagram| {
            let mut result = None;
            parse_messages(datagram, &mut |kind, seq, body| {
                if kind != NLMSG_ERROR || !seqs.contains(&seq) {
                    return;
                }
                let errno =
                    read_u32(body, 0).map_or(libc::EPROTO, |e| e.cast_signed().saturating_neg());
                if errno != 0 {
                    result.get_or_insert(errno);
                } else if seq.wrapping_add(1) == seqs.end {
                    result.get_or_insert(0);
                }
            })?;
            match result {
                Some(0) => Ok(true),
                Some(errno) => Err(Error::Io(io::Error::from_raw_os_error(errno))),
                None => Ok(false),
            }
        },
    )
}

pub(crate) fn acks(
    socket: &OwnedFd,
    request: &[u8],
    seqs: std::ops::Range<u32>,
    cancel: impl AsFd,
    timeout: Duration,
) -> Result<Vec<i32>, Error> {
    send(socket, request)?;
    let mut errnos = vec![0; seqs.len()];
    let mut acked = vec![false; seqs.len()];
    let mut pending = seqs.len();
    if pending == 0 {
        return Ok(errnos);
    }
    replies(
        socket,
        cancel,
        timeout,
        &mut vec![0; RECV_LEN],
        |datagram| {
            parse_acks(datagram, |seq, errno| {
                if let Some(index) = ack_index(&mut acked, seqs.start, seq) {
                    errnos[index] = errno;
                    pending -= 1;
                }
            })?;
            Ok(pending == 0)
        },
    )?;
    Ok(errnos)
}

fn receive<E: From<io::Error>>(
    socket: &OwnedFd,
    buf: &mut [u8],
    retry_interrupted: bool,
    truncated: &'static str,
    mut ready: impl FnMut() -> Result<(), E>,
    mut each: impl FnMut(&[u8]) -> Result<bool, E>,
) -> Result<(), E> {
    loop {
        ready()?;
        let n = match recv(socket, buf) {
            Ok(n) => n,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || (retry_interrupted && e.kind() == io::ErrorKind::Interrupted) =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let datagram = buf.get(..n).ok_or_else(|| invalid(truncated))?;
        if each(datagram)? {
            return Ok(());
        }
    }
}

fn replies(
    socket: &OwnedFd,
    cancel: impl AsFd,
    timeout: Duration,
    buf: &mut [u8],
    each: impl FnMut(&[u8]) -> Result<bool, Error>,
) -> Result<(), Error> {
    let deadline = Instant::now() + timeout;
    receive(
        socket,
        buf,
        true,
        "truncated netlink reply",
        || wait(socket, &cancel, deadline, timeout),
        each,
    )
}

fn send(socket: &OwnedFd, out: &[u8]) -> io::Result<()> {
    loop {
        match rustix::io::write(socket, out) {
            Ok(n) if n == out.len() => return Ok(()),
            Ok(_) => return Err(invalid("short netlink send")),
            Err(rustix::io::Errno::INTR) => (),
            Err(error) => return Err(error.into()),
        }
    }
}

fn open() -> io::Result<OwnedFd> {
    socket(libc::NETLINK_ROUTE)
}

pub(crate) fn socket(protocol: i32) -> io::Result<OwnedFd> {
    if ermine_core::helper::remote() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let protocol = std::num::NonZeroU32::new(protocol.cast_unsigned()).map(net::Protocol::from_raw);
    net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        protocol,
    )
    .map_err(Into::into)
}

fn recv(socket: &impl AsFd, buf: &mut [u8]) -> io::Result<usize> {
    net::recv(socket, buf, RecvFlags::DONTWAIT | RecvFlags::TRUNC)
        .map(|(_, full)| full)
        .map_err(Into::into)
}

/// A link's name, `None` once gone. `SIOCGIFNAME` takes no `rtnl_lock` on Linux 4.9.
pub fn interface_name(index: u32) -> io::Result<Option<IfName>> {
    if ermine_core::helper::remote() {
        return crate::helper::query(&crate::helper::Request::Name(index));
    }
    let socket = net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    match net::netdevice::index_to_name_inlined(&socket, index) {
        Ok(name) => Ok(IfName::new(name.as_bytes())),
        Err(rustix::io::Errno::NODEV | rustix::io::Errno::NXIO) => Ok(None),
        // Linux allows any bytes in a name; rustix returns only UTF-8.
        Err(rustix::io::Errno::ILSEQ) => non_utf8_interface_name(index),
        Err(error) => Err(error.into()),
    }
}

#[cold]
fn non_utf8_interface_name(index: u32) -> io::Result<Option<IfName>> {
    Ok(news(RTM_GETLINK, &[0; 16])?
        .iter()
        .find(|body| read_u32(body, 4) == Some(index))
        .and_then(|body| {
            let name = attrs(body.get(16..)?).find(|(kind, _)| *kind == IFLA_IFNAME)?;
            IfName::new(name.1)
        }))
}

pub fn links() -> io::Result<Vec<(u32, u32, u32)>> {
    if ermine_core::helper::remote() {
        return crate::helper::query(&crate::helper::Request::Links);
    }
    Ok(news(RTM_GETLINK, &[0; 16])?
        .iter()
        .filter_map(|body| parse_link(body))
        .collect())
}

/// Point-to-point links with no link layer (`WireGuard`, tun). PPP and GRE differ: they may be
/// the only underlay between two sites.
pub fn is_vpn_link(flags: u32, kind: u32) -> bool {
    const IFF_POINTOPOINT: u32 = 0x10;
    const ARPHRD_NONE: u32 = 0xfffe;
    flags & IFF_POINTOPOINT != 0 && kind == ARPHRD_NONE
}

/// Whether link INDEX is the IPv4 side of 464XLAT (RFC 7335), which looks like a VPN.
pub fn is_clat(index: u32, addresses: &[(u32, IpNet)]) -> bool {
    addresses.iter().any(|(on, net)| {
        *on == index
            && matches!(net.addr(), IpAddr::V4(ip) if matches!(ip.octets(), [192, 0, 0, 0..=7]))
    })
}

// A cellular modem in raw IP mode looks like a tunnel, but has a parent device.
fn has_device(net: &Path, name: &[u8]) -> bool {
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    net.join(OsStr::from_bytes(name)).join("device").exists()
}

fn parse_link(b: &[u8]) -> Option<(u32, u32, u32)> {
    let kind = u32::from(u16::from_ne_bytes([*b.get(2)?, *b.get(3)?]));
    let (index, flags) = (read_u32(b, 4)?, read_u32(b, 8)?);
    let name = || attrs(b.get(16..)?).find(|(kind, _)| *kind == IFLA_IFNAME);
    let modem = is_vpn_link(flags, kind)
        && name().is_some_and(|(_, name)| has_device(Path::new("/sys/class/net"), name));
    Some((index, flags, if modem { ARPHRD_RAWIP } else { kind }))
}

// Delete, then add, so the kernel lists each after `first`. The host-scoped service address always
// stays at the head, and ndm's label lookup skips it.
fn behind(here: &[IpNet], first: IpNet, ifindex: u32) -> Option<Vec<Op>> {
    let at = here.iter().position(|a| *a == first)?;
    Some(
        here[..at]
            .iter()
            .filter(|a| a.addr() != IpAddr::V4(SERVICE_V4))
            .flat_map(|&prefix| {
                [
                    Op::DelAddress { prefix, ifindex },
                    Op::AddAddress { prefix, ifindex },
                ]
            })
            .collect(),
    )
}

pub fn move_behind(device: &str, first: IpNet) -> io::Result<bool> {
    let ifindex = self::ifindex(device)?;
    let here: Vec<IpNet> = addresses()?
        .into_iter()
        .filter(|(index, a)| *index == ifindex && a.addr().is_ipv4())
        .map(|(_, a)| a)
        .collect();
    let Some(ops) = behind(&here, first, ifindex) else {
        return Ok(false);
    };
    let (never, _hold) = rustix::pipe::pipe()?;
    apply(&ops, &never, Duration::from_secs(5)).map_err(io::Error::other)?;
    Ok(true)
}

pub fn addresses() -> io::Result<Vec<(u32, IpNet)>> {
    if ermine_core::helper::remote() {
        return crate::helper::query(&crate::helper::Request::Addresses);
    }
    Ok(news(RTM_GETADDR, &[0; 8])?
        .iter()
        .filter_map(|body| parse_address(body))
        .collect())
}

fn deprecated(b: &[u8]) -> bool {
    b.get(2).is_some_and(|flags| flags & 0x20 != 0)
}

fn parse_address(b: &[u8]) -> Option<(u32, IpNet)> {
    let (family, prefix) = (*b.first()?, *b.get(1)?);
    let index = read_u32(b, 4)?;
    let (mut local, mut address) = (None, None);
    for (kind, data) in attrs(b.get(8..)?) {
        let ip = ip_attr(family, data);
        match kind {
            IFA_LOCAL => local = ip,
            IFA_ADDRESS => address = ip,
            _ => (),
        }
    }
    // IFA_ADDRESS is the peer on point-to-point links.
    Some((index, IpNet::new(local.or(address)?, prefix).ok()?))
}

/// Bodies of the NEW replies to a GET dump.
fn news(kind: u16, header: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let replies = dump_on(&open()?, kind, header, 1)?;
    Ok(replies
        .into_iter()
        .filter(|(k, _)| *k == kind - 2)
        .map(|(_, body)| body)
        .collect())
}

#[cold]
pub(crate) fn dump_on(
    socket: &OwnedFd,
    kind: u16,
    header: &[u8],
    seq: u32,
) -> io::Result<Vec<(u16, Vec<u8>)>> {
    dump_cancellable(socket, kind, header, seq, &AtomicBool::new(false))
}

fn dump_cancellable(
    socket: &OwnedFd,
    kind: u16,
    header: &[u8],
    seq: u32,
    cancel: &AtomicBool,
) -> io::Result<Vec<(u16, Vec<u8>)>> {
    let mut tries = 0;
    loop {
        check_cancel(cancel)?;
        match transact(
            socket,
            kind,
            header,
            seq,
            cancel,
            true,
            (DUMP_TIMEOUT, DUMP_LEN),
        ) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted && tries < 3 => tries += 1,
            other => return other,
        }
    }
}

// The kernel changed the table during the dump, so it may have missed entries.
fn dump_interrupted(mut b: &[u8]) -> bool {
    while b.len() >= NLMSG_HDRLEN {
        if u16::from_ne_bytes([b[6], b[7]]) & NLM_F_DUMP_INTR != 0 {
            return true;
        }
        let len = read_u32(b, 0).and_then(|n| usize::try_from(n).ok());
        match len.filter(|&n| n >= NLMSG_HDRLEN) {
            Some(n) => b = b.get(align(n)..).unwrap_or_default(),
            None => return false,
        }
    }
    false
}

pub(crate) fn transact(
    socket: &OwnedFd,
    kind: u16,
    header: &[u8],
    seq: u32,
    cancel: &AtomicBool,
    dump: bool,
    (timeout, buffer_len): (Duration, usize),
) -> io::Result<Vec<(u16, Vec<u8>)>> {
    let mut request = Vec::with_capacity(NLMSG_HDRLEN + header.len());
    let flags = if dump {
        NLM_F_REQUEST | NLM_F_DUMP
    } else {
        NLM_F_REQUEST
    };
    self::header(&mut request, kind, flags, seq);
    request.extend_from_slice(header);
    finish(&mut request, 0);
    send(socket, &request)?;
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut interrupted = false;
    receive(
        socket,
        &mut vec![0; buffer_len],
        false,
        "truncated netlink dump",
        || {
            check_cancel(cancel)?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let spec = timespec(left.min(Duration::from_millis(100)));
            let mut fds = [PollFd::new(socket, PollFlags::IN)];
            match poll(&mut fds, Some(&spec)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
                Err(error) => Err(io::Error::from(error)),
            }
        },
        |datagram| {
            interrupted |= dump_interrupted(datagram);
            let done = collect_reply(datagram, seq, dump, &mut out)?;
            if done && interrupted {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(done)
            }
        },
    )?;
    Ok(out)
}

fn collect_reply(
    datagram: &[u8],
    seq: u32,
    dump: bool,
    out: &mut Vec<(u16, Vec<u8>)>,
) -> io::Result<bool> {
    let mut done = None;
    parse_messages(datagram, &mut |kind, got, body| {
        if got != seq || done.is_some() {
            return;
        }
        match kind {
            NLMSG_DONE => done = Some(dump_end(body)),
            NLMSG_ERROR => {
                if dump && read_u32(body, 0) == Some(0) {
                    return;
                }
                done = Some(match read_u32(body, 0) {
                    None => Err(invalid("short netlink ack")),
                    Some(0) => Ok(()),
                    Some(error) => Err(io::Error::from_raw_os_error(
                        error.cast_signed().saturating_neg(),
                    )),
                });
            }
            _ => {
                out.push((kind, body.to_vec()));
                if !dump {
                    done = Some(Ok(()));
                }
            }
        }
    })?;
    done.map_or(Ok(false), |result| result.map(|()| true))
}

fn check_cancel(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        Err(io::ErrorKind::Interrupted.into())
    } else {
        Ok(())
    }
}

#[derive(Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Topology {
    pub addresses: Vec<(u32, IpNet)>,
    pub deprecated: Vec<IpAddr>,
    pub links: Vec<(u32, u32, u32)>,
    pub routes: Vec<RouteEntry>,
    /// Each candidate with the interface our marked sockets reach it by: `NO_ROUTE` when
    /// the kernel says there is none, 0 when it did not say.
    pub lookups: Vec<(IpAddr, u32)>,
    pub gateway: Option<(Ipv4Addr, Ipv4Addr, u32)>,
}

pub const NO_ROUTE: u32 = u32::MAX;

pub const MAX_LOOKUPS: usize = 1024;

/// Any failed dump fails the call. The caller must watch for topology changes meanwhile. Only for
/// a process without a helper: a helper answers `topology_request`.
pub fn topology(cancel: &AtomicBool, candidates: &[IpAddr]) -> io::Result<Topology> {
    topology_via(cancel, candidates, lookup_oif())
}

// Bound sockets route only through the selected device; so do the lookups.
fn lookup_oif() -> u32 {
    if ermine_core::underlay::binds() {
        ermine_core::settings::underlay_selected().map_or(0, |s| s.ifindex)
    } else {
        0
    }
}

/// The request for `topology` to the helper's `TOPOLOGY` domain. The reply is one frame of at most
/// `helper::MAX_FRAME` bytes; closing the stream cancels.
pub fn topology_request(candidates: &[IpAddr]) -> io::Result<Vec<u8>> {
    let candidates = &candidates[..candidates.len().min(MAX_LOOKUPS)];
    let mut frame = Vec::new();
    let request = (lookup_oif(), candidates);
    ermine_core::helper::write(&mut frame, &ermine_core::wire::encode(&request))?;
    Ok(frame)
}

pub fn topology_reply(body: &[u8]) -> io::Result<Topology> {
    let reply: Result<Topology, String> = ermine_core::wire::decode(body)?;
    reply.map_err(io::Error::other)
}

pub fn topology_via(cancel: &AtomicBool, candidates: &[IpAddr], oif: u32) -> io::Result<Topology> {
    let candidates = &candidates[..candidates.len().min(MAX_LOOKUPS)];
    let socket = open()?;
    topology_on(&socket, cancel, candidates, oif)
}

fn topology_on(
    socket: &OwnedFd,
    cancel: &AtomicBool,
    candidates: &[IpAddr],
    oif: u32,
) -> io::Result<Topology> {
    let mut out = Topology::default();
    let replies = dump_cancellable(socket, RTM_GETADDR, &[0; 8], 1, cancel)?;
    for (kind, body) in replies {
        // The dump also lists the addresses of other families, as MCTP's.
        if kind == RTM_NEWADDR && matches!(body.first(), Some(&(AF_INET | AF_INET6))) {
            let address = parse_address(&body).ok_or_else(|| invalid("invalid address"))?;
            if deprecated(&body) {
                out.deprecated.push(address.1.addr());
            }
            out.addresses.push(address);
        }
    }
    let replies = dump_cancellable(socket, RTM_GETLINK, &[0; 16], 2, cancel)?;
    for (kind, body) in replies {
        if kind == RTM_NEWLINK {
            out.links
                .push(parse_link(&body).ok_or_else(|| invalid("short link"))?);
        }
    }
    for (seq, family) in [(3, AF_INET), (4, AF_INET6)] {
        let mut header = [0; 12];
        header[0] = family;
        let replies = match dump_cancellable(socket, RTM_GETROUTE, &header, seq, cancel) {
            // IPv6 can be absent on small kernels.
            Err(e)
                if family == AF_INET6
                    && matches!(
                        e.raw_os_error(),
                        Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP)
                    ) =>
            {
                Vec::new()
            }
            other => other?,
        };
        out.routes.extend(
            replies
                .iter()
                .filter(|(kind, _)| *kind == RTM_NEWROUTE)
                .filter_map(|(_, body)| parse_route(body)),
        );
    }
    for (seq, &addr) in (5..).zip(candidates) {
        check_cancel(cancel)?;
        let mut found = route_oif(socket, (addr, None), oif, seq, cancel)?;
        // As a send does: routes may depend on the source.
        if found == NO_ROUTE
            && addr.is_ipv6()
            && let Some(from) = source_for(Family::Dual, SocketAddr::new(addr, 9))
        {
            found = route_oif(socket, (addr, Some(from)), oif, seq, cancel)?;
        }
        out.lookups.push((addr, found));
    }
    check_cancel(cancel)?;
    out.gateway = route_gateway(socket, oif, cancel)?;
    Ok(out)
}

// The kernel's route for marked IPv4 to any public address: the default route of the
// table marked traffic uses. None without a gateway (a point-to-point link) or a route.
fn route_gateway(
    socket: &OwnedFd,
    oif: u32,
    cancel: &AtomicBool,
) -> io::Result<Option<(Ipv4Addr, Ipv4Addr, u32)>> {
    match lookup(
        socket,
        (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), None),
        oif,
        1 << 30,
        cancel,
        parse_gateway,
    ) {
        Err(e) if absent(&e) => Ok(None),
        r => r,
    }
}

fn parse_gateway(body: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u32)> {
    if body.first() != Some(&AF_INET) {
        return None;
    }
    let (mut gateway, mut source, mut oif) = (None, None, 0);
    for (kind, data) in attrs(body.get(12..)?) {
        match kind {
            RTA_GATEWAY => gateway = <[u8; 4]>::try_from(data).ok().map(Ipv4Addr::from),
            RTA_PREFSRC => source = <[u8; 4]>::try_from(data).ok().map(Ipv4Addr::from),
            RTA_OIF => oif = u32_attr(data)?,
            _ => (),
        }
    }
    Some((gateway?, source?, oif))
}

// The interface for our marked socket to `addr`: `NO_ROUTE` when the kernel has none, 0 when the
// answer does not say.
fn route_oif(
    socket: &OwnedFd,
    (addr, from): (IpAddr, Option<IpAddr>),
    oif: u32,
    seq: u32,
    cancel: &AtomicBool,
) -> io::Result<u32> {
    match lookup(socket, (addr, from), oif, seq, cancel, reply_oif) {
        Ok(o) => Ok(o.unwrap_or(0)),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(
                    libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EAFNOSUPPORT | libc::EOPNOTSUPP
                )
            ) =>
        {
            Ok(NO_ROUTE)
        }
        Err(e) if absent(&e) => Ok(0),
        Err(e) => Err(e),
    }
}

fn reply_oif(body: &[u8]) -> Option<u32> {
    const RTN_BLACKHOLE: u8 = 6;
    const RTN_PROHIBIT: u8 = 8;
    if matches!(
        *body.get(7)?,
        RTN_BLACKHOLE | RTN_UNREACHABLE | RTN_PROHIBIT
    ) {
        return Some(NO_ROUTE);
    }
    attrs(body.get(12..)?)
        .find_map(|(kind, data)| (kind == RTA_OIF).then(|| u32_attr(data)).flatten())
}

fn absent(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc::ENETUNREACH
                | libc::EHOSTUNREACH
                | libc::EACCES
                | libc::EINVAL
                | libc::EAFNOSUPPORT
        )
    )
}

fn lookup<T>(
    socket: &OwnedFd,
    (addr, from): (IpAddr, Option<IpAddr>),
    oif: u32,
    seq: u32,
    cancel: &AtomicBool,
    parse: fn(&[u8]) -> Option<T>,
) -> io::Result<Option<T>> {
    let mut header = vec![0; 12];
    header[0] = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
    header[1] = if addr.is_ipv4() { 32 } else { 128 };
    addr_attr(&mut header, RTA_DST, addr);
    if let Some(from) = from {
        header[2] = header[1];
        addr_attr(&mut header, RTA_SRC, from);
    }
    attr(
        &mut header,
        RTA_MARK,
        &ermine_core::instance::mark().to_ne_bytes(),
    );
    if oif != 0 {
        attr(&mut header, RTA_OIF, &oif.to_ne_bytes());
    }
    let replies = transact(
        socket,
        RTM_GETROUTE,
        &header,
        seq,
        cancel,
        false,
        // One route: the kernel builds it in less than a page or 8192 bytes.
        (DUMP_TIMEOUT, RECV_LEN),
    )?;
    Ok(replies
        .iter()
        .filter(|(kind, _)| *kind == RTM_NEWROUTE)
        .find_map(|(_, body)| parse(body)))
}

// A dump can fail in its last message: 4.9 reports an unsupported rule family that way.
fn dump_end(body: &[u8]) -> io::Result<()> {
    let code = read_u32(body, 0).map_or(0, u32::cast_signed);
    if code < 0 {
        Err(io::Error::from_raw_os_error(code.saturating_neg()))
    } else {
        Ok(())
    }
}

pub fn attrs(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes([*b.first()?, *b.get(1)?]));
        let kind = u16::from_ne_bytes([*b.get(2)?, *b.get(3)?]) & 0x3fff;
        let data = b.get(4..len)?;
        b = b.get(align(len)..).unwrap_or_default();
        Some((kind, data))
    })
}

fn u32_attr(data: &[u8]) -> Option<u32> {
    read_u32(data, 0)
}

fn ip_attr(family: u8, data: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
        AF_INET6 => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
        _ => None,
    }
}

/// Fails (`EOPNOTSUPP`, `EAFNOSUPPORT`) on kernels without policy routing.
#[cold]
pub fn rules(family: u8) -> io::Result<Vec<Rule>> {
    if ermine_core::helper::remote() {
        return crate::helper::query(&crate::helper::Request::Rules(family));
    }
    let mut header = [0; 12];
    header[0] = family;
    Ok(news(RTM_GETRULE, &header)?
        .iter()
        .filter_map(|body| parse_rule(body))
        .collect())
}

fn parse_rule(b: &[u8]) -> Option<Rule> {
    let h = b.get(..12)?;
    let flags = read_u32(h, 8)?;
    if h[3] != 0 || flags & FIB_RULE_INVERT != 0 {
        return None;
    }
    let action = match h[7] {
        FR_ACT_TO_TBL => RuleAction::Lookup,
        FR_ACT_UNREACHABLE => RuleAction::Unreachable,
        _ => return None,
    };
    let mut rule = Rule {
        pref: 0,
        fwmark: 0,
        mask: 0,
        table: u32::from(h[4]),
        action,
        family: h[0],
        dst: None,
        no_default: false,
        src: None,
        iif: None,
    };
    for (kind, data) in attrs(&b[12..]) {
        match kind {
            FRA_PRIORITY => rule.pref = u32_attr(data)?,
            FRA_FWMARK => rule.fwmark = u32_attr(data)?,
            FRA_FWMASK => rule.mask = u32_attr(data)?,
            FRA_TABLE => rule.table = u32_attr(data)?,
            FRA_DST => rule.dst = IpNet::new(ip_attr(h[0], data)?, h[1]).ok(),
            FRA_SRC => rule.src = IpNet::new(ip_attr(h[0], data)?, h[2]).ok(),
            FRA_IIFNAME => rule.iif = Some(IfName::new(data)?),
            // Unset suppress_prefixlen is dumped as -1.
            FRA_SUPPRESS_PREFIXLEN if u32_attr(data) == Some(u32::MAX) => (),
            FRA_SUPPRESS_PREFIXLEN if u32_attr(data) == Some(0) => rule.no_default = true,
            FRA_SUPPRESS_PREFIXLEN
                if u32_attr(data) == Some(SUPPRESS_COVERING) && action == RuleAction::Lookup =>
            {
                rule.action = RuleAction::LookupSpecific;
            }
            // Output interface, goto, tunnel id, suppressors, uid, proto and ports.
            4 | 12..=14 | 17 | 20 | 22..=31 => return None,
            _ => (),
        }
    }
    if rule.mask == 0 && rule.fwmark != 0 {
        rule.mask = u32::MAX;
    }
    if action == RuleAction::Unreachable {
        rule.table = 0;
    }
    Some(rule)
}

/// A multipath route is one entry for each next hop.
#[cold]
pub fn routes(family: u8) -> io::Result<Vec<RouteEntry>> {
    if ermine_core::helper::remote() {
        return crate::helper::query(&crate::helper::Request::Routes(family));
    }
    Ok(route_hops(family)?.into_iter().map(|(r, _)| r).collect())
}

/// Unicast default routes of `family` in every table, with their gateways. Local only: the routing
/// thread copies one into its own table.
#[cold]
pub fn default_gateways(family: u8) -> io::Result<Vec<(RouteEntry, Option<IpAddr>)>> {
    let mut hops = route_hops(family)?;
    hops.retain(|(route, _)| route.is_default());
    Ok(hops)
}

fn route_hops(family: u8) -> io::Result<Vec<(RouteEntry, Option<IpAddr>)>> {
    let mut header = [0; 12];
    header[0] = family;
    Ok(news(RTM_GETROUTE, &header)?
        .iter()
        .flat_map(|body| hops(body))
        .collect())
}

/// A route as one entry for each next hop, with its gateway.
fn hops(body: &[u8]) -> Vec<(RouteEntry, Option<IpAddr>)> {
    let Some(route) = parse_route(body) else {
        return Vec::new();
    };
    let gateway = |attributes| {
        attrs(attributes).find_map(|(kind, data)| match kind {
            RTA_GATEWAY => ip_attr(body[0], data),
            // An IPv4 route with an IPv6 next hop.
            RTA_VIA => {
                let family = u16::from_ne_bytes(*data.first_chunk()?);
                ip_attr(u8::try_from(family).ok()?, data.get(2..)?)
            }
            _ => None,
        })
    };
    let all = body.get(12..).unwrap_or_default();
    let Some((_, mut data)) = attrs(all).find(|(kind, _)| *kind == RTA_MULTIPATH) else {
        return vec![(route, gateway(all))];
    };
    let mut out = Vec::new();
    // struct rtnexthop: length, flags, hops, link; its attributes follow.
    while let (Some(len), Some(oif)) = (data.first_chunk::<2>(), read_u32(data, 4)) {
        let len = usize::from(u16::from_ne_bytes(*len)).max(8);
        let own = data.get(8..len).unwrap_or_default();
        out.push((RouteEntry { oif, ..route }, gateway(own)));
        data = data.get(align(len)..).unwrap_or_default();
    }
    out
}

fn parse_route(b: &[u8]) -> Option<RouteEntry> {
    let h = b.get(..12)?;
    if h[2] != 0 {
        return None;
    }
    let mut table = u32::from(h[4]);
    let mut oif = 0;
    let mut metric = 0;
    let mut dst = None;
    let mut source = None;
    for (kind, data) in attrs(&b[12..]) {
        match kind {
            RTA_DST => dst = ip_attr(h[0], data),
            RTA_OIF => oif = u32_attr(data)?,
            RTA_PRIORITY => metric = u32_attr(data)?,
            RTA_TABLE => table = u32_attr(data)?,
            RTA_PREFSRC => source = ip_attr(h[0], data),
            _ => (),
        }
    }
    let addr = match (dst, h[0]) {
        (Some(ip), _) => ip,
        (None, AF_INET) => IpAddr::from([0u8; 4]),
        (None, AF_INET6) => IpAddr::from([0u8; 16]),
        _ => return None,
    };
    Some(RouteEntry {
        prefix: IpNet::new(addr, h[1]).ok()?,
        table,
        rtn: h[7],
        oif,
        metric,
        source,
    })
}

#[derive(Debug)]
pub struct Monitor {
    fd: OwnedFd,
    channel: Option<std::os::unix::net::UnixStream>,
}

impl Monitor {
    pub(crate) fn proxy(fd: OwnedFd, channel: std::os::unix::net::UnixStream) -> Self {
        Self {
            fd,
            channel: Some(channel),
        }
    }
}
impl From<OwnedFd> for Monitor {
    fn from(fd: OwnedFd) -> Self {
        Self { fd, channel: None }
    }
}
impl From<std::os::unix::net::UnixDatagram> for Monitor {
    fn from(fd: std::os::unix::net::UnixDatagram) -> Self {
        OwnedFd::from(fd).into()
    }
}
impl AsFd for Monitor {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        if let Some(channel) = &self.channel {
            let _ = channel.shutdown(std::net::Shutdown::Both);
        }
    }
}

#[cold]
pub fn monitor() -> io::Result<Monitor> {
    if ermine_core::helper::remote() {
        return crate::helper::monitor(false);
    }
    monitor_groups(MONITOR_GROUPS).map(Into::into)
}

/// `monitor`, but also reports forwarding and `rp_filter` writes, as `Change::Rule(None)`. Only for
/// the routing thread, which runs where netlink is: no proxy.
#[cold]
pub(crate) fn routing_monitor() -> io::Result<Monitor> {
    monitor_groups(MONITOR_GROUPS | NETCONF_GROUPS).map(Into::into)
}

const LINK_GROUPS: u32 = 0x1 | 0x10 | 0x100;

#[cold]
pub fn link_monitor() -> io::Result<Monitor> {
    if ermine_core::helper::remote() {
        return crate::helper::monitor(true);
    }
    monitor_groups(LINK_GROUPS).map(Into::into)
}

#[cold]
fn monitor_groups(groups: u32) -> io::Result<OwnedFd> {
    let socket = socket(libc::NETLINK_ROUTE)?;
    if groups & IPV6_GROUPS != 0 {
        drop_probes(&socket);
    }
    net::bind(&socket, &net::netlink::SocketAddrNetlink::new(0, groups))?;
    Ok(socket)
}

/// Bounded notification drain for netcheck. A loss counts as a change. Truncated or malformed data
/// is an error.
pub fn topology_changed(socket: &impl AsFd, buf: &mut [u8]) -> io::Result<bool> {
    let mut changed = false;
    for _ in 0..64 {
        let n = match recv(socket, buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(changed),
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => return Ok(true),
            Err(e) => return Err(e),
        };
        let datagram = buf
            .get(..n)
            .ok_or_else(|| invalid("truncated topology event"))?;
        let mut consumed = 0;
        parse_messages(datagram, &mut |kind, _, body| {
            consumed += align(NLMSG_HDRLEN + body.len());
            changed |= !probe(kind, body)
                && matches!(
                    kind,
                    RTM_NEWLINK
                        | RTM_DELLINK
                        | RTM_NEWADDR
                        | RTM_DELADDR
                        | RTM_NEWROUTE
                        | RTM_DELROUTE
                        | RTM_NEWRULE
                        | RTM_DELRULE
                        | NLMSG_ERROR
                        | NLMSG_OVERRUN
                );
        })?;
        if n == 0 || consumed < n {
            return Err(invalid("short topology event"));
        }
    }
    Ok(true)
}

/// A proxy monitor is usable only after the helper has bound its netlink socket.
pub fn monitor_ready(socket: &impl AsFd) -> io::Result<bool> {
    if !ermine_core::helper::remote() {
        return Ok(true);
    }
    let mut bytes = [0; 32];
    match rustix::net::recv(
        socket,
        &mut bytes,
        rustix::net::RecvFlags::DONTWAIT | rustix::net::RecvFlags::PEEK,
    ) {
        Ok((n, _)) if bytes.get(..n) == Some(crate::helper::MONITOR_READY) => {
            let _ = rustix::net::recv(socket, &mut bytes, rustix::net::RecvFlags::DONTWAIT)?;
            Ok(true)
        }
        Err(rustix::io::Errno::AGAIN) => Ok(false),
        Ok(_) => Err(invalid("proxy monitor failed to initialize")),
        Err(error) => Err(error.into()),
    }
}

/// Reads every queued notification: whether one may affect a `wanted`, default or covering
/// route, a rule, a link or an address, and whether one is of a link or an address. Lost ones
/// count as both.
#[cold]
pub fn drain_news(
    socket: &impl AsFd,
    wanted: impl Fn(&RouteEntry) -> bool,
    buf: &mut [u8],
    seen: &mut LinkSet,
) -> (bool, bool) {
    let (mut relevant, mut links) = (false, false);
    drain_changes(socket, buf, &mut |c| match c {
        Change::Link { .. } | Change::Address { .. } | Change::Lost => {
            let news = seen.news(c);
            (relevant, links) = (relevant || news, links || news);
        }
        Change::Route(r) => {
            relevant |= r.is_none_or(|r| wanted(&r) || r.prefix.prefix_len() < SPECIFIC);
        }
        Change::Rule(_) => relevant = true,
    });
    (relevant, links)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// A link with its `IFF_*` flags; `gone` for a removal.
    Link { index: u32, flags: u32, gone: bool },
    /// An address of a link; `None` when unreadable.
    Address {
        index: u32,
        net: Option<IpNet>,
        gone: bool,
    },
    /// `None`: a route `RouteEntry` cannot describe.
    Route(Option<RouteEntry>),
    /// `None`: a rule `Rule` cannot describe, or a sysctl (`routing_monitor`).
    Rule(Option<Rule>),
    /// Lost, cut short or unreadable: anything may have changed.
    Lost,
}

/// Link flags and addresses as notified, to tell news from a repeat: an IPv6 lifetime refresh
/// re-announces an address, and a link its flags.
#[derive(Debug, Default)]
pub struct LinkSet {
    links: Vec<(u32, u32)>,
    addresses: Vec<(u32, IpNet)>,
}

impl LinkSet {
    pub fn new() -> Self {
        Self {
            links: Vec::new(),
            addresses: addresses().unwrap_or_default(),
        }
    }

    /// Whether `change` moved a link's flags, removed a link, or added or removed an address.
    /// What cannot be read counts, and a loss starts over from a dump.
    pub fn news(&mut self, change: Change) -> bool {
        match change {
            Change::Link {
                index, gone: true, ..
            } => {
                self.links.retain(|(i, _)| *i != index);
                self.addresses.retain(|(i, _)| *i != index);
                true
            }
            Change::Link { index, flags, .. } => {
                match self.links.iter_mut().find(|(i, _)| *i == index) {
                    Some((_, known)) if *known == flags => false,
                    Some((_, known)) => {
                        *known = flags;
                        true
                    }
                    None => {
                        self.links.push((index, flags));
                        true
                    }
                }
            }
            Change::Address {
                index,
                net: Some(net),
                gone,
            } => {
                let known = self.addresses.contains(&(index, net));
                if gone {
                    self.addresses.retain(|a| *a != (index, net));
                } else if !known {
                    self.addresses.push((index, net));
                }
                gone || !known
            }
            Change::Address { net: None, .. } => true,
            Change::Lost => {
                *self = Self::new();
                true
            }
            Change::Route(_) | Change::Rule(_) => false,
        }
    }
}

/// False: the helper of a proxy monitor is gone, and the socket stays readable for good.
#[cold]
pub fn drain_changes(socket: &impl AsFd, buf: &mut [u8], each: &mut dyn FnMut(Change)) -> bool {
    loop {
        let n = match recv(socket, buf) {
            Ok(0) => {
                each(Change::Lost);
                return false;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                each(Change::Lost);
                return true;
            }
        };
        match buf.get(..n) {
            Some(datagram) => {
                changes(datagram, each);
            }
            None => each(Change::Lost),
        }
    }
}

fn changes(datagram: &[u8], each: &mut dyn FnMut(Change)) -> bool {
    let mut probed = false;
    let parsed = parse_messages(datagram, &mut |kind, _, body| match kind {
        _ if probe(kind, body) => probed = true,
        RTM_NEWLINK | RTM_DELLINK => each(read_u32(body, 4).zip(read_u32(body, 8)).map_or(
            Change::Lost,
            |(index, flags)| Change::Link {
                index,
                flags,
                gone: kind == RTM_DELLINK,
            },
        )),
        RTM_NEWADDR | RTM_DELADDR => {
            each(
                read_u32(body, 4).map_or(Change::Lost, |index| Change::Address {
                    index,
                    net: parse_address(body).map(|(_, net)| net),
                    gone: kind == RTM_DELADDR,
                }),
            );
        }
        RTM_NEWROUTE | RTM_DELROUTE => each(Change::Route(parse_route(body))),
        RTM_NEWRULE | RTM_DELRULE => each(Change::Rule(parse_rule(body))),
        RTM_NEWNETCONF => each(Change::Rule(None)),
        NLMSG_OVERRUN => each(Change::Lost),
        _ => (),
    });
    if parsed.is_err() {
        each(Change::Lost);
    }
    probed
}

/// Whether a datagram only repeats what `seen` knows (IPv6 lifetime refreshes) or holds only the
/// manager's probe.
pub fn repeats_only(datagram: &[u8], seen: &mut LinkSet) -> bool {
    let (mut any, mut news) = (false, false);
    any |= changes(datagram, &mut |c| {
        any = true;
        news |= match c {
            Change::Link { .. } | Change::Address { .. } => seen.news(c),
            Change::Route(_) | Change::Rule(_) | Change::Lost => {
                seen.news(c);
                true
            }
        };
    });
    any && !news
}

/// Whether `ifindex` changed or lost an address, or notifications were lost. Skips additions:
/// ermine's own would retrigger it.
#[cold]
pub fn link_changed(socket: &impl AsFd, ifindex: u32, buf: &mut [u8]) -> bool {
    let mut changed = false;
    drain_changes(socket, buf, &mut |change| {
        changed |= match change {
            Change::Link { index, .. } => index == ifindex,
            Change::Address { index, gone, .. } => gone && index == ifindex,
            Change::Lost => true,
            Change::Route(_) | Change::Rule(_) => false,
        };
    });
    changed
}

pub fn ifindex(name: &str) -> io::Result<u32> {
    if ermine_core::helper::remote() {
        return crate::helper::query(&crate::helper::Request::Index(name.to_owned()));
    }
    if name.as_bytes().contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    netdevice::name_to_index(open()?, name).map_err(Into::into)
}

fn wait(
    socket: &OwnedFd,
    cancel: impl AsFd,
    deadline: Instant,
    timeout: Duration,
) -> Result<(), Error> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let mut fds = [
            PollFd::new(&cancel, PollFlags::IN),
            PollFd::new(socket, PollFlags::IN),
        ];
        let spec = timespec(remaining);
        match poll(&mut fds, Some(&spec)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => (),
            Err(error) => return Err(Error::Io(error.into())),
        }
        if !fds[0].revents().is_empty() {
            return Err(Error::Cancelled);
        }
        if !fds[1].revents().is_empty() {
            return Ok(());
        }
        // Checked after the poll: a queued reply wins over an expired deadline.
        if remaining.is_zero() {
            return Err(Error::Timeout(timeout));
        }
    }
}

pub fn apply(ops: &[Op], cancel: impl AsFd, timeout: Duration) -> Result<(), Error> {
    apply_created(ops, cancel, timeout, &mut Vec::new())
}

fn check_fd_cancelled(cancel: &impl AsFd) -> Result<(), Error> {
    let mut fds = [PollFd::new(cancel, PollFlags::IN)];
    poll(&mut fds, Some(&Timespec::default())).map_err(io::Error::from)?;
    if fds[0].revents().is_empty() {
        Ok(())
    } else {
        Err(Error::Cancelled)
    }
}

/// Like `apply`, also pushing every op the kernel accepted with errno 0. A tolerated error on an
/// add (EEXIST) is not pushed, as the object was not ours, unless this run `reclaims` it.
/// A delete that hit a tolerated error (object already gone) is pushed.
pub fn apply_created(
    ops: &[Op],
    cancel: impl AsFd,
    timeout: Duration,
    created: &mut Vec<Op>,
) -> Result<(), Error> {
    if ops.is_empty() {
        return Ok(());
    }
    let _serial = crate::cleanup::serial();
    let cancel = cancel.as_fd();
    check_fd_cancelled(&cancel)?;
    let fresh = crate::cleanup::prepare(ops)?;
    // Ops never sent created nothing: their fresh claims retire.
    let unsent = |rest: &[Op], error: Error| {
        let undo: Vec<Op> = rest
            .iter()
            .filter_map(|&op| crate::cleanup::inverse(op))
            .filter(|undo| fresh.contains(undo))
            .collect();
        crate::cleanup::accepted(&undo).map_or_else(Error::Io, |()| error)
    };
    let socket = open().map_err(|e| unsent(ops, Error::Io(e)))?;
    let mut first = None;
    let mut out = Vec::with_capacity(CHUNK * 64);
    let mut buf = vec![0; RECV_LEN];
    let mut seq: u32 = 1;
    for (n, chunk) in ops.chunks(CHUNK).enumerate() {
        check_fd_cancelled(&cancel).map_err(|e| unsent(&ops[n * CHUNK..], e))?;
        out.clear();
        let base = seq;
        for op in chunk {
            op.encode(seq, &mut out);
            seq = seq.wrapping_add(1);
        }
        send(&socket, &out).map_err(|e| unsent(&ops[n * CHUNK..], e.into()))?;
        let mut acked = [false; CHUNK];
        let mut pending = chunk.len();
        let accepted_start = created.len();
        let mut settled = Vec::new();
        let answered = replies(&socket, cancel, timeout, &mut buf, |datagram| {
            let parsed = parse_acks(datagram, |ack, errno| {
                let Some(index) = ack_index(&mut acked[..chunk.len()], base, ack) else {
                    return;
                };
                let op = chunk[index];
                pending -= 1;
                if op.accepted(errno) {
                    created.push(op);
                } else if errno != 0
                    && let Some(undo) = crate::cleanup::inverse(op)
                    && fresh.contains(&undo)
                {
                    // Refused, EEXIST included: this attempt created nothing to undo.
                    settled.push(undo);
                }
                if op.no_ipv6(errno) {
                    tracing::info!("netlink: no IPv6 here, skipping {op}");
                }
                if errno != 0 && !op.tolerates(errno) && first.is_none() {
                    first = Some(Error::Op {
                        op,
                        source: io::Error::from_raw_os_error(errno),
                    });
                }
            });
            parsed?;
            Ok(pending == 0)
        });
        settled.extend_from_slice(&created[accepted_start..]);
        crate::cleanup::accepted(&settled)?;
        answered.map_err(|error| unsent(&ops[(n * CHUNK + chunk.len())..], error))?;
    }
    first.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_modem_is_told_from_a_tunnel_by_its_parent_device() {
        let root = std::env::temp_dir().join(format!("ermine-net-{}", std::process::id()));
        std::fs::create_dir_all(root.join("wwan0/device")).unwrap();
        std::fs::create_dir_all(root.join("wg0")).unwrap();
        assert!(has_device(&root, b"wwan0\0"));
        assert!(!has_device(&root, b"wg0\0") && !has_device(&root, b"none\0"));
        std::fs::remove_dir_all(root).unwrap();
        assert!(!is_vpn_link(0x1091, ARPHRD_RAWIP));
    }

    #[test]
    fn deprecated_addresses_are_told_apart() {
        assert!(deprecated(&[10, 64, 0x20, 0, 1, 0, 0, 0]));
        assert!(deprecated(&[10, 64, 0xa0, 0, 1, 0, 0, 0]));
        assert!(!deprecated(&[10, 64, 0x80, 0, 1, 0, 0, 0]) && !deprecated(&[]));
    }

    #[test]
    fn addresses_before_the_first_are_moved_behind_it() {
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        let first = net("100.64.0.6/10");
        let other = net("10.99.99.1/32");
        let here = [
            net("100.100.100.100/32"),
            other,
            first,
            net("100.64.0.6/32"),
        ];
        assert_eq!(
            behind(&here, first, 7).unwrap(),
            [
                Op::DelAddress {
                    prefix: other,
                    ifindex: 7
                },
                Op::AddAddress {
                    prefix: other,
                    ifindex: 7
                },
            ]
        );
        let here = [here[0], first, here[3]];
        assert_eq!(behind(&here[1..], first, 7).unwrap(), []);
        assert!(behind(&here[2..], first, 7).is_none());
    }

    fn assert_wire<T>(value: &T) -> Result<()>
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug,
    {
        use ermine_core::wire::{decode, encode};
        let bytes = encode(value);
        assert_eq!(decode::<T>(&bytes)?, *value);
        for end in 0..bytes.len() {
            assert!(decode::<T>(&bytes[..end]).is_err(), "prefix {end}");
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(decode::<T>(&extra).is_err());
        Ok(())
    }

    #[test]
    fn helper_operations_round_trip_strictly() -> Result<()> {
        use ermine_core::wire::{VERSION, decode};
        for prefix in [test_net("192.0.2.3/24"), test_net("2001:db8::7/64")] {
            let (ifindex, table) = (0x1234_5678, 0x8765_4321);
            let special = Special {
                prefix,
                table,
                kind: RouteKind::Unreachable,
            };
            let rule = Rule {
                pref: 42,
                fwmark: 7,
                mask: u32::MAX,
                table,
                action: RuleAction::Unreachable,
                family: AF_INET6,
                dst: Some(prefix),
                src: Some(prefix),
                iif: Some(IfName::new(b"wan0").ok_or("name")?),
                no_default: true,
            };
            assert_wire(&special)?;
            assert_wire(&rule)?;
            assert_wire(&Rule {
                action: RuleAction::LookupSpecific,
                ..rule
            })?;
            let source = prefix.addr();
            for op in [
                Op::AddAddress { prefix, ifindex },
                Op::DelAddress { prefix, ifindex },
                Op::LinkUp { ifindex },
                Op::LinkDown { ifindex },
                Op::LinkTxQueueLen { ifindex, len: 9 },
                Op::RouteReplace { prefix, ifindex },
                Op::RouteDelete { prefix, ifindex },
                Op::RouteReplaceTable {
                    prefix,
                    ifindex,
                    table,
                },
                Op::RouteDeleteTable {
                    prefix,
                    ifindex,
                    table,
                },
                Op::SpecialAdd(special),
                Op::SpecialDelete(special),
                Op::RuleAdd(rule),
                Op::RuleDel(rule),
                Op::RouteReplaceVia {
                    prefix,
                    ifindex,
                    gateway: None,
                    table,
                },
                Op::RouteReplaceVia {
                    prefix,
                    ifindex,
                    gateway: Some(source),
                    table,
                },
                Op::RouteReplaceFrom {
                    prefix,
                    ifindex,
                    table,
                    source,
                },
            ] {
                assert_wire(&op)?;
            }
            assert_wire(&RouteEntry {
                prefix,
                table,
                rtn: 1,
                oif: ifindex,
                metric: 13,
                source: None,
            })?;
        }
        for tag in 15..=255 {
            assert!(decode::<Op>(&[VERSION, tag]).is_err());
        }
        assert_wire(&Topology {
            deprecated: Vec::new(),
            addresses: vec![(7, test_net("192.0.2.1/24"))],
            links: vec![(7, 0x41, 1)],
            routes: vec![crate::testing::entry("0.0.0.0/0", 254, 7, 2)],
            lookups: vec![("203.0.113.1".parse()?, 7)],
            gateway: Some(("192.0.2.254".parse()?, "192.0.2.1".parse()?, 7)),
        })
    }

    #[test]
    fn a_multipath_route_is_one_entry_for_each_next_hop() {
        let mut body = vec![AF_INET, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
        let mut next = Vec::new();
        for oif in [3_u32, 5] {
            next.extend(16_u16.to_ne_bytes());
            next.extend([0, 0]);
            next.extend(oif.to_ne_bytes());
            attr(&mut next, RTA_GATEWAY, &[192, 0, 2, 1]);
        }
        attr(&mut body, RTA_MULTIPATH, &next);
        let gateway = Some(IpAddr::from([192, 0, 2, 1]));
        let links = |body: &[u8]| -> Vec<_> {
            let all = hops(body).into_iter();
            all.map(|(r, via)| (r.is_default(), r.oif, via)).collect()
        };
        assert_eq!(links(&body), [(true, 3, gateway), (true, 5, gateway)]);
        assert_eq!(links(&body[..12]), [(true, 0, None)]);
        body.truncate(12);
        attr(&mut body, RTA_GATEWAY, &[192, 0, 2, 1]);
        attr(&mut body, RTA_OIF, &4_u32.to_ne_bytes());
        assert_eq!(links(&body), [(true, 4, gateway)]);
    }

    #[test]
    fn an_ipv4_route_keeps_its_ipv6_next_hop() -> Result<()> {
        let gateway: IpAddr = "fe80::1".parse()?;
        let mut via = u16::from(AF_INET6).to_ne_bytes().to_vec();
        via.extend(octets(gateway));
        let head = [AF_INET, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
        let gateways = |body: &[u8]| -> Vec<_> { hops(body).into_iter().map(|h| h.1).collect() };
        let mut single = head.to_vec();
        attr(&mut single, RTA_VIA, &via);
        assert_eq!(gateways(&single), [Some(gateway)]);
        let mut next = 32_u16.to_ne_bytes().to_vec();
        next.extend([0, 0]);
        next.extend(3_u32.to_ne_bytes());
        attr(&mut next, RTA_VIA, &via);
        let mut multipath = head.to_vec();
        attr(&mut multipath, RTA_MULTIPATH, &next);
        assert_eq!(gateways(&multipath), [Some(gateway)]);

        let copy = |prefix| Op::RouteReplaceVia {
            prefix,
            ifindex: 3,
            gateway: Some(gateway),
            table: 5280,
        };
        let sent = |prefix| encoded(copy(test_net(prefix)), 1)[NLMSG_HDRLEN..].to_vec();
        let v4 = sent("0.0.0.0/0");
        assert!(attrs(&v4[12..]).any(|a| a == (RTA_VIA, &via[..])));
        assert!(attrs(&v4[12..]).all(|a| a.0 != RTA_GATEWAY));
        assert_eq!(gateways(&v4), [Some(gateway)]);
        let v6 = sent("::/0");
        assert!(attrs(&v6[12..]).any(|a| a == (RTA_GATEWAY, &via[2..])));
        assert!(attrs(&v6[12..]).all(|a| a.0 != RTA_VIA));
        Ok(())
    }

    #[test]
    fn reply_persistence_failure_leaves_the_next_datagram_queued() -> Result<()> {
        let (tx, rx) = std::os::unix::net::UnixDatagram::pair()?;
        let rx = OwnedFd::from(rx);
        let (_keep, cancel) = crate::firewall::cancel_pair()?;
        tx.send(&ack(1, 0, &[]))?;
        tx.send(&ack(2, 0, &[]))?;
        let error = replies(
            &rx,
            &cancel,
            Duration::from_secs(1),
            &mut vec![0; RECV_LEN],
            |bytes| {
                assert_eq!(bytes, ack(1, 0, &[]));
                Err(io::Error::from_raw_os_error(libc::EIO).into())
            },
        )
        .unwrap_err();
        assert!(matches!(error, Error::Io(e) if e.raw_os_error() == Some(libc::EIO)));
        let mut bytes = [0; 64];
        let n = recv(&rx, &mut bytes)?;
        assert_eq!(&bytes[..n], ack(2, 0, &[]));
        Ok(())
    }

    #[test]
    fn replies_preserve_deadlines_cancellation_and_truncation() -> Result<()> {
        let (tx, rx) = std::os::unix::net::UnixDatagram::pair()?;
        let rx = OwnedFd::from(rx);
        let (keep, cancel) = crate::firewall::cancel_pair()?;
        let mut called = false;
        tx.send(b"queued")?;
        replies(
            &rx,
            &cancel,
            Duration::ZERO,
            &mut vec![0; RECV_LEN],
            |bytes| {
                assert_eq!(bytes, b"queued");
                called = true;
                Ok(true)
            },
        )?;
        assert!(called);
        assert!(matches!(
            replies(
                &rx,
                &cancel,
                Duration::ZERO,
                &mut vec![0; RECV_LEN],
                |_| Ok(true)
            ),
            Err(Error::Timeout(_))
        ));
        tx.send(&vec![0; RECV_LEN + 1])?;
        assert!(
            matches!(replies(&rx, &cancel, Duration::ZERO, &mut vec![0; RECV_LEN], |_| {
            panic!("truncated datagram reached callback")
        }), Err(Error::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
        );
        tx.send(b"pending")?;
        drop(keep);
        assert!(matches!(
            replies(&rx, &cancel, Duration::ZERO, &mut vec![0; RECV_LEN], |_| {
                panic!("cancelled callback")
            }),
            Err(Error::Cancelled)
        ));
        let mut bytes = [0; 64];
        let n = recv(&rx, &mut bytes)?;
        assert_eq!(&bytes[..n], b"pending");
        Ok(())
    }

    #[test]
    fn dump_receive_preserves_deadlines_cancellation_and_truncation() -> Result<()> {
        let (tx, rx) = std::os::unix::net::UnixDatagram::pair()?;
        let rx = OwnedFd::from(rx);
        let cancel = AtomicBool::new(false);
        for (stopped, timeout, kind) in [
            (false, Duration::ZERO, io::ErrorKind::TimedOut),
            (true, Duration::from_secs(1), io::ErrorKind::Interrupted),
        ] {
            cancel.store(stopped, Ordering::Relaxed);
            tx.send(&ack(1, 0, &[]))?;
            let error =
                transact(&rx, RTM_GETLINK, &[0; 16], 1, &cancel, true, (timeout, 64)).unwrap_err();
            assert_eq!(error.kind(), kind);
            let mut bytes = [0; 64];
            let n = recv(&rx, &mut bytes)?;
            assert_eq!(&bytes[..n], ack(1, 0, &[]));
        }
        cancel.store(false, Ordering::Relaxed);
        tx.send(&[0; 65])?;
        let error = transact(
            &rx,
            RTM_GETLINK,
            &[0; 16],
            1,
            &cancel,
            true,
            (Duration::from_secs(10), 64),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "truncated netlink dump");
        Ok(())
    }

    #[test]
    fn dump_receive_collects_datagrams_and_reports_interruption() -> Result<()> {
        for interrupted in [false, true] {
            let (tx, rx) = std::os::unix::net::UnixDatagram::pair()?;
            tx.send(&encoded(Op::LinkUp { ifindex: 8 }, 0))?;
            let data = encoded(Op::LinkUp { ifindex: 7 }, 1);
            let mut done = ack(1, 0, &[]);
            done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
            if interrupted {
                done[6..8].copy_from_slice(&NLM_F_DUMP_INTR.to_ne_bytes());
                // The flag on a later message of a datagram.
                tx.send(&[data.clone(), done].concat())?;
            } else {
                tx.send(&data)?;
                tx.send(&done)?;
            }
            let result = transact(
                &rx.into(),
                RTM_GETLINK,
                &[0; 16],
                1,
                &AtomicBool::new(false),
                true,
                (Duration::from_secs(10), 64),
            );
            if interrupted {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
            } else {
                assert_eq!(result?, vec![(RTM_NEWLINK, data[NLMSG_HDRLEN..].to_vec())]);
            }
        }
        Ok(())
    }

    #[test]
    fn an_interrupted_dump_is_read_again() -> Result<()> {
        let (tx, rx) = std::os::unix::net::UnixDatagram::pair()?;
        let mut done = ack(1, 0, &[]);
        done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        for flags in [NLM_F_DUMP_INTR, 0] {
            done[6..8].copy_from_slice(&flags.to_ne_bytes());
            tx.send(&encoded(Op::LinkUp { ifindex: 7 }, 1))?;
            tx.send(&done)?;
        }
        assert_eq!(dump_on(&rx.into(), RTM_GETLINK, &[0; 16], 1)?.len(), 1);
        Ok(())
    }

    #[test]
    fn nft_exchange_filters_ack_sequences_and_reports_errors() -> Result<()> {
        let (tx, rx) = std::os::unix::net::UnixDatagram::pair()?;
        let rx = OwnedFd::from(rx);
        let (_keep, cancel) = crate::firewall::cancel_pair()?;
        let mut bytes = encoded(Op::LinkUp { ifindex: 7 }, 1);
        bytes.extend(ack(0, -libc::EPERM, &[]));
        bytes.extend(ack(1, 0, &[]));
        tx.send(&bytes)?;
        tx.send(&ack(2, 0, &[]))?;
        exchange(
            &rx,
            b"request",
            1..3,
            cancel.as_fd(),
            Duration::from_secs(1),
        )?;
        tx.send(&ack(3, -libc::EIO, &[]))?;
        let error = exchange(
            &rx,
            b"request",
            3..4,
            cancel.as_fd(),
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(matches!(error, Error::Io(e) if e.raw_os_error() == Some(libc::EIO)));
        Ok(())
    }

    #[test]
    fn ack_slots_reject_zero_foreign_stale_and_duplicate_sequences() {
        let mut acked = [false; 2];
        for (seq, expected) in [
            (0, None),
            (99, None),
            (102, None),
            (101, Some(1)),
            (101, None),
            (100, Some(0)),
            (100, None),
        ] {
            assert_eq!(ack_index(&mut acked, 100, seq), expected, "sequence {seq}");
        }
        assert_eq!(acked, [true; 2]);
    }

    #[test]
    fn an_errno_is_accepted_tolerated_or_neither() {
        #[derive(Debug, PartialEq)]
        enum Ack {
            Accepted,
            Tolerated,
            Failed,
        }
        use Ack::{Accepted, Failed, Tolerated};
        let v4 = test_net("100.64.0.1/32");
        let service = add_address(test_net("100.100.100.100/32"), 7);
        let v6 = add_address(test_net("fd7a:115c:a1e0::1/128"), 7);
        let sourced = Op::RouteReplaceFrom {
            prefix: test_net("0.0.0.0/0"),
            ifindex: 7,
            table: 5301,
            source: v4.addr(),
        };
        for (op, errno, want) in [
            (add_address(v4, 7), 0, Accepted),
            (add_address(v4, 7), libc::EEXIST, Tolerated),
            (add_address(v4, 7), libc::ENOENT, Failed),
            (add_address(v4, 7), libc::EPERM, Failed),
            (add_address(v4, 7), libc::ENETDOWN, Failed),
            // A kernel without IPv6 is a failure only for IPv4.
            (add_address(v4, 7), libc::EACCES, Failed),
            (add_address(v4, 7), libc::EAFNOSUPPORT, Failed),
            (add_address(v4, 7), libc::EOPNOTSUPP, Failed),
            (v6, libc::EACCES, Tolerated),
            (v6, libc::EAFNOSUPPORT, Tolerated),
            (v6, libc::EOPNOTSUPP, Tolerated),
            (v6, libc::ENOMEM, Failed),
            (v6, libc::EEXIST, Accepted),
            (service, libc::EEXIST, Accepted),
            (del_address(v4, 7), libc::EADDRNOTAVAIL, Accepted),
            (del_address(v4, 7), libc::EPERM, Failed),
            (del_route(v4, 7), libc::ESRCH, Accepted),
            (del_route(v4, 7), libc::ENOENT, Accepted),
            (del_route(v4, 7), libc::EPERM, Failed),
            // Taken again once the link is up.
            (replace_route(v4, 7), libc::ENETDOWN, Tolerated),
            (replace_route(v4, 7), libc::EEXIST, Tolerated),
            (replace_route(v4, 7), libc::ENOENT, Failed),
            (sourced, libc::ENETDOWN, Tolerated),
            (sourced, libc::EINVAL, Failed),
        ] {
            let got = match (op.accepted(errno), errno == 0 || op.tolerates(errno)) {
                (true, _) => Accepted,
                (false, true) => Tolerated,
                (false, false) => Failed,
            };
            assert_eq!(got, want, "{op}: {errno}");
        }
    }

    #[test]
    fn dump_collection_fences_sequences_and_keeps_partial_data() -> Result<()> {
        let mut data = encoded(Op::LinkUp { ifindex: 7 }, 3);
        let mut out = Vec::new();
        assert!(!collect_reply(&data, 4, true, &mut out)?);
        assert_eq!(out, []);
        assert!(!collect_reply(&data, 3, true, &mut out)?);
        assert_eq!(out.len(), 1);
        assert!(!collect_reply(&ack(3, 0, &[]), 3, true, &mut out)?);
        data = ack(4, -libc::EIO, &[]);
        assert!(!collect_reply(&data, 3, true, &mut out)?);
        data[8..12].copy_from_slice(&3_u32.to_ne_bytes());
        assert_eq!(
            collect_reply(&data, 3, true, &mut out)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EIO)
        );
        let mut done = ack(3, 0, &[]);
        done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        assert!(collect_reply(&done, 3, true, &mut out)?);
        assert!(collect_reply(
            &encoded(Op::LinkUp { ifindex: 7 }, 3),
            3,
            false,
            &mut Vec::new()
        )?);
        for len in [0_u32, 4, 15, 200] {
            data[..4].copy_from_slice(&len.to_ne_bytes());
            assert!(collect_reply(&data, 3, true, &mut Vec::new()).is_err());
        }
        let mut short = ack(3, 0, &[]);
        short.truncate(NLMSG_HDRLEN);
        short[..4].copy_from_slice(&16_u32.to_ne_bytes());
        assert!(collect_reply(&short, 3, true, &mut Vec::new()).is_err());
        done.push(0);
        assert!(collect_reply(&done, 3, true, &mut Vec::new()).is_err());
        Ok(())
    }

    #[test]
    fn the_marked_route_gives_gateway_source_and_device() {
        let mut body = vec![super::AF_INET, 32, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0];
        super::attr(&mut body, super::RTA_OIF, &3_u32.to_ne_bytes());
        super::attr(&mut body, super::RTA_PREFSRC, &[192, 168, 1, 2]);
        let without = body.clone();
        super::attr(&mut body, super::RTA_GATEWAY, &[192, 168, 1, 1]);
        let found = super::parse_gateway(&body);
        assert_eq!(
            found,
            Some((
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 2),
                3
            ))
        );
        assert_eq!(super::parse_gateway(&without), None);
        let mut v6 = body.clone();
        v6[0] = super::AF_INET6;
        assert_eq!(super::parse_gateway(&v6), None);
    }

    #[test]
    fn a_dump_can_fail_in_its_end_message() {
        let code = |n: i32| n.to_ne_bytes();
        assert!(super::dump_end(&[]).is_ok());
        assert!(super::dump_end(&code(0)).is_ok());
        assert!(super::dump_end(&code(32)).is_ok());
        let error = super::dump_end(&code(-libc::EAFNOSUPPORT)).err();
        assert_eq!(
            error.and_then(|e| e.raw_os_error()),
            Some(libc::EAFNOSUPPORT)
        );
    }

    #[test]
    fn topology_notifications_reject_short_and_trailing_messages() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        let (read, write) = UnixDatagram::pair()?;
        let socket: OwnedFd = read.into();
        for bytes in [vec![], vec![0], {
            let mut message = vec![0; 17];
            message[..4].copy_from_slice(&16_u32.to_ne_bytes());
            message
        }] {
            write.send(&bytes)?;
            assert!(topology_changed(&socket, &mut [0; 128]).is_err());
        }
        Ok(())
    }

    #[test]
    fn topology_rejects_a_failed_dump_in_every_stage() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        for failed in 1_u32..=4 {
            let (read, write) = UnixDatagram::pair()?;
            write.set_read_timeout(Some(Duration::from_secs(5)))?;
            let kernel = std::thread::spawn(move || -> io::Result<()> {
                for seq in 1..=failed {
                    let mut request = [0; 128];
                    write.recv(&mut request)?;
                    let mut reply = vec![0; 20];
                    reply[..4].copy_from_slice(&20_u32.to_ne_bytes());
                    reply[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
                    reply[8..12].copy_from_slice(&seq.to_ne_bytes());
                    let status: i32 = if seq == failed { -libc::EIO } else { 0 };
                    reply[16..].copy_from_slice(&status.to_ne_bytes());
                    write.send(&reply)?;
                }
                Ok(())
            });
            let result = topology_on(&read.into(), &AtomicBool::new(false), &[], 0);
            kernel.join().map_err(|_| "fake kernel panicked")??;
            assert_eq!(result.err().and_then(|e| e.raw_os_error()), Some(libc::EIO));
        }
        Ok(())
    }

    #[test]
    fn topology_without_ipv6_has_no_route_to_an_ipv6_candidate() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        let (read, write) = UnixDatagram::pair()?;
        write.set_read_timeout(Some(Duration::from_secs(5)))?;
        let kernel = std::thread::spawn(move || -> io::Result<()> {
            // Addresses, links, routes of both families, the candidate, the gateway.
            for errno in [
                0,
                0,
                0,
                libc::EOPNOTSUPP,
                libc::EOPNOTSUPP,
                libc::ENETUNREACH,
            ] {
                let mut request = [0; 128];
                write.recv(&mut request)?;
                let kind = if errno == 0 { NLMSG_DONE } else { NLMSG_ERROR };
                let mut reply = vec![0; 20];
                reply[..4].copy_from_slice(&20_u32.to_ne_bytes());
                reply[4..6].copy_from_slice(&kind.to_ne_bytes());
                reply[8..12].copy_from_slice(&request[8..12]);
                reply[16..].copy_from_slice(&(-errno).to_ne_bytes());
                write.send(&reply)?;
            }
            Ok(())
        });
        // Unreachable on any host.
        let peer: IpAddr = "fe80::1".parse()?;
        let result = topology_on(&read.into(), &AtomicBool::new(false), &[peer], 0);
        kernel.join().map_err(|_| "fake kernel panicked")??;
        assert_eq!(result?.lookups, [(peer, NO_ROUTE)]);
        Ok(())
    }

    #[test]
    fn topology_skips_an_address_of_another_family() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        let (read, write) = UnixDatagram::pair()?;
        write.set_read_timeout(Some(Duration::from_secs(5)))?;
        let kernel = std::thread::spawn(move || -> io::Result<()> {
            // Addresses, links, routes of both families, the gateway.
            for (stage, errno) in [0, 0, 0, 0, libc::ENETUNREACH].into_iter().enumerate() {
                let mut request = [0; 128];
                write.recv(&mut request)?;
                if stage == 0 {
                    // AF_MCTP, on link 2, with its one-byte address.
                    let mut address = Vec::new();
                    let start = header(&mut address, RTM_NEWADDR, 0, 1);
                    address.extend_from_slice(&[45, 0, 0, 0, 2, 0, 0, 0]);
                    attr(&mut address, IFA_LOCAL, &[8]);
                    finish(&mut address, start);
                    write.send(&address)?;
                }
                let kind = if errno == 0 { NLMSG_DONE } else { NLMSG_ERROR };
                let mut reply = vec![0; 20];
                reply[..4].copy_from_slice(&20_u32.to_ne_bytes());
                reply[4..6].copy_from_slice(&kind.to_ne_bytes());
                reply[8..12].copy_from_slice(&request[8..12]);
                reply[16..].copy_from_slice(&(-errno).to_ne_bytes());
                write.send(&reply)?;
            }
            Ok(())
        });
        let result = topology_on(&read.into(), &AtomicBool::new(false), &[], 0);
        kernel.join().map_err(|_| "fake kernel panicked")??;
        assert_eq!(result?, Topology::default());
        Ok(())
    }

    #[test]
    fn topology_cancellation_interrupts_a_pending_reply() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        use std::sync::Arc;
        let (read, write) = UnixDatagram::pair()?;
        write.set_read_timeout(Some(Duration::from_secs(5)))?;
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancel);
        let (result_tx, result_rx) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let _ = result_tx.send(topology_on(&read.into(), &stop, &[], 0));
        });
        write.recv(&mut [0; 128])?;
        cancel.store(true, Ordering::Relaxed);
        let result = result_rx.recv_timeout(Duration::from_secs(10))?;
        worker.join().map_err(|_| "dump panicked")?;
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::Interrupted)
        );
        Ok(())
    }

    #[test]
    fn link_dump_parses_index_flags_and_type() {
        let mut m = vec![0; 32];
        m[2..4].copy_from_slice(&65534_u16.to_ne_bytes());
        m[4..8].copy_from_slice(&7_u32.to_ne_bytes());
        m[8..12].copy_from_slice(&0x1091_u32.to_ne_bytes());
        assert_eq!(super::parse_link(&m), Some((7, 0x1091, 65534)));
        assert_eq!(super::parse_link(&m[..6]), None);
    }

    #[test]
    fn address_dump_parses_local_and_v6() -> Result<()> {
        fn message(family: u8, prefix: u8, index: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
            let mut m = vec![0; 16];
            m[4..6].copy_from_slice(&super::RTM_NEWADDR.to_ne_bytes());
            m.extend_from_slice(&[family, prefix, 0, 0]);
            m.extend_from_slice(&index.to_ne_bytes());
            for (kind, data) in attrs {
                super::attr(&mut m, *kind, data);
            }
            let len = u32::try_from(m.len()).unwrap_or(0);
            m[..4].copy_from_slice(&len.to_ne_bytes());
            m
        }
        let mut dump = message(2, 32, 7, &[(1, &[10, 0, 0, 2]), (2, &[10, 0, 0, 1])]);
        dump.extend(message(
            10,
            64,
            8,
            &[(1, &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])],
        ));
        let mut out = Vec::new();
        assert!(!collect_reply(&dump, 0, true, &mut out)?);
        assert_eq!(
            out.iter()
                .filter_map(|(_, body)| parse_address(body))
                .collect::<Vec<_>>(),
            vec![(7, "10.0.0.1/32".parse()?), (8, "2001:db8::1/64".parse()?)]
        );
        let mut done = vec![0; 20];
        done[..4].copy_from_slice(&20_u32.to_ne_bytes());
        done[4..6].copy_from_slice(&3_u16.to_ne_bytes());
        assert!(collect_reply(&done, 0, true, &mut out)?);
        let live = super::addresses()?;
        assert!(live.iter().any(|(_, net)| net.addr().is_loopback()));
        Ok(())
    }
    use super::*;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn rule(pref: u32, family: u8, table: u32) -> Rule {
        Rule {
            pref,
            fwmark: crate::testing::PROBE.0,
            mask: u32::MAX,
            table,
            action: RuleAction::Lookup,
            family,
            dst: None,
            no_default: false,
            src: None,
            iif: None,
        }
    }

    // A send blocked by rtnl_lock can outlast the deadline with its ack queued.
    #[test]
    fn a_queued_reply_wins_over_an_expired_deadline() -> Result<()> {
        let (cancel, _keep) = rustix::pipe::pipe()?;
        let (socket, peer) = net::socketpair(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let expired = Instant::now();
        let timeout = Duration::from_secs(5);
        assert!(matches!(
            wait(&socket, &cancel, expired, timeout),
            Err(Error::Timeout(_))
        ));
        rustix::io::write(&peer, b"ack")?;
        assert!(wait(&socket, &cancel, expired, timeout).is_ok());
        Ok(())
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn routes_encode_to_golden_bytes() {
        let v4 = replace_route(test_net("100.64.0.2/32"), 7);
        #[rustfmt::skip]
        let golden: &[u8] = &[
            44, 0, 0, 0, 24, 0, 0x05, 0x06, 1, 0, 0, 0, 0, 0, 0, 0,
            2, 32, 0, 0, 254, 3, 253, 1, 0, 0, 0, 0,
            8, 0, 1, 0, 100, 64, 0, 2,
            8, 0, 4, 0, 7, 0, 0, 0,
        ];
        assert_eq!(encoded(v4, 1), golden);
        let v6 = del_route(test_net("fd7a:115c:a1e0::2/128"), 7);
        #[rustfmt::skip]
        let golden: &[u8] = &[
            56, 0, 0, 0, 25, 0, 0x05, 0, 2, 0, 0, 0, 0, 0, 0, 0,
            10, 128, 0, 0, 254, 0, 255, 1, 0, 0, 0, 0,
            20, 0, 1, 0, 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
            8, 0, 4, 0, 7, 0, 0, 0,
        ];
        assert_eq!(encoded(v6, 2), golden);
        let wide = replace_route(test_net("10.1.2.3/8"), 7);
        assert_eq!(encoded(wide, 1)[32..36], [10, 0, 0, 0]);
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn a_copied_default_keeps_its_gateway() -> Result<()> {
        let via = encoded(
            Op::RouteReplaceVia {
                prefix: "0.0.0.0/0".parse()?,
                ifindex: 11,
                gateway: Some("192.168.77.1".parse()?),
                table: 5280,
            },
            1,
        );
        assert_eq!(via[6..8], [0x05, 0x05]);
        assert_eq!((via[17], via[20], via[22]), (0, 0, 0));
        assert_eq!(via[24..28], RTNH_F_ONLINK.to_ne_bytes());
        assert!(via.windows(8).any(|w| w == [8, 0, 5, 0, 192, 168, 77, 1]));
        assert!(via.windows(8).any(|w| w == [8, 0, 15, 0, 0xa0, 0x14, 0, 0]));
        assert_eq!(usize::from(u16::from_ne_bytes([via[0], via[1]])), via.len());
        let link = encoded(
            Op::RouteReplaceVia {
                prefix: "0.0.0.0/0".parse()?,
                ifindex: 3,
                gateway: None,
                table: 5280,
            },
            1,
        );
        assert_eq!(link[22], 253);
        assert_eq!(link[24..28], [0; 4]);
        assert!(!link.windows(4).any(|w| w == [8, 0, 5, 0]));
        Ok(())
    }

    // The resolver's IPv6 address must never become the source of outgoing traffic.
    #[cfg(target_endian = "little")]
    #[test]
    fn the_service_address_is_deprecated_and_skips_dad() {
        let add = encoded(add_address(test_net("fd7a:115c:a1e0::53/128"), 7), 1);
        let mut tail = vec![8, 0, 8, 0, 2, 0, 0, 0, 20, 0, 6, 0, 0, 0, 0, 0];
        tail.extend_from_slice(&[0xff; 4]);
        tail.extend_from_slice(&[0; 8]);
        assert!(add.ends_with(&tail), "{add:?}");
        assert_eq!(usize::from(u16::from_ne_bytes([add[0], add[1]])), add.len());
        let del = encoded(del_address(test_net("fd7a:115c:a1e0::53/128"), 7), 1);
        assert_eq!(del.len(), 64);
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn address_and_link_encode_to_golden_bytes() {
        let v4 = add_address(test_net("100.64.0.1/32"), 7);
        #[rustfmt::skip]
        let golden: &[u8] = &[
            40, 0, 0, 0, 20, 0, 0x05, 0x06, 3, 0, 0, 0, 0, 0, 0, 0,
            2, 32, 0, 0, 7, 0, 0, 0,
            8, 0, 2, 0, 100, 64, 0, 1,
            8, 0, 1, 0, 100, 64, 0, 1,
        ];
        assert_eq!(encoded(v4, 3), golden);
        let v6 = add_address(test_net("fd7a:115c:a1e0::1/128"), 7);
        let addr = [
            0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let mut golden = vec![64, 0, 0, 0, 20, 0, 0x05, 0x06, 4, 0, 0, 0, 0, 0, 0, 0];
        golden.extend_from_slice(&[10, 128, 0, 0, 7, 0, 0, 0]);
        golden.extend_from_slice(&[20, 0, 2, 0]);
        golden.extend_from_slice(&addr);
        golden.extend_from_slice(&[20, 0, 1, 0]);
        golden.extend_from_slice(&addr);
        assert_eq!(encoded(v6, 4), golden);
        #[rustfmt::skip]
        let golden: &[u8] = &[
            32, 0, 0, 0, 16, 0, 0x05, 0, 5, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0,
        ];
        assert_eq!(encoded(Op::LinkUp { ifindex: 7 }, 5), golden);
        let mut down = golden.to_vec();
        down[24..28].copy_from_slice(&0_u32.to_ne_bytes());
        assert_eq!(encoded(Op::LinkDown { ifindex: 7 }, 5), down);
        #[rustfmt::skip]
        let golden: &[u8] = &[
            40, 0, 0, 0, 16, 0, 0x05, 0, 6, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            8, 0, 13, 0, 16, 0, 0, 0,
        ];
        assert_eq!(
            encoded(
                Op::LinkTxQueueLen {
                    ifindex: 7,
                    len: 16
                },
                6
            ),
            golden
        );
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn address_delete_encodes() {
        let del = del_address(test_net("100.100.100.100/32"), 7);
        #[rustfmt::skip]
        let golden: &[u8] = &[
            40, 0, 0, 0, 21, 0, 0x05, 0x00, 3, 0, 0, 0, 0, 0, 0, 0,
            2, 32, 0, 0, 7, 0, 0, 0,
            8, 0, 2, 0, 100, 100, 100, 100,
            8, 0, 1, 0, 100, 100, 100, 100,
        ];
        assert_eq!(encoded(del, 3), golden);
        assert!(del.is_delete());
    }

    #[test]
    fn service_address_is_host_scoped_with_its_own_label() {
        let add = encoded(add_address(test_net("100.100.100.100/32"), 1), 3);
        assert_eq!(add[16 + 3], RT_SCOPE_HOST);
        assert_eq!(add[40..42], 9_u16.to_ne_bytes());
        assert_eq!(add[42..44], 3_u16.to_ne_bytes());
        assert_eq!(add[44..], [b'l', b'o', b':', b's', 0, 0, 0, 0]);
        let node = encoded(add_address(test_net("100.64.0.1/32"), 1), 3);
        assert_eq!((node[16 + 3], node.len()), (RT_SCOPE_UNIVERSE, 40));
        assert_eq!(service_label(u32::MAX), None);
    }

    #[test]
    fn link_changed_matches_only_our_interface() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        fn message(kind: u16, index: u32) -> Vec<u8> {
            let mut m = vec![0; 16];
            m[4..6].copy_from_slice(&kind.to_ne_bytes());
            m.extend_from_slice(&[0, 0, 0, 0]);
            m.extend_from_slice(&index.to_ne_bytes());
            m.extend_from_slice(&[0; 8]);
            let len = u32::try_from(m.len()).unwrap_or(0);
            m[..4].copy_from_slice(&len.to_ne_bytes());
            m
        }
        let (tx, rx) = UnixDatagram::pair()?;
        let rx = OwnedFd::from(rx);
        let mut buf = vec![0; 128];
        let mut changed = |datagrams: &[&[u8]]| -> Result<bool> {
            for datagram in datagrams {
                tx.send(datagram)?;
            }
            Ok(link_changed(&rx, 7, &mut buf))
        };
        let other = message(RTM_NEWLINK, 8);
        assert!(!changed(&[])?);
        assert!(changed(&[&message(RTM_NEWLINK, 7)])?);
        assert!(changed(&[&message(RTM_DELLINK, 7)])?);
        assert!(changed(&[&message(RTM_DELADDR, 7)])?);
        assert!(!changed(&[&other])?);
        assert!(!changed(&[&message(RTM_DELADDR, 8)])?);
        assert!(!changed(&[&message(RTM_NEWADDR, 7)])?);
        assert!(!changed(&[&message(RTM_NEWROUTE, 7)])?);
        let mut both = message(RTM_NEWADDR, 7);
        both.extend(message(RTM_DELADDR, 7));
        assert!(changed(&[&both])?);
        assert!(changed(&[&message(RTM_NEWLINK, 7), &other])?);
        assert!(!changed(&[])?);
        assert!(changed(&[&[1, 2, 3]])?);
        for len in 4..NLMSG_HDRLEN {
            let mut short = vec![0; len];
            short[..4].copy_from_slice(&16_u32.to_ne_bytes());
            assert!(changed(&[&short])?, "header length {len}");
        }
        // Cut short: what is missing may be about our interface.
        let mut cut = other;
        cut.resize(200, 0);
        cut[..4].copy_from_slice(&200_u32.to_ne_bytes());
        assert!(changed(&[&cut])?);
        assert!(!changed(&[])?);
        Ok(())
    }

    #[test]
    fn link_changed_returns_when_the_helper_is_gone() -> Result<()> {
        let (tx, rx) = ermine_core::helper::seqpacket_pair()?;
        drop(tx);
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(link_changed(&rx, 7, &mut [0; 64])));
        assert!(result.recv_timeout(Duration::from_secs(10))?);
        Ok(())
    }

    #[test]
    fn changes_are_read_one_by_one_and_a_cut_datagram_is_lost() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        let rule = rule(99, AF_INET, 5301);
        let (tx, rx) = UnixDatagram::pair()?;
        let rx = OwnedFd::from(rx);
        let mut link = vec![0; 16];
        link[..4].copy_from_slice(&32_u32.to_ne_bytes());
        link[4..6].copy_from_slice(&RTM_NEWADDR.to_ne_bytes());
        link.extend_from_slice(&[0; 4]);
        link.extend_from_slice(&7_u32.to_ne_bytes());
        link.extend_from_slice(&[0; 8]);
        let mut both = encoded(Op::RuleAdd(rule), 1);
        both.extend_from_slice(&link);
        tx.send(&both)?;
        let mut big = link.clone();
        big.resize(600, 0);
        big[..4].copy_from_slice(&600_u32.to_ne_bytes());
        tx.send(&big)?;
        let mut buf = vec![0; 512];
        let mut seen = Vec::new();
        drain_changes(&rx, &mut buf, &mut |c| seen.push(c));
        let address = Change::Address {
            index: 7,
            net: None,
            gone: false,
        };
        assert_eq!(seen, [Change::Rule(Some(rule)), address, Change::Lost]);
        seen.clear();
        drain_changes(&rx, &mut buf, &mut |c| seen.push(c));
        assert_eq!(seen, []);
        Ok(())
    }

    #[test]
    fn repeats_wake_no_reader_and_count_as_no_change() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        let link = |flags: u32| {
            let mut m = vec![0; 32];
            m[..4].copy_from_slice(&32_u32.to_ne_bytes());
            m[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
            m[20..24].copy_from_slice(&3_u32.to_ne_bytes());
            m[24..28].copy_from_slice(&flags.to_ne_bytes());
            m
        };
        let rule = rule(99, AF_INET, 5301);
        let mut seen = LinkSet::default();
        assert!(!repeats_only(&link(0x1043), &mut seen));
        assert!(repeats_only(&link(0x1043), &mut seen));
        assert!(!repeats_only(&link(0x1003), &mut seen));
        let mut mixed = encoded(Op::RuleAdd(rule), 1);
        mixed.extend_from_slice(&link(0x1003));
        assert!(!repeats_only(&mixed, &mut seen));
        assert!(!repeats_only(&[], &mut seen));
        assert!(!repeats_only(&OVERRUN, &mut seen));
        let (tx, rx) = UnixDatagram::pair()?;
        let rx = OwnedFd::from(rx);
        let mut buf = vec![0; 512];
        tx.send(&link(0x1003))?;
        tx.send(&link(0x1003))?;
        assert_eq!(
            drain_news(&rx, |_| false, &mut buf, &mut seen),
            (true, true)
        );
        tx.send(&link(0x1003))?;
        assert_eq!(
            drain_news(&rx, |_| false, &mut buf, &mut seen),
            (false, false)
        );
        for (prefix, news) in [
            ("0.0.0.0/1", true),
            ("2000::/4", true),
            ("10.0.0.0/8", false),
        ] {
            tx.send(&encoded(replace_table(test_net(prefix), 3, 254), 1))?;
            assert_eq!(
                drain_news(&rx, |_| false, &mut buf, &mut seen),
                (news, false),
                "{prefix}"
            );
        }
        tx.send(&encoded(Op::RuleAdd(rule), 1))?;
        tx.send(&link(0x1003))?;
        assert_eq!(
            drain_news(&rx, |_| false, &mut buf, &mut seen),
            (true, false)
        );
        Ok(())
    }

    #[test]
    fn the_managers_probe_is_no_change() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        crate::testing::manage();
        let route = |prefix: &str, table| Op::RouteReplaceTable {
            prefix: prefix.parse().unwrap_or_default(),
            ifindex: 4,
            table,
        };
        let lookup = encoded(Op::RuleAdd(rule(100, AF_INET6, crate::testing::PROBE.1)), 1);
        let mut blackhole = encoded(Op::RuleDel(rule(101, AF_INET6, crate::testing::PROBE.1)), 2);
        blackhole[NLMSG_HDRLEN + 7] = FR_ACT_BLACKHOLE;
        let probe_route = encoded(route("2001:db8::/128", 4096), 3);
        let mut seen = LinkSet::default();
        for d in [&lookup, &blackhole, &probe_route] {
            assert!(repeats_only(d, &mut seen));
        }
        let mut all = lookup.clone();
        all.extend_from_slice(&blackhole);
        all.extend_from_slice(&probe_route);
        assert!(repeats_only(&all, &mut seen));
        let v4 = encoded(Op::RuleAdd(rule(100, AF_INET, crate::testing::PROBE.1)), 4);
        assert!(!repeats_only(&v4, &mut seen));
        assert!(!repeats_only(
            &encoded(route("2001:db8::/64", 4096), 5),
            &mut seen
        ));
        assert!(!repeats_only(
            &encoded(route("2001:db8::/128", 4098), 6),
            &mut seen
        ));
        let mut mixed = all.clone();
        mixed.extend_from_slice(&v4);
        assert!(!repeats_only(&mixed, &mut seen));
        let (tx, rx) = UnixDatagram::pair()?;
        let rx = OwnedFd::from(rx);
        let mut buf = vec![0; 1024];
        tx.send(&all)?;
        assert_eq!(
            drain_news(&rx, |_| true, &mut buf, &mut seen),
            (false, false)
        );
        tx.send(&all)?;
        assert!(!topology_changed(&rx, &mut buf)?);
        tx.send(&v4)?;
        assert_eq!(
            drain_news(&rx, |_| true, &mut buf, &mut seen),
            (true, false)
        );
        Ok(())
    }

    // Bytes as Linux 4.9 sends them, over a socket pair: QEMU runs this with either byte order.
    #[test]
    fn the_kernel_drops_only_the_managers_probe() -> Result<()> {
        use std::os::unix::net::UnixDatagram;
        const V6: u8 = AF_INET6;
        const TABLE: u32 = crate::testing::PROBE.1;
        const MARK: Option<u32> = Some(crate::testing::PROBE.0);
        crate::testing::manage();
        let rule = |kind, family, action, pref: u32, mark: Option<u32>, table: u32| {
            let mut m = Vec::new();
            let start = header(&mut m, kind, 0, 7);
            m.extend_from_slice(&[family, 0, 0, 0, 252, 0, 0, action, 0, 0, 0, 0]);
            attr(&mut m, FRA_TABLE, &table.to_ne_bytes());
            attr(&mut m, FRA_SUPPRESS_PREFIXLEN, &u32::MAX.to_ne_bytes());
            attr(&mut m, FRA_PRIORITY, &pref.to_ne_bytes());
            if let Some(mark) = mark {
                attr(&mut m, FRA_FWMARK, &mark.to_ne_bytes());
                attr(&mut m, FRA_FWMASK, &u32::MAX.to_ne_bytes());
            }
            finish(&mut m, start);
            m
        };
        let route = |kind, dst: &str, len, table: u32| -> Result<Vec<u8>> {
            let mut m = Vec::new();
            let start = header(&mut m, kind, 0, 7);
            m.extend_from_slice(&[AF_INET6, len, 0, 0, 252, 3, 0, 1, 0, 0, 0, 0]);
            attr(&mut m, RTA_TABLE, &table.to_ne_bytes());
            attr(&mut m, RTA_DST, &dst.parse::<Ipv6Addr>()?.octets());
            attr(&mut m, RTA_PRIORITY, &1024_u32.to_ne_bytes());
            attr(&mut m, RTA_OIF, &4_u32.to_ne_bytes());
            finish(&mut m, start);
            Ok(m)
        };
        let (add, del, lookup, blackhole) =
            (RTM_NEWRULE, RTM_DELRULE, FR_ACT_TO_TBL, FR_ACT_BLACKHOLE);
        let probe = [
            rule(add, V6, lookup, 100, MARK, TABLE),
            rule(add, V6, blackhole, 101, MARK, 0),
            route(RTM_NEWROUTE, "2001:db8::", 128, TABLE)?,
            route(RTM_DELROUTE, "2001:db8::", 128, TABLE)?,
            rule(del, V6, blackhole, 101, MARK, 0),
            rule(del, V6, lookup, 100, MARK, TABLE),
        ];
        let news = [
            // Ermine's own exit rule on the same mark.
            rule(add, V6, lookup, 99, MARK, TABLE),
            rule(del, V6, lookup, 99, MARK, TABLE),
            rule(add, AF_INET, lookup, 100, MARK, TABLE),
            rule(add, V6, lookup, 100, None, TABLE),
            rule(
                add,
                V6,
                lookup,
                100,
                Some(crate::testing::PROBE.0 + 1),
                TABLE,
            ),
            rule(add, V6, lookup, 100, MARK, TABLE + 1),
            rule(add, V6, blackhole, 100, MARK, TABLE),
            route(RTM_NEWROUTE, "2001:db8::", 64, TABLE)?,
            route(RTM_NEWROUTE, "2001:db8::1", 128, TABLE)?,
            route(RTM_DELROUTE, "2001:db8::", 128, 52)?,
            route(RTM_NEWADDR, "2001:db8::", 128, TABLE)?,
            // Two messages in one datagram.
            [&probe[0][..], &rule(add, V6, lookup, 99, MARK, TABLE)].concat(),
            OVERRUN.to_vec(),
        ];
        let (tx, rx) = UnixDatagram::pair()?;
        rx.set_nonblocking(true)?;
        assert!(drop_probes(&rx), "{}", io::Error::last_os_error());
        for m in &probe {
            assert!(repeats_only(m, &mut LinkSet::default()));
            tx.send(m)?;
        }
        let mut buf = [0; 512];
        let woken = rx.recv(&mut buf).map_err(|e| e.kind());
        assert_eq!(woken, Err(io::ErrorKind::WouldBlock));
        for m in &news {
            tx.send(m)?;
            let n = rx.recv(&mut buf)?;
            assert_eq!(&buf[..n], m);
        }
        Ok(())
    }

    #[test]
    fn repeated_flags_and_addresses_are_no_news() -> Result<()> {
        let mut t = LinkSet::default();
        let link = |flags, gone| Change::Link {
            index: 3,
            flags,
            gone,
        };
        let net: IpNet = "2001:db8::5/64".parse()?;
        let address = |gone| Change::Address {
            index: 3,
            net: Some(net),
            gone,
        };
        assert!(t.news(link(0x1043, false)));
        assert!(!t.news(link(0x1043, false)));
        assert!(t.news(link(0x1003, false)));
        assert!(t.news(address(false)));
        assert!(!t.news(address(false)));
        assert!(t.news(address(true)));
        assert!(t.news(address(true)));
        assert!(t.news(address(false)));
        assert!(t.news(link(0, true)));
        assert!(t.news(address(false)));
        assert!(t.news(Change::Address {
            index: 3,
            net: None,
            gone: false
        }));
        assert!(!t.news(Change::Route(None)) && !t.news(Change::Rule(None)));
        Ok(())
    }

    fn ack(seq: u32, error: i32, echo: &[u8]) -> Vec<u8> {
        let len = u32::try_from(NLMSG_HDRLEN + 4 + echo.len()).unwrap_or(0);
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&error.to_ne_bytes());
        out.extend_from_slice(echo);
        out
    }

    #[test]
    fn acks_parse_success_and_errors() -> Result<()> {
        let request = encoded(Op::LinkUp { ifindex: 7 }, 9);
        let mut datagram = ack(8, 0, &request[..NLMSG_HDRLEN]);
        datagram.extend(ack(9, -libc::EEXIST, &request));
        assert_eq!(read_u32(&datagram, usize::MAX), None);
        let mut seen = Vec::new();
        parse_acks(&datagram, |seq, errno| seen.push((seq, errno)))?;
        assert_eq!(seen, [(8, 0), (9, libc::EEXIST)]);
        let mut bad = ack(1, 0, &[]);
        bad[0] = 200;
        assert!(parse_acks(&bad, |_, _| ()).is_err());
        bad[0] = 4;
        assert!(parse_acks(&bad, |_, _| ()).is_err());
        bad[0] = 16;
        assert!(parse_acks(&bad, |_, _| ()).is_err());
        Ok(())
    }

    #[test]
    fn a_rule_for_local_packets_of_a_prefix_round_trips() -> Result<()> {
        let local = Rule {
            pref: 32000,
            fwmark: 0,
            mask: 0,
            table: 254,
            action: RuleAction::Lookup,
            family: AF_INET,
            dst: None,
            no_default: true,
            src: Some("192.0.2.0/25".parse()?),
            iif: IfName::new(b"lo"),
        };
        let body = |op: Op| encoded(op, 1)[NLMSG_HDRLEN..].to_vec();
        let bytes = body(Op::RuleAdd(local));
        assert_eq!(bytes[..8], [AF_INET, 0, 25, 0, 254, 0, 0, FR_ACT_TO_TBL]);
        assert!(attrs(&bytes[12..]).any(|(kind, data)| {
            kind == FRA_IIFNAME && data.starts_with(b"lo\0") && data.len() == 16
        }));
        assert_eq!(parse_rule(&bytes), Some(local));
        let mut dumped = body(Op::RuleAdd(Rule { iif: None, ..local }));
        attr(&mut dumped, FRA_IIFNAME, b"lo\0");
        assert_eq!(parse_rule(&dumped), Some(local));
        Ok(())
    }

    #[test]
    fn rule_and_route_dumps_round_trip() -> Result<()> {
        let rule = Rule {
            pref: 5200,
            fwmark: 0x80000,
            mask: 0xff_0000,
            table: 1000,
            action: RuleAction::Lookup,
            family: AF_INET6,
            dst: Some("2001:db8::/32".parse()?),
            no_default: false,
            src: None,
            iif: None,
        };
        let body = |op: Op| encoded(op, 1)[NLMSG_HDRLEN..].to_vec();
        assert_eq!(parse_rule(&body(Op::RuleAdd(rule))), Some(rule));
        let scoped = Rule {
            src: Some("2001:db8:1::5/128".parse()?),
            iif: IfName::new(b"br0"),
            dst: None,
            ..rule
        };
        assert_eq!(parse_rule(&body(Op::RuleAdd(scoped))), Some(scoped));
        let no_default = Rule {
            no_default: true,
            ..rule
        };
        assert_eq!(parse_rule(&body(Op::RuleAdd(no_default))), Some(no_default));
        let specific = Rule {
            action: RuleAction::LookupSpecific,
            ..rule
        };
        assert_eq!(parse_rule(&body(Op::RuleAdd(specific))), Some(specific));
        // As Linux 4.9 dumps it: the table in the header too, and the attributes in its order.
        let mut dumped = vec![AF_INET, 0, 0, 0, 254, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
        for (kind, value) in [
            (FRA_TABLE, 254_u32),
            (FRA_SUPPRESS_PREFIXLEN, 7),
            (FRA_PRIORITY, 5200),
            (FRA_FWMARK, 0x80000),
            (FRA_FWMASK, 0xff_0000),
        ] {
            attr(&mut dumped, kind, &value.to_ne_bytes());
        }
        let local = Rule {
            family: AF_INET,
            table: 254,
            dst: None,
            ..specific
        };
        assert_eq!(parse_rule(&dumped), Some(local));
        let unreachable = Rule {
            action: RuleAction::Unreachable,
            table: 0,
            dst: None,
            ..rule
        };
        assert_eq!(
            parse_rule(&body(Op::RuleAdd(unreachable))),
            Some(unreachable)
        );
        let mut with_oif = body(Op::RuleAdd(rule));
        attr(&mut with_oif, 17, b"eth0\0");
        assert_eq!(parse_rule(&with_oif), None);
        let special = Special {
            prefix: "10.0.0.0/8".parse()?,
            table: 52,
            kind: RouteKind::Throw,
        };
        let entry = parse_route(&body(Op::SpecialAdd(special))).ok_or("no route")?;
        assert!(entry.is(RouteKind::Throw) && entry.table == 52 && entry.prefix == special.prefix);
        let default = replace_table(test_net("::/0"), 9, 52);
        let entry = parse_route(&body(default)).ok_or("no route")?;
        assert!(entry.is_unicast() && entry.oif == 9 && entry.prefix.prefix_len() == 0);
        Ok(())
    }

    // Older kernels answer an IPv6 lookup that finds nothing with a route on lo, whose type says
    // there is none.
    #[test]
    fn a_lookup_answered_with_an_unreachable_route_is_no_route() {
        let reply = |rtn: u8, oif: Option<u32>| {
            let mut body = vec![0; 12];
            (body[0], body[7]) = (AF_INET6, rtn);
            if let Some(oif) = oif {
                attr(&mut body, RTA_OIF, &oif.to_ne_bytes());
            }
            reply_oif(&body)
        };
        for rtn in [6, 7, 8] {
            assert_eq!(reply(rtn, Some(1)), Some(NO_ROUTE), "{rtn}");
            assert_eq!(reply(rtn, None), Some(NO_ROUTE), "{rtn}");
        }
        assert_eq!(reply(1, Some(7)), Some(7));
        assert_eq!(reply(2, Some(1)), Some(1));
        assert_eq!(reply(1, None), None);
        assert_eq!(reply_oif(&[0; 4]), None);
    }

    #[test]
    fn cancel_interrupts_apply() -> Result<()> {
        use rustix::pipe::{PipeFlags, pipe_with};
        let (cancelled, cancel) = pipe_with(PipeFlags::CLOEXEC)?;
        rustix::io::write(&cancel, &[1])?;
        let op = Op::LinkUp { ifindex: u32::MAX };
        assert!(matches!(
            apply(&[op], &cancelled, Duration::from_secs(5)),
            Err(Error::Cancelled)
        ));
        Ok(())
    }

    const INNER: &str = "ERMINE_NETNS_TEST";

    // Re-runs itself under `unshare -rn`; skips when user namespaces are unavailable.
    #[test]
    fn applies_ops_in_user_namespace() -> Result<()> {
        if std::env::var_os(INNER).is_some() {
            return inside_namespace();
        }
        if std::process::Command::new("ip").arg("-V").output().is_err() {
            eprintln!("skipping netlink namespace test: no ip binary");
            return Ok(());
        }
        Ok(ermine_core::testing::in_user_namespace(
            "netlink::tests::applies_ops_in_user_namespace",
            INNER,
            "1",
            "netlink namespace test",
        )?)
    }

    fn ip(args: &[&str]) -> Result<String> {
        let out = std::process::Command::new("ip").args(args).output()?;
        Ok(String::from_utf8(out.stdout)?)
    }

    // The service address stays on this host, under a label that shows its owner.
    fn check_service_address(lo: u32, cancelled: &OwnedFd) -> Result<()> {
        let timeout = Duration::from_secs(5);
        let shown = || ip(&["-4", "-o", "address", "show", "dev", "lo"]);
        let prefix = test_net("100.100.100.100/32");
        apply(&[add_address(prefix, lo)], cancelled, timeout)?;
        let text = shown()?;
        assert!(
            text.contains("100.100.100.100/32 scope host lo:s"),
            "{text}"
        );
        let del = Op::DelAddress {
            prefix,
            ifindex: lo,
        };
        apply(&[del], cancelled, timeout)?;
        assert!(!shown()?.contains("100.100.100.100"));
        Ok(())
    }

    fn check_namespace_topology(lo: u32, cancelled: &OwnedFd) -> Result<()> {
        let net = |s: &str| s.parse::<IpNet>();
        let timeout = Duration::from_secs(5);
        let snapshot = topology(&AtomicBool::new(false), &[])?;
        assert!(snapshot.addresses.contains(&(lo, net("100.64.0.1/32")?)));
        assert!(snapshot.links.iter().any(|&(index, _, _)| index == lo));
        for prefix in ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"] {
            assert!(
                snapshot
                    .routes
                    .iter()
                    .any(|r| r.prefix.to_string() == prefix)
            );
        }
        let notifications = monitor()?;
        let mut events = [0; 4096];
        assert!(!topology_changed(&notifications, &mut events)?);
        apply(
            &[replace_table(test_net("192.0.2.1/32"), lo, 1001)],
            cancelled,
            timeout,
        )?;
        assert!(topology_changed(&notifications, &mut events)?);
        assert!(!topology_changed(&notifications, &mut events)?);
        let snapshot = topology(&AtomicBool::new(false), &[])?;
        assert!(snapshot.routes.iter().any(|r| r.table == 1001));
        let (routed, none): (IpAddr, IpAddr) = ("100.64.0.2".parse()?, "198.51.100.1".parse()?);
        let snapshot = topology(&AtomicBool::new(false), &[routed, none])?;
        assert_eq!(snapshot.lookups, [(routed, lo), (none, NO_ROUTE)]);
        let (routed6, none6): (IpAddr, IpAddr) =
            ("fd7a:115c:a1e0::2".parse()?, "2001:db8:1::1".parse()?);
        let snapshot = topology(&AtomicBool::new(false), &[routed6, none6])?;
        assert_eq!(snapshot.lookups, [(routed6, lo), (none6, NO_ROUTE)]);
        ip(&["-6", "route", "add", "unreachable", "2001:db8:2::/48"])?;
        let barred: IpAddr = "2001:db8:2::1".parse()?;
        let snapshot = topology(&AtomicBool::new(false), &[barred])?;
        assert_eq!(snapshot.lookups, [(barred, NO_ROUTE)]);
        for cmd in [
            "rule add from fd7a:115c:a1e0::1 table 1002",
            "route add default dev lo table 1002",
        ] {
            ip(&[&["-6"], &*cmd.split(' ').collect::<Vec<_>>()].concat())?;
        }
        let snapshot = topology(&AtomicBool::new(false), &[none6])?;
        assert_eq!(snapshot.lookups, [(none6, lo)], "by its source");
        check_bound_gateway()
    }

    // Two WANs: unbound lookups take main's best default, bound ones the device's own.
    fn check_bound_gateway() -> Result<()> {
        let sh = |cmd: &str| {
            std::process::Command::new("ip")
                .args(cmd.split(' '))
                .status()
                .map(|s| s.success())
        };
        if !sh("link add wan1 type dummy")? || !sh("link add wan2 type dummy")? {
            eprintln!("skipping bound gateway check: no dummy links");
            return Ok(());
        }
        for cmd in [
            "link set wan1 up",
            "link set wan2 up",
            "address add 192.0.2.2/24 dev wan1",
            "address add 198.51.100.2/24 dev wan2",
            "route add default via 192.0.2.1 dev wan1 metric 100",
            "route add default via 198.51.100.1 dev wan2 metric 200",
        ] {
            assert!(sh(cmd)?, "ip {cmd}");
        }
        let (wan1, wan2) = (ifindex("wan1")?, ifindex("wan2")?);
        let never = AtomicBool::new(false);
        let gateway = |oif| topology_via(&never, &[], oif).map(|t| t.gateway);
        let v4 = |s: &str| s.parse::<Ipv4Addr>();
        assert_eq!(
            gateway(0)?,
            Some((v4("192.0.2.1")?, v4("192.0.2.2")?, wan1))
        );
        assert_eq!(
            gateway(wan2)?,
            Some((v4("198.51.100.1")?, v4("198.51.100.2")?, wan2))
        );
        let public: IpAddr = "203.0.113.9".parse()?;
        let lookups = topology_via(&never, &[public], wan2)?.lookups;
        assert_eq!(lookups, [(public, wan2)]);
        for link in ["wan1", "wan2"] {
            sh(&format!("link del {link}"))?;
        }
        Ok(())
    }

    fn inside_namespace() -> Result<()> {
        use rustix::pipe::{PipeFlags, pipe_with};
        use std::os::unix::ffi::OsStringExt;
        let (cancelled, _cancel) = pipe_with(PipeFlags::CLOEXEC)?;
        let timeout = Duration::from_secs(5);
        let lo = ifindex("lo")?;
        let mut ops = vec![
            Op::LinkUp { ifindex: lo },
            add_address(test_net("100.64.0.1/32"), lo),
            add_address(test_net("fd7a:115c:a1e0::1/128"), lo),
        ];
        for prefix in ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"] {
            ops.push(replace_route(test_net(prefix), lo));
        }
        for prefix in ["100.64.0.9/32", "fd7a:115c:a1e0::9/128"] {
            ops.push(del_route(test_net(prefix), lo));
        }
        for i in 0..300u32 {
            let [_, _, a, b] = (0x0a00_0000 | i).to_be_bytes();
            ops.push(replace_route(test_net(&format!("10.0.{a}.{b}/32")), lo));
        }
        apply(&ops, &cancelled, timeout)?;
        apply(&ops, &cancelled, timeout)?;
        check_service_address(lo, &cancelled)?;
        check_namespace_topology(lo, &cancelled)?;
        let v4 = ip(&["-4", "route", "show", "table", "main"])?;
        assert!(v4.contains("100.64.0.2 dev lo"), "{v4}");
        assert_eq!(v4.lines().filter(|l| l.starts_with("10.0.")).count(), 300);
        let v6 = ip(&["-6", "route", "show", "table", "main"])?;
        assert!(v6.contains("fd7a:115c:a1e0::2 dev lo"), "{v6}");
        let addrs = ip(&["address", "show", "dev", "lo"])?;
        assert!(addrs.contains("100.64.0.1/32") && addrs.contains("fd7a:115c:a1e0::1/128"));
        let deletes = [
            del_route(test_net("100.64.0.2/32"), lo),
            del_route(test_net("fd7a:115c:a1e0::2/128"), lo),
        ];
        apply(&deletes, &cancelled, timeout)?;
        assert!(!ip(&["-4", "route", "show", "table", "main"])?.contains("100.64.0.2 "));
        assert!(!ip(&["-6", "route", "show", "table", "main"])?.contains("fd7a:115c:a1e0::2 "));
        let missing = replace_route(test_net("100.64.0.3/32"), 0x7fff_0000);
        let after = replace_route(test_net("100.64.0.4/32"), lo);
        match apply(&[missing, after], &cancelled, timeout) {
            Err(Error::Op { op, source }) => {
                assert_eq!(op, missing);
                assert_eq!(source.raw_os_error(), Some(libc::ENODEV));
            }
            other => return Err(format!("unexpected {other:?}").into()),
        }
        assert!(ip(&["-4", "route", "show", "table", "main"])?.contains("100.64.0.4 dev lo"));
        let raw_name = std::ffi::OsString::from_vec(b"er\xff".to_vec());
        let renamed = std::process::Command::new("ip")
            .args(["link", "set", "lo", "name"])
            .arg(&raw_name)
            .status()?;
        assert!(renamed.success());
        let name = interface_name(lo)?.ok_or("renamed link")?;
        assert_eq!(name.bytes(), b"er\xff");
        assert_eq!(interface_name(u32::MAX - 1)?, None);
        Ok(())
    }
}
