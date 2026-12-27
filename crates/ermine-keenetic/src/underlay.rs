//! ndm's view of the underlay: interface names, the `wan` role, segments that give no endpoints.
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use ermine_core::settings::Unused;
use ermine_net::underlay::View;

use crate::{Ndmc, Runner, clean};

static PATH: OnceLock<PathBuf> = OnceLock::new();
static SYSTEM_NAMES: Mutex<Vec<Named>> = Mutex::new(Vec::new());
const RETRY: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(600);

#[derive(Debug)]
pub(crate) struct Named {
    id: String,
    device: Option<String>,
    failures: u32,
    retry: Instant,
}

// One not marked `ip global` gives no endpoints.
const TUNNELS: [&str; 14] = [
    "opkgtun",
    "wireguard",
    "openvpn",
    "ipsec",
    "ike",
    "gre",
    "ipip",
    "eoip",
    "l2tp",
    "pptp",
    "sstp",
    "vxlan",
    "zerotier",
    "proxy",
];

#[allow(clippy::struct_excessive_bools, reason = "ndm's own yes/no fields")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Iface {
    pub name: String,
    pub id: String,
    pub alias: String,
    pub kind: String,
    pub ip: bool,
    pub up: bool,
    pub link: bool,
    pub address: Option<Ipv4Addr>,
    pub global: bool,
    pub defaultgw: bool,
    pub priority: u32,
    pub security: String,
}

impl Iface {
    fn named(&self, name: &str) -> bool {
        [&self.name, &self.id, &self.alias]
            .iter()
            .any(|n| !n.is_empty() && n.eq_ignore_ascii_case(name))
    }

    fn denied(&self) -> Option<Unused> {
        let tunnel = TUNNELS.contains(&self.kind.to_ascii_lowercase().as_str());
        if !self.up || !self.link {
            Some(Unused::NdmDown)
        } else if self.security == "protected" {
            Some(Unused::Protected)
        } else if tunnel && !self.global {
            Some(Unused::NotGlobal)
        } else {
            None
        }
    }
}

/// Skips nested blocks, which are to the right of the block's `id:` column. ndmc right-aligns keys;
/// the socket indents them by depth.
pub(crate) fn parse(text: &str) -> Vec<Iface> {
    let text = clean(text);
    let mut blocks: Vec<(&str, bool, Vec<&str>)> = Vec::new();
    for line in text.lines() {
        let head = line
            .strip_prefix("Interface, name = ")
            .or_else(|| line.strip_prefix("interface, name = "));
        if let Some(head) = head.map(str::trim_end) {
            let socket = head.ends_with(':');
            let name = head.trim_end_matches(':');
            let name = if socket {
                name.split(", ").next().unwrap_or(name)
            } else {
                name.strip_prefix('"')
                    .and_then(|n| n.strip_suffix('"'))
                    .unwrap_or_default()
            };
            blocks.push((name, socket, Vec::new()));
        } else if let Some(block) = blocks.last_mut() {
            block.2.push(line);
        }
    }
    let mut out = Vec::new();
    for (name, socket, lines) in blocks {
        if name.is_empty() {
            continue;
        }
        let fields: Vec<(usize, &str, &str)> = lines
            .iter()
            .filter_map(|l| {
                let (key, value) = l.split_once(':')?;
                let at = if socket {
                    key.len() - key.trim_start().len()
                } else {
                    key.len()
                };
                Some((at, key.trim(), value.trim()))
            })
            .collect();
        let Some(&(column, ..)) = fields.iter().find(|f| f.1 == "id") else {
            continue;
        };
        let mut iface = Iface {
            name: name.to_owned(),
            ..Iface::default()
        };
        for &(_, key, value) in fields.iter().filter(|f| f.0 == column) {
            match key {
                "id" => value.clone_into(&mut iface.id),
                "interface-name" => value.clone_into(&mut iface.alias),
                "type" => value.clone_into(&mut iface.kind),
                "traits" if value == "Ip" => iface.ip = true,
                "state" => iface.up = value == "up",
                "link" => iface.link = value == "up",
                "address" => iface.address = value.parse().ok(),
                "global" => iface.global = value == "yes",
                "defaultgw" => iface.defaultgw = value == "yes",
                "priority" => iface.priority = value.parse().unwrap_or(0),
                "security-level" => value.clone_into(&mut iface.security),
                _ => (),
            }
        }
        out.push(iface);
    }
    out
}

#[derive(Debug, Default)]
pub(crate) struct Devices(Vec<(String, String, u32)>);

pub(crate) static DEVICES: Mutex<Devices> = Mutex::new(Devices(Vec::new()));

impl Devices {
    pub(crate) fn get(
        &mut self,
        r: &mut dyn Runner,
        id: &str,
        index: &mut dyn FnMut(&str) -> Option<u32>,
    ) -> Result<Option<(String, u32)>, String> {
        if let Some(at) = self.0.iter().position(|(i, _, _)| i == id) {
            let (_, device, n) = &self.0[at];
            if index(device) == Some(*n) {
                return Ok(Some((device.clone(), *n)));
            }
            self.0.remove(at);
        }
        let Some(device) = system_name(&r.run(&format!("show interface {id} system-name"))?) else {
            return Ok(None);
        };
        let Some(n) = index(&device) else {
            return Ok(None);
        };
        self.0.push((id.to_owned(), device.clone(), n));
        Ok(Some((device, n)))
    }
}

#[cfg(not(test))]
fn kernel_has(device: &str) -> bool {
    std::path::Path::new("/sys/class/net").join(device).exists()
}

#[cfg(test)]
fn kernel_has(_: &str) -> bool {
    false
}

pub(crate) fn system_name(text: &str) -> Option<String> {
    let value = clean(text).lines().find_map(|l| {
        l.trim()
            .strip_prefix("system-name:")
            .map(|v| v.trim().to_owned())
    })?;
    (!value.is_empty() && value.len() < 16 && !value.contains(['/', ' ', '\t'])).then_some(value)
}

pub(crate) fn view(
    r: &mut impl Runner,
    cache: &mut Vec<Named>,
    now: Instant,
    names: &[String],
    own: &[String],
    devices: &[(String, Vec<IpAddr>)],
) -> Option<View> {
    let ifaces: Vec<Iface> = parse(&r.run("show interface").ok()?)
        .into_iter()
        .filter(|i| i.ip)
        .collect();
    let by_address = |iface: &Iface| {
        let a = IpAddr::V4(iface.address?);
        devices
            .iter()
            .find(|(_, ips)| ips.contains(&a))
            .map(|(d, _)| d.clone())
    };
    // Another connection may now have a cached name (ppp0).
    let free = |d: &String| !ifaces.iter().any(|i| by_address(i).as_ref() == Some(d));
    let mut device = |iface: &Iface| {
        if let Some(d) = by_address(iface) {
            return Some(d);
        }
        let at = cache.iter().position(|n| n.id == iface.id);
        // Asks again if the device is gone (ppp0 back as ppp1).
        let present = |d: &Option<String>| {
            d.as_ref()
                .is_some_and(|d| free(d) && (devices.iter().any(|(n, _)| n == d) || kernel_has(d)))
        };
        if let Some(n) = at.map(|i| &cache[i])
            && (present(&n.device) || now < n.retry)
        {
            return n.device.clone().filter(|_| present(&n.device));
        }
        let d = r
            .run(&format!("show interface {} system-name", iface.id))
            .ok()
            .and_then(|t| system_name(&t))
            .filter(free);
        let failures = at.map_or(0, |i| cache[i].failures);
        let failures = if d.is_some() { 0 } else { failures + 1 };
        let shift = failures.saturating_sub(1).min(5);
        let entry = Named {
            id: iface.id.clone(),
            device: d.clone(),
            failures,
            retry: now + (RETRY * (1 << shift)).min(RETRY_MAX),
        };
        match at {
            Some(i) => cache[i] = entry,
            None => cache.push(entry),
        }
        d
    };
    let wan = ifaces
        .iter()
        .filter(|i| i.defaultgw && !own.contains(&i.id.to_ascii_lowercase()))
        .max_by_key(|i| i.priority);
    let mut unread = false;
    let resolved = names
        .iter()
        .map(|name| {
            let iface = if name.eq_ignore_ascii_case("wan") {
                wan
            } else {
                ifaces.iter().find(|i| i.named(name))
            };
            let iface = iface?;
            let found = device(iface);
            unread |= found.is_none() && iface.up && iface.link;
            found
        })
        .collect();
    let mut denied = Vec::new();
    let mut placed: Vec<String> = Vec::new();
    let mut place = |at: usize, d: String, placed: &mut Vec<String>| {
        if let Some(why) = ifaces[at].denied() {
            denied.push((at, d.clone(), why));
        }
        if !placed.contains(&d) {
            placed.push(d);
        }
    };
    for (at, iface) in ifaces.iter().enumerate() {
        if let Some(d) = by_address(iface) {
            place(at, d, &mut placed);
        }
    }
    for (at, iface) in ifaces.iter().enumerate() {
        if placed.len() >= devices.len() {
            break;
        }
        if by_address(iface).is_some() {
            continue;
        }
        if let Some(d) = device(iface)
            && devices.iter().any(|(n, _)| *n == d)
        {
            place(at, d, &mut placed);
        }
    }
    denied.sort_by_key(|(at, ..)| *at);
    let denied = denied.into_iter().map(|(_, d, why)| (d, why)).collect();
    Some(View {
        resolved,
        denied,
        unread,
    })
}

fn query(names: &[String], devices: &[(String, Vec<IpAddr>)]) -> Option<View> {
    let path = PATH.get()?.clone();
    let mut cache = crate::lock(&SYSTEM_NAMES);
    let mut own = crate::exits::mapped_devices();
    own.extend(crate::managed().map(str::to_ascii_lowercase));
    ask(&mut Ndmc(path), &mut cache, names, &own, devices)
}

fn ask(
    ndm: &mut dyn Runner,
    cache: &mut Vec<Named>,
    names: &[String],
    own: &[String],
    devices: &[(String, Vec<IpAddr>)],
) -> Option<View> {
    // The memo drops the list only once er-ndm, maybe busy, sees the link event.
    crate::memo::fresh("show interface");
    let devices = others(devices, own);
    let ndm = &mut crate::memo::Memo(ndm);
    view(ndm, cache, Instant::now(), names, own, &devices)
}

fn others(devices: &[(String, Vec<IpAddr>)], own: &[String]) -> Vec<(String, Vec<IpAddr>)> {
    devices
        .iter()
        .filter(|(name, _)| !own.contains(name))
        .cloned()
        .collect()
}

pub(crate) fn install(path: PathBuf) {
    if PATH.set(path).is_ok() {
        ermine_net::underlay::set_query(query);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOW: &str = include_str!("fixtures/show-interface.txt");
    const SHOW_SOCKET: &str = include_str!("fixtures/show-interface-socket.txt");

    // Logs commands; answers Bridge1's system-name only when set.
    struct Bridge1(Vec<String>, Option<&'static str>);
    impl Runner for Bridge1 {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            self.0.push(cmd.to_owned());
            match (cmd, self.1) {
                ("show interface", _) => Ok(SHOW.to_owned()),
                ("show interface Bridge1 system-name", Some(d)) => {
                    Ok(format!("      system-name: {d}\n"))
                }
                _ => Err("timeout".to_owned()),
            }
        }
    }

    struct Router(Vec<String>);
    impl Runner for Router {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            self.0.push(cmd.to_owned());
            let device = |d: &str| Ok(format!("      system-name: {d}\n"));
            match cmd {
                "show interface" => Ok(SHOW.to_owned()),
                "show interface GigabitEthernet1 system-name" => device("eth3"),
                "show interface Bridge0 system-name" => device("br0"),
                "show interface Bridge1 system-name" => device("br1"),
                "show interface OpkgTun0 system-name" => device("opkgtun0"),
                _ => Err("argument parse error".to_owned()),
            }
        }
    }

    fn devices() -> Vec<(String, Vec<IpAddr>)> {
        [
            ("eth3", "198.51.100.140"),
            ("br0", "192.168.1.1"),
            ("br1", "10.1.30.1"),
            ("opkgtun0", "100.64.0.10"),
        ]
        .iter()
        .map(|(d, a)| {
            (
                (*d).to_owned(),
                vec![a.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))],
            )
        })
        .collect()
    }

    #[test]
    fn show_interface_keeps_top_level_fields_only() {
        let ifaces = parse(SHOW);
        let names: Vec<&str> = ifaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            ["ISP", "0", "AccessPoint", "Home", "Guest", "OpkgTun0"]
        );
        let isp = &ifaces[0];
        assert_eq!(
            (isp.id.as_str(), isp.alias.as_str(), isp.kind.as_str()),
            ("GigabitEthernet1", "ISP", "GigabitEthernet")
        );
        assert!(isp.ip && isp.up && isp.link && isp.global && isp.defaultgw);
        assert_eq!(isp.address, Some(Ipv4Addr::new(198, 51, 100, 140)));
        assert_eq!((isp.priority, isp.security.as_str()), (700, "public"));
        let port = &ifaces[1];
        assert_eq!((port.kind.as_str(), port.ip), ("Port", false));
        let home = &ifaces[3];
        assert!(!home.defaultgw && !home.global && home.up);
        assert_eq!(home.security, "private");
        let tun = &ifaces[5];
        assert_eq!(
            (tun.id.as_str(), tun.kind.as_str()),
            ("OpkgTun0", "OpkgTun")
        );
        assert_eq!(tun.address, Some(Ipv4Addr::new(100, 64, 0, 10)));
        assert_eq!(
            system_name("      system-name: eth3\n").as_deref(),
            Some("eth3")
        );
        assert_eq!(system_name("argument parse error"), None);
    }

    #[test]
    fn our_own_interfaces_are_left_out_of_the_view() -> Result<(), &'static str> {
        let own = ["opkgtun0".to_owned()];
        let mine = others(&devices(), &own);
        assert_eq!(mine.len(), devices().len() - 1);
        let view = view(
            &mut Router(Vec::new()),
            &mut Vec::new(),
            Instant::now(),
            &[],
            &own,
            &mine,
        )
        .ok_or("ndm answered")?;
        assert_eq!(view.denied, [("br1".to_owned(), Unused::NdmDown)]);
        Ok(())
    }

    #[test]
    fn devices_placed_by_address_need_no_system_name() -> Result<(), &'static str> {
        let mut router = Router(Vec::new());
        let mut cache = Vec::new();
        let mut own = devices();
        own.retain(|(d, _)| d == "eth3" || d == "br0");
        let view =
            view(&mut router, &mut cache, Instant::now(), &[], &[], &own).ok_or("ndm answered")?;
        assert_eq!(router.0, ["show interface"]);
        assert_eq!(view.denied, []);
        Ok(())
    }

    #[test]
    fn the_socket_text_parses_like_ndmc() {
        let socket = parse(SHOW_SOCKET);
        assert_eq!(socket.len(), 6);
        assert_eq!(socket, parse(SHOW));
    }

    #[test]
    fn names_and_the_wan_role_resolve_to_kernel_devices() -> Result<(), &'static str> {
        let mut router = Router(Vec::new());
        let mut cache = Vec::new();
        let now = Instant::now();
        let names = ["ISP", "wan", "home", "Bridge1", "eth3", "Nope"].map(str::to_owned);
        let view =
            view(&mut router, &mut cache, now, &names, &[], &devices()).ok_or("ndm answered")?;
        let resolved: Vec<Option<&str>> = view.resolved.iter().map(Option::as_deref).collect();
        assert_eq!(
            resolved,
            [
                Some("eth3"),
                Some("eth3"),
                Some("br0"),
                Some("br1"),
                None,
                None
            ]
        );
        assert_eq!(
            view.denied,
            [
                ("br1".to_owned(), Unused::NdmDown),
                ("opkgtun0".to_owned(), Unused::NotGlobal)
            ]
        );
        assert_eq!(
            router.0,
            [
                "show interface",
                "show interface Bridge1 system-name",
                "show interface WifiMaster0/AccessPoint0 system-name"
            ]
        );
        router.0.clear();
        let _ = super::view(&mut router, &mut cache, now, &names, &[], &devices());
        assert_eq!(router.0, ["show interface"]);
        Ok(())
    }

    #[test]
    fn a_failed_system_name_is_asked_again_after_a_backoff() -> Result<(), &'static str> {
        let mut ndm = Bridge1(Vec::new(), None);
        let mut cache = Vec::new();
        let names = ["Bridge1".to_owned()];
        let t0 = Instant::now();
        let first =
            view(&mut ndm, &mut cache, t0, &names, &[], &devices()).ok_or("ndm answered")?;
        assert_eq!(first.resolved, [None]);
        ndm.1 = Some("br1");
        ndm.0.clear();
        let _ = view(
            &mut ndm,
            &mut cache,
            t0 + RETRY / 2,
            &names,
            &[],
            &devices(),
        );
        assert_eq!(ndm.0, ["show interface"]);
        ndm.0.clear();
        let later =
            view(&mut ndm, &mut cache, t0 + RETRY, &names, &[], &devices()).ok_or("answer")?;
        assert_eq!(later.resolved, [Some("br1".to_owned())]);
        assert_eq!(
            ndm.0,
            [
                "show interface",
                "show interface Bridge1 system-name",
                "show interface WifiMaster0/AccessPoint0 system-name"
            ]
        );
        ndm.0.clear();
        let _ = view(
            &mut ndm,
            &mut cache,
            t0 + RETRY * 2,
            &names,
            &[],
            &devices(),
        );
        assert_eq!(ndm.0, ["show interface"]);
        ndm.0.clear();
        let _ = view(
            &mut ndm,
            &mut cache,
            t0 + RETRY * 3,
            &names,
            &[],
            &devices(),
        );
        assert_eq!(
            ndm.0,
            [
                "show interface",
                "show interface WifiMaster0/AccessPoint0 system-name"
            ]
        );
        Ok(())
    }

    #[test]
    fn a_device_that_went_away_is_asked_again() -> Result<(), &'static str> {
        let on = |d: &str| {
            vec![(
                d.to_owned(),
                vec![IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])],
            )]
        };
        let (mut ndm, mut cache) = (Bridge1(Vec::new(), Some("ppp0")), Vec::new());
        let names = ["Bridge1".to_owned()];
        let t0 = Instant::now();
        let first = view(&mut ndm, &mut cache, t0, &names, &[], &on("ppp0")).ok_or("answer")?;
        assert_eq!(first.resolved, [Some("ppp0".to_owned())]);
        let kept =
            view(&mut ndm, &mut cache, t0 + RETRY, &names, &[], &on("ppp0")).ok_or("answer")?;
        assert_eq!(kept.resolved, [Some("ppp0".to_owned())]);
        ndm.1 = Some("ppp1");
        let moved = view(
            &mut ndm,
            &mut cache,
            t0 + RETRY * 2,
            &names,
            &[],
            &on("ppp1"),
        )
        .ok_or("answer")?;
        assert_eq!(moved.resolved, [Some("ppp1".to_owned())]);
        let asked = ndm.0.iter().filter(|c| c.contains("Bridge1")).count();
        assert_eq!(asked, 2);
        Ok(())
    }

    const MODEM_UP: &str = "interface, name = UsbLte0:\n id: UsbLte0\n address: 192.0.2.7\n traits: Ip\n state: up\n link: up\n global: yes\n security-level: public\n";

    #[test]
    fn a_reused_ppp_unit_is_no_longer_the_old_connections() -> Result<(), &'static str> {
        let device = |d: &str, a: &str| {
            let ip = a.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            (d.to_owned(), vec![ip])
        };
        let up = "interface, name = PPPoE0:\n id: PPPoE0\n traits: Ip\n state: up\n link: up\n global: yes\n".to_owned();
        let (mut cache, names) = (Vec::new(), ["PPPoE0".to_owned()]);
        let t0 = Instant::now();
        let mut look = |show: &str, name: &str, now, devices: &[(String, Vec<IpAddr>)]| {
            let mut ndm = crate::Script(|cmd: &str| {
                Ok(match cmd {
                    "show interface" => show.to_owned(),
                    _ => format!("system-name: {name}\n"),
                })
            });
            view(&mut ndm, &mut cache, now, &names, &[], devices).ok_or("ndm answered")
        };
        let first = look(&up, "ppp0", t0, &[device("ppp0", "2001:db8::1")])?;
        assert_eq!(first.resolved, [Some("ppp0".to_owned())]);
        let down = up.replace(": up", ": down") + MODEM_UP;
        let now = [device("ppp0", "192.0.2.7"), device("eth9", "192.0.2.9")];
        for at in [t0, t0 + RETRY] {
            let reused = look(&down, "ppp0", at, &now)?;
            assert_eq!((reused.resolved, reused.denied), (vec![None], vec![]));
        }
        let now = [device("ppp0", "192.0.2.7"), device("ppp1", "2001:db8::1")];
        let back = look(&(up + MODEM_UP), "ppp1", t0 + RETRY * 3, &now)?;
        assert_eq!(back.resolved, [Some("ppp1".to_owned())]);
        Ok(())
    }

    #[test]
    fn a_cached_name_of_a_missing_device_is_no_answer() -> Result<(), &'static str> {
        let show = "interface, name = PPPoE0:\n id: PPPoE0\n traits: Ip\n state: up\n link: up\n";
        let on = |d: &str| {
            let ip = IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
            [(d.to_owned(), vec![ip])]
        };
        let (mut cache, names) = (Vec::new(), ["PPPoE0".to_owned()]);
        let t0 = Instant::now();
        let mut look = |name: &str, now, devices: &[(String, Vec<IpAddr>)]| {
            let mut ndm = crate::Script(|cmd: &str| {
                Ok(match cmd {
                    "show interface" => show.to_owned(),
                    _ => format!("system-name: {name}\n"),
                })
            });
            view(&mut ndm, &mut cache, now, &names, &[], devices).ok_or("ndm answered")
        };
        let first = look("ppp0", t0, &on("ppp0"))?;
        assert_eq!(first.resolved, [Some("ppp0".to_owned())]);
        let moved = look("ppp1", t0 + RETRY / 2, &on("ppp1"))?;
        assert_eq!((moved.resolved, moved.unread), (vec![None], true));
        let later = look("ppp1", t0 + RETRY, &on("ppp1"))?;
        assert_eq!(later.resolved, [Some("ppp1".to_owned())]);
        Ok(())
    }

    #[test]
    fn a_query_does_not_use_a_list_from_before_its_event() -> Result<(), &'static str> {
        crate::memo::enable();
        let up = std::cell::Cell::new(false);
        let mut ndm = crate::Script(|_: &str| {
            Ok(if up.get() {
                MODEM_UP.to_owned()
            } else {
                MODEM_UP.replace(": up", ": down").replace("address", "was")
            })
        });
        let _ = crate::memo::Memo(&mut ndm).run("show interface");
        up.set(true);
        let devices = [("ppp0".to_owned(), vec![IpAddr::from([192, 0, 2, 7])])];
        let names = ["UsbLte0".to_owned()];
        let view = ask(&mut ndm, &mut Vec::new(), &names, &[], &devices).ok_or("ndm answered")?;
        assert_eq!(view.resolved, [Some("ppp0".to_owned())]);
        Ok(())
    }

    #[test]
    fn wan_is_never_our_own_tunnel() -> Result<(), &'static str> {
        let tunnel = "interface, name = OpkgTun0:\n id: OpkgTun0\n address: 100.64.0.10\n traits: Ip\n state: up\n link: up\n defaultgw: yes\n priority: 900\n";
        let mut ndm = crate::Script(|cmd: &str| {
            Ok(match cmd {
                "show interface" => format!("{SHOW_SOCKET}\n{tunnel}"),
                _ => String::new(),
            })
        });
        let own = ["opkgtun0".to_owned()];
        let names = ["wan".to_owned()];
        let view =
            ask(&mut ndm, &mut Vec::new(), &names, &own, &devices()).ok_or("ndm answered")?;
        assert_eq!(view.resolved, [Some("eth3".to_owned())]);
        Ok(())
    }

    #[test]
    fn a_protected_segment_gives_no_endpoints() {
        let guest = Iface {
            up: true,
            link: true,
            security: "protected".to_owned(),
            ..Iface::default()
        };
        assert_eq!(guest.denied(), Some(Unused::Protected));
        let wg = Iface {
            up: true,
            link: true,
            kind: "Wireguard".to_owned(),
            global: true,
            ..Iface::default()
        };
        assert_eq!(wg.denied(), None);
    }
}
