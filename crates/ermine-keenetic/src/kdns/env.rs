//! Parsers for what ndm reports.
use super::plan::{Capability, Engine, Filter, Mac};

pub fn parse_mac(s: &str) -> Option<Mac> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut out {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

pub(crate) fn mac(host: Mac, upper: bool) -> String {
    let [b0, b1, b2, b3, b4, b5] = host;
    let mut out = format!("{b0:02x}:{b1:02x}:{b2:02x}:{b3:02x}:{b4:02x}:{b5:02x}");
    if upper {
        out.make_ascii_uppercase();
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsProxy {
    pub engine: Option<String>,
    pub profiles: Vec<(String, Vec<String>)>,
    pub hosts: Vec<(Mac, Filter)>,
    pub segments: Vec<(String, Filter)>,
}

pub fn section(config: &str, name: &str) -> Vec<String> {
    let text = crate::clean(config);
    text.lines()
        .skip_while(|l| l.trim_end() != name)
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .map(|l| l.trim().to_owned())
        .collect()
}

pub fn dns_proxy(config: &str) -> DnsProxy {
    let mut out = DnsProxy::default();
    for line in section(config, "dns-proxy") {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["filter", "engine", e] => out.engine = Some((*e).to_owned()),
            ["filter", "profile", name, rest @ ..] => {
                let i = if let Some(i) = out.profiles.iter().position(|(n, _)| n == name) {
                    i
                } else {
                    out.profiles.push(((*name).to_owned(), Vec::new()));
                    out.profiles.len() - 1
                };
                if let ["dns53" | "https" | "tls", "upstream", to, ..] = rest {
                    out.profiles[i].1.push((*to).to_owned());
                }
            }
            [
                "filter",
                "assign",
                scope @ ("host" | "interface"),
                kind @ ("preset" | "profile"),
                target,
                name,
            ] => assign(&mut out, *scope == "host", *kind == "preset", target, name),
            _ => {}
        }
    }
    out
}

fn assign(out: &mut DnsProxy, host: bool, preset: bool, target: &str, name: &str) {
    let f = if preset {
        Filter::Preset(name.to_owned())
    } else {
        Filter::Profile(name.to_owned())
    };
    if !host {
        out.segments.push((target.to_owned(), f));
    } else if let Some(mac) = parse_mac(target) {
        out.hosts.push((mac, f));
    }
}

type Node = (Vec<String>, Vec<(String, String)>);

fn tree(rc: &str) -> Vec<Node> {
    let text = crate::clean(rc);
    let mut out: Vec<Node> = Vec::new();
    let mut stack: Vec<(usize, String)> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        let indent = raw.len() - raw.trim_start().len();
        if let Some(head) = line.strip_prefix("config, name = ") {
            let name = head.split([',', ':']).next().unwrap_or_default().trim();
            while stack.last().is_some_and(|(i, _)| *i >= indent) {
                stack.pop();
            }
            stack.push((indent, name.to_owned()));
            out.push((stack.iter().map(|(_, n)| n.clone()).collect(), Vec::new()));
        } else if let Some((k, v)) = line.split_once(':')
            && let Some(node) = out.last_mut()
        {
            node.1.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    out
}

fn field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn ends(path: &[String], tail: &[&str]) -> bool {
    path.len() >= tail.len()
        && path[path.len() - tail.len()..]
            .iter()
            .zip(tail)
            .all(|(a, b)| a == b)
}

pub fn dns_proxy_rc(rc: &str) -> DnsProxy {
    let mut out = DnsProxy::default();
    for (path, fields) in tree(rc) {
        if ends(&path, &["filter", "engine"]) {
            // `engine: public`, or a flag named after the engine.
            out.engine = fields
                .first()
                .map(|(k, v)| if v == "yes" { k.clone() } else { v.clone() });
        } else if ends(&path, &["filter", "profile"]) {
            if let Some(name) = field(&fields, "name") {
                out.profiles.push((name.to_owned(), Vec::new()));
            }
        } else if ends(&path, &["filter", "profile", "https", "upstream"])
            || ends(&path, &["filter", "profile", "tls", "upstream"])
        {
            let url = fields.iter().find(|(_, v)| v.starts_with("https://"));
            let to = url
                .map(|(_, v)| v.as_str())
                .or_else(|| field(&fields, "address"));
            if let (Some((_, ups)), Some(to)) = (out.profiles.last_mut(), to) {
                ups.push(to.to_owned());
            }
        } else if ends(&path, &["filter", "profile", "dns53", "upstream"]) {
            let Some(address) = field(&fields, "address") else {
                continue;
            };
            let to = match field(&fields, "port") {
                Some(port) if !address.contains(':') => format!("{address}:{port}"),
                _ => address.to_owned(),
            };
            if let Some((_, ups)) = out.profiles.last_mut() {
                ups.push(to);
            }
        } else if let [.., a, scope, kind] = path.as_slice()
            && a == "assign"
            && matches!(scope.as_str(), "host" | "interface")
            && matches!(kind.as_str(), "preset" | "profile")
        {
            let target = field(&fields, if scope == "host" { "mac" } else { "interface" })
                .or_else(|| fields.first().map(|(_, v)| v.as_str()));
            let name = field(&fields, kind).or_else(|| fields.last().map(|(_, v)| v.as_str()));
            let (Some(target), Some(name)) = (target, name) else {
                continue;
            };
            assign(&mut out, scope == "host", kind == "preset", target, name);
        }
    }
    out
}

pub fn hotspot_rc(rc: &str) -> Vec<(Mac, String)> {
    let mut out = Vec::new();
    let mut host = None;
    for (path, fields) in tree(rc) {
        if ends(&path, &["hotspot", "host"]) {
            host = field(&fields, "mac").and_then(parse_mac);
        } else if ends(&path, &["hotspot", "host", "policy"])
            && let (Some(mac), Some(name)) = (host, field(&fields, "policy"))
        {
            out.push((mac, name.to_owned()));
        }
    }
    out
}

// Whether `show rc` agrees with the running config: unknown, yes, no.
static SCOPED: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(if cfg!(test) { 2 } else { 0 });

/// Compares the `show rc` reads with `show running-config`, which is used if they differ.
pub fn check_scoped(r: &mut dyn crate::Runner) -> Result<bool, String> {
    // Twice: the config may change between the reads.
    let same = scoped_agrees(r)? || scoped_agrees(r)?;
    if !same {
        tracing::warn!("ndm: `show rc` differs from `show running-config`; using the latter");
    }
    Ok(set_scoped(same))
}

fn scoped_agrees(r: &mut dyn crate::Runner) -> Result<bool, String> {
    let full = r.run("show running-config")?;
    Ok(
        dns_proxy_rc(&r.run("show rc dns-proxy")?) == dns_proxy(&full)
            && hotspot_rc(&r.run("show rc ip hotspot")?) == hotspot(&full),
    )
}

fn set_scoped(same: bool) -> bool {
    SCOPED.store(
        if same { 1 } else { 2 },
        std::sync::atomic::Ordering::Release,
    );
    same
}

fn scoped(r: &mut dyn crate::Runner) -> Result<bool, String> {
    match SCOPED.load(std::sync::atomic::Ordering::Acquire) {
        0 => match scoped_record() {
            Some(same) => Ok(set_scoped(same)),
            None => check_scoped(r).inspect(|&same| keep_scoped(same)),
        },
        n => Ok(n == 1),
    }
}

// On tmpfs: only the firmware decides the answer, and an update reboots.
fn scoped_path() -> Option<std::path::PathBuf> {
    ermine_core::runtime_dir::directory(std::env::var_os("RUNTIME_DIRECTORY").as_deref())
        .ok()
        .map(|d| d.join("ndm-scoped"))
}

fn scoped_record() -> Option<bool> {
    scoped_of(
        &std::fs::read_to_string(scoped_path()?).ok()?,
        &crate::boot_id(),
    )
}

fn scoped_of(text: &str, boot: &str) -> Option<bool> {
    let (at, same) = text.trim().rsplit_once(' ')?;
    (!boot.is_empty() && at == boot).then_some(same == "1")
}

fn keep_scoped(same: bool) {
    if let Some(path) = scoped_path() {
        let text = format!("{} {}\n", crate::boot_id(), u8::from(same));
        let _ = ermine_core::persist::write_runtime(&path, text.as_bytes());
    }
}

pub fn read_proxy(r: &mut dyn crate::Runner) -> Result<DnsProxy, String> {
    if scoped(r)? {
        Ok(dns_proxy_rc(&r.run("show rc dns-proxy")?))
    } else {
        Ok(dns_proxy(&r.run("show running-config")?))
    }
}

pub fn read_hotspot(r: &mut dyn crate::Runner) -> Result<Vec<(Mac, String)>, String> {
    if scoped(r)? {
        Ok(hotspot_rc(&r.run("show rc ip hotspot")?))
    } else {
        Ok(hotspot(&r.run("show running-config")?))
    }
}

pub fn capability(components: &[String], proxy: &DnsProxy) -> Capability {
    if !components.iter().any(|c| c == "dns-filter") {
        return Capability::Absent;
    }
    Capability::Present(match proxy.engine.as_deref() {
        None => Engine::Off,
        Some("public") => Engine::Public,
        Some(other) => Engine::Foreign(other.to_owned()),
    })
}

pub fn hotspot(config: &str) -> Vec<(Mac, String)> {
    section(config, "ip hotspot")
        .into_iter()
        .filter_map(|line| {
            let w: Vec<&str> = line.split_whitespace().collect();
            match w.as_slice() {
                ["host", mac, "policy", name] => Some((parse_mac(mac)?, (*name).to_owned())),
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_case_and_zero_padding_round_trip() {
        let host = [0, 10, 15, 16, 128, 255];
        assert_eq!(mac(host, false), "00:0a:0f:10:80:ff");
        assert_eq!(mac(host, true), "00:0A:0F:10:80:FF");
        for upper in [false, true] {
            assert_eq!(parse_mac(&mac(host, upper)), Some(host));
        }
    }

    const RC: &str = "ip hotspot\n    host 02:00:00:00:00:01 permit\n!\ndns-proxy\n    rebind-protect auto\n    filter profile Custom dns53 upstream 100.100.100.100:1053\n    filter profile Custom intercept enable\n    filter assign host preset 02:00:00:00:00:01 adguard-default\n    filter assign host profile 02:00:00:00:00:02 Custom\n    filter assign interface preset Home adguard-family\n    filter engine public\n!\n";

    #[test]
    fn reads_the_dns_proxy_section() {
        let p = dns_proxy(RC);
        assert_eq!(p.engine.as_deref(), Some("public"));
        assert_eq!(
            p.profiles,
            [("Custom".into(), vec!["100.100.100.100:1053".to_owned()])]
        );
        assert_eq!(
            p.hosts,
            [
                ([2, 0, 0, 0, 0, 1], Filter::Preset("adguard-default".into())),
                ([2, 0, 0, 0, 0, 2], Filter::Profile("Custom".into())),
            ]
        );
        assert_eq!(
            p.segments,
            [("Home".into(), Filter::Preset("adguard-family".into()))]
        );
    }

    #[test]
    fn capability_needs_the_component_and_names_the_engine() {
        let none = DnsProxy::default();
        let filter = vec!["dns-filter".to_owned()];
        assert_eq!(capability(&[], &dns_proxy(RC)), Capability::Absent);
        assert_eq!(capability(&filter, &none), Capability::Present(Engine::Off));
        assert_eq!(
            capability(&filter, &dns_proxy(RC)),
            Capability::Present(Engine::Public)
        );
        let sky = dns_proxy("dns-proxy\n    filter engine skydns\n");
        assert_eq!(
            capability(&filter, &sky),
            Capability::Present(Engine::Foreign("skydns".into()))
        );
    }

    #[test]
    fn scoped_fixtures_read_like_the_running_config() {
        let p = dns_proxy_rc(include_str!("../../fixtures/show-rc-dns-proxy.txt"));
        let full = dns_proxy(
            "dns-proxy\n    rebind-protect auto\n    filter profile p0p\n    filter profile p0p dns53 upstream 192.0.2.53\n    filter profile p0p intercept enable\n    filter assign interface profile OpkgTun0 p0p\n!\n",
        );
        assert_eq!(p, full);
        assert_eq!(
            p.segments,
            [("OpkgTun0".into(), Filter::Profile("p0p".into()))]
        );
        let h = hotspot_rc(include_str!("../../fixtures/show-rc-ip-hotspot.txt"));
        assert_eq!(h, [([2, 0, 0, 0, 0x77, 1], "p0pol".to_owned())]);
    }

    #[test]
    fn scoped_encrypted_upstreams_read_like_the_running_config() {
        let p = dns_proxy_rc(include_str!(
            "../../fixtures/show-rc-dns-proxy-encrypted.txt"
        ));
        let full = dns_proxy(
            "dns-proxy\n    rebind-protect auto\n    filter profile Custom description \"Test\"\n    filter profile Custom dns53 upstream 198.51.100.1\n    filter profile Custom tls upstream 2620:fe::fe 853 sni dns.quad9.net\n    filter profile Custom https upstream https://[2620:fe::9]/dns-query\n    filter profile Custom intercept enable\n    filter engine public\n!\n",
        );
        assert_eq!(p, full);
        assert_eq!(
            p.profiles[0].1,
            [
                "198.51.100.1",
                "2620:fe::fe",
                "https://[2620:fe::9]/dns-query"
            ]
        );
    }

    #[test]
    fn scoped_tree_engine_ports_and_host_assigns() {
        let rc = "config, name = dns-proxy:\n    config, name = filter:\n        config, name = engine:\n            engine: public\n        config, name = profile:\n            name: ermine1\n            config, name = dns53:\n                config, name = upstream:\n                    address: 100.100.100.100\n                    port: 1101\n        config, name = assign:\n            config, name = host:\n                config, name = preset:\n                    mac: 02:00:00:00:00:01\n                    preset: adguard-default\n";
        let p = dns_proxy_rc(rc);
        assert_eq!(p.engine.as_deref(), Some("public"));
        assert_eq!(
            p.profiles,
            [("ermine1".into(), vec!["100.100.100.100:1101".to_owned()])]
        );
        assert_eq!(
            p.hosts,
            [([2, 0, 0, 0, 0, 1], Filter::Preset("adguard-default".into()))]
        );
        let flag = dns_proxy_rc(
            "config, name = dns-proxy:\n  config, name = filter:\n    config, name = engine:\n      public: yes\n",
        );
        assert_eq!(flag.engine.as_deref(), Some("public"));
    }

    #[test]
    fn the_scoped_check_holds_for_its_boot_only() {
        let boot = "6f1c9e2a-0b7d-4c55-9a3e-2d8f4b1c7e90";
        assert_eq!(scoped_of(&format!("{boot} 1\n"), boot), Some(true));
        assert_eq!(scoped_of(&format!("{boot} 0\n"), boot), Some(false));
        assert_eq!(scoped_of(&format!("{boot} 1\n"), "another"), None);
        assert_eq!(scoped_of(" 1\n", ""), None);
        assert_eq!(scoped_of("", boot), None);
    }

    #[test]
    fn a_differing_scoped_read_falls_back_to_the_running_config() {
        set_scoped(true);
        let mut log = Vec::new();
        let mut ndm = crate::Script(|cmd| {
            log.push(cmd.to_owned());
            Ok(match cmd {
                "show running-config" => RC.to_owned(),
                _ => String::new(),
            })
        });
        assert!(!check_scoped(&mut ndm).unwrap());
        assert_eq!(read_proxy(&mut ndm).unwrap(), dns_proxy(RC));
        assert_eq!(log.last().map(String::as_str), Some("show running-config"));
    }

    #[test]
    fn hotspot_hosts_with_a_policy() {
        let rc = "known host laptop 02:00:00:00:00:01\nip hotspot\n    host 02:00:00:00:00:01 policy Policy1\n    host 02:00:00:00:00:09 permit\n!\ndns-proxy\n    filter engine public\n!\n";
        assert_eq!(hotspot(rc), [([2, 0, 0, 0, 0, 1], "Policy1".into())]);
        assert_eq!(parse_mac("02:00:00:00:00"), None);
    }
}
