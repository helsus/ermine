//! ndnproxy's conf files, on tmpfs: reading one costs ndm nothing.
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const POLICY_DIR: &str = "/tmp";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub address: String,
    pub domain: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Conf {
    pub servers: Vec<Server>,
    pub excludes: Vec<String>,
    /// `no rebind-protect`: no answer is dropped, so ndm writes no exclusions.
    pub rebind_off: bool,
    /// `opkg dns-override`: no listener, another server answers the LAN.
    pub rpc_only: bool,
}

fn assigned<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key)?.trim_start().strip_prefix('=')
}

impl Conf {
    pub fn parse(text: &str) -> Self {
        let mut out = Self::default();
        for line in text.lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix("norebind_exclude ") {
                out.excludes.push(rest.trim().to_ascii_lowercase());
                continue;
            }
            if let Some(rest) = assigned(line, "norebind_ctl") {
                out.rebind_off = rest.trim() == "off";
                continue;
            }
            if let Some(rest) = assigned(line, "rpc_only") {
                out.rpc_only = rest.trim() == "on";
                continue;
            }
            let Some(value) = assigned(line, "dns_server") else {
                continue;
            };
            let value = value.split_once('#').map_or(value, |(v, _)| v);
            let mut words = value.split_whitespace();
            let (Some(address), Some(domain)) = (words.next(), words.next()) else {
                continue;
            };
            let domain = match domain.trim_end_matches('.') {
                "" => ".".to_owned(),
                d => d.to_ascii_lowercase(),
            };
            out.servers.push(Server {
                address: address.to_owned(),
                domain,
            });
        }
        out
    }

    pub fn serves(&self, endpoint: &str, domain: &str) -> bool {
        self.servers
            .iter()
            .any(|s| s.address == endpoint && s.domain == domain)
    }

    pub fn missing<'a>(&self, endpoint: &str, domains: &'a [String]) -> Vec<&'a str> {
        domains
            .iter()
            .filter(|d| !self.serves(endpoint, d))
            .map(String::as_str)
            .collect()
    }

    /// Forward domains without both rebind exclusions; reverse zones carry no A answers.
    pub fn rebind_gaps<'a>(&self, domains: &'a [String]) -> Vec<&'a str> {
        domains
            .iter()
            .filter(|_| !self.rebind_off)
            .filter(|d| d.as_str() != "." && d.rsplit('.').next() != Some("arpa"))
            .filter(|d| {
                !self.excludes.iter().any(|e| e == *d)
                    || !self
                        .excludes
                        .iter()
                        .any(|e| e.strip_prefix("*.") == Some(d))
            })
            .map(String::as_str)
            .collect()
    }

    pub fn foreign(&self, ours: impl Fn(&str) -> bool) -> usize {
        self.servers.iter().filter(|s| !ours(&s.address)).count()
    }
}

pub fn policy_path(dir: &Path, policy: &str) -> PathBuf {
    dir.join(format!("ndnproxy_{policy}.conf"))
}

/// The policies' conf files with their write times. A file outlives its policy until reboot.
pub fn policy_confs(dir: &Path) -> Vec<(String, SystemTime)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<_> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name();
            let name = name
                .to_str()?
                .strip_prefix("ndnproxy_")?
                .strip_suffix(".conf")?;
            let at = e.metadata().ok()?.modified().ok()?;
            Some((name.to_owned(), at))
        })
        .collect();
    out.sort();
    out
}

pub fn policies(rc: &str) -> Vec<(String, Vec<String>)> {
    let text = crate::clean(rc);
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let (mut named, mut current, mut enabled) = (false, None, true);
    for line in text.lines().map(str::trim) {
        if let Some(head) = line.strip_prefix("config, name = ") {
            named = head.starts_with("policy");
            if named {
                current = None;
            }
            enabled = true;
        } else if let Some((key, value)) = line.split_once(':') {
            let value = value.trim();
            match key {
                "name" if named && !value.is_empty() => {
                    named = false;
                    current = Some(out.iter().position(|p| p.0 == value).unwrap_or_else(|| {
                        out.push((value.to_owned(), Vec::new()));
                        out.len() - 1
                    }));
                }
                "no" if value == "yes" => enabled = false,
                "enabled" if value != "yes" => enabled = false,
                "interface" if enabled => {
                    if let Some(i) = current {
                        out[i].1.push(value.to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    const OURS: &str = "100.100.100.100:1053";

    #[test]
    fn scoped_lines_and_their_rebind_exclusions() {
        let c = Conf::parse(include_str!("../../fixtures/ndnproxymain-scoped.conf"));
        let want = d(&["example.ts.net", "."]);
        assert_eq!(c.missing(OURS, &want), ["."]);
        assert_eq!(c.rebind_gaps(&want), [] as [&str; 0]);
        assert_eq!(c.foreign(|a| a == OURS), 2);
        let other = d(&["corp.example", "64.100.in-addr.arpa"]);
        assert_eq!(c.rebind_gaps(&other), ["corp.example"]);
        assert!(!c.rebind_off);
    }

    #[test]
    fn rebind_protection_off_needs_no_exclusions() {
        let off = Conf::parse(
            "dns_server = 100.100.100.100:1053 example.ts.net\n\
             norebind_ctl = off\n",
        );
        assert!(off.rebind_off);
        assert_eq!(off.rebind_gaps(&d(&["example.ts.net"])), [] as [&str; 0]);
        let on = Conf::parse(
            "dns_server = 100.100.100.100:1053 example.ts.net\n\
             norebind_ctl = on\n",
        );
        assert_eq!(on.rebind_gaps(&d(&["example.ts.net"])), ["example.ts.net"]);
    }

    #[test]
    fn comments_and_static_records_are_no_servers() {
        let c = Conf::parse(include_str!("../../fixtures/ndnproxymain-doh-name.conf"));
        assert!(c.serves(OURS, "dns.quad9.net"));
        assert_eq!(c.rebind_gaps(&d(&["dns.quad9.net"])), [] as [&str; 0]);
        let c = Conf::parse(include_str!("../../fixtures/ndnproxymain-static-a.conf"));
        assert_eq!(c.servers.len(), 2);
    }

    #[test]
    fn a_policy_instance_carries_the_scoped_lines() {
        let c = Conf::parse(include_str!("../../fixtures/ndnproxy-policy.conf"));
        assert_eq!(c.missing(OURS, &d(&["example.ts.net"])), [] as [&str; 0]);
        assert_eq!(c.servers[1].domain, ".");
        let dir = ermine_core::testing::TempDir::new("conf").unwrap();
        std::fs::write(policy_path(&dir, "p0pol"), "").unwrap();
        std::fs::write(dir.join("ndnproxymain.conf"), "").unwrap();
        std::fs::write(dir.join("ndnproxy_p1.stat"), "").unwrap();
        let names: Vec<_> = policy_confs(&dir).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["p0pol"]);
    }

    #[test]
    fn policies_come_from_the_rc_tree_with_their_enabled_permits() {
        let rc = include_str!("../../fixtures/show-rc-ip-policy.txt");
        assert_eq!(policies(rc), [("p0pol".to_owned(), d(&["ISP"]))]);
        let rc = "config, name = policy:\n name: A\nconfig, name = permit:\n interface: ISP\n\
            config, name = policy:\n name: B\nconfig, name = permit:\n no: yes\n enabled: no\n \
            interface: OpkgTun0\nconfig, name = permit:\n enabled: yes\n interface: OpkgTun0\n";
        assert_eq!(
            policies(rc),
            [
                ("A".to_owned(), d(&["ISP"])),
                ("B".to_owned(), d(&["OpkgTun0"]))
            ]
        );
    }
}
