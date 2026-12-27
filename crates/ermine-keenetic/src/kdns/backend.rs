//! An exit's DNS backends: a dns-filter host profile, or a NAT redirect to its listener.
use super::env::DnsProxy;
use super::plan::{Filter, Mac};
use crate::Runner;

/// Exit `n`'s profile and the hosts it holds, as ndm accepted them; only `apply` makes one.
///
/// ```compile_fail,E0451
/// let forged = ermine_keenetic::kdns::backend::Profile { n: 1, hosts: Vec::new() };
/// ```
pub struct Profile {
    n: u32,
    hosts: Vec<Mac>,
}
impl Profile {
    pub fn exit(&self) -> u32 {
        self.n
    }
    pub(crate) fn holds(&self, host: Mac) -> bool {
        self.hosts.contains(&host)
    }
}

pub fn profile_name(slot: u8, n: u32) -> String {
    if slot == 0 {
        format!("ermine{n}")
    } else {
        format!("ermine{slot}x{n}")
    }
}
pub fn profile_exit(slot: u8, name: &str) -> Option<u32> {
    let rest = name.strip_prefix("ermine")?;
    let n = if slot == 0 {
        rest
    } else {
        rest.strip_prefix(&format!("{slot}x"))?
    };
    n.parse()
        .ok()
        .filter(|n| (1..=crate::exits::MAX_N).contains(n) && profile_name(slot, *n) == name)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileWant {
    pub n: u32,
    pub port: u16,
    pub hosts: Vec<Mac>,
}

pub fn commands(slot: u8, want: &ProfileWant, have: &DnsProxy) -> Vec<String> {
    let name = profile_name(slot, want.n);
    let to = format!("{}:{}", ermine_dns::SERVICE_V4, want.port);
    let mut out = Vec::new();
    match have.profiles.iter().find(|(p, _)| *p == name) {
        Some((_, ups)) if ups.len() == 1 && ups[0] == to => {}
        found => {
            // A wrong upstream: make the profile again. ndm drops its assignments with it.
            if found.is_some() {
                out.push(format!("no dns-proxy filter profile {name}"));
            }
            out.push(format!("dns-proxy filter profile {name}"));
            out.push(format!(
                "dns-proxy filter profile {name} dns53 upstream {to}"
            ));
        }
    }
    let remade = !out.is_empty();
    let mine = Filter::Profile(name.clone());
    for h in &want.hosts {
        if have.hosts.iter().any(|(m, f)| {
            m == h && !matches!(f, Filter::Profile(p) if profile_exit(slot, p).is_some())
        }) {
            continue;
        }
        if remade || !have.hosts.iter().any(|(m, f)| m == h && *f == mine) {
            out.push(format!(
                "dns-proxy filter assign host profile {} {name}",
                super::env::mac(*h, false)
            ));
        }
    }
    if !remade {
        for (h, f) in &have.hosts {
            if *f == mine && !want.hosts.contains(h) {
                out.push(format!(
                    "no dns-proxy filter assign host profile {}",
                    super::env::mac(*h, false)
                ));
            }
        }
    }
    out
}

/// Applies `want` and records each accepted command in `snapshot`. None: ndm's config is not
/// `snapshot`, so plan again.
pub fn apply(
    r: &mut dyn Runner,
    slot: u8,
    want: &ProfileWant,
    snapshot: &mut DnsProxy,
) -> Result<Option<Profile>, String> {
    if !commands(slot, want, snapshot).is_empty() {
        // The admin's later edits win.
        let have = super::env::read_proxy(r)?;
        if have != *snapshot {
            *snapshot = have;
            return Ok(None);
        }
        for c in commands(slot, want, &have) {
            r.run(&c)?;
            written(snapshot, &c);
        }
    }
    let mine = Filter::Profile(profile_name(slot, want.n));
    Ok(Some(Profile {
        n: want.n,
        hosts: want
            .hosts
            .iter()
            .copied()
            .filter(|h| snapshot.hosts.iter().any(|(m, f)| m == h && *f == mine))
            .collect(),
    }))
}

// Removing a profile removes its assignments.
fn written(snapshot: &mut DnsProxy, command: &str) {
    let (no, rest) = command
        .strip_prefix("no ")
        .map_or((false, command), |rest| (true, rest));
    let Some(rest) = rest.strip_prefix("dns-proxy filter ") else {
        return;
    };
    let words: Vec<&str> = rest.split_whitespace().collect();
    match (no, words.as_slice()) {
        (true, ["profile", name]) => {
            snapshot.profiles.retain(|(p, _)| p != name);
            snapshot
                .hosts
                .retain(|(_, f)| *f != Filter::Profile((*name).to_owned()));
        }
        (false, ["profile", name]) => {
            if !snapshot.profiles.iter().any(|(p, _)| p == name) {
                snapshot.profiles.push(((*name).to_owned(), Vec::new()));
            }
        }
        (false, ["profile", name, "dns53", "upstream", to]) => {
            if let Some((_, ups)) = snapshot.profiles.iter_mut().find(|(p, _)| p == name) {
                *ups = vec![(*to).to_owned()];
            }
        }
        (_, ["assign", "host", "profile", mac, name @ ..]) => {
            let Some(host) = super::env::parse_mac(mac) else {
                return;
            };
            snapshot.hosts.retain(|(m, _)| *m != host);
            if let (false, [name]) = (no, name) {
                snapshot
                    .hosts
                    .push((host, Filter::Profile((*name).to_owned())));
            }
        }
        _ => {}
    }
}

/// The host assignments go with the profile. Reads `have` on first use.
pub fn remove(
    r: &mut dyn Runner,
    slot: u8,
    n: u32,
    have: &mut Option<DnsProxy>,
) -> Result<(), String> {
    let name = profile_name(slot, n);
    let have = match have {
        Some(have) => have,
        None => have.insert(super::env::read_proxy(r)?),
    };
    if !have.profiles.iter().any(|(n, _)| *n == name)
        && !have
            .hosts
            .iter()
            .any(|(_, f)| *f == Filter::Profile(name.clone()))
    {
        return Ok(());
    }
    let command = format!("no dns-proxy filter profile {name}");
    r.run(&command)?;
    written(have, &command);
    Ok(())
}

pub fn sweep(r: &mut dyn Runner, slot: u8) -> Result<(), String> {
    // `read_proxy` may read the whole running config, which is slow.
    let saved = r.run("show rc dns-proxy")?;
    if !saved.contains("ermine") {
        return Ok(());
    }
    let mut result = Ok(());
    let mut have = Some(super::env::read_proxy(r)?);
    for n in 1..=crate::exits::MAX_N {
        result = result.and(remove(r, slot, n, &mut have));
    }
    result
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NatTarget {
    Off,
    Policy(Vec<Mac>),
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExitNat {
    pub n: u32,
    pub port: u16,
    pub target: NatTarget,
}
impl ExitNat {
    pub fn served(profile: &Profile, port: u16, except: &[Mac]) -> Self {
        let mut all = except.to_vec();
        all.extend(profile.hosts.iter().filter(|m| !except.contains(m)));
        Self {
            n: profile.n,
            port,
            target: NatTarget::Policy(all),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::kdns::env::dns_proxy;
    use std::fmt::Write as _;

    const H1: Mac = [2, 0, 0, 0, 0, 1];
    const H2: Mac = [2, 0, 0, 0, 0, 2];

    #[test]
    fn foreign_host_assignments_keep_their_settings_and_use_nat() {
        for assignment in [
            "profile custom",
            "preset adguard-default",
            "profile ermine2x4",
        ] {
            let mut ndm = Ndm {
                rc: format!(
                    "dns-proxy\n    filter engine public\n    filter assign host {}",
                    assignment.replacen(' ', " 02:00:00:00:00:01 ", 1)
                ),
                ..Ndm::default()
            };
            let before = dns_proxy(&ndm.rc).hosts;
            let mut snapshot = dns_proxy(&ndm.rc);
            let want = ProfileWant {
                n: 4,
                port: 1104,
                hosts: vec![H1, H2],
            };
            let profile = apply(&mut ndm, 0, &want, &mut snapshot).unwrap().unwrap();
            assert!(!profile.holds(H1));
            assert!(profile.holds(H2));
            assert_eq!(
                ExitNat::served(&profile, 1104, &[]).target,
                NatTarget::Policy(vec![H2])
            );
            assert!(
                !ndm.log
                    .iter()
                    .any(|c| { !c.starts_with("show ") && c.contains("02:00:00:00:00:01") })
            );
            let fewer = ProfileWant {
                hosts: vec![],
                ..want
            };
            apply(&mut ndm, 0, &fewer, &mut snapshot).unwrap().unwrap();
            remove(&mut ndm, 0, 4, &mut None).unwrap();
            assert_eq!(dns_proxy(&ndm.rc).hosts, before);
        }
    }

    #[test]
    fn removal_needs_no_filter_component_and_verifies_owned_profiles() {
        let mut ndm = Ndm::default();
        remove(&mut ndm, 0, 4, &mut None).unwrap();
        assert_eq!(ndm.log, ["show running-config"]);
        ndm.rc =
            "dns-proxy\n    filter profile ermine4 dns53 address 100.100.100.100 port 1104\n    filter profile ermine5 dns53 address 100.100.100.100 port 1105".into();
        ndm.refuse = true;
        assert!(remove(&mut ndm, 0, 4, &mut None).is_err());
        ndm.refuse = false;
        ndm.log.clear();
        let mut have = None;
        for n in [4, 5, 4] {
            remove(&mut ndm, 0, n, &mut have).unwrap();
        }
        assert!(!ndm.rc.contains("ermine4") && !ndm.rc.contains("ermine5"));
        assert_eq!(
            ndm.log,
            [
                "show running-config",
                "no dns-proxy filter profile ermine4",
                "no dns-proxy filter profile ermine5"
            ]
        );
    }

    #[test]
    fn ui_edits_since_the_snapshot_are_not_overwritten() {
        let mut ndm = Ndm {
            rc: "dns-proxy\n    filter engine public\n    filter assign host preset 02:00:00:00:00:01 adguard-default".into(),
            ..Ndm::default()
        };
        let mut snapshot = DnsProxy::default();
        let want = ProfileWant {
            n: 4,
            port: 1104,
            hosts: vec![H1],
        };
        assert!(apply(&mut ndm, 0, &want, &mut snapshot).unwrap().is_none());
        assert_eq!(ndm.log, ["show running-config"]);
        assert!(
            snapshot
                .hosts
                .iter()
                .any(|(m, f)| *m == H1 && *f == Filter::Preset("adguard-default".into()))
        );
    }

    #[derive(Default)]
    pub(crate) struct Ndm {
        rc: String,
        log: Vec<String>,
        refuse: bool,
    }
    impl Runner for Ndm {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            self.log.push(cmd.to_owned());
            if cmd == "show running-config" {
                return Ok(self.rc.clone());
            }
            if self.refuse {
                return Err("Command::Base error[1]: refused".into());
            }
            let body = cmd.strip_prefix("dns-proxy ").map(str::to_owned);
            if let Some(rest) = cmd.strip_prefix("no dns-proxy filter profile ") {
                let keep: Vec<String> = self
                    .rc
                    .lines()
                    .filter(|l| {
                        !l.contains(&format!("filter profile {rest}"))
                            && !l.ends_with(&format!(" {rest}"))
                    })
                    .map(str::to_owned)
                    .collect();
                self.rc = keep.join("\n");
            } else if let Some(mac) = cmd.strip_prefix("no dns-proxy filter assign host profile ") {
                let keep: Vec<String> = self
                    .rc
                    .lines()
                    .filter(|l| !l.contains(&format!("assign host profile {mac} ")))
                    .map(str::to_owned)
                    .collect();
                self.rc = keep.join("\n");
            } else if let Some(body) = body {
                if self.rc.is_empty() {
                    self.rc.push_str("dns-proxy");
                }
                let _ = write!(self.rc, "\n    {body}");
            }
            Ok(String::new())
        }
    }

    #[test]
    fn profiles_converge_and_verify_exactly() {
        let mut ndm = Ndm::default();
        let want = ProfileWant {
            n: 4,
            port: 1104,
            hosts: vec![H1, H2],
        };
        let mut snapshot = DnsProxy::default();
        let profile = apply(&mut ndm, 0, &want, &mut snapshot).unwrap().unwrap();
        assert_eq!(profile.exit(), 4);
        assert_eq!(snapshot, dns_proxy(&ndm.rc));
        assert_eq!(ndm.log.iter().filter(|c| c.starts_with("show ")).count(), 1);
        let h3 = [2, 0, 0, 0, 0, 3];
        assert_eq!(
            ExitNat::served(&profile, 1104, &[h3]).target,
            NatTarget::Policy(vec![h3, H1, H2])
        );
        assert_eq!(
            ndm.log
                .iter()
                .filter(|c| *c != "show running-config")
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [
                "dns-proxy filter profile ermine4",
                "dns-proxy filter profile ermine4 dns53 upstream 100.100.100.100:1104",
                "dns-proxy filter assign host profile 02:00:00:00:00:01 ermine4",
                "dns-proxy filter assign host profile 02:00:00:00:00:02 ermine4",
            ]
        );
        let fewer = ProfileWant {
            hosts: vec![H1],
            ..want.clone()
        };
        assert_eq!(
            commands(0, &fewer, &dns_proxy(&ndm.rc)),
            ["no dns-proxy filter assign host profile 02:00:00:00:00:02"]
        );
        let moved = ProfileWant {
            port: 1105,
            ..fewer
        };
        assert_eq!(
            commands(0, &moved, &dns_proxy(&ndm.rc))[0],
            "no dns-proxy filter profile ermine4"
        );
        assert!(
            apply(
                &mut Ndm {
                    refuse: true,
                    ..Ndm::default()
                },
                0,
                &want,
                &mut DnsProxy::default(),
            )
            .is_err()
        );
        assert_eq!(profile_exit(0, "ermine12"), Some(12));
        for other in ["ermine", "ermine01", "ermine+1", "ermine1x01"] {
            assert_eq!(profile_exit(0, other), None, "{other}");
        }
        assert_eq!(profile_exit(2, "ermine2x7"), Some(7));
        assert_eq!(profile_name(2, 7), "ermine2x7");
    }
}
