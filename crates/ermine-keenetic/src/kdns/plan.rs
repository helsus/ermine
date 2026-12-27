//! Per served exit: where "." goes from its listener, and which backend sends the exit's hosts
//! there.
use super::backend::NatTarget;
use ermine_dns::config::{ExitRoot, Upstream};
use std::net::SocketAddr;

/// The router's limit of DNS filter profiles, from the CLI reference.
pub const PROFILE_LIMIT: usize = 8;
pub type Mac = [u8; 6];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Engine {
    Off,
    Public,
    Foreign(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Capability {
    #[default]
    Absent,
    Present(Engine),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Filter {
    Preset(String),
    Profile(String),
}
impl Filter {
    fn name(&self) -> &str {
        match self {
            Self::Preset(p) | Self::Profile(p) => p,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Env {
    pub capability: Capability,
    pub user_profiles: usize,
    pub hosts: Vec<(Mac, Filter)>,
    pub segments: Vec<(String, Filter)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub globals: Vec<Upstream>,
    pub flagged: Vec<Upstream>,
    pub fallback: Vec<Upstream>,
}

#[derive(Clone, Debug)]
pub struct ExitFact {
    pub n: u32,
    pub mark: u32,
    pub label: String,
    pub hosts: Vec<Mac>,
    pub peer: Option<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitPath {
    Flagged(Vec<Upstream>),
    Peer(SocketAddr),
    Globals(Vec<Upstream>),
    Fallback(Vec<Upstream>),
    None,
}
impl ExitPath {
    pub fn root(&self) -> ExitRoot {
        match self {
            Self::Flagged(l) | Self::Globals(l) | Self::Fallback(l) => ExitRoot::List(l.clone()),
            Self::Peer(to) => ExitRoot::Peer(*to),
            Self::None => ExitRoot::None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Self::Flagged(_) => "flagged",
            Self::Peer(_) => "peer-doh",
            Self::Globals(_) => "globals",
            Self::Fallback(_) => "fallback",
            Self::None => "none",
        }
    }
    pub(crate) fn describe(&self, label: &str) -> String {
        match self {
            Self::Flagged(_) => format!("tailnet resolvers for exit nodes via {label}"),
            Self::Globals(_) => format!("tailnet resolvers via {label}"),
            Self::Peer(_) => format!("PeerAPI DoH of {label}"),
            Self::Fallback(_) => format!("tailnet fallback resolvers via {label}"),
            Self::None => "no usable DNS path; public names fail for hosts on this exit".to_owned(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// A profile for the first list of hosts and a redirect for the rest, except the second list,
    /// whose hosts have their own filters.
    Filter(Vec<Mac>, Vec<Mac>),
    Nat(NatTarget),
}
impl Choice {
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Filter(..) => "filter-profile",
            Self::Nat(_) => "nat-redirect",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitPlan {
    pub n: u32,
    pub port: u16,
    pub mark: u32,
    pub path: ExitPath,
    pub backend: Choice,
    pub reason: String,
}

/// 1100 + 100 x slot + n, clear of every fallback port.
pub fn port(slot: u8, n: u32) -> u16 {
    u16::try_from(1100 + 100 * u32::from(slot) + n.min(99)).unwrap_or(1199)
}

// Its own filter, else any segment's: ndm does not say which segment a host is in.
fn filter_of(env: &Env, host: Mac) -> Option<&Filter> {
    let own = env.hosts.iter().find(|(m, _)| *m == host).map(|(_, f)| f);
    own.or_else(|| env.segments.first().map(|(_, f)| f))
}

fn path(facts: &Facts, exit: &ExitFact) -> ExitPath {
    if let Some(peer) = exit.peer {
        if facts.flagged.is_empty() {
            ExitPath::Peer(peer)
        } else {
            ExitPath::Flagged(facts.flagged.clone())
        }
    } else if !facts.globals.is_empty() {
        ExitPath::Globals(facts.globals.clone())
    } else if !facts.fallback.is_empty() {
        ExitPath::Fallback(facts.fallback.clone())
    } else {
        ExitPath::None
    }
}

// Hosts in one redirect rule: iptables-restore takes 255 words a line, five per host.
const EXCEPT_MAX: usize = 40;

pub fn decide_exits(
    facts: &Facts,
    env: &Env,
    slot: u8,
    list: &[ExitFact],
) -> (Vec<ExitPlan>, Vec<String>) {
    let mut lines = Vec::new();
    let mut budget = PROFILE_LIMIT.saturating_sub(env.user_profiles);
    let mut out = Vec::new();
    for exit in list {
        let mut assign = Vec::new();
        let mut skipped = Vec::new();
        for &m in &exit.hosts {
            let Some(filter) = filter_of(env, m) else {
                assign.push(m);
                continue;
            };
            skipped.push(m);
            lines.push(format!(
                "DNS for {} bypasses exit {}: content filter {} keeps it on the WAN",
                super::env::mac(m, false),
                exit.label,
                filter.name()
            ));
        }
        // The other hosts keep the redirect.
        assign.truncate(EXCEPT_MAX.saturating_sub(skipped.len()));
        let crowded = skipped.len() > EXCEPT_MAX;
        if crowded {
            lines.push(format!(
                "DNS of exit {} stays on the WAN: more than {EXCEPT_MAX} of its hosts have a content \
                 filter",
                exit.label
            ));
        }
        let (profile, reason) = match &env.capability {
            Capability::Absent => (false, "dns-filter not installed".to_owned()),
            Capability::Present(Engine::Off) => (
                false,
                "dns-filter engine off; ermine does not switch it on".to_owned(),
            ),
            Capability::Present(Engine::Foreign(e)) => {
                (false, format!("filter engine {e} belongs to the user"))
            }
            Capability::Present(Engine::Public) if assign.is_empty() => {
                (false, "no registered host for a filter profile".to_owned())
            }
            Capability::Present(Engine::Public) if budget > 0 => {
                budget -= 1;
                (true, "dns-filter engine public".to_owned())
            }
            Capability::Present(Engine::Public) => {
                (false, format!("{PROFILE_LIMIT} filter profiles in use"))
            }
        };
        let backend = if profile {
            Choice::Filter(assign, skipped)
        } else if env.segments.is_empty() && !crowded {
            Choice::Nat(NatTarget::Policy(skipped))
        } else {
            // A segment's filter covers unregistered hosts too.
            Choice::Nat(NatTarget::Off)
        };
        let path = path(facts, exit);
        let port = port(slot, exit.n);
        lines.push(format!(
            "exit {}: {} (listener :{port}), backend={} ({reason})",
            exit.label,
            path.describe(&exit.label),
            backend.tag()
        ));
        out.push(ExitPlan {
            n: exit.n,
            port,
            mark: exit.mark,
            path,
            backend,
            reason,
        });
    }
    (out, lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Mac = [2, 0, 0, 0, 0, 1];
    const OTHER: Mac = [2, 0, 0, 0, 0, 2];
    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn exit(peer: bool) -> ExitFact {
        ExitFact {
            n: 4,
            mark: 0x0fff_faaa,
            label: "exit-a".into(),
            hosts: vec![HOST],
            peer: peer.then(|| sa("100.64.0.7:41641")),
        }
    }
    fn decide(env: &Env, list: &[ExitFact]) -> (Vec<ExitPlan>, Vec<String>) {
        decide_exits(&Facts::default(), env, 0, list)
    }
    fn capabilities() -> [Capability; 2] {
        [Capability::Absent, Capability::Present(Engine::Public)]
    }

    #[test]
    fn every_circumstance_with_both_capabilities() {
        let pol = || Choice::Nat(NatTarget::Policy(Vec::new()));
        let none = || Choice::Nat(NatTarget::Policy(vec![HOST]));
        let mine = || Choice::Filter(vec![HOST], Vec::new());
        let preset = || vec![(HOST, Filter::Preset("adguard-default".into()))];
        for (id, hosts, user_profiles, want, line) in [
            ("no filter", vec![], 0, [pol(), mine()], "backend="),
            (
                "filter wins",
                preset(),
                0,
                [none(), none()],
                "02:00:00:00:00:01 bypasses exit exit-a",
            ),
            ("profiles full", vec![], PROFILE_LIMIT, [pol(), pol()], ""),
        ] {
            for (capability, want) in capabilities().into_iter().zip(want) {
                let env = Env {
                    capability,
                    user_profiles,
                    hosts: hosts.clone(),
                    ..Env::default()
                };
                let (plans, lines) = decide(&env, &[exit(true)]);
                assert_eq!(plans[0].backend, want, "{id}");
                assert!(lines.iter().any(|l| l.contains(line)), "{id}: {lines:?}");
            }
        }
        for (engine, why) in [
            (Engine::Off, "engine off"),
            (Engine::Foreign("nextdns".into()), "nextdns"),
        ] {
            let env = Env {
                capability: Capability::Present(engine),
                ..Env::default()
            };
            let (plans, _) = decide(&env, &[exit(true)]);
            assert_eq!(plans[0].backend, pol());
            assert!(plans[0].reason.contains(why));
        }
    }

    #[test]
    fn filtered_hosts_do_not_spend_the_profile_budget() {
        let env = Env {
            capability: Capability::Present(Engine::Public),
            user_profiles: PROFILE_LIMIT - 1,
            hosts: vec![(HOST, Filter::Profile("custom".into()))],
            ..Env::default()
        };
        let second = ExitFact {
            n: 5,
            hosts: vec![HOST, OTHER],
            ..exit(true)
        };
        let (plans, _) = decide(&env, &[exit(true), second]);
        assert_eq!(plans[0].backend, Choice::Nat(NatTarget::Policy(vec![HOST])));
        assert_eq!(plans[1].backend, Choice::Filter(vec![OTHER], vec![HOST]));
    }

    #[test]
    fn a_long_list_of_exceptions_fits_one_rule() {
        let hosts: Vec<Mac> = (0..60).map(|n| [2, 0, 0, 0, 1, n]).collect();
        let exit = || ExitFact {
            hosts: hosts.clone(),
            ..exit(true)
        };
        let mut env = Env {
            capability: Capability::Present(Engine::Public),
            hosts: vec![(hosts[59], Filter::Profile("custom".into()))],
            ..Env::default()
        };
        let Choice::Filter(assign, skipped) = decide(&env, &[exit()]).0[0].backend.clone() else {
            panic!("no profile");
        };
        assert_eq!((assign.len(), skipped), (EXCEPT_MAX - 1, vec![hosts[59]]));
        env.hosts = (hosts.iter())
            .map(|&m| (m, Filter::Profile("custom".into())))
            .collect();
        let (plans, lines) = decide(&env, &[exit()]);
        assert_eq!(plans[0].backend, Choice::Nat(NatTarget::Off));
        assert!(
            lines.iter().any(|l| l.contains("stays on the WAN")),
            "{lines:?}"
        );
    }

    #[test]
    fn a_segment_filter_keeps_every_host_off_the_exit() {
        for capability in capabilities() {
            for filter in [
                Filter::Preset("nextdns-router".into()),
                Filter::Profile("Kids".into()),
            ] {
                let env = Env {
                    capability: capability.clone(),
                    segments: vec![("Home".into(), filter)],
                    ..Env::default()
                };
                for hosts in [vec![], vec![HOST]] {
                    let registered = ExitFact {
                        hosts,
                        ..exit(true)
                    };
                    let (plans, _) = decide(&env, &[registered]);
                    assert_eq!(plans[0].backend, Choice::Nat(NatTarget::Off));
                }
            }
        }
    }

    #[test]
    fn exit_paths_follow_the_tailscaled_ladder() {
        let f = Facts::default();
        assert_eq!(path(&f, &exit(false)), ExitPath::None);
        assert_eq!(path(&f, &exit(false)).root(), ExitRoot::None);
        let doh = ExitPath::Peer(sa("100.64.0.7:41641"));
        assert_eq!(path(&f, &exit(true)), doh);
        let fallback = vec![Upstream::Udp(sa("9.9.9.10:53"))];
        let f = Facts {
            fallback: fallback.clone(),
            ..f
        };
        assert_eq!(path(&f, &exit(false)), ExitPath::Fallback(fallback));
        let globals = vec![Upstream::Udp(sa("9.9.9.9:53"))];
        let g = Facts {
            globals: globals.clone(),
            ..f
        };
        assert_eq!(path(&g, &exit(true)), doh);
        assert_eq!(path(&g, &exit(false)), ExitPath::Globals(globals));
        let flagged = vec![Upstream::Udp(sa("1.0.0.1:53"))];
        let g = Facts {
            flagged: flagged.clone(),
            ..g
        };
        assert_eq!(path(&g, &exit(true)), ExitPath::Flagged(flagged));
        assert_eq!((port(0, 4), port(1, 4)), (1104, 1204));
    }
}
