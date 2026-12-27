//! `tailcfg.DNSConfig` as control sends it.
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ermine_core::json::{Capped, null_empty, null_empty_map};
use serde::Deserialize;

use super::msg::Name;

pub const MAX_RESOLVERS: usize = 16;
pub const MAX_ROUTES: usize = 512;
pub const MAX_EXTRA: usize = 1024;
pub const MAX_DOMAINS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Upstream {
    Udp(SocketAddr),
    Https(Arc<Https>),
    Unsupported,
}

fn authority(a: &str, default: u16) -> Option<(&str, u16)> {
    let (host, port) = if let Some(v6) = a.strip_prefix('[') {
        let (ip, tail) = v6.split_once(']')?;
        ip.parse::<std::net::Ipv6Addr>().ok()?;
        (ip, tail)
    } else {
        a.find(':').map_or((a, ""), |i| a.split_at(i))
    };
    let port = match port {
        "" => default,
        p => p.strip_prefix(':')?.parse().ok().filter(|p| *p != 0)?,
    };
    let name_ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    (host.parse::<IpAddr>().is_ok() || name_ok).then_some((host, port))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Https,
    /// `DoH` without TLS: a peer's `PeerAPI`, inside the tunnel.
    Http,
    /// DNS over TLS, RFC 7858. The path is unused.
    Tls,
}

/// A `DoH` or `DoT` upstream.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Https {
    /// Lowercase name or IP literal (no brackets): the TLS server name.
    pub host: Box<str>,
    pub port: u16,
    pub path: Box<str>,
    /// Addresses to dial instead of looking the host up.
    pub bootstrap: Vec<IpAddr>,
    pub mark: u32,
    pub transport: Transport,
}

const URL_MAX: usize = 512;

impl Https {
    pub fn parse(url: &str, bootstrap: Vec<IpAddr>) -> Option<Self> {
        if url.len() > URL_MAX {
            return None;
        }
        let (transport, authority, path, default) = if let Some(rest) = url.strip_prefix("tls://") {
            let authority = rest.strip_suffix('/').unwrap_or(rest);
            (Transport::Tls, authority, "/".to_owned(), 853)
        } else {
            let (transport, rest, default) = match url.strip_prefix("http://") {
                Some(rest) => (Transport::Http, rest, 80),
                None => (Transport::Https, url.strip_prefix("https://")?, 443),
            };
            if !rest.bytes().all(|b| b.is_ascii_graphic()) || rest.contains('#') {
                return None;
            }
            let (authority, path) = rest
                .find(['/', '?'])
                .map_or((rest, "/"), |i| rest.split_at(i));
            if authority.contains('@') {
                return None;
            }
            let path = if path.starts_with('?') {
                format!("/{path}")
            } else {
                path.to_owned()
            };
            (transport, authority, path, default)
        };
        let (host, port) = self::authority(authority, default)?;
        // Outside the tunnel anyone on the path could read it.
        if transport == Transport::Http && !host.parse().is_ok_and(super::zone::in_tailnet) {
            return None;
        }
        Some(Self {
            host: host.to_ascii_lowercase().into(),
            port,
            path: path.into(),
            bootstrap,
            mark: 0,
            transport,
        })
    }

    /// The DNS proxy that a peer offers its exit users.
    pub(crate) fn proxy(at: SocketAddr) -> Self {
        Self {
            host: at.ip().to_string().into(),
            port: at.port(),
            path: "/dns-query".into(),
            bootstrap: vec![at.ip()],
            mark: 0,
            transport: Transport::Http,
        }
    }

    pub fn url(&self) -> String {
        let (scheme, port, path) = match self.transport {
            Transport::Tls => ("tls", 853, ""),
            Transport::Https => ("https", 443, &*self.path),
            Transport::Http => ("http", 80, &*self.path),
        };
        format!("{scheme}://{}{path}", self.authority(port))
    }

    pub(crate) fn authority(&self, default: u16) -> String {
        let (open, close) = if self.host.contains(':') {
            ("[", "]")
        } else {
            ("", "")
        };
        let host = format!("{open}{}{close}", self.host);
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Route {
    pub suffix: Name,
    pub upstreams: Vec<Upstream>,
    pub exit: Vec<Upstream>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Extra {
    pub name: Name,
    pub ip: IpAddr,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct DnsConfig {
    pub resolvers: Vec<Upstream>,
    pub exit_resolvers: Vec<Upstream>,
    pub fallback: Vec<Upstream>,
    pub routes: Vec<Route>,
    pub domains: Vec<Name>,
    pub proxied: bool,
    pub extra: Vec<Extra>,
    /// Names an exit node does not resolve for its clients; true: also every name below.
    pub exit_filtered: Vec<(Name, bool)>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
pub struct WireDns {
    #[serde(deserialize_with = "null_empty")]
    resolvers: Vec<WireResolver>,
    #[serde(deserialize_with = "null_empty")]
    fallback_resolvers: Vec<WireResolver>,
    // Go encodes a nil resolver list as `null`: the suffix stays ours, with no upstream.
    #[serde(deserialize_with = "null_empty_map")]
    routes: std::collections::BTreeMap<String, Option<Capped<WireResolver>>>,
    #[serde(deserialize_with = "null_empty")]
    domains: Vec<String>,
    proxied: bool,
    #[serde(deserialize_with = "null_empty")]
    extra_records: Vec<WireRecord>,
    #[serde(deserialize_with = "null_empty")]
    exit_node_filtered_set: Vec<String>,
}

/// How "." leaves a per-exit listener (tailscaled `dnsConfigForNetmap`, exit branch).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExitRoot {
    List(Vec<Upstream>),
    Peer(SocketAddr),
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitScope {
    pub port: u16,
    pub mark: u32,
    pub proxy_dns: bool,
    pub root: ExitRoot,
    /// Prefixes of ndm's trusted LAN segments.
    pub lan: Vec<ipnet::IpNet>,
}

type Scopes = (u32, Arc<[ExitScope]>);
#[derive(Default)]
struct ScopeState {
    exits: Vec<ExitScope>,
    published: Option<Scopes>,
    applied: u32,
    running: bool,
}
impl ScopeState {
    fn compose(&mut self) -> u32 {
        let generation = self.published.as_ref().map_or(0, |h| h.0);
        if self.published.as_ref().is_none_or(|h| *h.1 != *self.exits) {
            self.published = Some((generation.wrapping_add(1), self.exits.clone().into()));
        }
        self.published.as_ref().map_or(0, |h| h.0)
    }

    fn publish(&mut self, scopes: Vec<ExitScope>) -> u32 {
        self.exits = scopes;
        self.compose()
    }

    fn retire(&mut self, wanted: &[ExitScope]) -> u32 {
        self.exits.retain(|old| {
            wanted
                .iter()
                .any(|s| s.port == old.port && s.mark == old.mark)
        });
        self.compose()
    }
}
static EXIT_SCOPES: std::sync::LazyLock<std::sync::Mutex<ScopeState>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(ScopeState::default()));
static EXIT_APPLIED: std::sync::Condvar = std::sync::Condvar::new();

pub fn set_exit_scopes(scopes: Vec<ExitScope>) {
    crate::lock(&EXIT_SCOPES).publish(scopes);
    crate::service::wake();
}

/// Retires changed marks and waits until their DNS sockets have closed.
pub fn quiesce_exit_scopes(wanted: &[ExitScope]) -> std::io::Result<()> {
    quiesce(
        &EXIT_SCOPES,
        &EXIT_APPLIED,
        wanted,
        std::time::Duration::from_secs(3),
    )
}

fn quiesce(
    scopes: &std::sync::Mutex<ScopeState>,
    applied: &std::sync::Condvar,
    wanted: &[ExitScope],
    timeout: std::time::Duration,
) -> std::io::Result<()> {
    let mut held = crate::lock(scopes);
    let generation = held.retire(wanted);
    crate::service::wake();
    let (held, _) = applied
        .wait_timeout_while(held, timeout, |h| h.running && h.applied != generation)
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if held.running && held.applied != generation {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "exit DNS did not quiesce",
        ));
    }
    Ok(())
}

pub(crate) fn exit_scopes_running(running: bool) {
    crate::lock(&EXIT_SCOPES).running = running;
    EXIT_APPLIED.notify_all();
}

pub(crate) fn acknowledge_exit_scopes(generation: u32) {
    crate::lock(&EXIT_SCOPES).applied = generation;
    EXIT_APPLIED.notify_all();
}

pub fn exit_scopes() -> Scopes {
    crate::lock(&EXIT_SCOPES)
        .published
        .clone()
        .unwrap_or_else(|| (0, Arc::from(Vec::new())))
}

static EXIT_BOUND: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());

pub fn exit_bound() -> Vec<u16> {
    crate::lock(&EXIT_BOUND).clone()
}
pub(crate) fn set_exit_bound(ports: Vec<u16>) {
    let mut bound = crate::lock(&EXIT_BOUND);
    let changed = *bound != ports;
    *bound = ports;
    drop(bound);
    if changed && let Some(notify) = ON_BOUND.get() {
        notify();
    }
}

static ON_BOUND: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();
pub fn on_exit_bound(notify: fn()) {
    let _ = ON_BOUND.set(notify);
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WireResolver {
    addr: String,
    #[serde(deserialize_with = "null_empty")]
    bootstrap_resolution: Vec<IpAddr>,
    use_with_exit_node: bool,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WireRecord {
    name: String,
    #[serde(rename = "Type")]
    ty: String,
    value: String,
}

fn upstream(r: &WireResolver) -> Option<Upstream> {
    let addr = r.addr.as_str();
    if addr.is_empty() {
        return None;
    }
    if ["tls://", "https://", "http://"]
        .iter()
        .any(|s| addr.starts_with(s))
    {
        let boot = r.bootstrap_resolution.iter().take(8).copied().collect();
        return Some(
            Https::parse(addr, boot)
                .map_or(Upstream::Unsupported, |h| Upstream::Https(Arc::new(h))),
        );
    }
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Some(Upstream::Udp(sa));
    }
    Some(addr.parse::<IpAddr>().map_or(Upstream::Unsupported, |ip| {
        Upstream::Udp(SocketAddr::new(ip, 53))
    }))
}

fn upstreams(list: &[WireResolver], exit: bool) -> Vec<Upstream> {
    list.iter()
        .take(MAX_RESOLVERS)
        .filter(|r| !exit || r.use_with_exit_node)
        .filter_map(upstream)
        .collect()
}

impl DnsConfig {
    /// Whether we are the resolver: for `MagicDNS` names (`Proxied`), or for any resolver or route.
    pub fn serving(&self) -> bool {
        self.proxied
            || !self.resolvers.is_empty()
            || !self.fallback.is_empty()
            || !self.routes.is_empty()
    }
}

impl WireDns {
    pub fn convert(&self) -> DnsConfig {
        if self.routes.len() > MAX_ROUTES {
            tracing::warn!(
                "dns: {} split DNS domains; only the first {MAX_ROUTES} are used",
                self.routes.len()
            );
        }
        DnsConfig {
            resolvers: upstreams(&self.resolvers, false),
            exit_resolvers: upstreams(&self.resolvers, true),
            fallback: upstreams(&self.fallback_resolvers, false),
            routes: self
                .routes
                .iter()
                .take(MAX_ROUTES)
                .filter_map(|(k, v)| {
                    let list = v.as_ref().map_or(&[][..], |v| &v.items);
                    Some(Route {
                        suffix: Name::parse(k)?,
                        upstreams: upstreams(list, false),
                        exit: upstreams(list, true),
                    })
                })
                .collect(),
            domains: self
                .domains
                .iter()
                .take(MAX_DOMAINS)
                .filter_map(|d| Name::parse(d))
                .collect(),
            proxied: self.proxied,
            // Only address records; TXT and the like are not served.
            extra: self
                .extra_records
                .iter()
                .take(MAX_EXTRA)
                .filter(|r| matches!(r.ty.as_str(), "" | "A" | "AAAA"))
                .filter_map(|r| {
                    Some(Extra {
                        name: Name::parse(&r.name)?,
                        ip: r.value.parse().ok()?,
                    })
                })
                .collect(),
            exit_filtered: self
                .exit_node_filtered_set
                .iter()
                .take(MAX_DOMAINS)
                .filter_map(|s| Some((Name::parse(s.trim_start_matches('.'))?, s.starts_with('.'))))
                .filter(|(name, _)| name.label_count() > 0)
                .collect(),
        }
    }
}

static EXIT_ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn enable_exit_dns() {
    EXIT_ENABLED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(crate) fn exit_dns_enabled() -> bool {
    EXIT_ENABLED.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiescence_requires_an_acknowledgement_or_a_stopped_worker() {
        use std::sync::{Condvar, Mutex};
        use std::time::Duration;
        let mut state = ScopeState::default();
        state.applied = state.publish(vec![ExitScope {
            port: 1101,
            mark: 123,
            proxy_dns: false,
            root: ExitRoot::None,
            lan: Vec::new(),
        }]);
        state.running = true;
        let scopes = Mutex::new(state);
        let applied = Condvar::new();
        assert_eq!(
            quiesce(&scopes, &applied, &[], Duration::ZERO)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
        let (started, start) = std::sync::mpsc::channel();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::scope(|threads| {
            threads.spawn(|| {
                started.send(()).unwrap();
                done.send(quiesce(&scopes, &applied, &[], Duration::from_secs(3)))
                    .unwrap();
            });
            start.recv().unwrap();
            assert!(finished.try_recv().is_err());
            {
                let mut held = crate::lock(&scopes);
                held.applied = held.published.as_ref().unwrap().0;
            }
            applied.notify_all();
            assert!(finished.recv().unwrap().is_ok());
        });
        {
            let mut held = crate::lock(&scopes);
            held.applied = 0;
            held.running = false;
        }
        assert!(quiesce(&scopes, &applied, &[], Duration::ZERO).is_ok());
    }

    #[test]
    fn retirement_never_activates_changed_or_new_marks() {
        let scope = |port, mark| ExitScope {
            port,
            mark,
            proxy_dns: false,
            root: ExitRoot::None,
            lan: Vec::new(),
        };
        let a = scope(1101, 0xaaa);
        let stable = scope(1102, 0xccc);
        let b = scope(1101, 0xbbb);
        let new = scope(1103, 0xddd);
        let mut state = ScopeState::default();
        let old = state.publish(vec![a, stable.clone()]);
        state.applied = old;
        state.running = true;
        let wanted = vec![b.clone(), stable.clone(), new];
        let retired = state.retire(&wanted);
        assert_ne!(retired, old);
        assert_ne!(state.applied, retired);
        assert_eq!(
            &*state.published.as_ref().unwrap().1,
            std::slice::from_ref(&stable)
        );
        assert_eq!(state.retire(&wanted), retired);
        state.applied = retired;
        let active = state.publish(wanted);
        assert_ne!(active, retired);
        assert_eq!(&state.published.as_ref().unwrap().1[..2], &[b, stable]);
    }

    #[test]
    fn exit_filtering_keeps_the_original_resolver_bound() {
        let wire = WireDns {
            resolvers: (0..=MAX_RESOLVERS)
                .map(|n| WireResolver {
                    addr: if n == 0 {
                        String::new()
                    } else {
                        format!("192.0.2.{n}")
                    },
                    use_with_exit_node: n.is_multiple_of(2),
                    ..WireResolver::default()
                })
                .collect(),
            ..WireDns::default()
        };
        let cfg = wire.convert();
        assert_eq!(cfg.resolvers.len(), MAX_RESOLVERS - 1);
        assert_eq!(cfg.exit_resolvers.len(), MAX_RESOLVERS / 2 - 1);
        assert_eq!(
            cfg.exit_resolvers.last(),
            Some(&Upstream::Udp("192.0.2.14:53".parse().expect("address")))
        );
    }

    #[test]
    fn malformed_names_cannot_become_root_routes_or_records() -> Result<(), serde_json::Error> {
        let wire: WireDns = serde_json::from_str(
            r#"{"Routes":{"...":[{"Addr":"192.0.2.53"}],"corp.example.":[]},
                "Domains":["..","tail.example."],
                "ExtraRecords":[{"Name":"host..","Value":"100.64.0.1"},
                                {"Name":"host.tail.example.","Value":"100.64.0.2"}]}"#,
        )?;
        let config = wire.convert();
        assert_eq!(config.routes.len(), 1);
        assert_eq!(Some(config.routes[0].suffix), Name::parse("corp.example"));
        assert_eq!(config.domains, [Name::parse("tail.example").expect("name")]);
        assert_eq!(config.extra.len(), 1);
        assert_eq!(
            config.extra[0].name,
            Name::parse("host.tail.example").expect("name")
        );
        Ok(())
    }

    #[test]
    fn https_resolvers_keep_their_bootstrap_and_other_schemes_are_unsupported()
    -> Result<(), serde_json::Error> {
        let wire: WireDns = serde_json::from_str(
            r#"{"Resolvers":[{"Addr":"https://dns.nextdns.io/abc123",
                              "BootstrapResolution":["45.90.28.0","2a07:a8c0::ab:c123"]},
                             {"Addr":"quic://dns.example"},{"Addr":"https://bad host/"},
                             {"Addr":"tls://Dns.Quad9.net","BootstrapResolution":["2620:fe::fe"]},
                             {"Addr":"tls://[2620:fe::9]:8853"},{"Addr":"tls://a/b"}]}"#,
        )?;
        let config = wire.convert();
        let Upstream::Https(h) = &config.resolvers[0] else {
            panic!("{:?}", config.resolvers)
        };
        assert_eq!(
            (&*h.host, &*h.path, h.bootstrap.len()),
            ("dns.nextdns.io", "/abc123", 2)
        );
        assert_eq!(h.url(), "https://dns.nextdns.io/abc123");
        let mut plain = Https::clone(h);
        plain.transport = Transport::Http;
        assert_eq!(plain.url(), "http://dns.nextdns.io:443/abc123");
        assert_eq!(
            config.resolvers[1..3],
            [Upstream::Unsupported, Upstream::Unsupported]
        );
        let tls = |at: usize| match &config.resolvers[at] {
            Upstream::Https(h) if h.transport == Transport::Tls => (h.url(), h.bootstrap.len()),
            other => panic!("{other:?}"),
        };
        assert_eq!(tls(3), ("tls://dns.quad9.net".to_owned(), 1));
        assert_eq!(tls(4), ("tls://[2620:fe::9]:8853".to_owned(), 0));
        assert_eq!(config.resolvers[5..], [Upstream::Unsupported]);
        for url in [
            "https://[2620:fe::fe]/dns-query",
            "https://x.example:8443/q?a=1",
        ] {
            assert_eq!(Https::parse(url, Vec::new()).unwrap().url(), url);
        }
        Ok(())
    }

    #[test]
    fn plain_http_resolvers_are_tailnet_addresses_only() -> Result<(), serde_json::Error> {
        let wire: WireDns = serde_json::from_str(
            r#"{"Routes":{"example.com":[{"Addr":"http://100.101.102.103:1234/dns-query"},
                                         {"Addr":"http://[fd7a:115c:a1e0::7]/dns-query"},
                                         {"Addr":"http://192.0.2.53/dns-query"},
                                         {"Addr":"http://peer.tail.ts.net/dns-query"}]}}"#,
        )?;
        let list = &wire.convert().routes[0].upstreams;
        let url = |u: &Upstream| match u {
            Upstream::Https(h) if h.transport == Transport::Http => h.url(),
            other => panic!("{other:?}"),
        };
        assert_eq!(url(&list[0]), "http://100.101.102.103:1234/dns-query");
        assert_eq!(url(&list[1]), "http://[fd7a:115c:a1e0::7]/dns-query");
        assert_eq!(list[2..], [Upstream::Unsupported, Upstream::Unsupported]);
        Ok(())
    }

    #[test]
    fn null_route_is_a_route_without_upstreams() -> Result<(), serde_json::Error> {
        let wire: WireDns = serde_json::from_str(r#"{"Routes":{"corp.example.":null}}"#)?;
        let config = wire.convert();
        assert_eq!(config.routes.len(), 1);
        assert_eq!(config.routes[0].upstreams, []);
        assert!(config.serving());
        Ok(())
    }
}
