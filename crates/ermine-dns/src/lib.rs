//! `MagicDNS`: the tailnet zone, split-DNS forwarding, `resolv.conf`
//! handling and router-resolver registration.
pub mod accept;
pub mod bootstrap;
mod cache;
pub mod config;
pub mod counters;
pub mod doh;
pub mod forward;
pub mod msg;
pub mod router;
mod service;
#[cfg(test)]
mod tests;
mod upstreams;
pub mod zone;

use ermine_core::small::lock;

pub use accept::guard;
pub use service::{SERVICE_V4, SERVICE_V6, apply, report, serve_on, service_addresses, start};

/// Names and addresses the resolver serves, from a netmap this crate does not depend on.
#[derive(Clone, Debug, Default)]
pub struct Hosts<'a> {
    pub config: Option<&'a config::DnsConfig>,
    pub self_name: &'a str,
    pub addresses: &'a [ipnet::IpNet],
    pub peers: Vec<(&'a str, &'a [ipnet::IpNet])>,
    /// Peers with an IPv4 address also answer AAAA.
    pub peer_aaaa: bool,
    /// Hosts whose name also covers every name below it.
    pub subdomains: Vec<&'a str>,
    /// List the IPv6 service address in `resolv.conf` as well (capver 133).
    pub register_v6: bool,
    /// The DNS proxy of the exit node in use.
    pub exit_dns: Option<std::net::SocketAddr>,
}

static OPTIONS: std::sync::OnceLock<(Option<std::net::SocketAddr>, bool, bool)> =
    std::sync::OnceLock::new();

/// `--dns-listen` and `--accept-dns`; without `service` the service addresses stay off.
pub fn configure(listen: Option<std::net::SocketAddr>, accept: bool, service: bool) {
    let _ = OPTIONS.set((listen, accept, service));
}
/// Serves 100.100.100.100 and `fd7a:115c:a1e0::53`: slot 0 with `--accept-dns` or exit entries.
pub fn serves_service() -> bool {
    ermine_core::instance::holds_service() && OPTIONS.get().is_some_and(|o| o.2)
}
pub fn listen_addr() -> Option<std::net::SocketAddr> {
    OPTIONS.get().and_then(|o| o.0)
}
pub fn accept_dns() -> bool {
    OPTIONS.get().is_some_and(|o| o.1)
}

static EXIT_IFACE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// This node offers an exit node: its clients' DNS is answered on the tunnel `iface`.
pub fn serve_exit_clients(iface: &str) {
    let _ = EXIT_IFACE.set(iface.to_owned());
}
pub(crate) fn exit_iface() -> Option<&'static str> {
    EXIT_IFACE.get().map(String::as_str)
}

type Hook = Box<dyn Fn() + Send + Sync>;
type Auth = Box<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>;
static PEER_PORTS: [std::sync::atomic::AtomicU16; 2] =
    [const { std::sync::atomic::AtomicU16::new(0) }; 2];
static ON_PEER_PORTS: std::sync::OnceLock<Hook> = std::sync::OnceLock::new();
static PEER_AUTH: std::sync::OnceLock<Auth> = std::sync::OnceLock::new();

/// The peer API port on the IPv4 and on the IPv6 tailnet address; 0: closed.
pub fn peer_ports() -> (u16, u16) {
    let read = |i: usize| PEER_PORTS[i].load(std::sync::atomic::Ordering::Relaxed);
    (read(0), read(1))
}
#[doc(hidden)]
pub fn set_peer_ports(v4: u16, v6: u16) {
    let swap = |i: usize, p| PEER_PORTS[i].swap(p, std::sync::atomic::Ordering::Relaxed) != p;
    if (swap(0, v4) | swap(1, v6))
        && let Some(notify) = ON_PEER_PORTS.get()
    {
        notify();
    }
}
pub fn on_peer_ports(notify: impl Fn() + Send + Sync + 'static) {
    let _ = ON_PEER_PORTS.set(Box::new(notify));
}
/// Who may use the exit node's DNS, by the current map; asked for every request.
pub fn set_peer_auth(allowed: impl Fn(std::net::IpAddr) -> bool + Send + Sync + 'static) {
    let _ = PEER_AUTH.set(Box::new(allowed));
}
pub(crate) fn peer_allowed(src: std::net::IpAddr) -> bool {
    PEER_AUTH.get().is_some_and(|allowed| allowed(src))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Integration {
    #[default]
    Off,
    Active(Vec<String>),
    Failed(String),
}

/// One listener: what we want, what is bound, the last bind errno (0: none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerInfo {
    pub want: std::net::SocketAddr,
    pub tcp: bool,
    pub bound: Option<std::net::SocketAddr>,
    pub errno: i32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub listeners: Vec<ListenerInfo>,
    pub zone_ready: bool,
    /// Control's `Proxied`: the tailnet domain is ours (`MagicDNSEnabled`).
    pub magic_dns: bool,
    pub router: Integration,
}
