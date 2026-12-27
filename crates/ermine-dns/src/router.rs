//! Registration of tailnet domains with the router's resolver.
use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use crate::Integration;
use crate::config::{DnsConfig, Upstream};
use crate::msg::Name;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed;
fn next() -> Result<usize, Closed> {
    static NEXT: Mutex<usize> = Mutex::new(0);
    let mut next = crate::lock(&NEXT);
    *next = next.checked_add(1).ok_or(Closed)?;
    Ok(*next)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerId(usize);
impl ListenerId {
    pub fn fresh() -> Result<Self, Closed> {
        next().map(Self)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestId(usize);
impl RequestId {
    pub fn fresh() -> Result<Self, Closed> {
        next().map(Self)
    }
}
/// Validated, nonempty coverage for one bound listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    listener: ListenerId,
    endpoint: SocketAddrV4,
    domains: Vec<String>,
}
impl Registration {
    pub fn new(
        listener: ListenerId,
        endpoint: SocketAddrV4,
        domains: Vec<String>,
    ) -> Result<Self, Closed> {
        if endpoint.port() == 0
            || domains.is_empty()
            || domains.len() > 64
            || !domains.iter().all(|s| valid_domain(s))
        {
            return Err(Closed);
        }
        let mut domains = domains;
        domains.sort_unstable();
        domains.dedup();
        Ok(Self {
            listener,
            endpoint,
            domains,
        })
    }
    pub fn listener(&self) -> ListenerId {
        self.listener
    }
    pub fn endpoint(&self) -> SocketAddrV4 {
        self.endpoint
    }
    pub fn domains(&self) -> &[String] {
        &self.domains
    }
}
pub fn valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Apply(Registration),
    Withdraw,
}
pub trait RouterResolver: Send + Sync {
    fn upstreams(&self) -> Vec<Upstream> {
        Vec::new()
    }
    fn detect(&self) -> Option<PathBuf>;
    fn domains(&self, cfg: &DnsConfig, suffix: Option<&Name>, reverse: &[Name]) -> Vec<String>;
    fn view(&self, id: RequestId, listener: ListenerId) -> Integration;
    fn request(&self, path: PathBuf, req: Request) -> Result<RequestId, Closed>;
    fn shutdown(&self);
}
struct Noop;
impl RouterResolver for Noop {
    fn detect(&self) -> Option<PathBuf> {
        None
    }
    fn domains(&self, _: &DnsConfig, _: Option<&Name>, _: &[Name]) -> Vec<String> {
        Vec::new()
    }
    fn view(&self, _: RequestId, _: ListenerId) -> Integration {
        Integration::Off
    }
    fn request(&self, _: PathBuf, _: Request) -> Result<RequestId, Closed> {
        Err(Closed)
    }
    fn shutdown(&self) {}
}
pub(crate) static CHANGED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// The router resolver calls this when `view` or `warning` would answer anew.
pub fn changed() {
    CHANGED.store(true, std::sync::atomic::Ordering::Release);
    crate::service::wake();
}
static RESOLVER: OnceLock<&'static dyn RouterResolver> = OnceLock::new();
pub fn register(resolver: &'static dyn RouterResolver) {
    let _ = RESOLVER.set(resolver);
}
pub(crate) fn current() -> &'static dyn RouterResolver {
    #[cfg(test)]
    if let Some(local) = LOCAL.get() {
        return local;
    }
    RESOLVER.get().copied().unwrap_or(&Noop)
}

// Per test thread, so a test needs no child process for its own router.
#[cfg(test)]
thread_local! {
    static LOCAL: std::cell::Cell<Option<&'static dyn RouterResolver>> =
        const { std::cell::Cell::new(None) };
}
#[cfg(test)]
pub(crate) fn register_local(resolver: &'static dyn RouterResolver) {
    LOCAL.set(Some(resolver));
}
#[cfg(test)]
pub(crate) struct Fake {
    pub tool: Option<&'static str>,
    pub upstreams: &'static [&'static str],
}
#[cfg(test)]
impl RouterResolver for Fake {
    fn upstreams(&self) -> Vec<Upstream> {
        let udp = |s: &&str| Upstream::Udp(s.parse().unwrap());
        self.upstreams.iter().map(udp).collect()
    }
    fn detect(&self) -> Option<PathBuf> {
        self.tool.map(PathBuf::from)
    }
    fn domains(&self, c: &DnsConfig, s: Option<&Name>, r: &[Name]) -> Vec<String> {
        Noop.domains(c, s, r)
    }
    fn view(&self, id: RequestId, l: ListenerId) -> Integration {
        Noop.view(id, l)
    }
    fn request(&self, p: PathBuf, r: Request) -> Result<RequestId, Closed> {
        Noop.request(p, r)
    }
    fn shutdown(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn absent_router_stays_off_and_rejects_requests() {
        let id = RequestId::fresh().expect("request id");
        let listener = ListenerId::fresh().expect("listener id");
        assert_eq!(Noop.view(id, listener), Integration::Off);
        assert_eq!(Noop.detect(), None);
        assert_eq!(Noop.upstreams(), []);
        assert_eq!(
            Noop.domains(&DnsConfig::default(), None, &[]),
            Vec::<String>::new()
        );
        assert_eq!(Noop.request(PathBuf::new(), Request::Withdraw), Err(Closed));
        Noop.shutdown();
    }

    // ndm's server list holds 64; the Keenetic resolver offers up to 32 domains.
    #[test]
    fn registrations_take_more_than_sixteen_domains() {
        let listener = ListenerId::fresh().expect("listener id");
        let at = SocketAddrV4::new(Ipv4Addr::new(100, 100, 100, 100), 1053);
        let names = |n: usize| (0..n).map(|i| format!("d{i}.example")).collect::<Vec<_>>();
        assert!(Registration::new(listener, at, names(40)).is_ok());
        assert!(Registration::new(listener, at, names(65)).is_err());
    }
}
