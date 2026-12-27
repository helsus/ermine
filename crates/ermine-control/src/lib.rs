//! Authenticated TS2021 registration and incremental netmap publication.
use ermine_tka as tka;

mod bootstrap;
mod cancel;
mod client;
mod derp_tls;
pub mod dial;
pub mod host;
mod hybrid;
pub mod netmap;
mod noise;
mod origin;
mod roots;
pub mod shared;
mod transport;

use base64::Engine as _;
pub use cancel::Cancellation;
pub use derp_tls::{DerpTls, derp_server_name};
use ermine_core::filter::BTreeFilter;
use ermine_core::small::invalid;
use ermine_crypto::keys::{self, ExportableKey};
use http::Method;
pub use hybrid::{HybridSupport, capability_version, ipn_version};
use ipnet::IpNet;
pub use netmap::{Directory, Identity, NodeInfo, UserProfile, directory};
pub use roots::root_store;
use serde::Deserialize;
pub use shared::{DerpMap, LocalReport, NodeAttrs, Reporter, SelfInfo};
use std::{
    fmt,
    io::{self, Write as _},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::time::Instant;
pub use transport::{TlsConfig, derp_tls_config, fetch, tls_config};
use zeroize::{Zeroize, Zeroizing};

pub struct ControlConfig {
    pub server_url: String,
    pub auth_key: Option<Zeroizing<String>>,
    pub hostname: String,
    /// `None`: the identity lives in memory and the node logs out when it stops.
    pub state_path: Option<PathBuf>,
    pub endpoints: Vec<SocketAddr>,
    pub ca_file: Option<PathBuf>,
    pub routable_ips: Vec<IpNet>,
    /// `tag:NAME`s to ask for; checked by the caller.
    pub tags: Vec<String>,
    pub reporter: Option<Arc<Reporter>>,
    pub tailscaled_state: Option<PathBuf>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockView {
    pub head: String,
    pub state_id: u64,
    pub keys: Vec<(String, u32)>,
    pub signed: bool,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub identity: Arc<Identity>,
    pub addresses: Vec<IpNet>,
    pub peers: PeerList,
    pub expires_at: Option<SystemTime>,
    pub filter: Arc<BTreeFilter>,
    pub derp_map: Arc<DerpMap>,
    pub tka_head: Option<[u8; 32]>,
    pub tka: Option<Arc<LockView>>,
    pub self_node: SelfInfo,
}
/// The device that a user names: by its full name, then by its name in this tailnet. Another
/// tailnet's shared device, or the host name a device reports, counts only when it is unique.
/// `names` gives a device's full name and host name.
pub fn named<'a, T>(
    devices: &'a [T],
    self_name: &str,
    name: &str,
    names: impl Fn(&T) -> (&str, &str),
) -> Result<&'a T, &'static str> {
    let name = name.trim_end_matches('.');
    let is = |s: &str| !s.is_empty() && s.eq_ignore_ascii_case(name);
    let split = |s: &'_ str| -> (String, String) {
        let s = s.trim_end_matches('.').to_ascii_lowercase();
        let (label, domain) = s.split_once('.').unwrap_or((&s, ""));
        (label.to_owned(), domain.to_owned())
    };
    let (_, own) = split(self_name);
    let rank = |device: &T| {
        let (full, host) = names(device);
        let (label, domain) = split(full);
        if is(full.trim_end_matches('.')) {
            Some(0)
        } else if is(&label) && domain == own {
            Some(1)
        } else if is(&label) || is(host) {
            Some(2)
        } else {
            None
        }
    };
    let best = devices.iter().filter_map(rank).min();
    let best = best.ok_or("not in the network map")?;
    let mut matches = devices.iter().filter(|d| rank(d) == Some(best));
    match (matches.next(), matches.next()) {
        (Some(device), None) => Ok(device),
        _ => Err("several devices have this name; use the full name"),
    }
}

impl Snapshot {
    /// The exit node that a user names. Others choose the host names that devices report, and the
    /// names in other tailnets: those need the full name.
    pub fn exit_named(&self, name: &str) -> Result<&Peer, &'static str> {
        let own = &self.self_node.dns_name;
        let peer = named(self.peers.shared(), own, name, |p| (&p.name, ""))?;
        let domain = |s: &str| {
            let s = s.trim_end_matches('.').split_once('.');
            s.map(|(_, domain)| domain.to_ascii_lowercase())
        };
        if name.contains('.') || domain(&peer.name) == domain(own) {
            Ok(peer)
        } else {
            Err("in another tailnet; use the full name")
        }
    }
    pub fn dns_hosts(&self) -> ermine_dns::Hosts<'_> {
        ermine_dns::Hosts {
            config: self.self_node.dns.as_deref(),
            self_name: &self.self_node.dns_name,
            addresses: &self.addresses,
            peers: self
                .peers
                .iter()
                .map(|p| (p.name.as_str(), p.addresses.as_slice()))
                .collect(),
            peer_aaaa: self.self_node.attrs.magicdns_aaaa,
            subdomains: (self.self_node.attrs.subdomains)
                .then_some(self.self_node.dns_name.as_str())
                .into_iter()
                .chain(
                    self.peers
                        .iter()
                        .filter(|p| p.subdomains)
                        .map(|p| p.name.as_str()),
                )
                .collect(),
            register_v6: !self.self_node.attrs.force_magicdns_ipv4_only
                && self.addresses.iter().any(|a| a.addr().is_ipv6()),
            exit_dns: None,
        }
    }
    /// Whether the peer at `src` may use this exit node's DNS, as tailscaled's
    /// `isPeerAPIDNSAllowed`.
    pub fn may_proxy_dns(&self, directory: &Directory, src: std::net::IpAddr) -> bool {
        use ermine_core::filter::{FilterExt, PacketInfo};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let src = src.to_canonical();
        let own = |p: &&Peer| p.addresses.iter().any(|a| a.addr() == src);
        let Some(peer) = self.peers.iter().find(own).filter(|p| !p.jailed) else {
            return false;
        };
        let user = |key: keys::NodePublicKey| directory.nodes.get(&key).map(|node| node.user);
        let me = user(self.identity.private_key().public_key());
        // An untagged device of the same user needs no grant.
        if me.is_some()
            && me == user(peer.public_key)
            && self.self_node.tags.is_empty()
            && peer.tags.is_empty()
        {
            return true;
        }
        // The internet, as tailscaled probes it.
        let dst = match src {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0)),
        };
        self.filter.can_access(&PacketInfo {
            src,
            dst,
            ip_proto: 6.into(),
            port: Some(53),
        })
    }
    /// The DNS proxy of the exit node `exit`, a name or address, if that offers one.
    pub fn exit_dns(&self, exit: &str) -> Option<SocketAddr> {
        use std::net::IpAddr;
        let peer = match exit.parse::<IpAddr>() {
            Ok(ip) => (self.peers.iter()).find(|p| p.addresses.iter().any(|a| a.addr() == ip)),
            Err(_) => self.exit_named(exit).ok(),
        }?;
        // `dns_proxy` is the port of its IPv4 address.
        let v4 = |nets: &[IpNet]| nets.iter().map(IpNet::addr).find(IpAddr::is_ipv4);
        v4(&self.addresses)?;
        peer.allowed_ips.iter().find(|r| r.prefix_len() == 0)?;
        Some(SocketAddr::new(v4(&peer.addresses)?, peer.dns_proxy?))
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    pub dns_proxy: Option<u16>,
    pub id: i64,
    pub public_key: keys::NodePublicKey,
    pub disco_key: Option<keys::DiscoPublicKey>,
    /// Its own, as /32 and /128; `allowed_ips` also has the routes it serves.
    pub addresses: Vec<IpNet>,
    /// Names below its own resolve to it.
    pub subdomains: bool,
    /// Shared from another tailnet: it may answer, but not start connections.
    pub jailed: bool,
    /// The addresses this peer knows the local node by, where they differ from its own.
    pub self_alias: (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>),
    pub allowed_ips: Vec<IpNet>,
    pub endpoints: Vec<SocketAddr>,
    pub keepalive_secs: u16,
    pub home_derp: Option<u16>,
    /// When this peer's key expires; the engine drops the peer then.
    pub key_expiry: Option<SystemTime>,
    pub primary_routes: Vec<IpNet>,
    pub name: String,
    pub host: String,
    pub tags: Vec<String>,
    pub hybrid: HybridSupport,
}

/// A peer unchanged since the map before is the same allocation, so a delta costs what changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerList(Vec<Arc<Peer>>);

pub type PeerIter<'a> = std::iter::Map<std::slice::Iter<'a, Arc<Peer>>, fn(&Arc<Peer>) -> &Peer>;

impl PeerList {
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }
    pub fn iter(&self) -> PeerIter<'_> {
        self.0.iter().map(|peer| &**peer)
    }
    pub fn get(&self, index: usize) -> Option<&Peer> {
        self.0.get(index).map(|peer| &**peer)
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Peer> {
        self.into_iter()
    }
    pub fn shared(&self) -> &[Arc<Peer>] {
        &self.0
    }
    pub fn push(&mut self, peer: impl Into<Arc<Peer>>) {
        self.0.push(peer.into());
    }
    pub fn pop(&mut self) -> Option<Arc<Peer>> {
        self.0.pop()
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
}
impl std::ops::Index<usize> for PeerList {
    type Output = Peer;
    fn index(&self, index: usize) -> &Peer {
        &self.0[index]
    }
}
impl std::ops::IndexMut<usize> for PeerList {
    fn index_mut(&mut self, index: usize) -> &mut Peer {
        Arc::make_mut(&mut self.0[index])
    }
}
impl From<Vec<Peer>> for PeerList {
    fn from(peers: Vec<Peer>) -> Self {
        peers.into_iter().collect()
    }
}
impl FromIterator<Peer> for PeerList {
    fn from_iter<I: IntoIterator<Item = Peer>>(peers: I) -> Self {
        Self(peers.into_iter().map(Arc::new).collect())
    }
}
impl FromIterator<Arc<Peer>> for PeerList {
    fn from_iter<I: IntoIterator<Item = Arc<Peer>>>(peers: I) -> Self {
        Self(peers.into_iter().collect())
    }
}
impl<'a> IntoIterator for &'a mut PeerList {
    type Item = &'a mut Peer;
    type IntoIter =
        std::iter::Map<std::slice::IterMut<'a, Arc<Peer>>, fn(&mut Arc<Peer>) -> &mut Peer>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut().map(Arc::make_mut)
    }
}
impl<'a> IntoIterator for &'a PeerList {
    type Item = &'a Peer;
    type IntoIter = PeerIter<'a>;
    fn into_iter(self) -> PeerIter<'a> {
        self.iter()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("control connection failed: {0}")]
    Io(#[from] io::Error),
    #[error("waiting for login: {0}")]
    AwaitingLogin(io::Error),
    #[error("registration failed: {0}")]
    Registration(String),
    /// Refused while a map is held: the node was registered, so a later attempt can succeed.
    #[error("registration failed: {0}")]
    Refused(String),
    #[error("control server refused: {0}")]
    Status(String, u16, Option<Duration>),
    #[error("invalid control map: {0}")]
    Map(io::Error),
    /// A frame that could not be applied: the map is kept and a new session sends all.
    #[error("control map frame refused: {0}")]
    Resync(io::Error),
    #[error("saving state failed: {0}")]
    Persist(io::Error),
}

impl ControlError {
    fn during(self, step: &str) -> Self {
        match self {
            Self::Io(e) => Self::Io(io::Error::new(e.kind(), format!("{step}: {e}"))),
            other => other,
        }
    }
    /// A later attempt could succeed; anything control decided, or a map this node cannot
    /// enforce, is final.
    fn transient(&self) -> bool {
        match self {
            Self::Io(_) | Self::AwaitingLogin(_) | Self::Resync(_) | Self::Refused(_) => true,
            Self::Status(_, status, _) => *status >= 500 || matches!(*status, 408 | 429),
            _ => false,
        }
    }
    /// With a map held, a refused request is tried again: the tunnels still work.
    fn with_map(self, held: bool) -> Self {
        if !held || self.transient() {
            return self;
        }
        match self {
            Self::Registration(said) | Self::Status(said, ..) => Self::Refused(said),
            error => error,
        }
    }
    fn interrupted(&self) -> bool {
        matches!(self, Self::Io(e) if e.kind() == io::ErrorKind::Interrupted)
    }
    fn retry_delay(&self, backoff: Duration) -> Duration {
        match self {
            Self::Status(_, 429 | 503, Some(after)) => backoff.max((*after).min(RETRY_AFTER_MAX)),
            _ => backoff,
        }
    }
}

/// The login that replaces an expired node key.
struct Renewal {
    node_keys: keys::NodeKeyPair,
    // The expired key's Tailnet Lock signature, to be carried over to the new key.
    signature: Option<Vec<u8>>,
}

pub struct PreparedControl {
    origin: origin::Origin,
    hostname: String,
    // Kept for the life of an ephemeral node: control forgets it while it is offline.
    auth_key: Option<Zeroizing<String>>,
    // The AuthURL shown to the user, sent back as `Followup` until control authorizes us.
    followup: Option<Zeroizing<String>>,
    renewal: Option<Renewal>,
    endpoints: Vec<SocketAddr>,
    ca_file: Option<PathBuf>,
    keys: keys::NodeState,
    routable_ips: Vec<IpNet>,
    tags: Vec<String>,
    reporter: Option<Arc<Reporter>>,
    state_path: Option<PathBuf>,
    // Control knows the node: an ephemeral one logs out on stop.
    registered: bool,
    tka: Option<tka::Authority>,
    disallowed_tka: Vec<String>,
    wrapped: Option<tka::WrappedAuthKey>,
    server_key: transport::KeyCache,
}
// The peer API ports of the last Hostinfo written.
static SENT_PORTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
fn packed((v4, v6): (u16, u16)) -> u32 {
    u32::from(v4) << 16 | u32::from(v6)
}
/// The host of `url`; an error if it is not a valid control URL.
pub fn server_host(url: &str) -> io::Result<String> {
    origin::Origin::parse(url).map(|origin| origin.host)
}

impl PreparedControl {
    pub fn origin(&self) -> (String, u16) {
        (self.origin.host.clone(), self.origin.port)
    }

    pub fn new(config: ControlConfig) -> io::Result<Self> {
        let origin = origin::Origin::parse(&config.server_url)?;
        bootstrap::install(config.ca_file.clone());
        let stored = match (&config.state_path, &config.tailscaled_state) {
            (Some(path), imported) => ermine_core::state::load(path, imported.as_deref())?,
            // The logout on stop would expire the imported device.
            (None, Some(_)) => return Err(invalid("an imported identity needs a state file")),
            (None, None) => {
                tracing::info!(
                    "ephemeral: the identity is in memory; this device leaves the tailnet when ermine stops"
                );
                if config.auth_key.is_none() {
                    tracing::info!("ephemeral: no auth key; every start needs a new login");
                }
                ermine_core::state::Stored {
                    keys: keys::NodeState::generate()?,
                    tka: Vec::new(),
                    disallowed_tka: Vec::new(),
                    imported: None,
                }
            }
        };
        if let Some(imported) = &stored.imported
            && !imported.control_url.is_empty()
            && imported.control_url.trim_end_matches('/') != config.server_url.trim_end_matches('/')
        {
            tracing::warn!(
                "imported identity belongs to {}, not {}",
                imported.control_url,
                config.server_url
            );
        }
        // Control names the node after the hostname it is sent: a change renames it.
        if let Some(imported) = &stored.imported
            && !imported.hostname.is_empty()
            && imported.hostname != config.hostname
        {
            tracing::warn!(
                "tailscaled ran with hostname {}, this node sends {}: control may rename it; pass --hostname {}",
                imported.hostname,
                config.hostname,
                imported.hostname
            );
        }
        let tka = if stored.tka.is_empty() {
            None
        } else {
            Some(tka::Authority::restore(
                stored.tka.iter().map(Vec::as_slice),
            )?)
        };
        // Split a `--TL` wrapping off here so its private key is never sent.
        let (auth_key, wrapped) = match config.auth_key {
            Some(key) => {
                let (plain, wrapped) = tka::unwrap_auth_key(&key)?;
                (Some(Zeroizing::new(plain.to_owned())), wrapped)
            }
            None => (None, None),
        };
        Ok(Self {
            origin,
            hostname: config.hostname,
            auth_key,
            followup: None,
            renewal: None,
            endpoints: config.endpoints,
            ca_file: config.ca_file,
            keys: stored.keys,
            routable_ips: config.routable_ips,
            tags: config.tags,
            reporter: config.reporter,
            state_path: config.state_path,
            registered: false,
            tka,
            disallowed_tka: stored.disallowed_tka,
            wrapped,
            server_key: transport::KeyCache::default(),
        })
    }
    fn registration_body(&self, key: Option<&str>) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let mut j = JsonOut(Vec::with_capacity(1024), false);
        let node_key = self.registering_key();
        j.open(None);
        j.raw("Version", &capability_version());
        j.raw("NodeKey", &format_args!("\"{node_key}\""));
        let mut signature = None;
        if let Some(renewal) = &self.renewal {
            let old = self.keys.node_keys.public();
            j.raw("OldNodeKey", &format_args!("\"{old}\""));
            if let Some(old) = &renewal.signature {
                let seed = self.keys.network_lock_seed.bytes();
                match tka::resign(old, seed, &node_key) {
                    Ok(signed) => signature = Some(Ok(signed)),
                    Err(e) => tracing::warn!("Tailnet Lock: the old signature is unusable: {e}"),
                }
            }
        }
        if let Some(nl_key) = self.nl_key() {
            j.text("NLKey", &nl_key);
        }
        self.write_host_info(&mut j, None);
        if self.state_path.is_none() {
            j.raw("Ephemeral", &true);
        }
        // A wrapped key without its signature would register unsigned.
        if let Some(wrapped) = self.wrapped.as_ref().filter(|_| key.is_some()) {
            signature = signature.or_else(|| Some(wrapped.sign(&node_key)));
        }
        if let Some(signature) = signature.transpose().map_err(|e| {
            ControlError::Registration(format!("Tailnet Lock: signing node key: {e}"))
        })? {
            let b64 = &base64::engine::general_purpose::STANDARD;
            j.text("NodeKeySignature", &b64.encode(signature));
        }
        if let Some(key) = key {
            j.open(Some("Auth"));
            j.secret("AuthKey", key);
            j.close();
        } else if let Some(url) = &self.followup {
            j.secret("Followup", url);
        }
        j.close();
        Ok(Zeroizing::new(j.0))
    }
    fn registering_key(&self) -> keys::NodePublicKey {
        let renewed = self.renewal.as_ref().map(|r| &r.node_keys);
        renewed.unwrap_or(&self.keys.node_keys).public()
    }
    fn write_host_info(&self, j: &mut JsonOut, report: Option<&LocalReport>) {
        j.open(Some("Hostinfo"));
        j.text("Hostname", &self.hostname);
        j.text("OS", "linux");
        j.text("App", "ermine");
        j.text("IPNVersion", &ipn_version());
        let host = host::get();
        let distro = host.distro();
        let os_version = host.os_version();
        for (key, value) in [
            ("OSVersion", os_version.as_str()),
            ("Distro", &distro.name),
            ("DistroVersion", &distro.version),
            ("DistroCodeName", &distro.code_name),
            ("DeviceModel", &distro.device_model),
            ("Machine", &host.machine),
        ] {
            if !value.is_empty() {
                j.text(key, value);
            }
        }
        if ermine_core::settings::relay_willing() {
            j.raw("PeerRelay", &true);
        }
        if !self.routable_ips.is_empty() {
            j.list(
                "RoutableIPs",
                self.routable_ips.iter().map(|n| n as &dyn fmt::Display),
                true,
            );
        }
        let (v4, v6) = ermine_dns::peer_ports();
        SENT_PORTS.store(packed((v4, v6)), std::sync::atomic::Ordering::Relaxed);
        if (v4, v6) != (0, 0) {
            let services: Vec<String> =
                [("peerapi4", v4), ("peerapi6", v6), ("peerapi-dns-proxy", 1)]
                    .iter()
                    .filter(|(_, port)| *port != 0)
                    .map(|(proto, port)| format!(r#"{{"Proto":"{proto}","Port":{port}}}"#))
                    .collect();
            j.raw("Services", &format_args!("[{}]", services.join(",")));
        }
        if !self.tags.is_empty() {
            j.list(
                "RequestTags",
                self.tags.iter().map(|t| t as &dyn fmt::Display),
                true,
            );
        }
        if let Some(r) = report {
            j.open(Some("NetInfo"));
            for (key, value) in [
                ("MappingVariesByDestIP", r.mapping_varies),
                ("WorkingIPv6", r.working_ipv6),
                ("WorkingUDP", r.working_udp),
                ("UPnP", r.upnp),
                ("PMP", r.pmp),
                ("PCP", r.pcp),
            ] {
                if let Some(value) = value {
                    j.raw(key, &value);
                }
            }
            if r.have_port_map {
                j.raw("HavePortMap", &true);
            }
            if r.preferred_derp != 0 {
                j.raw("PreferredDERP", &r.preferred_derp);
            }
            if !r.derp_latency_us.is_empty() {
                j.open(Some("DERPLatency"));
                for (region, us) in &r.derp_latency_us {
                    j.raw(
                        region,
                        &format_args!("{}.{:06}", us / 1_000_000, us % 1_000_000),
                    );
                }
                j.close();
            }
            j.close();
        }
        j.close();
    }
    fn nl_key(&self) -> Option<String> {
        let public = ermine_crypto::ed25519::public_from_seed(self.keys.network_lock_seed.bytes())?;
        Some(format!("nlpub:{}", hex::encode(public)))
    }
    fn map_request(&self, stream: bool, report: Option<&LocalReport>, tka_head: &str) -> Vec<u8> {
        let mut endpoints: Vec<(SocketAddr, u8)> = report.map_or_default(|r| r.endpoints.clone());
        for endpoint in &self.endpoints {
            if !endpoints.iter().any(|(e, _)| e == endpoint) {
                endpoints.push((*endpoint, 5));
            }
        }
        let mut j = JsonOut::default();
        j.open(None);
        j.raw("Version", &capability_version());
        j.raw(
            "NodeKey",
            &format_args!("\"{}\"", self.keys.node_keys.public()),
        );
        j.raw(
            "DiscoKey",
            &format_args!("\"{}\"", self.keys.disco_keys.public()),
        );
        j.raw("Stream", &stream);
        j.raw("KeepAlive", &stream);
        j.raw("OmitPeers", &!stream);
        if stream && zstd_requested() {
            j.text("Compress", "zstd");
        }
        self.write_host_info(&mut j, report);
        // Headscale replaces stored endpoints with each request's list.
        j.list(
            "Endpoints",
            endpoints.iter().map(|(e, _)| e as &dyn fmt::Display),
            true,
        );
        j.list(
            "EndpointTypes",
            endpoints.iter().map(|(_, t)| t as &dyn fmt::Display),
            false,
        );
        if !tka_head.is_empty() {
            j.text("TKAHead", tka_head);
        }
        j.close();
        j.0
    }
    async fn connect(&self) -> Result<(client::Client, client::Connection), ControlError> {
        let config = transport::tls_config(self.ca_file.as_deref())?;
        let stream = transport::connect(
            &self.origin,
            &config,
            self.keys.machine_keys.private().bytes(),
            &self.server_key,
        )
        .await?;
        let setup = client::handshake(stream, &self.origin.authority);
        Ok(client::within(REQUEST_TIMEOUT, "control HTTP/2 setup", setup).await?)
    }
}
struct StreamingControl<'a> {
    client: client::Client,
    map: h2::RecvStream,
    identity: Arc<Identity>,
    prepared: &'a PreparedControl,
    node_key: String,
    report: &'a mut Option<LocalReport>,
    tka_retry: Option<Instant>,
    // What the failed sync was for. Only something else is tried before `tka_retry`.
    tka_failed: Option<netmap::TkaInfo>,
    tka_backoff: &'a mut ermine_core::backoff::Backoff,
    pings: Pings,
}
// Answers under way, dropped with the session.
#[derive(Default)]
struct Pings {
    tasks: tokio::task::JoinSet<()>,
    last: String,
}

#[derive(Default)]
struct JsonOut(Vec<u8>, bool);
impl JsonOut {
    fn key(&mut self, key: Option<&str>) {
        if self.1 {
            self.0.push(b',');
        }
        self.1 = true;
        if let Some(key) = key {
            self.string(key);
            self.0.push(b':');
        }
    }
    fn string(&mut self, s: &str) {
        let _ = serde_json::to_writer(&mut self.0, s);
    }
    fn open(&mut self, key: Option<&str>) {
        self.key(key);
        self.0.push(b'{');
        self.1 = false;
    }
    fn close(&mut self) {
        self.0.push(b'}');
        self.1 = true;
    }
    fn text(&mut self, key: &str, value: &str) {
        self.key(Some(key));
        self.string(value);
    }
    /// Makes room for it and the end of the message first: a realloc abandons a copy.
    fn secret(&mut self, key: &str, value: &str) {
        self.0.reserve(6 * value.len() + key.len() + 16);
        self.text(key, value);
    }
    fn raw(&mut self, key: &str, value: &dyn fmt::Display) {
        self.key(Some(key));
        let _ = write!(self.0, "{value}");
    }
    fn list<'v>(
        &mut self,
        key: &str,
        items: impl Iterator<Item = &'v dyn fmt::Display>,
        quoted: bool,
    ) {
        self.key(Some(key));
        self.0.push(b'[');
        for (i, item) in items.enumerate() {
            if i > 0 {
                self.0.push(b',');
            }
            let _ = if quoted {
                write!(self.0, "\"{item}\"")
            } else {
                write!(self.0, "{item}")
            };
        }
        self.0.push(b']');
    }
}
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct RegistrationResponse {
    machine_authorized: bool,
    node_key_expired: bool,
    #[serde(rename = "AuthURL", deserialize_with = "deserialize_secret_string")]
    auth_url: Zeroizing<String>,
    #[serde(deserialize_with = "deserialize_secret_string")]
    error: Zeroizing<String>,
    // Set when the key has to be renewed under Tailnet Lock; else Go sends null.
    node_key_signature: Option<String>,
}
impl RegistrationResponse {
    fn wants_new_key(&self) -> bool {
        self.node_key_expired
            || self
                .node_key_signature
                .as_ref()
                .is_some_and(|s| !s.is_empty())
    }
}
fn success(what: &str, status: u16, retry_after: Option<Duration>) -> Result<(), ControlError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    Err(ControlError::Status(
        format!("{what} {status}"),
        status,
        retry_after,
    ))
}
fn deserialize_secret_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

impl PreparedControl {
    fn identity(&self) -> Arc<Identity> {
        Arc::new(Identity::new(
            self.keys.node_keys.private().clone(),
            self.keys.disco_keys.clone(),
        ))
    }

    async fn register_once(
        &self,
        client: &client::Client,
        key: Option<&str>,
    ) -> Result<RegistrationResponse, ControlError> {
        let wait = if key.is_none() && self.followup.is_some() {
            LOGIN_WAIT
        } else {
            REQUEST_TIMEOUT
        };
        let body = self.registration_body(key)?;
        Self::send_registration(client, body, self.registering_key(), wait, key).await
    }
    async fn send_registration(
        client: &client::Client,
        body: Zeroizing<Vec<u8>>,
        node_key: keys::NodePublicKey,
        wait: Duration,
        key: Option<&str>,
    ) -> Result<RegistrationResponse, ControlError> {
        let node_key = node_key.to_string();
        let response = client
            .exchange(
                Method::POST,
                "/machine/register",
                body,
                Some(&node_key),
                REGISTER_LIMIT,
                wait,
            )
            .await?;
        success("HTTP", response.status, response.retry_after)?;
        let response: RegistrationResponse =
            serde_json::from_slice(&response.body).map_err(|error| {
                // Serde quotes an offending string, in which a server could echo the auth key.
                ControlError::Registration(ermine_core::json::diagnostic(&error))
            })?;
        if !response.error.is_empty() {
            let said = match key {
                Some(key) => Zeroizing::new(response.error.replace(key, "[auth key]")),
                None => response.error,
            };
            return Err(ControlError::Registration(netmap::clean_message(&said)));
        }
        // It goes to the terminal as it is.
        if response.auth_url.contains(char::is_control) {
            return Err(ControlError::Registration(
                "control characters in the login address".into(),
            ));
        }
        Ok(response)
    }
    async fn follow(&self, client: &client::Client) -> Result<RegistrationResponse, ControlError> {
        let started = Instant::now();
        let response = tokio::select! {
            response = self.register_once(client, None) => response,
            () = self.login_elsewhere() => {
                return Err(ControlError::AwaitingLogin(io::Error::other("`ermine login` replaced the key")));
            }
        }
        .map_err(|error| match error {
            ControlError::Io(error) => ControlError::AwaitingLogin(error),
            error => error,
        })?;
        // A server that answers at once must not be polled in a tight loop.
        if !response.machine_authorized {
            tokio::time::sleep_until(started + LOGIN_POLL).await;
        }
        Ok(response)
    }
    async fn wait_for_login(
        &mut self,
        client: &client::Client,
        held: bool,
    ) -> Result<RegistrationResponse, ControlError> {
        // Reached, though the first map comes only after the login.
        ermine_core::health::control_waits();
        self.follow(client).await.map_err(|error| {
            if !error.transient() {
                // That login page is over.
                self.followup = None;
                set_auth_url(None);
            }
            error.with_map(held)
        })
    }
    /// With a login page open, a connection lost meanwhile does not end `ermine login`: the page
    /// is for a key that only this process has.
    fn still_waiting(&self, error: ControlError) -> ControlError {
        if self.followup.is_some() && error.transient() {
            return ControlError::AwaitingLogin(io::Error::other(error));
        }
        error
    }
    /// The keys in the state file, once another process replaced the expired one.
    fn replaced_keys(&self) -> Option<keys::NodeState> {
        let path = self.state_path.as_ref()?;
        if self.renewal.is_none() || !path.exists() {
            return None;
        }
        let stored = ermine_core::state::load(path, None).ok()?.keys;
        (stored.node_keys.public() != self.keys.node_keys.public()).then_some(stored)
    }
    async fn login_elsewhere(&self) {
        while self.replaced_keys().is_none() {
            tokio::time::sleep(LOGIN_CHECK).await;
        }
    }
    /// Whether control takes the expired key again: an admin extended it.
    async fn extended(&mut self, client: &client::Client) -> bool {
        // Put back before the await, where the session may end: the login may be approved.
        let login = (self.renewal.take(), self.followup.take());
        let body = self.registration_body(None);
        (self.renewal, self.followup) = login;
        let Ok(body) = body else { return false };
        let old = self.keys.node_keys.public();
        Self::send_registration(client, body, old, REQUEST_TIMEOUT, None)
            .await
            .is_ok_and(|r| r.machine_authorized && !r.wants_new_key())
    }
    /// `held`: a map was published under the current key, which the engine cannot change.
    async fn register(&mut self, client: &client::Client, held: bool) -> Result<(), ControlError> {
        if let Some(keys) = self.replaced_keys() {
            self.keys = keys;
            (self.renewal, self.followup) = (None, None);
            set_auth_url(None);
        }
        if self.renewal.is_some() && self.extended(client).await {
            tracing::info!("control: the old node key is valid again");
            (self.renewal, self.followup) = (None, None);
            set_auth_url(None);
        }
        let mut response = if self.followup.is_some() {
            self.wait_for_login(client, held).await?
        } else {
            self.register_once(client, None)
                .await
                .map_err(|e| e.with_map(held))?
        };
        if response.wants_new_key() && self.renewal.is_none() {
            if held {
                return Err(ControlError::Registration(
                    "node key has expired; the next start logs in again".into(),
                ));
            }
            // Before the login, which a new key that cannot be saved would waste.
            if let Some(path) = &self.state_path {
                ermine_core::state::check_writable(path, &self.keys, &self.disallowed_tka)
                    .map_err(ControlError::Persist)?;
            }
            tracing::warn!("control: the node key has expired; logging in with a new one");
            self.followup = None;
            self.renewal = Some(Renewal {
                node_keys: keys::NodeKeyPair::try_random()?,
                signature: (response.node_key_signature.as_deref())
                    .and_then(ermine_core::state::base64_decode)
                    .filter(|s| !s.is_empty()),
            });
            response = self.register_once(client, None).await?;
        }
        if !response.machine_authorized
            // A known node without a login page waits for approval.
            && (!self.registered || !response.auth_url.is_empty())
            // Stays in `self` until control answers: the session may end at any await.
            && let Some(key) = self.auth_key.clone()
        {
            response = match self.register_once(client, Some(key.as_str())).await {
                Ok(response) => response,
                // A one-off key left in the settings: the login page still works.
                Err(ControlError::Registration(said))
                    if (self.renewal.is_some() || self.registered)
                        && !response.auth_url.is_empty() =>
                {
                    tracing::warn!("control refused the auth key: {said}");
                    response
                }
                Err(error) => return Err(error.with_map(held)),
            };
            if response.auth_url.contains(key.as_str()) {
                response.auth_url.zeroize();
            }
        }
        if self.state_path.is_some() {
            self.auth_key = None;
            self.wrapped = None;
        }
        while !response.machine_authorized
            && !response.node_key_expired
            && !response.auth_url.is_empty()
        {
            let url = std::mem::take(&mut response.auth_url);
            if self.followup.as_ref() != Some(&url) {
                say(format_args!(
                    "To authenticate, visit:\n\n\t{}\n",
                    url.as_str()
                ));
                set_auth_url(Some(&url));
                self.followup = Some(url);
            }
            response = self.wait_for_login(client, held).await?;
        }
        if response.node_key_expired {
            return Err(ControlError::Registration(
                "control calls the new node key expired".into(),
            ));
        }
        if let Some(renewal) = self.renewal.take() {
            self.keys.node_keys = renewal.node_keys;
            if let Some(path) = &self.state_path {
                ermine_core::state::replace_keys(path, &self.keys, &self.disallowed_tka)
                    .map_err(ControlError::Persist)?;
            }
        }
        if self.followup.take().is_some() {
            set_auth_url(None);
            if response.machine_authorized {
                say(format_args!("Success."));
            }
        }
        set_needs_approval(!response.machine_authorized);
        self.registered = true;
        Ok(())
    }
    async fn session(
        &mut self,
        client: &client::Client,
        carried: &mut Carried,
        login_only: bool,
        publish: &mut impl FnMut(Arc<Snapshot>) -> io::Result<()>,
    ) -> Result<(), ControlError> {
        self.register(client, carried.map.has_node())
            .await
            .map_err(|e| e.during("register"))?;
        // A map request here would replace the routes and endpoints that a running daemon reported.
        if login_only {
            return Ok(());
        }
        let key = self.keys.node_keys.private().public_key();
        if carried.identity.private_key().public_key() != key {
            carried.identity = self.identity();
        }
        self.stream(client, carried, publish)
            .await
            .map_err(|e| e.with_map(carried.map.has_node()).during("map"))
    }
    async fn stream(
        &self,
        client: &client::Client,
        carried: &mut Carried,
        publish: &mut impl FnMut(Arc<Snapshot>) -> io::Result<()>,
    ) -> Result<(), ControlError> {
        let tka_head = carried.map.tka_head_text();
        let body = self.map_request(false, carried.report.as_ref(), &tka_head);
        let update = client
            .exchange(
                Method::POST,
                "/machine/map",
                body.into(),
                None,
                MAP_UPDATE_LIMIT,
                REQUEST_TIMEOUT,
            )
            .await?;
        success("endpoint update HTTP", update.status, update.retry_after)?;
        let body = self.map_request(true, carried.report.as_ref(), &tka_head);
        let request = client.send(Method::POST, "/machine/map", body.into(), None);
        let response = client::within(REQUEST_TIMEOUT, "control map request", request).await?;
        success("map request HTTP", response.status, response.retry_after)?;
        let node_key = self.keys.node_keys.public().to_string();
        carried.map.begin_session();
        StreamingControl {
            client: client.clone(),
            map: response.body,
            identity: Arc::clone(&carried.identity),
            prepared: self,
            node_key,
            report: &mut carried.report,
            tka_retry: None,
            tka_failed: None,
            tka_backoff: &mut carried.tka_backoff,
            pings: Pings::default(),
        }
        .publish(publish, &mut carried.map)
        .await
    }
    pub fn ephemeral(&self) -> bool {
        self.state_path.is_none()
    }
}

/// As tailscaled: one try on stop, connection included.
pub const LOGOUT_WAIT: Duration = Duration::from_secs(5);

mod leave {
    use super::{
        ControlError, Method, PreparedControl, REGISTER_LIMIT, RegistrationResponse,
        capability_version, client, io, success,
    };
    /// What tailscaled sends: `time.Unix(123, 0)`.
    const PAST: &str = "1970-01-01T00:02:03Z";

    /// A node with no stored identity, the only kind that may log out: control expires any
    /// other node on this request. Made only by `PreparedControl::leaving`.
    pub(super) struct Ephemeral<'a>(&'a PreparedControl);

    impl PreparedControl {
        pub(super) fn leaving(&self, login_only: bool) -> Option<Ephemeral<'_>> {
            (self.state_path.is_none() && self.registered && !login_only).then_some(Ephemeral(self))
        }
    }

    impl Ephemeral<'_> {
        /// The committed key, never a pending renewal.
        pub(super) fn body(&self) -> Vec<u8> {
            let node = self.0;
            let mut j = super::JsonOut::default();
            j.open(None);
            j.raw("Version", &capability_version());
            j.raw(
                "NodeKey",
                &format_args!("\"{}\"", node.keys.node_keys.public()),
            );
            if let Some(nl_key) = node.nl_key() {
                j.text("NLKey", &nl_key);
            }
            node.write_host_info(&mut j, None);
            j.raw("Ephemeral", &true);
            j.text("Expiry", PAST);
            j.close();
            j.0
        }
        /// `Ok(false)`: control answered but did not expire the key.
        pub(super) async fn logout(&self, client: &client::Client) -> Result<bool, ControlError> {
            let node_key = self.0.keys.node_keys.public().to_string();
            let response = client
                .exchange(
                    Method::POST,
                    "/machine/register",
                    self.body().into(),
                    Some(&node_key),
                    REGISTER_LIMIT,
                    super::LOGOUT_WAIT,
                )
                .await?;
            success("logout HTTP", response.status, response.retry_after)?;
            // An unknown key gets a login page instead, which is never shown.
            let response: RegistrationResponse = serde_json::from_slice(&response.body)
                .map_err(|e| ControlError::Registration(ermine_core::json::diagnostic(&e)))?;
            Ok(response.node_key_expired)
        }
        pub(super) async fn leave(
            &self,
            connect: impl Future<Output = Result<(client::Client, client::Connection), ControlError>>,
        ) -> Result<bool, ControlError> {
            let attempt = async {
                let (client, connection) = connect.await?;
                ermine_core::http2::drive(connection, "control", self.logout(&client)).await
            };
            tokio::time::timeout(super::LOGOUT_WAIT, attempt)
                .await
                .unwrap_or_else(|_| {
                    let timeout = io::Error::new(io::ErrorKind::TimedOut, "logout timed out");
                    Err(timeout.into())
                })
        }
    }
}

const MAX_FRAME: usize = 4 * 1024 * 1024;
const FRAME_KEEP: usize = 16 * 1024;
const MAP_WATCHDOG: Duration = Duration::from_secs(120);
const TKA_RETRY: Duration = Duration::from_secs(30);
const TKA_RETRY_MAX: Duration = Duration::from_mins(30);
const MAX_BURST: u32 = 64;
const MAX_PINGS: usize = 4;
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
const WAITING_MAX: Duration = Duration::from_secs(30);
const RETRY_AFTER_MAX: Duration = Duration::from_mins(15);
const MOVED_RETRY: Duration = Duration::from_millis(100);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const REGISTER_LIMIT: usize = 64 * 1024;
const MAP_UPDATE_LIMIT: usize = 64 * 1024;
const LOGIN_WAIT: Duration = Duration::from_secs(600);
// Between looks at the state file for a login by another process.
const LOGIN_CHECK: Duration = Duration::from_secs(5);
const LOGIN_POLL: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Held {
    auth_url: Option<Zeroizing<String>>,
    needs_approval: bool,
}

#[cfg(not(test))]
fn held<R>(f: impl FnOnce(&mut Held) -> R) -> R {
    static HELD: std::sync::Mutex<Held> = std::sync::Mutex::new(Held {
        auth_url: None,
        needs_approval: false,
    });
    f(&mut ermine_core::small::lock(&HELD))
}
#[cfg(test)]
fn held<R>(f: impl FnOnce(&mut Held) -> R) -> R {
    thread_local! {
        static HELD: std::cell::RefCell<Held> = std::cell::RefCell::default();
    }
    HELD.with_borrow_mut(f)
}

// Not `eprintln!`, which panics when stderr takes nothing: a full tmpfs, a closed pipe.
fn say(text: fmt::Arguments<'_>) {
    use io::Write as _;
    let _ = writeln!(io::stderr().lock(), "{text}");
}

fn set_auth_url(url: Option<&Zeroizing<String>>) {
    held(|held| held.auth_url = url.cloned());
}

pub fn auth_url() -> Option<Zeroizing<String>> {
    held(|held| held.auth_url.clone())
}

fn set_needs_approval(on: bool) {
    if !held(|held| std::mem::replace(&mut held.needs_approval, on)) && on {
        tracing::warn!("registered; waiting for an admin to approve this device");
    }
    ermine_core::health::set(ermine_core::health::Warnable::NeedsApproval, on);
}

pub fn needs_approval() -> bool {
    held(|held| held.needs_approval)
}

pub fn login_state() -> Option<&'static str> {
    if auth_url().is_some() {
        Some("NeedsLogin")
    } else if needs_approval() {
        Some("NeedsMachineAuth")
    } else {
        None
    }
}
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const ZSTD_WINDOW: u64 = 8 * 1024 * 1024;
const MAX_DECODED: u64 = 16 * 1024 * 1024;
// Set by a frame that would not decode: later sessions ask for plain JSON.
static ZSTD_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn zstd_requested() -> bool {
    !ZSTD_FAILED.load(std::sync::atomic::Ordering::Relaxed)
}
/// Parses a map frame, plain or zstd, as it decodes: a router has no memory for both forms.
fn parse_frame<T: serde::de::DeserializeOwned>(frame: &[u8]) -> io::Result<T> {
    use io::Read as _;
    let error = |error: &dyn fmt::Display| invalid(format!("bad map frame: {error}"));
    let failed = |e: &dyn fmt::Display| {
        if !ZSTD_FAILED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!("control: zstd map frame failed ({e}); plain JSON from now on");
        }
        error(e)
    };
    let mut rest = frame;
    let mut codec = None;
    // One reader type, so one copy of the parser.
    let (reader, buffer): (&mut dyn io::Read, _) = if frame.starts_with(&ZSTD_MAGIC) {
        let decoder =
            ruzstd::decoding::StreamingDecoder::new_with_max_window_size(&mut rest, ZSTD_WINDOW)
                .map_err(|e| failed(&e))?;
        (codec.insert(decoder.take(MAX_DECODED)), 8192)
    } else {
        (&mut rest, 0)
    };
    // serde_json reads single bytes: from this buffer without a virtual call.
    let reader = io::BufReader::with_capacity(buffer, reader);
    let parsed = serde_json::from_reader(reader).map_err(|e| {
        if e.is_io() {
            failed(&e)
        } else {
            error(&ermine_core::json::diagnostic(&e))
        }
    })?;
    drop(codec);
    // One zstd frame per message: anything after it is not ours to ignore.
    if !rest.is_empty() {
        return Err(failed(&"bytes after the zstd frame"));
    }
    Ok(parsed)
}
#[derive(Default)]
struct FrameReader {
    buf: Vec<u8>,
}
impl FrameReader {
    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.buf.extend_from_slice(bytes);
        self.length().map(drop)
    }
    fn length(&self) -> io::Result<Option<usize>> {
        let Some(header) = self.buf.first_chunk::<4>() else {
            return Ok(None);
        };
        let len = u32::from_le_bytes(*header) as usize;
        if len == 0 || len > MAX_FRAME {
            return Err(invalid("invalid netmap frame size"));
        }
        Ok(Some(len))
    }
    fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        let Some(len) = self.length()? else {
            return Ok(None);
        };
        let Some(frame) = self.buf.get(4..4 + len) else {
            return Ok(None);
        };
        // A lone large frame takes the buffer instead of a copy.
        if self.buf.len() == 4 + len && len > FRAME_KEEP {
            let mut frame = std::mem::take(&mut self.buf);
            frame.drain(..4);
            return Ok(Some(frame));
        }
        let frame = frame.to_vec();
        self.buf.drain(..4 + len);
        if self.buf.capacity() > FRAME_KEEP && self.buf.len() <= FRAME_KEEP {
            self.buf.shrink_to(FRAME_KEEP);
        }
        Ok(Some(frame))
    }
}
struct TkaResponse {
    genesis_aum: String,
    disablement_secret: Zeroizing<String>,
    head: String,
    missing_aums: Vec<String>,
}
const TKA_RESPONSE_LIMIT: usize = 4 * 1024 * 1024;

impl StreamingControl<'_> {
    async fn side(
        &mut self,
        path: &str,
        body: Vec<u8>,
        get: bool,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let method = if get { Method::GET } else { Method::POST };
        let response = self
            .client
            .exchange(
                method,
                path,
                body.into(),
                Some(&self.node_key),
                limit,
                REQUEST_TIMEOUT,
            )
            .await?;
        success(
            &format!("{path} HTTP"),
            response.status,
            response.retry_after,
        )?;
        Ok(response.body)
    }
    async fn send_report(&mut self, tka_head: &str) -> Result<(), ControlError> {
        let body = self
            .prepared
            .map_request(false, self.report.as_ref(), tka_head);
        self.side("/machine/map", body, false, MAP_UPDATE_LIMIT)
            .await
            .map(drop)
    }
    async fn tka_call(
        &mut self,
        path: &str,
        head: &str,
        more: impl FnOnce(&mut JsonOut),
    ) -> Result<TkaResponse, ControlError> {
        let mut j = JsonOut::default();
        j.open(None);
        j.raw("Version", &capability_version());
        j.raw(
            "NodeKey",
            &format_args!("\"{}\"", self.prepared.keys.node_keys.public()),
        );
        j.text("Head", head);
        more(&mut j);
        j.close();
        let bytes = self.side(path, j.0, true, TKA_RESPONSE_LIMIT).await?;
        let flat = Zeroizing::new(ermine_core::state::flat_json(&bytes)?);
        let get = |key: &str| {
            ermine_core::state::flat_get(&flat, key)
                .unwrap_or_default()
                .to_owned()
        };
        Ok(TkaResponse {
            genesis_aum: get("GenesisAUM"),
            disablement_secret: Zeroizing::new(get("DisablementSecret")),
            head: get("Head"),
            missing_aums: flat
                .iter()
                .filter(|(p, _)| p.starts_with("MissingAUMs."))
                .map(|(_, v)| v.to_string())
                .collect(),
        })
    }
    /// Saves `authority` before adopting it: nothing is published that a restart would lose.
    fn commit_tka(
        &self,
        map: &mut netmap::Netmap,
        authority: tka::Authority,
    ) -> Result<(), ControlError> {
        if let Some(path) = &self.prepared.state_path {
            ermine_core::state::save_tka(path, authority.aums()).map_err(ControlError::Persist)?;
        }
        map.authority = Some(authority);
        Ok(())
    }
    /// The caller compares the trusted head: a later failure keeps an earlier change.
    async fn sync_tka(&mut self, map: &mut netmap::Netmap) -> Result<(), ControlError> {
        // A full map without TKAInfo says the lock is off: it may have ended while we were away.
        let Some(info) = map.tka_info().cloned() else {
            return if map.in_session() {
                self.disable_tka(map).await
            } else {
                Ok(())
            };
        };
        if info.disabled {
            return self.disable_tka(map).await;
        }
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut fresh = false;
        if map.authority.is_none() {
            if map.tka_local_disabled && !map.tka_recheck {
                return Ok(());
            }
            let response = self.tka_call("/machine/tka/bootstrap", "", |_| ()).await?;
            let genesis = ermine_core::state::base64_decode(response.genesis_aum)
                .ok_or_else(|| ControlError::Registration("invalid TKA genesis encoding".into()))?;
            let authority = tka::Authority::from_genesis(&genesis).map_err(lock_invalid)?;
            let id = authority.state_id();
            if self.prepared.disallowed_tka.contains(&id) {
                tracing::warn!(
                    "Tailnet Lock: state {id} is disallowed on this node; not enforcing it"
                );
                (map.tka_local_disabled, map.tka_recheck) = (true, false);
                return Ok(());
            }
            self.commit_tka(map, authority)?;
            map.tka_local_disabled = false;
            fresh = true;
        }
        let Some(authority) = map.authority.as_ref() else {
            return Ok(());
        };
        if authority.head_text() == info.head && !fresh {
            return Ok(());
        }
        let (head, ancestors) = authority.sync_offer();
        let offer = |j: &mut JsonOut| {
            let list = ancestors.iter().map(|s| s as &dyn fmt::Display);
            j.list("Ancestors", list, true);
        };
        let response = self
            .tka_call("/machine/tka/sync/offer", &head, offer)
            .await?;
        if response.head == head {
            return Ok(());
        }
        // Computed before informing, so control still gets our side of a fork.
        let to_send: Vec<String> = authority
            .missing_after(&response.head)
            .into_iter()
            .map(|a| b64.encode(a))
            .collect();
        let missing = response
            .missing_aums
            .iter()
            .map(ermine_core::state::base64_decode)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| ControlError::Registration("invalid AUM encoding".into()))?;
        let mut next = authority.clone();
        next.inform(&missing).map_err(lock_invalid)?;
        if next.aums().ne(authority.aums()) {
            self.commit_tka(map, next)?;
        }
        let local = map.tka_head_text();
        let send = |j: &mut JsonOut| {
            let list = to_send.iter().map(|s| s as &dyn fmt::Display);
            j.list("MissingAUMs", list, true);
            j.raw("Interactive", &false);
        };
        let response = self
            .tka_call("/machine/tka/sync/send", &local, send)
            .await?;
        if response.head != local {
            return Err(ControlError::Registration(format!(
                "Tailnet Lock head differs after sync (local {local}, control {})",
                response.head
            )));
        }
        Ok(())
    }
    /// Drops the authority only for a secret matching a disablement value, and only once durable.
    async fn disable_tka(&mut self, map: &mut netmap::Netmap) -> Result<(), ControlError> {
        let Some(authority) = map.authority.as_ref() else {
            return Ok(());
        };
        let head = authority.head_text();
        let response = self
            .tka_call("/machine/tka/bootstrap", &head, |_| ())
            .await?;
        let secret = ermine_core::state::base64_decode(response.disablement_secret.as_bytes())
            .map(Zeroizing::new)
            .ok_or_else(|| ControlError::Registration("invalid disablement secret".into()))?;
        if !authority.valid_disablement(&secret).map_err(lock_invalid)? {
            return Err(ControlError::Registration(
                "control reports Tailnet Lock disabled with an incorrect secret".into(),
            ));
        }
        if let Some(path) = &self.prepared.state_path {
            ermine_core::state::remove_tka(path).map_err(ControlError::Persist)?;
        }
        map.authority = None;
        tracing::warn!("Tailnet Lock: disabled by control");
        Ok(())
    }
    async fn wait(
        &mut self,
        deadline: Instant,
        reporter: Option<&Reporter>,
    ) -> Result<Option<bytes::Bytes>, ControlError> {
        let report = async {
            match reporter {
                Some(reporter) => reporter.submitted().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            data = self.map.data() => {
                let data = data.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "control map stream ended")
                })?;
                Ok(Some(data.map_err(client::h2_error)?))
            }
            () = tokio::time::sleep_until(deadline) => Ok(None),
            () = report => Ok(None),
        }
    }
    async fn buffered(
        &mut self,
        reader: &mut FrameReader,
    ) -> Result<Option<Vec<u8>>, ControlError> {
        loop {
            if let Some(frame) = reader.next()? {
                return Ok(Some(frame));
            }
            let polled =
                std::future::poll_fn(|cx| std::task::Poll::Ready(self.map.poll_data(cx))).await;
            let std::task::Poll::Ready(Some(data)) = polled else {
                return Ok(None);
            };
            self.take(reader, &data.map_err(client::h2_error)?)?;
        }
    }
    fn take(&mut self, reader: &mut FrameReader, data: &[u8]) -> io::Result<()> {
        reader.push(data)?;
        let _ = self.map.flow_control().release_capacity(data.len());
        Ok(())
    }
    async fn publish(
        mut self,
        publish: &mut impl FnMut(Arc<Snapshot>) -> io::Result<()>,
        map: &mut netmap::Netmap,
    ) -> Result<(), ControlError> {
        let mut reader = FrameReader::default();
        let mut last_frame = Instant::now();
        let public = self.identity.private_key().public_key();
        let reporter = self.prepared.reporter.clone();
        let mut frames = 0_u32;
        loop {
            publish_expired(map, &self.identity, publish)?;
            let fresh = reporter.as_ref().and_then(|r| r.take());
            // The peer API port is part of Hostinfo.
            let sent = SENT_PORTS.load(std::sync::atomic::Ordering::Relaxed);
            if fresh.is_some() || packed(ermine_dns::peer_ports()) != sent {
                if fresh.is_some() {
                    *self.report = fresh;
                }
                let head = map.tka_head_text();
                self.send_report(&head).await?;
            }
            let watchdog = last_frame + MAP_WATCHDOG;
            if Instant::now() >= watchdog {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "control map stream timed out",
                )
                .into());
            }
            let deadline = expiry_deadline(map).map_or(watchdog, |expiry| expiry.min(watchdog));
            let deadline = self.tka_retry.map_or(deadline, |retry| retry.min(deadline));
            let mut frame = reader.next()?;
            if frame.is_none()
                && let Some(data) = self.wait(deadline, reporter.as_deref()).await?
            {
                self.take(&mut reader, &data)?;
                frame = reader.next()?;
            }
            let mut changed = false;
            let mut burst = 0;
            while let Some(bytes) = frame.take() {
                last_frame = Instant::now();
                ermine_core::health::control_seen();
                frames = frames.wrapping_add(1);
                let applied = {
                    let _netmap = tracing::info_span!("netmap", frame = frames).entered();
                    map.apply_frame(&bytes, public)
                };
                match applied {
                    Ok(fresh) => {
                        changed |= fresh;
                        if let Some(ping) = map.ping.take() {
                            self.answer(ping);
                        }
                    }
                    Err(rejected) => {
                        // The frames before it stand: they go out before the session ends.
                        if changed {
                            self.publish_map(map, publish)?;
                        }
                        return Err(match rejected {
                            netmap::Rejected::Resync(error) => ControlError::Resync(error),
                            netmap::Rejected::Fatal(error) => ControlError::Map(error),
                        });
                    }
                }
                burst += 1;
                if burst < MAX_BURST {
                    frame = match self.buffered(&mut reader).await {
                        Ok(frame) => frame,
                        Err(error) => {
                            if changed {
                                self.publish_map(map, publish)?;
                            }
                            return Err(error);
                        }
                    };
                }
            }
            if self.lock_upkeep(publish, map, changed).await? {
                self.publish_map(map, publish)?;
            }
        }
    }
    fn answer(&mut self, ping: netmap::Ping) {
        let Pings { tasks, last } = &mut self.pings;
        while tasks.try_join_next().is_some() {}
        if ping.url == *last || tasks.len() >= MAX_PINGS {
            return;
        }
        last.clone_from(&ping.url);
        let client = self.client.clone();
        let ca_file = self.prepared.ca_file.clone();
        tasks.spawn(async move {
            let answer = async {
                if ping.noise {
                    transport::head_noise(&ping.url, &client).await
                } else {
                    let config = transport::tls_config(ca_file.as_deref())?;
                    transport::head(&ping.url, &config).await
                }
            };
            if let Err(error) = client::within(REQUEST_TIMEOUT, "control ping", answer).await {
                tracing::warn!("cannot answer a ping from control: {error}");
            }
        });
    }
    async fn lock_upkeep(
        &mut self,
        publish: &mut impl FnMut(Arc<Snapshot>) -> io::Result<()>,
        map: &mut netmap::Netmap,
        mut changed: bool,
    ) -> Result<bool, ControlError> {
        let sync = match self.tka_retry {
            Some(retry) if retry > Instant::now() => {
                changed && self.tka_failed.as_ref() != map.tka_info()
            }
            Some(_) => true,
            None => changed,
        };
        if !sync {
            return Ok(changed);
        }
        let trust = |map: &netmap::Netmap| {
            (
                map.authority.as_ref().map(tka::Authority::head),
                map.tka_local_disabled,
            )
        };
        let before = trust(map);
        let result = self.sync_tka(map).await;
        changed |= trust(map) != before;
        match result {
            Ok(()) => {
                self.tka_retry = None;
                self.tka_backoff.reset();
            }
            // The map stream itself failing ends the session, once its changes are out.
            Err(ControlError::Io(error))
                if !matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::TimedOut
                ) =>
            {
                if changed {
                    self.publish_map(map, publish)?;
                }
                return Err(error.into());
            }
            Err(error) => {
                let delay = self.tka_backoff.step();
                tracing::warn!(
                    "Tailnet Lock: sync failed: {error}; again in {} s",
                    delay.as_secs()
                );
                self.tka_retry = Some(Instant::now() + delay);
                self.tka_failed = map.tka_info().cloned();
            }
        }
        Ok(changed)
    }
    fn publish_map(
        &self,
        map: &mut netmap::Netmap,
        publish: &mut impl FnMut(Arc<Snapshot>) -> io::Result<()>,
    ) -> Result<(), ControlError> {
        publish_now(map, &self.identity, &mut |snapshot| {
            for (w, detail) in grants(&self.prepared.routable_ips, &snapshot.self_node) {
                ermine_core::health::report(w, detail.as_deref());
            }
            publish(snapshot)
        })
    }
}

#[expect(clippy::needless_pass_by_value, reason = "a map_err adapter")]
fn lock_invalid(error: io::Error) -> ControlError {
    ControlError::Registration(format!("invalid Tailnet Lock data: {error}"))
}

fn grants(
    routable: &[IpNet],
    node: &SelfInfo,
) -> [(ermine_core::health::Warnable, Option<String>); 2] {
    use ermine_core::health::Warnable;
    let missing: Vec<String> = routable
        .iter()
        .filter(|r| !node.routes_approved.iter().any(|a| a.trunc() == r.trunc()))
        .map(ToString::to_string)
        .collect();
    let routes = (!missing.is_empty()).then(|| {
        format!(
            "Advertised routes not approved yet: {}; approve them in the admin console (on headscale: `headscale nodes approve-routes`). A route another router serves as primary also shows here",
            missing.join(", ")
        )
    });
    let relay = (ermine_core::settings::relay_willing() && node.relay.allowed.is_empty()).then(|| {
        if node.relay.server {
            "Peer relay server: no peer is granted tailscale.com/cap/relay to this node, so none can use it".to_owned()
        } else {
            "Peer relay server: control sets disable-relay-server for this node".to_owned()
        }
    });
    [
        (Warnable::RoutesUnapproved, routes),
        (Warnable::RelayGrant, relay),
    ]
}

fn publish_expired(
    map: &mut netmap::Netmap,
    identity: &Arc<Identity>,
    publish: &mut impl FnMut(Arc<Snapshot>) -> io::Result<()>,
) -> Result<(), ControlError> {
    if map.unpublished()
        || map
            .expiry()
            .is_some_and(|expiry| expiry <= map.effective(SystemTime::now()))
    {
        publish_now(map, identity, publish)?;
    }
    Ok(())
}

fn publish_now(
    map: &mut netmap::Netmap,
    identity: &Arc<Identity>,
    publish: &mut impl FnMut(Arc<Snapshot>) -> io::Result<()>,
) -> Result<(), ControlError> {
    if let Some(snapshot) = map
        .snapshot(Arc::clone(identity), SystemTime::now())
        .map_err(ControlError::Map)?
    {
        publish(Arc::new(snapshot))?;
    }
    Ok(())
}

struct Carried {
    identity: Arc<Identity>,
    map: netmap::Netmap,
    report: Option<LocalReport>,
    tka_backoff: ermine_core::backoff::Backoff,
}
impl Carried {
    fn new(identity: Arc<Identity>, map: netmap::Netmap) -> Self {
        Self {
            identity,
            map,
            report: None,
            tka_backoff: ermine_core::backoff::Backoff::new(TKA_RETRY, TKA_RETRY_MAX),
        }
    }
}

struct Backoff(ermine_core::backoff::Backoff);
impl Backoff {
    fn new(min: Duration, max: Duration) -> Self {
        Self(ermine_core::backoff::Backoff::new(min, max))
    }
    fn step(&mut self, session: Duration) -> Duration {
        if session >= self.0.max() {
            self.0.reset();
        }
        ermine_core::backoff::jittered(self.0.step())
    }
}

/// A failing Followup has its own backoff, which any other error resets.
fn reconnect_delay(
    error: &ControlError,
    backoff: &mut Backoff,
    waiting: &mut Backoff,
    session: Duration,
) -> Duration {
    if matches!(error, ControlError::AwaitingLogin(_)) {
        return waiting.step(session);
    }
    waiting.0.reset();
    error.retry_delay(backoff.step(session))
}

fn expiry_deadline(map: &netmap::Netmap) -> Option<Instant> {
    let now = map.effective(SystemTime::now());
    map.expiry().and_then(|expiry| {
        Instant::now().checked_add(expiry.duration_since(now).unwrap_or_default())
    })
}

fn cancelled() -> ControlError {
    io::Error::new(io::ErrorKind::ConnectionAborted, "control cancelled").into()
}

/// The data plane keeps its last map meanwhile; only key expiry changes it.
async fn supervise(
    carried: &mut Carried,
    retry: bool,
    mut backoff: Backoff,
    publish: &mut impl FnMut(Arc<Snapshot>) -> io::Result<()>,
    cancel: &Cancellation,
    mut session: impl AsyncFnMut(
        &mut Carried,
        &mut dyn FnMut(Arc<Snapshot>) -> io::Result<()>,
    ) -> Result<(), ControlError>,
) -> Result<(), ControlError> {
    let closed = std::cell::Cell::new(false);
    let mut login = Backoff::new(RETRY_MIN, WAITING_MAX);
    loop {
        let started = Instant::now();
        // Before the epoch: a move landing in between still ends this session as a move.
        cancel.take_interrupted();
        let epoch = cancel.epoch();
        let retries = cancel.retries();
        let path = ermine_core::selection::underlay_id();
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let mut send = |snapshot| publish(snapshot).inspect_err(|_| closed.set(true));
        let result = tokio::select! {
            result = session(carried, &mut send) => result,
            () = cancel.ended(epoch) => Err(if cancel.is_cancelled() {
                cancelled()
            } else {
                io::Error::new(io::ErrorKind::ConnectionAborted, "connection dropped").into()
            }),
        };
        let Err(error) = result else { return Ok(()) };
        let waiting = matches!(error, ControlError::AwaitingLogin(_));
        if !waiting {
            ermine_core::health::control_lost();
        }
        if !(retry || waiting) || closed.get() || cancel.is_cancelled() || !error.transient() {
            return Err(error);
        }
        // Ended by an underlay move, not by control: reconnect over the new path now.
        // A dial that saw the path retired is a move too, before the move's interrupt lands.
        let retired = error.interrupted() && !path.is_current();
        let moved = cancel.take_interrupted() || retired;
        let delay = if moved {
            MOVED_RETRY
        } else {
            reconnect_delay(&error, &mut backoff, &mut login, started.elapsed())
        };
        if retired {
            tracing::info!("control: the underlay moved while connecting; reconnecting");
        } else if moved {
            tracing::info!("{error}; the underlay moved, reconnecting");
        } else if !waiting {
            tracing::warn!("{error}; reconnecting in {} ms", delay.as_millis());
        }
        let until = Instant::now() + delay;
        // A clock set during a long session says nothing about this delay.
        let retries = if started.elapsed() < RETRY_MAX {
            retries
        } else {
            cancel.retries()
        };
        loop {
            publish_expired(&mut carried.map, &carried.identity, publish)?;
            let epoch = cancel.epoch();
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            if Instant::now() >= until || cancel.take_interrupted() {
                break;
            }
            if cancel.retries() != retries {
                backoff.0.reset();
                break;
            }
            let wake = expiry_deadline(&carried.map).map_or(until, |expiry| expiry.min(until));
            tokio::select! {
                () = tokio::time::sleep_until(wake) => (),
                () = cancel.ended(epoch) => (),
                () = cancel.retried(retries) => (),
            }
        }
    }
}

/// Registers the device. Safe beside its running daemon.
pub fn login(prepared: PreparedControl) -> Result<(), ControlError> {
    sessions(prepared, true, |_| Ok(()), &Cancellation::default())
}

/// Keeps the map up to date across lost connections.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the worker owns its cancellation handle"
)]
pub fn run(
    prepared: PreparedControl,
    publish: impl FnMut(Arc<Snapshot>) -> io::Result<()>,
    cancel: Cancellation,
) -> Result<(), ControlError> {
    sessions(prepared, false, publish, &cancel)
}

fn sessions(
    mut prepared: PreparedControl,
    login_only: bool,
    mut publish: impl FnMut(Arc<Snapshot>) -> io::Result<()>,
    cancel: &Cancellation,
) -> Result<(), ControlError> {
    struct ClearAuthUrl;
    impl Drop for ClearAuthUrl {
        fn drop(&mut self) {
            set_auth_url(None);
            set_needs_approval(false);
        }
    }
    let _clear = ClearAuthUrl;
    let _control = tracing::info_span!("control", server = %prepared.origin.host).entered();
    let mut carried = Carried::new(prepared.identity(), netmap::Netmap::for_process());
    carried.map.authority = prepared.tka.take();
    let prepared = &mut prepared;
    ermine_core::rt::block_on(async {
        let result = supervise(
            &mut carried,
            !login_only,
            Backoff::new(RETRY_MIN, RETRY_MAX),
            &mut publish,
            cancel,
            async |carried, mut publish| {
                let result = async {
                    let connected = prepared.connect().await;
                    let (client, connection) = connected.map_err(|e| e.during("connect"))?;
                    let session = prepared.session(&client, carried, login_only, &mut publish);
                    ermine_core::http2::drive(connection, "control", session).await
                };
                let result = result.await;
                result.map_err(|e| {
                    if login_only {
                        prepared.still_waiting(e)
                    } else {
                        e
                    }
                })
            },
        )
        .await;
        // After a final control error too: the process is on its way out.
        if let Some(node) = prepared.leaving(login_only) {
            let started = Instant::now();
            match Box::pin(node.leave(prepared.connect())).await {
                Ok(true) => tracing::info!(
                    "ephemeral: logged out in {} ms",
                    started.elapsed().as_millis()
                ),
                Ok(false) => tracing::warn!("ephemeral: control did not confirm the logout"),
                Err(error) => tracing::warn!(
                    "ephemeral: logout failed after {} ms: {error}; control removes the device once it has been offline for a while",
                    started.elapsed().as_millis()
                ),
            }
        }
        result
    })?
}

#[doc(hidden)]
pub fn fuzz_frames(data: &[u8]) {
    let mut reader = FrameReader::default();
    for chunk in data.chunks(1500) {
        if reader.push(chunk).is_err() {
            return;
        }
        while let Ok(Some(frame)) = reader.next() {
            let _ = parse_frame::<serde_json::Value>(&frame);
        }
    }
}
#[doc(hidden)]
pub fn fuzz_map_stream(data: &[u8]) {
    ermine_core::testing::fuzz_client(data, async |ours| {
        let Ok((client, connection)) = client::handshake(ours, "control.example").await else {
            return;
        };
        let work = async {
            let update = client
                .exchange(
                    Method::POST,
                    "/machine/map",
                    b"{}".to_vec().into(),
                    None,
                    MAP_UPDATE_LIMIT,
                    REQUEST_TIMEOUT,
                )
                .await?;
            let mut stream = client
                .send(
                    Method::POST,
                    "/machine/map",
                    update.body.to_vec().into(),
                    None,
                )
                .await?;
            let mut reader = FrameReader::default();
            while let Some(data) = stream.body.data().await {
                let data = data.map_err(client::h2_error)?;
                reader.push(&data)?;
                let _ = stream.body.flow_control().release_capacity(data.len());
                while reader.next()?.is_some() {}
            }
            Ok::<_, ControlError>(())
        };
        let _ = ermine_core::http2::drive(connection, "control", work).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_written_without_a_realloc() {
        let mut j = JsonOut(Vec::with_capacity(8), false);
        j.open(None);
        j.open(Some("Auth"));
        j.secret("AuthKey", "k\u{1}");
        let room = j.0.capacity();
        j.close();
        j.close();
        assert_eq!(j.0, br#"{"Auth":{"AuthKey":"k\u0001"}}"#);
        assert_eq!(j.0.capacity(), room);
        assert!(room >= j.0.len() + 5);
    }

    #[test]
    fn unapproved_routes_are_named() {
        use ermine_core::health::Warnable;
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        let node = SelfInfo {
            routes_approved: vec![net("192.168.1.0/24")],
            ..SelfInfo::default()
        };
        let routable = [net("192.168.1.0/24"), net("0.0.0.0/0"), net("::/0")];
        let [(w, routes), _] = grants(&routable, &node);
        assert_eq!(w, Warnable::RoutesUnapproved);
        let routes = routes.unwrap();
        assert!(
            routes.contains("0.0.0.0/0, ::/0;") && !routes.contains("192.168"),
            "{routes}"
        );
        let all = SelfInfo {
            routes_approved: routable.to_vec(),
            ..SelfInfo::default()
        };
        assert!(grants(&routable, &all)[0].1.is_none());
    }

    fn retry_carried(map: netmap::Netmap) -> Carried {
        Carried::new(netmap::identity().0, map)
    }
    fn fast() -> Backoff {
        Backoff::new(Duration::from_millis(1), Duration::from_millis(4))
    }
    fn lost() -> ControlError {
        ControlError::Io(io::Error::new(io::ErrorKind::TimedOut, "lost"))
    }

    #[test]
    fn a_lost_connection_names_its_step_and_stays_retried() {
        let named = lost().during("register");
        assert_eq!(
            named.to_string(),
            "control connection failed: register: lost"
        );
        assert!(named.transient());
        let status = ControlError::Status("map request HTTP 503".into(), 503, None).during("map");
        assert_eq!(
            status.to_string(),
            "control server refused: map request HTTP 503"
        );
    }

    #[test]
    fn only_lost_connections_and_server_trouble_are_retried() {
        assert!(lost().transient());
        assert!(ControlError::Status(String::new(), 503, None).transient());
        assert!(ControlError::Status(String::new(), 429, None).transient());
        assert!(!ControlError::Status(String::new(), 401, None).transient());
        assert!(!ControlError::Registration("node key has expired".into()).transient());
        assert!(!ControlError::Map(io::Error::other("bad")).transient());
        assert!(!ControlError::Persist(io::Error::other("disk")).transient());
    }

    #[test]
    fn backoff_doubles_to_its_limit_and_resets_after_a_long_session() {
        let mut b = Backoff::new(Duration::from_millis(100), Duration::from_millis(400));
        let short = Duration::from_millis(1);
        for (want, limit) in [(100, 125), (200, 250), (400, 500), (400, 500)] {
            let got = b.step(short).as_millis();
            assert!((want..limit).contains(&got), "{got} not from {want}");
        }
        assert!(b.step(RETRY_MAX).as_millis() < 125);
    }

    #[test]
    fn retry_after_floors_the_backoff_on_429_and_503_only() {
        let status = |code, after| ControlError::Status(String::new(), code, after);
        let base = Duration::from_secs(2);
        let after = Some(Duration::from_secs(30));
        assert_eq!(
            status(429, after).retry_delay(base),
            Duration::from_secs(30)
        );
        assert_eq!(
            status(503, after).retry_delay(base),
            Duration::from_secs(30)
        );
        assert_eq!(status(503, None).retry_delay(base), base);
        assert_eq!(status(500, after).retry_delay(base), base);
        assert_eq!(
            status(429, Some(Duration::from_secs(1))).retry_delay(base),
            base
        );
        assert_eq!(
            status(503, Some(Duration::from_hours(24))).retry_delay(base),
            RETRY_AFTER_MAX
        );
    }

    use ermine_core::testing::{block_on as block, block_paused};

    #[test]
    fn supervise_stops_on_final_errors_and_keeps_going_on_lost_connections() {
        let cancel = Cancellation::default();
        let mut publish = |_: Arc<Snapshot>| Ok(());
        let mut carried = retry_carried(netmap::Netmap::default());
        let mut calls = 0;
        let result = block(supervise(
            &mut carried,
            true,
            fast(),
            &mut publish,
            &cancel,
            async |_, _| {
                calls += 1;
                match calls {
                    1 => Err(lost()),
                    2 => Err(ControlError::Status("HTTP 503".into(), 503, None)),
                    _ => Err(ControlError::Registration("node key has expired".into())),
                }
            },
        ));
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert_eq!(calls, 3);

        calls = 0;
        let result = block(supervise(
            &mut carried,
            false,
            fast(),
            &mut publish,
            &cancel,
            async |_, _| {
                calls += 1;
                Err(lost())
            },
        ));
        assert!(matches!(result, Err(ControlError::Io(_))));
        assert_eq!(calls, 1, "login reports the first failure");

        calls = 0;
        let stopping = Cancellation::default();
        let result = block(supervise(
            &mut carried,
            true,
            fast(),
            &mut publish,
            &stopping,
            async |_, _| {
                calls += 1;
                stopping.cancel();
                Err(lost())
            },
        ));
        assert!(result.is_err());
        assert_eq!(calls, 1, "shutdown ends the loop");
    }

    #[test]
    fn a_clock_set_ends_the_backoff_but_not_a_session() {
        let cancel = Cancellation::default();
        let mut publish = |_: Arc<Snapshot>| Ok(());
        let mut carried = retry_carried(netmap::Netmap::default());
        let mut calls = 0;
        let start = std::time::Instant::now();
        let nudger = cancel.clone();
        let result = block(supervise(
            &mut carried,
            true,
            Backoff::new(Duration::from_secs(30), Duration::from_secs(60)),
            &mut publish,
            &cancel,
            async |_, _| {
                calls += 1;
                match calls {
                    1 => {
                        nudger.retry_now();
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let n = nudger.clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(300));
                            n.retry_now();
                        });
                        Err(lost())
                    }
                    _ => Err(ControlError::Registration("node key has expired".into())),
                }
            },
        ));
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert_eq!(calls, 2);
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_clock_set_during_a_failing_dial_skips_its_backoff() {
        let cancel = Cancellation::default();
        let mut carried = retry_carried(netmap::Netmap::default());
        let mut calls = 0;
        let start = std::time::Instant::now();
        let result = block(supervise(
            &mut carried,
            true,
            Backoff::new(Duration::from_secs(30), Duration::from_secs(60)),
            &mut |_| Ok(()),
            &cancel,
            async |_, _| {
                calls += 1;
                if calls == 1 {
                    cancel.retry_now();
                    return Err(lost());
                }
                Err(ControlError::Registration("node key has expired".into()))
            },
        ));
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert_eq!(calls, 2);
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn an_underlay_move_reconnects_without_the_backoff() {
        let cancel = Cancellation::default();
        let mut publish = |_: Arc<Snapshot>| Ok(());
        let mut carried = retry_carried(netmap::Netmap::default());
        let slow = || Backoff::new(Duration::from_secs(30), Duration::from_secs(60));
        let mut calls = 0;
        let start = std::time::Instant::now();
        let result = block(supervise(
            &mut carried,
            true,
            slow(),
            &mut publish,
            &cancel,
            async |_, _| {
                calls += 1;
                match calls {
                    1 | 2 => {
                        cancel.interrupt();
                        Err(lost())
                    }
                    _ => Err(ControlError::Registration("node key has expired".into())),
                }
            },
        ));
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert_eq!(calls, 3);
        assert!(start.elapsed() < Duration::from_secs(5));

        calls = 0;
        let start = std::time::Instant::now();
        let result = block(supervise(
            &mut carried,
            true,
            slow(),
            &mut publish,
            &cancel,
            async |_, _| {
                calls += 1;
                match calls {
                    1 => {
                        ermine_core::selection::address_lost();
                        Err(
                            ControlError::from(io::Error::from(io::ErrorKind::Interrupted))
                                .during("connect"),
                        )
                    }
                    _ => Err(ControlError::Registration("node key has expired".into())),
                }
            },
        ));
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert_eq!(calls, 2);
        assert!(start.elapsed() < Duration::from_secs(5));

        for live in [false, true] {
            calls = 0;
            let mover = cancel.clone();
            let start = std::time::Instant::now();
            let result = block(supervise(
                &mut carried,
                true,
                slow(),
                &mut publish,
                &cancel,
                async |_, _| {
                    calls += 1;
                    if calls == 1 {
                        let mover = mover.clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(50));
                            mover.interrupt();
                        });
                        if live {
                            std::future::pending::<()>().await;
                        }
                        return Err(lost());
                    }
                    Err(ControlError::Registration("node key has expired".into()))
                },
            ));
            assert!(matches!(result, Err(ControlError::Registration(_))));
            assert_eq!(calls, 2);
            assert!(start.elapsed() < Duration::from_secs(5));
        }
    }

    #[test]
    fn stop_ends_a_session_or_its_backoff_at_once() {
        for live in [true, false] {
            let cancel = Cancellation::default();
            let stopper = cancel.clone();
            let mut publish = |_: Arc<Snapshot>| Ok(());
            let mut carried = retry_carried(netmap::Netmap::default());
            let slow = Backoff::new(Duration::from_secs(30), Duration::from_secs(60));
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                stopper.cancel();
            });
            let start = std::time::Instant::now();
            let result = block(supervise(
                &mut carried,
                true,
                slow,
                &mut publish,
                &cancel,
                async |_, _| {
                    if live {
                        std::future::pending::<()>().await;
                    }
                    Err(lost())
                },
            ));
            assert!(result.is_err());
            assert!(start.elapsed() < Duration::from_secs(5), "{live}");
        }
    }

    #[test]
    fn stop_ends_run_while_connecting() -> TestResult {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        prepared.origin = origin::Origin::parse(&format!("https://127.0.0.1:{port}"))?;
        roots::root_store(None)?;
        let cancel = Cancellation::default();
        let stopper = cancel.clone();
        let timer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            stopper.cancel();
            std::time::Instant::now()
        });
        let result = run(prepared, |_| Ok(()), cancel);
        let ended = std::time::Instant::now();
        assert!(result.is_err());
        let cancelled_at = timer.join().map_err(|_| "timer panicked")?;
        assert!(ended.saturating_duration_since(cancelled_at) < Duration::from_secs(5));
        drop(listener);
        Ok(())
    }

    #[test]
    fn an_unapproved_node_gets_no_peers_or_filter_until_approved() -> TestResult {
        let (identity, public) = netmap::identity();
        let frame = |approved: bool| {
            serde_json::to_vec(&serde_json::json!({
                "Node":{"ID":1,"MachineAuthorized":approved,"Key":public,
                    "Addresses":["100.64.0.1/32"]},
                "Peers":[{"ID":2,"MachineAuthorized":true,
                    "Key":ermine_crypto::keys::NodePublicKey::random(),
                    "Addresses":["100.64.0.2/32"]}],
                "PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}]}))
        };
        let (mut map, _) = netmap::Netmap::default().apply(&frame(false)?, public)?;
        let held = map
            .snapshot(Arc::clone(&identity), SystemTime::now())?
            .ok_or("no snapshot")?;
        assert_eq!(held.peers.len(), 0);
        assert_eq!(*held.filter, ermine_core::filter::BTreeFilter::default());
        assert_eq!(login_state(), Some("NeedsMachineAuth"));
        let (mut map, _) = map.apply(&frame(true)?, public)?;
        let approved = map
            .snapshot(identity, SystemTime::now())?
            .ok_or("no snapshot")?;
        assert_eq!(approved.peers.len(), 1);
        assert_ne!(
            *approved.filter,
            ermine_core::filter::BTreeFilter::default()
        );
        assert_eq!(login_state(), None);
        Ok(())
    }

    #[test]
    fn only_an_own_device_or_a_peer_with_internet_access_may_use_exit_dns() -> TestResult {
        let (identity, public) = netmap::identity();
        let peer = |id: u8, user: u8, tags: &[&str]| {
            serde_json::json!({"ID":id,"MachineAuthorized":true,"User":user,"Tags":tags,
                "Key":ermine_crypto::keys::NodePublicKey::random(),
                "Name":format!("n{id}.tail.ts.net."),
                "Addresses":[format!("100.64.0.{id}/32"),format!("fd7a:115c:a1e0::{id}/128")],
                "AllowedIPs":[format!("100.64.0.{id}/32"),"192.168.7.0/24"]})
        };
        let rule = |src: &str, dst: &str, port: u16| {
            serde_json::json!({"SrcIPs":[src],"IPProto":[6,17],
                "DstPorts":[{"IP":dst,"Ports":{"First":port,"Last":port}}]})
        };
        let frame = |tags: &[&str]| {
            serde_json::to_vec(&serde_json::json!({
            "Node":{"ID":1,"MachineAuthorized":true,"Key":public,"Name":"me.tail.ts.net.",
                "User":7,"Tags":tags,
                "Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"]},
            "Peers":[peer(2, 7, &[]), peer(3, 7, &["tag:server"]), peer(4, 8, &[]),
                peer(5, 8, &[]), peer(6, 8, &[]), peer(7, 8, &[]), peer(8, 7, &[])],
            "PeersChangedPatch":[{"NodeID":8,"IsJailed":true}],
            "PacketFilter":[
                rule("100.64.0.4", "0.0.0.0/5", 53), rule("fd7a:115c:a1e0::4", "2000::/3", 53),
                rule("100.64.0.5", "100.64.0.1/32", 53), rule("100.64.0.6", "0.0.0.0/5", 443),
                rule("100.64.0.8", "0.0.0.0/5", 53), rule("192.168.7.0/24", "0.0.0.0/5", 53)]}))
        };
        let asked = |tags: &[&str]| -> Result<Vec<String>, Box<dyn std::error::Error>> {
            let (mut map, _) = netmap::Netmap::default().apply(&frame(tags)?, public)?;
            let directory = map.directory();
            let snapshot = map
                .snapshot(Arc::clone(&identity), SystemTime::now())?
                .ok_or("no snapshot")?;
            let sources =
                (2..=9).flat_map(|n| [format!("100.64.0.{n}"), format!("fd7a:115c:a1e0::{n}")]);
            Ok(sources
                .chain(["192.168.7.5".into(), "::ffff:100.64.0.2".into()])
                .filter(|src| {
                    src.parse()
                        .is_ok_and(|src| snapshot.may_proxy_dns(&directory, src))
                })
                .collect())
        };
        // 2: the same user. 4: a grant to the internet. 8 is jailed, 192.168.7.5 no node.
        let own = [
            "100.64.0.2",
            "fd7a:115c:a1e0::2",
            "100.64.0.4",
            "fd7a:115c:a1e0::4",
        ];
        assert_eq!(asked(&[])?, [&own[..], &["::ffff:100.64.0.2"]].concat());
        // A tagged node has no user's devices.
        assert_eq!(asked(&["tag:exit"])?, own[2..]);
        Ok(())
    }

    #[test]
    fn only_an_exit_node_that_answers_dns_gives_its_proxy() -> TestResult {
        let (identity, public) = netmap::identity();
        let peer = |id: u8, cap: u32, routes: &[&str]| {
            let own = format!("100.64.0.{id}/32");
            let allowed: Vec<&str> = routes.iter().copied().chain([own.as_str()]).collect();
            serde_json::json!({"ID":id,"MachineAuthorized":true,"Cap":cap,
                "Key":ermine_crypto::keys::NodePublicKey::random(),
                "Name":format!("n{id}.tail.ts.net."),"Addresses":[own],"AllowedIPs":allowed,
                "Hostinfo":{"Hostname":format!("host{id}"),
                    "Services":[{"Proto":"peerapi4","Port":8080}]}})
        };
        let exit = ["0.0.0.0/0", "::/0"];
        let map = serde_json::json!({
            "Node":{"ID":1,"MachineAuthorized":true,"Key":public,"Name":"me.tail.ts.net.",
                "Addresses":["100.64.0.1/32"]},
            "Peers":[peer(2, 26, &exit), peer(3, 25, &exit), peer(4, 26, &[])]});
        let (mut map, _) = netmap::Netmap::default().apply(&serde_json::to_vec(&map)?, public)?;
        let mut snapshot = map
            .snapshot(identity, SystemTime::now())?
            .ok_or("no snapshot")?;
        let proxy = Some("100.64.0.2:8080".parse()?);
        assert_eq!(snapshot.exit_dns("100.64.0.2"), proxy);
        assert_eq!(snapshot.exit_dns("n2"), proxy);
        for other in ["100.64.0.3", "n3", "n4", "100.64.0.9", "gone", "host2"] {
            assert_eq!(snapshot.exit_dns(other), None, "{other}");
        }
        snapshot.self_node.dns_name = "me.other.ts.net.".into();
        assert!(snapshot.exit_named("n2").is_err());
        assert!(snapshot.exit_named("n2.tail.ts.net").is_ok());
        Ok(())
    }

    #[test]
    fn a_closed_mailbox_is_not_retried() -> TestResult {
        let (identity, public) = netmap::identity();
        let map = serde_json::json!({"Node":{"ID":1,"MachineAuthorized":true,"Key":public,
            "Addresses":["100.64.0.1/32"]}});
        let (mut map, _) = netmap::Netmap::default().apply(&serde_json::to_vec(&map)?, public)?;
        let snapshot = map
            .snapshot(identity, SystemTime::now())?
            .ok_or("no snapshot")?;
        let mut carried = retry_carried(netmap::Netmap::default());
        let mut publish = |_: Arc<Snapshot>| Err(io::Error::other("closed"));
        let mut calls = 0;
        let result = block(supervise(
            &mut carried,
            true,
            fast(),
            &mut publish,
            &Cancellation::default(),
            async |_, send| {
                calls += 1;
                send(Arc::new(snapshot.clone()))?;
                Ok(())
            },
        ));
        assert!(result.is_err());
        assert_eq!(calls, 1);
        Ok(())
    }

    #[test]
    fn a_peer_key_expires_while_control_is_unreachable() -> TestResult {
        let (identity, public) = netmap::identity();
        let map = serde_json::json!({"Node":{"ID":1,"MachineAuthorized":true,"Key":public,
            "Addresses":["100.64.0.1/32"]},
            "Peers":[{"ID":2,"MachineAuthorized":true,"Key":ermine_crypto::keys::NodePublicKey::random(),
            "Addresses":["100.64.0.2/32"],"KeyExpiry":"1970-01-01T00:16:50Z"}]});
        let (mut map, _) = netmap::Netmap::default().apply(&serde_json::to_vec(&map)?, public)?;
        assert_eq!(
            map.snapshot(
                Arc::clone(&identity),
                SystemTime::UNIX_EPOCH + Duration::from_secs(1000)
            )?
            .ok_or("no snapshot")?
            .peers
            .len(),
            1
        );
        let mut carried = Carried::new(identity, map);
        let mut seen = Vec::new();
        let mut publish = |s: Arc<Snapshot>| {
            seen.push(s.peers.len());
            Ok(())
        };
        let mut calls = 0;
        let result = block(supervise(
            &mut carried,
            true,
            fast(),
            &mut publish,
            &Cancellation::default(),
            async |_, _| {
                calls += 1;
                if calls == 1 {
                    Err(lost())
                } else {
                    Err(ControlError::Registration("stop".into()))
                }
            },
        ));
        assert!(result.is_err());
        assert_eq!(seen, [0]);
        Ok(())
    }

    enum Step {
        Open,
        Map(Vec<u8>),
        Reply(u16, Vec<(&'static str, String)>, Vec<u8>),
        Reset,
        Wait(Duration),
    }
    fn raw(status: u16, body: &[u8]) -> Step {
        Step::Reply(status, Vec::new(), body.to_vec())
    }
    fn reply(status: u16, body: &serde_json::Value) -> Step {
        raw(status, &serde_json::to_vec(body).unwrap_or_default())
    }
    fn map_frame(map: &serde_json::Value) -> Step {
        Step::Map(framed(&serde_json::to_vec(map).unwrap_or_default()))
    }

    type Seen = std::rc::Rc<std::cell::RefCell<String>>;

    async fn record(seen: &Seen, request: http::Request<h2::RecvStream>) {
        use std::fmt::Write as _;
        let (parts, mut body) = request.into_parts();
        let mut text = format!("{} {}\n", parts.method, parts.uri.path());
        for (name, value) in &parts.headers {
            let _ = writeln!(text, "{name}: {}", value.to_str().unwrap_or("?"));
        }
        while let Some(Ok(chunk)) = body.data().await {
            let _ = body.flow_control().release_capacity(chunk.len());
            text += &String::from_utf8_lossy(&chunk);
        }
        text.push('\n');
        seen.borrow_mut().push_str(&text);
    }

    async fn serve(io: tokio::io::DuplexStream, steps: Vec<Step>, seen: Seen) {
        type Request = (
            http::Request<h2::RecvStream>,
            h2::server::SendResponse<bytes::Bytes>,
        );
        let Ok(mut connection) = h2::server::handshake(io).await else {
            return;
        };
        let (tx, mut requests) = tokio::sync::mpsc::unbounded_channel::<Request>();
        let (finished, mut done) = tokio::sync::oneshot::channel::<()>();
        let driver = async move {
            let mut closing = false;
            loop {
                tokio::select! {
                    request = connection.accept() => match request {
                        Some(Ok(request)) => drop(tx.send(request)),
                        _ => break,
                    },
                    _ = &mut done, if !closing => {
                        connection.graceful_shutdown();
                        closing = true;
                    }
                }
            }
        };
        let script = async move {
            let mut map = None;
            for step in steps {
                if let Step::Map(bytes) = step {
                    if let Some(map) = map.as_mut() {
                        let map: &mut h2::SendStream<bytes::Bytes> = map;
                        let _ = map.send_data(bytes.into(), false);
                    }
                    continue;
                }
                if let Step::Wait(time) = step {
                    tokio::time::sleep(time).await;
                    continue;
                }
                let Some((request, mut respond)) = requests.recv().await else {
                    break;
                };
                record(&seen, request).await;
                match step {
                    Step::Open => {
                        let head = http::Response::new(());
                        map = respond.send_response(head, false).ok();
                    }
                    Step::Reply(status, headers, body) => {
                        let mut head = http::Response::builder().status(status);
                        for (name, value) in headers {
                            head = head.header(name, value);
                        }
                        let head = head.body(()).unwrap_or_default();
                        if let Ok(mut stream) = respond.send_response(head, body.is_empty())
                            && !body.is_empty()
                        {
                            let _ = stream.send_data(body.into(), true);
                        }
                    }
                    _ => respond.send_reset(h2::Reason::CANCEL),
                }
            }
            if let Some(mut map) = map {
                let _ = map.send_data(bytes::Bytes::new(), true);
            }
            let _ = finished.send(());
        };
        tokio::join!(driver, script);
    }

    fn scripted<R>(steps: Vec<Step>, work: impl AsyncFnOnce(&client::Client) -> R) -> (R, String) {
        block_paused(async {
            let (ours, theirs) = tokio::io::duplex(1 << 16);
            let seen = Seen::default();
            let server = serve(theirs, steps, std::rc::Rc::clone(&seen));
            let ours = async {
                let (client, connection) = client::handshake(ours, "control.example")
                    .await
                    .expect("handshake");
                let mut connection = std::pin::pin!(connection);
                let mut work = std::pin::pin!(work(&client));
                let mut open = true;
                loop {
                    tokio::select! {
                        result = &mut work => break result,
                        _ = &mut connection, if open => open = false,
                    }
                }
            };
            let (result, ()) = tokio::join!(ours, server);
            let text = seen.borrow().clone();
            (result, text)
        })
    }

    #[test]
    fn a_failing_followup_backs_off_until_the_state_changes() {
        let lost = || ControlError::AwaitingLogin(io::ErrorKind::ConnectionReset.into());
        let mut backoff = Backoff::new(RETRY_MIN, RETRY_MAX);
        let mut waiting = Backoff::new(RETRY_MIN, WAITING_MAX);
        let fast = Duration::from_millis(50);
        let mut step = |error: &ControlError, session| {
            reconnect_delay(error, &mut backoff, &mut waiting, session)
        };
        let secs = |d: Duration| d.as_secs();
        assert_eq!(secs(step(&lost(), fast)), 1);
        assert_eq!(secs(step(&lost(), fast)), 2);
        assert_eq!(secs(step(&lost(), fast)), 4);
        assert_eq!(secs(step(&lost(), WAITING_MAX)), 1);
        assert_eq!(secs(step(&lost(), fast)), 2);
        let other = ControlError::Io(io::ErrorKind::ConnectionReset.into());
        step(&other, fast);
        assert_eq!(secs(step(&lost(), fast)), 1);
    }

    #[test]
    fn a_lost_registration_keeps_the_auth_key() -> TestResult {
        let denied = br#"{"MachineAuthorized":false}"#;
        let mut prepared = fixture(
            Some("test-secret"),
            keys::NodeState::generate()?,
            PathBuf::new(),
        )?;
        let (result, _) = scripted(vec![raw(200, denied), Step::Reset], async |client| {
            prepared.register(client, false).await
        });
        assert!(result.is_err());
        assert!(prepared.auth_key.is_some());
        // The connection ends, or the underlay moves, while the answer is awaited.
        let steps = vec![
            raw(200, denied),
            Step::Open,
            Step::Wait(Duration::from_secs(10)),
        ];
        let (result, text) = scripted(steps, async |client| {
            tokio::time::timeout(Duration::from_secs(5), prepared.register(client, false)).await
        });
        assert!(result.is_err() && text.contains("test-secret"), "{text}");
        assert!(prepared.auth_key.is_some());
        Ok(())
    }

    #[test]
    fn a_login_address_with_terminal_codes_is_refused() -> TestResult {
        let body = br#"{"MachineAuthorized":false,"AuthURL":"https://login.test/\u001b[2J"}"#;
        let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let (result, _) = scripted(vec![raw(200, body)], async |client| {
            prepared.register(client, false).await
        });
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert!(prepared.followup.is_none());
        Ok(())
    }

    #[test]
    fn an_open_login_page_means_control_is_reached() -> TestResult {
        use ermine_core::health;
        let page = || raw(200, br#"{"AuthURL":"https://login.test/"}"#);
        let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        // A new page, then one from an earlier connection.
        for steps in [vec![page(), Step::Reset], vec![Step::Reset]] {
            health::control_seen();
            health::control_lost();
            let (result, _) = scripted(steps, async |c| prepared.register(c, false).await);
            assert!(matches!(result, Err(ControlError::AwaitingLogin(_))));
            assert!(prepared.followup.is_some());
            assert!(!health::holds(health::Warnable::ControlUnreachable));
            // The last map's time is gone, so its age cannot bring the warning back.
            assert!(!health::control_connected());
        }
        Ok(())
    }

    // In a child: its stderr is /dev/full, as the log on a full tmpfs.
    #[test]
    fn a_login_page_is_told_to_a_stderr_that_takes_nothing() -> TestResult {
        const CHILD: &str = "ERMINE_FULL_STDERR_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let name = "tests::a_login_page_is_told_to_a_stderr_that_takes_nothing";
            let full = std::fs::OpenOptions::new().write(true).open("/dev/full")?;
            let out = ermine_core::testing::self_command()?
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, "1")
                .stderr(full)
                .output()?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "{stdout}"
            );
            return Ok(());
        }
        let page = raw(200, br#"{"AuthURL":"https://login.test/"}"#);
        let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let (result, _) = scripted(vec![page, Step::Reset], async |c| {
            prepared.register(c, false).await
        });
        assert!(matches!(result, Err(ControlError::AwaitingLogin(_))));
        assert!(auth_url().is_some());
        Ok(())
    }

    #[test]
    fn a_login_awaiting_approval_goes_on_to_the_map() -> TestResult {
        let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        prepared.followup = Some(Zeroizing::new("https://login.test/".into()));
        let denied = raw(200, br#"{"MachineAuthorized":false}"#);
        let (result, _) = scripted(vec![denied], async |client| {
            prepared.register(client, false).await
        });
        assert!(result.is_ok());
        assert!(prepared.followup.is_none() && auth_url().is_none());
        assert_eq!(login_state(), Some("NeedsMachineAuth"));
        // As the Go servers write it.
        let authorized = raw(
            200,
            br#"{"User":{"ID":1},"Login":{"ID":1},"NodeKeyExpired":false,"MachineAuthorized":true,"AuthURL":"","NodeKeySignature":null,"Error":""}"#,
        );
        let (result, _) = scripted(vec![authorized], async |c| {
            prepared.register(c, false).await
        });
        assert!(result.is_ok());
        assert_eq!(login_state(), None);
        Ok(())
    }

    #[test]
    fn registration_retries_once_and_redacts_server_echo() -> TestResult {
        fn prepared(key: Option<&str>) -> io::Result<PreparedControl> {
            fixture(key, keys::NodeState::generate()?, PathBuf::new())
        }
        let registrations = |text: &str| text.matches("POST /machine/register\n").count();
        let denied = br#"{"MachineAuthorized":false,"AuthURL":"https://example.com/auth"}"#;
        let mut first = prepared(None)?;
        let (result, text) = scripted(vec![raw(200, denied), Step::Reset], async |client| {
            first.register(client, false).await
        });
        assert!(matches!(result, Err(ControlError::AwaitingLogin(_))));
        assert_eq!(registrations(&text), 2);
        assert!(text.contains("ts-lb: nodekey:"), "{text}");
        assert_eq!(
            first.followup.as_deref().map(String::as_str),
            Some("https://example.com/auth")
        );
        assert_eq!(
            auth_url().as_deref().map(String::as_str),
            Some("https://example.com/auth")
        );
        let authorized = br#"{"MachineAuthorized":true}"#;
        let (result, text) = scripted(vec![raw(200, authorized)], async |client| {
            first.register(client, false).await
        });
        assert!(result.is_ok());
        assert!(text.contains(r#""Followup":"https://example.com/auth""#));
        assert!(first.followup.is_none());
        assert!(auth_url().is_none());

        let echoed = br#"{"MachineAuthorized":false,"Error":"test-secret"}"#;
        let mut second = prepared(Some("test-secret"))?;
        let (result, text) = scripted(vec![raw(200, denied), raw(200, echoed)], async |c| {
            second.register(c, false).await
        });
        assert!(
            matches!(&result, Err(ControlError::Registration(message)) if message == "[auth key]")
        );
        assert_eq!(registrations(&text), 2);

        let malformed = br#"{"MachineAuthorized":"test-secret"}"#;
        let mut third = prepared(Some("test-secret"))?;
        let (result, text) = scripted(vec![raw(200, denied), raw(200, malformed)], async |c| {
            third.register(c, false).await
        });
        assert!(matches!(&result, Err(ControlError::Registration(message))
            if message.contains("invalid JSON (Data at line 1, column ")));
        let error = result.err().ok_or("malformed response was accepted")?;
        assert!(!error.to_string().contains("test-secret"));
        assert!(!format!("{error:?}").contains("test-secret"));
        assert_eq!(registrations(&text), 2);
        Ok(())
    }

    #[test]
    fn an_expired_key_is_replaced_by_a_login_with_a_new_one() -> TestResult {
        let t = locked_tailnet("control-renewal")?;
        let path = t.path.clone();
        let expired = || raw(200, br#"{"NodeKeyExpired":true}"#);
        let stored = || ermine_core::state::load(&path, None).map(|s| s.keys.node_keys.public());
        let old = stored()?;
        let keys = || ermine_core::state::load(&path, None).map(|s| s.keys);

        let mut held = fixture(None, keys()?, path.clone())?;
        let (result, _) = scripted(vec![expired()], async |c| held.register(c, true).await);
        assert!(result.is_err_and(|e| !e.transient()));
        assert_eq!(stored()?, old, "the running engine keeps its key");

        // Under Tailnet Lock, with a used one-off auth key: the login page still works.
        let b64 = &base64::engine::general_purpose::STANDARD;
        let signed = serde_json::json!({"NodeKeySignature": b64.encode(&t.lock.signatures[0])});
        let page = br#"{"AuthURL":"https://example.com/auth"}"#;
        let steps = vec![
            reply(200, &signed),
            raw(200, page),
            raw(200, br#"{"Error":"key test-secret was used"}"#),
            raw(200, br#"{"MachineAuthorized":true}"#),
        ];
        let mut prepared = fixture(Some("test-secret"), keys()?, path.clone())?;
        let (result, text) = scripted(steps, async |c| prepared.register(c, false).await);
        result?;
        let new = stored()?;
        assert_ne!(new, old);
        assert_eq!(prepared.keys.node_keys.public(), new);
        let renewed = format!(r#""NodeKey":"{new}","OldNodeKey":"{old}""#);
        assert_eq!(text.matches(&renewed).count(), 3, "{text}");
        assert_eq!(text.matches(r#""NodeKeySignature":""#).count(), 3, "{text}");
        assert!(text.contains(r#""Followup":"https://example.com/auth""#));
        Ok(())
    }

    #[test]
    fn a_login_is_not_spent_on_a_key_that_cannot_be_saved() -> TestResult {
        let dir = ermine_core::testing::TempDir::new("control-unwritable")?;
        let path = dir.join("missing/state.json");
        let keys = keys::NodeState::generate()?;
        let mut prepared = fixture(Some("test-secret"), keys, path)?;
        let steps = vec![
            raw(200, br#"{"NodeKeyExpired":true}"#),
            raw(200, br#"{"MachineAuthorized":true}"#),
        ];
        let (result, text) = scripted(steps, async |c| prepared.register(c, false).await);
        assert!(matches!(result, Err(ControlError::Persist(_))));
        assert_eq!(text.matches("POST /machine/register\n").count(), 1);
        assert!(prepared.renewal.is_none() && prepared.auth_key.is_some());
        Ok(())
    }

    #[test]
    fn an_extended_old_key_ends_the_login_with_a_new_one() -> TestResult {
        let page = || raw(200, br#"{"AuthURL":"https://example.com/auth"}"#);
        let expired = || raw(200, br#"{"NodeKeyExpired":true}"#);
        let authorized = || raw(200, br#"{"MachineAuthorized":true}"#);
        let waits = |p: &PreparedControl| p.renewal.is_some() && p.followup.is_some();
        let mut prepared = ephemeral(None)?;
        let old = prepared.keys.node_keys.public();
        let asked = format!(r#""NodeKey":"{old}""#);

        let steps = vec![expired(), page(), Step::Reset];
        let (result, _) = scripted(steps, async |c| prepared.register(c, false).await);
        assert!(result.is_err() && waits(&prepared));
        let new = prepared.registering_key();

        // Still expired, refused, unapproved or unanswered: the login goes on.
        for not_extended in [
            expired(),
            page(),
            raw(200, br#"{"MachineAuthorized":true,"NodeKeyExpired":true}"#),
            raw(200, br#"{"Error":"no such node"}"#),
            raw(403, b""),
            Step::Reset,
        ] {
            let steps = vec![not_extended, Step::Reset];
            let (result, text) = scripted(steps, async |c| prepared.register(c, false).await);
            assert!(matches!(result, Err(ControlError::AwaitingLogin(_))));
            assert!(waits(&prepared) && prepared.registering_key() == new);
            assert!(text.contains(&asked), "{text}");
            assert_eq!(text.matches("Followup").count(), 1, "{text}");
        }

        // The session ends while the old key is asked about.
        let steps = vec![Step::Open, Step::Wait(Duration::from_secs(10))];
        let (result, _) = scripted(steps, async |c| {
            tokio::time::timeout(Duration::from_secs(5), prepared.register(c, false)).await
        });
        assert!(result.is_err() && waits(&prepared) && prepared.registering_key() == new);

        let steps = vec![authorized(), authorized()];
        let (result, text) = scripted(steps, async |c| prepared.register(c, false).await);
        result?;
        assert!(!text.contains("Followup") && !text.contains("OldNodeKey"));
        assert_eq!(text.matches(&asked).count(), 2, "{text}");
        assert_eq!(prepared.keys.node_keys.public(), old);
        assert!(prepared.renewal.is_none() && auth_url().is_none());

        // Approved while the connection was down: the old key is no longer the node's.
        let steps = vec![expired(), page(), Step::Reset];
        let (result, _) = scripted(steps, async |c| prepared.register(c, false).await);
        assert!(result.is_err());
        let new = prepared.registering_key();
        let steps = vec![page(), authorized()];
        let (result, _) = scripted(steps, async |c| prepared.register(c, false).await);
        result?;
        assert_eq!(prepared.keys.node_keys.public(), new);
        Ok(())
    }

    #[test]
    fn a_refusal_stops_only_a_node_without_a_map() -> TestResult {
        for held in [false, true] {
            let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
            let refused = vec![raw(200, br#"{"Error":"try\nlater"}"#)];
            let (result, _) = scripted(refused, async |c| prepared.register(c, held).await);
            let error = result.err().ok_or("accepted")?;
            assert!(error.to_string().ends_with("try later"), "{error}");
            assert_eq!(error.transient(), held);

            let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
            let refused = vec![raw(404, b"")];
            let (result, _) = scripted(refused, async |c| prepared.register(c, held).await);
            assert_eq!(result.err().ok_or("accepted")?.transient(), held);

            let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
            let later = vec![("retry-after", "5".into())];
            let refused = vec![Step::Reply(403, later, Vec::new())];
            let (result, _) = scripted(refused, async |c| prepared.register(c, held).await);
            assert_eq!(result.err().ok_or("accepted")?.transient(), held);

            // A login page that expired is not asked about again.
            let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
            prepared.followup = Some(Zeroizing::new("https://example.com/auth".into()));
            let refused = vec![raw(200, br#"{"Error":"expired"}"#)];
            let (result, _) = scripted(refused, async |c| prepared.register(c, held).await);
            assert_eq!(result.err().ok_or("accepted")?.transient(), held);
            assert!(prepared.followup.is_none());

            // Nor one that was shown in this very session.
            let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
            let steps = vec![
                raw(200, br#"{"AuthURL":"https://example.com/auth"}"#),
                raw(200, br#"{"Error":"expired"}"#),
            ];
            let (result, _) = scripted(steps, async |c| prepared.register(c, held).await);
            assert_eq!(result.err().ok_or("accepted")?.transient(), held);
            assert!(prepared.followup.is_none() && auth_url().is_none());
        }
        Ok(())
    }

    #[test]
    fn a_login_beside_the_daemon_reports_no_endpoints_or_routes() -> TestResult {
        for (login_only, maps) in [(true, 0), (false, 2)] {
            let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
            let identity = prepared.identity();
            let mut carried = Carried::new(identity, netmap::Netmap::default());
            let authorized = raw(200, br#"{"MachineAuthorized":true}"#);
            let steps = vec![authorized, raw(200, b""), raw(200, b"")];
            let (result, text) = scripted(steps, async |c| {
                (prepared.session(c, &mut carried, login_only, &mut |_| Ok(()))).await
            });
            assert_eq!(result.is_ok(), login_only);
            assert_eq!(text.matches(r#""Stream":"#).count(), maps, "{text}");
        }
        Ok(())
    }

    #[test]
    fn a_login_waits_on_when_the_connection_ends() -> TestResult {
        let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let lost = || ControlError::from(io::Error::from(io::ErrorKind::UnexpectedEof));
        let proxy = || ControlError::Status("HTTP 504".into(), 504, None);
        assert!(matches!(
            prepared.still_waiting(lost()),
            ControlError::Io(_)
        ));
        prepared.followup = Some(Zeroizing::new("https://example.com/auth".into()));
        for error in [lost(), proxy()] {
            let error = prepared.still_waiting(error);
            assert!(matches!(error, ControlError::AwaitingLogin(_)));
        }
        let refused = ControlError::Registration("no".into());
        assert!(!prepared.still_waiting(refused).transient());
        Ok(())
    }

    #[test]
    fn a_login_by_another_process_ends_the_wait_for_one() -> TestResult {
        let t = locked_tailnet("control-elsewhere")?;
        let path = t.path.clone();
        let old = ermine_core::state::load(&path, None)?.keys;
        let mut waiting = fixture(None, old, path.clone())?;
        waiting.followup = Some(Zeroizing::new("https://example.com/auth".into()));
        waiting.renewal = Some(Renewal {
            node_keys: keys::NodeKeyPair::try_random()?,
            signature: None,
        });
        assert!(waiting.replaced_keys().is_none());

        let mut new = ermine_core::state::load(&path, None)?.keys;
        new.node_keys = keys::NodeKeyPair::try_random()?;
        ermine_core::state::replace_keys(&path, &new, &[])?;
        // Control never answers.
        let (result, _) = scripted(vec![Step::Open], async |c| waiting.follow(c).await);
        assert!(matches!(result, Err(ControlError::AwaitingLogin(_))));

        let done = vec![raw(200, br#"{"MachineAuthorized":true}"#)];
        let (result, text) = scripted(done, async |c| waiting.register(c, false).await);
        result?;
        let key = new.node_keys.public();
        assert!(text.contains(&format!(r#""NodeKey":"{key}""#)), "{text}");
        assert!(!text.contains("OldNodeKey"), "{text}");
        assert_eq!(waiting.keys.node_keys.public(), key);
        Ok(())
    }

    #[test]
    fn an_unusable_old_signature_does_not_stop_a_renewal() -> TestResult {
        let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        prepared.renewal = Some(Renewal {
            node_keys: keys::NodeKeyPair::try_random()?,
            signature: Some(vec![0xff; 8]),
        });
        let body = prepared.registration_body(None)?;
        let body: serde_json::Value = serde_json::from_slice(&body)?;
        assert!(body.get("NodeKeySignature").is_none());
        assert!(body.get("OldNodeKey").is_some());
        Ok(())
    }

    #[test]
    fn side_requests_keep_their_limits_status_and_retry_after() {
        let big = vec![b'x'; 40_000];
        let throttled = Step::Reply(
            429,
            vec![("retry-after", "30".into())],
            b"{\"long\":\"ignored\"}".to_vec(),
        );
        let oversized = Step::Reply(200, vec![("x-big", "y".repeat(40_000))], Vec::new());
        let steps = vec![
            raw(200, &big),
            raw(200, &big),
            throttled,
            oversized,
            raw(200, b"ok"),
        ];
        let (results, text) = scripted(steps, async |client| {
            let mut results = Vec::new();
            for limit in [40_000, 39_999, 10, 10, 10] {
                let exchange = client
                    .exchange(
                        Method::GET,
                        "/machine/tka/bootstrap",
                        b"{}".to_vec().into(),
                        Some("nodekey:00"),
                        limit,
                        REQUEST_TIMEOUT,
                    )
                    .await;
                results.push(exchange.map(|e| (e.status, e.retry_after, e.body.len())));
            }
            results
        });
        assert_eq!(results[0].as_ref().ok(), Some(&(200, None, 40_000)));
        assert_eq!(
            results[1].as_ref().err().map(io::Error::kind),
            Some(io::ErrorKind::InvalidData)
        );
        assert_eq!(
            results[2].as_ref().ok(),
            Some(&(429, Some(Duration::from_secs(30)), 0))
        );
        assert!(results[3].is_err(), "a 40 kB header block");
        assert_eq!(results[4].as_ref().ok(), Some(&(200, None, 2)));
        assert_eq!(text.matches("GET /machine/tka/bootstrap\n").count(), 5);
        assert!(text.contains("content-length: 2\n"));
    }

    #[test]
    fn an_unread_map_stream_does_not_stall_a_side_request() {
        let steps = vec![Step::Open, Step::Map(vec![0; 200_000]), raw(200, b"ok")];
        let (result, text) = scripted(steps, async |client| -> io::Result<client::Exchange> {
            let _map = client
                .send(Method::POST, "/machine/map", b"{}".to_vec().into(), None)
                .await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
            client
                .exchange(
                    Method::GET,
                    "/machine/tka/sync/offer",
                    b"{}".to_vec().into(),
                    Some("nodekey:00"),
                    10,
                    REQUEST_TIMEOUT,
                )
                .await
        });
        let exchange = result.expect("side request");
        assert_eq!(
            (exchange.status, exchange.body.as_slice()),
            (200, b"ok".as_slice())
        );
        assert_eq!(text.matches("ts-lb:").count(), 1, "{text}");
    }

    #[test]
    fn netmap_frames_reassemble_from_any_split_and_reject_bad_lengths() -> io::Result<()> {
        let bytes = [
            4_u32.to_le_bytes().as_slice(),
            b"test",
            &1_u32.to_le_bytes(),
            b"x",
        ]
        .concat();
        for split in 1..bytes.len() {
            let mut frames = FrameReader::default();
            let mut seen = Vec::new();
            for part in bytes.chunks(split) {
                frames.push(part)?;
                while let Some(frame) = frames.next()? {
                    seen.push(frame);
                }
            }
            assert_eq!(seen, [b"test".to_vec(), b"x".to_vec()], "{split}");
            assert_eq!(frames.buf, [0_u8; 0]);
        }
        let mut frames = FrameReader::default();
        frames.push(&bytes[..6])?;
        assert!(frames.next()?.is_none());
        for length in [0_u32, 4_194_305] {
            assert!(FrameReader::default().push(&length.to_le_bytes()).is_err());
        }
        let mut frames = FrameReader::default();
        let big = vec![b'x'; 200_000];
        frames.push(&200_000_u32.to_le_bytes())?;
        frames.push(&big)?;
        assert_eq!(frames.next()?, Some(big));
        assert!(frames.buf.capacity() <= FRAME_KEEP);
        Ok(())
    }

    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn plain_json_frames_pass_whatever_zstd_is() -> TestResult {
        let json = include_bytes!("../testdata/map_frame.json");
        let mut frames = FrameReader::default();
        frames.push(&framed(json))?;
        assert_eq!(frames.next()?.as_deref(), Some(&json[..]));
        Ok(())
    }

    #[test]
    fn map_request_carries_compress_only_for_the_stream() -> TestResult {
        let prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let has = |stream| -> Result<bool, Box<dyn std::error::Error>> {
            let value = serde_json::from_slice::<serde_json::Value>(
                &prepared.map_request(stream, None, ""),
            )?;
            Ok(value.get("Compress").is_some_and(|c| c == "zstd"))
        };
        assert_eq!(has(true)?, zstd_requested());
        assert!(!has(false)?);
        Ok(())
    }

    #[test]
    fn zstd_frames_decode_and_are_bounded() -> TestResult {
        let json = include_bytes!("../testdata/map_frame.json");
        let zst = include_bytes!("../testdata/map_frame.zst");
        let parse = |frame: &[u8]| parse_frame::<serde_json::Value>(frame);
        let want = serde_json::from_slice::<serde_json::Value>(json)?;
        assert_eq!(parse(json)?, want);
        assert_eq!(parse(zst)?, want);
        // Zeros are no JSON: refused at the first byte, and no codec failure.
        assert!(parse(include_bytes!("../testdata/zeros_9mib.zst")).is_err());
        assert!(zstd_requested());
        let mut bad = ZSTD_MAGIC.to_vec();
        bad.extend_from_slice(&[0xff; 16]);
        let mut huge = ZSTD_MAGIC.to_vec();
        huge.extend_from_slice(&[0x00, 0x78, 0x01, 0x00, 0x00]);
        let junk = [&zst[..], b"junk"].concat();
        let twice = [&zst[..], zst].concat();
        for frame in [&zst[..5], &zst[..zst.len() / 2], &bad, &huge, &junk, &twice] {
            ZSTD_FAILED.store(false, std::sync::atomic::Ordering::Relaxed);
            assert!(parse(frame).is_err());
            assert!(!zstd_requested());
        }
        Ok(())
    }

    type Session = (Vec<Arc<Snapshot>>, String);
    fn run_script(
        prepared: &PreparedControl,
        authority: Option<tka::Authority>,
        steps: Vec<Step>,
    ) -> Session {
        let mut snapshots = Vec::new();
        let mut map = netmap::Netmap::default();
        map.authority = authority;
        let (result, text) = streaming(prepared, steps, async |s| {
            let mut publish = |snapshot| {
                snapshots.push(snapshot);
                Ok(())
            };
            s.publish(&mut publish, &mut map).await
        });
        assert!(result.is_err(), "script ends with EOF");
        (snapshots, text)
    }
    fn streaming<R>(
        prepared: &PreparedControl,
        mut steps: Vec<Step>,
        f: impl AsyncFnOnce(StreamingControl<'_>) -> R,
    ) -> (R, String) {
        steps.insert(0, Step::Open);
        scripted(steps, async |client| {
            let response = client
                .send(Method::POST, "/machine/map", b"{}".to_vec().into(), None)
                .await
                .expect("map request");
            let identity = prepared.identity();
            let mut report = None;
            let mut tka_backoff = ermine_core::backoff::Backoff::new(TKA_RETRY, TKA_RETRY_MAX);
            f(StreamingControl {
                client: client.clone(),
                map: response.body,
                identity,
                prepared,
                node_key: prepared.keys.node_keys.public().to_string(),
                report: &mut report,
                tka_retry: None,
                tka_failed: None,
                tka_backoff: &mut tka_backoff,
                pings: Pings::default(),
            })
            .await
        })
    }

    fn small_tailnet(prepared: &PreparedControl) -> serde_json::Value {
        let peers: Vec<_> = (2..6)
            .map(|id| {
                serde_json::json!({"ID":id,"MachineAuthorized":true,
                    "Key":keys::NodePublicKey::random(),"Addresses":[format!("100.64.0.{id}/32")]})
            })
            .collect();
        serde_json::json!({"Node":{"ID":1,"Key":prepared.keys.node_keys.public(),
            "MachineAuthorized":true,"Addresses":["100.64.0.1/32"]},"Peers":peers})
    }
    fn home(id: i64, region: u16) -> Step {
        map_frame(&serde_json::json!({"PeersChangedPatch":[{"NodeID":id,"DERPRegion":region}]}))
    }
    fn homes(snapshot: &Snapshot) -> Vec<Option<u16>> {
        snapshot.peers.iter().map(|p| p.home_derp).collect()
    }

    #[test]
    fn a_ping_from_control_is_answered_once() -> TestResult {
        let prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let ping = |url: &str, types: &str| {
            map_frame(&serde_json::json!({"PingRequest":
                {"URL":format!("https://control.example{url}"),"URLIsNoise":true,"Types":types}}))
        };
        let steps = vec![
            map_frame(&small_tailnet(&prepared)),
            ping("/ping?id=1", ""),
            ping("/ping?id=1", ""),
            ping("/c2n", "c2n"),
            raw(200, b""),
            ping("/ping?id=2", ""),
            raw(200, b""),
            home(2, 7),
        ];
        let (snapshots, text) = run_script(&prepared, None, steps);
        assert_eq!(text.matches("HEAD /ping").count(), 2, "{text}");
        assert!(!text.contains("c2n"), "{text}");
        assert!(!snapshots.is_empty());
        Ok(())
    }

    #[test]
    fn a_burst_of_frames_publishes_one_map() -> TestResult {
        let prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let full = small_tailnet(&prepared);
        let mut steps = vec![map_frame(&full)];
        steps.extend((2_u16..6).map(|id| home(id.into(), 10 + id)));
        let (snapshots, _) = run_script(&prepared, None, steps);
        assert_eq!(snapshots.len(), 1, "one map for five frames");
        assert_eq!(
            homes(&snapshots[0]),
            [Some(12), Some(13), Some(14), Some(15)]
        );
        let steps = vec![
            map_frame(&full),
            Step::Wait(Duration::from_secs(1)),
            home(2, 7),
            Step::Wait(Duration::from_secs(1)),
            home(2, 8),
        ];
        let (snapshots, _) = run_script(&prepared, None, steps);
        assert_eq!(snapshots.len(), 3);
        let mut steps = vec![map_frame(&full)];
        steps.extend((1..=u16::try_from(2 * MAX_BURST)?).map(|n| home(2, n)));
        let (snapshots, _) = run_script(&prepared, None, steps);
        let seen: Vec<_> = snapshots.iter().map(|s| homes(s)[0]).collect();
        assert_eq!(seen, [Some(63), Some(127), Some(128)]);
        Ok(())
    }

    #[test]
    fn a_frame_that_cannot_be_applied_ends_the_session_and_keeps_the_map() -> TestResult {
        let prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let full = small_tailnet(&prepared);
        let bad = serde_json::json!({"PeersChangedPatch":[
            {"NodeID":3,"Endpoints":"nonsense"}]});
        let steps = vec![
            map_frame(&full),
            Step::Wait(Duration::from_secs(1)),
            home(2, 7),
            map_frame(&bad),
            home(2, 8),
        ];
        let mut snapshots = Vec::new();
        let mut map = netmap::Netmap::default();
        let (result, _) = streaming(&prepared, steps, async |s| {
            let mut publish = |snapshot: Arc<Snapshot>| {
                snapshots.push(snapshot);
                Ok(())
            };
            s.publish(&mut publish, &mut map).await
        });
        let error = result.err().ok_or("the session went on")?;
        assert!(matches!(error, ControlError::Resync(_)), "{error}");
        assert!(error.transient());
        assert_eq!(snapshots.len(), 2);
        assert_eq!(homes(&snapshots[1])[0], Some(7));
        let identity = Arc::clone(&snapshots[1].identity);
        let mut carried = Carried::new(identity, map);
        let mut published = Vec::new();
        let mut calls = 0;
        let result = block(supervise(
            &mut carried,
            true,
            fast(),
            &mut |snapshot: Arc<Snapshot>| {
                published.push(snapshot);
                Ok(())
            },
            &Cancellation::default(),
            async |carried, mut publish| {
                calls += 1;
                if calls == 1 {
                    return Err(error_like(&bad, carried));
                }
                carried.map.begin_session();
                publish_now(&mut carried.map, &carried.identity, &mut publish)?;
                Err(ControlError::Registration("done".into()))
            },
        ));
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert_eq!(calls, 2);
        assert_eq!(homes(&published[0]), homes(&snapshots[1]));
        let mut other = full.clone();
        other["Node"]["Key"] = serde_json::json!(keys::NodePublicKey::random());
        let mut map = netmap::Netmap::default();
        let (result, _) = streaming(&prepared, vec![map_frame(&other)], async |s| {
            s.publish(&mut |_| Ok(()), &mut map).await
        });
        let error = result.err().ok_or("the session went on")?;
        assert!(matches!(error, ControlError::Map(_)), "{error}");
        assert!(!error.transient());
        Ok(())
    }
    #[test]
    fn a_removed_peer_leaves_the_data_plane_when_its_session_ends_early() -> TestResult {
        let prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let identity = prepared.identity();
        let mut carried = Carried::new(identity, netmap::Netmap::default());
        let full = small_tailnet(&prepared);
        let mut peers = Vec::new();
        let mut calls = 0;
        let result = block(supervise(
            &mut carried,
            true,
            fast(),
            &mut |snapshot: Arc<Snapshot>| {
                peers.push(snapshot.peers.len());
                Ok(())
            },
            &Cancellation::default(),
            async |carried, mut publish| {
                let public = carried.identity.private_key().public_key();
                calls += 1;
                if calls > 1 {
                    return Err(ControlError::Registration("done".into()));
                }
                let applied = carried.map.apply_frame(full.to_string().as_bytes(), public);
                assert!(applied.is_ok_and(|changed| changed));
                publish_now(&mut carried.map, &carried.identity, &mut publish)?;
                // The path moves during the lock sync that follows this frame.
                let applied = (carried.map).apply_frame(br#"{"PeersRemoved":[2]}"#, public);
                assert!(applied.is_ok_and(|changed| changed));
                Err(io::Error::from(io::ErrorKind::ConnectionAborted).into())
            },
        ));
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert_eq!(peers, [4, 3]);
        Ok(())
    }
    fn error_like(frame: &serde_json::Value, carried: &mut Carried) -> ControlError {
        let public = carried.identity.private_key().public_key();
        let bytes = serde_json::to_vec(frame).unwrap_or_default();
        match carried.map.apply_frame(&bytes, public) {
            Err(netmap::Rejected::Resync(error)) => ControlError::Resync(error),
            other => ControlError::Registration(format!("{other:?}")),
        }
    }

    #[test]
    fn a_silent_map_stream_times_out() -> TestResult {
        let prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let mut map = netmap::Netmap::default();
        let (result, _) = streaming(&prepared, vec![Step::Wait(MAP_WATCHDOG * 2)], async |s| {
            s.publish(&mut |_| Ok(()), &mut map).await
        });
        assert!(
            matches!(&result, Err(ControlError::Io(e)) if e.kind() == io::ErrorKind::TimedOut),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn a_report_wakes_the_map_stream() -> TestResult {
        let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        let reporter = Arc::new(Reporter::default());
        prepared.reporter = Some(Arc::clone(&reporter));
        let mut map = netmap::Netmap::default();
        let (result, text) = streaming(
            &prepared,
            vec![reply(200, &serde_json::json!({}))],
            async |s| {
                let submit = async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    reporter.submit(LocalReport {
                        endpoints: vec![(
                            "192.0.2.9:41641".parse().unwrap_or(([0; 4], 0).into()),
                            2,
                        )],
                        ..LocalReport::default()
                    });
                };
                let mut publish = |_| Ok(());
                tokio::join!(s.publish(&mut publish, &mut map), submit).0
            },
        );
        assert!(result.is_err(), "script ends with EOF");
        assert!(
            text.contains("\"Endpoints\":[\"192.0.2.9:41641\"]"),
            "{text}"
        );
        assert!(text.contains("ts-lb: nodekey:"));
        Ok(())
    }

    fn sync_once(
        t: &LockedTailnet,
        authority: Option<tka::Authority>,
        replies: &[serde_json::Value],
    ) -> Result<(Result<(), ControlError>, netmap::Netmap), Box<dyn std::error::Error>> {
        let public = t.prepared.keys.node_keys.public();
        let (mut map, _) = netmap::Netmap::default().apply(&serde_json::to_vec(&t.map)?, public)?;
        map.authority = authority;
        let steps = replies.iter().map(|body| reply(200, body)).collect();
        let (result, _) = streaming(&t.prepared, steps, async |mut s| s.sync_tka(&mut map).await);
        Ok((result, map))
    }

    fn fixture(
        key: Option<&str>,
        keys: keys::NodeState,
        state_path: impl Into<Option<PathBuf>>,
    ) -> io::Result<PreparedControl> {
        Ok(PreparedControl {
            origin: origin::Origin::parse("https://example.com")?,
            hostname: "fixture".into(),
            auth_key: key.map(|key| Zeroizing::new(key.to_owned())),
            followup: None,
            renewal: None,
            endpoints: vec![],
            ca_file: None,
            keys,
            routable_ips: vec![],
            tags: vec![],
            reporter: None,
            state_path: state_path.into(),
            registered: false,
            tka: None,
            disallowed_tka: Vec::new(),
            wrapped: None,
            server_key: transport::KeyCache::default(),
        })
    }
    #[test]
    fn registration_request_uses_expected_wire_fields_and_redacts_config()
    -> Result<(), Box<dyn std::error::Error>> {
        let state = keys::NodeState::generate()?;
        let node = state.node_keys.public();
        let prepared = fixture(None, state, PathBuf::new())?;
        let value: serde_json::Value =
            serde_json::from_slice(&prepared.registration_body(Some("test-secret"))?)?;
        assert_eq!(value["NodeKey"], node.to_string());
        assert_eq!(value["NLKey"], prepared.nl_key().ok_or("no NL key")?);
        assert_eq!(value["Hostinfo"]["Hostname"], "fixture");
        assert_eq!(value["Version"], 152);
        assert_eq!(value["Hostinfo"]["IPNVersion"], ipn_version());
        assert_eq!(value["Hostinfo"]["OS"], "linux");
        let host = host::get();
        assert_eq!(value["Hostinfo"]["OSVersion"], host.os_version());
        assert_eq!(value["Hostinfo"]["Machine"], host.machine.as_str());
        assert!(value["Hostinfo"].get("GoArch").is_none());
        assert!(value["Hostinfo"].get("RoutableIPs").is_none());
        assert!(value["Hostinfo"].get("RequestTags").is_none());
        assert_eq!(value["Auth"]["AuthKey"], "test-secret");
        let mut tagged = ephemeral(None)?;
        tagged.tags = vec!["tag:router".into(), "tag:home-1".into()];
        for body in [
            tagged.registration_body(None)?.to_vec(),
            tagged.map_request(true, None, ""),
        ] {
            let value: serde_json::Value = serde_json::from_slice(&body)?;
            assert_eq!(
                value["Hostinfo"]["RequestTags"],
                serde_json::json!(["tag:router", "tag:home-1"])
            );
        }
        let mut node = ephemeral(None)?;
        for followup in [false, true] {
            for key in [None, Some("test-secret")] {
                node.followup = followup.then(|| Zeroizing::new("https://login.test/".into()));
                let ordinary: serde_json::Value =
                    serde_json::from_slice(&prepared.registration_body(key)?)?;
                let memory: serde_json::Value =
                    serde_json::from_slice(&node.registration_body(key)?)?;
                assert!(ordinary.get("Ephemeral").is_none() && ordinary.get("Expiry").is_none());
                assert_eq!(memory["Ephemeral"], true);
                assert!(memory.get("Expiry").is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn wrapped_auth_key_sends_a_signature_but_never_the_private_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let state = keys::NodeState::generate()?;
        let mut prepared = fixture(None, state, PathBuf::new())?;
        let (plain, wrapped) = tka::unwrap_auth_key(tka::WRAPPED_FIXTURE)?;
        prepared.wrapped = wrapped;
        let body = prepared.registration_body(Some(plain))?;
        let text = std::str::from_utf8(&body)?;
        let private = tka::WRAPPED_FIXTURE.rsplit('-').next().ok_or("fixture")?;
        assert!(!text.contains("--TL") && !text.contains(private));
        let value: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(value["Auth"]["AuthKey"], "tskey-auth-k7UagY1CNTRL-ZZZZZ");
        let sig = base64::engine::general_purpose::STANDARD
            .decode(value["NodeKeySignature"].as_str().ok_or("no signature")?)?;
        tka::check_credential_signature(&sig, &prepared.keys.node_keys.public())?;
        prepared.wrapped = None;
        let value: serde_json::Value =
            serde_json::from_slice(&prepared.registration_body(Some("plain"))?)?;
        assert!(value.get("NodeKeySignature").is_none());
        assert!(tka::unwrap_auth_key("tskey-a--TLnodash").is_err());
        assert!(tka::unwrap_auth_key("tskey-a--TL!!-AAAA").is_err());
        Ok(())
    }

    #[test]
    fn map_request_carries_routes_netinfo_endpoints_and_tka_head() -> TestResult {
        use std::sync::atomic::Ordering::Relaxed;
        let mut prepared = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        prepared.routable_ips = vec![
            "192.168.1.0/24".parse()?,
            "0.0.0.0/0".parse()?,
            "::/0".parse()?,
        ];
        prepared.endpoints = vec![
            "198.51.100.7:41641".parse()?,
            "[2001:db8::1]:41641".parse()?,
        ];
        let report = LocalReport {
            endpoints: vec![
                ("[2001:db8::1]:41641".parse()?, 2),
                ("10.0.0.2:41641".parse()?, 1),
                ("127.3.3.40:900".parse()?, 0),
            ],
            preferred_derp: 900,
            derp_latency_us: [
                ("900-v6".to_owned(), 12_345),
                ("901-v4".to_owned(), 1_500_000),
            ]
            .into(),
            mapping_varies: Some(false),
            working_ipv6: Some(true),
            working_udp: None,
            upnp: Some(false),
            pmp: None,
            pcp: Some(true),
            have_port_map: true,
        };
        let value = serde_json::from_slice::<serde_json::Value>(&prepared.map_request(
            false,
            Some(&report),
            "HEAD",
        ))?;
        assert_eq!(value["OmitPeers"], true);
        assert_eq!(value["Stream"], false);
        assert_eq!(value["TKAHead"], "HEAD");
        assert_eq!(
            value["Endpoints"],
            serde_json::json!([
                "[2001:db8::1]:41641",
                "10.0.0.2:41641",
                "127.3.3.40:900",
                "198.51.100.7:41641"
            ])
        );
        assert_eq!(value["EndpointTypes"], serde_json::json!([2, 1, 0, 5]));
        let hostinfo = &value["Hostinfo"];
        assert_eq!(
            hostinfo["RoutableIPs"],
            serde_json::json!(["192.168.1.0/24", "0.0.0.0/0", "::/0"])
        );
        assert_eq!(
            hostinfo["NetInfo"],
            serde_json::json!({"MappingVariesByDestIP": false, "WorkingIPv6": true, "UPnP": false, "PCP": true,
                "HavePortMap": true, "PreferredDERP": 900,
                "DERPLatency": {"900-v6": 0.012_345, "901-v4": 1.5}})
        );
        let plain =
            serde_json::from_slice::<serde_json::Value>(&prepared.map_request(true, None, ""))?;
        assert!(plain.get("TKAHead").is_none());
        assert!(plain["Hostinfo"].get("NetInfo").is_none());
        assert_eq!(plain["EndpointTypes"], serde_json::json!([5, 5]));
        let nl = prepared.nl_key().ok_or("no NL key")?;
        assert!(nl.starts_with("nlpub:") && nl.len() == 70);
        // The peer API: named only while it is open, and a change is seen as unsent.
        assert!(plain["Hostinfo"].get("Services").is_none());
        assert_eq!(packed(ermine_dns::peer_ports()), SENT_PORTS.load(Relaxed));
        let request = |prepared: &PreparedControl| {
            serde_json::from_slice::<serde_json::Value>(&prepared.map_request(true, None, ""))
        };
        for (ports, services) in [
            (
                (40_000, 40_001),
                serde_json::json!([{"Proto":"peerapi4","Port":40_000},
                    {"Proto":"peerapi6","Port":40_001},{"Proto":"peerapi-dns-proxy","Port":1}]),
            ),
            (
                (40_000, 0),
                serde_json::json!([{"Proto":"peerapi4","Port":40_000},
                    {"Proto":"peerapi-dns-proxy","Port":1}]),
            ),
        ] {
            ermine_dns::set_peer_ports(ports.0, ports.1);
            assert_ne!(packed(ermine_dns::peer_ports()), SENT_PORTS.load(Relaxed));
            assert_eq!(request(&prepared)?["Hostinfo"]["Services"], services);
            assert_eq!(packed(ermine_dns::peer_ports()), SENT_PORTS.load(Relaxed));
        }
        ermine_dns::set_peer_ports(0, 0);
        assert!(request(&prepared)?["Hostinfo"].get("Services").is_none());
        Ok(())
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    struct LockedTailnet {
        dir: ermine_core::testing::TempDir,
        path: PathBuf,
        prepared: PreparedControl,
        lock: tka::TestLock,
        good: keys::NodePublicKey,
        map: serde_json::Value,
    }
    fn locked_tailnet(name: &str) -> Result<LockedTailnet, Box<dyn std::error::Error>> {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let dir = ermine_core::testing::TempDir::new(name)?;
        let state_path = dir.join("state.json");
        let stored = ermine_core::state::load(&state_path, None)?;
        let prepared = fixture(None, stored.keys, state_path.clone())?;
        let me = prepared.keys.node_keys.public();
        let (good, unsigned, forged) = (
            keys::NodePublicKey::random(),
            keys::NodePublicKey::random(),
            keys::NodePublicKey::random(),
        );
        let lock = tka::test_lock(&[me, good, forged])?;
        let node = |id: i64, key: keys::NodePublicKey, last: u8, sig: Option<&Vec<u8>>| {
            serde_json::json!({"ID": id, "MachineAuthorized": true, "Key": key,
                "Addresses": [format!("100.64.0.{last}/32")], "HomeDERP": 900,
                "KeySignature": sig.map(|s| b64.encode(s))})
        };
        let mut forged_sig = lock.signatures[2].clone();
        if let Some(byte) = forged_sig.last_mut() {
            *byte ^= 1;
        }
        let map = serde_json::json!({
            "Node": node(1, me, 1, Some(&lock.signatures[0])),
            "Peers": [node(2, good, 2, Some(&lock.signatures[1])), node(3, unsigned, 3, None),
                      node(4, forged, 4, Some(&forged_sig))],
            "TKAInfo": {"Head": lock.head},
            "DERPMap": {"Regions": {"900": {"RegionID": 900, "RegionCode": "home",
                "Nodes": [{"Name": "900a", "RegionID": 900, "HostName": "derp.example", "IPv6": "2001:db8::2"}]}}},
        });
        Ok(LockedTailnet {
            dir,
            path: state_path,
            prepared,
            lock,
            good,
            map,
        })
    }

    #[test]
    fn scripted_session_sends_report_syncs_tka_and_filters_peers() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut t = locked_tailnet("control-tka")?;
        let reporter = Arc::new(Reporter::default());
        reporter.submit(LocalReport {
            endpoints: vec![("192.0.2.9:41641".parse()?, 2)],
            ..LocalReport::default()
        });
        t.prepared.reporter = Some(Arc::clone(&reporter));
        let lock = &t.lock;
        let steps = vec![
            reply(200, &serde_json::json!({})),
            map_frame(&t.map),
            reply(
                200,
                &serde_json::json!({"GenesisAUM": b64.encode(&lock.genesis)}),
            ),
            reply(
                200,
                &serde_json::json!({"Head": lock.head, "Ancestors": [],
                "MissingAUMs": [b64.encode(&lock.next)]}),
            ),
            reply(200, &serde_json::json!({"Head": lock.head})),
        ];
        let (snapshots, text) = run_script(&t.prepared, None, steps);
        let snapshot = snapshots.first().ok_or("no snapshot")?;
        let peers: Vec<_> = snapshot.peers.iter().map(|p| p.public_key).collect();
        assert_eq!(peers, [t.good]);
        assert_eq!(snapshot.peers[0].home_derp, Some(900));
        assert_eq!(
            snapshot.tka_head.map(|h| tka::base32(&h)),
            Some(lock.head.clone())
        );
        let view = snapshot.tka.as_deref().ok_or("no lock view")?;
        assert_eq!(view.head, lock.head);
        assert!(
            !view.keys.is_empty()
                && view
                    .keys
                    .iter()
                    .all(|(k, v)| k.starts_with("tlpub:") && k.len() == 70 && *v > 0)
        );
        assert_eq!(snapshot.self_node.id, 1);
        let region = snapshot.derp_map.regions.get(&900).ok_or("no region")?;
        assert_eq!(
            (
                region.code.as_str(),
                region.nodes[0].derp_port,
                region.nodes[0].stun_port
            ),
            ("home", 443, 3478)
        );
        let stored = ermine_core::state::load(&t.path, None)?;
        assert_eq!(stored.tka, [lock.genesis.clone(), lock.next.clone()]);
        for path in [
            "GET /machine/tka/bootstrap",
            "GET /machine/tka/sync/offer",
            "GET /machine/tka/sync/send",
        ] {
            assert!(text.contains(path), "{path}");
        }
        assert!(text.contains("\"Endpoints\":[\"192.0.2.9:41641\"]"));
        Ok(())
    }

    #[test]
    fn tka_changes_are_saved_before_a_failed_acknowledgement() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let t = locked_tailnet("control-tka-500")?;
        let lock = &t.lock;
        let steps = vec![
            map_frame(&t.map),
            reply(
                200,
                &serde_json::json!({"GenesisAUM": b64.encode(&lock.genesis)}),
            ),
            reply(
                200,
                &serde_json::json!({"Head": lock.head, "MissingAUMs": [b64.encode(&lock.next)]}),
            ),
            reply(500, &serde_json::json!({})),
        ];
        let (snapshots, _) = run_script(&t.prepared, None, steps);
        let snapshot = snapshots.first().ok_or("no snapshot")?;
        assert_eq!(
            snapshot.tka_head.map(|h| tka::base32(&h)),
            Some(lock.head.clone())
        );
        let stored = ermine_core::state::load(&t.path, None)?;
        assert_eq!(stored.tka, [lock.genesis.clone(), lock.next.clone()]);
        Ok(())
    }

    #[test]
    fn tka_save_failure_publishes_nothing_new() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut t = locked_tailnet("control-tka-ro")?;
        t.prepared.state_path = Some(t.dir.join("missing/state.json"));
        let lock = &t.lock;
        let steps = vec![
            map_frame(&t.map),
            reply(
                200,
                &serde_json::json!({"GenesisAUM": b64.encode(&lock.genesis)}),
            ),
        ];
        let (snapshots, text) = run_script(&t.prepared, None, steps);
        let snapshot = snapshots.first().ok_or("no snapshot")?;
        assert!(snapshot.tka_head.is_none());
        assert!(snapshot.peers.is_empty(), "locked without trusted state");
        assert!(!text.contains("/machine/tka/sync/offer"));
        Ok(())
    }

    #[test]
    fn an_ephemeral_node_adopts_and_drops_the_lock_without_a_file() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut t = locked_tailnet("control-tka-memory")?;
        t.prepared.state_path = None;
        let genesis = serde_json::json!({"GenesisAUM": b64.encode(&t.lock.genesis)});
        let (snapshots, _) = run_script(
            &t.prepared,
            None,
            vec![map_frame(&t.map), reply(200, &genesis)],
        );
        let snapshot = snapshots.first().ok_or("no snapshot")?;
        assert!(snapshot.tka_head.is_some());
        assert_eq!(
            ermine_core::state::load(&t.path, None)?.tka,
            [] as [Vec<u8>; 0]
        );

        t.map["TKAInfo"] = serde_json::json!({"Head": t.lock.head, "Disabled": true});
        let aums = [t.lock.genesis.as_slice(), t.lock.next.as_slice()];
        let authority = tka::Authority::restore(aums.into_iter())?;
        let secret = serde_json::json!({"DisablementSecret": b64.encode([1u8, 2, 3])});
        let steps = vec![map_frame(&t.map), reply(200, &secret)];
        let (snapshots, _) = run_script(&t.prepared, Some(authority), steps);
        let snapshot = snapshots.last().ok_or("no snapshot")?;
        assert!(snapshot.tka_head.is_none());
        assert_eq!(snapshot.peers.len(), 3);
        Ok(())
    }

    fn ephemeral(key: Option<&str>) -> io::Result<PreparedControl> {
        fixture(key, keys::NodeState::generate()?, None)
    }

    #[test]
    fn an_ephemeral_node_keeps_a_renewed_key_in_memory() -> TestResult {
        let mut prepared = ephemeral(None)?;
        let old = prepared.keys.node_keys.public();
        let steps = vec![
            raw(200, br#"{"NodeKeyExpired":true}"#),
            raw(200, br#"{"MachineAuthorized":true}"#),
        ];
        let (result, text) = scripted(steps, async |c| prepared.register(c, false).await);
        result?;
        assert_ne!(prepared.keys.node_keys.public(), old);
        assert_eq!(text.matches(r#""Ephemeral":true"#).count(), 2, "{text}");
        Ok(())
    }

    #[test]
    fn a_forgotten_ephemeral_node_uses_its_auth_key_again() -> TestResult {
        let page = || raw(200, br#"{"AuthURL":"https://example.com/auth"}"#);
        let authorized = || raw(200, br#"{"MachineAuthorized":true}"#);
        let mut prepared = ephemeral(Some("test-secret"))?;
        for held in [false, true] {
            let steps = vec![page(), authorized()];
            let (result, text) = scripted(steps, async |c| prepared.register(c, held).await);
            result?;
            assert!(text.contains("test-secret"), "{text}");
            assert!(!text.contains("Followup"), "{text}");
        }

        // Waiting for approval is not a reason to register again.
        let waiting = vec![raw(200, br#"{"MachineAuthorized":false}"#)];
        let (result, text) = scripted(waiting, async |c| prepared.register(c, true).await);
        result?;
        assert!(!text.contains("test-secret"), "{text}");

        // A one-off key is spent by now: the login page still works.
        let spent = raw(200, br#"{"Error":"key test-secret was used"}"#);
        let steps = vec![page(), spent, authorized()];
        let (result, text) = scripted(steps, async |c| prepared.register(c, true).await);
        result?;
        assert!(text.contains(r#""Followup":"https://example.com/auth""#));

        // A node with a stored identity needs its key only once.
        let mut stored = fixture(
            Some("test-secret"),
            keys::NodeState::generate()?,
            PathBuf::new(),
        )?;
        let steps = vec![page(), authorized()];
        let (result, _) = scripted(steps, async |c| stored.register(c, false).await);
        result?;
        assert!(stored.auth_key.is_none());
        Ok(())
    }

    #[test]
    fn a_node_in_memory_is_new_each_time_and_never_imports() -> TestResult {
        let config = |tailscaled_state| ControlConfig {
            server_url: "https://example.com".into(),
            auth_key: None,
            hostname: "fixture".into(),
            state_path: None,
            endpoints: vec![],
            ca_file: None,
            routable_ips: vec![],
            tags: vec![],
            reporter: None,
            tailscaled_state,
        };
        let one = PreparedControl::new(config(None))?;
        let two = PreparedControl::new(config(None))?;
        assert!(one.ephemeral() && two.ephemeral());
        assert_ne!(one.keys.node_keys.public(), two.keys.node_keys.public());
        assert_ne!(
            one.keys.machine_keys.public(),
            two.keys.machine_keys.public()
        );
        let dir = ermine_core::testing::TempDir::new("control-import-memory")?;
        let imported = dir.join("tailscaled.state");
        std::fs::write(&imported, b"{}")?;
        let error = PreparedControl::new(config(Some(imported))).err();
        assert!(
            error.is_some_and(|e| e.to_string().contains("needs a state file")),
            "an imported device would be logged out on stop"
        );
        Ok(())
    }

    #[test]
    fn a_restart_has_a_new_disco_key_and_the_same_node_key() -> TestResult {
        let dir = ermine_core::testing::TempDir::new("control-restart")?;
        let start = || {
            PreparedControl::new(ControlConfig {
                server_url: "https://example.com".into(),
                auth_key: None,
                hostname: "fixture".into(),
                state_path: Some(dir.join("state.json")),
                endpoints: vec![],
                ca_file: None,
                routable_ips: vec![],
                tags: vec![],
                reporter: None,
                tailscaled_state: None,
            })
        };
        let one = start()?.keys;
        let two = start()?.keys;
        assert_eq!(one.node_keys.public(), two.node_keys.public());
        assert_ne!(one.disco_keys.public(), two.disco_keys.public());
        Ok(())
    }

    #[test]
    fn only_a_registered_node_in_memory_leaves() -> TestResult {
        let mut ordinary = fixture(None, keys::NodeState::generate()?, PathBuf::new())?;
        ordinary.registered = true;
        assert!(ordinary.leaving(false).is_none());
        let mut node = ephemeral(None)?;
        assert!(node.leaving(false).is_none(), "control never knew it");
        let (result, _) = scripted(
            vec![raw(200, br#"{"MachineAuthorized":false}"#)],
            async |c| node.register(c, false).await,
        );
        result?;
        assert!(node.leaving(true).is_none(), "login only");
        assert!(node.leaving(false).is_some());
        Ok(())
    }

    #[test]
    fn the_logout_expires_the_committed_key_and_reads_the_answer() -> TestResult {
        let registrations = |text: &str| text.matches("POST /machine/register\n").count();
        let mut node = ephemeral(Some("test-secret"))?;
        let committed = node.keys.node_keys.public();
        let authorized = || raw(200, br#"{"MachineAuthorized":true}"#);
        let expired = raw(200, br#"{"NodeKeyExpired":true,"MachineAuthorized":false}"#);
        let (result, text) = scripted(vec![authorized(), expired], async |c| {
            node.register(c, false).await?;
            node.renewal = Some(Renewal {
                node_keys: keys::NodeKeyPair::try_random()?,
                signature: None,
            });
            let leaving = node.leaving(false).ok_or("not leaving")?;
            Ok::<_, Box<dyn std::error::Error>>(leaving.logout(c).await?)
        });
        assert!(result?, "control confirmed");
        assert_eq!(registrations(&text), 2, "{text}");
        let last = text
            .rsplit("POST /machine/register\n")
            .next()
            .ok_or("none")?;
        assert!(last.contains(&format!("ts-lb: {committed}")), "{last}");
        let body: serde_json::Value = serde_json::from_str(last.lines().last().ok_or("body")?)?;
        assert_eq!(body["Expiry"], "1970-01-01T00:02:03Z");
        assert_eq!(body["Ephemeral"], true);
        assert_eq!(body["NodeKey"], committed.to_string());
        for absent in ["Auth", "Followup", "OldNodeKey", "NodeKeySignature"] {
            assert!(body.get(absent).is_none(), "{absent}");
        }
        assert!(!last.contains("test-secret"));

        for answer in [
            &br#"{"AuthURL":"https://login.test/x"}"#[..],
            br#"{"MachineAuthorized":true}"#,
        ] {
            let leaving = node.leaving(false).ok_or("not leaving")?;
            let (result, _) = scripted(vec![raw(200, answer)], async |c| leaving.logout(c).await);
            assert!(!result?, "not confirmed");
        }
        Ok(())
    }

    #[test]
    fn the_logout_is_bounded() -> TestResult {
        let mut node = ephemeral(None)?;
        node.registered = true;
        let leaving = node.leaving(false).ok_or("not leaving")?;
        let (result, waited) = block_paused(async {
            let started = Instant::now();
            (
                leaving.leave(std::future::pending()).await,
                started.elapsed(),
            )
        });
        assert!(matches!(result, Err(ControlError::Io(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(waited, LOGOUT_WAIT);
        let (result, text) = scripted(
            vec![Step::Open, Step::Wait(Duration::from_secs(60))],
            async |c| {
                let started = Instant::now();
                (leaving.logout(c).await, started.elapsed())
            },
        );
        assert!(result.0.is_err());
        assert_eq!(result.1, LOGOUT_WAIT);
        assert!(text.contains("1970-01-01T00:02:03Z"));
        Ok(())
    }

    #[test]
    fn a_lock_disabled_while_away_ends_with_the_first_map() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut t = locked_tailnet("control-tka-away")?;
        t.map.as_object_mut().ok_or("map")?.remove("TKAInfo");
        let aums = [t.lock.genesis.as_slice(), t.lock.next.as_slice()];
        ermine_core::state::save_tka(&t.path, aums.into_iter())?;
        let authority = tka::Authority::restore(aums.into_iter())?;
        let steps = vec![
            map_frame(&t.map),
            reply(
                200,
                &serde_json::json!({"DisablementSecret": b64.encode([1, 2, 3])}),
            ),
        ];
        let (snapshots, _) = run_script(&t.prepared, Some(authority), steps);
        assert_eq!(snapshots.last().map(|s| s.peers.len()), Some(3));
        let stored = ermine_core::state::load(&t.path, None)?;
        assert_eq!(stored.tka, [] as [Vec<u8>; 0]);
        Ok(())
    }

    #[test]
    fn map_changes_do_not_hurry_a_failed_lock_sync() -> TestResult {
        let mut t = locked_tailnet("control-tka-hurry")?;
        t.map["TKAInfo"] = serde_json::json!({"Head": t.lock.head, "Disabled": true});
        let aums = [t.lock.genesis.as_slice(), t.lock.next.as_slice()];
        let authority = tka::Authority::restore(aums.into_iter())?;
        let failed = || reply(500, &serde_json::json!({}));
        let mut steps = vec![map_frame(&t.map), failed()];
        for i in 0..5 {
            steps.push(Step::Wait(Duration::from_secs(1)));
            steps.push(map_frame(&serde_json::json!({"PeersChangedPatch":
                [{"NodeID": 2, "Endpoints": [format!("192.0.2.1:{}", 1000 + i)]}]})));
        }
        steps.push(Step::Wait(Duration::from_secs(1)));
        steps.push(map_frame(
            &serde_json::json!({"TKAInfo": {"Head": "other", "Disabled": true}}),
        ));
        steps.push(failed());
        let (snapshots, text) = run_script(&t.prepared, Some(authority), steps);
        assert_eq!(text.matches("GET /machine/tka/bootstrap\n").count(), 2);
        assert!(
            snapshots.len() >= 6,
            "each change is out: {}",
            snapshots.len()
        );
        Ok(())
    }

    #[test]
    fn changes_before_an_unreadable_frame_are_published() -> TestResult {
        let mut t = locked_tailnet("control-bad-frame")?;
        t.map.as_object_mut().ok_or("map")?.remove("TKAInfo");
        let first = framed(&serde_json::to_vec(&t.map)?);
        let mut burst = framed(&serde_json::to_vec(
            &serde_json::json!({"PeersRemoved": [2]}),
        )?);
        burst.extend_from_slice(&u32::MAX.to_le_bytes());
        let steps = vec![Step::Map(first), Step::Map(burst)];
        let (snapshots, _) = run_script(&t.prepared, None, steps);
        assert_eq!(snapshots.last().map(|s| s.peers.len()), Some(2));
        Ok(())
    }

    #[test]
    fn tka_disablement_needs_the_right_secret_and_is_durable() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        for (secret, disabled) in [([1u8, 2, 4], false), ([1, 2, 3], true)] {
            let mut t = locked_tailnet("control-tka-off")?;
            t.map["TKAInfo"] = serde_json::json!({"Head": t.lock.head, "Disabled": true});
            let aums = [t.lock.genesis.as_slice(), t.lock.next.as_slice()];
            ermine_core::state::save_tka(&t.path, aums.into_iter())?;
            let authority = tka::Authority::restore(aums.into_iter())?;
            let steps = vec![
                map_frame(&t.map),
                reply(
                    200,
                    &serde_json::json!({"DisablementSecret": b64.encode(secret)}),
                ),
            ];
            let (snapshots, text) = run_script(&t.prepared, Some(authority), steps);
            assert!(text.contains("/machine/tka/bootstrap"));
            assert!(text.contains(&t.lock.head), "bootstrap carries our head");
            let snapshot = snapshots.last().ok_or("no snapshot")?;
            let stored = ermine_core::state::load(&t.path, None)?;
            if disabled {
                assert_eq!(snapshot.peers.len(), 3);
                assert!(snapshot.tka_head.is_none());
                assert_eq!(stored.tka, [] as [Vec<u8>; 0]);
            } else {
                assert_eq!(snapshot.peers.len(), 1);
                assert_eq!(stored.tka.len(), 2);
            }
            let warned = ermine_core::health::holds(ermine_core::health::Warnable::TailnetLock);
            assert_eq!(warned, !disabled);
        }
        Ok(())
    }

    #[test]
    fn a_local_disablement_is_checked_again_for_each_observation() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut t = locked_tailnet("control-tka-deny-again")?;
        t.prepared.disallowed_tka = vec!["7:300".into()];
        let genesis = serde_json::json!({"GenesisAUM": b64.encode(&t.lock.genesis)});
        let again = serde_json::json!({"TKAInfo": {"Head": t.lock.head}});
        let steps = vec![
            map_frame(&t.map),
            reply(200, &genesis),
            map_frame(&again),
            reply(200, &genesis),
        ];
        let (snapshots, text) = run_script(&t.prepared, None, steps);
        assert_eq!(text.matches("/machine/tka/bootstrap").count(), 2);
        assert!(!text.contains("/machine/tka/sync/offer"));
        let snapshot = snapshots.last().ok_or("no snapshot")?;
        assert_eq!(snapshot.peers.len(), 3);
        assert!(snapshot.tka_head.is_none());
        let stored = ermine_core::state::load(&t.path, None)?;
        assert_eq!(stored.tka, [] as [Vec<u8>; 0]);
        Ok(())
    }

    #[test]
    fn a_failed_check_keeps_a_local_disablement() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut t = locked_tailnet("control-tka-deny-fail")?;
        t.prepared.disallowed_tka = vec!["7:300".into()];
        let genesis = serde_json::json!({"GenesisAUM": b64.encode(&t.lock.genesis)});
        let again = serde_json::json!({"TKAInfo": {"Head": t.lock.head}});
        let steps = vec![
            map_frame(&t.map),
            reply(200, &genesis),
            map_frame(&again),
            raw(503, b""),
        ];
        let (snapshots, _) = run_script(&t.prepared, None, steps);
        let counts: Vec<usize> = snapshots.iter().map(|s| s.peers.len()).collect();
        assert_eq!(counts, [3, 3]);
        Ok(())
    }

    #[test]
    fn a_diverged_head_or_a_bad_secret_is_retried() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut t = locked_tailnet("control-tka-diverged")?;
        let genesis = t.lock.genesis.clone();
        let authority = || tka::Authority::from_genesis(&genesis);
        let (result, map) = sync_once(
            &t,
            Some(authority()?),
            &[
                serde_json::json!({"Head": "other"}),
                serde_json::json!({"Head": "other"}),
            ],
        )?;
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert!(map.authority.is_some());
        t.map["TKAInfo"]["Disabled"] = true.into();
        let secret = serde_json::json!({"DisablementSecret": b64.encode([9])});
        let (result, map) = sync_once(&t, Some(authority()?), &[secret])?;
        assert!(matches!(result, Err(ControlError::Registration(_))));
        assert!(map.authority.is_some());
        Ok(())
    }

    #[test]
    fn a_refused_disablement_secret_is_asked_for_less_and_less_often() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut t = locked_tailnet("control-tka-backoff")?;
        t.map["TKAInfo"] = serde_json::json!({"Head": t.lock.head, "Disabled": true});
        let wrong = || {
            reply(
                200,
                &serde_json::json!({"DisablementSecret": b64.encode([9])}),
            )
        };
        let steps = vec![map_frame(&t.map), wrong(), wrong(), wrong()];
        let mut map = netmap::Netmap::default();
        map.authority = Some(tka::Authority::from_genesis(&t.lock.genesis)?);
        let (elapsed, text) = streaming(&t.prepared, steps, async |s| {
            let started = Instant::now();
            let _ = s.publish(&mut |_| Ok(()), &mut map).await;
            started.elapsed()
        });
        assert_eq!(text.matches("/machine/tka/bootstrap").count(), 3);
        assert!(elapsed >= TKA_RETRY * 3, "{elapsed:?}");
        assert!(map.authority.is_some(), "the lock stays enforced");
        Ok(())
    }

    #[test]
    fn a_transport_loss_after_a_durable_lock_update_still_publishes_it() -> TestResult {
        let b64 = &base64::engine::general_purpose::STANDARD;
        let t = locked_tailnet("control-tka-eof")?;
        let authority = tka::Authority::from_genesis(&t.lock.genesis)?;
        let missing =
            serde_json::json!({"Head": t.lock.head, "MissingAUMs": [b64.encode(&t.lock.next)]});
        let steps = vec![map_frame(&t.map), reply(200, &missing)];
        let (snapshots, _) = run_script(&t.prepared, Some(authority), steps);
        let head = snapshots
            .last()
            .and_then(|s| s.tka_head)
            .map(|h| tka::base32(&h));
        assert_eq!(head, Some(t.lock.head.clone()));
        Ok(())
    }

    #[test]
    fn the_fuzz_entry_ends_on_any_server_bytes() {
        let settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
        let headers = [0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];
        for data in [
            &[][..],
            &[0],
            &[3, 1, 2, 3],
            &[[7].as_slice(), &settings, &headers].concat(),
        ] {
            fuzz_map_stream(data);
        }
    }
}
