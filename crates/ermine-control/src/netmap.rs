//! Bounded, fail-closed incremental control netmap.
use super::shared::{DerpMap, DerpNode, DerpRegion, NodeAttrs, SelfInfo};
use crate::tka;
use ermine_core::date;
use ermine_core::filter::{self, BTreeFilter, DstMatch, Rule, SrcMatch};
use ermine_core::json::{Capped, LIST_LEFT, list, map, null_empty, null_empty_map};
use ermine_core::small::invalid;
use ermine_core::state::Flat;
use ermine_crypto::keys::{
    DiscoKeyPair, DiscoPublicKey, ExportableKey, NodePrivateKey, NodePublicKey,
};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, LazyLock, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_PEERS: usize = 1024;
// Free places that are worth a new session for the peers left out.
const PEER_ROOM: usize = 64;
const MAX_NODE_ADDRESSES: usize = 64;
const SUBDOMAINS: &str = "dns-subdomain-resolve";
const MAX_NODE_ROUTES: usize = 1024;
const MAX_MAP_ROUTES: usize = 4 * 4096;
const MAX_DROPPED: usize = 64;
const MAX_NODE_TAGS: usize = 64;
const MAX_TAG_LEN: usize = 256;
const MAX_NODE_ENDPOINTS: usize = 32;
// Named filters whose skipped rules are counted.
const MAX_IGNORED: usize = 64;
const MAX_FILTER_BYTES: usize = 1024 * 1024;
const MAX_FILTER_SETS: usize = 128;
const MAX_NODE_CAPS: usize = 64;
const MAX_CAP_NAME: usize = 256;
const MAX_GRANT_BYTES: usize = 256 * 1024;
const MAX_SIGNATURE: usize = 4096;
const MAX_DERP_REGIONS: usize = 256;
const MAX_DERP_NODES: usize = 32;
const MAX_HEALTH_MESSAGES: usize = 32;
const MAX_HEALTH_BYTES: usize = 512;
const MAX_USERS: usize = 256;
const MAX_PROFILE_TEXT: usize = 128;
const MAX_OS: usize = 32;
// Of a name or an ID of a node.
const MAX_NODE_TEXT: usize = 255;
const MAX_FILTER_NAME: usize = 256;
// In all lists and maps of one frame while it is read: a few bytes of JSON make a large item.
const MAX_LIST_BYTES: usize = 16 * MAX_FILTER_BYTES;
const MAX_WIRE_NODES: usize = 2 * MAX_PEERS;
const MAX_WIRE_REMOVED: usize = 16 * MAX_PEERS;
const MAX_WIRE_USERS: usize = 4 * MAX_USERS;
// The effective clock this far above the wall clock: the wall clock went back.
const CLOCK_HELD: std::time::Duration = std::time::Duration::from_secs(1);
const LEGACY_DERP_PREFIX: &str = "127.3.3.40:";

#[derive(Debug)]
pub struct Identity {
    private_key: NodePrivateKey,
    disco_key: DiscoKeyPair,
}

impl Identity {
    pub fn new(private_key: NodePrivateKey, disco_key: DiscoKeyPair) -> Self {
        Self {
            private_key,
            disco_key,
        }
    }
    #[inline]
    pub fn private_key(&self) -> &NodePrivateKey {
        &self.private_key
    }
    #[inline]
    pub fn disco_key(&self) -> &DiscoKeyPair {
        &self.disco_key
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // Independent control restrictions and DNS capability.
pub struct Node {
    // Shared with snapshots and the directory: a patch that leaves one alone keeps its allocation.
    peer: Arc<super::Peer>,
    info: Arc<NodeInfo>,
    dns_port: Option<u16>,
    dns_service: bool,
    restrictions: Restrictions,
    key_signature: Option<Vec<u8>>,
    truncated: bool,
    // Tailnet Lock: control grants such peers peer-API access only.
    unsigned_peer_api_only: bool,
    cap: i64,
    // From the CapMap, which a patch replaces, and from Capabilities, which stay.
    caps: PeerCaps,
    legacy_caps: PeerCaps,
    // The CapMap's names, for `cap:` sources in access rules.
    cap_names: Box<[Box<str>]>,
    hybrid_old: bool,
    stable_tailnet_id: String,
    attrs: NodeAttrs,
}

#[derive(Debug, Clone)]
struct Restrictions {
    authorized: bool,
    expired: bool,
}

#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
struct PeerCaps {
    no_relay_client: bool,
    no_relay_server: bool,
    no_hybrid: bool,
    subdomains: bool,
}

impl PeerCaps {
    fn of(has: impl Fn(&str) -> bool) -> Self {
        Self {
            no_relay_client: has("disable-relay-client") || has("only-tcp-443"),
            no_relay_server: has("disable-relay-server"),
            no_hybrid: has(super::hybrid::DISABLE),
            subdomains: has(SUBDOMAINS),
        }
    }
}

fn cap_names(caps: Caps) -> Box<[Box<str>]> {
    caps.into_iter()
        .filter(|name| name.len() <= MAX_CAP_NAME)
        .take(MAX_NODE_CAPS)
        .map(String::into_boxed_str)
        .collect()
}

impl Node {
    // What the peer has from its capabilities.
    fn settle(&mut self) {
        let peer = Arc::make_mut(&mut self.peer);
        peer.hybrid = super::HybridSupport::of(
            self.cap,
            self.caps.no_hybrid || self.legacy_caps.no_hybrid,
            self.hybrid_old,
        );
        peer.dns_proxy = self.dns_port.filter(|_| self.cap >= 26 || self.dns_service);
        peer.subdomains = self.caps.subdomains || self.legacy_caps.subdomains;
    }

    fn no_relay_client(&self) -> bool {
        self.caps.no_relay_client || self.legacy_caps.no_relay_client
    }

    fn no_relay_server(&self) -> bool {
        self.caps.no_relay_server || self.legacy_caps.no_relay_server
    }

    fn usable(&self, now: SystemTime) -> bool {
        self.restrictions.authorized
            && !self.restrictions.expired
            && !self.unsigned_peer_api_only
            && self.peer.key_expiry.is_none_or(|expiry| expiry > now)
    }
}

fn signature(value: Option<&str>) -> Option<Vec<u8>> {
    let value = value.filter(|v| !v.is_empty())?;
    // A malformed signature is kept empty so that Tailnet Lock refuses it.
    if value.len() > MAX_SIGNATURE.div_ceil(3) * 4 {
        return Some(Vec::new());
    }
    let mut bytes = ermine_core::state::base64_decode(value)
        .filter(|b| b.len() <= MAX_SIGNATURE)
        .unwrap_or_default();
    bytes.shrink_to(MAX_SIGNATURE);
    Some(bytes)
}

fn region(id: i64) -> Option<u16> {
    u16::try_from(id).ok().filter(|&id| id != 0)
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WireHostinfo {
    hostname: String,
    #[serde(rename = "OS")]
    os: String,
    #[serde(deserialize_with = "list")]
    services: Option<Vec<WireService>>,
    #[serde(rename = "IPNVersion")]
    ipn_version: String,
}
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WireService {
    proto: String,
    port: u16,
}

#[derive(Default)]
struct WireEndpoints(Vec<SocketAddr>);

impl<'de> Deserialize<'de> for WireEndpoints {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Endpoints;
        impl<'de> serde::de::Visitor<'de> for Endpoints {
            type Value = WireEndpoints;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of endpoints")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut endpoints = Vec::new();
                // Another node's client wrote them: a bad one must not refuse the map.
                while let Some(endpoint) = seq.next_element::<String>()? {
                    if endpoints.len() < MAX_NODE_ENDPOINTS
                        && let Ok(endpoint) = endpoint.parse()
                    {
                        endpoints.push(endpoint);
                    }
                }
                endpoints.shrink_to(MAX_NODE_ENDPOINTS);
                Ok(WireEndpoints(endpoints))
            }
        }
        d.deserialize_seq(Endpoints)
    }
}

type Caps = BTreeSet<String>;

#[allow(clippy::zero_sized_map_values)] // Only the names in a CapMap matter.
fn cap_patch<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Caps>, D::Error> {
    let names = |caps: BTreeMap<_, serde::de::IgnoredAny>| caps.into_keys().collect();
    Ok(map(d)?.map(names))
}
fn cap_set<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Caps, D::Error> {
    Ok(cap_patch(d)?.unwrap_or_default())
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WireNode {
    #[serde(rename = "ID")]
    id: i64,
    // Control sends null to a node it will not serve, with the reason in Health.
    #[serde(deserialize_with = "null_empty")]
    addresses: Vec<IpNet>,
    key: NodePublicKey,
    key_expiry: Option<String>,
    disco_key: Option<DiscoPublicKey>,
    #[serde(rename = "AllowedIPs", deserialize_with = "list")]
    allowed_ips: Option<Vec<IpNet>>,
    endpoints: WireEndpoints,
    machine_authorized: Option<bool>,
    expired: bool,
    is_jailed: bool,
    #[serde(rename = "SelfNodeV4MasqAddrForThisPeer")]
    alias4: Option<std::net::Ipv4Addr>,
    #[serde(rename = "SelfNodeV6MasqAddrForThisPeer")]
    alias6: Option<std::net::Ipv6Addr>,
    #[serde(rename = "UnsignedPeerAPIOnly")]
    unsigned_peer_api_only: bool,
    name: String,
    hostinfo: Option<WireHostinfo>,
    #[serde(rename = "HomeDERP")]
    home_derp: i64,
    #[serde(rename = "DERP")]
    legacy_derp: String,
    key_signature: Option<String>,
    #[serde(deserialize_with = "null_empty")]
    primary_routes: Vec<IpNet>,
    #[serde(deserialize_with = "list")]
    tags: Option<Vec<String>>,
    cap: i64,
    #[serde(deserialize_with = "null_empty")]
    capabilities: Vec<String>,
    #[serde(rename = "StableID")]
    stable_id: String,
    #[serde(rename = "StableTailnetID")]
    stable_tailnet_id: String,
    #[serde(deserialize_with = "cap_set")]
    cap_map: Caps,
    user: i64,
    created: Option<String>,
    last_seen: Option<String>,
    online: Option<bool>,
}
impl WireNode {
    fn check_self(&self) -> io::Result<()> {
        if self.expired || self.is_jailed {
            return Err(invalid("local node is expired or jailed"));
        }
        Ok(())
    }
    fn has_cap(&self, name: &str) -> bool {
        self.cap_map.contains(name) || self.capabilities.iter().any(|c| c == name)
    }
    fn into_node(mut self) -> io::Result<Node> {
        let caps = PeerCaps::of(|name| self.cap_map.contains(name));
        let legacy_caps = PeerCaps::of(|name| self.capabilities.iter().any(|c| c == name));
        let attrs = NodeAttrs {
            disable_cgnat_drop: self.has_cap("disable-linux-cgnat-drop-rule"),
            disable_udp_gro: self.has_cap("disable-udp-gro"),
            disable_udp_gso: self.has_cap("disable-udp-gso"),
            disable_tun_udp_gro: self.has_cap("disable-tun-udp-gro"),
            disable_tun_tcp_gro: self.has_cap("disable-tun-tcp-gro"),
            never_gso_equal_tail: self.has_cap("never-gso-equal-tail"),
            force_magicdns_ipv4_only: self.has_cap("force-register-magicdns-ipv4-only"),
            magicdns_aaaa: self.has_cap("magicdns-aaaa"),
            subdomains: self.has_cap(SUBDOMAINS),
        };
        if self.addresses.len() > MAX_NODE_ADDRESSES
            || self.addresses.iter().any(|address| {
                address.addr().is_unspecified()
                    || address.prefix_len() != if address.addr().is_ipv4() { 32 } else { 128 }
            })
        {
            return Err(invalid("invalid or excessive node addresses"));
        }
        ermine_core::small::sort(&mut self.addresses);
        self.addresses.dedup();
        self.addresses.shrink_to(MAX_NODE_ADDRESSES);
        let mut routes = self.allowed_ips.unwrap_or_else(|| self.addresses.clone());
        let mut truncated = cap_routes(&mut routes, MAX_NODE_ROUTES);
        truncated |= cap_routes(&mut self.primary_routes, MAX_NODE_ROUTES);
        let mut tags = self.tags.unwrap_or_default();
        tags.retain(|t| t.len() <= MAX_TAG_LEN);
        tags.truncate(MAX_NODE_TAGS);
        tags.shrink_to(MAX_NODE_TAGS);
        let home_derp = region(self.home_derp).or_else(|| {
            self.legacy_derp
                .strip_prefix(LEGACY_DERP_PREFIX)
                .and_then(|n| n.parse().ok())
                .and_then(region)
        });
        let mut info = self.hostinfo.unwrap_or_default();
        cut(&mut info.os, MAX_OS);
        cut(&mut info.hostname, MAX_NODE_TEXT);
        cut(&mut self.name, MAX_NODE_TEXT);
        cut(&mut self.stable_id, MAX_NODE_TEXT);
        cut(&mut self.stable_tailnet_id, MAX_NODE_TEXT);
        let services = info.services.as_deref().unwrap_or_default();
        let port = |proto: &str| {
            let service = services.iter().find(|s| s.proto == proto && s.port != 0);
            service.map(|s| s.port)
        };
        let dns_port = port("peerapi4");
        let dns_service = port("peerapi-dns-proxy").is_some();
        let key_expiry = parse_expiry(self.key_expiry.as_deref())?;
        let mut node = Node {
            peer: Arc::new(super::Peer {
                id: self.id,
                public_key: self.key,
                disco_key: self.disco_key,
                addresses: self.addresses,
                allowed_ips: routes,
                endpoints: self.endpoints.0,
                // As tailscaled: no persistent keepalive, so an idle peer stays silent.
                // Exits keep their own probe.
                keepalive_secs: 0,
                home_derp,
                key_expiry,
                primary_routes: self.primary_routes,
                name: self.name,
                host: info.hostname,
                tags,
                dns_proxy: None,
                subdomains: false,
                jailed: self.is_jailed,
                self_alias: (self.alias4, self.alias6),
                hybrid: super::HybridSupport::default(),
            }),
            info: Arc::new(NodeInfo {
                stable_id: self.stable_id,
                user: self.user,
                os: info.os,
                // Status only: a bad time is unknown, not a bad peer.
                created: parse_expiry(self.created.as_deref()).ok().flatten(),
                online: self.online,
                last_seen: parse_expiry(self.last_seen.as_deref()).ok().flatten(),
                key_expiry,
            }),
            dns_port,
            dns_service,
            restrictions: Restrictions {
                // Tailscale SaaS omits it on peers; only an explicit false hides one.
                authorized: self.machine_authorized != Some(false),
                expired: self.expired,
            },
            key_signature: signature(self.key_signature.as_deref()),
            truncated,
            unsigned_peer_api_only: self.unsigned_peer_api_only,
            cap: self.cap,
            caps,
            legacy_caps,
            cap_names: cap_names(self.cap_map),
            hybrid_old: super::hybrid::older_than_1_105(&info.ipn_version),
            stable_tailnet_id: self.stable_tailnet_id,
            attrs,
        };
        node.settle();
        Ok(node)
    }
}
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WirePatch {
    cap: i64,
    #[serde(rename = "NodeID")]
    id: i64,
    key: Option<NodePublicKey>,
    key_expiry: Option<String>,
    disco_key: Option<DiscoPublicKey>,
    endpoints: Option<WireEndpoints>,
    machine_authorized: Option<bool>,
    #[serde(deserialize_with = "bool_patch")]
    expired: Option<bool>,
    #[serde(deserialize_with = "bool_patch")]
    is_jailed: Option<bool>,
    #[serde(rename = "DERPRegion")]
    derp_region: i64,
    key_signature: Option<String>,
    online: Option<bool>,
    last_seen: Option<String>,
    #[serde(deserialize_with = "cap_patch")]
    cap_map: Option<Caps>,
}
fn bool_patch<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

impl WirePatch {
    // Only status reads presence: such a patch needs no new map.
    fn presence_only(&self) -> bool {
        self.cap == 0
            && self.key.is_none()
            && self.key_expiry.is_none()
            && self.disco_key.is_none()
            && self.endpoints.is_none()
            && self.machine_authorized.is_none()
            && self.expired.is_none()
            && self.is_jailed.is_none()
            && self.derp_region == 0
            && self.key_signature.is_none()
            && self.cap_map.is_none()
    }
    fn apply(self, node: &mut Node) -> io::Result<()> {
        if self.online.is_some() || self.last_seen.is_some() {
            let info = Arc::make_mut(&mut node.info);
            info.online = self.online.or(info.online);
            if self.last_seen.is_some() {
                info.last_seen = parse_expiry(self.last_seen.as_deref()).ok().flatten();
            }
        }
        if self.presence_only() {
            return Ok(());
        }
        if self.cap != 0 {
            node.cap = self.cap;
        }
        if let Some(caps) = self.cap_map {
            node.caps = PeerCaps::of(|name| caps.contains(name));
            node.cap_names = cap_names(caps);
        }
        if let Some(authorized) = self.machine_authorized {
            node.restrictions.authorized = authorized;
        }
        if let Some(expired) = self.expired {
            node.restrictions.expired = expired;
        }
        let peer = Arc::make_mut(&mut node.peer);
        if let Some(jailed) = self.is_jailed {
            peer.jailed = jailed;
        }
        if let Some(key) = self.key {
            peer.public_key = key;
        }
        if let Some(expiry) = self.key_expiry {
            peer.key_expiry = parse_expiry(Some(&expiry))?;
            Arc::make_mut(&mut node.info).key_expiry = peer.key_expiry;
        }
        if let Some(key) = self.disco_key {
            peer.disco_key = Some(key);
        }
        if let Some(WireEndpoints(endpoints)) = self.endpoints {
            peer.endpoints = endpoints;
        }
        if let Some(region) = region(self.derp_region) {
            peer.home_derp = Some(region);
        }
        if self.key_signature.is_some() {
            node.key_signature = signature(self.key_signature.as_deref());
        }
        node.settle();
        Ok(())
    }
}
fn cut(text: &mut String, max: usize) {
    text.truncate(text.floor_char_boundary(max));
    text.shrink_to(max);
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct UserProfile {
    #[serde(rename = "ID")]
    pub id: i64,
    pub login_name: String,
    pub display_name: String,
    #[serde(rename = "ProfilePicURL")]
    pub profile_pic_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeInfo {
    pub stable_id: String,
    pub user: i64,
    pub os: String,
    pub created: Option<SystemTime>,
    pub online: Option<bool>,
    pub last_seen: Option<SystemTime>,
    pub key_expiry: Option<SystemTime>,
}

#[derive(Clone, Debug, Default)]
pub struct Directory {
    pub nodes: std::collections::HashMap<NodePublicKey, Arc<NodeInfo>>,
    pub users: Arc<BTreeMap<i64, UserProfile>>,
    grants: Arc<Grants>,
}

impl Directory {
    /// What the grants give `src` on a node with the addresses `dsts`, as tailscaled's
    /// `PeerCapMap`: the capability and its values as a JSON list or null.
    pub fn peer_caps(&self, src: IpAddr, dsts: &[IpAddr]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let Some(&dst) = dsts.iter().find(|d| d.is_ipv4() == src.is_ipv4()) else {
            return out;
        };
        let grants = self.grants.values().flatten();
        for g in grants.filter(|g| g.covers(src, dst)) {
            for (name, values) in &g.caps {
                let all = out.entry(name.to_string()).or_insert_with(String::new);
                if !all.is_empty() && !values.is_empty() {
                    all.push(',');
                }
                all.push_str(values);
            }
        }
        for values in out.values_mut() {
            *values = if values.is_empty() {
                "null".to_owned()
            } else {
                format!("[{values}]")
            };
        }
        out
    }
}

type Shelf = Mutex<Option<Arc<Directory>>>;

static DIRECTORY: LazyLock<Arc<Shelf>> = LazyLock::new(Arc::default);

fn shelved(shelf: &Shelf) -> Arc<Directory> {
    ermine_core::small::lock(shelf).clone().unwrap_or_default()
}

pub fn directory() -> Arc<Directory> {
    shelved(&DIRECTORY)
}

// Cut to the limit with host routes first, so the peer's own addresses survive.
fn cap_routes(routes: &mut Vec<IpNet>, limit: usize) -> bool {
    let truncated = routes.len() > limit;
    if truncated {
        if limit > 0 {
            routes.sort_by_key(|r| r.prefix_len() != r.max_prefix_len());
        }
        routes.truncate(limit);
    }
    // `budget_routes` counts lengths: leave no unused capacity.
    routes.shrink_to_fit();
    truncated
}
fn parse_expiry(value: Option<&str>) -> io::Result<Option<SystemTime>> {
    let Some(value) = value else { return Ok(None) };
    let (seconds, nanos) =
        date::parse_rfc3339(value).ok_or_else(|| invalid("invalid node key expiration"))?;
    if seconds == date::ZERO_TIME_UNIX && nanos == 0 {
        return Ok(None);
    }
    let time = date::system_time(seconds, nanos);
    time.map(Some)
        .ok_or_else(|| invalid("node key expiration out of range"))
}

fn first_refusal(
    last: &BTreeSet<[u8; 32]>,
    current: &mut BTreeSet<[u8; 32]>,
    key: [u8; 32],
) -> bool {
    current.insert(key) && !last.contains(&key)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TkaInfo {
    pub head: String,
    pub disabled: bool,
}

#[derive(Default)]
struct WireDerpNode {
    name: String,
    host_name: String,
    ipv4: String,
    ipv6: String,
    stun_port: i64,
    stun_only: bool,
    derp_port: i64,
    cert_name: String,
    insecure_for_tests: bool,
}
fn entry<'v, 'k, T: Default>(
    list: &'v mut Vec<(&'k str, T)>,
    key: &'k str,
    limit: usize,
) -> Option<&'v mut T> {
    let at = match list.iter().position(|(k, _)| *k == key) {
        Some(at) => at,
        None if list.len() < limit => {
            list.push((key, T::default()));
            list.len() - 1
        }
        None => return None,
    };
    list.get_mut(at).map(|(_, v)| v)
}
/// The map a frame's `DERPMap` brings. `HomeParams` alone, an empty object, or `Regions` with no
/// valid region keeps the old map.
fn derp_update(flat: &Flat) -> Option<DerpMap> {
    if !flat.iter().any(|(path, _)| path.starts_with("Regions.")) {
        return None;
    }
    Some(derp_map(flat)).filter(|map| !map.regions.is_empty())
}
fn derp_map(flat: &Flat) -> DerpMap {
    type Wire<'f> = (
        i64,
        &'f str,
        &'f str,
        bool,
        bool,
        Vec<(&'f str, WireDerpNode)>,
    );
    let mut wire: Vec<(&str, Wire<'_>)> = Vec::new();
    for (path, value) in flat {
        let Some((key, field)) = path
            .strip_prefix("Regions.")
            .and_then(|p| p.split_once('.'))
        else {
            continue;
        };
        let Some(region) = entry(&mut wire, key, MAX_DERP_REGIONS) else {
            continue;
        };
        let number = || value.parse::<i64>().unwrap_or(-1);
        match field {
            "RegionID" => region.0 = number(),
            "RegionCode" => region.1 = value.as_str(),
            "RegionName" => region.2 = value.as_str(),
            "Avoid" => region.3 = value.as_str() == "true",
            "NoMeasureNoHome" => region.4 = value.as_str() == "true",
            _ => {
                let Some((index, field)) =
                    field.strip_prefix("Nodes.").and_then(|f| f.split_once('.'))
                else {
                    continue;
                };
                let Some(node) = entry(&mut region.5, index, MAX_DERP_NODES) else {
                    continue;
                };
                match field {
                    "Name" => node.name = value.to_string(),
                    "HostName" => node.host_name = value.to_string(),
                    "IPv4" => node.ipv4 = value.to_string(),
                    "IPv6" => node.ipv6 = value.to_string(),
                    "STUNPort" => node.stun_port = number(),
                    "STUNOnly" => node.stun_only = value.as_str() == "true",
                    "DERPPort" => node.derp_port = number(),
                    "CertName" => node.cert_name = value.to_string(),
                    "InsecureForTests" => node.insecure_for_tests = value.as_str() == "true",
                    _ => (),
                }
            }
        }
    }
    let mut regions = BTreeMap::new();
    for (_, (region_id, code, name, avoid, no_measure_no_home, nodes)) in wire {
        let Some(id) = region(region_id) else {
            continue;
        };
        let mut nodes: Vec<_> = nodes
            .into_iter()
            .filter_map(|(_, n)| {
                // 0 means the default port, a negative one disables STUN.
                let stun_port = match n.stun_port {
                    0 => 3478,
                    p if p < 0 => 0,
                    p => u16::try_from(p).ok()?,
                };
                let derp_port = match n.derp_port {
                    0 => 443,
                    p => u16::try_from(p).ok().filter(|&p| p != 0)?,
                };
                Some(DerpNode {
                    ipv4: n.ipv4.parse::<Ipv4Addr>().ok(),
                    ipv6: n.ipv6.parse::<Ipv6Addr>().ok(),
                    ipv4_dns: n.ipv4.is_empty(),
                    ipv6_dns: n.ipv6.is_empty(),
                    name: n.name,
                    host: n.host_name,
                    derp_port,
                    stun_port,
                    stun_only: n.stun_only,
                    cert_name: n.cert_name,
                    insecure_for_tests: n.insecure_for_tests,
                })
            })
            .collect();
        nodes.shrink_to(MAX_DERP_NODES);
        regions.insert(
            id,
            DerpRegion {
                id,
                code: code.to_owned(),
                name: name.to_owned(),
                avoid,
                no_measure_no_home,
                nodes,
            },
        );
    }
    DerpMap { regions }
}
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WireMap {
    node: Option<WireNode>,
    // Sorted by ID, and the lowest are kept.
    peers: Option<Capped<WireNode, { MAX_PEERS + MAX_DROPPED }>>,
    peers_changed: Option<Capped<WireNode, MAX_WIRE_NODES>>,
    peers_removed: Option<Capped<i64, MAX_WIRE_REMOVED>>,
    peers_changed_patch: Option<Capped<WirePatch, MAX_WIRE_NODES>>,
    #[serde(deserialize_with = "null_empty_map")]
    peer_seen_change: BTreeMap<i64, bool>,
    #[serde(deserialize_with = "null_empty_map")]
    online_change: BTreeMap<i64, bool>,
    #[serde(deserialize_with = "list")]
    packet_filter: Option<Vec<WireRule>>,
    #[serde(deserialize_with = "null_empty_map")]
    packet_filters: BTreeMap<String, Option<Capped<WireRule>>>,
    #[serde(rename = "DNSConfig")]
    dns: Option<ermine_dns::config::WireDns>,
    health: Option<Capped<String, MAX_HEALTH_MESSAGES>>,
    #[serde(deserialize_with = "null_empty_map")]
    display_messages: BTreeMap<String, Option<WireDisplay>>,
    #[serde(rename = "TKAInfo", deserialize_with = "ermine_core::state::flatten")]
    tka: Flat,
    #[serde(rename = "DERPMap", deserialize_with = "ermine_core::state::flatten")]
    derp_map: Flat,
    user_profiles: Option<Capped<UserProfile, MAX_WIRE_USERS>>,
    ping_request: Option<Ping>,
}
/// Control asks whether this node answers, as before it picks a subnet router.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(super) struct Ping {
    #[serde(rename = "URL")]
    pub url: String,
    #[serde(rename = "URLIsNoise")]
    pub noise: bool,
    // Set for pings of peers and for calls into the node, which are not supported.
    types: String,
}
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WireDisplay {
    title: String,
    text: String,
    primary_action: Option<WireAction>,
}
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WireAction {
    #[serde(rename = "URL")]
    url: String,
    label: String,
}
impl WireDisplay {
    fn render(&self) -> String {
        let mut msg = match (self.title.is_empty(), self.text.is_empty()) {
            (false, false) => format!("{}: {}", self.title, self.text),
            (false, true) => format!("{}.", self.title),
            _ => self.text.clone(),
        };
        if let Some(a) = &self.primary_action {
            msg = format!("{msg} {}: {}", a.label, a.url);
        }
        clean_message(&msg)
    }
}
pub(super) fn clean_message(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > MAX_HEALTH_BYTES {
            break;
        }
        out.push(c);
    }
    out
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WireRule {
    #[serde(rename = "SrcIPs", default, deserialize_with = "null_empty")]
    src_ips: Vec<String>,
    #[serde(rename = "IPProto", default, deserialize_with = "list")]
    protocols: Option<Vec<i64>>,
    #[serde(default, deserialize_with = "list")]
    dst_ports: Option<Vec<WireDestination>>,
    #[serde(default, deserialize_with = "list")]
    cap_grant: Option<Vec<WireCapGrant>>,
}
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "PascalCase")]
struct WireCapGrant {
    #[serde(deserialize_with = "null_empty")]
    dsts: Vec<String>,
    #[serde(deserialize_with = "null_empty")]
    caps: Vec<String>,
    #[serde(deserialize_with = "null_empty_map")]
    cap_map: BTreeMap<String, Box<serde_json::value::RawValue>>,
}
const CAP_RELAY: &str = "tailscale.com/cap/relay";
const CAP_RELAY_TARGET: &str = "tailscale.com/cap/relay-target";

#[derive(Clone, Debug)]
struct Grant {
    // Both sorted, without overlaps.
    src: Arc<[Span]>,
    dsts: Vec<Span>,
    /// The name and the items of its JSON list, without the brackets.
    caps: Vec<(Box<str>, Box<str>)>,
}

type Grants = BTreeMap<String, Vec<Grant>>;

impl Grant {
    fn bytes(&self) -> usize {
        let caps = self
            .caps
            .iter()
            .map(|(name, values)| name.len() + values.len() + size_of::<(Box<str>, Box<str>)>());
        size_of::<Self>()
            + (self.src.len() + self.dsts.len()) * size_of::<Span>()
            + caps.sum::<usize>()
    }
    fn gives(&self, cap: &str) -> bool {
        self.caps.iter().any(|(name, _)| **name == *cap)
    }
    fn covers(&self, src: IpAddr, dst: IpAddr) -> bool {
        let within = |spans: &[Span], ip| {
            let after = spans.partition_point(|s| s.0 <= ip);
            after.checked_sub(1).is_some_and(|i| ip <= spans[i].1)
        };
        within(&self.src, src) && within(&self.dsts, dst)
    }
}

fn cap_values(raw: &str) -> Option<&str> {
    match raw {
        "null" => Some(""),
        list => Some(list.strip_prefix('[')?.strip_suffix(']')?.trim()),
    }
}

/// The grants, and how many are over the limit. Ermine's own relay grants come first.
fn convert_grants(rules: &[WireRule]) -> (Vec<Grant>, usize) {
    let ranges = |list: &[String]| -> Vec<Span> {
        let mut all: Vec<Span> = (list.iter())
            .filter_map(|item| spans(item).ok())
            .flatten()
            .collect();
        all.sort_unstable();
        all.dedup_by(|next, last| {
            let joined = next.0 <= last.1;
            if joined {
                last.1 = last.1.max(next.1);
            }
            joined
        });
        all
    };
    let mut out = Vec::new();
    for rule in rules {
        let Some(grants) = &rule.cap_grant else {
            continue;
        };
        let src: Arc<[Span]> = ranges(&rule.src_ips).into();
        for g in grants {
            let caps = (g.caps.iter().map(|name| (name, "")))
                .chain((g.cap_map.iter()).filter_map(|(n, v)| Some((n, cap_values(v.get())?))))
                .map(|(name, values)| (name.as_str().into(), values.into()))
                .collect();
            out.push(Grant {
                src: Arc::clone(&src),
                dsts: ranges(&g.dsts),
                caps,
            });
        }
    }
    out.sort_by_key(|g| !(g.gives(CAP_RELAY) || g.gives(CAP_RELAY_TARGET)));
    let all = out.len();
    let mut left = MAX_GRANT_BYTES;
    out.retain(|grant| within(&mut left, grant.bytes()));
    let skipped = all - out.len();
    (out, skipped)
}

fn within(left: &mut usize, size: usize) -> bool {
    let rest = left.checked_sub(size);
    *left = rest.unwrap_or(*left);
    rest.is_some()
}

fn budget_grants(grants: &mut Grants, ignored: &mut BTreeMap<String, usize>) {
    let mut left = MAX_GRANT_BYTES;
    grants.retain(|name, grants| {
        let all = grants.len();
        grants.retain(|grant| within(&mut left, grant.bytes()));
        if grants.len() < all {
            *ignored.entry(name.clone()).or_default() += all - grants.len();
        }
        !grants.is_empty()
    });
}

fn address_pair(src: &[IpNet], dst: &[IpNet]) -> Option<(IpAddr, IpAddr)> {
    let host = |n: &&IpNet| n.prefix_len() == n.max_prefix_len();
    src.iter().filter(host).find_map(|s| {
        dst.iter()
            .filter(host)
            .find(|d| d.addr().is_ipv4() == s.addr().is_ipv4())
            .map(|d| (s.addr(), d.addr()))
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WireDestination {
    #[serde(rename = "IP")]
    ip: String,
    ports: WirePorts,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WirePorts {
    first: u16,
    last: u16,
}

/// Addresses of one family, first to last.
type Span = (IpAddr, IpAddr);

fn spans(value: &str) -> io::Result<Vec<Span>> {
    if value == "*" {
        return Ok(vec![
            (Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::BROADCAST.into()),
            (
                Ipv6Addr::UNSPECIFIED.into(),
                Ipv6Addr::from(u128::MAX).into(),
            ),
        ]);
    }
    if let Some((first, last)) = value.split_once('-') {
        let parse =
            |ip: &str| (ip.parse::<IpAddr>()).map_err(|_| invalid("invalid ACL address range"));
        let (first, last) = (parse(first)?, parse(last)?);
        if first.is_ipv4() != last.is_ipv4() || first > last {
            return Err(invalid("invalid ACL address range"));
        }
        return Ok(vec![(first, last)]);
    }
    if let Ok(net) = value.parse::<IpNet>() {
        return Ok(vec![(net.network(), net.broadcast())]);
    }
    let ip: IpAddr = value.parse().map_err(|_| invalid("invalid ACL address"))?;
    Ok(vec![(ip, ip)])
}

fn prefixes(value: &str) -> io::Result<Vec<IpNet>> {
    let mut out = Vec::new();
    for span in spans(value)? {
        match span {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                out.extend(ipnet::Ipv4Subnets::new(a, b, 0).map(IpNet::from));
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                out.extend(ipnet::Ipv6Subnets::new(a, b, 0).map(IpNet::from));
            }
            _ => {}
        }
    }
    Ok(out)
}
/// The rules this node can apply, and how many it cannot. Rules only allow, so leaving one out
/// fails closed; an error here would stop the daemon.
fn convert_rules(rules: Vec<WireRule>, left: &mut usize) -> (Vec<Rule>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for rule in rules {
        // Read by `convert_grants`.
        if rule.cap_grant.is_some() && rule.dst_ports.is_none() && rule.protocols.is_none() {
            continue;
        }
        match convert_rule(rule, *left) {
            Ok((rule, size)) => {
                *left -= size;
                out.push(rule);
            }
            Err(error) => {
                if skipped == 0 {
                    tracing::warn!("control: ignoring access rules: {error}");
                }
                skipped += 1;
            }
        }
    }
    out.shrink_to_fit();
    (out, skipped)
}
#[allow(clippy::ptr_arg)] // Counts the capacity.
fn caps_size(caps: &Vec<String>) -> usize {
    let text: usize = caps.iter().map(String::capacity).sum();
    caps.capacity() * size_of::<String>() + text
}
fn convert_rule(rule: WireRule, budget: usize) -> io::Result<(Rule, usize)> {
    if rule.cap_grant.is_some() || rule.dst_ports.is_none() && rule.protocols.is_none() {
        return Err(invalid("ambiguous ACL rule"));
    }
    let full = || invalid("packet filter storage limit exceeded");
    let mut src = SrcMatch::default();
    for ip in rule.src_ips {
        if let Some(cap) = ip.strip_prefix("cap:") {
            if cap.is_empty() || cap.len() > MAX_CAP_NAME {
                return Err(invalid("invalid capability in an ACL source"));
            }
            src.caps.push(cap.to_owned());
            if caps_size(&src.caps) > budget {
                return Err(full());
            }
            continue;
        }
        src.pfxs.extend(prefixes(&ip)?);
        if src.pfxs.capacity().saturating_mul(size_of::<IpNet>()) > budget {
            return Err(full());
        }
    }
    filter::merge(&mut src.pfxs);
    let protos: Vec<_> = rule
        .protocols
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| vec![1, 58, 6, 17])
        .into_iter()
        .map(Into::into)
        .collect();
    let mut size = size_of::<Rule>()
        .saturating_add(src.pfxs.capacity().saturating_mul(size_of::<IpNet>()))
        .saturating_add(caps_size(&src.caps))
        .saturating_add(
            protos
                .capacity()
                .saturating_mul(size_of::<filter::IpProto>()),
        );
    let mut dst = Vec::new();
    for item in rule.dst_ports.unwrap_or_default() {
        if item.ports.first > item.ports.last {
            return Err(invalid("invalid ACL port range"));
        }
        let ips = prefixes(&item.ip)?;
        size = size
            .saturating_add(size_of::<DstMatch>())
            .saturating_add(ips.capacity().saturating_mul(size_of::<IpNet>()));
        if size > budget {
            return Err(full());
        }
        dst.push(DstMatch {
            ports: item.ports.first..=item.ports.last,
            ips,
        });
    }
    dst.shrink_to_fit();
    if size > budget {
        return Err(full());
    }
    Ok((Rule { src, protos, dst }, size))
}
fn rule_bytes(rule: &Rule) -> usize {
    let nets = |list: &Vec<IpNet>| list.capacity() * size_of::<IpNet>();
    let dst = rule.dst.iter();
    size_of::<Rule>()
        + rule.protos.capacity() * size_of::<filter::IpProto>()
        + nets(&rule.src.pfxs)
        + caps_size(&rule.src.caps)
        + dst
            .map(|d| size_of::<DstMatch>() + nets(&d.ips))
            .sum::<usize>()
}
/// Keeps the merged rules within the limits, counting what it leaves out in `ignored`.
fn budget_filter(filter: &mut BTreeFilter, ignored: &mut BTreeMap<String, usize>) {
    let mut left = MAX_FILTER_BYTES;
    let mut sets = 0;
    filter.retain(|name, rules| {
        let all = rules.len();
        sets += 1;
        let rest = left.checked_sub(256 + name.len());
        let keep = rest.filter(|_| sets <= MAX_FILTER_SETS);
        if let Some(rest) = keep {
            left = rest;
            rules.retain(|rule| within(&mut left, rule_bytes(rule)));
        } else {
            rules.clear();
        }
        if rules.len() < all {
            rules.shrink_to_fit();
            *ignored.entry(name.clone()).or_default() += all - rules.len();
        }
        keep.is_some()
    });
}

#[derive(Debug)]
pub enum Rejected {
    Resync(io::Error),
    Fatal(io::Error),
}
impl From<io::Error> for Rejected {
    fn from(error: io::Error) -> Self {
        Self::Fatal(error)
    }
}
impl From<Rejected> for io::Error {
    fn from(rejected: Rejected) -> Self {
        match rejected {
            Rejected::Resync(error) | Rejected::Fatal(error) => error,
        }
    }
}
fn resync(message: &'static str) -> Rejected {
    Rejected::Resync(invalid(message))
}

#[derive(Default)]
#[expect(clippy::struct_excessive_bools, reason = "independent flags")]
pub struct Netmap {
    node: Option<Node>,
    peers: BTreeMap<i64, Node>,
    filter: Arc<BTreeFilter>,
    /// The filter as the last snapshot had it, with `cap:` sources resolved.
    access: Arc<BTreeFilter>,
    observed: Option<(SystemTime, std::time::Instant)>,
    derp_map: Arc<DerpMap>,
    tka_info: Option<TkaInfo>,
    grants: Arc<Grants>,
    dns: Option<Arc<ermine_dns::config::DnsConfig>>,
    health: Vec<String>,
    display: BTreeMap<String, String>,
    pub(crate) authority: Option<tka::Authority>,
    pub tka_local_disabled: bool,
    // Control reported the lock again: it may be another one.
    pub tka_recheck: bool,
    refused: BTreeSet<[u8; 32]>,
    /// Access rules left out, by filter.
    ignored_rules: BTreeMap<String, usize>,
    resync: bool,
    /// Changed since the last snapshot.
    unpublished: bool,
    pub(super) ping: Option<Ping>,
    /// Peers this map ignored; capped so a stream of bad deltas keeps one warning text.
    dropped: BTreeSet<i64>,
    capped: bool,
    /// Valid peers were left out at `MAX_PEERS`; control does not send them again.
    over_limit: bool,
    users: Arc<BTreeMap<i64, UserProfile>>,
    shelf: Arc<Shelf>,
}
impl Netmap {
    pub fn for_process() -> Self {
        Self {
            shelf: Arc::clone(&DIRECTORY),
            ..Self::default()
        }
    }
    pub fn directory(&self) -> Arc<Directory> {
        shelved(&self.shelf)
    }
    pub(crate) fn tka_head_text(&self) -> String {
        self.authority
            .as_ref()
            .map_or_default(tka::Authority::head_text)
    }
    fn note_dropped(&mut self, id: i64) {
        if self.dropped.len() < MAX_DROPPED {
            self.dropped.insert(id);
        } else if !self.dropped.contains(&id) {
            self.capped = true;
        }
    }
    fn limits_text(&self) -> Option<String> {
        let ignored = if self.capped {
            MAX_DROPPED
        } else {
            self.dropped.len()
        };
        let cut = self.peers.values().filter(|n| n.truncated).count();
        let mut parts = Vec::new();
        if ignored > 0 {
            let plus = if self.capped { "+" } else { "" };
            parts.push(format!(
                "{ignored}{plus} peers ignored: invalid or over the {MAX_PEERS} peer limit"
            ));
        }
        if cut > 0 {
            parts.push(format!(
                "{cut} peers' routes cut: over {MAX_NODE_ROUTES} for a peer or {MAX_MAP_ROUTES} in all"
            ));
        }
        let rules: usize = self.ignored_rules.values().sum();
        if rules > 0 {
            parts.push(format!(
                "{rules} access rules ignored: not supported or over a limit"
            ));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
    fn budget_routes(&mut self) {
        let mut left = MAX_MAP_ROUTES;
        for node in self.peers.values_mut() {
            let count = node.peer.allowed_ips.len() + node.peer.primary_routes.len();
            if count <= left {
                left -= count;
                continue;
            }
            let peer = Arc::make_mut(&mut node.peer);
            for list in [&mut peer.allowed_ips, &mut peer.primary_routes] {
                node.truncated |= cap_routes(list, left);
                left -= list.len();
            }
        }
    }
    fn report_limits(&self) {
        ermine_core::health::report(
            ermine_core::health::Warnable::MapLimits,
            self.limits_text().as_deref(),
        );
    }
    pub fn begin_session(&mut self) {
        self.resync = self.node.is_some();
    }
    pub fn has_node(&self) -> bool {
        self.node.is_some()
    }
    pub fn unpublished(&self) -> bool {
        self.unpublished
    }
    fn clear_for_resync(&mut self) {
        // The clock may have been ahead for a while.
        self.observed = None;
        self.tka_info = None;
        self.refused.clear();
        self.peers.clear();
        self.dropped.clear();
        self.capped = false;
        self.over_limit = false;
        self.filter = Arc::default();
        self.ignored_rules.clear();
        self.grants = Arc::default();
        self.dns = None;
        self.health.clear();
        self.display.clear();
        self.users = Arc::default();
    }
    /// The filter with each `cap:` source replaced by the addresses of the peers that hold the
    /// capability now.
    fn access(&self, now: SystemTime, refused: &BTreeSet<i64>) -> Arc<BTreeFilter> {
        let by_cap = |rule: &Rule| !rule.src.caps.is_empty();
        if !self.filter.values().flatten().any(by_cap) {
            return Arc::clone(&self.filter);
        }
        let mut filter = (*self.filter).clone();
        let mut left = MAX_FILTER_BYTES / size_of::<IpNet>();
        for rule in filter.values_mut().flatten().filter(|rule| by_cap(rule)) {
            let caps = std::mem::take(&mut rule.src.caps);
            let holds = |n: &&Node| (n.cap_names.iter()).any(|c| caps.iter().any(|w| **w == **c));
            let mut full = false;
            for node in self.live(now, refused).filter(holds) {
                let Some(rest) = left.checked_sub(node.peer.addresses.len()) else {
                    tracing::warn!(
                        "control: access rules by capability are over the storage limit"
                    );
                    full = true;
                    break;
                };
                left = rest;
                rule.src.pfxs.extend(&node.peer.addresses);
            }
            filter::merge(&mut rule.src.pfxs);
            if full {
                break;
            }
        }
        Arc::new(filter)
    }
    pub fn apply(mut self, frame: &[u8], public: NodePublicKey) -> io::Result<(Self, bool)> {
        let changed = self.apply_frame(frame, public)?;
        Ok((self, changed))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one transactional update keeps failure closed"
    )]
    pub fn apply_frame(&mut self, frame: &[u8], public: NodePublicKey) -> Result<bool, Rejected> {
        // Checked at the frame after the removals, which are published by then.
        if self.over_limit && !self.resync && self.peers.len() <= MAX_PEERS - PEER_ROOM {
            return Err(resync("there is room again for the peers over the limit"));
        }
        LIST_LEFT.set(MAX_LIST_BYTES);
        let map: WireMap = super::parse_frame(frame).map_err(Rejected::Resync)?;
        // A cut delta would leave stale peers: refused, and a new session sends all.
        let cut_delta = map.peers_changed.as_ref().is_some_and(|v| v.skipped > 0)
            || map.peers_removed.as_ref().is_some_and(|v| v.skipped > 0)
            || map
                .peers_changed_patch
                .as_ref()
                .is_some_and(|v| v.skipped > 0);
        if cut_delta {
            return Err(resync("control delta over the list limit"));
        }
        // Kept with the grants and the counts of ignored rules.
        if (map.packet_filters.keys()).any(|name| name.len() > MAX_FILTER_NAME) {
            return Err(resync("packet filter name too long"));
        }
        if let Some(ping) = map.ping_request.filter(|p| p.types.is_empty()) {
            self.ping = Some(ping);
        }
        let peers = map.peers.map(|v| (v.items, v.skipped));
        let peers_changed = map.peers_changed.map(|v| v.items);
        let peers_removed = map.peers_removed.map(|v| v.items);
        let peers_changed_patch = map.peers_changed_patch.map(|v| v.items);
        let user_profiles = map.user_profiles.map(|v| v.items);
        let derp_update = derp_update(&map.derp_map);
        let tka = (!map.tka.is_empty()).then(|| TkaInfo {
            head: ermine_core::state::flat_get(&map.tka, "Head")
                .unwrap_or_default()
                .to_owned(),
            disabled: ermine_core::state::flat_get(&map.tka, "Disabled") == Some("true"),
        });
        let has_node = map.node.is_some();
        let peers_moved = has_node
            || peers.is_some()
            || peers_changed.as_ref().is_some_and(|v| !v.is_empty())
            || peers_removed.as_ref().is_some_and(|v| !v.is_empty());
        let filter_moved = map.packet_filter.is_some() || !map.packet_filters.is_empty();
        let changed = peers_moved
            || peers_changed_patch
                .as_ref()
                .is_some_and(|v| v.iter().any(|p| !p.presence_only()))
            || filter_moved
            || !map.derp_map.is_empty()
            || map.health.is_some()
            || map.dns.is_some()
            || !map.display_messages.is_empty()
            || tka.is_some();
        let listed = changed
            || !map.peer_seen_change.is_empty()
            || !map.online_change.is_empty()
            || peers_changed_patch.as_ref().is_some_and(|v| !v.is_empty())
            || user_profiles.is_some();
        let touched: Vec<i64> = (map.peer_seen_change.keys())
            .chain(map.online_change.keys())
            .copied()
            .chain(peers_changed_patch.iter().flatten().map(|p| p.id))
            .collect();
        let shared_moved = user_profiles.is_some() || filter_moved;
        let mut rebuild = peers_moved;
        if let Some(node) = &map.node {
            node.check_self()?;
        } else if changed && (self.resync || self.node.is_none()) {
            return Err(resync("control delta before session baseline"));
        }
        let fresh = has_node && self.resync;
        let health: Option<Vec<String>> = map
            .health
            .map(|health| health.items.iter().map(|m| clean_message(m)).collect());
        let node = match map.node {
            Some(node) => {
                // The self node awaits an admin's approval unless control says otherwise.
                let approved = node.machine_authorized == Some(true);
                let mut node = node.into_node().map_err(Rejected::Resync)?;
                node.restrictions.authorized = approved;
                if node.peer.addresses.is_empty() && approved {
                    let said: &[String] = match &health {
                        Some(health) => health,
                        None if fresh => &[],
                        None => &self.health,
                    };
                    let mut message = "local node has no assigned addresses".to_owned();
                    if !said.is_empty() {
                        message = format!("{message}; control says: {}", said.join("; "));
                    }
                    return Err(invalid(message).into());
                }
                if node.peer.public_key != public {
                    return Err(invalid(
                        "control self-node key does not match registered identity",
                    )
                    .into());
                }
                Some(node)
            }
            None => None,
        };
        let filters = if filter_moved {
            let clear = map.packet_filters.get("*").is_some_and(Option::is_none);
            let base = map.packet_filter.filter(|_| !clear);
            let mut skipped = BTreeMap::new();
            let mut granted = |name: &str, rules: &[WireRule]| {
                let (grants, left_out) = convert_grants(rules);
                skipped.insert(name.to_owned(), left_out);
                grants
            };
            let base_grants = base.as_deref().map(|rules| granted("base", rules));
            let named_grants: BTreeMap<_, _> = (map.packet_filters.iter())
                .map(|(name, rules)| {
                    let grants = rules.as_ref().map(|rules| granted(name, &rules.items));
                    (name.clone(), grants)
                })
                .collect();
            let mut grants = if fresh {
                Grants::new()
            } else {
                (*self.grants).clone()
            };
            filter::apply_update(&mut grants, base_grants, clear, named_grants);
            let mut ignored = if fresh || clear {
                BTreeMap::new()
            } else {
                self.ignored_rules.clone()
            };
            let mut left = MAX_FILTER_BYTES;
            let base = base.map(|rules| {
                let (rules, skipped) = convert_rules(rules, &mut left);
                ignored.insert("base".to_owned(), skipped);
                rules
            });
            let mut named = BTreeMap::new();
            for (name, rules) in map.packet_filters {
                ignored.remove(&name);
                let rules = rules.map(|rules| {
                    let (rules, skipped) = convert_rules(rules.items, &mut left);
                    ignored.insert(name.clone(), skipped);
                    rules
                });
                named.insert(name, rules);
            }
            let mut filter = if fresh {
                BTreeFilter::default()
            } else {
                (*self.filter).clone()
            };
            filter::apply_update(&mut filter, base, clear, named);
            for (name, count) in skipped {
                *ignored.entry(name).or_default() += count;
            }
            ignored.retain(|_, count| *count > 0);
            budget_grants(&mut grants, &mut ignored);
            budget_filter(&mut filter, &mut ignored);
            while ignored.len() > MAX_IGNORED {
                ignored.pop_last();
            }
            Some((filter, grants, ignored))
        } else {
            None
        };
        if fresh {
            self.resync = false;
            self.clear_for_resync();
        }
        if let Some(info) = tka {
            self.tka_recheck = true;
            self.tka_info = Some(info);
        }
        if let Some(dns) = &map.dns {
            self.dns = Some(Arc::new(dns.convert()));
        }
        if let Some(health) = health {
            self.health = health;
        }
        if matches!(map.display_messages.get("*"), Some(None)) {
            self.display.clear();
        }
        for (id, message) in map.display_messages {
            if id == "*" {
                continue;
            }
            let id = clean_message(&id);
            match message {
                Some(m)
                    if self.display.len() < MAX_HEALTH_MESSAGES
                        || self.display.contains_key(&id) =>
                {
                    self.display.insert(id, m.render());
                }
                Some(_) => {}
                None => {
                    self.display.remove(&id);
                }
            }
        }
        let derp_changed = derp_update.is_some();
        if let Some(update) = derp_update {
            self.derp_map = Arc::new(update);
        }
        if let Some(node) = node {
            self.node = Some(node);
        }
        let routes_moved = peers.is_some() || peers_changed.is_some();
        if let Some((peers, skipped)) = peers {
            self.dropped.clear();
            self.capped = skipped > 0;
            let mut updated = BTreeMap::new();
            for peer in peers {
                let id = peer.id;
                match peer.into_node() {
                    Ok(node) => {
                        updated.insert(id, node);
                    }
                    Err(error) => {
                        tracing::warn!("control: ignoring peer {id}: {error}");
                        self.note_dropped(id);
                    }
                }
            }
            self.over_limit = updated.len() > MAX_PEERS;
            while updated.len() > MAX_PEERS {
                if let Some((id, _)) = updated.pop_last() {
                    self.note_dropped(id);
                }
            }
            self.peers = updated;
        } else {
            for id in peers_removed.unwrap_or_default() {
                self.peers.remove(&id);
                self.dropped.remove(&id);
            }
            for peer in peers_changed.unwrap_or_default() {
                let id = peer.id;
                match peer.into_node() {
                    Ok(_) if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&id) => {
                        self.over_limit = true;
                        self.note_dropped(id);
                    }
                    Ok(node) => {
                        self.dropped.remove(&id);
                        self.peers.insert(id, node);
                    }
                    Err(error) => {
                        // Fail closed: the old entry may not be what control means now.
                        tracing::warn!("control: ignoring peer {id}: {error}");
                        self.peers.remove(&id);
                        self.note_dropped(id);
                    }
                }
            }
        }
        if routes_moved {
            self.budget_routes();
        }
        {
            let now = SystemTime::now();
            for (id, seen) in &map.peer_seen_change {
                if let Some(node) = self.peers.get_mut(id) {
                    Arc::make_mut(&mut node.info).last_seen = seen.then_some(now);
                }
            }
            for (id, online) in &map.online_change {
                if let Some(node) = self.peers.get_mut(id) {
                    Arc::make_mut(&mut node.info).online = Some(*online);
                }
            }
            for patch in peers_changed_patch.unwrap_or_default() {
                let id = patch.id;
                let Some(node) = self.peers.get_mut(&id) else {
                    tracing::debug!("control: patch for unknown peer {id}");
                    continue;
                };
                if let Err(error) = patch.apply(node) {
                    tracing::warn!("control: ignoring peer {id}: {error}");
                    self.peers.remove(&id);
                    self.note_dropped(id);
                    rebuild = true;
                }
            }
        }
        if let Some((filter, grants, ignored)) = filters {
            self.filter = Arc::new(filter);
            self.grants = Arc::new(grants);
            self.ignored_rules = ignored;
        }
        if let Some(profiles) = user_profiles {
            self.update_users(profiles);
        }
        if derp_changed {
            super::bootstrap::remember(&self.derp_map);
        }
        self.report_limits();
        if rebuild {
            self.publish_directory();
        } else if listed {
            self.patch_directory(&touched, shared_moved);
        }
        self.unpublished |= changed;
        Ok(changed)
    }

    fn update_users(&mut self, mut profiles: Vec<UserProfile>) {
        let may_exceed_cap = profiles.len() > MAX_USERS.saturating_sub(self.users.len())
            && profiles
                .iter()
                .any(|user| !self.users.contains_key(&user.id));
        let referenced = may_exceed_cap.then(|| self.referenced_users());
        if let Some(referenced) = &referenced {
            profiles.sort_by_key(|user| !referenced.contains(&user.id));
        }
        let mut prune = referenced.as_ref();
        let users = Arc::make_mut(&mut self.users);
        for mut user in profiles {
            if users.len() >= MAX_USERS && !users.contains_key(&user.id) {
                if let Some(referenced) = prune.filter(|ids| ids.contains(&user.id)) {
                    users.retain(|id, _| referenced.contains(id));
                    prune = None;
                }
                if users.len() >= MAX_USERS {
                    continue;
                }
            }
            cut(&mut user.login_name, MAX_PROFILE_TEXT);
            cut(&mut user.display_name, MAX_PROFILE_TEXT);
            cut(&mut user.profile_pic_url, MAX_PROFILE_TEXT);
            users.insert(user.id, user);
        }
    }

    fn referenced_users(&self) -> std::collections::HashSet<i64> {
        self.peers
            .values()
            .chain(self.node.as_ref())
            .map(|n| n.info.user)
            .collect()
    }

    fn publish_directory(&mut self) {
        let nodes = self
            .node
            .iter()
            .chain(self.peers.values())
            .map(|n| (n.peer.public_key, Arc::clone(&n.info)))
            .collect();
        let directory = Directory {
            nodes,
            users: Arc::clone(&self.users),
            grants: Arc::clone(&self.grants),
        };
        *ermine_core::small::lock(&self.shelf) = Some(Arc::new(directory));
    }
    fn patch_directory(&mut self, touched: &[i64], shared: bool) {
        let mut slot = ermine_core::small::lock(&self.shelf);
        // Fewer entries than nodes: two share a key, and only a rebuild says whose it is.
        let count = self.peers.len() + usize::from(self.node.is_some());
        let whole = slot.as_mut().filter(|d| d.nodes.len() == count);
        let patched = whole.is_some_and(|directory| {
            if touched.is_empty() && !shared {
                return true;
            }
            let directory = Arc::make_mut(directory);
            if shared {
                directory.users = Arc::clone(&self.users);
                directory.grants = Arc::clone(&self.grants);
            }
            touched.iter().all(|id| {
                let Some(node) = self.peers.get(id) else {
                    return true;
                };
                directory
                    .nodes
                    .get_mut(&node.peer.public_key)
                    .is_some_and(|info| {
                        *info = Arc::clone(&node.info);
                        true
                    })
            })
        });
        drop(slot);
        if !patched {
            self.publish_directory();
        }
    }
    fn relay_caps<'a>(
        &self,
        node: &Node,
        peers: impl Iterator<Item = &'a Node>,
    ) -> super::shared::RelayCaps {
        let giving = |cap| -> Vec<&Grant> {
            (self.grants.values().flatten())
                .filter(|g| g.gives(cap))
                .collect()
        };
        let (relay, target) = (giving(CAP_RELAY), giving(CAP_RELAY_TARGET));
        let granted = |peer: &Node, grants: &[&Grant]| {
            address_pair(&peer.peer.addresses, &node.peer.addresses)
                .is_some_and(|(s, d)| grants.iter().any(|g| g.covers(s, d)))
        };
        let mut caps = super::shared::RelayCaps {
            client: !node.no_relay_client(),
            server: !node.no_relay_server(),
            ..Default::default()
        };
        for peer in peers {
            if peer.cap >= 121 {
                caps.capable.push(peer.peer.public_key);
                if granted(peer, &target) {
                    caps.servers.push(peer.peer.public_key);
                }
            }
            if !peer.peer.jailed && granted(peer, &relay) {
                caps.allowed.push(peer.peer.public_key);
            }
        }
        caps
    }
    fn live<'a>(
        &'a self,
        now: SystemTime,
        refused: &'a BTreeSet<i64>,
    ) -> impl Iterator<Item = &'a Node> {
        self.peers
            .values()
            .filter(move |n| n.usable(now) && !refused.contains(&n.peer.id))
    }
    fn health_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self.display.values().cloned().collect();
        ermine_core::small::sort(&mut lines);
        lines.extend(self.health.iter().cloned());
        lines
    }
    pub fn effective(&self, wall: SystemTime) -> SystemTime {
        self.observed
            .and_then(|(seen, tick)| seen.checked_add(tick.elapsed()))
            .map_or(wall, |floor| wall.max(floor))
    }
    pub fn expiry(&self) -> Option<SystemTime> {
        let seen = self.observed.map_or(UNIX_EPOCH, |(seen, _)| seen);
        std::iter::once(self.node.as_ref()?)
            .chain(self.peers.values())
            .filter_map(|n| n.peer.key_expiry)
            .filter(|expiry| *expiry > seen)
            .min()
    }
    pub fn in_session(&self) -> bool {
        self.node.is_some() && !self.resync
    }
    pub fn tka_info(&self) -> Option<&TkaInfo> {
        self.tka_info.as_ref()
    }
    fn untrusted(&mut self, now: SystemTime) -> BTreeSet<i64> {
        let last = std::mem::take(&mut self.refused);
        let locked =
            self.tka_info.as_ref().is_some_and(|i| !i.disabled) && !self.tka_local_disabled;
        let blocked = match (locked, &self.authority) {
            (true, None) => Some("Tailnet Lock has no trusted state; all peers are blocked"),
            (false, Some(_)) => Some(
                "Control reports no Tailnet Lock, but this device still enforces one and blocks unsigned peers; for another tailnet or control server, use a new --state",
            ),
            _ => None,
        };
        ermine_core::health::report(ermine_core::health::Warnable::TailnetLock, blocked);
        let Some(authority) = &self.authority else {
            if !locked {
                return BTreeSet::new();
            }
            // Fail closed until the lock state could be fetched.
            return self.peers.keys().copied().collect();
        };
        let live = || self.peers.values().filter(|node| node.usable(now));
        let results = authority
            .check_peers(live().map(|node| (node.peer.public_key, node.key_signature.as_deref())));
        let mut refused = BTreeSet::new();
        for (node, result) in live().zip(results) {
            if let Err(reason) = result {
                refused.insert(node.peer.id);
                if first_refusal(&last, &mut self.refused, *node.peer.public_key.bytes()) {
                    tracing::warn!(
                        "Tailnet Lock: dropping peer {} ({}): {reason}",
                        node.peer.id,
                        node.peer.public_key
                    );
                }
            }
        }
        if let Some(node) = &self.node
            && authority
                .verify_node(
                    &node.peer.public_key,
                    node.key_signature.as_deref().unwrap_or_default(),
                )
                .is_err()
            && first_refusal(&last, &mut self.refused, *node.peer.public_key.bytes())
        {
            tracing::warn!(
                "Tailnet Lock: this node ({}) is not signed; sign it from a trusted node with `tailscale lock sign {}`",
                node.peer.public_key,
                node.peer.public_key
            );
        }
        refused
    }
    fn self_info(
        &self,
        node: &Node,
        health: Vec<String>,
        relay: super::shared::RelayCaps,
    ) -> SelfInfo {
        SelfInfo {
            id: node.peer.id,
            name: if node.peer.host.is_empty() {
                node.peer
                    .name
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            } else {
                node.peer.host.clone()
            },
            dns_name: node.peer.name.clone(),
            addresses: node.peer.addresses.clone(),
            routes_approved: node
                .peer
                .allowed_ips
                .iter()
                .filter(|r| !node.peer.addresses.contains(r))
                .copied()
                .collect(),
            primary_routes: node.peer.primary_routes.clone(),
            tags: node.peer.tags.clone(),
            health,
            key_expiry: node.peer.key_expiry,
            dns: self.dns.clone(),
            relay,
            attrs: node.attrs.clone(),
            stable_id: node.info.stable_id.clone(),
            stable_tailnet_id: node.stable_tailnet_id.clone(),
        }
    }
    pub fn snapshot(
        &mut self,
        identity: Arc<Identity>,
        wall: SystemTime,
    ) -> io::Result<Option<super::Snapshot>> {
        self.unpublished = false;
        let now = self.effective(wall);
        self.observed = Some((now, std::time::Instant::now()));
        if self
            .node
            .as_ref()
            .is_some_and(|n| n.peer.key_expiry.is_some_and(|e| e <= now))
        {
            return Err(invalid("local node key has expired"));
        }
        let refused = self.untrusted(now);
        let Some(node) = &self.node else {
            return Ok(None);
        };
        let unapproved = !node.restrictions.authorized;
        super::set_needs_approval(unapproved);
        if unapproved && node.peer.addresses.is_empty() {
            return Ok(None);
        }
        // On the caller's clock: `now` may be held above `wall`. Under a second apart they are one
        // clock read twice, so an unchanged map gives equal snapshots.
        let held = now.duration_since(wall).unwrap_or_default() >= CLOCK_HELD;
        let on_wall = |e: SystemTime| {
            if held {
                wall.checked_add(e.duration_since(now).unwrap_or_default())
            } else {
                Some(e)
            }
        };
        let expiry = node.peer.key_expiry.filter(|e| *e > now).and_then(on_wall);
        let relay = self.relay_caps(node, self.live(now, &refused));
        let health = self.health_lines();
        let access = self.access(now, &refused);
        // An equal filter keeps its Arc, so the engine sees no change.
        if Arc::ptr_eq(&access, &self.filter) || self.access != access {
            self.access = access;
        }
        let mut peers = Vec::with_capacity(self.peers.len());
        peers.extend(
            (self.live(now, &refused))
                .filter(|_| !unapproved)
                .map(|node| {
                    if held {
                        let key_expiry = node.peer.key_expiry.and_then(on_wall);
                        Arc::new(super::Peer {
                            key_expiry,
                            ..(*node.peer).clone()
                        })
                    } else {
                        Arc::clone(&node.peer)
                    }
                }),
        );
        let peers = super::PeerList(peers);
        Ok(Some(super::Snapshot {
            identity,
            expires_at: expiry,
            derp_map: Arc::clone(&self.derp_map),
            tka_head: self.authority.as_ref().map(tka::Authority::head),
            tka: self.authority.as_ref().map(|a| {
                Arc::new(super::LockView {
                    head: a.head_text(),
                    state_id: a.state_id1(),
                    keys: a.trusted(),
                    signed: a
                        .verify_node(
                            &node.peer.public_key,
                            node.key_signature.as_deref().unwrap_or_default(),
                        )
                        .is_ok(),
                })
            }),
            self_node: self.self_info(node, health, relay),
            addresses: node.peer.addresses.clone(),
            peers,
            filter: if unapproved {
                Arc::default()
            } else {
                Arc::clone(&self.access)
            },
        }))
    }
}

#[cfg(test)]
pub(crate) fn identity() -> (Arc<Identity>, NodePublicKey) {
    let identity = Arc::new(Identity::new(
        NodePrivateKey::random(),
        DiscoKeyPair::random(),
    ));
    let public = identity.private_key().public_key();
    (identity, public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_core::filter::{FilterExt, PacketInfo};

    fn profile_frames(public: NodePublicKey) -> io::Result<(Vec<u8>, Vec<u8>)> {
        use ermine_crypto::keys::ExportableKey;
        (|| -> Result<_, std::fmt::Error> {
            use std::fmt::Write as _;
            let mut initial = String::with_capacity(60_000);
            let mut update = String::with_capacity(8_000);
            write!(initial, r#"{{"Node":{{"ID":1,"MachineAuthorized":true,"Key":"{public}","Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"]}},"Peers":["#)?;
            update.push_str(r#"{"PeersChangedPatch":["#);
            for i in 0_u8..128 {
                let mut key = [0; 32];
                key[0] = i;
                key[1] = 3;
                let key = NodePublicKey::from_bytes(key);
                let id = u16::from(i) + 2;
                if i != 0 {
                    initial.push(',');
                    update.push(',');
                }
                write!(initial, r#"{{"ID":{id},"MachineAuthorized":true,"Key":"{key}","Addresses":["100.64.0.{id}/32","fd7a:115c:a1e0::{id:x}/128"],"AllowedIPs":["#)?;
                for route in 0_u8..8 {
                    if route != 0 { initial.push(','); }
                    write!(initial, r#""10.{i}.{route}.0/24""#)?;
                }
                initial.push_str(r#"],"Endpoints":["#);
                for endpoint in 0_u8..4 {
                    if endpoint != 0 { initial.push(','); }
                    write!(initial, r#""192.0.2.{}:{}""#, endpoint + 1, 40000 + u16::from(i))?;
                }
                initial.push_str("]}");
                write!(update, r#"{{"NodeID":{id},"Endpoints":["198.51.100.1:{}"]}}"#, 40000 + u16::from(i))?;
            }
            initial.push_str(r#"],"PacketFilter":["#);
            for i in 0_u8..32 {
                if i != 0 { initial.push(','); }
                write!(initial, r#"{{"SrcIPs":["10.{i}.0.0/16"],"IPProto":[6,17],"DstPorts":[{{"IP":"100.64.0.1/32","Ports":{{"First":443,"Last":443}}}}]}}"#)?;
            }
            initial.push_str("]}");
            update.push_str(r#"],"PacketFilters":{"extra":[{"SrcIPs":["100.64.0.0/10"],"IPProto":[6],"DstPorts":[{"IP":"100.64.0.1/32","Ports":{"First":22,"Last":22}}]}]}}"#);
            Ok((initial.into_bytes(), update.into_bytes()))
        })().map_err(io::Error::other)
    }

    #[test]
    fn dotted_derp_fields_do_not_create_a_region() -> std::io::Result<()> {
        let flat = ermine_core::state::flat_json(
            br#"{"Regions.1.RegionID":1,"Regions.1.Nodes.0.HostName":"relay.invalid"}"#,
        )?;
        assert!(derp_map(&flat).regions.is_empty());
        Ok(())
    }

    #[test]
    fn a_derp_map_without_regions_keeps_the_old_one() -> io::Result<()> {
        let (_, public, initial) = peer_fixture();
        let region = |id: i64| {
            serde_json::json!({"RegionID":id,"RegionCode":"r","RegionName":"R",
                "Nodes":[{"Name":"n","RegionID":id,"HostName":"a.example","IPv4":"192.0.2.1"}]})
        };
        let mut first = initial;
        first["DERPMap"] = serde_json::json!({"Regions":{"900":region(900),"901":region(901)}});
        let (mut map, _) = Netmap::default().apply(&frame(&first)?, public)?;
        assert_eq!(map.derp_map.regions.len(), 2);
        for derp in [
            serde_json::json!({"HomeParams":{"RegionScore":{"900":2.0}}}),
            serde_json::json!({}),
            serde_json::json!({"Regions":{}}),
            serde_json::json!({"Regions":{"0":region(0)}}),
        ] {
            (map, _) = map.apply(&frame(&serde_json::json!({"DERPMap":derp}))?, public)?;
            assert_eq!(map.derp_map.regions.len(), 2, "{derp}");
        }
        let replaced = serde_json::json!({"DERPMap":{"Regions":{"900":region(900)}}});
        let (map, _) = map.apply(&frame(&replaced)?, public)?;
        assert_eq!(
            map.derp_map.regions.keys().copied().collect::<Vec<_>>(),
            [900]
        );
        Ok(())
    }

    #[test]
    fn region_names_home_flags_and_tags_are_kept() -> io::Result<()> {
        let (identity, public) = identity();
        let initial = serde_json::json!({
            "Node":{"ID":1,"MachineAuthorized":true,"Key":public,"Addresses":["100.64.0.1/32"],
                "Tags":["tag:server"]},
            "Peers":[{"ID":2,"MachineAuthorized":true,"Addresses":["100.64.0.2/32"],
                "Tags":["tag:router","tag:exit"]},
                {"ID":4,"MachineAuthorized":true,"Addresses":["100.64.0.4/32"],"Tags":null}],
            "DERPMap":{"Regions":{
                "900":{"RegionID":900,"RegionCode":"exa","RegionName":"Example",
                    "Nodes":[{"Name":"900a","RegionID":900,"HostName":"a.example","IPv4":"192.0.2.1"}]},
                "901":{"RegionID":901,"RegionCode":"own","RegionName":"Own","Avoid":true,
                    "NoMeasureNoHome":true,
                    "Nodes":[{"Name":"901a","RegionID":901,"HostName":"b.example","IPv4":"192.0.2.2"}]}}}
        });
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let snap = map
            .snapshot(Arc::clone(&identity), UNIX_EPOCH)?
            .ok_or_else(|| invalid("missing snapshot"))?;
        assert_eq!(snap.self_node.tags, ["tag:server"]);
        assert_eq!(snap.peers[0].tags, ["tag:router", "tag:exit"]);
        let (exa, own) = (&snap.derp_map.regions[&900], &snap.derp_map.regions[&901]);
        assert_eq!(
            (exa.name.as_str(), exa.avoid, exa.no_measure_no_home),
            ("Example", false, false)
        );
        assert_eq!(
            (own.name.as_str(), own.avoid, own.no_measure_no_home),
            ("Own", true, true)
        );
        let mut tags = vec!["tag:x".to_owned(); MAX_NODE_TAGS + 1];
        tags.push("t".repeat(MAX_TAG_LEN + 1));
        let many = serde_json::json!({"PeersChanged":[{"ID":3,"MachineAuthorized":true,
            "Addresses":["100.64.0.3/32"],"Tags":tags}]});
        let (map, _) = map.apply(&frame(&many)?, public)?;
        assert_eq!(map.peers[&3].peer.tags.len(), MAX_NODE_TAGS);
        assert!(map.peers[&3].peer.tags.capacity() <= MAX_NODE_TAGS);
        Ok(())
    }

    #[test]
    fn node_text_and_filter_names_are_bounded() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        let long = "n".repeat(MAX_NODE_TEXT + 1);
        initial["Node"]["StableTailnetID"] = long.as_str().into();
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let changed = serde_json::json!({"PeersChanged":[{"ID":3,"MachineAuthorized":true,
            "Addresses":["100.64.0.3/32"],"Name":long,"StableID":long,
            "Hostinfo":{"Hostname":long}}]});
        let (mut map, _) = map.apply(&frame(&changed)?, public)?;
        let (peer, node) = (&map.peers[&3], map.node.as_ref());
        let own = node.map_or("", |n| &n.stable_tailnet_id);
        for text in [&peer.peer.name, &peer.peer.host, &peer.info.stable_id] {
            assert_eq!(
                (text.len(), text.capacity()),
                (MAX_NODE_TEXT, MAX_NODE_TEXT)
            );
        }
        assert_eq!(own.len(), MAX_NODE_TEXT);

        let rule = serde_json::json!([{"SrcIPs":["100.64.0.2"],"CapGrant":[
            {"Dsts":["100.64.0.1/32"],"Caps":["example.com/cap"]}]}]);
        let name = "f".repeat(MAX_FILTER_NAME);
        let named = |name: &str| frame(&serde_json::json!({"PacketFilters":{name:rule}}));
        map.apply_frame(&named(&name)?, public)?;
        assert!(map.grants.contains_key(&name));
        let over = map.apply_frame(&named(&format!("{name}f"))?, public);
        assert!(matches!(over, Err(Rejected::Resync(_))));
        assert_eq!(map.grants.len(), 1);
        Ok(())
    }

    #[test]
    #[ignore = "explicit Linux control-map memory profile"]
    fn profile_control_memory() -> io::Result<()> {
        use ermine_crypto::keys::Export;

        let private = Export::<NodePrivateKey>::from_bytes([1; 32]).into_key();
        let public = private.public_key();
        let identity = Arc::new(Identity::new(
            private,
            Export::<DiscoKeyPair>::from_bytes([2; 32]).into_key(),
        ));
        ermine_core::profile_memory::sample("before_fixture")?;

        let (initial, update) = profile_frames(public)?;
        eprintln!(
            "control fixture initial_bytes={} update_bytes={}",
            initial.len(),
            update.len()
        );
        ermine_core::profile_memory::sample("fixture_frames_ready")?;
        let (mut map, changed) = Netmap::default().apply(&initial, public)?;
        assert!(changed);
        assert_eq!(map.peers.len(), 128);
        ermine_core::profile_memory::sample("map_applied")?;
        let now = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let first = map
            .snapshot(Arc::clone(&identity), now)?
            .ok_or_else(|| invalid("missing snapshot"))?;
        let map_routes: usize = map
            .peers
            .values()
            .map(|p| p.peer.allowed_ips.capacity() * size_of::<IpNet>())
            .sum();
        let map_addresses: usize = map
            .peers
            .values()
            .map(|p| p.peer.addresses.capacity() * size_of::<IpNet>())
            .sum();
        let map_endpoints: usize = map
            .peers
            .values()
            .map(|p| p.peer.endpoints.capacity() * size_of::<SocketAddr>())
            .sum();
        let snapshot_routes: usize = first
            .peers
            .iter()
            .map(|p| p.allowed_ips.capacity() * size_of::<IpNet>())
            .sum();
        let snapshot_endpoints: usize = first
            .peers
            .iter()
            .map(|p| p.endpoints.capacity() * size_of::<SocketAddr>())
            .sum();
        let filter_rules: usize = map.filter.values().flatten().map(rule_bytes).sum();
        eprintln!(
            "control retained map_peer_address_capacity_bytes={map_addresses} map_route_capacity_bytes={map_routes} map_endpoint_capacity_bytes={map_endpoints} snapshot_peer_capacity_bytes={} snapshot_route_capacity_bytes={snapshot_routes} snapshot_endpoint_capacity_bytes={snapshot_endpoints} filter_rule_capacity_bytes={filter_rules} filter_shared={}",
            first.peers.capacity() * size_of::<super::super::Peer>(),
            Arc::ptr_eq(&first.filter, &map.filter)
        );
        ermine_core::profile_memory::sample("first_snapshot")?;
        for _ in 0..1000 {
            let (next, changed) = map.apply(b"{}", public)?;
            assert!(!changed);
            map = next;
        }
        ermine_core::profile_memory::sample("1000_keepalives")?;
        let (mut map, changed) = map.apply(&update, public)?;
        assert!(changed);
        ermine_core::profile_memory::sample("updated_with_old_snapshot")?;
        let second = map
            .snapshot(Arc::clone(&identity), now)?
            .ok_or_else(|| invalid("missing snapshot"))?;
        assert_eq!(second.peers.len(), 128);
        assert!(!Arc::ptr_eq(&first.filter, &second.filter));
        ermine_core::profile_memory::sample("two_snapshots")?;
        drop(first);
        ermine_core::profile_memory::sample("old_snapshot_dropped")?;
        drop((second, map, identity, initial, update));
        ermine_core::profile_memory::sample("all_dropped")?;
        Ok(())
    }

    fn frame(value: &serde_json::Value) -> io::Result<Vec<u8>> {
        serde_json::to_vec(value).map_err(io::Error::other)
    }

    fn large_map(public: NodePublicKey, count: u16) -> io::Result<Vec<u8>> {
        let peers: Vec<_> = (0..count)
            .map(|i| {
                let mut key = [3; 32];
                key[..2].copy_from_slice(&i.to_be_bytes());
                let (a, b) = (i / 250, i % 250 + 1);
                serde_json::json!({"ID":i + 2,"StableID":format!("n{i}"),"MachineAuthorized":true,
                    "Key":NodePublicKey::from_bytes(key),"Name":format!("peer{i}.example.ts.net."),
                    "Addresses":[format!("100.64.{a}.{b}/32")],
                    "AllowedIPs":[format!("100.64.{a}.{b}/32"),format!("10.{a}.{b}.0/24")],
                    "Endpoints":["192.0.2.1:41641","198.51.100.1:41641"],
                    "Tags":["tag:server"],"User":7,
                    "Hostinfo":{"Hostname":format!("peer{i}"),"OS":"linux"}})
            })
            .collect();
        frame(&serde_json::json!({
            "Node":{"ID":1,"Key":public,"MachineAuthorized":true,"Addresses":["100.64.9.1/32"]},
            "Peers":peers}))
    }

    #[test]
    #[ignore = "explicit control-map performance harness"]
    fn profile_control_time() -> io::Result<()> {
        use std::time::{Duration, Instant};
        let (identity, public, _) = peer_fixture();
        let full = large_map(public, 1000)?;
        let wall = SystemTime::now();
        let start = Instant::now();
        let (mut map, _) = Netmap::default().apply(&full, public)?;
        let applied = start.elapsed();
        let start = Instant::now();
        let first = map.snapshot(Arc::clone(&identity), wall)?;
        println!(
            "full_map bytes={} apply_us={} snapshot_us={}",
            full.len(),
            applied.as_micros(),
            start.elapsed().as_micros()
        );
        drop(first);
        let frames = [
            (
                "endpoint_patch",
                serde_json::json!({"PeersChangedPatch":[
                {"NodeID":500,"Endpoints":["203.0.113.1:1000"]}]}),
            ),
            (
                "online_change",
                serde_json::json!({"OnlineChange":{"500":true},
                "PeerSeenChange":{"500":true}}),
            ),
            (
                "peer_changed",
                serde_json::json!({"PeersChanged":[
                {"ID":3,"MachineAuthorized":true,"Addresses":["100.64.9.3/32"]}]}),
            ),
            (
                "peer_removed_added",
                serde_json::json!({"PeersRemoved":[700],"PeersChanged":[
                {"ID":700,"MachineAuthorized":true,"Addresses":["100.64.9.7/32"]}]}),
            ),
        ];
        for (name, value) in frames {
            let bytes = frame(&value)?;
            let rounds = 50_u32;
            let (mut apply, mut snapshot) = (Duration::ZERO, Duration::ZERO);
            for _ in 0..rounds {
                let start = Instant::now();
                let changed = map.apply_frame(&bytes, public).map_err(io::Error::from)?;
                apply += start.elapsed();
                let start = Instant::now();
                if changed {
                    std::hint::black_box(map.snapshot(Arc::clone(&identity), wall)?);
                }
                snapshot += start.elapsed();
            }
            println!(
                "{name} apply_us={} snapshot_us={}",
                (apply / rounds).as_micros(),
                (snapshot / rounds).as_micros()
            );
        }
        Ok(())
    }

    #[test]
    fn a_patch_shares_unchanged_peers_and_costs_what_changed() -> io::Result<()> {
        let (identity, public, _) = peer_fixture();
        let missing = || invalid("missing snapshot");
        let (mut map, _) = Netmap::default().apply(&large_map(public, 200)?, public)?;
        let first = map
            .snapshot(Arc::clone(&identity), SystemTime::now())?
            .ok_or_else(missing)?;
        assert_eq!(first.peers.len(), 200);
        let listed = map.directory();
        let patch = frame(&serde_json::json!({"PeersChangedPatch":[
            {"NodeID":100,"Endpoints":["203.0.113.1:1000"]}]}))?;
        ermine_core::profile_memory::count_allocations(true);
        let changed = map.apply_frame(&patch, public);
        let second = map.snapshot(Arc::clone(&identity), SystemTime::now());
        let allocations = ermine_core::profile_memory::count_allocations(false);
        assert!(changed.map_err(io::Error::from)?);
        let second = second?.ok_or_else(missing)?;
        // 20; a copy of the peer map adds 33.
        assert!(allocations < 40, "{allocations} allocations");
        for (old, new) in first.peers.shared().iter().zip(second.peers.shared()) {
            assert_eq!(Arc::ptr_eq(old, new), old.id != 100, "peer {}", old.id);
        }
        assert_eq!(second.peers[98].id, 100);
        assert_eq!(second.peers[98].endpoints.len(), 1);
        assert_eq!(first.peers[98].endpoints.len(), 2);
        let relisted = map.directory();
        assert_eq!(relisted.nodes.len(), 201);
        for (node, info) in &listed.nodes {
            assert!(Arc::ptr_eq(info, &relisted.nodes[node]));
        }
        let first = second;
        let update = frame(&serde_json::json!({"PeersChanged":[
            {"ID":3,"MachineAuthorized":true,"Addresses":["100.64.9.3/32"],"Online":true}]}))?;
        let (mut map, _) = map.apply(&update, public)?;
        let second = map
            .snapshot(Arc::clone(&identity), SystemTime::now())?
            .ok_or_else(missing)?;
        for (old, new) in first.peers.shared().iter().zip(second.peers.shared()) {
            assert_eq!(Arc::ptr_eq(old, new), old.id != 3, "peer {}", old.id);
        }
        let rebuilt = map.directory();
        let shared = (relisted.nodes.iter())
            .filter(|(node, info)| {
                rebuilt
                    .nodes
                    .get(node)
                    .is_some_and(|i| Arc::ptr_eq(i, info))
            })
            .count();
        assert_eq!(shared, 200);
        Ok(())
    }

    #[test]
    fn patches_for_one_peer_apply_in_wire_order() -> io::Result<()> {
        let (identity, public, initial) = peer_fixture();
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let update = serde_json::json!({"PeersChangedPatch":[
            {"NodeID":2,"Endpoints":["192.0.2.9:41641"]},
            {"NodeID":3,"DERPRegion":3},
            {"NodeID":2,"DERPRegion":7},
            {"NodeID":3,"DERPRegion":4,"Online":true},
            {"NodeID":3,"Online":false}]});
        let (mut map, changed) = map.apply(&frame(&update)?, public)?;
        assert!(changed);
        let snapshot = map
            .snapshot(identity, SystemTime::now())?
            .ok_or_else(|| invalid("missing snapshot"))?;
        let (two, three) = (&snapshot.peers[0], &snapshot.peers[1]);
        assert_eq!(
            two.endpoints,
            ["192.0.2.9:41641".parse().map_err(io::Error::other)?]
        );
        assert_eq!((two.home_derp, three.home_derp), (Some(7), Some(4)));
        assert_eq!(map.peers[&3].info.online, Some(false));
        Ok(())
    }

    #[test]
    fn a_bad_peer_endpoint_is_left_out() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        initial["Peers"][0]["Endpoints"] =
            serde_json::json!(["", "[fe80::1%eth0]:41641", "192.0.2.1:1"]);
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let only = |n: u16| vec![SocketAddr::from(([192, 0, 2, 1], n))];
        assert_eq!(map.peers[&2].peer.endpoints, only(1));
        let patch = serde_json::json!({"PeersChangedPatch":[
            {"NodeID":2,"Endpoints":["nonsense","192.0.2.1:2"]}]});
        let (map, _) = map.apply(&frame(&patch)?, public)?;
        assert_eq!(map.peers[&2].peer.endpoints, only(2));
        Ok(())
    }

    #[test]
    fn a_refused_frame_leaves_the_map_as_it_was() -> io::Result<()> {
        let (identity, public, mut initial) = peer_fixture();
        initial["Health"] = serde_json::json!(["before"]);
        initial["PacketFilter"] = serde_json::json!([{"SrcIPs":["*"],
            "DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}]);
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let missing = || invalid("missing snapshot");
        let before = map
            .snapshot(Arc::clone(&identity), SystemTime::now())?
            .ok_or_else(missing)?;
        let this = |key: NodePublicKey, address: &str| serde_json::json!({"ID":1,"Key":key,"MachineAuthorized":true,"Addresses":[address]});
        let removed: Vec<i64> = (0..=i64::try_from(MAX_WIRE_REMOVED).unwrap_or(0)).collect();
        let resync = [
            b"{".to_vec(),
            frame(&serde_json::json!({"PeersChangedPatch":[
                {"NodeID":2,"Endpoints":"nonsense"}]}))?,
            frame(&serde_json::json!({"Health":["after"],
                "PeersChanged":[{"ID":2,"Addresses":["nonsense"]}]}))?,
            frame(&serde_json::json!({"Health":["after"],"PeersRemoved":removed}))?,
            frame(&serde_json::json!({"Peers":[],"Health":["after"],
                "Node":this(public, "100.64.0.1/24")}))?,
        ];
        let fatal = [frame(&serde_json::json!({"Peers":[],"Health":["after"],
                "Node":this(NodePublicKey::random(), "100.64.0.1/32")}))?];
        for session in [false, true] {
            if session {
                map.begin_session();
            }
            for (bytes, final_) in
                (resync.iter().map(|f| (f, false))).chain(fatal.iter().map(|f| (f, true)))
            {
                let text = String::from_utf8_lossy(&bytes[..bytes.len().min(120)]);
                let refused = map.apply_frame(bytes, public);
                assert_eq!(
                    matches!(refused, Err(Rejected::Fatal(_))),
                    final_,
                    "{text}: {refused:?}"
                );
                assert_eq!(
                    matches!(refused, Err(Rejected::Resync(_))),
                    !final_,
                    "{text}: {refused:?}"
                );
                let after = map
                    .snapshot(Arc::clone(&identity), SystemTime::now())?
                    .ok_or_else(missing)?;
                assert_eq!(after.peers, before.peers, "{text}");
                assert_eq!(after.self_node, before.self_node, "{text}");
                assert!(Arc::ptr_eq(&after.filter, &before.filter), "{text}");
                assert_eq!(map.resync, session);
            }
        }
        initial["Peers"] = serde_json::json!([]);
        let (mut map, changed) = map.apply(&frame(&initial)?, public)?;
        assert!(changed && !map.resync);
        assert_eq!(visible_peers(&mut map, &identity)?, [] as [i64; 0]);
        Ok(())
    }

    fn rules(value: serde_json::Value) -> io::Result<Vec<WireRule>> {
        serde_json::from_value(value).map_err(io::Error::other)
    }

    fn many_ranges() -> Vec<String> {
        (0..=MAX_GRANT_BYTES / size_of::<Span>())
            .map(|i| format!("fd00::{i:x}:1-fd00::{i:x}:fffe"))
            .collect()
    }

    #[test]
    fn grants_share_their_sources_and_stay_within_the_budget() -> io::Result<()> {
        let relay = serde_json::json!({CAP_RELAY: null});
        let grant = |srcs: &[String], caps: &serde_json::Value| {
            serde_json::json!({"SrcIPs":srcs,"CapGrant":[
                {"Dsts":["100.64.0.1/32"],"CapMap":caps}, {"Dsts":["100.64.0.1/32"],"CapMap":caps}]})
        };
        let many = many_ranges();
        assert_eq!(prefixes(&many[7])?.len(), 30);
        let small = ["100.64.0.4".to_owned()];
        let mixed = rules(serde_json::json!([
            grant(&many, &relay),
            grant(&small, &serde_json::json!({"example.com/cap/a": null})),
            grant(&small, &relay)
        ]))?;
        let (grants, skipped) = convert_grants(&mixed);
        assert_eq!((grants.len(), skipped), (4, 2), "only the large rule goes");
        assert!(
            grants[1].gives(CAP_RELAY),
            "relay grants have the first claim"
        );
        assert!(Arc::ptr_eq(&grants[0].src, &grants[1].src));
        // A range is one entry however many prefixes it has.
        assert_eq!(
            convert_grants(&rules(serde_json::json!([grant(&many[..9], &relay)]))?).0[0]
                .src
                .len(),
            9
        );

        let (identity, public, mut initial) = peer_fixture();
        initial["Peers"][0]["Addresses"] = serde_json::json!(["100.64.0.4/32"]);
        initial["PacketFilter"] = serde_json::json!([grant(&small, &relay)]);
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let caps = map
            .snapshot(Arc::clone(&identity), SystemTime::now())?
            .map(|s| s.self_node.relay)
            .ok_or_else(|| invalid("missing snapshot"))?;
        assert_eq!(caps.allowed.len(), 1);
        let half: Vec<String> = (0..MAX_GRANT_BYTES / size_of::<Span>() / 4 + 99)
            .map(|i| format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255))
            .collect();
        for name in ["c", "a", "b"] {
            let update = serde_json::json!({"PacketFilters":{name:[grant(&half, &relay)]}});
            (map, _) = map.apply(&frame(&update)?, public)?;
        }
        let stored: usize = map.grants.values().flatten().map(Grant::bytes).sum();
        assert!(stored <= MAX_GRANT_BYTES, "{stored}");
        assert_eq!(
            map.grants.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a", "b", "base"]
        );
        Ok(())
    }

    #[test]
    fn capability_patches_refresh_exit_dns() -> io::Result<()> {
        let (identity, public, mut initial) = peer_fixture();
        for (peer, services) in initial["Peers"].as_array_mut().unwrap().iter_mut().zip([
            serde_json::json!([{"Proto":"peerapi6","Port":1}, {"Proto":"peerapi-dns","Port":1},
                {"Proto":"peerapi4","Port":41641}]),
            serde_json::json!([{"Proto":"peerapi4","Port":41642},
                {"Proto":"peerapi-dns-proxy","Port":1}]),
        ]) {
            peer["Cap"] = 25.into();
            peer["Hostinfo"] = serde_json::json!({"Services":services});
        }
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let ports = |map: &mut Netmap| -> io::Result<Vec<Option<u16>>> {
            Ok(map
                .snapshot(Arc::clone(&identity), UNIX_EPOCH)?
                .unwrap()
                .peers
                .iter()
                .map(|peer| peer.dns_proxy)
                .collect())
        };
        assert_eq!(ports(&mut map)?, [None, Some(41642)]);
        for (cap, expected) in [(26, Some(41641)), (0, Some(41641)), (25, None)] {
            let update = serde_json::json!({"PeersChangedPatch":[
                {"NodeID":2,"Cap":cap}, {"NodeID":3,"Cap":cap}]});
            (map, _) = map.apply(&frame(&update)?, public)?;
            assert_eq!(ports(&mut map)?, [expected, Some(41642)]);
        }
        Ok(())
    }

    fn peer_fixture() -> (Arc<Identity>, NodePublicKey, serde_json::Value) {
        let (identity, public) = identity();
        let initial = serde_json::json!({
            "Node":{"ID":1,"Key":public,
                "MachineAuthorized":true,"Addresses":["100.64.0.1/32"]},
            "Peers":[
                {"ID":2,"MachineAuthorized":true,"Addresses":["100.64.0.2/32"]},
                {"ID":3,"MachineAuthorized":true,"Addresses":["100.64.0.3/32"]}
            ]
        });
        (identity, public, initial)
    }

    fn visible_peers(map: &mut Netmap, identity: &Arc<Identity>) -> io::Result<Vec<i64>> {
        Ok(map
            .snapshot(Arc::clone(identity), UNIX_EPOCH)?
            .ok_or_else(|| invalid("missing snapshot"))?
            .peers
            .iter()
            .map(|peer| peer.id)
            .collect())
    }

    #[test]
    fn restricted_peers_are_retained_for_updates_but_not_published() -> io::Result<()> {
        for field in ["Peers", "PeersChanged", "PeersChangedPatch"] {
            for restriction in ["MachineAuthorized", "Expired", "UnsignedPeerAPIOnly"] {
                // A patch does not carry it.
                if (field, restriction) == ("PeersChangedPatch", "UnsignedPeerAPIOnly") {
                    continue;
                }
                let (identity, public, initial) = peer_fixture();
                let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
                let mut peer = initial["Peers"][0].clone();
                peer["NodeID"] = 2.into();
                peer[restriction] = (restriction != "MachineAuthorized").into();
                let mut update = serde_json::json!({field:[peer]});
                if field == "Peers" {
                    update[field]
                        .as_array_mut()
                        .unwrap()
                        .push(initial["Peers"][1].clone());
                }
                let (mut map, changed) = map.apply(&frame(&update)?, public)?;
                assert!(changed);
                assert_eq!(map.peers.len(), 2);
                assert_eq!(visible_peers(&mut map, &identity)?, [3], "{update}");
                let key = NodePublicKey::random();
                let (mut map, _) = map.apply(
                    &frame(&serde_json::json!({
                        "PeersChangedPatch":[{"NodeID":2,"Key":key,"Endpoints":["127.0.0.1:1234"]}],
                        "OnlineChange":{"2":true},"PeerSeenChange":{"2":true}
                    }))?,
                    public,
                )?;
                assert_eq!(map.peers[&2].peer.public_key, key);
                assert_eq!(visible_peers(&mut map, &identity)?, [3]);
                let restore = if field == "PeersChangedPatch" {
                    serde_json::json!({field:[{"NodeID":2,"MachineAuthorized":true,"Expired":false}]})
                } else if field == "Peers" {
                    serde_json::json!({field:initial["Peers"]})
                } else {
                    serde_json::json!({field:[initial["Peers"][0]]})
                };
                let (mut map, _) = map.apply(&frame(&restore)?, public)?;
                assert_eq!(visible_peers(&mut map, &identity)?, [2, 3]);
            }
        }
        Ok(())
    }

    #[test]
    fn a_jailed_peer_stays_visible_but_gets_no_relay() -> io::Result<()> {
        let (identity, public, mut initial) = peer_fixture();
        initial["PacketFilter"] = serde_json::json!([{"SrcIPs":["*"],"CapGrant":[
            {"Dsts":["0.0.0.0/0"],"CapMap":{"tailscale.com/cap/relay":[]}}]}]);
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        for jailed in [false, true, false] {
            let patch = serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"IsJailed":jailed}]});
            (map, _) = map.apply(&frame(&patch)?, public)?;
            assert_eq!(visible_peers(&mut map, &identity)?, [2, 3]);
            assert_eq!(map.peers[&2].peer.jailed, jailed);
            let node = map.node.as_ref().ok_or_else(|| invalid("no node"))?;
            let caps = map.relay_caps(node, map.peers.values());
            assert_eq!(caps.allowed.len(), if jailed { 1 } else { 2 });
        }
        Ok(())
    }

    #[test]
    fn a_peer_may_know_this_node_by_another_address() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        initial["Peers"][0]["SelfNodeV4MasqAddrForThisPeer"] = "100.99.0.7".into();
        initial["Peers"][1]["SelfNodeV6MasqAddrForThisPeer"] = "fd7a:115c:a1e0::9:7".into();
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let v4 = "100.99.0.7".parse().ok();
        let v6 = "fd7a:115c:a1e0::9:7".parse().ok();
        assert_eq!(map.peers[&2].peer.self_alias, (v4, None));
        assert_eq!(map.peers[&3].peer.self_alias, (None, v6));
        Ok(())
    }

    #[test]
    fn a_cap_map_patch_replaces_the_relay_attributes() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        initial["Peers"][0]["CapMap"] = serde_json::json!({"disable-relay-client":null});
        initial["Peers"][1]["Capabilities"] = serde_json::json!(["disable-relay-server"]);
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let off = |map: &Netmap, id: i64| {
            let node = &map.peers[&id];
            (node.no_relay_client(), node.no_relay_server())
        };
        assert_eq!((off(&map, 2), off(&map, 3)), ((true, false), (false, true)));
        for (caps, want) in [
            (
                serde_json::json!({"disable-relay-server":null}),
                (false, true),
            ),
            (serde_json::json!({"only-tcp-443":null}), (true, false)),
            (serde_json::Value::Null, (true, false)),
            (serde_json::json!({}), (false, false)),
        ] {
            for id in [2, 3] {
                let patch = serde_json::json!({"PeersChangedPatch":[{"NodeID":id,"CapMap":caps}]});
                let changed;
                (map, changed) = map.apply(&frame(&patch)?, public)?;
                assert_eq!(changed, !caps.is_null(), "{caps}");
            }
            assert_eq!(off(&map, 2), want, "{caps}");
            assert_eq!(off(&map, 3), (want.0, true), "{caps}");
        }
        Ok(())
    }

    #[test]
    fn a_capability_source_admits_its_current_holders() -> io::Result<()> {
        let (identity, public, mut initial) = peer_fixture();
        initial["Peers"][0]["CapMap"] = serde_json::json!({"custom:ops":null,"other":[1]});
        initial["PacketFilter"] = serde_json::json!([
            {"SrcIPs":["cap:custom:ops"],"DstPorts":[{"IP":"*","Ports":{"First":22,"Last":22}}]},
            {"SrcIPs":["100.64.0.3","cap:custom:ops"],
                "DstPorts":[{"IP":"*","Ports":{"First":80,"Last":80}}]}]);
        let allowed = |map: &mut Netmap| -> io::Result<Vec<(u8, u16)>> {
            let filter = map
                .snapshot(Arc::clone(&identity), UNIX_EPOCH)?
                .ok_or_else(|| invalid("no snapshot"))?
                .filter;
            let mut out = Vec::new();
            for (host, port) in [(2, 22), (2, 80), (3, 22), (3, 80)] {
                let info = PacketInfo {
                    src: Ipv4Addr::new(100, 64, 0, host).into(),
                    dst: Ipv4Addr::new(100, 64, 0, 1).into(),
                    ip_proto: 6.into(),
                    port: Some(port),
                };
                if filter.can_access(&info) {
                    out.push((host, port));
                }
            }
            Ok(out)
        };
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        assert_eq!(map.limits_text(), None);
        assert_eq!(allowed(&mut map)?, [(2, 22), (2, 80), (3, 80)]);
        let caps = |id: i64, caps: serde_json::Value| serde_json::json!({"PeersChangedPatch":[{"NodeID":id,"CapMap":caps}]});
        for (update, want) in [
            (
                caps(3, serde_json::json!({"custom:ops":null})),
                &[(2, 22), (2, 80), (3, 22), (3, 80)][..],
            ),
            (caps(2, serde_json::json!({})), &[(3, 22), (3, 80)]),
            (serde_json::json!({"PeersRemoved":[3]}), &[(3, 80)]),
        ] {
            (map, _) = map.apply(&frame(&update)?, public)?;
            assert_eq!(allowed(&mut map)?, want, "{update}");
        }
        // Over the limit: the sources that the rules name stay.
        initial["Peers"][1]["CapMap"] = serde_json::json!({"custom:ops":null});
        (map, _) = map.apply(&frame(&initial)?, public)?;
        let many = (MAX_FILTER_BYTES / size_of::<IpNet>()).div_ceil(3);
        if let Some(node) = map.peers.get_mut(&2) {
            Arc::make_mut(&mut node.peer).addresses = (0..u32::try_from(many)
                .map_err(io::Error::other)?)
                .rev()
                .map(|n| IpNet::from(IpAddr::from(Ipv4Addr::from(0x0a00_0000 + 2 * n))))
                .collect();
        }
        if let Some(node) = map.peers.get_mut(&3) {
            Arc::make_mut(&mut node.peer).addresses =
                vec![IpAddr::from([10, 1, 1, 1]).into(); many];
        }
        assert!(allowed(&mut map)?.contains(&(3, 80)));
        Ok(())
    }

    #[test]
    fn rules_over_the_storage_limit_are_left_out_not_fatal() -> io::Result<()> {
        const COUNT: usize = 1100;
        let (_, public, _) = peer_fixture();
        let rule = |n: usize| {
            format!(
                r#"{{"SrcIPs":["10.{0}.0.1-10.{0}.255.254","11.{0}.0.1-11.{0}.255.254"],
                    "DstPorts":[{{"IP":"10.0.0.1","Ports":{{"First":{n},"Last":{n}}}}}]}}"#,
                n % 256
            )
        };
        let rules = |n: usize| (0..n).map(rule).collect::<Vec<_>>().join(",");
        let node = format!(
            r#""Node":{{"ID":1,"Key":"{public}","MachineAuthorized":true,"Addresses":["100.64.0.1/32"]}}"#
        );
        let map = Netmap::default();
        let frame = format!(r#"{{{node},"PacketFilter":[{}]}}"#, rules(COUNT));
        let (map, _) = map.apply(frame.as_bytes(), public)?;
        let kept = map.filter["base"].len();
        assert!((100..COUNT).contains(&kept), "{kept}");
        assert_eq!(map.ignored_rules["base"], COUNT - kept);
        // What an earlier frame left counts too, and so does the number of sets.
        let sets: Vec<_> = (0..200)
            .map(|n| format!(r#""s{n}":[{}]"#, rules(1)))
            .collect();
        let frame = format!(r#"{{"PacketFilters":{{{}}}}}"#, sets.join(","));
        let (map, _) = map.apply(frame.as_bytes(), public)?;
        let bytes: usize = map.filter.values().flatten().map(rule_bytes).sum();
        assert!(bytes <= MAX_FILTER_BYTES && map.filter.len() <= MAX_FILTER_SETS);
        assert_eq!(map.ignored_rules.len(), MAX_IGNORED);
        Ok(())
    }

    #[test]
    fn null_lists_in_a_rule_match_nothing() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        initial["PacketFilter"] = serde_json::json!([
            {"SrcIPs":null,"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]},
            {"SrcIPs":["*"],"CapGrant":[{"Dsts":null,"Caps":null}]}]);
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let src = &map.filter["base"][0].src;
        assert_eq!((src.pfxs.len(), src.caps.len()), (0, 0));
        Ok(())
    }

    #[test]
    fn grants_give_whois_the_capabilities_of_a_peer() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        let grant = |srcs: &[&str], dst: &str, caps: serde_json::Value| serde_json::json!({"SrcIPs":srcs,"CapGrant":[{"Dsts":[dst],"CapMap":caps}]});
        let me = "100.64.0.1/32";
        initial["PacketFilter"] = serde_json::json!([
            grant(&["100.64.0.2-100.64.0.9"], me, serde_json::json!({"a.com/x":[{"k":"]"}], "a.com/y":null, "bad":7})),
            grant(&["100.64.0.2"], me, serde_json::json!({"a.com/x":[2, "t"], "a.com/y":[]})),
            grant(&["*"], "100.64.0.7/32", serde_json::json!({"elsewhere":null})),
            {"SrcIPs":["100.64.0.3"],"CapGrant":[{"Dsts":[me],"Caps":["old"]}]}]);
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let dsts = [IpAddr::from([100, 64, 0, 1])];
        let caps = |map: &Netmap, host: u8| -> Vec<String> {
            map.directory()
                .peer_caps([100, 64, 0, host].into(), &dsts)
                .into_iter()
                .map(|(name, values)| format!("{name}={values}"))
                .collect()
        };
        assert_eq!(
            caps(&map, 2),
            [r#"a.com/x=[{"k":"]"},2,"t"]"#, "a.com/y=null"]
        );
        assert_eq!(
            caps(&map, 3),
            [r#"a.com/x=[{"k":"]"}]"#, "a.com/y=null", "old=null"]
        );
        assert_eq!(caps(&map, 10).len(), 0);
        let v6 = IpAddr::from([0xfd7a, 0, 0, 0, 0, 0, 0, 2]);
        assert!(map.directory().peer_caps(v6, &dsts).is_empty());

        let big = serde_json::json!({"big":["x".repeat(MAX_GRANT_BYTES)]});
        let more = serde_json::json!({"PacketFilters":{
            "a":[grant(&["*"], me, serde_json::json!({"more":null})), grant(&["*"], me, big)]}});
        (map, _) = map.apply(&frame(&more)?, public)?;
        assert_eq!(caps(&map, 10), ["more=null"]);
        // A clear drops the base filter of its own frame too, as the access rules do.
        let mut clear = serde_json::json!({"PacketFilters":{"*":null}});
        clear["PacketFilter"] = initial["PacketFilter"].clone();
        (map, _) = map.apply(&frame(&clear)?, public)?;
        assert_eq!(caps(&map, 2).len(), 0);
        assert!(map.filter.is_empty());
        Ok(())
    }

    #[test]
    fn hybrid_support_follows_the_map() -> io::Result<()> {
        use super::super::HybridSupport as S;
        const DISABLE: &str = "https://tailscale.com/cap/disable-hybrid-handshakes";
        let (identity, public, mut initial) = peer_fixture();
        initial["Peers"][0]["Key"] = serde_json::json!(NodePublicKey::random());
        initial["Peers"][0]["Cap"] = 152.into();
        let mut map = Netmap::default();
        let support = |map: &mut Netmap| -> io::Result<S> {
            let snapshot = map.snapshot(Arc::clone(&identity), UNIX_EPOCH)?;
            let peers = snapshot.ok_or_else(|| invalid("no snapshot"))?.peers;
            Ok(peers
                .iter()
                .find(|p| p.id == 2)
                .map_or(S::Unknown, |p| p.hybrid))
        };
        (map, _) = map.apply(&frame(&initial)?, public)?;
        assert_eq!(support(&mut map)?, S::Yes);
        for (cap, want) in [(148, S::Cap(148)), (153, S::Yes)] {
            let patch = serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"Cap":cap}]});
            (map, _) = map.apply(&frame(&patch)?, public)?;
            assert_eq!(support(&mut map)?, want);
        }
        for (patch, want) in [
            (serde_json::json!({"CapMap":{DISABLE:null}}), S::Disabled),
            (serde_json::json!({"CapMap":{}}), S::Yes),
        ] {
            let mut patch = patch;
            patch["NodeID"] = 2.into();
            let patch = serde_json::json!({"PeersChangedPatch":[patch]});
            (map, _) = map.apply(&frame(&patch)?, public)?;
            assert_eq!(support(&mut map)?, want);
        }
        for (field, value, want) in [
            ("Capabilities", serde_json::json!([DISABLE]), S::Disabled),
            (
                "Hostinfo",
                serde_json::json!({"IPNVersion":"1.104.4-t0"}),
                S::Version,
            ),
            (
                "Hostinfo",
                serde_json::json!({"IPNVersion":"1.106.3-t0"}),
                S::Yes,
            ),
            ("Hostinfo", serde_json::json!({}), S::Yes),
        ] {
            let mut peer = initial["Peers"][0].clone();
            peer[field] = value;
            let update = serde_json::json!({"PeersChanged":[peer]});
            (map, _) = map.apply(&frame(&update)?, public)?;
            assert_eq!(support(&mut map)?, want, "{field}");
        }
        Ok(())
    }

    #[test]
    fn presence_moves_the_directory_without_a_new_map() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        for i in 0..2 {
            initial["Peers"][i]["Key"] = serde_json::json!(NodePublicKey::random());
        }
        initial["Peers"][0]["User"] = 7.into();
        initial["Peers"][0]["Hostinfo"] = serde_json::json!({"OS": "x".repeat(40)});
        initial["UserProfiles"] =
            serde_json::json!([{"ID":7,"LoginName":"a@example.com","DisplayName":"A"}]);
        let (map, changed) = Netmap::default().apply(&frame(&initial)?, public)?;
        assert!(changed);
        let key = map.peers[&2].peer.public_key;
        let info = map.directory().nodes.get(&key).cloned().unwrap_or_default();
        assert_eq!((info.user, info.os.len(), info.online), (7, MAX_OS, None));
        assert!(map.peers[&2].info.os.capacity() <= MAX_OS);
        assert_eq!(map.directory().users[&7].login_name, "a@example.com");
        let mut map = map;
        for update in [
            serde_json::json!({"OnlineChange":{"2":true},"PeerSeenChange":{"2":true}}),
            serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"Online":false}]}),
            serde_json::json!({"UserProfiles":[{"ID":8,"LoginName":"b@example.com"}]}),
        ] {
            let (next, changed) = map.apply(&frame(&update)?, public)?;
            assert!(!changed, "{update}");
            map = next;
        }
        let info = map.directory().nodes.get(&key).cloned().unwrap_or_default();
        assert_eq!(info.online, Some(false));
        assert!(info.last_seen.is_some());
        assert!(map.directory().users.contains_key(&8));
        let update = serde_json::json!({"PeersChangedPatch":[
            {"NodeID":2,"Online":true,"Endpoints":["192.0.2.9:41641"]}]});
        let (map, changed) = map.apply(&frame(&update)?, public)?;
        assert!(changed);
        assert_eq!(map.directory().nodes[&key].online, Some(true));
        Ok(())
    }

    #[test]
    fn presence_patches_the_directory_in_place() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        for i in 0..2 {
            initial["Peers"][i]["Key"] = serde_json::json!(NodePublicKey::random());
        }
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let published = |map: &Netmap| Arc::as_ptr(&map.directory()) as usize;
        let first = published(&map);
        for update in [
            serde_json::json!({"OnlineChange":{"2":true},"PeerSeenChange":{"3":true}}),
            serde_json::json!({"PeersChangedPatch":[{"NodeID":3,"Online":false}]}),
            serde_json::json!({"UserProfiles":[{"ID":8,"LoginName":"b@example.com"}]}),
            serde_json::json!({"OnlineChange":{"99":true}}),
        ] {
            let (next, changed) = map.apply(&frame(&update)?, public)?;
            assert!(!changed, "{update}");
            map = next;
            assert_eq!(published(&map), first, "{update}");
        }
        let patched = map.directory();
        map.publish_directory();
        let rebuilt = map.directory();
        assert_ne!(Arc::as_ptr(&rebuilt) as usize, first);
        assert_eq!(patched.nodes, rebuilt.nodes);
        assert_eq!(patched.users, rebuilt.users);
        assert_eq!(
            patched.nodes[&map.peers[&2].peer.public_key].online,
            Some(true)
        );
        assert_eq!(
            patched.nodes[&map.peers[&3].peer.public_key].online,
            Some(false)
        );
        assert!(
            patched.nodes[&map.peers[&3].peer.public_key]
                .last_seen
                .is_some()
        );
        assert!(patched.users.contains_key(&8));
        let held = map.directory();
        let update = serde_json::json!({"OnlineChange":{"2":false}});
        let (map, _) = map.apply(&frame(&update)?, public)?;
        assert_eq!(
            held.nodes[&map.peers[&2].peer.public_key].online,
            Some(true)
        );
        assert_eq!(
            map.directory().nodes[&map.peers[&2].peer.public_key].online,
            Some(false)
        );
        Ok(())
    }

    #[test]
    fn presence_of_a_key_twin_leaves_the_directory_as_a_rebuild() -> io::Result<()> {
        for stable in [["a", "b"], ["", ""]] {
            let (_, public, mut initial) = peer_fixture();
            let key = NodePublicKey::random();
            for (i, stable) in stable.into_iter().enumerate() {
                initial["Peers"][i]["Key"] = serde_json::json!(key);
                initial["Peers"][i]["StableID"] = stable.into();
            }
            let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
            assert_eq!(map.directory().nodes[&key].stable_id, stable[1]);
            for (update, online) in [
                (serde_json::json!({"OnlineChange":{"2":true}}), None),
                (serde_json::json!({"OnlineChange":{"3":true}}), Some(true)),
                (serde_json::json!({"OnlineChange":{"2":false}}), Some(true)),
                (
                    serde_json::json!({"OnlineChange":{"3":false,"2":true}}),
                    Some(false),
                ),
            ] {
                let (next, changed) = map.apply(&frame(&update)?, public)?;
                assert!(!changed, "{update}");
                map = next;
                assert_eq!(map.directory().nodes[&key].online, online, "{update}");
            }
        }
        Ok(())
    }

    #[test]
    fn presence_beside_full_peers_applies_and_users_make_room() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        for i in 0..2 {
            initial["Peers"][i]["Key"] = serde_json::json!(NodePublicKey::random());
        }
        initial["Peers"][0]["User"] = 7.into();
        initial["OnlineChange"] = serde_json::json!({"2":true});
        initial["UserProfiles"] = (100..100 + i64::try_from(MAX_USERS).unwrap_or(256))
            .map(|id| serde_json::json!({"ID":id,"LoginName":"gone"}))
            .collect();
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        assert_eq!(map.peers[&2].info.online, Some(true));
        assert_eq!(map.users.len(), MAX_USERS);
        let update = serde_json::json!({"UserProfiles":[{"ID":7,"LoginName":"a@example.com"}]});
        let (map, _) = map.apply(&frame(&update)?, public)?;
        assert_eq!(map.users[&7].login_name, "a@example.com");
        assert!(map.users.len() < MAX_USERS);
        let mut full = map;
        full.users = Arc::new(
            (100..100 + i64::try_from(MAX_USERS).unwrap_or(256))
                .map(|id| {
                    (
                        id,
                        UserProfile {
                            id,
                            ..UserProfile::default()
                        },
                    )
                })
                .collect(),
        );
        if let Some(node) = full.peers.values_mut().next() {
            Arc::make_mut(&mut node.info).user = 9;
        }
        let mut profiles: Vec<_> = (2000..2000 + i64::try_from(MAX_USERS).unwrap_or(256))
            .map(|id| serde_json::json!({"ID":id,"LoginName":"x"}))
            .collect();
        profiles.push(serde_json::json!({"ID":9,"LoginName":"b@example.com"}));
        let update = serde_json::json!({ "UserProfiles": profiles });
        let (map, _) = full.apply(&frame(&update)?, public)?;
        assert!(map.users.contains_key(&9));
        assert!(map.users.len() <= MAX_USERS);
        Ok(())
    }

    #[test]
    fn profiles_stay_bounded_when_all_retained_users_are_referenced() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        initial["Peers"] = (1..=MAX_USERS + 2)
            .map(|id| serde_json::json!({"ID":id + 1,"User":id,"Addresses":["100.64.0.2/32"]}))
            .collect();
        initial["UserProfiles"] = (1..MAX_USERS)
            .map(|id| serde_json::json!({"ID":id,"LoginName":"old"}))
            .collect();
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let login = format!("x{}", "\u{e9}".repeat(MAX_PROFILE_TEXT));
        let update = serde_json::json!({"UserProfiles":[
            {"ID":MAX_USERS + 3,"LoginName":"unreferenced"},
            {"ID":MAX_USERS,"LoginName":"first referenced newcomer"},
            {"ID":MAX_USERS + 1,"LoginName":"second referenced newcomer"},
            {"ID":MAX_USERS + 2,"LoginName":"third referenced newcomer"},
            {"ID":1,"LoginName":login,"DisplayName":login,"ProfilePicURL":login}
        ]});
        let (map, changed) = map.apply(&frame(&update)?, public)?;
        assert!(!changed);
        assert_eq!(map.users.len(), MAX_USERS);
        assert_eq!(
            map.users
                .last_key_value()
                .map(|(_, user)| user.login_name.as_str()),
            Some("first referenced newcomer")
        );
        let user = &map.users[&1];
        let expected = &login[..login.floor_char_boundary(MAX_PROFILE_TEXT)];
        for text in [&user.login_name, &user.display_name, &user.profile_pic_url] {
            assert_eq!(text, expected);
            assert!(text.capacity() <= MAX_PROFILE_TEXT);
        }
        Ok(())
    }

    #[test]
    fn headscale_expired_full_peer_requires_full_reauthorization() -> io::Result<()> {
        let (identity, public, initial) = peer_fixture();
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let (mut map, _) = map.apply(
            &frame(&serde_json::json!({"PeersChanged":[{
                "ID":2,"Addresses":["100.64.0.2/32"],"Expired":true,
                "KeyExpiry":"1970-01-01T00:00:00Z"
            }]}))?,
            public,
        )?;
        assert_eq!(visible_peers(&mut map, &identity)?, [3]);
        let (mut map, _) = map.apply(
            &frame(&serde_json::json!({"PeersChangedPatch":[{
                "NodeID":2,"KeyExpiry":"0001-01-01T00:00:00Z","MachineAuthorized":true
            }]}))?,
            public,
        )?;
        assert_eq!(visible_peers(&mut map, &identity)?, [3]);
        let (mut map, _) = map.apply(
            &frame(&serde_json::json!({
                "PeersChanged":[initial["Peers"][0]]
            }))?,
            public,
        )?;
        assert_eq!(visible_peers(&mut map, &identity)?, [2, 3]);
        Ok(())
    }

    #[test]
    fn expiry_patch_and_reauthorization_preserve_independent_restrictions() -> io::Result<()> {
        let (identity, public, initial) = peer_fixture();
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        for (patch, expected) in [
            (
                serde_json::json!({"KeyExpiry":"1970-01-01T00:00:00Z"}),
                vec![3],
            ),
            (
                serde_json::json!({"KeyExpiry":"0001-01-01T00:00:00Z"}),
                vec![2, 3],
            ),
            (
                serde_json::json!({"MachineAuthorized":false,"Expired":true}),
                vec![3],
            ),
            (serde_json::json!({"MachineAuthorized":true}), vec![3]),
            (serde_json::json!({"Expired":false}), vec![2, 3]),
        ] {
            let mut patch = patch;
            patch["NodeID"] = 2.into();
            (map, _) = map.apply(
                &frame(&serde_json::json!({"PeersChangedPatch":[patch]}))?,
                public,
            )?;
            assert_eq!(visible_peers(&mut map, &identity)?, expected);
        }
        Ok(())
    }

    #[test]
    fn restrictions_do_not_hide_malformed_peers_or_change_self_validation() -> io::Result<()> {
        let (_, public, initial) = peer_fixture();
        for restriction in ["MachineAuthorized", "Expired", "IsJailed", "omitted"] {
            let mut node = initial["Node"].clone();
            if restriction == "omitted" {
                node.as_object_mut().unwrap().remove("MachineAuthorized");
            } else {
                node[restriction] = (restriction != "MachineAuthorized").into();
            }
            let fatal = matches!(restriction, "Expired" | "IsJailed");
            assert_eq!(
                Netmap::default()
                    .apply(&frame(&serde_json::json!({"Node":node}))?, public)
                    .is_err(),
                fatal
            );
        }
        for field in ["Peers", "PeersChanged", "PeersChangedPatch"] {
            for (name, bad) in [
                ("Expired", serde_json::Value::Null),
                ("IsJailed", serde_json::Value::Null),
                ("Endpoints", serde_json::json!("bad endpoint")),
            ] {
                let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
                let peer =
                    serde_json::json!({"ID":2,"NodeID":2,"MachineAuthorized":false,name:bad});
                assert!(
                    map.apply(&frame(&serde_json::json!({field:[peer]}))?, public)
                        .is_err()
                );
            }
            let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
            let peer = serde_json::json!({"ID":2,"NodeID":2,"KeyExpiry":"invalid"});
            let (map, _) = map.apply(&frame(&serde_json::json!({field:[peer]}))?, public)?;
            assert!(!map.peers.contains_key(&2));
            assert_eq!(map.peers.contains_key(&3), field != "Peers");
        }
        for field in ["Peers", "PeersChanged"] {
            let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
            let peer = serde_json::json!({"ID":2,"Expired":true,"Addresses":["100.64.0.2/24"]});
            let (map, _) = map.apply(&frame(&serde_json::json!({field:[peer]}))?, public)?;
            assert!(!map.peers.contains_key(&2));
            assert_eq!(map.peers.contains_key(&3), field != "Peers");
            assert!(map.dropped.contains(&2));
        }
        let duplicate = serde_json::json!({"Peers":[
            {"ID":2,"Addresses":["100.64.0.2/32"]},{"ID":2,"Addresses":["100.64.0.9/32"]}]});
        let (map, _) = Netmap::default()
            .apply(&frame(&initial)?, public)?
            .0
            .apply(&frame(&duplicate)?, public)?;
        assert_eq!(map.peers.len(), 1);
        assert_eq!(map.peers[&2].peer.addresses[0].to_string(), "100.64.0.9/32");
        let excessive: Vec<_> = (2..=i64::try_from(MAX_PEERS).unwrap() + 2)
            .map(|id| serde_json::json!({"ID":id,"Expired":true}))
            .collect();
        let (map, _) = Netmap::default()
            .apply(&frame(&initial)?, public)?
            .0
            .apply(&frame(&serde_json::json!({"Peers":excessive}))?, public)?;
        assert_eq!(map.peers.len(), MAX_PEERS);
        assert_eq!(map.peers.keys().next_back().copied(), Some(1025));
        assert_eq!(map.dropped.iter().copied().collect::<Vec<_>>(), [1026]);
        let more = serde_json::json!({"PeersChanged":[{"ID":5000},{"ID":2,"Expired":false}]});
        let (map, _) = map.apply(&frame(&more)?, public)?;
        assert!(!map.peers.contains_key(&5000) && map.dropped.contains(&5000));
        assert!(!map.peers[&2].restrictions.expired);
        let unknown =
            serde_json::json!({"PeersChangedPatch":[{"NodeID":99,"MachineAuthorized":false}]});
        let (map, _) = Netmap::default()
            .apply(&frame(&initial)?, public)?
            .0
            .apply(&frame(&unknown)?, public)?;
        assert_eq!(map.peers.len(), 2);
        Ok(())
    }

    #[test]
    fn oversized_endpoint_lists_keep_the_first_addresses() -> io::Result<()> {
        let (_, public, initial) = peer_fixture();
        let base = || {
            Netmap::default()
                .apply(&frame(&initial)?, public)
                .map(|(m, _)| m)
        };
        let endpoints: Vec<_> = (1..=3 * MAX_NODE_ENDPOINTS)
            .map(|port| format!("127.0.0.1:{port}"))
            .collect();
        for field in ["Peers", "PeersChanged", "PeersChangedPatch"] {
            let peer = serde_json::json!({"ID":2,"NodeID":2,"Addresses":["100.64.0.2/32"],"Endpoints":endpoints});
            let (map, _) = base()?.apply(&frame(&serde_json::json!({field:[peer]}))?, public)?;
            let retained = &map.peers[&2].peer.endpoints;
            assert_eq!(retained.len(), MAX_NODE_ENDPOINTS);
            assert!(retained.capacity() <= MAX_NODE_ENDPOINTS);
            for (index, endpoint) in retained.iter().enumerate() {
                assert_eq!(usize::from(endpoint.port()), index + 1);
            }
        }

        let patch = |endpoints: serde_json::Value| {
            frame(&serde_json::json!({
                "PeersChangedPatch":[{"NodeID":2,"Endpoints":endpoints}]
            }))
        };
        let (map, _) = base()?.apply(&patch(serde_json::json!([endpoints[0]]))?, public)?;
        let (map, changed) = map.apply(&patch(serde_json::Value::Null)?, public)?;
        assert!(!changed);
        assert_eq!(map.peers[&2].peer.endpoints.len(), 1);
        let (map, changed) = map.apply(&patch(serde_json::json!([]))?, public)?;
        assert!(changed);
        assert_eq!(map.peers[&2].peer.endpoints, []);
        Ok(())
    }

    #[test]
    fn a_refused_node_reports_why() -> io::Result<()> {
        let public = NodePublicKey::random();
        let body = serde_json::json!({
            "Node": {"ID": 1, "Key": public, "Addresses": null, "MachineAuthorized": true},
            "Health": ["node OS changed since last connection"],
        });
        let Err(error) = Netmap::default().apply(&frame(&body)?, public) else {
            panic!("a node without addresses was accepted");
        };
        assert_eq!(
            error.to_string(),
            "local node has no assigned addresses; control says: node OS changed since last connection"
        );
        Ok(())
    }

    #[test]
    fn malformed_map_diagnostic_does_not_echo_server_value() {
        let body = br#"{"Node":{"MachineAuthorized":"sensitive-server-value"}}"#;
        let result = Netmap::default().apply(body, NodePublicKey::random());
        let Err(error) = result else {
            panic!("invalid node accepted");
        };
        assert!(error.to_string().contains("invalid JSON (Data"));
        assert!(!error.to_string().contains("sensitive-server-value"));
        assert!(!format!("{error:?}").contains("sensitive-server-value"));
    }

    #[test]
    fn accepts_single_stack_and_reordered_addresses_and_preserves_routes() -> io::Result<()> {
        let (identity, public) = identity();
        let initial = serde_json::json!({"Node":{"ID":1,"MachineAuthorized":true,"Key":public,
            "Addresses":["fd7a:115c:a1e0::1/128","100.64.0.1/32"]},
            "Peers":[{"ID":2,"MachineAuthorized":true,"Addresses":["100.64.0.2/32"]},
                     {"ID":3,"MachineAuthorized":true,"Addresses":["fd7a:115c:a1e0::3/128"],"AllowedIPs":["10.3.0.0/16"]}]});
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let first = map
            .snapshot(Arc::clone(&identity), UNIX_EPOCH)?
            .ok_or_else(|| invalid("missing snapshot"))?;
        assert_eq!(
            first.peers[0].allowed_ips,
            vec!["100.64.0.2/32".parse::<IpNet>().map_err(io::Error::other)?]
        );
        assert_eq!(
            first.peers[1].allowed_ips,
            vec!["10.3.0.0/16".parse::<IpNet>().map_err(io::Error::other)?]
        );
        let reorder = serde_json::json!({"Node":{"ID":1,"MachineAuthorized":true,"Key":public,
            "Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"]}});
        let (mut map, _) = map.apply(&frame(&reorder)?, public)?;
        let reordered = map
            .snapshot(Arc::clone(&identity), UNIX_EPOCH)?
            .ok_or_else(|| invalid("missing snapshot"))?;
        assert_eq!(first.addresses, reordered.addresses);
        for single in ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"] {
            let frame = frame(
                &serde_json::json!({"Node":{"MachineAuthorized":true,"Key":public,"Addresses":[single]}}),
            )?;
            let (mut single_map, _) = Netmap::default().apply(&frame, public)?;
            let snapshot = single_map
                .snapshot(Arc::clone(&identity), UNIX_EPOCH)?
                .ok_or_else(|| invalid("missing snapshot"))?;
            assert_eq!(
                snapshot.addresses,
                vec![single.parse::<IpNet>().map_err(io::Error::other)?]
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_missing_invalid_and_excessive_assigned_addresses() -> io::Result<()> {
        let public = NodePublicKey::random();
        for addresses in [
            vec![],
            vec!["0.0.0.0/32"],
            vec!["::/128"],
            vec!["100.64.0.1/24"],
            vec!["100.64.0.1/32"; MAX_NODE_ADDRESSES + 1],
        ] {
            let node = serde_json::json!({"Node":{"MachineAuthorized":true,"Key":public,"Addresses":addresses}});
            assert!(Netmap::default().apply(&frame(&node)?, public).is_err());
        }
        Ok(())
    }

    #[test]
    fn maps_apply_deltas_and_policy_and_expiry() -> io::Result<()> {
        let local = NodePublicKey::random();
        let peer = NodePublicKey::random();
        let map = serde_json::json!({
            "Node": {"ID":1,"MachineAuthorized":true,"Key":local,"Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"]},
            "Peers": [{"ID":2,"MachineAuthorized":true,"Key":peer,"Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"],"Endpoints":["127.0.0.1:1234"]}],
            "PacketFilter":[{"SrcIPs":["100.64.0.2"],"DstPorts":[{"IP":"100.64.0.1","Ports":{"First":443,"Last":443}}]}]
        });
        let (map, changed) = Netmap::default().apply(&frame(&map)?, local)?;
        assert!(changed);
        assert_eq!(map.peers.len(), 1);
        let info = PacketInfo {
            src: "100.64.0.2".parse().map_err(io::Error::other)?,
            dst: "100.64.0.1".parse().map_err(io::Error::other)?,
            ip_proto: 6.into(),
            port: Some(443),
        };
        assert!(map.filter.can_access(&info));
        assert!(!map.filter.can_access(&PacketInfo {
            port: Some(80),
            ..info
        }));
        let patch = serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"Endpoints":["127.0.0.1:4444"],"KeyExpiry":"1970-01-01T00:00:00Z"}], "PacketFilters":{"*":null}});
        let (map, changed) = map.apply(&frame(&patch)?, local)?;
        assert!(changed);
        assert_eq!(map.peers[&2].peer.endpoints[0].port(), 4444);
        assert_eq!(map.peers[&2].peer.key_expiry, Some(UNIX_EPOCH));
        assert!(map.filter.is_empty());
        Ok(())
    }
    #[test]
    fn fails_closed_on_restrictions_bad_patches_and_filter_capabilities() -> io::Result<()> {
        let (_, local, initial) = peer_fixture();
        let base = || {
            Netmap::default()
                .apply(&frame(&initial)?, local)
                .map(|(m, _)| m)
        };
        let map = serde_json::json!({"Node":{"MachineAuthorized":false}});
        assert!(base()?.apply(&frame(&map)?, local).is_err());
        for rule in [
            serde_json::json!({"SrcIPs":["cap:"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}),
            serde_json::json!({"SrcIPs":["*"],"DstPorts":[],"CapGrant":[]}),
            serde_json::json!({"SrcIPs":["*"]}),
            serde_json::json!({"SrcIPs":["nonsense"],"DstPorts":[]}),
            serde_json::json!({"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":2,"Last":1}}]}),
        ] {
            let good = serde_json::json!({"SrcIPs":["100.64.0.2"],"DstPorts":[{"IP":"*","Ports":{"First":22,"Last":22}}]});
            let map = serde_json::json!({"PacketFilter":[rule, good]});
            let (map, _) = base()?.apply(&frame(&map)?, local)?;
            assert_eq!(
                map.filter.values().map(Vec::len).sum::<usize>(),
                1,
                "{rule}"
            );
            assert_eq!(
                map.limits_text().as_deref(),
                Some("1 access rules ignored: not supported or over a limit")
            );
            let (map, _) = map.apply(&frame(&serde_json::json!({"PacketFilter":[]}))?, local)?;
            assert_eq!(map.limits_text(), None);
        }
        let disabled = frame(&serde_json::json!({"TKAInfo":{"Disabled":true}}))?;
        assert!(base()?.apply(&disabled, local).is_ok());
        Ok(())
    }

    #[test]
    fn saas_first_map_with_signed_peers_and_omitted_machine_authorized()
    -> Result<(), Box<dyn std::error::Error>> {
        use base64::Engine as _;
        let (identity, public) = identity();
        let (p2, p3) = (NodePublicKey::random(), NodePublicKey::random());
        let lock = tka::test_lock(&[public, p2, p3])?;
        let b64 = &base64::engine::general_purpose::STANDARD;
        let authority = tka::Authority::from_genesis(&lock.genesis)?;
        let mut map = Netmap {
            authority: Some(authority),
            ..Netmap::default()
        };
        let peer = |id: i64, key: NodePublicKey, sig: &[u8]| {
            serde_json::json!({"ID": id, "Key": key, "DiscoKey": DiscoKeyPair::random().public(),
                "HomeDERP": 1, "Addresses": [format!("100.64.0.{id}/32")],
                "KeySignature": b64.encode(sig)})
        };
        let frame = frame(&serde_json::json!({
            "Node": {"ID": 1, "MachineAuthorized": true, "Key": public,
                "Addresses": ["100.64.0.1/32"], "KeySignature": b64.encode(&lock.signatures[0])},
            "PeersChanged": [peer(2, p2, &lock.signatures[1]), peer(3, p3, &lock.signatures[2])],
            "TKAInfo": {"Head": lock.head}}))?;
        map.begin_session();
        (map, _) = map.apply(&frame, public)?;
        let authority = map.authority.as_ref().ok_or("no authority")?;
        authority.verify_node(&public, &lock.signatures[0])?;
        assert_eq!(visible_peers(&mut map, &identity)?, [2, 3]);
        assert!(map.refused.is_empty());
        Ok(())
    }
    #[test]
    fn refused_keys_are_forgotten_when_their_peers_leave() -> Result<(), Box<dyn std::error::Error>>
    {
        use base64::Engine as _;
        let (identity, public) = identity();
        let lock = tka::test_lock(&[public])?;
        let b64 = &base64::engine::general_purpose::STANDARD;
        let mut map = Netmap {
            authority: Some(tka::Authority::from_genesis(&lock.genesis)?),
            ..Netmap::default()
        };
        for round in 0..3 {
            let peers: Vec<_> = (0..3)
                .map(|i| {
                    serde_json::json!({"ID": 2 + i, "MachineAuthorized": true,
                        "Key": NodePublicKey::random(), "Addresses": [format!("100.64.0.{}/32", 2 + i)]})
                })
                .collect();
            let frame = frame(&serde_json::json!({
                "Node": {"ID": 1, "MachineAuthorized": true, "Key": public,
                    "Addresses": ["100.64.0.1/32"], "KeySignature": b64.encode(&lock.signatures[0])},
                "Peers": peers, "TKAInfo": {"Head": lock.head}}))?;
            (map, _) = map.apply(&frame, public)?;
            let snapshot = map
                .snapshot(Arc::clone(&identity), SystemTime::now())?
                .ok_or("missing snapshot")?;
            assert!(snapshot.peers.is_empty(), "round {round}");
            assert_eq!(map.refused.len(), 3);
        }
        Ok(())
    }
    #[test]
    fn publication_checks_identity_expiry_and_shares_policy() -> io::Result<()> {
        let (identity, public) = identity();
        let peer = NodePublicKey::random();
        let map = serde_json::json!({"Node":{"ID":1,"MachineAuthorized":true,"Key":public,"Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"]},
          "Peers":[{"ID":2,"MachineAuthorized":true,"Key":peer,"Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"],"KeyExpiry":"1970-01-01T00:16:50Z"}]});
        let (mut map, _) = Netmap::default().apply(&frame(&map)?, public)?;
        let before = UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let first = map
            .snapshot(Arc::clone(&identity), before)?
            .ok_or_else(|| invalid("missing snapshot"))?;
        assert_eq!(first.peers.len(), 1);
        assert!(Arc::ptr_eq(&first.identity, &identity));
        assert!(Arc::ptr_eq(&first.filter, &map.filter));
        assert_eq!(
            map.expiry(),
            Some(UNIX_EPOCH + std::time::Duration::from_secs(1010))
        );
        let after = map
            .snapshot(
                Arc::clone(&identity),
                UNIX_EPOCH + std::time::Duration::from_secs(1010),
            )?
            .ok_or_else(|| invalid("missing snapshot"))?;
        assert!(after.peers.is_empty());
        assert!(map.expiry().is_none());
        let expired = serde_json::json!({"Node":{"ID":1,"MachineAuthorized":true,"Key":public,"Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"],"KeyExpiry":"1970-01-01T00:00:00Z"}});
        let (mut map, _) = map.apply(&frame(&expired)?, public)?;
        assert!(map.snapshot(identity, before).is_err());
        Ok(())
    }

    #[test]
    fn keepalives_do_not_rebuild_bootstrap_nodes() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        initial["DERPMap"] = serde_json::json!({"Regions":{"1":{"RegionID":1,"Nodes":[
            {"Name":"a","HostName":"a.test","IPv4":"192.0.2.1"}]}}});
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        ermine_core::profile_memory::count_allocations(true);
        for _ in 0..16 {
            let (next, changed) = map.apply(br#"{"KeepAlive":true}"#, public).unwrap();
            assert!(!changed);
            map = next;
        }
        let allocations = ermine_core::profile_memory::count_allocations(false);
        assert!(allocations <= 32, "{allocations}: only the parser's own");
        Ok(())
    }

    #[test]
    fn expiry_tracks_patches_before_the_next_snapshot() -> io::Result<()> {
        use std::time::Duration;
        let (identity, public, mut initial) = peer_fixture();
        initial["Peers"][0]["KeyExpiry"] = "1970-01-01T00:20:00Z".into();
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        map.snapshot(identity, UNIX_EPOCH + Duration::from_secs(1000))?;
        let patch = serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"KeyExpiry":"1970-01-01T00:18:20Z"}]});
        (map, _) = map.apply(&frame(&patch)?, public)?;
        assert_eq!(map.expiry(), Some(UNIX_EPOCH + Duration::from_secs(1100)));
        let patch = serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"KeyExpiry":"0001-01-01T00:00:00Z"}]});
        (map, _) = map.apply(&frame(&patch)?, public)?;
        assert_eq!(map.expiry(), None);
        Ok(())
    }

    #[test]
    fn deltas_before_the_session_baseline_are_rejected() -> io::Result<()> {
        let (_, local, initial) = peer_fixture();
        for delta in [
            serde_json::json!({"Peers":[]}),
            serde_json::json!({"PacketFilter":[]}),
            serde_json::json!({"DNSConfig":{"Proxied":true}}),
            serde_json::json!({"Health":["new"]}),
            serde_json::json!({"TKAInfo":{"Head":"new-lock"}}),
            serde_json::json!({"PeersChangedPatch":[{"NodeID":2,"Endpoints":["127.0.0.1:1234"]}]}),
        ] {
            assert!(Netmap::default().apply(&frame(&delta)?, local).is_err());
            let (mut map, _) = Netmap::default().apply(&frame(&initial)?, local)?;
            map.begin_session();
            assert!(map.apply(&frame(&delta)?, local).is_err(), "{delta}");
        }
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, local)?;
        map.begin_session();
        assert!(!map.apply(br#"{"KeepAlive":true}"#, local)?.1);
        Ok(())
    }

    #[test]
    fn a_new_session_forgets_a_clock_that_was_ahead() -> io::Result<()> {
        use std::time::Duration;
        let (identity, local, mut initial) = peer_fixture();
        initial["Peers"][0]["KeyExpiry"] = "1970-01-01T00:18:20Z".into();
        let at = |s| UNIX_EPOCH + Duration::from_secs(s);
        let peers = |map: &mut Netmap, s| -> io::Result<usize> {
            Ok(map
                .snapshot(Arc::clone(&identity), at(s))?
                .map_or(0, |s| s.peers.len()))
        };
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, local)?;
        let ahead = peers(&mut map, 5000)?;
        map.begin_session();
        let (mut map, _) = map.apply(&frame(&initial)?, local)?;
        assert_eq!(peers(&mut map, 1000)?, ahead + 1);
        Ok(())
    }

    #[test]
    fn clock_rollback_cannot_extend_the_same_versions_deadline() -> io::Result<()> {
        use std::time::{Duration, Instant};
        let missing = || io::Error::other("no snapshot");
        let (identity, local, mut initial) = peer_fixture();
        initial["Node"]["KeyExpiry"] = "1970-01-01T00:20:00Z".into();
        initial["Peers"][0]["KeyExpiry"] = "1970-01-01T00:18:20Z".into();
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, local)?;
        let at = |s| UNIX_EPOCH + Duration::from_secs(s);
        let first = map
            .snapshot(Arc::clone(&identity), at(1000))?
            .ok_or_else(missing)?;
        assert_eq!(first.expires_at, Some(at(1200)));
        assert_eq!(first.peers[0].key_expiry, Some(at(1100)));
        let second = map
            .snapshot(Arc::clone(&identity), at(800))?
            .ok_or_else(missing)?;
        let left = second.peers[0].key_expiry;
        assert!(left <= Some(at(900)) && left > Some(at(899)), "{left:?}");
        let own = second.expires_at;
        assert!(own <= Some(at(1000)) && own > Some(at(999)), "{own:?}");
        let age = |map: &mut Netmap, secs| {
            if let (Some((_, tick)), Some(then)) = (
                &mut map.observed,
                Instant::now().checked_sub(Duration::from_secs(secs)),
            ) {
                *tick = then;
            }
        };
        age(&mut map, 150);
        assert!(map.expiry().is_some_and(|e| e <= map.effective(at(800))));
        let expired = map.snapshot(Arc::clone(&identity), at(800))?;
        assert_eq!(expired.map(|s| s.peers.len()), Some(1));
        age(&mut map, 100);
        assert!(map.snapshot(identity, at(800)).is_err());
        Ok(())
    }
    #[test]
    fn a_new_baseline_replaces_the_old_lock_observation() -> io::Result<()> {
        let (_, public, mut initial) = peer_fixture();
        initial["TKAInfo"] = serde_json::json!({"Head":"old"});
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        map.tka_local_disabled = true;
        map.begin_session();
        assert!(map.tka_local_disabled, "kept until control is asked again");
        let (map, _) = map.apply(
            &frame(&serde_json::json!({"Node": initial["Node"]}))?,
            public,
        )?;
        assert!(map.tka_info().is_none());
        let (map, _) = map.apply(br#"{"TKAInfo":{}}"#, public)?;
        assert_eq!(map.tka_info().map(|i| i.disabled), Some(false));
        Ok(())
    }

    #[test]
    fn a_new_session_replaces_the_old_map_at_its_first_full_map() -> io::Result<()> {
        let public = NodePrivateKey::random().public_key();
        let node = serde_json::json!({"ID":1,"MachineAuthorized":true,"Key":public,"Addresses":["100.64.0.1/32"]});
        let first = serde_json::json!({"Node":node,
            "Peers":[{"ID":2,"MachineAuthorized":true,"Key":NodePublicKey::random(),"Addresses":["100.64.0.2/32"]}],
            "PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}],
            "PacketFilters":{"g":[{"SrcIPs":["*"],"CapGrant":[{"Dsts":["0.0.0.0/0"],"CapMap":{"x":[]}}]}]}});
        for filters in [serde_json::json!({}), serde_json::json!({"h":[]})] {
            let (mut map, _) = Netmap::default().apply(&frame(&first)?, public)?;
            assert_eq!(map.grants["g"].len(), 1);
            let filter = Arc::clone(&map.filter);
            map.begin_session();
            let (mut map, _) =
                map.apply(&frame(&serde_json::json!({"KeepAlive":true}))?, public)?;
            assert_eq!(map.peers.len(), 1, "kept until the full map arrives");
            assert!(Arc::ptr_eq(&filter, &map.filter));
            map.tka_local_disabled = true;
            let full = serde_json::json!({"Node":node,"PacketFilters":filters});
            let (map, _) = map.apply(&frame(&full)?, public)?;
            assert!(map.peers.is_empty());
            assert!(!Arc::ptr_eq(&filter, &map.filter));
            assert!(map.grants.values().all(Vec::is_empty), "{full}");
            assert!(map.tka_local_disabled, "lock state outlives the session");
            assert!(!map.resync);
        }
        Ok(())
    }

    #[test]
    fn routes_of_one_peer_are_cut_but_its_own_address_stays() -> io::Result<()> {
        let (_, identity, initial) = peer_fixture();
        let base = || {
            Netmap::default()
                .apply(&frame(&initial)?, identity)
                .map(|(m, _)| m)
        };
        let routes: Vec<_> = (0..65).map(|i| format!("10.0.{i}.0/24")).collect();
        let big = serde_json::json!({"Peers":[{"ID":2,"MachineAuthorized":true,"Key":identity,"AllowedIPs":routes}]});
        let (map, _) = base()?.apply(&frame(&big)?, identity)?;
        assert_eq!(map.peers[&2].peer.allowed_ips.len(), 65);
        assert!(!map.peers[&2].truncated);
        let mut routes: Vec<_> = (0..=MAX_NODE_ROUTES)
            .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
            .collect();
        routes.push("100.64.0.2/32".to_owned());
        let huge = serde_json::json!({"Peers":[{"ID":2,"MachineAuthorized":true,"Key":identity,"AllowedIPs":routes,"PrimaryRoutes":routes}]});
        let (map, _) = base()?.apply(&frame(&huge)?, identity)?;
        let peer = &map.peers[&2];
        assert!(peer.truncated);
        let host = "100.64.0.2/32".parse().map_err(io::Error::other)?;
        for routes in [&peer.peer.allowed_ips, &peer.peer.primary_routes] {
            assert_eq!(routes.len(), MAX_NODE_ROUTES);
            assert!(routes.capacity() <= MAX_NODE_ROUTES);
            assert_eq!(routes.first(), Some(&host));
        }
        Ok(())
    }

    #[test]
    fn wire_lists_are_cut_while_read() -> io::Result<()> {
        let list: Capped<u8, 3> = serde_json::from_str("[1,2,3,{\"x\":[4]},5]")?;
        assert_eq!((list.items, list.skipped), (vec![1, 2, 3], 2));
        let list: Capped<u8, 3> = serde_json::from_str("[1,2,3]")?;
        assert_eq!((list.items.len(), list.skipped), (3, 0));
        let (_, public, initial) = peer_fixture();
        let base = || {
            Netmap::default()
                .apply(&frame(&initial)?, public)
                .map(|(m, _)| m)
        };
        let read = MAX_PEERS + MAX_DROPPED;
        let peers: Vec<_> = (0..read + 3)
            .map(|i| serde_json::json!({"ID":i + 2,"Addresses":["100.64.0.2/32"]}))
            .collect();
        let (map, _) = base()?.apply(&frame(&serde_json::json!({"Peers":peers}))?, public)?;
        assert_eq!(map.peers.len(), MAX_PEERS);
        assert!(map.peers.contains_key(&2));
        assert!(map.capped);
        assert!(
            map.limits_text()
                .is_some_and(|t| t.starts_with("64+ peers"))
        );
        let mut twins = vec![serde_json::json!({"ID":2,"Addresses":["100.64.0.2/32"]}); read];
        twins.push(serde_json::json!({"ID":3,"Addresses":["100.64.0.3/32"]}));
        let (map, _) = base()?.apply(&frame(&serde_json::json!({"Peers":twins}))?, public)?;
        assert_eq!(map.peers.len(), 1);
        assert!(map.capped);
        let empty = |n: usize| vec![serde_json::json!({}); n];
        for delta in [
            serde_json::json!({"PeersChanged":empty(MAX_WIRE_NODES + 1)}),
            serde_json::json!({"PeersChangedPatch":empty(MAX_WIRE_NODES + 1)}),
            serde_json::json!({"PeersRemoved":vec![9; MAX_WIRE_REMOVED + 1]}),
        ] {
            assert!(base()?.apply(&frame(&delta)?, public).is_err());
        }
        let ok = serde_json::json!({"PeersRemoved":vec![9; MAX_WIRE_REMOVED],
            "UserProfiles":empty(MAX_WIRE_USERS + 1)});
        assert!(base()?.apply(&frame(&ok)?, public).is_ok());
        Ok(())
    }

    #[test]
    fn the_lists_and_maps_of_a_frame_share_one_memory_limit() -> io::Result<()> {
        let (_, public, initial) = peer_fixture();
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let (rule, grant) = (size_of::<WireRule>(), size_of::<WireCapGrant>());
        // Each frame has the whole limit, whatever the last one left.
        LIST_LEFT.set(0);
        map.apply_frame(br#"{"PacketFilter":[{},{}]}"#, public)?;
        assert_eq!(LIST_LEFT.get(), MAX_LIST_BYTES - 2 * rule);

        let (text, net) = (size_of::<String>(), size_of::<IpNet>());
        let resolver = size_of::<(String, Vec<IpAddr>, bool)>();
        // A tree node has room for 11 entries.
        let names = 11 * size_of::<(String, serde::de::IgnoredAny)>();
        let flags = 11 * size_of::<(i64, bool)>();
        let filters = 11 * size_of::<(String, Option<Capped<WireRule>>)>();
        let messages = 11 * size_of::<(String, Option<WireDisplay>)>();
        let routes = 11 * size_of::<(String, Option<(Vec<IpAddr>, usize)>)>();
        for (json, cost) in [
            (r#"{"Node":{"CapMap":{"a":[]}}}"#, names),
            (
                r#"{"PeersChangedPatch":[{"CapMap":{"a":null}}]}"#,
                size_of::<WirePatch>() + names,
            ),
            (r#"{"PeerSeenChange":{"1":true,"2":true}}"#, flags),
            (r#"{"OnlineChange":{"1":true}}"#, flags),
            (r#"{"DisplayMessages":{"a":{}}}"#, messages),
            (
                r#"{"DisplayMessages":{"a":{},"b":{},"c":{},"d":{},"e":{},"f":{},"g":{},"h":{},"i":{},"j":{},"k":{},"l":{}}}"#,
                2 * messages,
            ),
            (r#"{"Peers":[{}]}"#, size_of::<WireNode>()),
            (r#"{"PeersChangedPatch":[{}]}"#, size_of::<WirePatch>()),
            (r#"{"UserProfiles":[{}]}"#, size_of::<UserProfile>()),
            (r#"{"Health":["",""]}"#, 2 * text),
            (r#"{"Node":{"Addresses":["::/0"]}}"#, net),
            (r#"{"Node":{"AllowedIPs":["::/0"]}}"#, net),
            (r#"{"Node":{"PrimaryRoutes":["::/0"]}}"#, net),
            (r#"{"Node":{"Tags":[""]}}"#, text),
            (r#"{"Node":{"Capabilities":[""]}}"#, text),
            (
                r#"{"Node":{"Hostinfo":{"Services":[{}]}}}"#,
                size_of::<WireService>(),
            ),
            (r#"{"PacketFilter":[{},{}]}"#, 2 * rule),
            (
                r#"{"PacketFilters":{"a":[{}],"b":[{}]}}"#,
                filters + 2 * rule,
            ),
            (r#"{"PacketFilter":[{"SrcIPs":[""]}]}"#, rule + text),
            (
                r#"{"PacketFilter":[{"IPProto":[6]}]}"#,
                rule + size_of::<i64>(),
            ),
            (
                r#"{"PacketFilter":[{"DstPorts":[{"IP":"","Ports":{"First":0,"Last":0}}]}]}"#,
                rule + size_of::<WireDestination>(),
            ),
            (r#"{"PacketFilter":[{"CapGrant":[{}]}]}"#, rule + grant),
            (
                r#"{"PacketFilter":[{"CapGrant":[{"Dsts":[""],"Caps":[""]}]}]}"#,
                rule + grant + 2 * text,
            ),
            (
                r#"{"PacketFilter":[{"CapGrant":[{"CapMap":{"":0}}]}]}"#,
                rule + grant + 11 * size_of::<(String, Box<str>)>(),
            ),
            (r#"{"DNSConfig":{"Resolvers":[{}]}}"#, resolver),
            (r#"{"DNSConfig":{"FallbackResolvers":[{}]}}"#, resolver),
            (
                r#"{"DNSConfig":{"Routes":{"a":[{}],"b":[{}]}}}"#,
                routes + 2 * resolver,
            ),
            (
                r#"{"DNSConfig":{"Resolvers":[{"BootstrapResolution":["::"]}]}}"#,
                resolver + size_of::<IpAddr>(),
            ),
            (r#"{"DNSConfig":{"Domains":[""]}}"#, text),
            (r#"{"DNSConfig":{"ExtraRecords":[{}]}}"#, 3 * text),
        ] {
            let fits = |limit| {
                LIST_LEFT.set(limit);
                super::super::parse_frame::<WireMap>(json.as_bytes()).is_ok()
            };
            assert!(fits(cost), "{json}");
            assert!(!fits(cost - 1), "{json}");
        }
        Ok(())
    }

    #[test]
    fn routes_over_all_peers_are_bounded() -> io::Result<()> {
        let (_, public, initial) = peer_fixture();
        let peer = |id: usize| {
            let routes: Vec<String> = (0..MAX_NODE_ROUTES)
                .map(|i| format!("10.{id}.{}.{}/30", i / 64, (i % 64) * 4))
                .chain([format!("100.64.1.{id}/32")])
                .collect();
            serde_json::json!({"ID":id,"Addresses":[format!("100.64.1.{id}/32")],
                "AllowedIPs":routes[1..],"PrimaryRoutes":routes[..7]})
        };
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let full = serde_json::json!({"Peers":(2..20).map(peer).collect::<Vec<_>>()});
        let (map, _) = map.apply(&frame(&full)?, public)?;
        let total = |map: &Netmap| -> usize {
            (map.peers.values())
                .map(|n| n.peer.allowed_ips.len() + n.peer.primary_routes.len())
                .sum()
        };
        let allocated = |map: &Netmap| -> usize {
            map.peers
                .values()
                .map(|n| n.peer.allowed_ips.capacity() + n.peer.primary_routes.capacity())
                .sum()
        };
        assert_eq!(total(&map), MAX_MAP_ROUTES);
        assert_eq!(allocated(&map), MAX_MAP_ROUTES);
        assert_eq!(map.peers[&2].peer.allowed_ips.len(), MAX_NODE_ROUTES);
        assert!(!map.peers[&2].truncated);
        let edge = map.peers.values().find(|n| n.truncated).map(|n| n.peer.id);
        let edge = edge.ok_or_else(|| invalid("no cut peer"))?;
        let own: IpNet = format!("100.64.1.{edge}/32")
            .parse()
            .map_err(io::Error::other)?;
        assert!(map.peers[&edge].peer.allowed_ips.contains(&own));
        assert!(map.peers[&19].peer.allowed_ips.is_empty() && map.peers[&19].truncated);
        assert!(map.limits_text().is_some_and(|t| t.contains("in all")));
        let (map, _) = map.apply(
            &frame(&serde_json::json!({"PeersChanged":[peer(20), peer(21)]}))?,
            public,
        )?;
        assert_eq!(total(&map), MAX_MAP_ROUTES);
        assert_eq!(allocated(&map), MAX_MAP_ROUTES);
        Ok(())
    }

    #[test]
    fn an_unchanged_map_gives_equal_expiries() -> io::Result<()> {
        let (identity, public, mut initial) = peer_fixture();
        initial["Node"]["KeyExpiry"] = "2100-01-01T00:00:00Z".into();
        initial["Peers"][0]["KeyExpiry"] = "2100-01-02T00:00:00.123456789Z".into();
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        let wall = UNIX_EPOCH + std::time::Duration::from_hours(500_000);
        let mut take = |wall| {
            map.snapshot(Arc::clone(&identity), wall)?
                .ok_or_else(|| invalid("missing snapshot"))
        };
        let first = take(wall)?;
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = take(wall)?;
        assert!(first.expires_at.is_some() && first.peers[0].key_expiry.is_some());
        assert_eq!(first.expires_at, second.expires_at);
        assert_eq!(first.peers, second.peers);
        let back = wall - std::time::Duration::from_hours(1);
        let third = take(back)?;
        let left = |s: &super::super::Snapshot, at: SystemTime| {
            s.expires_at.and_then(|e| e.duration_since(at).ok())
        };
        assert!(left(&third, back) <= left(&first, wall));
        assert!(left(&third, back).is_some());
        Ok(())
    }

    #[test]
    fn the_limits_warning_text_is_stable_across_deltas() -> io::Result<()> {
        let (_, public, initial) = peer_fixture();
        let bad = |ids: std::ops::Range<i64>| {
            let peers: Vec<_> = ids
                .map(|id| serde_json::json!({"ID":id,"Addresses":["100.64.0.2/24"]}))
                .collect();
            serde_json::json!({"PeersChanged":peers})
        };
        let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
        assert_eq!(map.limits_text(), None);
        let (map, _) = map.apply(&frame(&bad(10..13))?, public)?;
        assert_eq!(
            map.limits_text().as_deref(),
            Some("3 peers ignored: invalid or over the 1024 peer limit")
        );
        let many = i64::try_from(MAX_DROPPED).unwrap();
        let (map, _) = map.apply(&frame(&bad(100..100 + many))?, public)?;
        let full = map.limits_text();
        assert!(full.as_deref().is_some_and(|t| t.starts_with("64+ peers")));
        let (map, _) = map.apply(&frame(&bad(500..520))?, public)?;
        assert_eq!(map.limits_text(), full);
        let fixed = serde_json::json!({"PeersChanged":[
            {"ID":10,"Addresses":["100.64.0.10/32"]},{"ID":11,"Addresses":["100.64.0.11/32"]}]});
        let (map, _) = map.apply(&frame(&fixed)?, public)?;
        assert_eq!(map.dropped.len(), MAX_DROPPED - 2);
        assert_eq!(map.limits_text(), full);
        let (map, _) = map.apply(&frame(&initial)?, public)?;
        assert_eq!(map.limits_text(), None);
        Ok(())
    }

    #[test]
    fn peers_over_the_limit_return_once_there_is_room() -> io::Result<()> {
        let (_, public, initial) = peer_fixture();
        let max = i64::try_from(MAX_PEERS).unwrap();
        let room = i64::try_from(PEER_ROOM).unwrap();
        let last = max + 3;
        let peers = |ids: std::ops::RangeInclusive<i64>, bits: u8| -> Vec<_> {
            let peer = |id| serde_json::json!({"ID":id,"Addresses":[format!("100.64.0.2/{bits}")]});
            ids.map(peer).collect()
        };
        let removed = |ids: std::ops::Range<i64>| {
            frame(&serde_json::json!({"PeersRemoved":ids.collect::<Vec<_>>()}))
        };
        let keepalive = frame(&serde_json::json!({"KeepAlive":true}))?;
        let filled = |bits| -> io::Result<Netmap> {
            let (map, _) = Netmap::default().apply(&frame(&initial)?, public)?;
            let full = serde_json::json!({"Peers":peers(2..=max, 32)});
            let (map, _) = map.apply(&frame(&full)?, public)?;
            let more = serde_json::json!({"PeersChanged":peers(max + 1..=last, bits)});
            Ok(map.apply(&frame(&more)?, public)?.0)
        };

        let mut map = filled(32)?;
        assert!(map.dropped.contains(&last));
        map.apply_frame(&removed(2..room + 1)?, public)?;
        map.apply_frame(&keepalive, public)?;
        map.apply_frame(&removed(room + 1..room + 2)?, public)?;
        assert_eq!(map.peers.len(), MAX_PEERS - PEER_ROOM);
        assert!(matches!(
            map.apply_frame(&keepalive, public),
            Err(Rejected::Resync(_))
        ));
        map.begin_session();
        let mut full = initial.clone();
        full["Peers"] = peers(room + 2..=last, 32).into();
        map.apply_frame(&frame(&full)?, public)?;
        assert!(map.peers.contains_key(&last));
        assert_eq!(map.limits_text(), None);
        map.apply_frame(&keepalive, public)?;

        // A full list over the limit.
        full["Peers"] = peers(2..=last, 32).into();
        map.apply_frame(&frame(&full)?, public)?;
        assert!(map.dropped.contains(&last));
        map.apply_frame(&removed(2..room + 2)?, public)?;
        assert!(matches!(
            map.apply_frame(&keepalive, public),
            Err(Rejected::Resync(_))
        ));

        // An invalid peer would be refused again.
        let mut map = filled(24)?;
        assert!(map.dropped.contains(&last));
        map.apply_frame(&removed(2..2 * room)?, public)?;
        map.apply_frame(&keepalive, public)?;
        Ok(())
    }

    #[test]
    fn the_local_node_may_hold_many_routes() -> io::Result<()> {
        let (key, identity, initial) = peer_fixture();
        let mut initial = initial;
        let routes: Vec<_> = (0..100).map(|i| format!("10.0.{i}.0/24")).collect();
        initial["Node"]["AllowedIPs"] = serde_json::json!(routes);
        let (mut map, _) = Netmap::default().apply(&frame(&initial)?, identity)?;
        let snap = map
            .snapshot(key, UNIX_EPOCH)?
            .ok_or_else(|| invalid("missing snapshot"))?;
        assert_eq!(snap.self_node.routes_approved.len(), 100);
        Ok(())
    }

    #[test]
    fn ignores_a_rule_over_the_storage_budget() -> io::Result<()> {
        let (_, local, initial) = peer_fixture();
        let sources = vec!["::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"; 400];
        let rule = serde_json::json!({"SrcIPs":sources,"DstPorts":[]});
        let map = Netmap::default()
            .apply(&frame(&initial)?, local)?
            .0
            .apply(&frame(&serde_json::json!({"PacketFilter":[rule]}))?, local)?
            .0;
        assert!(map.filter.values().all(Vec::is_empty));
        assert_eq!(map.ignored_rules.values().sum::<usize>(), 1);
        Ok(())
    }

    #[test]
    fn expiry_and_address_ranges_handle_boundaries() -> io::Result<()> {
        assert_eq!(parse_expiry(Some("0001-01-01T00:00:00Z"))?, None);
        assert_eq!(
            parse_expiry(Some("1969-12-31T23:59:59.5Z"))?,
            UNIX_EPOCH.checked_sub(std::time::Duration::from_millis(500))
        );
        assert_eq!(prefixes("*")?.len(), 2);
        assert_eq!(
            prefixes("192.0.2.0-192.0.2.255")?,
            vec!["192.0.2.0/24".parse().map_err(io::Error::other)?]
        );
        assert!(prefixes("192.0.2.3-192.0.2.1").is_err());
        Ok(())
    }

    #[test]
    fn expiry_rejects_garbage_and_keeps_pre_epoch() {
        assert!(parse_expiry(Some("nope")).is_err());
        assert_eq!(parse_expiry(None).ok(), Some(None));
        assert_eq!(
            parse_expiry(Some("0001-01-01T00:00:00.5Z"))
                .ok()
                .flatten()
                .map(|t| t < UNIX_EPOCH),
            Some(true)
        );
    }

    #[test]
    fn control_health_replaces_and_display_messages_patch() -> io::Result<()> {
        let (identity, public) = identity();
        let node = serde_json::json!({"ID":1,"MachineAuthorized":true,"Key":public,"Addresses":["100.64.0.1/32"]});
        let lines = |map: &mut Netmap| -> io::Result<Vec<String>> {
            Ok(map
                .snapshot(Arc::clone(&identity), SystemTime::now())?
                .map_or_default(|s| s.self_node.health))
        };
        let step = |map: Netmap, v: serde_json::Value| map.apply(&frame(&v)?, public);
        let (mut map, _) = step(
            Netmap::default(),
            serde_json::json!({"Node":node,"Health":["bad\u{1b}[31m one"],
                "DisplayMessages":{"b":{"Title":"T","Text":"x","Severity":"low"},
                    "a":{"Text":"A text","PrimaryAction":{"URL":"https://u","Label":"Go"}}}}),
        )?;
        assert_eq!(
            lines(&mut map)?,
            ["A text Go: https://u", "T: x", "bad [31m one"]
        );
        let (mut map, changed) = step(map, serde_json::json!({"DisplayMessages":{"a":null}}))?;
        assert!(changed);
        assert_eq!(lines(&mut map)?, ["T: x", "bad [31m one"]);
        let (mut map, _) = step(map, serde_json::json!({"Health":[]}))?;
        assert_eq!(lines(&mut map)?, ["T: x"]);
        let (mut map, _) = step(map, serde_json::json!({"DisplayMessages":{"*":null}}))?;
        assert_eq!(lines(&mut map)?, Vec::<String>::new());
        Ok(())
    }

    fn attrs_after(keys: &[&str]) -> io::Result<NodeAttrs> {
        Ok(snapshot_with(&["100.64.0.1/32"], keys)?.self_node.attrs)
    }
    fn snapshot_with(addresses: &[&str], keys: &[&str]) -> io::Result<super::super::Snapshot> {
        let (identity, public) = identity();
        let cap_map: serde_json::Map<String, serde_json::Value> = keys
            .iter()
            .map(|k| ((*k).to_owned(), serde_json::Value::Null))
            .collect();
        let node = serde_json::json!({"ID":1,"MachineAuthorized":true,"Key":public,
            "Addresses":addresses,"CapMap":cap_map});
        let (mut map, _) =
            Netmap::default().apply(&frame(&serde_json::json!({"Node":node}))?, public)?;
        map.snapshot(identity, SystemTime::now())?
            .ok_or_else(|| invalid("no snapshot"))
    }

    #[test]
    fn magicdns_ipv6_is_registered_unless_control_forces_ipv4_only() -> io::Result<()> {
        let both = ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"];
        assert!(snapshot_with(&both, &[])?.dns_hosts().register_v6);
        let forced = snapshot_with(&both, &["force-register-magicdns-ipv4-only"])?;
        assert!(forced.self_node.attrs.force_magicdns_ipv4_only);
        assert!(!forced.dns_hosts().register_v6);
        assert!(
            !snapshot_with(&["100.64.0.1/32"], &[])?
                .dns_hosts()
                .register_v6
        );
        Ok(())
    }

    #[test]
    fn stable_ids_come_from_the_self_node() -> io::Result<()> {
        let (identity, public) = identity();
        let id_of = |extra: serde_json::Value| -> io::Result<(String, String)> {
            let mut node = serde_json::json!({"ID":1,"MachineAuthorized":true,"Key":public,
                "Addresses":["100.64.0.1/32"]});
            node.as_object_mut()
                .ok_or_else(|| invalid("node"))?
                .extend(extra.as_object().ok_or_else(|| invalid("extra"))?.clone());
            let (mut map, _) =
                Netmap::default().apply(&frame(&serde_json::json!({"Node":node}))?, public)?;
            let snapshot = map
                .snapshot(Arc::clone(&identity), SystemTime::now())?
                .ok_or_else(|| invalid("no snapshot"))?;
            let me = snapshot.self_node;
            Ok((me.stable_id, me.stable_tailnet_id))
        };
        assert_eq!(
            id_of(
                serde_json::json!({"StableID":"nKKF1m2jEB11CNTRL","StableTailnetID":"TnXYZ123CNTRL"})
            )?,
            ("nKKF1m2jEB11CNTRL".into(), "TnXYZ123CNTRL".into())
        );
        assert_eq!(
            id_of(serde_json::json!({}))?,
            (String::new(), String::new())
        );
        Ok(())
    }

    #[test]
    fn node_attributes_come_from_the_self_node() -> io::Result<()> {
        assert_eq!(attrs_after(&[])?, NodeAttrs::default());
        assert_eq!(attrs_after(&["unrelated"])?, NodeAttrs::default());
        assert!(attrs_after(&["disable-linux-cgnat-drop-rule"])?.disable_cgnat_drop);
        let all = attrs_after(&[
            "disable-udp-gro",
            "disable-udp-gso",
            "disable-tun-udp-gro",
            "disable-tun-tcp-gro",
        ])?;
        assert!(all.disable_udp_gro && all.disable_udp_gso);
        assert!(all.disable_tun_udp_gro && all.disable_tun_tcp_gro && !all.disable_cgnat_drop);
        assert!(!all.never_gso_equal_tail);
        assert!(attrs_after(&["never-gso-equal-tail"])?.never_gso_equal_tail);
        Ok(())
    }

    #[test]
    fn dns_config_is_replaced_only_when_present() -> io::Result<()> {
        let (identity, public) = identity();
        let node = serde_json::json!({"ID":1,"MachineAuthorized":true,"Key":public,"Addresses":["100.64.0.1/32"]});
        let proxied = |map: &mut Netmap| -> io::Result<Option<bool>> {
            Ok(map
                .snapshot(Arc::clone(&identity), SystemTime::now())?
                .and_then(|s| s.self_node.dns)
                .map(|d| d.proxied))
        };
        let step = |map: Netmap, v: serde_json::Value| map.apply(&frame(&v)?, public);
        let (mut map, _) = step(
            Netmap::default(),
            serde_json::json!({"Node":node,"DNSConfig":{"Proxied":true,"Domains":["a.b"]}}),
        )?;
        assert_eq!(proxied(&mut map)?, Some(true));
        for unchanged in [
            serde_json::json!({"Health":[]}),
            serde_json::json!({"DNSConfig":null}),
        ] {
            let (m, _) = step(map, unchanged)?;
            map = m;
            assert_eq!(proxied(&mut map)?, Some(true));
        }
        let (mut map, changed) = step(map, serde_json::json!({"DNSConfig":{}}))?;
        assert!(changed);
        assert_eq!(proxied(&mut map)?, Some(false));
        Ok(())
    }

    #[test]
    fn relay_capabilities_come_from_cap_grants_and_node_attributes() -> io::Result<()> {
        let (identity, public) = identity();
        let (p2, p3, p4) = (
            NodePublicKey::random(),
            NodePublicKey::random(),
            NodePublicKey::random(),
        );
        let node = |id: i64, key: NodePublicKey, ip: &str, cap: i64| {
            serde_json::json!({"ID":id,"MachineAuthorized":true,"Key":key,"Cap":cap,
                "Addresses":[format!("{ip}/32")]})
        };
        let mut me = node(1, public, "100.64.0.1", 130);
        me["CapMap"] = serde_json::json!({"disable-relay-server": null});
        let grant = |srcs: &[&str], cap: &str| serde_json::json!({"SrcIPs":srcs,"CapGrant":[{"Dsts":["100.64.0.1/32"],"CapMap":{cap:null}}]});
        let (map, _) = Netmap::default().apply(
            &frame(&serde_json::json!({"Node":me,
                "Peers":[node(2,p2,"100.64.0.2",130), node(3,p3,"100.64.0.3",100), node(4,p4,"100.64.0.4",130)],
                "PacketFilter":[
                    grant(&["100.64.0.2","100.64.0.3"], "tailscale.com/cap/relay-target"),
                    grant(&["100.64.0.4"], "tailscale.com/cap/relay"),
                    {"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}]}))?,
            public,
        )?;
        let mut map = map;
        let caps = map
            .snapshot(Arc::clone(&identity), SystemTime::now())?
            .map(|s| s.self_node.relay)
            .ok_or_else(|| invalid("no snapshot"))?;
        assert_eq!((caps.client, caps.server), (true, false));
        assert_eq!(caps.servers, vec![p2]);
        assert_eq!(caps.allowed, vec![p4]);
        let (mut map, _) = map.apply(
            &frame(&serde_json::json!({"PacketFilters":{"*":null}}))?,
            public,
        )?;
        let caps = map
            .snapshot(identity, SystemTime::now())?
            .map(|s| s.self_node.relay)
            .ok_or_else(|| invalid("no snapshot"))?;
        assert!(caps.servers.is_empty() && caps.allowed.is_empty());
        Ok(())
    }
}
#[cfg(test)]
mod hostinfo_tests {
    #[test]
    fn null_services_parse() -> Result<(), serde_json::Error> {
        let h: super::WireHostinfo = serde_json::from_str(r#"{"Hostname":"a","Services":null}"#)?;
        assert!(h.services.is_none());
        Ok(())
    }
}
