//! The daemon core: a bounded userspace `WireGuard` data plane driven by
//! the control mailbox, with the status snapshot `ermine status` reads.

mod cache;
mod delta;
mod exit6;
mod fragments;
mod handshakes;
mod io;
mod local;
mod netlink_worker;
mod peers;
pub mod pq;
#[cfg(test)]
mod pq_sim;
#[cfg(feature = "profiling")]
pub mod profiler;
pub mod runtime;
mod staged;
pub mod status;
mod table;
mod tsmp;
mod tun_drops;

use cache::Cache;
pub use io::run;
pub use local::{Local, notify_ping};
pub use netlink_worker::{
    Fixture as NetworkFixture, fixture as network_fixture, helper_session as network_session,
};
use rustix::pipe::{PipeFlags, pipe_with};
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use table::Table;

use ermine_core::filter::{BTreeFilter, FilterExt, PacketInfo};
use ermine_core::poll::{PollFd, PollFlags, poll};
#[cfg(test)]
use ermine_crypto::keys::NodePrivateKey;
use ermine_crypto::keys::{DiscoPublicKey, Export, ExportableKey, NodePublicKey};
use ermine_crypto::x25519::{PublicKey, StaticSecret};
use ermine_wg::{
    HalfHandshake, Packet as WirePacket, RateLimiter, Tunn, TunnResult, parse_handshake_anon,
};
use ipnet::IpNet;

use crate::runtime::Mailbox;
use ermine_control::{Identity, Snapshot};
use ermine_disco::discovery::{Discovery, DiscoveryError};
use ermine_disco::paths::Path;
use ermine_io::dataplane::Reject;
use ermine_io::packet::{Flows, LATER_FRAGMENT, Packet};
use ermine_io::tun::alias::Alias;
use ermine_io::tun::exit_nat::ExitMap;
use ermine_net::netlink::Op;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("peer index space exhausted; restart required")]
    IndexExhausted,
    #[error("node private key changed; restart required")]
    PrivateKeyChanged,
    #[error("discovery key changed; restart required")]
    DiscoveryKeyChanged,
    #[error("data plane is stopped")]
    Stopped,
    #[error("short TUN write")]
    ShortTunWrite,
    #[error("TUN interface closed")]
    TunClosed,
    #[error("{operation}: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Netlink(ermine_net::netlink::Error),
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    #[error("shutdown requested")]
    Shutdown,
}
type Result<T> = std::result::Result<T, EngineError>;
fn io_error(operation: &'static str, source: std::io::Error) -> EngineError {
    EngineError::Io { operation, source }
}

type Ops = Vec<Op>;

const NETLINK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PEERS: usize = 1024;
const MAX_ENDPOINTS: usize = 8;
// The most upkeep per peer: a ping to every path, CallMeMaybe, a handshake to every endpoint.
const TICK_ROOM: usize = ermine_disco::paths::SLOTS + MAX_ENDPOINTS + 2;
// The low 8 bits of a receiver index are the session slot; the other 24 name a peer (0 unused).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct PeerIndex(NonZeroU32);

impl PeerIndex {
    const MAX: u32 = (1 << 24) - 1;

    fn new(value: u32) -> Option<Self> {
        (value <= Self::MAX)
            .then(|| NonZeroU32::new(value))
            .flatten()
            .map(Self)
    }

    fn wireguard_value(self) -> u32 {
        self.0.get()
    }

    fn from_receiver_index(receiver: u32) -> Option<Self> {
        Self::new(receiver >> 8)
    }
}

// Random among unused indices, as in kernel WireGuard: an index does not show how many came before.
const DRAWS: usize = 8;

fn allocate_index(live: &std::collections::HashMap<PeerIndex, NodePublicKey>) -> Result<PeerIndex> {
    pick_index(live, || {
        let mut word = [0; 4];
        ermine_crypto::random::fill(&mut word).map_err(|e| io_error("peer index", e))?;
        Ok(u32::from_le_bytes(word))
    })
}

fn pick_index(
    live: &std::collections::HashMap<PeerIndex, NodePublicKey>,
    mut draw: impl FnMut() -> Result<u32>,
) -> Result<PeerIndex> {
    let free = |value: u32| PeerIndex::new(value).filter(|i| !live.contains_key(i));
    for _ in 0..DRAWS {
        if let Some(index) = free(draw()? & PeerIndex::MAX) {
            return Ok(index);
        }
    }
    let start = draw()?;
    (0..=PeerIndex::MAX)
        .find_map(|n| free(start.wrapping_add(n) & PeerIndex::MAX))
        .ok_or(EngineError::IndexExhausted)
}

fn alias_of(addresses: &[IpNet], spec: &ermine_control::Peer) -> Option<Alias> {
    let own4 = addresses.iter().find_map(|a| match a.addr() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    });
    let own6 = addresses.iter().find_map(|a| match a.addr() {
        IpAddr::V6(ip) => Some(ip),
        IpAddr::V4(_) => None,
    });
    Alias::new(own4.zip(spec.self_alias.0), own6.zip(spec.self_alias.1))
}

struct Peer {
    index: PeerIndex,
    tunnel: Tunn,
    endpoints: Vec<SocketAddr>,
    roaming: Option<SocketAddr>,
    // Discovery selected `roaming`; received packets do not move it.
    pinned: bool,
    // Has a disco key and a DERP home: gets no data at a UDP address before a pong from there.
    probed: bool,
    path_epoch: u64,
    // May answer, but not start connections.
    jailed: bool,
    // Set if it knows this node by another address.
    alias: Option<Box<Alias>>,
    last_direct_rx: Option<Instant>,
    // Where data last came from: the peer may use another path than we do.
    received_from: Option<SocketAddr>,
    // Plaintext bytes of our TSMP disco key advertisements: control, not traffic.
    control_tx: usize,
    // While on DERP: a direct address that only went quiet. Packets go there too.
    lapsed: Option<SocketAddr>,
    keepalive: u16,
    // The disco key the map gave; a new one means the peer restarted.
    disco: Option<DiscoPublicKey>,
    // The disco key the peer sent inside the session.
    advertised: Option<DiscoPublicKey>,
    expires: Option<Instant>,
    pq: pq::Peer,
}

impl Peer {
    fn new(index: PeerIndex, tunnel: Tunn) -> Self {
        Self {
            index,
            tunnel,
            endpoints: Vec::new(),
            roaming: None,
            pinned: false,
            probed: false,
            path_epoch: 0,
            jailed: false,
            alias: None,
            last_direct_rx: None,
            received_from: None,
            control_tx: 0,
            lapsed: None,
            keepalive: 0,
            disco: None,
            advertised: None,
            expires: None,
            pq: pq::Peer::default(),
        }
    }
    /// For every packet to the peer, right before it is sealed.
    #[inline]
    fn alias_out(&self, packet: &mut [u8]) {
        if let Some(alias) = &self.alias {
            alias.outbound(packet);
        }
    }
    fn set_path(&mut self, path: Path) {
        if self.pinned || path != Path::None {
            let roaming = match path {
                Path::Direct(addr) | Path::Relay(addr) => Some(addr),
                Path::Derp(region) => Some(ermine_derp::synthetic(region)),
                Path::None => None,
            };
            if self.roaming != roaming || self.pinned != (path != Path::None) {
                self.invalidate_path();
            }
            self.roaming = roaming;
            self.pinned = path != Path::None;
        }
    }
    fn is_at(&self, ip: IpAddr) -> bool {
        [self.roaming, self.lapsed]
            .iter()
            .flatten()
            .any(|addr| addr.ip() == ip)
    }
    fn pq_status(&self) -> pq::Pq {
        self.pq
            .status(self.tunnel.current_keyed(ermine_wg::Clock::now()))
    }
    fn invalidate_path(&mut self) {
        self.path_epoch = self.path_epoch.saturating_add(1);
        self.last_direct_rx = None;
    }
    #[cfg(test)]
    fn received_at(&mut self, from: Option<SocketAddr>, epoch: u64, at: Instant, now: Instant) {
        if now.saturating_duration_since(at) <= Duration::from_secs(10) {
            self.received_fresh(from.as_ref(), epoch, at);
        }
    }
    // The batch checked the observation's age once, before completing its packets.
    #[allow(clippy::inline_always)] // Avoid a MIPS call frame for repeated packets.
    #[inline(always)]
    fn received_fresh(&mut self, from: Option<&SocketAddr>, epoch: u64, at: Instant) {
        if from != self.roaming.as_ref() || self.last_direct_rx.is_none_or(|last| last < at) {
            self.renew_path(from, epoch, at);
        }
    }
    #[cold]
    fn renew_path(&mut self, from: Option<&SocketAddr>, epoch: u64, at: Instant) {
        self.received_from = from.copied().or(self.received_from);
        if epoch != self.path_epoch || epoch == u64::MAX {
            return;
        }
        if from == self.roaming.as_ref() {
            self.last_direct_rx = self.last_direct_rx.max(Some(at));
        } else if !self.pinned
            && (!self.probed || from.is_none_or(|a| ermine_derp::region_of(*a).is_some()))
            && self.last_direct_rx.is_none_or(|last| at >= last)
        {
            self.last_direct_rx = Some(at);
            self.roaming = from.copied();
        }
    }
}

struct Engine {
    peers: peers::Peers,
    peer_deadline: Option<Instant>,
    owed: Option<Instant>,
    stale: Vec<IpNet>,
    receiver_indices: Cache<PeerIndex, NodePublicKey>,
    discovery: Discovery,
    pq_unmatched: Vec<String>,
    private: StaticSecret,
    public: PublicKey,
    disco_public: DiscoPublicKey,
    limiter: RateLimiter,
    addresses: Vec<IpNet>,
    routes: HashSet<IpNet>,
    service: Vec<IpNet>,
    ownership: Table,
    exit_node: Option<ExitNode>,
    exit_peer: Option<NodePublicKey>,
    exit6: exit6::Exit6,
    exit_status: String,
    flows: Flows,
    staged: staged::Staged,
    exits: Vec<ExitSlot>,
    filter: Arc<BTreeFilter>,
    // Handshake timestamps of removed or replaced tunnels, so a rebuilt tunnel
    // for the same peer still rejects captured initiations.
    memory: Memories,
    tsmp: tsmp::Pings,
    advertise: HashMap<NodePublicKey, IpAddr>,
    #[cfg(feature = "keenetic")]
    exit_offers: Vec<(i64, (NodePublicKey, bool, bool))>,
}

// Finds a lost idle exit (see `exits::CONTACT_WINDOW`) or a restarted one within this time. Pongs
// on a direct path put the handshake off, as each process has a new disco key.
const EXIT_PROBE: Duration = Duration::from_secs(20);

// As long as NATs must keep idle TCP (RFC 5382): nothing else passes an exit's IPv6 TCP to a LAN
// host.
#[cfg(any(feature = "keenetic", test))]
const EXIT_TCP_LIFETIME: Duration = Duration::from_mins(2 * 60 + 4);
// An exit device, its peer and the flows sent through it: per slot, or exit B could forge replies
// to a flow via A.
struct ExitSlot {
    id: i64,
    key: Option<NodePublicKey>,
    v4: bool,
    v6: bool,
    peer_hint: usize,
    ports: (u16, u16),
    inside: Ipv4Addr,
    map: Option<ExitMap>,
    flows: Flows,
    tcp_flows: Flows,
    // TCP to this peer and its subnets through the main device.
    main_tcp: Flows,
    fragments: fragments::Fragments,
    exit6: exit6::Exit6,
}
impl ExitSlot {
    #[cfg(any(feature = "keenetic", test))]
    fn new(id: i64, ports: (u16, u16), inside: Ipv4Addr, map: Option<ExitMap>) -> Self {
        Self {
            id,
            key: None,
            v4: false,
            v6: false,
            peer_hint: 0,
            ports,
            inside,
            map,
            flows: Flows::preallocated(),
            tcp_flows: Flows::default().lasting(EXIT_TCP_LIFETIME),
            main_tcp: Flows::default().lasting(EXIT_TCP_LIFETIME),
            fragments: fragments::Fragments::default(),
            exit6: exit6::Exit6::default(),
        }
    }
    // IPv6 ports outside the band may be a conntrack entry of another exit.
    #[inline]
    fn in_band_port(&self, proto: u8, port: u16) -> bool {
        !matches!(proto, 6 | 17) || (self.ports.0 <= port && port <= self.ports.1)
    }
    // Whether a packet to `dst` from this exit is for the router's side of the device. IPv4
    // is translated, so only the node's address; a port band tells IPv6 exits apart.
    #[inline]
    fn takes(&self, dst: &IpAddr, proto: u8, port: u16, ours: (&[IpNet], &Table)) -> bool {
        match dst {
            IpAddr::V4(dst) => self.map.as_ref().is_some_and(|map| map.outside() == *dst),
            IpAddr::V6(_) => {
                own_or_forwarded(ours.0, ours.1, dst) && self.in_band_port(proto, port)
            }
        }
    }
    fn offers(&self, ip: &IpAddr) -> bool {
        if ip.is_ipv4() { self.v4 } else { self.v6 }
    }
    // Open TCP from the node's own address passes without a flow (`exit_reply_at`), so it keeps the
    // short lifetime.
    fn record(&mut self, packet: &Packet, now: Instant, ours: (&[IpNet], &Table)) {
        let passes =
            || ours.0.iter().any(|n| n.addr() == packet.src) && ours.1.peer(&packet.dst).is_none();
        if packet.proto == 6 && !passes() {
            self.tcp_flows.record(packet, now);
        } else {
            self.flows.record(packet, now);
        }
    }
    fn knows(&mut self, reply: Packet, now: Instant) -> bool {
        reply.proto == 6 && self.tcp_flows.contains(reply, now) || self.flows.contains(reply, now)
    }
    // Other open TCP of an exit may belong to its device: passed to the main one, it would be reset.
    fn main_open(&mut self, reply: &Packet, now: Instant) -> bool {
        reply.proto == 6 && self.main_tcp.contains(*reply, now)
    }
    fn clear_flows(&mut self) {
        self.flows.clear();
        self.tcp_flows.clear();
        self.main_tcp.clear();
    }
    fn set(&mut self, key: Option<NodePublicKey>, v4: bool, v6: bool) {
        if self.key != key {
            self.clear_flows();
            self.fragments.clear();
            self.exit6 = exit6::Exit6::default();
            ermine_io::tun::exit_nat::set_ipv6(self.id, None);
        }
        (self.key, self.v4, self.v6) = (key, v4, v6);
    }
}
#[inline]
fn own_or_forwarded(addresses: &[IpNet], ownership: &Table, ip: &IpAddr) -> bool {
    addresses.iter().any(|net| net.addr() == *ip) || ownership.forwards(ip)
}

#[inline]
fn own_or_delivered(addresses: &[IpNet], ownership: &Table, ip: &IpAddr) -> bool {
    addresses.iter().any(|net| net.addr() == *ip) || ownership.delivers(ip)
}

fn exit_offer(peer: &ermine_control::Peer) -> (NodePublicKey, bool, bool) {
    let default = |v4: bool| {
        peer.allowed_ips
            .iter()
            .any(|r| r.prefix_len() == 0 && r.addr().is_ipv4() == v4)
    };
    (peer.public_key, default(true), default(false))
}

struct Remembered {
    memory: ermine_wg::HandshakeMemory,
    requires: bool,
    seq: u64,
}

// Handshake memory of removed tunnels. Past MAX_PEERS, the oldest goes first. One that requires
// hybrid handshakes goes only past 4 * MAX_PEERS.
#[derive(Default)]
struct Memories {
    held: HashMap<NodePublicKey, Remembered>,
    seq: u64,
}
impl Memories {
    fn remember(&mut self, key: NodePublicKey, tunnel: &Tunn) {
        if !self.held.contains_key(&key) && self.held.len() >= MAX_PEERS {
            let oldest = |requires: bool| {
                self.held
                    .iter()
                    .filter(|(_, r)| requires || !r.requires)
                    .min_by_key(|(_, r)| r.seq)
                    .map(|(k, _)| *k)
            };
            let evict = oldest(false).or_else(|| {
                (self.held.len() >= 4 * MAX_PEERS)
                    .then(|| oldest(true))
                    .flatten()
            });
            if let Some(evict) = evict {
                self.held.remove(&evict);
            }
        }
        self.seq += 1;
        let value = Remembered {
            memory: tunnel.memory(),
            requires: tunnel.hybrid().requires(),
            seq: self.seq,
        };
        self.held.insert(key, value);
    }

    fn take(&mut self, key: &NodePublicKey) -> Option<ermine_wg::HandshakeMemory> {
        self.held.remove(key).map(|r| r.memory)
    }
}

fn offload_flags(attrs: &ermine_control::NodeAttrs) -> u8 {
    use ermine_io::control::{
        NEVER_GSO_EQUAL_TAIL, TUN_TCP_GRO_OFF, TUN_UDP_GRO_OFF, UDP_GRO_OFF, UDP_GSO_OFF,
    };
    [
        (attrs.disable_udp_gro, UDP_GRO_OFF),
        (attrs.disable_udp_gso, UDP_GSO_OFF),
        (attrs.disable_tun_udp_gro, TUN_UDP_GRO_OFF),
        (attrs.disable_tun_tcp_gro, TUN_TCP_GRO_OFF),
        (attrs.never_gso_equal_tail, NEVER_GSO_EQUAL_TAIL),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .fold(0, |bits, (_, bit)| bits | bit)
}

fn exit_map(addresses: &[IpNet], inside: Ipv4Addr) -> Option<ExitMap> {
    addresses.iter().find_map(|net| match net.addr() {
        IpAddr::V4(outside) => Some(ExitMap::new(inside, outside)),
        IpAddr::V6(_) => None,
    })
}

// Covers ndm's retry after 3 s.
const ADDRESS_WAIT: Duration = Duration::from_secs(10);

// Whether ndm has written these addresses. None: ndm doesn't manage the device.
#[cfg(not(test))]
fn ndm_shown(addresses: &[IpNet]) -> Option<bool> {
    #[cfg(feature = "keenetic")]
    return ermine_keenetic::shown(addresses);
    #[cfg(not(feature = "keenetic"))]
    {
        let _ = addresses;
        None
    }
}
#[cfg(test)]
thread_local!(static NDM_SHOWN: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) });
#[cfg(test)]
fn ndm_shown(_: &[IpNet]) -> Option<bool> {
    NDM_SHOWN.get()
}

// ndm holds its own copy of the IPv4 node address, with another mask.
#[cfg(not(test))]
fn ndm_copies() -> bool {
    #[cfg(feature = "keenetic")]
    return ermine_keenetic::copies();
    #[cfg(not(feature = "keenetic"))]
    false
}
#[cfg(test)]
thread_local!(static NDM_COPIES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
#[cfg(test)]
fn ndm_copies() -> bool {
    NDM_COPIES.get()
}

fn service_ops(old: &[IpNet], new: &[IpNet], ifindex: u32, ops: &mut Ops) {
    for &prefix in new.iter().filter(|p| !old.contains(p)) {
        ops.push(Op::AddAddress { prefix, ifindex });
    }
    for &prefix in old.iter().filter(|p| !new.contains(p)) {
        ops.push(Op::DelAddress { prefix, ifindex });
    }
}

// A peer with a new disco key restarted: its old session is gone. A first key is no restart.
fn restarted(old: Option<DiscoPublicKey>, new: Option<DiscoPublicKey>) -> bool {
    old.is_some() && new.is_some() && old != new
}

struct MapRoutes {
    ownership: Table,
    routes: HashSet<IpNet>,
    keys: HashSet<NodePublicKey>,
    prefixes: Vec<(IpNet, NodePublicKey)>,
    conflicts: Vec<IpNet>,
    cut: bool,
}

const MAX_CONFLICTS: usize = 8;
const MAX_PEER_ROUTES: usize = 1024;
const MAX_ROUTES: usize = 4096;

fn mapped_shared(snapshot: &Snapshot) -> impl Iterator<Item = &Arc<ermine_control::Peer>> {
    let mut seen = HashSet::with_capacity(snapshot.peers.len().min(MAX_PEERS));
    let shared = snapshot.peers.shared().iter();
    shared
        .filter(move |peer| seen.insert(peer.public_key))
        .take(MAX_PEERS)
}

pub(crate) fn mapped_peers(snapshot: &Snapshot) -> impl Iterator<Item = &ermine_control::Peer> {
    mapped_shared(snapshot).map(|peer| &**peer)
}

// Leaves out what exceeds a limit, and never fails. Takes the peers of a `normalised` map.
#[inline(never)]
fn map_routes(snapshot: &Snapshot, local: &[IpNet]) -> MapRoutes {
    // Sized once: each would grow ten times for a large map.
    let (mut hosts, mut wide) = (0, 0);
    for peer in &snapshot.peers {
        for route in peer.allowed_ips.iter().take(MAX_PEER_ROUTES) {
            if route.prefix_len() == route.max_prefix_len() {
                hosts += 1;
            } else if route.prefix_len() != 0 {
                wide += 1;
            }
        }
    }
    let (hosts, wide) = (hosts.min(MAX_ROUTES), wide.min(MAX_ROUTES));
    let mut routes = HashSet::with_capacity((hosts + wide).min(MAX_ROUTES));
    let mut keys = HashSet::with_capacity(snapshot.peers.len());
    let mut ownership = Table::new(local.to_vec());
    ownership.reserve(hosts);
    let mut subnets: Vec<(IpNet, NodePublicKey, bool)> = Vec::with_capacity(wide);
    let mut subnet_indices: HashMap<IpNet, usize> = HashMap::with_capacity(wide);
    let mut primary_hosts: HashSet<std::net::IpAddr> = HashSet::new();
    let mut conflicts = Vec::new();
    let mut cut = false;
    for peer in &snapshot.peers {
        keys.insert(peer.public_key);
        cut |= peer.allowed_ips.len() > MAX_PEER_ROUTES;
        for route in peer.allowed_ips.iter().take(MAX_PEER_ROUTES) {
            // Even at capacity, later claims can change the owner of an admitted route.
            let full = ownership.len() + subnets.len() >= MAX_ROUTES;
            // Default routes only via the chosen exit node; our own routes stay local.
            let net = route.trunc();
            if net.prefix_len() == 0 || ownership.local().contains(&net) {
                continue;
            }
            if route.prefix_len() != route.max_prefix_len() {
                match subnet_indices.entry(net) {
                    Entry::Occupied(index) => {
                        let old = &mut subnets[*index.get()];
                        if !old.2 && peer.primary_routes.contains(&net) {
                            *old = (net, peer.public_key, true);
                        }
                    }
                    Entry::Vacant(_) if full => cut = true,
                    Entry::Vacant(index) => {
                        index.insert(subnets.len());
                        subnets.push((net, peer.public_key, peer.primary_routes.contains(&net)));
                    }
                }
                continue;
            }
            let addr = route.addr();
            match ownership.entry(addr) {
                Entry::Vacant(_) if full => cut = true,
                Entry::Vacant(entry) => {
                    entry.insert(peer.public_key);
                    routes.insert(*route);
                    if peer.primary_routes.contains(route) {
                        primary_hosts.insert(addr);
                    }
                }
                Entry::Occupied(entry) if *entry.get() == peer.public_key => {}
                Entry::Occupied(mut entry) => {
                    if conflicts.len() < MAX_CONFLICTS && !conflicts.contains(route) {
                        conflicts.push(*route);
                    }
                    if peer.primary_routes.contains(route) && primary_hosts.insert(addr) {
                        entry.insert(peer.public_key);
                    }
                }
            }
        }
    }
    routes.extend(subnet_indices.into_keys());
    let prefixes: Vec<(IpNet, NodePublicKey)> = subnets
        .into_iter()
        .map(|(prefix, key, _)| (prefix, key))
        .collect();
    MapRoutes {
        ownership,
        routes,
        keys,
        prefixes,
        conflicts,
        cut,
    }
}

pub(crate) fn plain(snapshot: &Snapshot) -> bool {
    mapped_peers(snapshot).count() == snapshot.peers.len()
}

fn normalised(snapshot: &Snapshot) -> Option<Snapshot> {
    (!plain(snapshot)).then(|| Snapshot {
        peers: mapped_shared(snapshot).cloned().collect(),
        ..snapshot.clone()
    })
}

fn conflict_text(conflicts: &[IpNet], cut: bool, skipped: usize) -> Option<String> {
    let mut parts = Vec::new();
    if !conflicts.is_empty() {
        let list: Vec<String> = conflicts.iter().map(ToString::to_string).collect();
        parts.push(format!("peers claim the same address: {}", list.join(", ")));
    }
    if skipped > 0 {
        parts.push(format!(
            "{skipped} peers ignored: duplicate key or over the {MAX_PEERS} peer limit"
        ));
    }
    if cut {
        parts.push("routes beyond the limits are ignored".to_owned());
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

fn report_conflicts(conflicts: &[IpNet], cut: bool, skipped: usize) {
    ermine_core::health::report(
        ermine_core::health::Warnable::RouteConflict,
        conflict_text(conflicts, cut, skipped).as_deref(),
    );
}

impl Engine {
    fn new(identity: Arc<Identity>) -> Self {
        let private = StaticSecret::from(*identity.private_key().bytes());
        let public = PublicKey::from(&private);
        let limiter = RateLimiter::new(&public, 100);
        let disco_public = identity.disco_key().public();
        let node_public = identity.private_key().public_key();
        Self {
            peers: peers::Peers::default(),
            receiver_indices: Cache::new(),
            discovery: Discovery::new(identity, node_public),
            pq_unmatched: Vec::new(),
            private,
            public,
            disco_public,
            limiter,
            addresses: Vec::new(),
            routes: HashSet::new(),
            service: Vec::new(),
            ownership: Table::new(Vec::new()),
            exit_node: None,
            exit6: exit6::Exit6::default(),
            exit_status: String::new(),
            flows: Flows::preallocated(),
            staged: staged::Staged::default(),
            exits: Vec::new(),
            exit_peer: None,
            filter: Arc::new(BTreeFilter::new()),
            peer_deadline: None,
            owed: None,
            stale: Vec::new(),
            memory: Memories::default(),
            tsmp: tsmp::Pings::default(),
            advertise: HashMap::new(),
            #[cfg(feature = "keenetic")]
            exit_offers: Vec::new(),
        }
    }

    fn address_hold(&mut self, now: Instant) -> bool {
        let Some(since) = self.owed else {
            return false;
        };
        if now.saturating_duration_since(since) < ADDRESS_WAIT
            && ndm_shown(&self.addresses) == Some(false)
        {
            return true;
        }
        tracing::debug!(
            "tunnel addresses: free after {} ms",
            now.saturating_duration_since(since).as_millis()
        );
        self.owed = None;
        false
    }

    fn address_ops(&mut self, addresses: &[IpNet], ifindex: u32, ops: &mut Ops) {
        if self.addresses.is_empty() {
            for &prefix in addresses {
                ops.push(Op::AddAddress { prefix, ifindex });
            }
            // Switched off in the web UI: ndm raises it when switched on.
            #[cfg(feature = "keenetic")]
            let raise = !ermine_keenetic::main_off();
            #[cfg(not(feature = "keenetic"))]
            let raise = true;
            if raise {
                ops.push(Op::LinkUp { ifindex });
            }
            self.addresses = addresses.to_vec();
        } else if !addresses.is_empty()
            && (addresses.len() != self.addresses.len()
                || addresses.iter().any(|a| !self.addresses.contains(a))
                || self.addresses.iter().any(|a| !addresses.contains(a)))
        {
            tracing::info!(
                "tunnel addresses changed: {:?} -> {:?}",
                self.addresses,
                addresses
            );
            // ndm refuses an address the kernel has, and its write replaces the device's first one:
            // the old one stays until then, except IPv4 beside ndm's own copy.
            if ndm_shown(addresses).is_some() {
                let copies = ndm_copies();
                for &prefix in self.addresses.iter().filter(|p| !addresses.contains(p)) {
                    if copies && prefix.addr().is_ipv4() {
                        ops.push(Op::DelAddress { prefix, ifindex });
                    } else {
                        self.stale.push(prefix);
                    }
                }
                self.stale.retain(|p| !addresses.contains(p));
                self.owed = Some(Instant::now());
            } else {
                service_ops(&self.addresses, addresses, ifindex, ops);
            }
            self.flows.clear();
            for slot in &mut self.exits {
                slot.clear_flows();
                slot.map = exit_map(addresses, slot.inside);
            }
            self.addresses = addresses.to_vec();
        }
    }

    // Validates the whole map before mutating, commits in memory, returns the interface ops.
    #[inline(never)]
    fn commit(&mut self, snapshot: &Snapshot, ifindex: u32) -> Result<Ops> {
        // Everything below sees the same peers, without duplicate keys or the excess.
        let original = snapshot.peers.len();
        let normalised = normalised(snapshot);
        let snapshot = normalised.as_ref().unwrap_or(snapshot);
        let skipped = original - snapshot.peers.len();
        if snapshot.identity.private_key().bytes() != self.private.as_bytes() {
            return Err(EngineError::PrivateKeyChanged);
        }
        if snapshot.identity.disco_key().public() != self.disco_public {
            return Err(EngineError::DiscoveryKeyChanged);
        }
        let MapRoutes {
            mut ownership,
            routes,
            keys,
            mut prefixes,
            conflicts,
            cut,
        } = map_routes(snapshot, self.ownership.local());
        report_conflicts(&conflicts, cut, skipped);
        if self.exit_node.is_some() {
            ermine_net::routing::note_exit_ready(false);
        }
        let exit = (self.exit_node.as_ref()).map(|x| (x, x.resolve(snapshot, &ownership)));
        let exit_peer = exit.and_then(|(_, key)| key.ok());
        if exit_peer != self.exit_peer {
            self.exit6 = exit6::Exit6::default();
        }
        self.exit_peer = exit_peer;
        let status = exit.map(|(x, key)| exit_routes(x, key, snapshot, &mut prefixes));
        let unusable = status.as_deref().filter(|s| s.ends_with(EXIT_DROPPED));
        ermine_core::health::set_detail(ermine_core::health::Warnable::ExitNode, unusable);
        if let Some(status) = status
            && status != self.exit_status
        {
            tracing::info!("{status}");
            self.exit_status = status;
        }
        ownership.set_prefixes(prefixes);
        let mut ops: Ops = Vec::new();
        self.address_ops(&snapshot.addresses, ifindex, &mut ops);
        // MagicDNS service addresses sit on the tunnel so the kernel delivers queries to us.
        let service = ermine_dns::service_addresses(&snapshot.dns_hosts());
        service_ops(&self.service, &service, ifindex, &mut ops);
        self.service = service;
        for &prefix in self.routes.difference(&routes) {
            ops.push(Op::RouteDelete { prefix, ifindex });
        }
        for &prefix in routes.difference(&self.routes) {
            ops.push(Op::RouteReplace { prefix, ifindex });
        }
        self.routes = routes;
        self.ownership = ownership;
        self.retain_peers(&keys);
        self.receiver_indices.retain(|_, key| keys.contains(key));
        ermine_net::routing::set_cgnat_drop_disabled(snapshot.self_node.attrs.disable_cgnat_drop);
        ermine_net::routing::set_own_addresses(&self.addresses);
        ermine_io::control::GLOBAL.set(offload_flags(&snapshot.self_node.attrs));
        self.discovery.update(&snapshot.peers);
        self.advertise = snapshot
            .peers
            .iter()
            .filter(|p| p.disco_key.is_some())
            .filter_map(|p| Some((p.public_key, p.addresses.first()?.addr())))
            .collect();
        self.discovery
            .relay_update(&snapshot.self_node.relay, &snapshot.peers);
        {
            let required = ermine_core::settings::pqc_require();
            let unmatched = pq::unmatched(required, &snapshot.peers);
            if unmatched != self.pq_unmatched && !unmatched.is_empty() {
                let names = unmatched.join(", ");
                tracing::warn!(
                    "--pqc-require: no peer is called {names}; nothing is required of it"
                );
            }
            self.pq_unmatched = unmatched;
        }
        self.peers.reserve_total(snapshot.peers.len());
        self.apply_peers(snapshot.peers.iter())?;
        self.set_aliases(snapshot);
        if tracing::enabled!(target: "ermine_engine::filter", tracing::Level::DEBUG)
            && !Arc::ptr_eq(&self.filter, &snapshot.filter)
        {
            debug_filter(&snapshot.filter);
        }
        self.filter = Arc::clone(&snapshot.filter);
        self.refresh_exits(snapshot);
        self.publish_exit_paths();
        Ok(ops)
    }

    fn refresh_exits(&mut self, snapshot: &Snapshot) {
        #[cfg(feature = "keenetic")]
        if ermine_keenetic::exits::configured() {
            self.exit_offers.clear();
            self.exit_offers.extend(
                snapshot
                    .peers
                    .iter()
                    .filter(|p| p.allowed_ips.iter().any(|r| r.prefix_len() == 0))
                    .map(|p| (p.id, exit_offer(p))),
            );
        }
        for slot in &mut self.exits {
            match snapshot.peers.iter().find(|p| p.id == slot.id) {
                Some(peer) => {
                    let (key, v4, v6) = exit_offer(peer);
                    slot.set(Some(key), v4, v6);
                }
                None => slot.set(None, false, false),
            }
        }
        self.keep_exits_alive();
    }

    fn keep_exits_alive(&mut self) {
        let exits = &self.exits;
        let exit_peer = self.exit_peer;
        let active = |key: &NodePublicKey| {
            exit_peer == Some(*key) || exits.iter().any(|s| s.key.as_ref() == Some(key))
        };
        for (key, peer) in self.peers.iter_mut() {
            let exit = active(key);
            peer.tunnel
                .set_probe(if exit { EXIT_PROBE } else { Duration::ZERO });
        }
        self.discovery.keep_alive(active);
    }

    #[inline]
    fn destination(&self, device: u8, ip: &IpAddr) -> Option<NodePublicKey> {
        if device == 0 {
            return self.ownership.peer(ip);
        }
        let slot = self.exits.get(usize::from(device).checked_sub(1)?)?;
        if slot.offers(ip) { slot.key } else { None }
    }

    #[inline]
    fn exit_index(&self, key: &NodePublicKey) -> Option<usize> {
        // By reference: `Some(key)` would copy 32 bytes to the stack per slot.
        self.exits.iter().position(|s| s.key.as_ref() == Some(key))
    }

    #[cfg(test)]
    fn exit_reply(&mut self, key: &NodePublicKey, packet: &Packet, now: Instant) -> Option<u8> {
        let index = self.exit_index(key)?;
        self.exit_reply_at(index, key, packet, now)
    }

    // A reply from exit `key`, in slot `index`, to a flow sent through its device. No ACL applies;
    // a source another peer owns never passes.
    // Without a flow, only idle TCP from a source no peer owns to this node's own address passes.
    #[inline(never)]
    fn exit_reply_at(
        &mut self,
        index: usize,
        key: &NodePublicKey,
        packet: &Packet,
        now: Instant,
    ) -> Option<u8> {
        let ours = (&self.addresses[..], &self.ownership);
        let owner = self.ownership.peer(&packet.src);
        if owner.is_some_and(|o| o != *key)
            || !self.exits[index].takes(&packet.dst, packet.proto, packet.dst_port, ours)
        {
            return None;
        }
        let open = owner.is_none()
            && packet.tcp_established()
            && self.addresses.iter().any(|n| n.addr() == packet.dst);
        let slot = &mut self.exits[index];
        if !slot.offers(&packet.src) || !(open || slot.knows(*packet, now)) {
            return None;
        }
        u8::try_from(index + 1).ok()
    }

    #[cold]
    fn exit_fragment_at(
        &mut self,
        index: usize,
        key: &NodePublicKey,
        packet: &Packet,
        bytes: &mut [u8],
        now: Instant,
    ) -> Option<u8> {
        let pass = if packet.proto == LATER_FRAGMENT {
            let ours = (&self.addresses[..], &self.ownership);
            let slot = &self.exits[index];
            self.ownership.peer(&packet.src).is_none_or(|o| o == *key)
                && slot.offers(&packet.src)
                && slot.takes(&packet.dst, packet.proto, 0, ours)
                && slot.fragments.continues(packet, bytes, now)
        } else {
            self.exit_reply_at(index, key, packet, now).is_some()
                && self.exits[index].fragments.open(packet, bytes, now)
        };
        if !pass {
            return None;
        }
        self.exits[index].fragments.rename(packet, bytes);
        u8::try_from(index + 1).ok()
    }

    #[cfg(test)]
    fn exit_error(
        &mut self,
        key: &NodePublicKey,
        packet: &Packet,
        data: &[u8],
        now: Instant,
    ) -> Option<u8> {
        let index = self.exit_index(key)?;
        self.exit_error_at(index, key, packet, data, now)
    }

    // An ICMP error about a flow through exit `key`: path MTU discovery depends on it.
    #[cold]
    fn exit_error_at(
        &mut self,
        index: usize,
        key: &NodePublicKey,
        packet: &Packet,
        data: &[u8],
        now: Instant,
    ) -> Option<u8> {
        let flow = Packet::error_flow(data)?;
        let ours = (&self.addresses[..], &self.ownership);
        if flow.dst != packet.dst
            || self.ownership.peer(&packet.src).is_some_and(|o| o != *key)
            || self.ownership.peer(&flow.src).is_some_and(|o| o != *key)
            || !self.exits[index].takes(&packet.dst, flow.proto, flow.dst_port, ours)
        {
            return None;
        }
        let slot = &mut self.exits[index];
        let ours = slot.offers(&packet.src) && slot.knows(flow, now);
        ours.then(|| u8::try_from(index + 1).ok()).flatten()
    }

    // False for an IPv6 connection translated for another exit: its replies would be refused
    // anyway. IPv4 was translated or refused when read. A later fragment has no port.
    #[inline]
    fn exit_source_in_band(&self, device: u8, packet: &Packet) -> bool {
        let Some(index) = usize::from(device).checked_sub(1) else {
            return true;
        };
        packet.src.is_ipv4()
            || self
                .exits
                .get(index)
                .is_some_and(|slot| slot.in_band_port(packet.proto, packet.src_port))
    }

    #[inline]
    fn exit_inbound(&self, device: u8, bytes: &mut [u8]) {
        let slot = usize::from(device)
            .checked_sub(1)
            .and_then(|i| self.exits.get(i));
        if let Some(map) = slot.and_then(|slot| slot.map.as_ref()) {
            map.inbound(bytes);
        }
    }

    // The slot of the exit's peer. Saves a hash per packet: exits alternate within a batch, which
    // the one entry of `Peers::slot` can't follow.
    #[inline]
    fn exit_peer_slot(&mut self, device: u8, key: &NodePublicKey) -> Option<usize> {
        let slot = self.exits.get_mut(usize::from(device).checked_sub(1)?)?;
        if !self.peers.holds(slot.peer_hint, key) {
            slot.peer_hint = self.peers.slot(key)?;
        }
        Some(slot.peer_hint)
    }

    #[inline]
    fn egress_source(&self, ip: &IpAddr) -> bool {
        own_or_forwarded(&self.addresses, &self.ownership, ip)
    }

    #[cold]
    fn publish_exit_paths(&mut self) {
        let exits = self.exits.iter().filter_map(|slot| slot.key);
        let peers = self.exit_peer.into_iter().chain(exits);
        ermine_net::routing::retain_exit_paths(|key| peers.clone().any(|k| k == *key));
        let mut ready = self.exit_peer.is_none();
        for key in peers {
            let addresses = self.discovery.addresses(&key);
            let latest = addresses.clone().map(|(_, at)| at).max();
            if self.exit_peer == Some(key) {
                ready = latest.is_some()
                    || self.peers.get_mut(&key).is_some_and(|peer| {
                        peer.tunnel
                            .time_since_last_handshake(ermine_wg::Clock::now())
                            .is_some()
                    });
            }
            if let Some(at) = latest {
                if let Some(peer) = self.peers.get_mut(&key) {
                    let age = at.elapsed();
                    peer.tunnel.note_alive(ermine_wg::Clock::now(), age);
                }
                ermine_net::routing::note_exit_path(key, addresses);
            }
        }
        ermine_net::routing::note_exit_ready(ready);
    }

    fn configure(&mut self, forwarding: &Forwarding) {
        self.ownership = Table::new(forwarding.local.clone());
        self.exit_node.clone_from(&forwarding.exit_node);
    }

    // An initiation also returns its opened first half, so the tunnel does not redo it.
    fn peer_for_datagram(
        &self,
        data: &[u8],
        parsed: &WirePacket<'_>,
    ) -> Option<(NodePublicKey, Option<HalfHandshake>)> {
        match parsed {
            WirePacket::HandshakeInit(init) => {
                let half = parse_handshake_anon(&self.private, &self.public, init).ok()?;
                let key = Export::<NodePublicKey>::from_bytes(half.peer_static_public()).import();
                self.peers.contains_key(&key).then_some((key, Some(half)))
            }
            WirePacket::HandshakeResponse(_)
            | WirePacket::PacketCookieReply(_)
            | WirePacket::PacketData(_) => {
                let offset = if matches!(parsed, WirePacket::HandshakeResponse(_)) {
                    8
                } else {
                    4
                };
                let receiver = u32::from_le_bytes(data.get(offset..offset + 4)?.try_into().ok()?);
                let index = PeerIndex::from_receiver_index(receiver)?;
                self.receiver_indices.lookup(&index).map(|key| (key, None))
            }
        }
    }
}

impl Engine {
    fn retain_peers(&mut self, keys: &HashSet<NodePublicKey>) {
        let memory = &mut self.memory;
        self.peers.retain(|key, peer| {
            let keep = keys.contains(key);
            if !keep {
                memory.remember(*key, &peer.tunnel);
            }
            keep
        });
    }

    #[inline]
    fn expire_peers(&mut self, now: Instant) {
        if deadline_reached(self.peer_deadline, now) {
            self.drop_expired_peers(now);
        }
    }

    #[cold]
    #[inline(never)]
    fn drop_expired_peers(&mut self, now: Instant) {
        let (memory, indices) = (&mut self.memory, &mut self.receiver_indices);
        self.peers.retain(|key, peer| {
            let keep = !deadline_reached(peer.expires, now);
            if !keep {
                indices.remove(&peer.index);
                memory.remember(*key, &peer.tunnel);
            }
            keep
        });
        self.peer_deadline = self.peers.values_mut().filter_map(|p| p.expires).min();
    }

    fn set_expiries(&mut self, snapshot: &Snapshot, wall: SystemTime, now: Instant) {
        // Last to first: of a repeated key the first counts, as in the commit.
        for spec in snapshot.peers.iter().rev() {
            if let Some(peer) = self.peers.get_mut(&spec.public_key) {
                peer.expires = monotonic_deadline(spec.key_expiry, wall, now);
            }
        }
        self.peer_deadline = self.peers.values_mut().filter_map(|p| p.expires).min();
    }

    fn apply_peers<'a>(
        &mut self,
        peers: impl Iterator<Item = &'a ermine_control::Peer>,
    ) -> Result<()> {
        for spec in peers {
            let hybrid = self.wanted_hybrid(spec);
            let (before, replace) = match self.peers.get_mut(&spec.public_key) {
                Some(p) => {
                    let before = p.tunnel.hybrid();
                    // A classical session must not outlive the requirement.
                    let replace = (hybrid.requires() && !before.requires())
                        || p.keepalive != spec.keepalive_secs
                        // The new process may have a session before the map has its key.
                        || (restarted(p.disco, spec.disco_key) && p.advertised != spec.disco_key);
                    (before, replace)
                }
                None => (ermine_wg::pq::Hybrid::default(), true),
            };
            if replace {
                let index = allocate_index(&self.receiver_indices)?;
                let mut tunnel = Tunn::new(
                    &self.private,
                    &self.public,
                    &PublicKey::from(*spec.public_key.export().as_bytes()),
                    None,
                    (spec.keepalive_secs != 0).then_some(spec.keepalive_secs),
                    index.wireguard_value(),
                );
                if let Some(old) = self.peers.get_mut(&spec.public_key) {
                    self.receiver_indices.remove(&old.index);
                    self.memory.remember(spec.public_key, &old.tunnel);
                }
                if let Some(previous) = self.memory.take(&spec.public_key) {
                    tunnel.restore(previous);
                }
                self.receiver_indices.insert(index, spec.public_key);
                self.peers.insert(
                    spec.public_key,
                    Peer {
                        keepalive: spec.keepalive_secs,
                        disco: spec.disco_key,
                        ..Peer::new(index, tunnel)
                    },
                );
            }
            self.set_hybrid(spec, hybrid, before);
            self.refresh_peer(spec);
        }
        Ok(())
    }

    fn wanted_hybrid(&mut self, spec: &ermine_control::Peer) -> ermine_wg::pq::Hybrid {
        use ermine_core::settings;
        match self.peers.get_mut(&spec.public_key) {
            Some(old) if old.tunnel.hybrid().requires() => old.tunnel.hybrid(),
            _ => pq::wanted(settings::pqc(), settings::pqc_require(), spec),
        }
    }

    fn set_hybrid(
        &mut self,
        spec: &ermine_control::Peer,
        hybrid: ermine_wg::pq::Hybrid,
        before: ermine_wg::pq::Hybrid,
    ) {
        let Some(peer) = self.peers.get_mut(&spec.public_key) else {
            return;
        };
        let old = peer.tunnel.hybrid();
        let hybrid = if old.requires() { old } else { hybrid };
        if hybrid != old {
            let upgrade = hybrid.initiates() && !old.initiates();
            peer.tunnel.set_hybrid(hybrid, upgrade);
        }
        if before.initiates() && !hybrid.initiates() {
            tracing::info!(
                "peer {}: control turned hybrid handshakes off ({})",
                spec.name.trim_end_matches('.'),
                pq::Why(spec.hybrid)
            );
        }
        peer.pq.set(hybrid, spec.hybrid);
    }

    fn refresh_peer(&mut self, spec: &ermine_control::Peer) {
        let Some(peer) = self.peers.get_mut(&spec.public_key) else {
            return;
        };
        peer.jailed = spec.jailed;
        // `set_aliases` follows, for the few that have one.
        peer.alias = None;
        if spec.disco_key.is_some() {
            peer.disco = spec.disco_key;
        }
        peer.probed = peer.disco.is_some() && spec.home_derp.is_some_and(|home| home != 0);
        if peer
            .roaming
            .is_some_and(|a| ermine_derp::region_of(a).is_some())
            && let Some(home) = spec.home_derp
            && peer.roaming != Some(ermine_derp::synthetic(home))
        {
            peer.invalidate_path();
            peer.roaming = Some(ermine_derp::synthetic(home));
        }
        peer.set_path(self.discovery.path(&spec.public_key));
        peer.endpoints.clear();
        let discovery = &self.discovery;
        peer.endpoints.extend(
            spec.endpoints
                .iter()
                .map(|&a| ermine_core::underlay::normalize(a))
                .filter(|&a| !discovery.is_own(a))
                .take(MAX_ENDPOINTS),
        );
    }

    fn commit_paths(&mut self, snapshot: &Snapshot, changed: &[usize]) {
        for spec in changed.iter().filter_map(|&i| snapshot.peers.get(i)) {
            self.discovery.update_paths(spec);
            self.refresh_peer(spec);
        }
        self.set_aliases(snapshot);
        self.discovery
            .relay_update(&snapshot.self_node.relay, &snapshot.peers);
        self.publish_exit_paths();
    }

    // For every map: our own address may have changed without the peer.
    fn set_aliases(&mut self, snapshot: &Snapshot) {
        for spec in (snapshot.peers.iter()).filter(|p| p.self_alias != (None, None)) {
            if let Some(peer) = self.peers.get_mut(&spec.public_key) {
                peer.alias = alias_of(&self.addresses, spec).map(Box::new);
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Forwarding {
    pub local: Vec<IpNet>,
    pub exit_node: Option<ExitNode>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitNode {
    Ip(IpAddr),
    Name(String),
}
impl ExitNode {
    pub fn parse(s: &str) -> Self {
        s.parse()
            .map_or_else(|_| Self::Name(s.to_owned()), Self::Ip)
    }
    #[cold]
    fn resolve(
        &self,
        snapshot: &Snapshot,
        ownership: &Table,
    ) -> std::result::Result<NodePublicKey, &'static str> {
        match self {
            Self::Ip(ip) => ownership.get(ip).copied().ok_or("not in the network map"),
            Self::Name(name) => snapshot.exit_named(name).map(|p| p.public_key),
        }
    }
}
impl std::fmt::Display for ExitNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Name(name) => f.write_str(name),
        }
    }
}

const EXIT_DROPPED: &str = "internet traffic is dropped";

#[cold]
fn exit_routes(
    exit: &ExitNode,
    key: std::result::Result<NodePublicKey, &str>,
    snapshot: &Snapshot,
    prefixes: &mut Vec<(IpNet, NodePublicKey)>,
) -> String {
    let key = match key {
        Ok(key) => key,
        Err(why) => return format!("exit node {exit}: {why}; {EXIT_DROPPED}"),
    };
    let defaults = snapshot
        .peers
        .iter()
        .filter(|p| p.public_key == key)
        .flat_map(|p| &p.allowed_ips)
        .filter(|r| r.prefix_len() == 0);
    let (mut v4, mut v6) = (false, false);
    for &route in defaults {
        let route = route.trunc();
        if !prefixes.contains(&(route, key)) {
            prefixes.push((route, key));
            *if route.addr().is_ipv4() {
                &mut v4
            } else {
                &mut v6
            } = true;
        }
    }
    let families = match (v4, v6) {
        (true, true) => "IPv4 and IPv6",
        (true, false) => "IPv4",
        (false, true) => "IPv6",
        (false, false) => {
            return format!(
                "exit node {exit}: peer does not offer 0.0.0.0/0 or ::/0; {EXIT_DROPPED}"
            );
        }
    };
    format!("exit node {exit}: routing {families} through peer")
}

#[cfg(test)]
fn ingress_allowed(
    ownership: &Table,
    addresses: &[IpNet],
    flows: &mut Flows,
    filter: &BTreeFilter,
    peer: &NodePublicKey,
    packet: &Packet,
    now: Instant,
) -> bool {
    ingress_check(
        ownership,
        addresses,
        flows,
        filter,
        (peer, false, false),
        packet,
        now,
    )
    .is_ok()
}

fn ingress_check(
    ownership: &Table,
    addresses: &[IpNet],
    flows: &mut Flows,
    filter: &BTreeFilter,
    (peer, exit, jailed): (&NodePublicKey, bool, bool),
    packet: &Packet,
    now: Instant,
) -> std::result::Result<(), Reject> {
    let packet = *packet;
    // Cryptokey routing: the source is the peer's, the destination ours or forwarded; then the ACL.
    if ownership.peer(&packet.src).as_ref() != Some(peer) {
        return Err(Reject::Source);
    }
    if !own_or_delivered(addresses, ownership, &packet.dst) {
        return Err(Reject::Destination);
    }
    // Reassembly needs the first fragment, which the ACL did see.
    if packet.proto == LATER_FRAGMENT {
        return Ok(());
    }
    let open = !exit && packet.tcp_established();
    let allowed = open
        || flows.contains(packet, now)
        || !jailed
            && filter.can_access(&PacketInfo {
                src: packet.src,
                dst: packet.dst,
                ip_proto: i64::from(packet.proto).into(),
                port: matches!(packet.proto, 6 | 17 | 132).then_some(packet.dst_port),
            });
    if allowed || !jailed && peer_api(addresses, &packet) {
        Ok(())
    } else {
        Err(Reject::Acl)
    }
}

// As tstun: the peer API passes the ACL, and decides by itself who may ask.
#[cold]
fn peer_api(addresses: &[IpNet], packet: &Packet) -> bool {
    let (v4, v6) = ermine_dns::peer_ports();
    let port = if packet.dst.is_ipv4() { v4 } else { v6 };
    packet.proto == 6
        && port != 0
        && packet.dst_port == port
        && addresses.iter().any(|net| net.addr() == packet.dst)
}

#[cold]
fn debug_filter(filter: &BTreeFilter) {
    for (name, rules) in filter {
        for rule in rules {
            let dst: Vec<String> = rule
                .dst
                .iter()
                .map(|d| format!("{:?} ports {}-{}", d.ips, d.ports.start(), d.ports.end()))
                .collect();
            tracing::debug!(
                target: "ermine_engine::filter",
                src = ?rule.src.pfxs,
                caps = ?rule.src.caps,
                protos = ?rule.protos,
                dst = dst.join("; "),
                "filter {name}"
            );
        }
    }
}

#[cold]
fn debug_drop(direction: &str, why: Reject, packet: &Packet) {
    tracing::debug!(
        target: "ermine_engine::drops",
        why = why.name(),
        proto = packet.proto,
        src = %packet.src,
        dst = %packet.dst,
        port = packet.dst_port,
        "drop {direction}"
    );
}

// Allows an ICMP error about a flow this peer carries, whatever the ACL says about ICMP: path MTU
// discovery depends on it.
#[cold]
fn error_allowed(
    ownership: &Table,
    addresses: &[IpNet],
    flows: &mut Flows,
    peer: &NodePublicKey,
    packet: &Packet,
    data: &[u8],
    now: Instant,
) -> bool {
    let Some(flow) = Packet::error_flow(data) else {
        return false;
    };
    flow.dst == packet.dst
        && ownership.peer(&packet.src).as_ref() == Some(peer)
        && ownership.peer(&flow.src).as_ref() == Some(peer)
        && own_or_delivered(addresses, ownership, &packet.dst)
        && flows.contains(flow, now)
}

fn netlink_apply(ops: &[Op], cancel: &OwnedFd, created: &mut Vec<Op>) -> Result<()> {
    ermine_net::netlink::apply_created(ops, cancel, NETLINK_TIMEOUT, created).map_err(|error| {
        match error {
            ermine_net::netlink::Error::Cancelled => EngineError::Shutdown,
            error => EngineError::Netlink(error),
        }
    })
}

// Command work; kernel calls run in a process helper. Drop interrupts helper IPC and joins;
// without `stop`, as in tests, it detaches.
struct CommandRun {
    started: Instant,
    stop: Option<Arc<netlink_worker::Worker>>,
    done: Arc<AtomicBool>,
    wake: OwnedFd,
    thread: Option<std::thread::JoinHandle<Result<()>>>,
}

impl CommandRun {
    fn spawn(work: impl FnOnce() -> Result<()> + Send + 'static) -> Result<Self> {
        let flags = PipeFlags::CLOEXEC | PipeFlags::NONBLOCK;
        let (wake, notify) = pipe_with(flags).map_err(|e| io_error("command pipe", e.into()))?;
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        let thread = std::thread::Builder::new()
            .name("er-netlink".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let result = work();
                flag.store(true, Ordering::Release);
                let _ = rustix::io::write(&notify, &[1]);
                result
            })
            .map_err(|e| io_error("command thread", e))?;
        Ok(Self {
            started: Instant::now(),
            stop: None,
            done,
            wake,
            thread: Some(thread),
        })
    }

    fn finished(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    fn check_deadline(&self, now: Instant) -> Result<()> {
        const LIMIT: Duration = Duration::from_secs(300);
        if !self.finished() && now.saturating_duration_since(self.started) >= LIMIT {
            return Err(EngineError::Netlink(ermine_net::netlink::Error::Timeout(
                LIMIT,
            )));
        }
        Ok(())
    }

    fn join(mut self) -> Result<()> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        thread.join().unwrap_or_else(|_| {
            Err(io_error(
                "command thread",
                std::io::Error::other("thread panicked"),
            ))
        })
    }
}

impl Drop for CommandRun {
    // Owner disconnect can release the IPC wait before the kernel returns.
    fn drop(&mut self) {
        if let (Some(thread), Some(worker)) = (self.thread.take(), &self.stop) {
            worker.close();
            let _ = thread.join();
        }
    }
}

fn check_tun_write(result: std::io::Result<usize>, packet_len: usize) -> Result<()> {
    match result {
        Ok(written) if written == packet_len => Ok(()),
        Ok(_) => Err(EngineError::ShortTunWrite),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) || matches!(
                error.raw_os_error(),
                Some(libc::ENOBUFS | libc::EIO | libc::EINVAL)
            ) =>
        {
            // EIO: the link is down, switched off in the web UI; EINVAL: the kernel refused
            // this packet, which a peer may have chosen. The packet is dropped.
            Ok(())
        }
        Err(error) => Err(io_error("TUN write failed", error)),
    }
}

// Control state and a lock-free map generation: a flush after unlocking can see a map update.
struct Plane {
    state: Mutex<DataPlane>,
    exit_tuns: Mutex<Vec<(ermine_io::tun::ExitQueue, Ipv4Addr, Option<ExitMap>)>>,
    exit_count: AtomicUsize,
    exit_maps: AtomicUsize,
    /// 0 keeps the kernel's length.
    tun_queue: u32,
    netlink: Option<Arc<netlink_worker::Worker>>,
    // Equality-only compare; usize so 32-bit targets without 64-bit atomics build.
    generation: AtomicUsize,
    forwarding: Forwarding,
    rx_asleep: AtomicBool,
    // At least one.
    lanes: Vec<io::Lane>,
    // Control packets the RX lanes received, for the main loop; the flag says there are some.
    control: Mutex<Vec<(Vec<u8>, SocketAddr)>>,
    forwarding_control: AtomicBool,
}

// What became of a lane's control packet; the first one in the queue wakes the main loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Forwarded {
    First,
    Queued,
    Full,
}

#[derive(Default)]
struct Installed {
    addresses: Vec<IpNet>,
    routes: HashSet<IpNet>,
    store: Option<(std::path::PathBuf, String)>,
    queue: Option<(u32, u32)>,
}

const LEDGER_MAGIC: &str = "ermine-ledger 1";

impl Installed {
    fn created(&mut self, op: Op) -> bool {
        match op {
            Op::AddAddress { prefix, .. } if !self.addresses.contains(&prefix) => {
                self.addresses.push(prefix);
                true
            }
            Op::RouteReplace { prefix, .. } => self.routes.insert(prefix),
            _ => false,
        }
    }

    fn owns(&self, op: Op) -> bool {
        match op {
            Op::DelAddress { prefix, .. } => self.addresses.contains(&prefix),
            Op::RouteDelete { prefix, .. } => self.routes.contains(&prefix),
            _ => true,
        }
    }

    fn forget(&mut self, op: Op) -> bool {
        match op {
            Op::AddAddress { prefix, .. } | Op::DelAddress { prefix, .. } => {
                let before = self.addresses.len();
                self.addresses.retain(|p| *p != prefix);
                before != self.addresses.len()
            }
            Op::RouteReplace { prefix, .. } | Op::RouteDelete { prefix, .. } => {
                self.routes.remove(&prefix)
            }
            _ => false,
        }
    }

    fn teardown(&self, ifindex: u32) -> Ops {
        self.routes
            .iter()
            .map(|&prefix| Op::RouteDelete { prefix, ifindex })
            .chain(
                self.addresses
                    .iter()
                    .map(|&prefix| Op::DelAddress { prefix, ifindex }),
            )
            .collect()
    }

    fn persist_checked(&self) -> std::io::Result<()> {
        use std::fmt::Write;
        let Some((path, interface)) = &self.store else {
            return Ok(());
        };
        if self.addresses.is_empty() && self.routes.is_empty() && self.queue.is_none() {
            return match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        let mut text = format!("{LEDGER_MAGIC}\niface {interface}\n");
        for prefix in &self.addresses {
            let _ = writeln!(text, "addr {prefix}");
        }
        for prefix in &self.routes {
            let _ = writeln!(text, "route {prefix}");
        }
        if let Some((original, set)) = self.queue {
            let _ = writeln!(text, "qlen {original} {set}");
        }
        ermine_core::persist::write_ledger(path, text.as_bytes())
    }
}

// Exactly the entries a previous run recorded for this device name. A malformed line or another
// device name voids the whole file.
fn parse_ledger(text: &str, interface: &str) -> Option<Installed> {
    let mut lines = text.lines();
    if lines.next()? != LEDGER_MAGIC || lines.next()?.strip_prefix("iface ")? != interface {
        return None;
    }
    let mut held = Installed::default();
    for line in lines {
        match line.split_once(' ')? {
            ("addr", p) => held.addresses.push(p.parse().ok()?),
            ("route", p) => {
                held.routes.insert(p.parse().ok()?);
            }
            // "ORIGINAL SET": the tx_queue_len before and after our change.
            ("qlen", p) => {
                let (o, s) = p.split_once(' ')?;
                held.queue = Some((o.parse().ok()?, s.parse().ok()?));
            }
            _ => return None,
        }
    }
    Some(held)
}

fn acquire(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    ermine_core::runtime_dir::lock_while(std::path::Path::new(&lock), || true)
}

// Missing, corrupt, symlinked or foreign-owned yields nothing.
fn read_ledger(path: &std::path::Path, interface: &str) -> Installed {
    ermine_core::persist::read_owned(path, ermine_core::helper::MAX_FRAME)
        .ok()
        .and_then(|bytes| parse_ledger(std::str::from_utf8(&bytes).ok()?, interface))
        .unwrap_or_default()
}

impl Plane {
    #[cfg(test)]
    fn new(state: DataPlane) -> Self {
        Self::with_forwarding(state, Forwarding::default()).unwrap()
    }

    fn with_forwarding(state: DataPlane, forwarding: Forwarding) -> std::io::Result<Self> {
        Ok(Self {
            state: Mutex::new(state),
            exit_tuns: Mutex::new(Vec::new()),
            exit_count: AtomicUsize::new(0),
            exit_maps: AtomicUsize::new(0),
            tun_queue: 0,
            netlink: None,
            generation: AtomicUsize::new(0),
            forwarding,
            rx_asleep: AtomicBool::new(false),
            lanes: vec![io::Lane::new()?],
            control: Mutex::default(),
            forwarding_control: AtomicBool::new(false),
        })
    }

    // The first lane's receiver is the main loop.
    fn tx_wake(&self) -> &Arc<ermine_core::poll::Wake> {
        &self.lanes[0].tx_wake
    }
    fn rx_wake(&self) -> &Arc<ermine_core::poll::Wake> {
        &self.lanes[0].rx_wake
    }

    // One sender's junk leaves room for the others.
    fn forward_control(&self, bytes: &[u8], from: SocketAddr) -> Forwarded {
        const LIMIT: usize = 256;
        const PER_SENDER: usize = 32;
        let mut packets = ermine_core::small::lock(&self.control);
        if packets.len() >= LIMIT
            || packets.iter().filter(|(_, other)| *other == from).count() >= PER_SENDER
        {
            return Forwarded::Full;
        }
        packets.push((bytes.to_vec(), from));
        drop(packets);
        if self.forwarding_control.swap(true, Ordering::AcqRel) {
            Forwarded::Queued
        } else {
            Forwarded::First
        }
    }

    fn generation(&self) -> usize {
        // A revocation token; the mutex publishes the plane itself.
        self.generation.load(Ordering::Relaxed)
    }

    fn sync_exit_maps(&self, state: &mut DataPlane) {
        let Some(engine) = state.retained_mut() else {
            return;
        };
        let mut tuns = ermine_core::small::lock(&self.exit_tuns);
        let mut moved = false;
        for (_, inside, map) in tuns.iter_mut() {
            let new = exit_map(&engine.addresses, *inside);
            if new != *map {
                *map = new;
                moved = true;
            }
        }
        if moved {
            self.exit_maps.fetch_add(1, Ordering::Relaxed);
            self.tx_wake().wake();
        }
    }

    // False before the first map, when no engine can hold it.
    #[cfg(feature = "keenetic")]
    fn attach_exit(
        &self,
        id: i64,
        ports: (u16, u16),
        inside: std::net::Ipv4Addr,
        tun: ermine_io::tun::ExitQueue,
    ) -> bool {
        let mut state = ermine_core::small::lock(&self.state);
        let Some(engine) = state.retained_mut() else {
            return false;
        };
        let mut tuns = ermine_core::small::lock(&self.exit_tuns);
        // A device for the same peer under another account: replies choose a slot by key, and
        // the old one must not be it.
        for old in engine.exits.iter_mut().filter(|s| s.id == id) {
            old.id = i64::MIN;
            old.set(None, false, false);
        }
        // From the map this engine runs: the one the manager saw may be older.
        let offer = engine.exit_offers.iter().find(|(i, _)| *i == id);
        let (key, v4, v6) = offer.map_or((None, false, false), |(_, (key, v4, v6))| {
            (Some(*key), *v4, *v6)
        });
        let map = exit_map(&engine.addresses, inside);
        // The new slot has not tried IPv6.
        ermine_io::tun::exit_nat::set_ipv6(id, None);
        let mut slot = ExitSlot::new(id, ports, inside, map);
        (slot.key, slot.v4, slot.v6) = (key, v4, v6);
        engine.exits.push(slot);
        tuns.push((tun, inside, map));
        self.exit_count.store(tuns.len(), Ordering::Relaxed);
        engine.keep_exits_alive();
        self.tx_wake().wake();
        self.rx_wake().wake();
        true
    }

    #[cfg(feature = "keenetic")]
    fn exit_contact(&self, id: i64) -> Option<Duration> {
        let mut state = ermine_core::small::lock(&self.state);
        let engine = state.retained_mut()?;
        let key = engine.exits.iter().find(|s| s.id == id)?.key?;
        let peer = engine.peers.get_mut(&key)?;
        Some(peer.tunnel.time_since_contact(ermine_wg::Clock::now()))
    }

    fn bump(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }
}

impl std::ops::Deref for Plane {
    type Target = Mutex<DataPlane>;
    fn deref(&self) -> &Mutex<DataPlane> {
        &self.state
    }
}

// Only Running exposes an engine to the packet loop. A failed map application stops forwarding for
// good.
#[allow(clippy::large_enum_variant)] // Boxing the hot engine adds a permanent allocation.
enum DataPlane {
    AwaitingMap,
    Running {
        engine: Engine,
        deadline: Option<Instant>,
    },
    Suspended(Engine),
    Stopped,
}

fn monotonic_deadline(
    expiry: Option<SystemTime>,
    wall: SystemTime,
    now: Instant,
) -> Option<Instant> {
    expiry.map(|expiry| match expiry.duration_since(wall) {
        Ok(remaining) => now.checked_add(remaining).unwrap_or(now),
        Err(_) => now,
    })
}

fn deadline_reached(deadline: Option<Instant>, now: Instant) -> bool {
    deadline.is_some_and(|deadline| now >= deadline)
}

// Nothing here may survive a lapse in authorization, also one during map application.
fn reset_expired_state(engine: &mut Engine) {
    engine.flows.clear();
    for slot in &mut engine.exits {
        slot.clear_flows();
    }
    for peer in engine.peers.values_mut() {
        peer.invalidate_path();
        peer.roaming = None;
        peer.pinned = false;
    }
    engine.discovery.reset_probes();
}

impl DataPlane {
    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Running { deadline, .. } => *deadline,
            _ => None,
        }
    }

    #[inline]
    fn expire(&mut self, now: Instant) {
        if deadline_reached(self.deadline(), now) {
            self.suspend();
        } else if let Self::Running { engine, .. } = self {
            engine.expire_peers(now);
        }
    }

    #[cold]
    #[inline(never)]
    fn suspend(&mut self) {
        match std::mem::replace(self, Self::Stopped) {
            Self::Running { mut engine, .. } => {
                reset_expired_state(&mut engine);
                *self = Self::Suspended(engine);
            }
            other => *self = other,
        }
    }

    // Engine of a running or suspended plane: suspension keeps tunnels so counters can be consumed.
    fn retained_mut(&mut self) -> Option<&mut Engine> {
        match self {
            Self::Running { engine, .. } | Self::Suspended(engine) => Some(engine),
            _ => None,
        }
    }

    fn running_mut(&mut self, now: Instant) -> Option<&mut Engine> {
        self.expire(now);
        match self {
            Self::Running { engine, .. } => Some(engine),
            _ => None,
        }
    }

    #[cfg(test)]
    fn update(&mut self, snapshot: &Snapshot, ifindex: u32, now: Instant) -> Result<Ops> {
        self.update_with(snapshot, ifindex, now, &Forwarding::default())
    }
    // The wall clock moved against the monotonic one: the running map's deadlines again.
    fn reclock(&mut self, snapshot: &Snapshot, now: Instant) {
        let wall = SystemTime::now();
        if let Self::Running { engine, deadline } = self {
            *deadline = monotonic_deadline(snapshot.expires_at, wall, now);
            engine.set_expiries(snapshot, wall, now);
        }
    }
    // Over a peer relay, the relay's address counts.
    fn sends_to(&mut self, addr: SocketAddr) -> bool {
        let wire = |addr| {
            ermine_disco::paths::canonical(ermine_io::geneve::parts(addr).map_or(addr, |p| p.0))
        };
        let addr = wire(addr);
        self.retained_mut().is_some_and(|engine| {
            (engine.peers.values_mut()).any(|peer| peer.roaming.map(wire) == Some(addr))
        })
    }
    fn update_paths(&mut self, snapshot: &Snapshot, changed: &[usize], now: Instant) -> bool {
        match self {
            Self::Running { engine, deadline } if !deadline_reached(*deadline, now) => {
                engine.commit_paths(snapshot, changed);
                true
            }
            _ => false,
        }
    }
    // Commits a map under the lock and returns the ops to apply unlocked. The caller reads `now`
    // before this reads the wall clock, so no expiry gets later.
    fn update_with(
        &mut self,
        snapshot: &Snapshot,
        ifindex: u32,
        now: Instant,
        forwarding: &Forwarding,
    ) -> Result<Ops> {
        let wall = SystemTime::now();
        let deadline = monotonic_deadline(snapshot.expires_at, wall, now);
        let (mut engine, previous_deadline) = match std::mem::replace(self, Self::Stopped) {
            Self::AwaitingMap => {
                let mut engine = Engine::new(Arc::clone(&snapshot.identity));
                engine.configure(forwarding);
                (engine, None)
            }
            Self::Running { engine, deadline } => (engine, deadline),
            Self::Suspended(engine) => (engine, None),
            Self::Stopped => return Err(EngineError::Stopped),
        };
        if deadline_reached(previous_deadline, now) {
            reset_expired_state(&mut engine);
        }
        let ops = engine.commit(snapshot, ifindex)?;
        engine.set_expiries(snapshot, wall, now);
        *self = Self::Running { engine, deadline };
        self.expire(now);
        Ok(ops)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) const IFINDEX: u32 = 7;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn a_required_peer_stays_required() -> Result<()> {
        use ermine_wg::pq::Hybrid;
        let mut engine = Engine::new(test_identity());
        let key = Export::<NodePublicKey>::from_bytes([9; 32]).import();
        let mut spec = ermine_control::Peer {
            public_key: key,
            ..Default::default()
        };
        engine.apply_peers(std::iter::once(&spec))?;
        let mode = |e: &mut Engine| e.peers.get_mut(&key).map(|p| p.tunnel.hybrid());
        assert_eq!(mode(&mut engine), Some(Hybrid::Answer));
        if let Some(peer) = engine.peers.get_mut(&key) {
            peer.tunnel.set_hybrid(Hybrid::Require, false);
        }
        engine.retain_peers(&HashSet::new());
        assert!(engine.peers.get_mut(&key).is_none());
        engine.apply_peers(std::iter::once(&spec))?;
        assert_eq!(mode(&mut engine), Some(Hybrid::Require));
        spec.keepalive_secs = 25;
        engine.apply_peers(std::iter::once(&spec))?;
        assert_eq!(mode(&mut engine), Some(Hybrid::Require));
        Ok(())
    }

    #[test]
    fn the_map_flips_a_peer_in_place() -> Result<()> {
        use ermine_control::HybridSupport as Support;
        use ermine_wg::pq::Hybrid;
        let mut engine = Engine::new(test_identity());
        let key = Export::<NodePublicKey>::from_bytes([9; 32]).import();
        let mut spec = ermine_control::Peer {
            hybrid: Support::Cap(148),
            public_key: key,
            ..Default::default()
        };
        let mut index = None;
        for (support, want) in [
            (Support::Cap(148), Hybrid::Answer),
            (Support::Yes, Hybrid::Use),
            (Support::Disabled, Hybrid::Answer),
            (Support::Cap(0), Hybrid::Answer),
            (Support::Yes, Hybrid::Use),
            (Support::Version, Hybrid::Answer),
        ] {
            spec.hybrid = support;
            engine.apply_peers(std::iter::once(&spec))?;
            let peer = engine.peers.get_mut(&key).ok_or("peer")?;
            assert_eq!(peer.tunnel.hybrid(), want);
            assert_eq!(*index.get_or_insert(peer.index), peer.index, "same tunnel");
        }
        Ok(())
    }

    struct TurnedOff(Arc<std::sync::atomic::AtomicUsize>);
    impl tracing::Subscriber for TurnedOff {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Text<'a>(&'a std::sync::atomic::AtomicUsize);
            impl tracing::field::Visit for Text<'_> {
                fn record_debug(&mut self, _: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    let text = format!("{v:?}");
                    if text.contains("turned hybrid handshakes off (cap 148)") {
                        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            event.record(&mut Text(&self.0));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn a_downgrade_is_logged_when_the_tunnel_is_rebuilt() -> Result<()> {
        use ermine_control::HybridSupport as Support;
        use ermine_wg::pq::Hybrid;
        let disco = || Some(ermine_crypto::keys::DiscoKeyPair::random().public());
        let (first, second) = (disco(), disco());
        let lines = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = || lines.load(std::sync::atomic::Ordering::Relaxed);
        tracing::subscriber::with_default(TurnedOff(Arc::clone(&lines)), || {
            let mut engine = Engine::new(test_identity());
            let mut spec = route_peer(0, [9; 32], Vec::new());
            let mut index = None;
            for (support, disco, want, rebuilt, logged) in [
                (Support::Yes, first, Hybrid::Use, true, 0),
                (Support::Yes, second, Hybrid::Use, true, 0),
                (Support::Cap(148), first, Hybrid::Answer, true, 1),
                (Support::Cap(148), second, Hybrid::Answer, true, 1),
                (Support::Yes, second, Hybrid::Use, false, 1),
                (Support::Cap(148), second, Hybrid::Answer, false, 2),
            ] {
                (spec.hybrid, spec.disco_key) = (support, disco);
                engine.apply_peers(std::iter::once(&spec))?;
                let peer = engine.peers.get_mut(&spec.public_key).ok_or("peer")?;
                assert_eq!(peer.tunnel.hybrid(), want);
                assert_eq!(index.replace(peer.index) != Some(peer.index), rebuilt);
                assert_eq!(seen(), logged);
            }
            Ok(())
        })
    }

    fn classical_session(engine: &mut Engine, key: NodePublicKey, remote: [u8; 32]) -> Result<()> {
        use ermine_crypto::x25519::{PublicKey, StaticSecret};
        use ermine_wg::{Clock, RateLimiter, TunnResult};
        let secret = StaticSecret::from(remote);
        let public = PublicKey::from(&secret);
        let ours = engine.public;
        let mut far = Tunn::new(&secret, &public, &ours, None, None, 77);
        let mut limiters = [RateLimiter::new(&public, 100), RateLimiter::new(&ours, 100)];
        let (mut a, mut b) = ([0; 2048], [0; 2048]);
        let tunnel = &mut engine.peers.get_mut(&key).ok_or("peer")?.tunnel;
        let now = Clock::now();
        let TunnResult::WriteToNetwork(m) = tunnel.format_handshake_initiation(now, &mut a, false)
        else {
            return Err("initiation".into());
        };
        let TunnResult::WriteToNetwork(m) = far.decapsulate(now, &mut limiters[0], None, m, &mut b)
        else {
            return Err("response".into());
        };
        let m = m.to_vec();
        tunnel.decapsulate(now, &mut limiters[1], None, &m, &mut a);
        let keyed = tunnel.current_keyed(now);
        assert_eq!(keyed, Some(ermine_wg::pq::Keyed::Classical));
        Ok(())
    }

    fn engine_with(name: &str) -> Result<(Engine, ermine_control::Peer)> {
        let mut engine = Engine::new(test_identity());
        let secret = ermine_crypto::x25519::StaticSecret::from([2; 32]);
        let public = ermine_crypto::x25519::PublicKey::from(&secret);
        let mut spec = route_peer(0, *public.as_bytes(), Vec::new());
        spec.name = name.into();
        spec.hybrid = ermine_control::HybridSupport::Cap(148);
        engine.apply_peers(std::iter::once(&spec))?;
        classical_session(&mut engine, spec.public_key, [2; 32])?;
        Ok((engine, spec))
    }

    #[test]
    fn a_map_that_turns_hybrid_upgrades_the_session_early() -> Result<()> {
        use ermine_wg::{Clock, TunnResult};
        let (mut engine, mut spec) = engine_with("peer")?;
        spec.hybrid = ermine_control::HybridSupport::Yes;
        engine.apply_peers(std::iter::once(&spec))?;
        let peer = engine.peers.get_mut(&spec.public_key).ok_or("peer")?;
        let now = Clock::now();
        let soon = Duration::from_secs(5);
        assert!(peer.tunnel.next_timer(now).is_some_and(|d| d <= soon));
        let now = now.plus(soon);
        let mut out = [0; 2048];
        let sent = peer.tunnel.update_timers(now, &mut out);
        assert!(matches!(sent, TunnResult::WriteToNetwork(b) if b.len() == 1348));
        Ok(())
    }

    #[test]
    fn a_newly_required_peer_loses_its_classical_session() -> Result<()> {
        use ermine_wg::Clock;
        // The setting is process-wide.
        if ermine_core::testing::rerun_in_child(
            "tests::a_newly_required_peer_loses_its_classical_session",
            "ERMINE_REQUIRE_CHILD",
        )? {
            return Ok(());
        }
        ermine_core::settings::set_pqc_require(vec!["strict".into()]);
        let (mut engine, mut spec) = engine_with("loose")?;
        spec.name = "strict".into();
        engine.apply_peers(std::iter::once(&spec))?;
        let peer = engine.peers.get_mut(&spec.public_key).ok_or("peer")?;
        assert!(peer.tunnel.hybrid().requires());
        assert_eq!(peer.tunnel.current_keyed(Clock::now()), None);
        Ok(())
    }

    #[test]
    fn delayed_data_cannot_renew_a_reselected_path_or_replace_newer_derp() -> Result<()> {
        let map = empty_snapshot()?;
        let key = node([2; 32]);
        let mut engine = Engine::new(Arc::clone(&map.identity));
        let spec = ermine_control::Peer {
            public_key: key,
            ..Default::default()
        };
        engine.apply_peers(std::iter::once(&spec))?;
        let peer = engine.peers.get_mut(&key).ok_or("peer")?;
        let direct: SocketAddr = "192.0.2.1:41641".parse()?;
        let now = Instant::now();
        peer.set_path(Path::Direct(direct));
        let epoch = peer.path_epoch;
        peer.set_path(Path::Derp(901));
        peer.set_path(Path::Direct(direct));
        peer.received_at(Some(direct), epoch, now, now);
        assert_eq!(peer.last_direct_rx, None);
        let epoch = peer.path_epoch;
        peer.received_at(Some(direct), epoch, now, now + Duration::from_secs(11));
        assert_eq!(peer.last_direct_rx, None);
        peer.received_at(Some(direct), epoch, now, now + Duration::from_secs(1));
        assert_eq!(peer.last_direct_rx, Some(now));
        peer.set_path(Path::None);
        let epoch = peer.path_epoch;
        peer.set_path(Path::Derp(902));
        peer.received_at(Some(ermine_derp::synthetic(901)), epoch, now, now);
        assert_eq!(peer.roaming, Some(ermine_derp::synthetic(902)));
        Ok(())
    }

    #[test]
    fn a_udp_source_gets_no_data_before_a_pong() -> Result<()> {
        let map = empty_snapshot()?;
        let from: SocketAddr = "192.0.2.1:41641".parse()?;
        let now = Instant::now();
        for (disco, home, moves) in [
            (true, Some(901), false),
            (true, None, true),
            (false, Some(901), true),
        ] {
            let mut engine = Engine::new(Arc::clone(&map.identity));
            let spec = ermine_control::Peer {
                public_key: node([2; 32]),
                disco_key: disco.then(|| ermine_crypto::keys::DiscoKeyPair::random().public()),
                home_derp: home,
                ..Default::default()
            };
            engine.apply_peers(std::iter::once(&spec))?;
            let peer = engine.peers.get_mut(&spec.public_key).ok_or("peer")?;
            peer.received_at(Some(from), peer.path_epoch, now, now);
            assert_eq!(peer.roaming == Some(from), moves, "{disco} {home:?}");
        }
        Ok(())
    }

    #[test]
    fn node_attributes_map_to_offload_switches() {
        use ermine_io::control::{TUN_TCP_GRO_OFF, TUN_UDP_GRO_OFF, UDP_GRO_OFF, UDP_GSO_OFF};
        let none = ermine_control::NodeAttrs::default();
        assert_eq!(offload_flags(&none), 0);
        let all = ermine_control::NodeAttrs {
            disable_udp_gro: true,
            disable_udp_gso: true,
            disable_tun_udp_gro: true,
            disable_tun_tcp_gro: true,
            ..none.clone()
        };
        assert_eq!(
            offload_flags(&all),
            UDP_GRO_OFF | UDP_GSO_OFF | TUN_UDP_GRO_OFF | TUN_TCP_GRO_OFF
        );
        let one = ermine_control::NodeAttrs {
            disable_tun_tcp_gro: true,
            never_gso_equal_tail: true,
            ..none
        };
        assert_eq!(
            offload_flags(&one),
            TUN_TCP_GRO_OFF | ermine_io::control::NEVER_GSO_EQUAL_TAIL
        );
    }

    use ermine_core::testing::TempDir;

    fn record(installed: &mut Installed, addr: &str, route: &str) -> Result<()> {
        installed.created(Op::AddAddress {
            prefix: addr.parse()?,
            ifindex: IFINDEX,
        });
        installed.created(Op::RouteReplace {
            prefix: route.parse()?,
            ifindex: IFINDEX,
        });
        Ok(())
    }

    #[test]
    fn ledger_file_survives_restart_and_sweeps_exactly_its_entries() -> Result<()> {
        let dir = TempDir::new("ledger")?;
        let path = dir.join("opkgtun0.ledger");
        let mut run = Installed {
            store: Some((path.clone(), "opkgtun0".into())),
            ..Installed::default()
        };
        record(&mut run, "100.64.0.9/32", "100.64.0.0/10")?;
        record(&mut run, "fd7a:115c:a1e0::9/128", "192.168.5.0/24")?;
        run.persist_checked()?;
        let mut want = run.teardown(IFINDEX);
        let mut got = read_ledger(&path, "opkgtun0").teardown(IFINDEX);
        assert_eq!(got.len(), 4);
        let key = |op: &Op| format!("{op:?}");
        want.sort_by_key(key);
        got.sort_by_key(key);
        assert_eq!(got, want);
        assert_eq!(read_ledger(&path, "ermine0").teardown(IFINDEX).len(), 0);
        let del = Op::DelAddress {
            prefix: "100.64.0.9/32".parse()?,
            ifindex: IFINDEX,
        };
        assert!(run.forget(del));
        run.persist_checked()?;
        assert_eq!(read_ledger(&path, "opkgtun0").teardown(IFINDEX).len(), 3);
        for op in run.teardown(IFINDEX) {
            run.forget(op);
        }
        run.persist_checked()?;
        assert!(!path.exists());
        assert_eq!(read_ledger(&path, "opkgtun0").teardown(IFINDEX).len(), 0);
        Ok(())
    }

    #[test]
    fn a_fifo_ledger_does_not_block() -> Result<()> {
        let dir = TempDir::new("fifo")?;
        let path = dir.join("x.ledger");
        let made = std::process::Command::new("mkfifo").arg(&path).status()?;
        assert!(made.success());
        assert_eq!(read_ledger(&path, "t0").teardown(IFINDEX).len(), 0);
        Ok(())
    }

    #[test]
    fn ledger_write_ignores_planted_symlinks_and_is_private() -> Result<()> {
        use std::os::unix::fs::{MetadataExt as _, symlink};
        let dir = TempDir::new("symlink")?;
        let path = dir.join("opkgtun0.ledger");
        let victim = dir.join("victim");
        std::fs::write(&victim, "keep")?;
        symlink(&victim, path.with_extension("tmp"))?;
        let mut run = Installed {
            store: Some((path.clone(), "opkgtun0".into())),
            ..Installed::default()
        };
        record(&mut run, "100.64.0.9/32", "100.64.0.0/10")?;
        run.persist_checked()?;
        assert_eq!(std::fs::read_to_string(&victim)?, "keep");
        assert_eq!(std::fs::metadata(&path)?.mode() & 0o777, 0o600);
        assert_eq!(read_ledger(&path, "opkgtun0").teardown(IFINDEX).len(), 2);
        let link = dir.join("link.ledger");
        symlink(&path, &link)?;
        assert_eq!(read_ledger(&link, "opkgtun0").teardown(IFINDEX).len(), 0);
        Ok(())
    }

    #[test]
    fn ledger_records_the_original_queue_length() -> Result<()> {
        let dir = TempDir::new("qlen")?;
        let path = dir.join("opkgtun0.ledger");
        let mut run = Installed {
            store: Some((path.clone(), "opkgtun0".into())),
            queue: Some((150, 16)),
            ..Installed::default()
        };
        run.persist_checked()?;
        assert_eq!(read_ledger(&path, "opkgtun0").queue, Some((150, 16)));
        assert_eq!(read_ledger(&path, "opkgtun0").teardown(IFINDEX).len(), 0);
        assert_eq!(read_ledger(&path, "ermine0").queue, None);
        record(&mut run, "100.64.0.9/32", "100.64.0.0/10")?;
        run.persist_checked()?;
        assert_eq!(read_ledger(&path, "opkgtun0").queue, Some((150, 16)));
        assert_eq!(read_ledger(&path, "opkgtun0").teardown(IFINDEX).len(), 2);
        for op in run.teardown(IFINDEX) {
            run.forget(op);
        }
        run.queue = None;
        run.persist_checked()?;
        assert!(!path.exists());
        for bad in ["qlen 150", "qlen x 16", "qlen 1 2 3", "qlen -1 5"] {
            let text = format!("ermine-ledger 1\niface t0\n{bad}\n");
            assert!(parse_ledger(&text, "t0").is_none(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn corrupt_ledger_is_ignored() -> Result<()> {
        let dir = TempDir::new("corrupt")?;
        let ok = "ermine-ledger 1\niface t0\naddr 10.0.0.1/32\n";
        assert_eq!(parse_ledger(ok, "t0").map(|h| h.addresses.len()), Some(1));
        for bad in [
            "",
            "garbage",
            "ermine-ledger 2\niface t0\n",
            "ermine-ledger 1\n",
            "ermine-ledger 1\niface t0\naddr nope\n",
            "ermine-ledger 1\niface t0\naddr 10.0.0.1/32\nroute\n",
            "ermine-ledger 1\niface t0\nlink 10.0.0.1/32\n",
            "ermine-ledger 1\niface t0\naddr 10.0.0.1/32\nroute 10.0.0.0/33\n",
        ] {
            assert!(parse_ledger(bad, "t0").is_none(), "{bad:?}");
        }
        let path = dir.join("x.ledger");
        std::fs::write(&path, [0xff, 0xfe, 0x00])?;
        assert_eq!(read_ledger(&path, "t0").teardown(IFINDEX).len(), 0);
        Ok(())
    }

    fn identity(
        private_key: NodePrivateKey,
        disco_key: ermine_crypto::keys::DiscoKeyPair,
    ) -> Arc<Identity> {
        Arc::new(Identity::new(private_key, disco_key))
    }

    pub(super) fn test_identity() -> Arc<Identity> {
        identity(
            private([1; 32]),
            ermine_crypto::keys::DiscoKeyPair::random(),
        )
    }

    fn private(bytes: [u8; 32]) -> NodePrivateKey {
        Export::<NodePrivateKey>::from_bytes(bytes).import()
    }

    pub(super) fn node(bytes: [u8; 32]) -> NodePublicKey {
        Export::<NodePublicKey>::from_bytes(bytes).import()
    }

    pub(super) fn empty_snapshot() -> Result<Arc<Snapshot>> {
        Ok(Arc::new(Snapshot {
            identity: test_identity(),
            addresses: vec!["100.64.0.1/32".parse()?],
            peers: Vec::new().into(),
            filter: Arc::new(BTreeFilter::new()),
            expires_at: None,
            derp_map: std::sync::Arc::default(),
            tka_head: None,
            tka: None,
            self_node: ermine_control::SelfInfo::default(),
        }))
    }

    pub(super) fn running(engine: Engine) -> Plane {
        Plane::new(DataPlane::Running {
            engine,
            deadline: None,
        })
    }

    pub(super) fn route_peer(id: i64, key: [u8; 32], routes: Vec<IpNet>) -> ermine_control::Peer {
        ermine_control::Peer {
            id,
            public_key: node(key),
            allowed_ips: routes,
            ..Default::default()
        }
    }

    #[test]
    #[ignore = "explicit engine-commit performance harness"]
    fn profile_commit_time() -> Result<()> {
        use crate::delta::delta;
        let mut a = Arc::unwrap_or_clone(empty_snapshot()?);
        for k in 0..1000_u16 {
            let mut key = [7; 32];
            key[..2].copy_from_slice(&k.to_be_bytes());
            let (hi, lo) = (k / 250, k % 250 + 1);
            let mut p = route_peer(
                i64::from(k) + 2,
                key,
                vec![
                    format!("100.64.{hi}.{lo}/32").parse()?,
                    format!("10.{hi}.{lo}.0/24").parse()?,
                ],
            );
            p.disco_key = Some(ermine_crypto::keys::DiscoKeyPair::random().public());
            p.endpoints = vec![format!("192.0.2.{lo}:41641").parse()?];
            p.home_derp = Some(900);
            a.peers.push(p);
        }
        let mut engine = Engine::new(Arc::clone(&a.identity));
        let mut moved = a.clone();
        moved.peers[500].endpoints = vec!["198.51.100.2:41641".parse()?];
        let mut routed = a.clone();
        routed.peers[500].allowed_ips.push("10.99.0.0/24".parse()?);
        for (name, map) in [("first", &a), ("again", &a), ("route_added", &routed)] {
            let start = Instant::now();
            engine.commit(map, IFINDEX)?;
            println!("commit {name} us={}", start.elapsed().as_micros());
        }
        let (now, rounds) = (Instant::now(), 20_u32);
        let nothing = &mut |_: &NodePublicKey, _: &[u8], _: SocketAddr| {};
        let start = Instant::now();
        for _ in 0..rounds {
            for spec in &a.peers {
                let key = spec.public_key;
                engine.discovery.note_tx(&key, 0, Instant::now());
                engine.discovery.probe(key, None, Instant::now(), nothing)?;
                std::hint::black_box((engine.discovery.path(&key), engine.discovery.lapsed(&key)));
            }
        }
        println!(
            "tick four_calls us={}",
            (start.elapsed() / rounds).as_micros()
        );
        let start = Instant::now();
        for _ in 0..rounds {
            for spec in &a.peers {
                std::hint::black_box(engine.discovery.upkeep(
                    spec.public_key,
                    0,
                    None,
                    now,
                    nothing,
                )?);
            }
        }
        println!("tick upkeep us={}", (start.elapsed() / rounds).as_micros());
        let start = Instant::now();
        let rounds = 100_u32;
        for _ in 0..rounds {
            std::hint::black_box(delta(&a, &moved));
        }
        println!("delta us={}", (start.elapsed() / rounds).as_micros());
        let start = Instant::now();
        engine.commit_paths(&moved, &[500]);
        println!("commit_paths us={}", start.elapsed().as_micros());
        let mut status = crate::status::StatusSnapshot::default();
        status.apply_control(&a);
        let start = Instant::now();
        for _ in 0..rounds / 2 {
            status.apply_control(&moved);
            status.apply_control(&a);
        }
        println!(
            "status apply_control us={}",
            (start.elapsed() / rounds).as_micros()
        );
        Ok(())
    }

    #[test]
    fn a_delta_skips_shared_peers() -> Result<()> {
        use crate::delta::{Delta, delta};
        let mut a = Arc::unwrap_or_clone(empty_snapshot()?);
        for k in 2..6u8 {
            let mut p = route_peer(
                i64::from(k),
                [k; 32],
                vec![format!("100.64.0.{k}/32").parse()?],
            );
            p.endpoints = vec![format!("192.0.2.{k}:41641").parse()?];
            a.peers.push(p);
        }
        let mut shared = a.clone();
        let mut copied = a.clone();
        copied.peers = a.peers.iter().cloned().collect();
        for map in [&mut shared, &mut copied] {
            map.peers[1].endpoints = vec!["198.51.100.2:41641".parse()?];
        }
        let same = |m: &ermine_control::Snapshot| {
            let pairs = a.peers.shared().iter().zip(m.peers.shared());
            pairs.filter(|(x, y)| Arc::ptr_eq(x, y)).count()
        };
        assert_eq!((same(&shared), same(&copied)), (3, 0));
        assert_eq!(delta(&a, &shared), Delta::Paths(vec![1]));
        assert_eq!(delta(&a, &shared), delta(&a, &copied));
        assert_eq!(delta(&a, &a.clone()), Delta::Same);
        shared.peers[3].home_derp = Some(902);
        assert_eq!(delta(&a, &shared), Delta::Paths(vec![1, 3]));
        shared.peers[2].tags.push("tag:x".into());
        assert_eq!(delta(&a, &shared), Delta::Full);
        // The same head, but this device is now signed.
        let lock = |signed| {
            let mut map = a.clone();
            map.tka = Some(Arc::new(ermine_control::LockView {
                head: "head".into(),
                state_id: 1,
                keys: Vec::new(),
                signed,
            }));
            map
        };
        assert_eq!(delta(&lock(false), &lock(true)), Delta::Full);
        Ok(())
    }

    #[test]
    fn a_full_commit_sets_the_jail_and_the_alias_of_a_peer() -> Result<()> {
        let mut map = Arc::unwrap_or_clone(empty_snapshot()?);
        map.addresses = vec!["100.64.0.1/32".parse()?];
        let mut peer = route_peer(2, [2; 32], vec!["100.64.0.2/32".parse()?]);
        peer.self_alias.0 = Some("100.99.0.1".parse()?);
        let key = peer.public_key;
        map.peers.push(peer);
        let mut engine = Engine::new(Arc::clone(&map.identity));
        for jailed in [true, false, true] {
            map.peers[0].jailed = jailed;
            engine.commit(&map, IFINDEX)?;
            assert_eq!(engine.peers[&key].jailed, jailed);
            assert!(engine.peers[&key].alias.is_some());
        }
        Ok(())
    }

    #[test]
    fn generated_paths_only_maps_match_a_full_commit() -> Result<()> {
        use crate::delta::{Delta, delta};
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut compared = 0;
        for _ in 0..50 {
            let mut a = Arc::unwrap_or_clone(empty_snapshot()?);
            for k in 2..8u8 {
                let mut p = route_peer(
                    i64::from(k),
                    [k; 32],
                    vec![format!("100.64.0.{k}/32").parse()?],
                );
                if next(4) != 0 {
                    p.disco_key = Some(ermine_crypto::keys::DiscoKeyPair::random().public());
                }
                if next(5) == 0 {
                    p.key_expiry = Some(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1));
                }
                p.home_derp = [None, Some(900), Some(901)][usize::try_from(next(3))?];
                p.endpoints = (0..next(3))
                    .map(|i| format!("192.0.2.{k}:{}", 41641 + i).parse())
                    .collect::<std::result::Result<_, _>>()?;
                a.peers.push(p);
            }
            let mut b = a.clone();
            for p in &mut b.peers {
                match next(4) {
                    0 => p.endpoints = vec![format!("198.51.100.{}:41641", next(250) + 1).parse()?],
                    1 => p.endpoints.clear(),
                    2 => p.home_derp = [None, Some(900), Some(902)][usize::try_from(next(3))?],
                    _ => {}
                }
            }
            let Delta::Paths(moved) = delta(&a, &b) else {
                assert_eq!(delta(&a, &b), Delta::Same);
                continue;
            };
            let mut full = Engine::new(Arc::clone(&a.identity));
            let mut fast = Engine::new(Arc::clone(&a.identity));
            full.commit(&a, IFINDEX)?;
            fast.commit(&a, IFINDEX)?;
            let ops = full.commit(&b, IFINDEX)?;
            assert_eq!(ops, Ops::new());
            fast.commit_paths(&b, &moved);
            let view = |e: &Engine| -> Vec<_> {
                b.peers
                    .iter()
                    .map(|p| {
                        let peer = e
                            .peers
                            .contains_key(&p.public_key)
                            .then(|| &e.peers[&p.public_key]);
                        (
                            peer.map(|x| (x.endpoints.clone(), x.roaming)),
                            e.discovery.path(&p.public_key),
                        )
                    })
                    .collect()
            };
            assert_eq!(view(&full), view(&fast));
            for at in moved {
                let peer = &b.peers[at];
                assert_eq!(fast.peers[&peer.public_key].endpoints, peer.endpoints);
            }
            compared += 1;
        }
        assert!(compared > 35, "{compared}");
        Ok(())
    }

    #[test]
    fn map_routes_keep_one_owner_of_a_duplicate_host() -> Result<()> {
        for address in ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"] {
            let route: IpNet = address.parse()?;
            let mut snapshot = Arc::unwrap_or_clone(empty_snapshot()?);
            snapshot.peers = [2, 3]
                .map(|key| route_peer(i64::from(key), [key; 32], vec![route]))
                .to_vec()
                .into();
            let mapped = map_routes(&snapshot, &[]);
            assert_eq!(mapped.ownership.peer(&route.addr()), Some(node([2; 32])));
            assert_eq!(mapped.conflicts, [route]);
            assert_eq!(mapped.keys.len(), 2);
            snapshot.peers[1].primary_routes = vec![route];
            let mapped = map_routes(&snapshot, &[]);
            assert_eq!(mapped.ownership.peer(&route.addr()), Some(node([3; 32])));
            assert_eq!(mapped.conflicts, [route]);
            snapshot.peers[0].primary_routes = vec![route];
            let mapped = map_routes(&snapshot, &[]);
            assert_eq!(mapped.ownership.peer(&route.addr()), Some(node([2; 32])));
            snapshot.peers.pop();
            snapshot.peers[0].allowed_ips.push(route);
            let mapped = map_routes(&snapshot, &[]);
            assert_eq!(mapped.ownership.peer(&route.addr()), Some(node([2; 32])));
            assert!(mapped.conflicts.is_empty() && !mapped.cut);
        }
        Ok(())
    }

    #[test]
    fn a_subnet_that_this_node_also_serves_stays_local() -> Result<()> {
        let (shared, other): (IpNet, IpNet) =
            ("192.168.1.0/24".parse()?, "192.168.2.0/24".parse()?);
        let mut snapshot = Arc::unwrap_or_clone(empty_snapshot()?);
        let mut peer = route_peer(2, [2; 32], vec![shared, other]);
        peer.primary_routes = vec![shared];
        snapshot.peers.push(peer);
        let mapped = map_routes(&snapshot, &[shared]);
        assert_eq!(mapped.routes, HashSet::from([other]));
        assert_eq!(mapped.prefixes.len(), 1);
        let host: IpNet = "192.168.1.50/32".parse()?;
        snapshot.peers[0].allowed_ips = vec![host];
        snapshot.peers[0].primary_routes = vec![host];
        let mapped = map_routes(&snapshot, &[host]);
        assert!(mapped.routes.is_empty() && mapped.ownership.peer(&host.addr()).is_none());
        Ok(())
    }

    #[test]
    fn map_routes_resolves_duplicate_owners_at_capacity() -> Result<()> {
        let host: IpNet = "100.64.0.2/32".parse()?;
        let subnet: IpNet = "192.168.1.0/24".parse()?;
        let mut snapshot = Arc::unwrap_or_clone(empty_snapshot()?);
        snapshot.peers = (0..4_u8)
            .map(|p| {
                let mut routes: Vec<IpNet> = (0..MAX_PEER_ROUTES)
                    .map(|i| format!("10.{p}.{}.{}/32", i / 256, i % 256).parse())
                    .collect::<std::result::Result<_, _>>()?;
                if p == 0 {
                    routes[0] = host;
                    routes[1] = subnet;
                }
                Ok(route_peer(i64::from(p), [p + 2; 32], routes))
            })
            .collect::<Result<_>>()?;

        let mut primary = route_peer(4, [6; 32], vec![host, "192.168.1.42/24".parse()?]);
        primary.primary_routes = vec![host, subnet];
        snapshot.peers.push(primary);
        let mapped = map_routes(&snapshot, &[]);
        assert!(!mapped.cut);
        assert_eq!(mapped.routes.len(), MAX_ROUTES);
        assert_eq!(mapped.ownership.peer(&host.addr()), Some(node([6; 32])));
        assert_eq!(mapped.prefixes, [(subnet, node([6; 32]))]);
        assert_eq!(mapped.conflicts, [host]);

        let extra_host = "100.64.0.3/32".parse()?;
        let extra_subnet = "192.168.2.0/24".parse()?;
        snapshot.peers[4]
            .allowed_ips
            .splice(..0, [extra_host, extra_subnet]);
        let mapped = map_routes(&snapshot, &[]);
        assert!(mapped.cut);
        assert_eq!(mapped.routes.len(), MAX_ROUTES);
        assert!(!mapped.routes.contains(&extra_host));
        assert!(!mapped.routes.contains(&extra_subnet));
        assert_eq!(mapped.ownership.peer(&extra_host.addr()), None);
        assert_eq!(mapped.ownership.peer(&host.addr()), Some(node([6; 32])));
        assert_eq!(mapped.prefixes, [(subnet, node([6; 32]))]);
        assert_eq!(mapped.conflicts, [host]);
        Ok(())
    }

    #[test]
    fn a_duplicate_key_is_ignored_by_every_consumer_of_a_commit() -> Result<()> {
        let mut snapshot = Arc::unwrap_or_clone(empty_snapshot()?);
        let mut twin = route_peer(3, [2; 32], vec!["100.64.0.3/32".parse()?]);
        twin.disco_key = Some(ermine_crypto::keys::DiscoKeyPair::random().public());
        snapshot.peers = vec![route_peer(2, [2; 32], vec!["100.64.0.2/32".parse()?]), twin].into();
        let mut engine = Engine::new(Arc::clone(&snapshot.identity));
        engine.commit(&snapshot, IFINDEX)?;
        assert!(engine.peers.contains_key(&node([2; 32])));
        assert_eq!(engine.peers.iter_mut().count(), 1);
        assert!(engine.destination(0, &"100.64.0.3".parse()?).is_none());
        assert!(
            !engine
                .advertise
                .iter()
                .any(|(key, _)| *key == node([2; 32]))
        );
        let text = conflict_text(&[], false, 1).ok_or("text")?;
        assert!(text.contains("1 peers ignored"), "{text}");
        assert_eq!(conflict_text(&[], false, 0), None);
        Ok(())
    }

    #[test]
    fn map_routes_cut_at_the_limits_instead_of_failing() -> Result<()> {
        let mut snapshot = Arc::unwrap_or_clone(empty_snapshot()?);
        snapshot.peers = vec![
            route_peer(2, [2; 32], vec!["100.64.0.2/32".parse()?]),
            route_peer(3, [2; 32], vec!["100.64.0.3/32".parse()?]),
        ]
        .into();
        let unique = normalised(&snapshot).ok_or("not normalised")?;
        assert!(Arc::ptr_eq(
            &unique.peers.shared()[0],
            &snapshot.peers.shared()[0]
        ));
        let mapped = map_routes(&unique, &[]);
        assert_eq!(mapped.keys.len(), 1);
        assert!(mapped.ownership.peer(&"100.64.0.3".parse()?).is_none());
        snapshot.peers = (0..5_u8)
            .map(|p| {
                let routes: Vec<IpNet> = (0..820_u16)
                    .map(|i| format!("10.{}.{}.0/24", u16::from(p) * 4 + i / 256, i % 256).parse())
                    .collect::<std::result::Result<_, _>>()?;
                Ok(route_peer(i64::from(p), [p + 2; 32], routes))
            })
            .collect::<Result<_>>()?;
        let mapped = map_routes(&snapshot, &[]);
        assert!(mapped.cut);
        assert_eq!(mapped.routes.len(), 4096);
        let routes: Vec<IpNet> = (0..1025)
            .map(|i| format!("10.0.{}.{}/32", i / 256, i % 256).parse())
            .collect::<std::result::Result<_, _>>()?;
        snapshot.peers = vec![route_peer(2, [2; 32], routes)].into();
        let mapped = map_routes(&snapshot, &[]);
        assert!(mapped.cut);
        assert_eq!(mapped.routes.len(), 1024);
        snapshot.peers = (0..=MAX_PEERS)
            .map(|i| {
                let mut key = [1; 32];
                key[..2].copy_from_slice(&u16::try_from(i).unwrap_or_default().to_le_bytes());
                route_peer(i64::try_from(i).unwrap_or_default(), key, Vec::new())
            })
            .collect();
        let unique = normalised(&snapshot).ok_or("not normalised")?;
        assert_eq!(map_routes(&unique, &[]).keys.len(), MAX_PEERS);
        Ok(())
    }

    #[test]
    fn peer_indices_are_nonzero_and_bounded() {
        assert!(PeerIndex::new(0).is_none());
        assert!(PeerIndex::new(PeerIndex::MAX + 1).is_none());
        assert_eq!(PeerIndex::from_receiver_index(255), None);
        assert_eq!(
            PeerIndex::from_receiver_index((17 << 8) | 255),
            PeerIndex::new(17)
        );
        assert_eq!(std::mem::size_of::<Option<PeerIndex>>(), 4);
    }

    #[test]
    fn peer_indices_are_random_and_never_one_in_use() -> Result<()> {
        let key = node([1; 32]);
        let mut live = std::collections::HashMap::new();
        let mut ascending = 0;
        let mut last = 0;
        for round in 0..4096_u32 {
            let index = allocate_index(&live)?;
            assert!(!live.contains_key(&index));
            assert!((1..=PeerIndex::MAX).contains(&index.wireguard_value()));
            ascending += u32::from(index.wireguard_value() == last + 1);
            last = index.wireguard_value();
            live.insert(index, key);
            if round % 2 == 0 {
                live.remove(&index);
            }
        }
        assert!(ascending < 8, "indices follow each other");

        let taken = |values: &[u32]| -> std::collections::HashMap<_, _> {
            values
                .iter()
                .filter_map(|v| PeerIndex::new(*v))
                .map(|i| (i, key))
                .collect()
        };
        let live = taken(&[5, 6, PeerIndex::MAX]);
        let mut draws = [0, 5, 6, 5, 0, 6, 5, 6, 5].into_iter();
        let mut draw = || Ok(draws.next().unwrap_or(5));
        assert_eq!(pick_index(&live, &mut draw)?.wireguard_value(), 7);
        let pick = pick_index(&live, || Ok(0xab00_0000 | PeerIndex::MAX))?;
        assert_eq!(pick.wireguard_value(), 1);
        let failed = pick_index(&live, || {
            Err(io_error("peer index", std::io::Error::other("no entropy")))
        });
        assert!(matches!(failed, Err(EngineError::Io { .. })));
        Ok(())
    }

    fn expiring(base: &Snapshot, seconds: u64) -> Snapshot {
        let mut snapshot = base.clone();
        snapshot.expires_at = Some(SystemTime::now() + Duration::from_secs(seconds));
        snapshot
    }

    fn flow_pair() -> Result<(Packet, Packet)> {
        let packet = Packet {
            src: "100.64.0.1".parse()?,
            dst: "100.64.0.2".parse()?,
            proto: 17,
            src_port: 100,
            dst_port: 200,
            echo: None,
            tcp_initial_syn: false,
        };
        let reply = Packet {
            src: packet.dst,
            dst: packet.src,
            src_port: packet.dst_port,
            dst_port: packet.src_port,
            ..packet
        };
        Ok((packet, reply))
    }

    #[test]
    fn invalid_map_stops_plane_and_drops_engine() -> Result<()> {
        let snapshot = empty_snapshot()?;
        let mut engine = Engine::new(identity(
            private([9; 32]),
            snapshot.identity.disco_key().clone(),
        ));
        engine.addresses.clone_from(&snapshot.addresses);
        let mut plane = DataPlane::Running {
            engine,
            deadline: None,
        };
        assert!(matches!(
            plane.update(&snapshot, IFINDEX, Instant::now()),
            Err(EngineError::PrivateKeyChanged)
        ));
        assert!(matches!(plane, DataPlane::Stopped));
        assert!(plane.running_mut(Instant::now()).is_none());
        assert!(plane.update(&snapshot, IFINDEX, Instant::now()).is_err());
        Ok(())
    }

    #[test]
    fn reconcile_reapplies_every_route() -> Result<()> {
        let mut snapshot = Arc::unwrap_or_clone(empty_snapshot()?);
        let mut plane = DataPlane::AwaitingMap;
        plane.update(&snapshot, IFINDEX, Instant::now())?;
        snapshot.peers.push(ermine_control::Peer {
            public_key: node([2; 32]),
            allowed_ips: vec!["100.64.0.2/32".parse()?],
            ..Default::default()
        });
        plane.update(&snapshot, IFINDEX, Instant::now())?;
        let shared = Plane::new(plane);
        assert_eq!(
            {
                let mut ops = io::reconcile_ops_at(&shared, IFINDEX, Instant::now(), true).0;
                ops.sort_by_key(|op| format!("{op:?}"));
                ops
            },
            vec![
                Op::AddAddress {
                    prefix: "100.64.0.1/32".parse()?,
                    ifindex: IFINDEX
                },
                Op::RouteReplace {
                    prefix: "100.64.0.2/32".parse()?,
                    ifindex: IFINDEX
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn update_keeps_engine_running_before_commands() -> Result<()> {
        let mut snapshot = Arc::unwrap_or_clone(empty_snapshot()?);
        let mut plane = DataPlane::AwaitingMap;
        let ops = plane.update(&snapshot, IFINDEX, Instant::now())?;
        assert_eq!(
            ops,
            vec![
                Op::AddAddress {
                    prefix: "100.64.0.1/32".parse()?,
                    ifindex: IFINDEX
                },
                Op::LinkUp { ifindex: IFINDEX },
            ]
        );
        assert!(plane.running_mut(Instant::now()).is_some());
        let key = node([2; 32]);
        snapshot.peers.push(ermine_control::Peer {
            public_key: key,
            allowed_ips: vec!["100.64.0.2/32".parse()?],
            ..Default::default()
        });
        let ops = plane.update(&snapshot, IFINDEX, Instant::now())?;
        assert_eq!(
            ops,
            vec![Op::RouteReplace {
                prefix: "100.64.0.2/32".parse()?,
                ifindex: IFINDEX
            }]
        );
        let engine = plane.running_mut(Instant::now()).ok_or("not running")?;
        assert_eq!(engine.destination(0, &"100.64.0.2".parse()?), Some(key));
        snapshot.peers.clear();
        let ops = plane.update(&snapshot, IFINDEX, Instant::now())?;
        assert_eq!(
            ops,
            vec![Op::RouteDelete {
                prefix: "100.64.0.2/32".parse()?,
                ifindex: IFINDEX
            }]
        );
        let engine = plane.running_mut(Instant::now()).ok_or("not running")?;
        assert!(engine.peers.is_empty());
        assert_eq!(engine.destination(0, &"100.64.0.2".parse()?), None);
        Ok(())
    }

    #[test]
    fn expiry_suspends_at_deadline_and_fresh_map_resumes() -> Result<()> {
        let base = empty_snapshot()?;
        let mut plane = DataPlane::AwaitingMap;
        let now = Instant::now();
        plane.update(&expiring(&base, 10), IFINDEX, now)?;
        let deadline = plane.deadline().ok_or("missing deadline")?;
        assert!(deadline > now && deadline <= now + Duration::from_secs(10));
        let (packet, reply) = flow_pair()?;
        let engine = plane.running_mut(now).ok_or("engine not running")?;
        engine.flows.record(&packet, now);
        assert!(engine.flows.contains(reply, now));
        assert!(
            plane
                .running_mut(
                    deadline
                        .checked_sub(Duration::from_nanos(1))
                        .ok_or("invalid deadline")?
                )
                .is_some()
        );
        assert!(plane.running_mut(deadline).is_none());
        assert!(matches!(plane, DataPlane::Suspended(_)));
        let mut expired = base.as_ref().clone();
        expired.expires_at = Some(SystemTime::UNIX_EPOCH);
        plane.update(&expired, IFINDEX, deadline)?;
        assert!(matches!(plane, DataPlane::Suspended(_)));
        plane.update(&expiring(&base, 10), IFINDEX, deadline)?;
        let fresh = plane.deadline().ok_or("missing deadline")?;
        let engine = plane
            .running_mut(deadline)
            .ok_or("fresh map did not resume")?;
        assert!(!engine.flows.contains(reply, deadline));
        assert!(plane.running_mut(fresh).is_none());
        Ok(())
    }

    #[test]
    fn expiries_take_the_first_of_a_repeated_key_without_a_set() -> Result<()> {
        let mut snapshot = empty_snapshot()?.as_ref().clone();
        let spec = |expiry| ermine_control::Peer {
            public_key: node([2; 32]),
            key_expiry: expiry,
            ..Default::default()
        };
        snapshot.peers = vec![spec(None), spec(Some(SystemTime::now()))].into();
        let mut engine = Engine::new(Arc::clone(&snapshot.identity));
        engine.commit(&snapshot, IFINDEX)?;
        ermine_core::profile_memory::count_allocations(true);
        engine.set_expiries(&snapshot, SystemTime::now(), Instant::now());
        assert_eq!(ermine_core::profile_memory::count_allocations(false), 0);
        assert_eq!(engine.peer_deadline, None);
        snapshot.peers = vec![spec(Some(SystemTime::now())), spec(None)].into();
        engine.set_expiries(&snapshot, SystemTime::now(), Instant::now());
        assert!(engine.peer_deadline.is_some());
        Ok(())
    }

    #[test]
    fn an_expired_peer_leaves_and_the_others_keep_their_paths() -> Result<()> {
        let mut snapshot = empty_snapshot()?.as_ref().clone();
        let spec = |key, expiry| ermine_control::Peer {
            public_key: key,
            key_expiry: expiry,
            ..Default::default()
        };
        let (a, b) = (node([2; 32]), node([3; 32]));
        snapshot.peers = vec![
            spec(a, Some(SystemTime::now() + Duration::from_secs(10))),
            spec(b, None),
        ]
        .into();
        let mut plane = DataPlane::AwaitingMap;
        let now = Instant::now();
        plane.update(&snapshot, IFINDEX, now)?;
        assert_eq!(plane.deadline(), None);
        let path: SocketAddr = "192.0.2.9:41641".parse()?;
        let engine = plane.running_mut(now).ok_or("not running")?;
        let a_index = engine.peers.get_mut(&a).ok_or("a")?.index;
        let peer = engine.peers.get_mut(&b).ok_or("b")?;
        peer.roaming = Some(path);
        peer.pinned = true;
        let later = now + Duration::from_secs(11);
        let engine = plane
            .running_mut(later)
            .ok_or("a peer expiry suspended the plane")?;
        assert!(!engine.peers.contains_key(&a));
        assert_eq!(engine.receiver_indices.get(&a_index), None);
        assert_eq!(engine.peer_deadline, None);
        let peer = engine.peers.get_mut(&b).ok_or("b gone")?;
        assert_eq!((peer.roaming, peer.pinned), (Some(path), true));
        plane.update(&expiring(&snapshot, 10), IFINDEX, later)?;
        assert!(plane.running_mut(later + Duration::from_secs(11)).is_none());
        Ok(())
    }

    pub(super) fn expiring_peer(
        key: NodePublicKey,
        expiry: Option<SystemTime>,
    ) -> ermine_control::Peer {
        ermine_control::Peer {
            public_key: key,
            key_expiry: expiry,
            ..Default::default()
        }
    }

    #[test]
    fn a_reclock_converts_the_held_map_again() -> Result<()> {
        let mut snapshot = expiring(&*empty_snapshot()?, 600);
        let a = node([2; 32]);
        let expiry = SystemTime::now() + Duration::from_secs(600);
        snapshot.peers = vec![expiring_peer(a, Some(expiry))].into();
        let mut plane = DataPlane::AwaitingMap;
        let skewed = Instant::now() + Duration::from_secs(3600);
        plane.update(&snapshot, IFINDEX, skewed)?;
        let late = plane.deadline().ok_or("no deadline")?;
        assert!(late > skewed);
        let now = Instant::now();
        plane.reclock(&snapshot, now);
        let node_deadline = plane.deadline().ok_or("no deadline")?;
        assert!(node_deadline <= now + Duration::from_secs(600));
        let engine = plane.running_mut(now).ok_or("not running")?;
        let peer = engine.peers.get_mut(&a).ok_or("a")?.expires;
        assert!(peer.is_some_and(|p| p <= now + Duration::from_secs(600)));
        assert_eq!(engine.peer_deadline, peer);
        Ok(())
    }

    #[test]
    fn a_duplicate_key_does_not_set_the_expiry() -> Result<()> {
        let mut snapshot = empty_snapshot()?.as_ref().clone();
        let a = node([2; 32]);
        snapshot.peers = vec![
            expiring_peer(a, None),
            expiring_peer(a, Some(SystemTime::UNIX_EPOCH)),
        ]
        .into();
        let mut plane = DataPlane::AwaitingMap;
        let now = Instant::now();
        plane.update(&snapshot, IFINDEX, now)?;
        let engine = plane.running_mut(now).ok_or("not running")?;
        assert_eq!(engine.peers.get_mut(&a).ok_or("a")?.expires, None);
        assert_eq!(engine.peer_deadline, None);
        Ok(())
    }

    #[test]
    fn a_new_tunnel_refuses_an_old_initiation() -> Result<()> {
        use ermine_crypto::x25519::StaticSecret;
        use ermine_wg::{Clock, RateLimiter, TunnResult};
        let far_secret = StaticSecret::from([2; 32]);
        let far_public = PublicKey::from(&far_secret);
        let key = node(*far_public.as_bytes());
        for expires in [false, true] {
            let mut snapshot = empty_snapshot()?.as_ref().clone();
            let expiry = expires.then(|| SystemTime::now() + Duration::from_secs(10));
            snapshot.peers = vec![expiring_peer(key, expiry)].into();
            let mut plane = DataPlane::AwaitingMap;
            let mut now = Instant::now();
            plane.update(&snapshot, IFINDEX, now)?;
            let engine = plane.running_mut(now).ok_or("not running")?;
            let ours = engine.public;
            let mut far = Tunn::new(&far_secret, &far_public, &ours, None, None, 77);
            let (mut a, mut b) = ([0; 2048], [0; 2048]);
            let sent = far.format_handshake_initiation(Clock::now(), &mut a, false);
            let TunnResult::WriteToNetwork(initiation) = sent else {
                return Err("initiation".into());
            };
            let mut answered = |engine: &mut Engine| {
                let mut limiter = RateLimiter::new(&ours, 100);
                let peer = engine.peers.get_mut(&key).ok_or("peer")?;
                let got =
                    (peer.tunnel).decapsulate(Clock::now(), &mut limiter, None, initiation, &mut b);
                Ok::<_, &str>((peer.index, matches!(got, TunnResult::WriteToNetwork(_))))
            };
            let (index, first) = answered(engine)?;
            assert!(first);
            assert_eq!(answered(engine)?, (index, false));
            if expires {
                now += Duration::from_secs(11);
                let engine = plane.running_mut(now).ok_or("not running")?;
                assert!(!engine.peers.contains_key(&key));
                snapshot.peers[0].key_expiry = None;
            } else {
                snapshot.peers[0].keepalive_secs = 25;
            }
            plane.update(&snapshot, IFINDEX, now)?;
            let (rebuilt, replayed) = answered(plane.running_mut(now).ok_or("not running")?)?;
            assert_ne!(rebuilt, index);
            assert!(!replayed, "expires: {expires}");
        }
        Ok(())
    }

    #[test]
    fn handshake_memory_evicts_the_oldest_unrequired() {
        let identity = test_identity();
        let engine = Engine::new(identity);
        let tunnel = |n: u32| {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&n.to_le_bytes());
            bytes[31] = 0x40;
            let key = Export::<NodePublicKey>::from_bytes(bytes).import();
            let tunnel = Tunn::new(
                &engine.private,
                &engine.public,
                &PublicKey::from(bytes),
                None,
                None,
                n,
            );
            (key, tunnel)
        };
        let mut memories = Memories::default();
        let required = {
            let (key, mut t) = tunnel(u32::MAX);
            t.set_hybrid(ermine_wg::pq::Hybrid::Require, false);
            memories.remember(key, &t);
            key
        };
        let keys: Vec<_> = (0..u32::try_from(MAX_PEERS + 8).unwrap_or(u32::MAX))
            .map(|n| {
                let (key, t) = tunnel(n);
                memories.remember(key, &t);
                key
            })
            .collect();
        assert_eq!(memories.held.len(), MAX_PEERS);
        assert!(memories.held.contains_key(&required));
        let first = keys.first().copied().ok_or("no keys");
        assert!(first.is_ok_and(|k| !memories.held.contains_key(&k)));
        let last = keys.last().copied().ok_or("no keys");
        assert!(last.is_ok_and(|k| memories.take(&k).is_some()));
    }

    #[test]
    fn expiry_during_map_application_clears_old_flows() -> Result<()> {
        let base = empty_snapshot()?;
        let mut plane = DataPlane::AwaitingMap;
        let now = Instant::now();
        plane.update(&expiring(&base, 1), IFINDEX, now)?;
        let deadline = plane.deadline().ok_or("missing deadline")?;
        let (packet, reply) = flow_pair()?;
        plane
            .running_mut(now)
            .ok_or("engine not running")?
            .flows
            .record(&packet, now);
        plane.update(&expiring(&base, 10), IFINDEX, deadline)?;
        assert!(
            !plane
                .running_mut(deadline)
                .ok_or("fresh map did not resume")?
                .flows
                .contains(reply, deadline)
        );
        Ok(())
    }

    #[test]
    fn wall_expiry_conversion_is_conservative() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let now = Instant::now();
        assert_eq!(monotonic_deadline(None, wall, now), None);
        assert_eq!(monotonic_deadline(Some(wall), wall, now), Some(now));
        assert_eq!(
            monotonic_deadline(Some(wall - Duration::from_secs(1)), wall, now),
            Some(now)
        );
        assert_eq!(
            monotonic_deadline(Some(wall + Duration::from_secs(1)), wall, now),
            Some(now + Duration::from_secs(1))
        );
    }

    #[test]
    fn mailbox_coalesces_and_control_closure_fails_closed() -> Result<()> {
        let first = empty_snapshot()?;
        let last = empty_snapshot()?;
        let (mut mailbox, mut publisher) = Mailbox::new()?;
        publisher.publish(first)?;
        publisher.publish(Arc::clone(&last))?;
        assert!(Arc::ptr_eq(
            &mailbox.take()?.ok_or("missing latest map")?,
            &last
        ));
        publisher.publish(last)?;
        publisher.finish(Err("terminal error".into()))?;
        assert!(publisher.publish(empty_snapshot()?).is_err());
        assert!(mailbox.take().is_err());
        drop(publisher);
        assert!(mailbox.take().is_err());
        Ok(())
    }

    #[test]
    fn congestion_drops_packets_without_hiding_broken_tun() {
        use std::io::{Error, ErrorKind};
        assert!(check_tun_write(Err(Error::from(ErrorKind::WouldBlock)), 100).is_ok());
        assert!(check_tun_write(Err(Error::from_raw_os_error(libc::ENOBUFS)), 100).is_ok());
        assert!(check_tun_write(Err(Error::from_raw_os_error(libc::EIO)), 100).is_ok());
        assert!(check_tun_write(Err(Error::from_raw_os_error(libc::EINVAL)), 100).is_ok());
        assert!(check_tun_write(Ok(100), 100).is_ok());
        assert!(check_tun_write(Ok(99), 100).is_err());
        assert!(check_tun_write(Err(Error::from(ErrorKind::BrokenPipe)), 100).is_err());
    }

    // An exit grant may name a node by its IPv4 address alone: its IPv6 traffic is the ACL's to
    // refuse, which `ermine status` counts as such.
    #[test]
    fn ingress_drops_carry_their_reason() -> Result<()> {
        use ermine_core::filter::{DstMatch, Rule, SrcMatch};
        let key = node([2; 32]);
        let hosts = [
            ("100.64.0.2".parse()?, key),
            ("fd7a:115c:a1e0::2".parse()?, key),
        ];
        let mut owner = Table::new(vec!["0.0.0.0/0".parse()?, "::/0".parse()?]);
        owner.extend(hosts);
        let plain = Table::from(hosts);
        let addresses = vec!["100.64.0.1/32".parse()?];
        let mut flows = Flows::default();
        let filter = BTreeFilter::from([(
            "base".into(),
            vec![Rule {
                src: SrcMatch {
                    pfxs: vec!["100.64.0.2/32".parse()?],
                    caps: Vec::new(),
                },
                protos: vec![1_i64.into(), 58_i64.into(), 6_i64.into(), 17_i64.into()],
                dst: vec![DstMatch {
                    ports: 0..=u16::MAX,
                    ips: vec!["0.0.0.0/0".parse()?, "2000::/3".parse()?],
                }],
            }],
        )]);
        let v4 = Packet {
            src: "100.64.0.2".parse()?,
            dst: "1.1.1.1".parse()?,
            proto: 1,
            src_port: 0,
            dst_port: 7,
            echo: None,
            tcp_initial_syn: false,
        };
        let v6 = Packet {
            src: "fd7a:115c:a1e0::2".parse()?,
            dst: "2606:4700:4700::1111".parse()?,
            proto: 58,
            ..v4
        };
        let now = Instant::now();
        let stranger = node([3; 32]);
        let mut check = |table, peer, packet: &Packet| {
            ingress_check(
                table,
                &addresses,
                &mut flows,
                &filter,
                (peer, false, false),
                packet,
                now,
            )
        };
        assert_eq!(check(&owner, &key, &v4), Ok(()));
        assert_eq!(check(&owner, &key, &v6), Err(Reject::Acl));
        assert_eq!(check(&owner, &stranger, &v4), Err(Reject::Source));
        assert_eq!(check(&plain, &key, &v4), Err(Reject::Destination));
        Ok(())
    }

    #[test]
    fn the_peer_api_port_passes_without_a_rule_but_not_from_a_jailed_peer() -> Result<()> {
        let key = node([2; 32]);
        let mut owner = Table::new(vec!["192.168.7.0/24".parse()?]);
        owner.set_prefixes(vec![
            ("100.64.0.2/32".parse()?, key),
            ("fd7a:115c:a1e0::2/128".parse()?, key),
        ]);
        let addresses = vec!["100.64.0.1/32".parse()?, "fd7a:115c:a1e0::1/128".parse()?];
        let filter = BTreeFilter::new();
        let v4 = Packet {
            src: "100.64.0.2".parse()?,
            dst: "100.64.0.1".parse()?,
            proto: 6,
            src_port: 50000,
            dst_port: 40000,
            echo: None,
            tcp_initial_syn: true,
        };
        let v6 = Packet {
            src: "fd7a:115c:a1e0::2".parse()?,
            dst: "fd7a:115c:a1e0::1".parse()?,
            dst_port: 40001,
            ..v4
        };
        let now = Instant::now();
        let check = |jailed, packet: &Packet| {
            let peer = (&key, false, jailed);
            let mut flows = Flows::default();
            ingress_check(&owner, &addresses, &mut flows, &filter, peer, packet, now).is_ok()
        };
        // Closed: no port is open.
        assert!(!check(false, &v4) && !check(false, &v6));
        ermine_dns::set_peer_ports(40000, 40001);
        assert!(check(false, &v4) && check(false, &v6));
        assert!(!check(true, &v4) && !check(true, &v6));
        let udp = Packet { proto: 17, ..v4 };
        let other = Packet {
            dst_port: 40001,
            ..v4
        };
        let wrong_family = Packet {
            dst_port: 40000,
            ..v6
        };
        // A host behind this node is not this node.
        let forwarded = Packet {
            dst: "192.168.7.5".parse()?,
            ..v4
        };
        for refused in [&udp, &other, &wrong_family, &forwarded] {
            assert!(!check(false, refused), "{refused:?}");
        }
        // Only on a port of the family that is open.
        ermine_dns::set_peer_ports(40000, 0);
        let zero = Packet { dst_port: 0, ..v6 };
        assert!(check(false, &v4) && !check(false, &v6) && !check(false, &zero));
        Ok(())
    }

    #[test]
    fn a_jailed_peer_may_only_answer() -> Result<()> {
        use ermine_core::filter::{DstMatch, Rule, SrcMatch};
        let key = node([2; 32]);
        let owner = Table::from([("100.64.0.2".parse()?, key)]);
        let addresses = vec!["100.64.0.1/32".parse()?];
        let any: IpNet = "0.0.0.0/0".parse()?;
        let rule = Rule {
            src: SrcMatch {
                pfxs: vec![any],
                caps: Vec::new(),
            },
            protos: vec![6.into(), 17.into()],
            dst: vec![DstMatch {
                ports: 0..=u16::MAX,
                ips: vec![any],
            }],
        };
        let filter = BTreeFilter::from([("base".to_owned(), vec![rule])]);
        let mut flows = Flows::default();
        let syn = Packet {
            src: "100.64.0.2".parse()?,
            dst: "100.64.0.1".parse()?,
            proto: 6,
            src_port: 40000,
            dst_port: 22,
            echo: None,
            tcp_initial_syn: true,
        };
        let established = Packet {
            tcp_initial_syn: false,
            ..syn
        };
        let udp = Packet {
            proto: 17,
            ..established
        };
        let now = Instant::now();
        let check = |flows: &mut Flows, jailed, packet: &Packet| {
            let peer = (&key, false, jailed);
            ingress_check(&owner, &addresses, flows, &filter, peer, packet, now).is_ok()
        };
        for packet in [&syn, &udp] {
            assert!(check(&mut flows, false, packet));
            assert!(!check(&mut flows, true, packet));
        }
        assert!(check(&mut flows, true, &established));
        flows.record(&udp.reverse(), now);
        assert!(check(&mut flows, true, &udp));
        Ok(())
    }

    #[test]
    fn ingress_policy_enforces_rules_replies_and_source_ownership() -> Result<()> {
        use ermine_core::filter::{DstMatch, Rule, SrcMatch};
        let local: IpAddr = "100.64.0.1".parse()?;
        let remote: IpAddr = "100.64.0.2".parse()?;
        let key = node([2; 32]);
        let owner = Table::from([("100.64.0.2".parse()?, key)]);
        let addresses = vec!["100.64.0.1/32".parse()?];
        let mut flows = Flows::default();
        let mut filter = BTreeFilter::new();
        let incoming = Packet {
            src: remote,
            dst: local,
            proto: 17,
            src_port: 5000,
            dst_port: 53,
            echo: None,
            tcp_initial_syn: false,
        };
        let now = Instant::now();
        assert!(!ingress_allowed(
            &owner, &addresses, &mut flows, &filter, &key, &incoming, now
        ));
        filter.insert(
            "base".into(),
            vec![Rule {
                src: SrcMatch {
                    pfxs: vec!["100.64.0.2/32".parse()?],
                    caps: Vec::new(),
                },
                protos: vec![17_i64.into()],
                dst: vec![DstMatch {
                    ports: 53..=53,
                    ips: vec!["100.64.0.1/32".parse()?],
                }],
            }],
        );
        assert!(ingress_allowed(
            &owner, &addresses, &mut flows, &filter, &key, &incoming, now
        ));
        assert!(!ingress_allowed(
            &owner,
            &addresses,
            &mut flows,
            &filter,
            &node([3; 32]),
            &incoming,
            now
        ));
        assert!(!ingress_allowed(
            &owner,
            &addresses,
            &mut flows,
            &filter,
            &key,
            &Packet {
                dst: "100.64.0.9".parse()?,
                ..incoming
            },
            now
        ));
        filter.clear();
        let outgoing = Packet {
            src: local,
            dst: remote,
            proto: 17,
            src_port: 53,
            dst_port: 5000,
            echo: None,
            tcp_initial_syn: false,
        };
        flows.record(&outgoing, now);
        assert!(ingress_allowed(
            &owner, &addresses, &mut flows, &filter, &key, &incoming, now
        ));
        assert!(!ingress_allowed(
            &owner,
            &addresses,
            &mut flows,
            &filter,
            &node([3; 32]),
            &incoming,
            now
        ));
        Ok(())
    }

    // A pass dumps the routes and rules of both families.
    #[test]
    fn a_renamed_peer_asks_for_a_route_pass_only_with_an_exit_node() -> Result<()> {
        use ermine_net::routing::take_asked;
        let mut map = (*empty_snapshot()?).clone();
        map.peers = vec![route_peer(0, [2; 32], Vec::new())].into();
        let mut engine = Engine::new(Arc::clone(&map.identity));
        engine.commit(&map, IFINDEX)?;
        assert!(take_asked());
        for (exit_node, asked) in [(None, false), (Some(ExitNode::parse("gw")), true)] {
            engine.exit_node = exit_node;
            map.peers[0].name.push('x');
            engine.commit(&map, IFINDEX)?;
            assert_eq!(take_asked(), asked);
        }
        Ok(())
    }

    // The policy may still name an address whose peer left the map.
    #[test]
    fn an_exit_node_cannot_use_an_unmapped_tailnet_address() -> Result<()> {
        use ermine_core::filter::{DstMatch, Rule, SrcMatch};
        let exit = node([3; 32]);
        for (gone, web, own, routes) in [
            ("100.64.0.9", "198.51.100.1", "100.64.0.1", ["0.0.0.0/0"; 2]),
            (
                "100.64.0.9",
                "198.51.100.1",
                "100.64.0.1",
                ["64.0.0.0/2"; 2],
            ),
            (
                "fd7a:115c:a1e0::9",
                "2001:db8::1",
                "fd7a:115c:a1e0::1",
                ["::/0", "8000::/1"],
            ),
        ] {
            let host = |ip: &str| ip.parse::<IpAddr>().map(IpNet::from);
            let mut owner = Table::new(Vec::new());
            let mut prefixes = Vec::new();
            for route in routes {
                prefixes.push((route.parse()?, exit));
            }
            // Both lookups: the short list and the index.
            for filler in 0..2_u8 {
                for i in 0..filler * 9 {
                    prefixes.push((format!("10.{i}.0.0/16").parse()?, node([4; 32])));
                }
                owner.set_prefixes(prefixes.clone());
                let filter = BTreeFilter::from([(
                    "base".into(),
                    vec![Rule {
                        src: SrcMatch {
                            pfxs: vec![host(gone)?],
                            caps: Vec::new(),
                        },
                        protos: vec![6_i64.into()],
                        dst: vec![DstMatch {
                            ports: 22..=22,
                            ips: vec![host(own)?],
                        }],
                    }],
                )]);
                let syn = Packet {
                    src: gone.parse()?,
                    dst: own.parse()?,
                    proto: 6,
                    src_port: 5000,
                    dst_port: 22,
                    echo: None,
                    tcp_initial_syn: true,
                };
                let addresses = [host(own)?];
                assert!(
                    !ingress_allowed(
                        &owner,
                        &addresses,
                        &mut Flows::default(),
                        &filter,
                        &exit,
                        &syn,
                        Instant::now()
                    ),
                    "{gone} by {routes:?}"
                );
                assert_eq!(owner.peer(&gone.parse()?), None);
                if routes[0] != "64.0.0.0/2" {
                    assert_eq!(owner.peer(&web.parse()?), Some(exit));
                }
            }
        }
        // A route inside the range still counts.
        let mut owner = Table::new(Vec::new());
        owner.set_prefixes(vec![("fd7a:115c:a1e0:b1a::/64".parse()?, exit)]);
        assert_eq!(owner.peer(&"fd7a:115c:a1e0:b1a::1".parse()?), Some(exit));
        Ok(())
    }

    #[test]
    fn inbound_tcp_syn_requires_acl_even_when_tuple_is_tracked() -> Result<()> {
        use ermine_core::filter::{DstMatch, Rule, SrcMatch};
        let local: IpAddr = "100.64.0.1".parse()?;
        let remote: IpAddr = "100.64.0.2".parse()?;
        let peer = node([2; 32]);
        let owner = Table::from([(remote, peer)]);
        let addresses = vec!["100.64.0.1/32".parse()?];
        let mut flows = Flows::default();
        let mut filter = BTreeFilter::new();
        let outgoing = Packet {
            src: local,
            dst: remote,
            proto: 6,
            src_port: 32000,
            dst_port: 443,
            echo: None,
            tcp_initial_syn: true,
        };
        let syn = Packet {
            src: remote,
            dst: local,
            src_port: 443,
            dst_port: 32000,
            ..outgoing
        };
        let syn_ack = Packet {
            tcp_initial_syn: false,
            ..syn
        };
        let now = Instant::now();
        assert!(ingress_allowed(
            &owner, &addresses, &mut flows, &filter, &peer, &syn_ack, now
        ));
        assert!(!ingress_allowed(
            &owner,
            &addresses,
            &mut flows,
            &filter,
            &node([3; 32]),
            &syn_ack,
            now
        ));
        flows.record(&outgoing, now);
        assert!(!ingress_allowed(
            &owner, &addresses, &mut flows, &filter, &peer, &syn, now
        ));
        assert!(ingress_allowed(
            &owner, &addresses, &mut flows, &filter, &peer, &syn_ack, now
        ));
        filter.insert(
            "allow".into(),
            vec![Rule {
                src: SrcMatch {
                    pfxs: vec!["100.64.0.2/32".parse()?],
                    caps: Vec::new(),
                },
                protos: vec![6_i64.into()],
                dst: vec![DstMatch {
                    ports: 32000..=32000,
                    ips: vec!["100.64.0.1/32".parse()?],
                }],
            }],
        );
        assert!(ingress_allowed(
            &owner, &addresses, &mut flows, &filter, &peer, &syn, now
        ));
        Ok(())
    }

    #[test]
    fn icmp_acl_uses_addresses_while_reply_tracking_uses_identifier() -> Result<()> {
        use ermine_core::filter::{DstMatch, Rule, SrcMatch};
        for (local, remote, proto) in [("100.64.0.1", "100.64.0.2", 1), ("fd7a::1", "fd7a::2", 58)]
        {
            let local: IpAddr = local.parse()?;
            let remote: IpAddr = remote.parse()?;
            let peer = node([2; 32]);
            let owner = Table::from([(remote, peer)]);
            let local_net: IpNet =
                format!("{local}/{}", if proto == 1 { 32 } else { 128 }).parse()?;
            let remote_net: IpNet =
                format!("{remote}/{}", if proto == 1 { 32 } else { 128 }).parse()?;
            let addresses = vec![local_net];
            let mut filter = BTreeFilter::new();
            filter.insert(
                "tcp-only".into(),
                vec![Rule {
                    src: SrcMatch {
                        pfxs: vec![remote_net],
                        caps: Vec::new(),
                    },
                    protos: vec![6_i64.into()],
                    dst: vec![DstMatch {
                        ports: 443..=443,
                        ips: vec![local_net],
                    }],
                }],
            );
            let request = Packet {
                src: remote,
                dst: local,
                proto,
                src_port: 12345,
                dst_port: 12345,
                echo: Some(true),
                tcp_initial_syn: false,
            };
            let mut flows = Flows::default();
            let now = Instant::now();
            assert!(ingress_allowed(
                &owner, &addresses, &mut flows, &filter, &peer, &request, now
            ));
            assert!(!ingress_allowed(
                &owner,
                &addresses,
                &mut flows,
                &filter,
                &node([3; 32]),
                &request,
                now
            ));
            assert!(!ingress_allowed(
                &owner,
                &[],
                &mut flows,
                &filter,
                &peer,
                &request,
                now
            ));
            filter.clear();
            let outgoing = Packet {
                src: local,
                dst: remote,
                ..request
            };
            flows.record(&outgoing, now);
            let reply = Packet {
                echo: Some(false),
                ..request
            };
            assert!(ingress_allowed(
                &owner, &addresses, &mut flows, &filter, &peer, &reply, now
            ));
            let different_id = Packet {
                src_port: 12346,
                dst_port: 12346,
                ..reply
            };
            assert!(!ingress_allowed(
                &owner,
                &addresses,
                &mut flows,
                &filter,
                &peer,
                &different_id,
                now
            ));
        }
        Ok(())
    }

    fn admits(
        e: &mut Engine,
        filter: &BTreeFilter,
        peer: &NodePublicKey,
        packet: &Packet,
        now: Instant,
    ) -> bool {
        ingress_allowed(
            &e.ownership,
            &e.addresses,
            &mut e.flows,
            filter,
            peer,
            packet,
            now,
        )
    }
    #[test]
    #[allow(clippy::too_many_lines)] // One map, every forwarding decision.
    fn subnet_and_exit_routes_drive_egress_and_ingress() -> Result<()> {
        use ermine_core::filter::{DstMatch, Rule, SrcMatch};
        let (a, b) = (node([2; 32]), node([3; 32]));
        let peer = |key, host: &str, ips: &[&str]| -> Result<ermine_control::Peer> {
            Ok(ermine_control::Peer {
                public_key: key,
                allowed_ips: ips
                    .iter()
                    .map(|s| s.parse())
                    .collect::<std::result::Result<_, _>>()?,
                name: format!("{host}.example.ts.net."),
                host: host.to_uppercase(),
                ..Default::default()
            })
        };
        let mut snapshot = (*empty_snapshot()?).clone();
        snapshot.self_node.dns_name = "me.example.ts.net.".into();
        snapshot.peers = vec![
            peer(
                a,
                "a",
                &["100.64.0.2/32", "10.1.0.0/24", "0.0.0.0/0", "::/0"],
            )?,
            peer(b, "b", &["100.64.0.3/32", "0.0.0.0/0"])?,
        ]
        .into();
        let engine_with = |forwarding: Forwarding| -> Result<(Engine, Ops)> {
            let mut engine = Engine::new(Arc::clone(&snapshot.identity));
            engine.configure(&forwarding);
            let ops = engine.commit(&snapshot, IFINDEX)?;
            Ok((engine, ops))
        };
        let ip = |s: &str| -> Result<IpAddr> { Ok(s.parse()?) };
        let (engine, ops) = engine_with(Forwarding::default())?;
        assert!(ops.contains(&Op::RouteReplace {
            prefix: "10.1.0.0/24".parse()?,
            ifindex: IFINDEX,
        }));
        assert!(
            !ops.iter().any(
                |op| matches!(op, Op::RouteReplace { prefix, .. } if prefix.prefix_len() == 0)
            )
        );
        assert_eq!(engine.destination(0, &ip("10.1.0.9")?), Some(a));
        assert_eq!(engine.destination(0, &ip("8.8.8.8")?), None);
        assert!(!engine.egress_source(&ip("10.1.0.9")?));
        let exit = Forwarding {
            local: Vec::new(),
            exit_node: Some(ExitNode::parse("100.64.0.3")),
        };
        let (mut engine, _) = engine_with(exit)?;
        assert_eq!(engine.destination(0, &ip("8.8.8.8")?), Some(b));
        assert_eq!(engine.destination(0, &ip("2001:db8::1")?), None);
        assert_eq!(engine.destination(0, &ip("10.1.0.9")?), Some(a));
        assert_eq!(engine.destination(0, &ip("100.64.0.2")?), Some(a));
        assert!(engine.exit_status.contains("routing IPv4 through"));
        let now = Instant::now();
        let outgoing = Packet {
            src: ip("100.64.0.1")?,
            dst: ip("8.8.8.8")?,
            proto: 17,
            src_port: 4000,
            dst_port: 53,
            echo: None,
            tcp_initial_syn: false,
        };
        assert!(engine.egress_source(&outgoing.src));
        engine.flows.record(&outgoing, now);
        let reply = Packet {
            src: outgoing.dst,
            dst: outgoing.src,
            src_port: 53,
            dst_port: 4000,
            ..outgoing
        };
        let e = &mut engine;
        let filter = Arc::clone(&e.filter);
        assert!(admits(e, &filter, &b, &reply, now));
        assert!(!admits(e, &filter, &a, &reply, now));
        let (engine, _) = engine_with(Forwarding {
            local: Vec::new(),
            exit_node: Some(ExitNode::Ip(ip("100.64.0.9")?)),
        })?;
        assert_eq!(engine.destination(0, &ip("8.8.8.8")?), None);
        assert!(engine.exit_status.contains("not in the network map"));
        for name in ["b.example.ts.net", "B.example.ts.net.", "b", "B"] {
            let (engine, _) = engine_with(Forwarding {
                local: Vec::new(),
                exit_node: Some(ExitNode::parse(name)),
            })?;
            assert_eq!(engine.destination(0, &ip("8.8.8.8")?), Some(b), "{name}");
        }
        let mut engine = Engine::new(Arc::clone(&snapshot.identity));
        engine.configure(&Forwarding {
            local: Vec::new(),
            exit_node: Some(ExitNode::parse("gw")),
        });
        engine.commit(&snapshot, IFINDEX)?;
        assert_eq!(engine.destination(0, &ip("8.8.8.8")?), None);
        let mut renamed = snapshot.clone();
        renamed.peers[0].host = "GW".into();
        engine.commit(&renamed, IFINDEX)?;
        assert_eq!(engine.destination(0, &ip("8.8.8.8")?), None);
        renamed.peers[0].name = "gw.example.ts.net.".into();
        engine.commit(&renamed, IFINDEX)?;
        assert_eq!(engine.destination(0, &ip("8.8.8.8")?), Some(a));
        assert!(
            engine
                .exit_status
                .contains("exit node gw: routing IPv4 and IPv6")
        );
        engine.exit6 = exit6::tests::closed();
        engine.commit(&renamed, IFINDEX)?;
        assert!(engine.exit6.closed());
        renamed.peers[1].name = "gw.example.ts.net.".into();
        engine.commit(&renamed, IFINDEX)?;
        assert!(!engine.exit6.closed());
        assert_eq!(engine.destination(0, &ip("8.8.8.8")?), None);
        assert!(engine.exit_status.contains("several devices"));
        // Another tailnet's device of the same name does not take the place of this one's.
        renamed.peers[0].name = "gw.other.ts.net.".into();
        renamed.peers[1].name = "gw.example.ts.net.".into();
        engine.commit(&renamed, IFINDEX)?;
        assert_eq!(engine.destination(0, &ip("8.8.8.8")?), Some(b));
        renamed.peers[0].name = "a.example.ts.net.".into();
        renamed.peers[0].host.clear();
        engine.commit(&renamed, IFINDEX)?;
        assert_eq!(engine.destination(0, &ip("8.8.8.8")?), Some(b));
        let (mut engine, _) = engine_with(Forwarding {
            local: vec!["192.168.7.0/24".parse()?, "::/0".parse()?],
            exit_node: None,
        })?;
        let forwarded = Packet {
            src: ip("100.64.0.2")?,
            dst: ip("192.168.7.5")?,
            ..outgoing
        };
        let mut filter = BTreeFilter::new();
        let e = &mut engine;
        assert!(!admits(e, &filter, &a, &forwarded, now));
        filter.insert(
            "base".into(),
            vec![Rule {
                src: SrcMatch {
                    pfxs: vec!["100.64.0.2/32".parse()?],
                    caps: Vec::new(),
                },
                protos: vec![17_i64.into()],
                dst: vec![DstMatch {
                    ports: 53..=53,
                    ips: vec!["192.168.7.0/24".parse()?],
                }],
            }],
        );
        assert!(admits(e, &filter, &a, &forwarded, now));
        let later = Packet {
            proto: LATER_FRAGMENT,
            src_port: 0,
            dst_port: 0,
            ..forwarded
        };
        assert!(admits(e, &filter, &a, &later, now));
        let stranger = Packet {
            src: ip("100.64.0.200")?,
            ..later
        };
        assert!(!admits(e, &filter, &a, &stranger, now));
        let outside = Packet {
            dst: ip("192.168.8.5")?,
            ..forwarded
        };
        assert!(!admits(e, &filter, &a, &outside, now));
        assert!(e.egress_source(&ip("192.168.7.5")?));
        assert!(!e.egress_source(&ip("192.168.8.5")?));
        Ok(())
    }

    #[cfg(feature = "keenetic")]
    #[test]
    fn exit_translations_follow_a_new_node_address() -> Result<()> {
        let net = |s: &str| -> Result<IpNet> { Ok(s.parse()?) };
        let mut engine = Engine::new(test_identity());
        let mut ops = Ops::new();
        let v6 = net("fd7a:115c:a1e0::1/128")?;
        engine.address_ops(&[net("100.64.0.1/32")?, v6], IFINDEX, &mut ops);
        let plane = running(engine);
        let inside = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let null = std::fs::File::open("/dev/null")?;
        assert!(plane.attach_exit(7, (1024, 5055), inside, null.into()));
        let before = plane.exit_maps.load(Ordering::Relaxed);
        let mut state = plane.lock().map_err(|_| "lock")?;
        let engine = state.retained_mut().ok_or("engine")?;
        let applied = ops.len();
        engine.address_ops(&[v6, net("100.64.0.1/32")?], IFINDEX, &mut ops);
        assert_eq!(ops.len(), applied);
        plane.sync_exit_maps(&mut state);
        assert_eq!(plane.exit_maps.load(Ordering::Relaxed), before);
        let engine = state.retained_mut().ok_or("engine")?;
        engine.address_ops(&[net("100.64.0.2/32")?, v6], IFINDEX, &mut ops);
        let moved = Some(ExitMap::new(inside, std::net::Ipv4Addr::new(100, 64, 0, 2)));
        assert_eq!(engine.exits[0].map, moved);
        plane.sync_exit_maps(&mut state);
        assert_ne!(plane.exit_maps.load(Ordering::Relaxed), before);
        assert_eq!(plane.exit_tuns.lock().map_err(|_| "lock")?[0].2, moved);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One fixture, every way a reply can come in.
    fn exit_replies_need_a_flow_through_that_exit() -> Result<()> {
        let ip = |s: &str| -> Result<IpAddr> { Ok(s.parse()?) };
        let mut e = Engine::new(test_identity());
        let (a, b, c) = (node([2; 32]), node([3; 32]), node([4; 32]));
        let now = Instant::now();
        #[cfg(feature = "keenetic")]
        {
            let mut engine = Engine::new(test_identity());
            engine.exit_offers.push((7, (a, true, false)));
            engine.addresses.push("fd7a:115c:a1e0::1/128".parse()?);
            engine.addresses.push("100.64.0.1/32".parse()?);
            let plane = running(engine);
            let null = || std::fs::File::open("/dev/null");
            let inside = |n| std::net::Ipv4Addr::new(192, 0, 2, n);
            assert!(plane.attach_exit(7, (1024, 5055), inside(1), null()?.into()));
            assert!(plane.attach_exit(8, (5056, 9087), inside(2), null()?.into()));
            let mut state = plane.lock().map_err(|_| "lock")?;
            let engine = state.retained_mut().ok_or("engine")?;
            assert_eq!(engine.exits[0].key, Some(a));
            assert_eq!(engine.exits[0].ports, (1024, 5055));
            assert_eq!(engine.exits[1].key, None);
            let node = std::net::Ipv4Addr::new(100, 64, 0, 1);
            let maps = [inside(1), inside(2)].map(|inside| Some(ExitMap::new(inside, node)));
            assert_eq!([engine.exits[0].map, engine.exits[1].map], maps);
            let tuns = plane.exit_tuns.lock().map_err(|_| "lock")?;
            assert_eq!([tuns[0].2, tuns[1].2], maps);
            drop((tuns, state));
            ermine_io::tun::exit_nat::set_ipv6(7, Some(false));
            assert!(plane.attach_exit(7, (9088, 13119), inside(3), null()?.into()));
            let mut state = plane.lock().map_err(|_| "lock")?;
            let engine = state.retained_mut().ok_or("engine")?;
            assert_eq!(engine.exits[0].key, None);
            assert_eq!(engine.exits[2].key, Some(a));
            assert_eq!(ermine_io::tun::exit_nat::ipv6(7), None);
            let plane = running(Engine::new(test_identity()));
            assert!(plane.attach_exit(7, (1024, 5055), inside(1), null()?.into()));
            let mut state = plane.lock().map_err(|_| "lock")?;
            assert_eq!(state.retained_mut().ok_or("engine")?.exits[0].map, None);
        }
        e.configure(&Forwarding {
            local: vec!["192.168.7.0/24".parse()?, "fd00:7::/64".parse()?],
            ..Forwarding::default()
        });
        e.addresses.push("100.64.0.1/32".parse()?);
        e.ownership.insert(ip("100.64.0.3")?, a);
        e.ownership.insert(ip("100.64.0.9")?, c);
        let slot = |id: u8, key| {
            let inside = std::net::Ipv4Addr::new(192, 0, 2, id);
            let map = ExitMap::new(inside, std::net::Ipv4Addr::new(100, 64, 0, 1));
            let mut slot = ExitSlot::new(i64::from(id), (0, u16::MAX), inside, Some(map));
            slot.set(Some(key), true, false);
            slot
        };
        assert_eq!(e.destination(1, &ip("8.8.8.8")?), None);
        e.exits.push(slot(1, a));
        e.exits.push(slot(2, b));
        let out = Packet {
            src: ip("100.64.0.1")?,
            dst: ip("8.8.8.8")?,
            src_port: 1000,
            dst_port: 53,
            proto: 17,
            echo: None,
            tcp_initial_syn: false,
        };
        let reply = out.reverse();
        assert_eq!(e.destination(1, &ip("8.8.8.8")?), Some(a));
        assert_eq!(e.destination(2, &ip("8.8.8.8")?), Some(b));
        assert_eq!(e.destination(0, &ip("8.8.8.8")?), None);
        assert_eq!(e.destination(3, &ip("8.8.8.8")?), None);
        assert_eq!(e.destination(1, &ip("2001:db8::1")?), None);
        assert_eq!(e.exit_reply(&a, &reply, now), None);
        e.exits[0].record(&out, now, (&e.addresses, &e.ownership));
        assert_eq!(e.exit_reply(&a, &reply, now), Some(1));
        let data = Packet { proto: 6, ..reply };
        let syn = Packet {
            tcp_initial_syn: true,
            ..data
        };
        let own = Packet {
            src: ip("100.64.0.3")?,
            ..data
        };
        for (key, packet, want) in [
            (&a, &data, Some(1)),
            (&b, &data, Some(2)),
            (&c, &data, None),
            (&a, &syn, None),
            (&a, &own, None),
        ] {
            assert_eq!(e.exit_reply(key, packet, now), want);
        }
        e.exits[0].v6 = true;
        e.addresses.push("fd7a:115c:a1e0::1/128".parse()?);
        let to_us = Packet {
            src: ip("2001:db8::1")?,
            dst: ip("fd7a:115c:a1e0::1")?,
            ..data
        };
        let to_lan = Packet {
            dst: ip("fd00:7::5")?,
            ..to_us
        };
        assert_eq!(e.exit_reply(&a, &to_us, now), Some(1));
        assert_eq!(e.exit_reply(&a, &to_lan, now), None);
        e.exits[0].record(&to_lan.reverse(), now, (&e.addresses, &e.ownership));
        assert_eq!(e.exit_reply(&a, &to_lan, now), Some(1));
        let udp = Packet {
            proto: 17,
            ..to_lan
        };
        e.exits[0].record(&udp.reverse(), now, (&e.addresses, &e.ownership));
        assert_eq!(e.exit_reply(&a, &udp, now), Some(1));
        let later = now + std::time::Duration::from_secs(600);
        assert_eq!(e.exit_reply(&a, &to_lan, later), Some(1));
        assert_eq!(e.exit_reply(&a, &udp, later), None);
        e.exits[0].record(&to_us.reverse(), now, (&e.addresses, &e.ownership));
        assert!(e.exits[0].knows(to_us, now));
        assert!(!e.exits[0].knows(to_us, later));
        assert!(e.exits[0].knows(to_lan, later));
        assert!(!e.exits[0].main_open(&own, now));
        e.exits[0].main_tcp.record(&own.reverse(), now);
        assert!(e.exits[0].main_open(&own, later));
        e.exits[0].record(&own.reverse(), now, (&e.addresses, &e.ownership));
        assert_eq!(e.exit_reply(&a, &own, later), Some(1));
        e.exits[0].record(&out, now, (&e.addresses, &e.ownership));
        e.addresses.pop();
        e.exits[0].v6 = false;
        let from_c = Packet {
            src: ip("100.64.0.9")?,
            ..data
        };
        for (key, packet, want) in [(&a, &own, Err(Reject::Acl)), (&c, &from_c, Ok(()))] {
            let exit = e.exit_index(key).is_some();
            let Engine {
                ownership,
                addresses,
                flows,
                filter,
                ..
            } = &mut e;
            let peer = (key, exit, false);
            let got = ingress_check(ownership, addresses, flows, filter, peer, packet, now);
            assert_eq!(got, want);
        }
        assert_eq!(e.exit_reply(&b, &reply, now), None);
        assert_eq!(e.exit_reply(&c, &reply, now), None);
        let later = Packet {
            proto: LATER_FRAGMENT,
            src_port: 0,
            dst_port: 0,
            ..reply
        };
        assert_eq!(e.exit_reply(&a, &later, now), None);
        assert!(e.exit_source_in_band(1, &out));
        assert!(e.exit_source_in_band(0, &out));
        let sent_later = Packet {
            proto: LATER_FRAGMENT,
            src_port: 0,
            dst_port: 0,
            ..out
        };
        assert!(e.exit_source_in_band(1, &sent_later));
        let quoting = |from: [u8; 4], port: u8| {
            let mut bytes = vec![0_u8; 56];
            bytes[0] = 0x45;
            bytes[3] = 56;
            bytes[9] = 1;
            bytes[12..16].copy_from_slice(&from);
            bytes[16..20].copy_from_slice(&[100, 64, 0, 1]);
            bytes[20] = 3;
            bytes[21] = 4;
            bytes[28] = 0x45;
            bytes[37] = 17;
            bytes[40..44].copy_from_slice(&[100, 64, 0, 1]);
            bytes[44..48].copy_from_slice(&[8, 8, 8, 8]);
            bytes[48..50].copy_from_slice(&1000_u16.to_be_bytes());
            bytes[51] = port;
            bytes
        };
        let error = quoting([198, 51, 100, 1], 53);
        let outer = Packet::parse(&error).ok_or("error fixture")?;
        let outer_error = outer;
        assert!(outer.may_be_error());
        assert_eq!(e.exit_error(&a, &outer, &error, now), Some(1));
        assert_eq!(e.exit_error(&b, &outer, &error, now), None);
        assert_eq!(e.exit_error(&c, &outer, &error, now), None);
        let other = quoting([198, 51, 100, 1], 54);
        assert_eq!(e.exit_error(&a, &outer, &other, now), None);
        e.flows.record(&out, now);
        let owned = quoting([100, 64, 0, 3], 53);
        let outer = Packet::parse(&owned).ok_or("owned fixture")?;
        let allowed = |e: &mut Engine, key: &NodePublicKey, bytes: &[u8]| {
            error_allowed(
                &e.ownership,
                &e.addresses,
                &mut e.flows,
                key,
                &outer,
                bytes,
                now,
            )
        };
        assert!(!allowed(&mut e, &a, &owned));
        e.ownership.insert(ip("8.8.8.8")?, a);
        assert!(allowed(&mut e, &a, &owned));
        assert!(!allowed(&mut e, &c, &owned));
        assert!(!allowed(&mut e, &a, &quoting([100, 64, 0, 3], 54)));
        let elsewhere = Packet {
            dst: ip("100.64.0.77")?,
            ..reply
        };
        e.exits[0].record(&elsewhere.reverse(), now, (&e.addresses, &e.ownership));
        assert_eq!(e.exit_reply(&a, &elsewhere, now), None);
        for (src, want) in [("100.64.0.9", None), ("100.64.0.3", Some(1))] {
            let sent = Packet {
                dst: ip(src)?,
                ..out
            };
            e.exits[0].record(&sent, now, (&e.addresses, &e.ownership));
            assert_eq!(e.exit_reply(&a, &sent.reverse(), now), want);
        }
        e.exits[0].set(Some(a), false, true);
        assert_eq!(e.exit_reply(&a, &reply, now), None);
        e.exits[0].set(Some(a), true, true);
        assert_eq!(e.exit_reply(&a, &reply, now), Some(1));
        e.exits[0].set(Some(c), true, true);
        e.exits[0].set(Some(a), true, true);
        assert_eq!(e.exit_reply(&a, &reply, now), None);
        e.exits[0].record(&out, now, (&e.addresses, &e.ownership));
        e.exits[0].ports = (1024, 5055);
        assert_eq!(e.exit_reply(&a, &reply, now), Some(1));
        assert_eq!(e.exit_error(&a, &outer_error, &error, now), Some(1));
        assert!(e.exit_source_in_band(1, &out));
        let lan = Packet {
            src: ip("192.168.7.5")?,
            ..out
        };
        assert!(e.ownership.forwards(&lan.src));
        e.exits[0].record(&lan, now, (&e.addresses, &e.ownership));
        assert_eq!(e.exit_reply(&a, &lan.reverse(), now), None);
        let map = e.exits[0].map.take();
        assert_eq!(e.exit_reply(&a, &reply, now), None);
        assert_eq!(e.exit_error(&a, &outer_error, &error, now), None);
        e.exits[0].map = map;
        // Exits share the node's IPv6 address: the band still decides, and a forwarded destination
        // passes.
        e.addresses.push("fd7a:115c:a1e0::1/128".parse()?);
        e.exits[0].set(Some(a), true, true);
        e.exits[0].ports = (0, u16::MAX);
        let out6 = Packet {
            src: ip("fd7a:115c:a1e0::1")?,
            dst: ip("2001:db8::1")?,
            ..out
        };
        let lan6 = Packet {
            src: ip("fd00:7::5")?,
            ..out6
        };
        e.exits[0].record(&out6, now, (&e.addresses, &e.ownership));
        e.exits[0].record(&lan6, now, (&e.addresses, &e.ownership));
        for (ports, want) in [((0, u16::MAX), Some(1)), ((1024, 5055), None)] {
            e.exits[0].ports = ports;
            assert_eq!(e.exit_reply(&a, &out6.reverse(), now), want);
            assert_eq!(e.exit_reply(&a, &lan6.reverse(), now), want);
            assert_eq!(e.exit_source_in_band(1, &out6), want.is_some());
        }
        e.exits[0].ports = (1000, 1000);
        assert_eq!(e.exit_reply(&a, &out6.reverse(), now), Some(1));
        let same = Packet {
            dst: ip("9.9.9.9")?,
            ..out
        };
        e.exits[0].record(&same, now, (&e.addresses, &e.ownership));
        e.exits[1].record(&same, now, (&e.addresses, &e.ownership));
        assert_eq!(e.exit_reply(&a, &same.reverse(), now), Some(1));
        assert_eq!(e.exit_reply(&b, &same.reverse(), now), Some(2));
        let mut wire = vec![0_u8; 28];
        wire[0] = 0x45;
        wire[3] = 28;
        wire[9] = 17;
        wire[12..16].copy_from_slice(&[9, 9, 9, 9]);
        wire[16..20].copy_from_slice(&[100, 64, 0, 1]);
        for (device, dst) in [
            (1, [192, 0, 2, 1]),
            (2, [192, 0, 2, 2]),
            (0, [100, 64, 0, 1]),
        ] {
            let mut bytes = wire.clone();
            e.exit_inbound(device, &mut bytes);
            assert_eq!(bytes[16..20], dst, "device {device}");
        }
        e.exit_inbound(3, &mut wire);
        assert_eq!(wire[16..20], [100, 64, 0, 1]);
        Ok(())
    }

    fn reply_fragment(src: IpAddr, dst: IpAddr, id: u8, offset: u16, more: bool) -> Vec<u8> {
        let mut p = match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let field = (offset / 8) | if more { 0x2000 } else { 0 };
                let mut p = vec![0x45, 0, 0, 108, 9, id];
                p.extend_from_slice(&field.to_be_bytes());
                p.extend_from_slice(&[64, 17, 0, 0]);
                p.extend_from_slice(&src.octets());
                p.extend_from_slice(&dst.octets());
                p
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut p = vec![0x60, 0, 0, 0, 0, 96, 44, 64];
                p.extend_from_slice(&src.octets());
                p.extend_from_slice(&dst.octets());
                p.extend_from_slice(&[17, 0]);
                p.extend_from_slice(&(offset | u16::from(more)).to_be_bytes());
                p.extend_from_slice(&[9, 9, 9, id]);
                p
            }
            _ => Vec::new(),
        };
        p.extend_from_slice(&[0, 53, 3, 232, 4, 0, 0, 0]);
        p.resize(p.len() + 80, 7);
        p
    }

    #[test]
    fn exit_fragments_follow_their_first() -> Result<()> {
        let now = Instant::now();
        let (a, b, c) = (node([2; 32]), node([3; 32]), node([4; 32]));
        for (us, far, owned) in [
            ("100.64.0.1", "8.8.8.8", "100.64.0.9"),
            ("fd7a:115c:a1e0::1", "2001:db8::1", "fd7a:115c:a1e0::9"),
        ] {
            let (us, far, owned): (IpAddr, IpAddr, IpAddr) =
                (us.parse()?, far.parse()?, owned.parse()?);
            let mut e = Engine::new(test_identity());
            e.addresses.push(IpNet::from(us));
            e.ownership.insert(owned, c);
            for (id, key) in [(1, a), (2, b)] {
                let inside = std::net::Ipv4Addr::new(192, 0, 2, id);
                let map = exit_map(&e.addresses, inside);
                let mut slot = ExitSlot::new(i64::from(id), (0, u16::MAX), inside, map);
                slot.set(Some(key), true, true);
                e.exits.push(slot);
            }
            let out = Packet {
                src: us,
                dst: far,
                src_port: 1000,
                dst_port: 53,
                proto: 17,
                echo: None,
                tcp_initial_syn: false,
            };
            let take = |e: &mut Engine, key: &NodePublicKey, src, id, offset, more| {
                let mut bytes = reply_fragment(src, us, id, offset, more);
                let packet = Packet::parse(&bytes).expect("fragment");
                assert!(Packet::is_fragment(&bytes));
                let device = e
                    .exit_index(key)
                    .and_then(|i| e.exit_fragment_at(i, key, &packet, &mut bytes, now));
                (device, bytes)
            };
            assert_eq!(take(&mut e, &a, far, 1, 0, true).0, None);
            e.exits[0].record(&out, now, (&e.addresses, &e.ownership));
            assert_eq!(take(&mut e, &a, far, 1, 88, false).0, None);
            let (device, first) = take(&mut e, &a, far, 1, 0, true);
            assert_eq!(device, Some(1));
            let (device, later) = take(&mut e, &a, far, 1, 88, false);
            assert_eq!(device, Some(1));
            assert_eq!(take(&mut e, &a, far, 2, 88, false).0, None);
            assert_eq!(take(&mut e, &b, far, 1, 88, false).0, None);
            assert_eq!(take(&mut e, &b, far, 1, 0, true).0, None);
            assert_eq!(take(&mut e, &c, far, 1, 88, false).0, None);
            e.exits[1].record(&out, now, (&e.addresses, &e.ownership));
            let (device, other) = take(&mut e, &b, far, 1, 0, true);
            assert_eq!(device, Some(2));
            if us.is_ipv6() {
                assert_eq!(first[44..48], later[44..48]);
                assert_ne!(first[44..48], other[44..48]);
            } else {
                // Each device has its own address.
                for (device, mut bytes) in [(1, first), (1, later), (2, other)] {
                    e.exit_inbound(device, &mut bytes);
                    assert_eq!(bytes[16..20], [192, 0, 2, device]);
                }
            }
            // A source that became another peer's, and a family no longer offered.
            e.ownership.insert(far, c);
            assert_eq!(take(&mut e, &a, far, 1, 88, false).0, None);
            e.ownership.remove(&far);
            assert_eq!(take(&mut e, &a, far, 1, 88, false).0, Some(1));
            e.exits[0].set(Some(a), false, false);
            assert_eq!(take(&mut e, &a, far, 1, 88, false).0, None);
            e.exits[0].set(Some(c), true, true);
            e.exits[0].set(Some(a), true, true);
            assert_eq!(take(&mut e, &a, far, 1, 88, false).0, None);
        }
        Ok(())
    }

    #[test]
    fn routes_and_receiver_indices_select_expected_peer() -> Result<()> {
        let mut engine = Engine::new(test_identity());
        let key = node([2; 32]);
        engine.ownership.insert("100.64.0.2".parse()?, key);
        engine
            .receiver_indices
            .insert(PeerIndex::new(17).ok_or("invalid peer index")?, key);
        let tunnel = Tunn::new(
            &engine.private,
            &engine.public,
            &PublicKey::from(*key.export().as_bytes()),
            None,
            None,
            17,
        );
        engine.peers.insert(
            key,
            Peer::new(PeerIndex::new(17).ok_or("invalid peer index")?, tunnel),
        );
        assert_eq!(engine.destination(0, &"100.64.0.2".parse()?), Some(key));
        assert_eq!(engine.destination(0, &"100.64.0.3".parse()?), None);
        let mut response = [0_u8; 92];
        response[0] = 2;
        response[8..12].copy_from_slice(&(17_u32 << 8).to_le_bytes());
        let parsed = ermine_wg::parse_incoming(&response).map_err(|error| format!("{error:?}"))?;
        assert_eq!(
            engine
                .peer_for_datagram(&response, &parsed)
                .map(|(key, _)| key),
            Some(key)
        );
        response[8..12].copy_from_slice(&(18_u32 << 8).to_le_bytes());
        let parsed = ermine_wg::parse_incoming(&response).map_err(|error| format!("{error:?}"))?;
        assert!(engine.peer_for_datagram(&response, &parsed).is_none());
        Ok(())
    }

    #[test]
    fn receiver_indices_follow_peer_replacement_and_removal() -> Result<()> {
        let key = node([2; 32]);
        let mut snapshot = Snapshot {
            peers: vec![ermine_control::Peer {
                public_key: key,
                ..Default::default()
            }]
            .into(),
            ..(*empty_snapshot()?).clone()
        };
        let mut engine = Engine::new(Arc::clone(&snapshot.identity));
        engine.addresses.clone_from(&snapshot.addresses);
        engine.commit(&snapshot, IFINDEX)?;
        let first = engine.peers[&key].index;
        assert_eq!(engine.receiver_indices.get(&first), Some(&key));
        snapshot.peers[0].keepalive_secs = 25;
        engine.commit(&snapshot, IFINDEX)?;
        let second = engine.peers[&key].index;
        assert_ne!(first, second);
        assert_eq!(engine.receiver_indices.get(&first), None);
        assert_eq!(engine.receiver_indices.get(&second), Some(&key));
        let d1 = ermine_crypto::keys::DiscoKeyPair::random().public();
        let d2 = ermine_crypto::keys::DiscoKeyPair::random().public();
        snapshot.peers[0].disco_key = Some(d1);
        engine.commit(&snapshot, IFINDEX)?;
        assert_eq!(engine.peers[&key].index, second);
        snapshot.peers[0].disco_key = Some(d2);
        engine.commit(&snapshot, IFINDEX)?;
        let third = engine.peers[&key].index;
        assert_ne!(third, second);
        assert_eq!(engine.receiver_indices.get(&second), None);
        assert_eq!(engine.receiver_indices.get(&third), Some(&key));
        engine.commit(&snapshot, IFINDEX)?;
        assert_eq!(engine.peers[&key].index, third);
        snapshot.peers.clear();
        engine.commit(&snapshot, IFINDEX)?;
        assert!(engine.receiver_indices.is_empty());
        assert!(engine.peers.is_empty());
        Ok(())
    }

    #[test]
    fn a_map_with_the_advertised_disco_key_keeps_the_session() -> Result<()> {
        use ermine_crypto::keys::{DiscoKeyPair, ExportableKey as _};
        let secret = ermine_crypto::x25519::StaticSecret::from([2; 32]);
        let key = node(*ermine_crypto::x25519::PublicKey::from(&secret).as_bytes());
        let (ours, theirs): (IpAddr, IpAddr) = ("100.64.0.1".parse()?, "100.64.0.2".parse()?);
        let [d1, d2, d3] = [(); 3].map(|()| DiscoKeyPair::random().public());
        let mut snapshot = Snapshot {
            addresses: vec![ours.into()],
            peers: vec![ermine_control::Peer {
                public_key: key,
                disco_key: Some(d1),
                allowed_ips: vec![theirs.into()],
                ..Default::default()
            }]
            .into(),
            ..(*empty_snapshot()?).clone()
        };
        let mut engine = Engine::new(Arc::clone(&snapshot.identity));
        engine.addresses.clone_from(&snapshot.addresses);
        engine.commit(&snapshot, IFINDEX)?;
        classical_session(&mut engine, key, [2; 32])?;
        let index = engine.peers[&key].index;
        let (mut plain, mut out) = ([0; tsmp::ADVERTISEMENT_MAX], [0; 256]);
        let len = tsmp::message(theirs, ours, tsmp::ADVERTISEMENT, d2.bytes(), &mut plain)
            .ok_or("advertisement")?;
        let peer = engine.peers.get_mut(&key).ok_or("peer")?;
        let sent = tsmp::receive(
            &plain[..len],
            theirs,
            ours,
            key,
            (&engine.ownership, &engine.addresses),
            peer,
            &mut engine.tsmp,
            &mut out,
        );
        assert!(sent.is_none());
        snapshot.peers[0].disco_key = Some(d2);
        engine.commit(&snapshot, IFINDEX)?;
        assert_eq!(engine.peers[&key].index, index);
        snapshot.peers[0].disco_key = Some(d3);
        engine.commit(&snapshot, IFINDEX)?;
        assert_ne!(engine.peers[&key].index, index);
        Ok(())
    }

    #[test]
    fn a_pong_from_the_exit_counts_as_contact() -> Result<()> {
        let key = node([2; 32]);
        let direct: SocketAddr = "192.0.2.9:41641".parse()?;
        let mut snapshot = empty_snapshot()?;
        Arc::make_mut(&mut snapshot).peers = vec![ermine_control::Peer {
            id: 9,
            public_key: key,
            disco_key: Some(ermine_crypto::keys::DiscoKeyPair::random().public()),
            endpoints: vec![direct],
            ..Default::default()
        }]
        .into();
        let mut engine = Engine::new(Arc::clone(&snapshot.identity));
        engine.commit(&snapshot, IFINDEX)?;
        let silent = |engine: &mut Engine, at| {
            let peer = engine.peers.get_mut(&key);
            peer.map(|p| p.tunnel.time_since_contact(at)).ok_or("peer")
        };
        std::thread::sleep(Duration::from_millis(300));
        let before = ermine_wg::Clock::now();
        engine.discovery.note_pong(&key, direct, Instant::now());
        engine.publish_exit_paths();
        assert!(silent(&mut engine, before)? >= Duration::from_millis(200));
        engine.exit_peer = Some(key);
        engine.publish_exit_paths();
        assert!(silent(&mut engine, before)? < Duration::from_millis(100));
        ermine_core::profile_memory::count_allocations(true);
        engine.publish_exit_paths();
        let allocations = ermine_core::profile_memory::count_allocations(false);
        assert_eq!(allocations, 0, "each tick with an exit allocates");
        Ok(())
    }

    #[test]
    fn discovery_path_drives_sending_and_relay_rx_cannot_override() -> Result<()> {
        let key = node([2; 32]);
        let direct: SocketAddr = "192.0.2.9:41641".parse()?;
        let mut snapshot = Snapshot {
            peers: vec![ermine_control::Peer {
                public_key: key,
                disco_key: Some(ermine_crypto::keys::DiscoKeyPair::random().public()),
                endpoints: vec![direct],
                home_derp: Some(900),
                ..Default::default()
            }]
            .into(),
            ..(*empty_snapshot()?).clone()
        };
        let mut engine = Engine::new(Arc::clone(&snapshot.identity));
        engine.addresses.clone_from(&snapshot.addresses);
        engine.commit(&snapshot, IFINDEX)?;
        let relay = Some(ermine_derp::synthetic(900));
        let peer = engine.peers.get_mut(&key).ok_or("peer")?;
        peer.received_fresh(relay.as_ref(), peer.path_epoch, Instant::now());
        assert_eq!(engine.peers[&key].roaming, relay);
        engine.discovery.note_pong(&key, direct, Instant::now());
        engine.commit(&snapshot, IFINDEX)?;
        let peer = engine.peers.get_mut(&key).ok_or("peer")?;
        assert_eq!((peer.roaming, peer.pinned), (Some(direct), true));
        peer.received_fresh(relay.as_ref(), peer.path_epoch, Instant::now());
        assert_eq!(peer.roaming, Some(direct));
        assert_eq!(peer.received_from, relay);
        peer.received_fresh(Some(&direct), peer.path_epoch, Instant::now());
        assert_eq!(peer.roaming, Some(direct));
        assert!(peer.last_direct_rx.is_some());
        snapshot.peers[0].endpoints.clear();
        snapshot.peers[0].home_derp = Some(901);
        engine.commit(&snapshot, IFINDEX)?;
        assert_eq!(
            engine.peers[&key].roaming,
            Some(ermine_derp::synthetic(901))
        );
        reset_expired_state(&mut engine);
        let peer = engine.peers.get_mut(&key).ok_or("peer")?;
        assert!(!peer.pinned);
        peer.set_path(engine.discovery.path(&key));
        assert_eq!(engine.peers[&key].roaming, None);
        let server: SocketAddr = "198.51.100.7:4000".parse()?;
        engine.peers.get_mut(&key).ok_or("peer")?.roaming =
            Some(ermine_io::geneve::relay_addr(server, 7, false));
        let mut plane = DataPlane::Running {
            engine,
            deadline: None,
        };
        assert!(plane.sends_to(server), "a peer relay in use");
        assert!(!plane.sends_to(direct));
        Ok(())
    }

    #[test]
    fn apply_reports_only_host_ownership_changes() -> Result<()> {
        let route: IpNet = "100.64.0.2/32".parse()?;
        let mut snapshot = Snapshot {
            peers: vec![ermine_control::Peer {
                public_key: node([2; 32]),
                allowed_ips: vec![route, "10.0.0.0/8".parse()?],
                ..Default::default()
            }]
            .into(),
            ..(*empty_snapshot()?).clone()
        };
        let mut engine = Engine::new(Arc::clone(&snapshot.identity));
        engine.addresses.clone_from(&snapshot.addresses);
        engine.commit(&snapshot, IFINDEX)?;
        assert_eq!(
            engine.destination(0, &"100.64.0.2".parse()?),
            Some(node([2; 32]))
        );
        assert_eq!(
            engine.destination(0, &"10.1.2.3".parse()?),
            Some(node([2; 32]))
        );
        snapshot.peers[0].endpoints.push("127.0.0.1:1234".parse()?);
        engine.commit(&snapshot, IFINDEX)?;
        snapshot.peers[0].public_key = node([3; 32]);
        engine.commit(&snapshot, IFINDEX)?;
        assert_eq!(
            engine.destination(0, &"100.64.0.2".parse()?),
            Some(node([3; 32]))
        );
        Ok(())
    }

    #[test]
    fn map_changes_keep_flows_and_key_changes_fail() -> Result<()> {
        use ermine_core::filter::{DstMatch, Rule, SrcMatch};
        let mut snapshot = (*empty_snapshot()?).clone();
        let mut engine = Engine::new(Arc::clone(&snapshot.identity));
        engine.addresses.clone_from(&snapshot.addresses);
        engine.commit(&snapshot, IFINDEX)?;
        let now = Instant::now();
        let outgoing = Packet {
            src: "100.64.0.1".parse()?,
            dst: "100.64.0.2".parse()?,
            proto: 17,
            src_port: 53,
            dst_port: 5000,
            echo: None,
            tcp_initial_syn: false,
        };
        let incoming = Packet {
            src: outgoing.dst,
            dst: outgoing.src,
            src_port: outgoing.dst_port,
            dst_port: outgoing.src_port,
            ..outgoing
        };
        engine.flows.record(&outgoing, now);
        snapshot.filter = Arc::new(BTreeFilter::new());
        engine.commit(&snapshot, IFINDEX)?;
        assert!(engine.flows.contains(incoming, now));
        let mut filter = BTreeFilter::new();
        filter.insert(
            "policy".into(),
            vec![Rule {
                src: SrcMatch {
                    pfxs: vec!["100.64.0.2/32".parse()?],
                    caps: Vec::new(),
                },
                protos: vec![17_i64.into()],
                dst: vec![DstMatch {
                    ports: 53..=53,
                    ips: vec!["100.64.0.1/32".parse()?],
                }],
            }],
        );
        snapshot.filter = Arc::new(filter);
        engine.commit(&snapshot, IFINDEX)?;
        assert!(engine.flows.contains(incoming, now));
        let alone = snapshot.peers.clone();
        snapshot.peers = (alone.iter().cloned())
            .chain([route_peer(7, [7; 32], vec!["100.64.0.7/32".parse()?])])
            .collect();
        engine.commit(&snapshot, IFINDEX)?;
        assert!(engine.flows.contains(incoming, now));
        snapshot.peers = alone;
        snapshot.identity = test_identity();
        assert!(matches!(
            engine.commit(&snapshot, IFINDEX),
            Err(EngineError::DiscoveryKeyChanged)
        ));
        snapshot.identity = identity(private([9; 32]), snapshot.identity.disco_key().clone());
        assert!(matches!(
            engine.commit(&snapshot, IFINDEX),
            Err(EngineError::PrivateKeyChanged)
        ));
        Ok(())
    }

    #[test]
    fn service_addresses_follow_the_dns_config() -> Result<()> {
        ermine_dns::configure(None, true, true);
        let mut snapshot = Arc::unwrap_or_clone(empty_snapshot()?);
        let mut plane = DataPlane::AwaitingMap;
        plane.update(&snapshot, IFINDEX, Instant::now())?;
        let service: IpNet = "100.100.100.100/32".parse()?;
        let none = plane.update(&snapshot, IFINDEX, Instant::now())?;
        assert!(
            !none
                .iter()
                .any(|op| matches!(op, Op::AddAddress { prefix, .. } if *prefix == service))
        );
        let json = r#"{"Proxied":true,"Domains":["tail.ts.net"]}"#;
        let cfg = serde_json::from_str::<ermine_dns::config::WireDns>(json)?.convert();
        snapshot.self_node.dns = Some(Arc::new(cfg));
        let ops = plane.update(&snapshot, IFINDEX, Instant::now())?;
        let adds: Vec<_> = ops
            .iter()
            .filter(|op| matches!(op, Op::AddAddress { prefix, .. } if *prefix == service))
            .collect();
        assert_eq!(adds.len(), 1);
        assert!(
            !ops.iter()
                .any(|op| matches!(op, Op::AddAddress { prefix, .. } if prefix.addr().is_ipv6()))
        );
        let mut plain = Arc::unwrap_or_clone(empty_snapshot()?);
        let mut plane2 = DataPlane::AwaitingMap;
        plane2.update(&plain, IFINDEX, Instant::now())?;
        let cfg = serde_json::from_str::<ermine_dns::config::WireDns>(
            r#"{"Resolvers":[{"Addr":"9.9.9.9"}],"Proxied":false}"#,
        )?
        .convert();
        plain.self_node.dns = Some(Arc::new(cfg));
        let ops2 = plane2.update(&plain, IFINDEX, Instant::now())?;
        assert!(
            ops2.iter()
                .any(|op| matches!(op, Op::AddAddress { prefix, .. } if *prefix == service))
        );
        let again = plane.update(&snapshot, IFINDEX, Instant::now())?;
        assert!(
            !again.iter().any(|op| matches!(op, Op::AddAddress { .. })),
            "idempotent"
        );
        snapshot.self_node.dns = None;
        let off = plane.update(&snapshot, IFINDEX, Instant::now())?;
        assert!(off.contains(&Op::DelAddress {
            prefix: service,
            ifindex: IFINDEX
        }));
        Ok(())
    }
}
