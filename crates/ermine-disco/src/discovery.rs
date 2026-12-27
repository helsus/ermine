//! Authenticated direct-path discovery messages for Tailscale peers.
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("failed to obtain discovery randomness: {0}")]
    Random(String),
    #[error("failed to encrypt discovery message")]
    Encrypt,
}
type Result<T> = std::result::Result<T, DiscoveryError>;
use crate::paths::{Nested, Path, PeerPaths, Stamp};
use ermine_control::Identity;
use ermine_crypto::keys::{DiscoKeyPair, DiscoPublicKey, ExportableKey, NodePublicKey};
use ermine_crypto::salsa20::SecretBox;
use ermine_crypto::x25519::{PublicKey, StaticSecret};
use std::sync::Arc;

const SESSION_ACTIVE: Duration = Duration::from_secs(45);
const PROBE_LIFETIME: Duration = Duration::from_secs(10);
// Per sender, so that others cannot starve a peer: pings for two full rounds (a CallMeMaybe can
// start one early) and some more. Pongs are not counted.
#[allow(clippy::cast_possible_truncation)]
const PEER_RECEIVED_PER_SECOND: u16 = (2 * crate::paths::SLOTS + 8) as u16;
const RELAY_RECEIVED_PER_SECOND: usize = 100;
const PENDING: usize = 2 * crate::paths::SLOTS;
const PENDING_KEPT: usize = 8;
// A peer's CallMeMaybe resets our round. Once our own is this late, it goes with the answer.
const CALL_ME_MAYBE_OVERDUE: Duration = Duration::from_secs(7);
// The longest that a CallMeMaybe waits for fresh endpoints.
const CALL_ME_MAYBE_WAIT: Duration = Duration::from_secs(4);
const USER_PINGS: usize = 8;
use crate::relay::wire;
const PING: u8 = 1;
const PONG: u8 = 2;
const CALL_ME_MAYBE: u8 = 3;
const PING_LEN: usize = 2 + 12 + 32;
const PONG_LEN: usize = 2 + 12 + 18;
const ENDPOINT_LEN: usize = 18;

type NodeKey = NodePublicKey;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TransactionId([u8; 12]);

#[derive(Clone, Copy, Debug)]
struct Sent {
    tx: TransactionId,
    to: SocketAddr,
    at: Instant,
    generation: Option<u64>,
}

struct UserPing {
    sent: Sent,
    key: NodeKey,
    rtt: Option<Duration>,
}

type BoxCell = std::cell::OnceCell<Option<Box<SecretBox>>>;

// Most peers in a map stay idle, and have only this and their endpoints.
struct Peer {
    disco: DiscoPublicKey,
    // Derived at first use, as X25519 is slow on MIPS; None for a low-order key.
    cipher: BoxCell,
    state: State,
    rx_window: Stamp,
    rx_count: u16,
}

enum State {
    Idle {
        endpoints: Box<[SocketAddr]>,
        home: Option<u16>,
    },
    Live(Box<Live>),
}

struct Live {
    paths: PeerPaths,
    pending: Vec<Sent>,
    sleep: Sleep,
    keepalive: bool,
    tx_seen: usize,
    tx_at: Option<Instant>,
    told_at: Option<Instant>,
    owed: Option<Instant>,
    relay_since: Option<Instant>,
}

#[derive(Clone, Copy)]
enum Sleep {
    Awake,
    Until(Option<Instant>),
}

impl Sleep {
    fn resting(self, now: Instant) -> bool {
        matches!(self, Self::Until(at) if at.is_none_or(|at| now < at))
    }
}

// Live peers by when `probe` has work; idle peers are in neither.
#[derive(Default)]
struct Schedule {
    awake: HashSet<NodeKey>,
    sleeping: BTreeSet<(Instant, NodeKey)>,
}

impl Schedule {
    fn rouse(&mut self, key: &NodeKey, live: &mut Live) {
        if !matches!(live.sleep, Sleep::Awake) {
            self.forget(key, live);
            live.sleep = Sleep::Awake;
            self.awake.insert(*key);
        }
    }
    fn live<'a>(
        &mut self,
        state: &'a mut State,
        key: &NodeKey,
        nested: &Arc<Nested>,
        now: Instant,
    ) -> Option<&'a mut Live> {
        if let State::Idle { endpoints, home } = &*state {
            let mut paths = PeerPaths::new(now);
            paths.set_nested(Arc::clone(nested));
            paths.set_endpoints(endpoints);
            paths.map_home(*home);
            *state = State::Live(Box::new(Live {
                paths,
                pending: Vec::with_capacity(PENDING_KEPT),
                sleep: Sleep::Until(None),
                keepalive: false,
                tx_seen: 0,
                tx_at: None,
                relay_since: None,
                told_at: None,
                owed: None,
            }));
        }
        let State::Live(live) = state else {
            return None;
        };
        self.rouse(key, live);
        Some(live)
    }
    fn rest(&mut self, key: &NodeKey, live: &mut Live, until: Option<Instant>) {
        self.forget(key, live);
        if let Some(at) = until {
            self.sleeping.insert((at, *key));
        }
        live.sleep = Sleep::Until(until);
    }
    fn settle(&mut self, key: &NodeKey, live: &mut Live, job: bool, now: Instant) {
        if live.paths.resting() && live.owed.is_none() && !job {
            let due = live.paths.next_due(now);
            if due.is_none_or(|at| at > now) {
                self.rest(key, live, due);
            }
        }
    }
    fn forget(&mut self, key: &NodeKey, live: &Live) {
        match live.sleep {
            Sleep::Awake => {
                self.awake.remove(key);
            }
            Sleep::Until(Some(at)) => {
                self.sleeping.remove(&(at, *key));
            }
            Sleep::Until(None) => {}
        }
    }
}

// A low-order X25519 key makes the secret predictable: never authenticate with one.
fn boxed<'a>(
    cell: &'a BoxCell,
    local: &DiscoKeyPair,
    disco: &DiscoPublicKey,
) -> Option<&'a SecretBox> {
    cell.get_or_init(|| box_for(local, disco).map(Box::new))
        .as_deref()
}

impl Peer {
    fn new(disco: DiscoPublicKey, spec: &ermine_control::Peer, now: Instant) -> Self {
        Self {
            disco,
            cipher: BoxCell::new(),
            state: State::Idle {
                endpoints: spec.endpoints.as_slice().into(),
                home: spec.home_derp,
            },
            rx_window: Stamp::at(now),
            rx_count: 0,
        }
    }
    fn cipher(&self, local: &DiscoKeyPair) -> Option<&SecretBox> {
        boxed(&self.cipher, local, &self.disco)
    }
    fn live(&self) -> Option<&Live> {
        match &self.state {
            State::Live(live) => Some(live),
            State::Idle { .. } => None,
        }
    }
    fn derp_home(&self) -> u16 {
        match &self.state {
            State::Live(live) => live.paths.derp_home(),
            State::Idle { home, .. } => home.unwrap_or(0),
        }
    }
}

fn with_disco<'a>(
    index: &'a [(DiscoPublicKey, NodeKey)],
    disco: &DiscoPublicKey,
) -> &'a [(DiscoPublicKey, NodeKey)] {
    let start = index.partition_point(|(d, _)| d < disco);
    let len = index[start..].partition_point(|(d, _)| d == disco);
    &index[start..start + len]
}

/// Outgoing disco sink: (peer, bytes, destination); a `derp::synthetic` destination means over
/// DERP.
pub type Send<'a> = dyn FnMut(&NodeKey, &[u8], SocketAddr) + 'a;

pub struct Discovery {
    local: Arc<Identity>,
    node: NodePublicKey,
    peers: HashMap<NodeKey, Peer>,
    by_disco: Vec<(DiscoPublicKey, NodeKey)>,
    schedule: Schedule,
    last_tx: Option<Instant>,
    static_homes: HashMap<NodeKey, u16>,
    endpoints: Vec<SocketAddr>,
    endpoints_at: Option<Instant>,
    want_refresh: bool,
    nested: Arc<crate::paths::Nested>,
    window: Instant,
    received: usize,
    user: Vec<UserPing>,
    relay: crate::relay::Client,
}

impl Discovery {
    pub fn new(local: Arc<Identity>, node: NodeKey) -> Self {
        Self {
            local,
            node,
            peers: HashMap::new(),
            by_disco: Vec::new(),
            schedule: Schedule::default(),
            last_tx: None,
            static_homes: HashMap::new(),
            endpoints: Vec::new(),
            endpoints_at: None,
            want_refresh: false,
            nested: Arc::default(),
            window: Instant::now(),
            received: 0,
            user: Vec::new(),
            relay: crate::relay::Client::default(),
        }
    }

    pub fn relay_update<'a>(
        &mut self,
        caps: &ermine_control::shared::RelayCaps,
        peers: impl IntoIterator<Item = &'a ermine_control::Peer> + Copy,
    ) {
        self.relay.update(self.local.disco_key(), caps, peers);
        self.relay.ensure_server(&self.local);
        self.withdraw_relay(Instant::now());
    }

    fn withdraw_relay(&mut self, now: Instant) {
        for (key, path) in self.relay.take_withdrawn() {
            if let Some(peer) = self.peers.get_mut(&key)
                && let State::Live(live) = &mut peer.state
            {
                live.paths.retain(now, |c| c.addr != Some(path));
                self.schedule.rouse(&key, live);
            }
        }
    }

    fn map_paths(&mut self, key: &NodeKey, spec: &ermine_control::Peer) {
        let Some(peer) = self.peers.get_mut(key) else {
            return;
        };
        match &mut peer.state {
            State::Idle { endpoints, home } => {
                if **endpoints != *spec.endpoints {
                    *endpoints = spec.endpoints.as_slice().into();
                }
                *home = spec.home_derp;
            }
            State::Live(live) => {
                live.paths.set_nested(Arc::clone(&self.nested));
                live.paths.set_endpoints(&spec.endpoints);
                live.paths.map_home(spec.home_derp);
                self.schedule.rouse(key, live);
            }
        }
    }

    pub fn relay_knows(&self, server: SocketAddr, vni: u32) -> bool {
        self.relay.knows(server, vni)
    }

    pub fn update_paths(&mut self, peer: &ermine_control::Peer) {
        if peer.disco_key.is_none() {
            match peer.home_derp {
                Some(home) => self.static_homes.insert(peer.public_key, home),
                None => self.static_homes.remove(&peer.public_key),
            };
        } else {
            self.map_paths(&peer.public_key, peer);
        }
    }

    pub fn update<'a>(&mut self, peers: impl IntoIterator<Item = &'a ermine_control::Peer> + Copy) {
        let mut keyed: HashSet<NodeKey> = HashSet::with_capacity(peers.into_iter().size_hint().0);
        keyed.extend(
            peers
                .into_iter()
                .filter(|p| p.disco_key.is_some())
                .map(|p| p.public_key),
        );
        let schedule = &mut self.schedule;
        let before = self.peers.len();
        self.peers.retain(|key, peer| {
            let keep = keyed.contains(key);
            if let (false, State::Live(live)) = (keep, &peer.state) {
                schedule.forget(key, live);
            }
            keep
        });
        let mut changed = self.peers.len() != before;
        // A shrunk map gives its table back; a grown one gets room at once, avoiding two copies.
        if self.peers.capacity() / 4 > keyed.len() {
            self.peers.shrink_to(keyed.len());
        }
        self.peers
            .reserve(keyed.len().saturating_sub(self.peers.len()));
        self.static_homes.clear();
        self.static_homes.extend(
            peers
                .into_iter()
                .filter(|p| p.disco_key.is_none())
                .filter_map(|p| p.home_derp.map(|home| (p.public_key, home))),
        );
        let now = Instant::now();
        for peer in peers {
            let Some(disco) = peer.disco_key else {
                continue;
            };
            match self.peers.entry(peer.public_key) {
                Entry::Occupied(slot) if slot.get().disco == disco => {
                    self.map_paths(&peer.public_key, peer);
                }
                Entry::Occupied(mut slot) => {
                    if let State::Live(live) = &slot.get().state {
                        self.schedule.forget(&peer.public_key, live);
                    }
                    slot.insert(Peer::new(disco, peer, now));
                    changed = true;
                }
                Entry::Vacant(slot) => {
                    slot.insert(Peer::new(disco, peer, now));
                    changed = true;
                }
            }
        }
        if changed {
            self.by_disco.clear();
            if self.by_disco.capacity() / 4 > self.peers.len() {
                self.by_disco.shrink_to(self.peers.len());
            }
            self.by_disco.reserve_exact(self.peers.len());
            self.by_disco
                .extend(self.peers.iter().map(|(key, p)| (p.disco, *key)));
            self.by_disco.sort_unstable();
            self.last_tx = self.peers.values().filter_map(|p| p.live()?.tx_at).max();
        }
    }

    /// Our endpoints for `CallMeMaybe`. Once `measured` is given, a `CallMeMaybe` waits for fresh
    /// ones.
    pub fn set_local_endpoints(&mut self, endpoints: &[SocketAddr], measured: Option<Instant>) {
        self.endpoints.clear();
        self.endpoints
            .extend(endpoints.iter().take(crate::paths::MAX_CANDIDATES));
        self.endpoints_at = measured.or(self.endpoints_at);
    }

    // A change of address withdraws the endpoints but keeps the time of the last round.
    fn fresh_at(endpoints: &[SocketAddr], measured: Option<Instant>, now: Instant) -> bool {
        measured.is_none_or(|at| {
            !endpoints.is_empty()
                && now.saturating_duration_since(at) <= crate::paths::ENDPOINTS_FRESH
        })
    }

    pub fn take_refresh(&mut self) -> bool {
        std::mem::take(&mut self.want_refresh)
    }

    /// Addresses behind other VPNs: barred as paths, or ranked last while the topology is unknown.
    pub fn set_nested(&mut self, nested: &crate::paths::Nested) {
        if *self.nested != *nested {
            self.nested = Arc::new(nested.clone());
            for (key, peer) in &mut self.peers {
                if let State::Live(live) = &mut peer.state {
                    live.paths.set_nested(Arc::clone(&self.nested));
                    self.schedule.rouse(key, live);
                }
            }
        }
    }

    pub fn is_own(&self, addr: SocketAddr) -> bool {
        self.nested.is_own(addr)
    }

    pub fn unroutable(&self, addr: SocketAddr) -> bool {
        self.nested.unroutable(addr.ip())
    }

    pub fn probes(&self, key: &NodeKey) -> bool {
        self.peers
            .get(key)
            .is_some_and(|p| p.cipher(self.local.disco_key()).is_some())
    }

    pub fn candidate_ips_into(&self, ips: &mut Vec<std::net::IpAddr>) {
        ips.clear();
        let mut push = |addr: SocketAddr| {
            if !crate::relay::geneve::is_relay(addr) {
                ips.push(addr.ip().to_canonical());
            }
        };
        for peer in self.peers.values() {
            match &peer.state {
                State::Live(live) => live.paths.candidates().for_each(&mut push),
                State::Idle { endpoints, .. } => endpoints
                    .iter()
                    .map(|&addr| crate::paths::canonical(addr))
                    .filter(|&addr| !self.nested.is_own(addr))
                    .for_each(&mut push),
            }
        }
        ips.sort_unstable();
        ips.dedup();
    }

    pub fn addresses(
        &self,
        key: &NodeKey,
    ) -> impl Iterator<Item = (std::net::IpAddr, Instant)> + Clone {
        let (live, now) = (self.peers.get(key).and_then(Peer::live), Instant::now());
        (live.into_iter()).flat_map(move |live| live.paths.addresses(now))
    }

    pub fn path(&self, key: &NodeKey) -> Path {
        self.peers
            .get(key)
            .and_then(Peer::live)
            .map_or(Path::None, |live| live.paths.best())
    }

    pub fn handshake(&mut self, key: &NodeKey, from: SocketAddr, now: Instant) -> Path {
        if let Some(region) = ermine_derp::region_of(from)
            && let Some(peer) = self.peers.get_mut(key)
            && let Some(live) = self.schedule.live(&mut peer.state, key, &self.nested, now)
        {
            live.paths.note_derp_rx(region);
        }
        self.path(key)
    }

    pub fn lapsed(&self, key: &NodeKey) -> Option<SocketAddr> {
        self.peers
            .get(key)
            .and_then(Peer::live)
            .and_then(|live| live.paths.lapsed())
    }

    pub fn derp_home(&self, key: &NodeKey) -> u16 {
        self.peers.get(key).map_or_else(
            || self.static_homes.get(key).copied().unwrap_or(0),
            Peer::derp_home,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn note_pong(&mut self, key: &NodeKey, to: SocketAddr, now: Instant) {
        if let Some(peer) = self.peers.get_mut(key)
            && let Some(live) = self.schedule.live(&mut peer.state, key, &self.nested, now)
        {
            live.paths.note_pong(to, Duration::from_millis(1), now);
        }
    }

    pub fn keep_alive(&mut self, mut active: impl FnMut(&NodeKey) -> bool) {
        let now = Instant::now();
        for (key, peer) in &mut self.peers {
            let keep = active(key);
            if keep != peer.live().is_some_and(|live| live.keepalive)
                && let Some(live) = self.schedule.live(&mut peer.state, key, &self.nested, now)
            {
                live.keepalive = keep;
            }
        }
    }
    pub fn reset_probes(&mut self) {
        self.user.clear();
        self.relay.suspend();
        for (key, peer) in &mut self.peers {
            if let State::Live(live) = &mut peer.state {
                live.pending.clear();
                live.owed = None;
                live.relay_since = None;
                live.paths.forget();
                self.schedule.rouse(key, live);
            }
        }
    }

    pub fn next_due(&self, now: Instant) -> Option<Instant> {
        let fresh = Self::fresh_at(&self.endpoints, self.endpoints_at, now);
        let owed = |owed: Instant| {
            if fresh {
                now
            } else {
                owed + CALL_ME_MAYBE_WAIT
            }
        };
        self.schedule
            .awake
            .iter()
            .filter_map(|key| self.peers.get(key)?.live())
            .flat_map(|live| {
                let silence = live.paths.silence_due(live.tx_at, now);
                [live.paths.next_due(now), silence, live.owed.map(owed)]
            })
            .flatten()
            .chain(self.schedule.sleeping.first().map(|&(at, _)| at))
            .chain(self.relay.next_due())
            .min()
    }

    pub fn sent_within(&self, within: Duration, now: Instant) -> bool {
        self.last_tx
            .is_some_and(|t| now.saturating_duration_since(t) < within)
    }

    pub fn note_tx(&mut self, key: &NodeKey, tx: usize, now: Instant) {
        let Some(peer) = self.peers.get_mut(key) else {
            return;
        };
        if tx != peer.live().map_or(0, |live| live.tx_seen)
            && let Some(live) = self.schedule.live(&mut peer.state, key, &self.nested, now)
        {
            live.tx_seen = tx;
            live.tx_at = Some(now);
            self.last_tx = self.last_tx.max(Some(now));
        }
    }

    pub fn wake(&mut self, key: &NodeKey, now: Instant) {
        if let Some(peer) = self.peers.get_mut(key)
            && let Some(live) = self.schedule.live(&mut peer.state, key, &self.nested, now)
        {
            live.tx_at = Some(now);
            self.last_tx = self.last_tx.max(Some(now));
        }
    }

    pub fn probe(
        &mut self,
        key: NodeKey,
        direct_rx: Option<Instant>,
        now: Instant,
        send: &mut Send<'_>,
    ) -> Result<Option<Path>> {
        self.probe_with(key, direct_rx, now, true, send)
    }

    pub fn upkeep(
        &mut self,
        key: NodeKey,
        tx: usize,
        direct_rx: Option<Instant>,
        now: Instant,
        send: &mut Send<'_>,
    ) -> Result<(Path, Option<SocketAddr>)> {
        let Some(peer) = self.peers.get(&key) else {
            return Ok((Path::None, None));
        };
        match peer.live() {
            None if tx == 0 => return Ok((Path::None, None)),
            Some(live) if tx == live.tx_seen && live.sleep.resting(now) => {
                return Ok((live.paths.best(), live.paths.lapsed()));
            }
            _ => {}
        }
        self.note_tx(&key, tx, now);
        self.probe(key, direct_rx, now, send)?;
        Ok((self.path(&key), self.lapsed(&key)))
    }

    // A round answering CallMeMaybe sends one back only when ours is overdue, which cannot loop.
    fn probe_with(
        &mut self,
        key: NodeKey,
        direct_rx: Option<Instant>,
        now: Instant,
        call_me_maybe: bool,
        send: &mut Send<'_>,
    ) -> Result<Option<Path>> {
        let Some(peer) = self.peers.get_mut(&key) else {
            return Ok(None);
        };
        let State::Live(live) = &mut peer.state else {
            return Ok(None);
        };
        if live.sleep.resting(now) {
            return Ok(None);
        }
        self.schedule.rouse(&key, live);
        let Some(cipher) = boxed(&peer.cipher, self.local.disco_key(), &peer.disco) else {
            return Ok(None);
        };
        let disco = peer.disco;
        let peer = live;
        let before = peer.paths.best();
        if let Some(at) = direct_rx {
            peer.paths.note_direct_rx(at);
        }
        peer.paths.stale(now);
        // A lapsed relay path takes its binding along: with nothing left to probe, the binding
        // would hold off a new allocation.
        self.relay
            .drop_unheld(&key, |path| peer.paths.candidates().any(|c| c == path));
        let session = peer
            .tx_at
            .is_some_and(|t| now.saturating_duration_since(t) < SESSION_ACTIVE);
        // Pings over a new relay path must continue until both sides are bound: the first
        // may have gone out before the other side bound.
        let traffic = session || self.relay.is_binding(&key);
        peer.paths.set_active(traffic || peer.keepalive, now);
        peer.paths.set_kept(!traffic, now);
        peer.paths.set_listed(peer.keepalive);
        let sender = (self.local.disco_key(), &self.node, cipher);
        let fresh = Self::fresh_at(&self.endpoints, self.endpoints_at, now);
        let mut told = false;
        if peer.paths.settled(now) {
            peer.owed = None;
        } else if peer.owed.is_some_and(|since| {
            fresh || now.saturating_duration_since(since) >= CALL_ME_MAYBE_WAIT
        }) {
            peer.owed = None;
            peer.told_at = Some(now);
            told = true;
            call_me_maybe_to(sender, &key, peer.paths.derp_home(), &self.endpoints, send)?;
        }
        if let Some(to) = peer.paths.silent(peer.tx_at, now) {
            let ping = ping(sender, peer, to, now)?;
            send(&key, &ping, to);
        }
        if let Some(round) = peer.paths.ping_round(now) {
            for to in round.addrs.into_iter().flatten() {
                let ping = ping(sender, peer, to, now)?;
                send(&key, &ping, to);
            }
            let overdue = peer
                .told_at
                .is_some_and(|t| now.saturating_duration_since(t) >= CALL_ME_MAYBE_OVERDUE);
            if round.call_me_maybe && (call_me_maybe || overdue) && !told {
                if fresh {
                    peer.told_at = Some(now);
                    call_me_maybe_to(sender, &key, peer.paths.derp_home(), &self.endpoints, send)?;
                } else {
                    peer.owed.get_or_insert(now);
                    self.want_refresh = true;
                }
            }
        }
        // A session, not the last 10 s: sparse traffic (a ping every 30 s) still wants a relay.
        let home = (key, disco, peer.paths.derp_home());
        self.relay.poll(
            self.local.disco_key(),
            home,
            (peer.paths.relay_want(now), session),
            &mut peer.relay_since,
            now,
            send,
        )?;
        self.schedule
            .settle(&key, peer, self.relay.has_job(&key), now);
        self.withdraw_relay(now);
        let after = self.path(&key);
        Ok((after != before).then_some(after))
    }

    #[cold]
    pub fn user_ping(
        &mut self,
        key: NodeKey,
        to: SocketAddr,
        now: Instant,
        send: &mut Send<'_>,
    ) -> Result<Option<[u8; 12]>> {
        if self.user.len() >= USER_PINGS {
            return Ok(None);
        }
        let Some(peer) = self.peers.get_mut(&key) else {
            return Ok(None);
        };
        let cipher = boxed(&peer.cipher, self.local.disco_key(), &peer.disco)
            .ok_or(DiscoveryError::Encrypt)?;
        let Some(peer) = self.schedule.live(&mut peer.state, &key, &self.nested, now) else {
            return Ok(None);
        };
        let sender = (self.local.disco_key(), &self.node, cipher);
        let (bytes, request) = prepare_ping(sender, &peer.paths, to, now)?;
        send(&key, &bytes, to);
        peer.tx_at = Some(now);
        self.last_tx = self.last_tx.max(Some(now));
        peer.paths.ask(now);
        self.user.push(UserPing {
            sent: request,
            key,
            rtt: None,
        });
        Ok(Some(request.tx.0))
    }

    pub fn user_result(&mut self, id: [u8; 12], forget: bool) -> Option<Duration> {
        let at = self.user.iter().position(|u| u.sent.tx.0 == id)?;
        let rtt = self.user[at].rtt;
        if forget || rtt.is_some() {
            self.user.remove(at);
        }
        rtt
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn receive(
        &mut self,
        data: &mut [u8],
        from: SocketAddr,
        now: Instant,
        send: &mut Send<'_>,
    ) -> Result<Option<(NodeKey, Path)>> {
        self.receive_from(data, from, None, now, send)
    }

    pub fn receive_from(
        &mut self,
        data: &mut [u8],
        from: SocketAddr,
        src: Option<&NodeKey>,
        now: Instant,
        send: &mut Send<'_>,
    ) -> Result<Option<(NodeKey, Path)>> {
        let result = self.receive_inner(data, from, src, now, send);
        self.withdraw_relay(now);
        result
    }
    #[allow(clippy::too_many_lines)] // One arm per message type.
    fn receive_inner(
        &mut self,
        data: &mut [u8],
        from: SocketAddr,
        src: Option<&NodeKey>,
        now: Instant,
        send: &mut Send<'_>,
    ) -> Result<Option<(NodeKey, Path)>> {
        let Some(bytes) = claimed_sender(data) else {
            return Ok(None);
        };
        let sender = ermine_crypto::keys::Export::<DiscoPublicKey>::from_bytes(*bytes).import();
        let via_derp = ermine_derp::region_of(from);
        if via_derp.is_some()
            && src.is_some_and(|key| self.peers.get(key).is_none_or(|p| p.disco != sender))
        {
            return Ok(None);
        }
        // Count only messages that open: a forged sender key cannot use up a real peer's budget.
        let second = Duration::from_secs(1);
        let from_key = src
            .filter(|_| via_derp.is_some())
            .or_else(|| {
                with_disco(&self.by_disco, &sender)
                    .first()
                    .map(|(_, key)| key)
            })
            .copied();
        let opened = if let Some(peer) = from_key.and_then(|key| self.peers.get_mut(&key)) {
            let opened = peer
                .cipher(self.local.disco_key())
                .and_then(|cipher| open_with(cipher, data));
            // Anyone can replay a peer's old message: pongs are free, and DERP and the path in use
            // have a budget of their own on top.
            if opened.as_ref().is_some_and(|payload| payload[0] != PONG) {
                let in_use = via_derp.is_some()
                    || peer.live().is_some_and(|live| {
                        matches!(live.paths.best(), Path::Direct(a) | Path::Relay(a)
                            if a == crate::paths::canonical(from))
                    });
                let budget = PEER_RECEIVED_PER_SECOND * if in_use { 2 } else { 1 };
                if peer
                    .rx_window
                    .is_none_or(|t| now.saturating_duration_since(t) >= second)
                {
                    peer.rx_window = Stamp::at(now);
                    peer.rx_count = 0;
                }
                if peer.rx_count >= budget {
                    return Ok(None);
                }
                peer.rx_count += 1;
            }
            opened
        } else if self.relay.is_server_disco(&sender) {
            let Some(cipher) = self.relay.cipher(self.local.disco_key(), &sender) else {
                return Ok(None);
            };
            let opened = open_with(cipher, data);
            if opened.is_some() {
                if now.saturating_duration_since(self.window) >= second {
                    self.window = now;
                    self.received = 0;
                }
                if self.received >= RELAY_RECEIVED_PER_SECOND {
                    return Ok(None);
                }
                self.received += 1;
            }
            opened
        } else {
            return Ok(None);
        };
        let Some(payload) = opened else {
            return Ok(None);
        };
        // Geneve O bit: only relay handshake answers may carry it, and they must.
        let control = crate::relay::geneve::parts(from).is_some_and(|(_, _, c)| c);
        if control && payload[0] != wire::CHALLENGE {
            return Ok(None);
        }
        match payload[0] {
            PING if payload.len() >= PING_LEN => {
                let mut node_bytes = [0; 32];
                node_bytes.copy_from_slice(&payload[14..46]);
                let node_key =
                    ermine_crypto::keys::Export::<NodePublicKey>::from_bytes(node_bytes).import();
                // No answer through another VPN: the peer would take a tunnel in a tunnel.
                if via_derp.is_none()
                    && !crate::relay::geneve::is_relay(from)
                    && self.nested.tunnelled(from.ip())
                {
                    return Ok(None);
                }
                let Some(peer) = self.peers.get_mut(&node_key).filter(|p| p.disco == sender) else {
                    return Ok(None);
                };
                let Some(cipher) = boxed(&peer.cipher, self.local.disco_key(), &peer.disco) else {
                    return Ok(None);
                };
                let Some(peer) = self
                    .schedule
                    .live(&mut peer.state, &node_key, &self.nested, now)
                else {
                    return Ok(None);
                };
                let before = peer.paths.best();
                match via_derp {
                    Some(region) => peer.paths.note_derp_rx(region),
                    None => peer.paths.note_ping_from(from, now),
                }
                let nonce = nonce()?;
                let local = self.local.disco_key().public();
                let mut pong = [0; HEADER + TAG_LEN + PONG_LEN];
                seal_into(&mut pong, cipher, &local, nonce, |response| {
                    response[..2].copy_from_slice(&[PONG, 0]);
                    response[2..14].copy_from_slice(&payload[2..14]);
                    encode_endpoint(&mut response[14..32], from);
                });
                send(&node_key, &pong, from);
                let after = peer.paths.best();
                Ok((after != before).then_some((node_key, after)))
            }
            PONG if payload.len() >= PONG_LEN => {
                let mut transaction = [0; 12];
                transaction.copy_from_slice(&payload[2..14]);
                let transaction = TransactionId(transaction);
                for (_, key) in with_disco(&self.by_disco, &sender) {
                    let Some(State::Live(peer)) = self.peers.get_mut(key).map(|p| &mut p.state)
                    else {
                        continue;
                    };
                    let user = self
                        .user
                        .iter_mut()
                        .find(|u| u.key == *key && u.sent.tx == transaction);
                    let Some(outstanding) = peer
                        .pending
                        .iter()
                        .position(|s| s.tx == transaction)
                        .map(|at| peer.pending.remove(at))
                        .or_else(|| user.as_ref().map(|u| u.sent))
                    else {
                        continue;
                    };
                    self.schedule.rouse(key, peer);
                    let rtt = now.saturating_duration_since(outstanding.at);
                    if rtt > PROBE_LIFETIME {
                        return Ok(None);
                    }
                    if let Some(user) = user {
                        user.rtt = Some(rtt);
                    }
                    let before = peer.paths.best();
                    if ermine_derp::region_of(outstanding.to).is_none()
                        && outstanding.generation.is_some()
                        && outstanding.generation == peer.paths.generation(outstanding.to)
                    {
                        peer.paths.note_pong(outstanding.to, rtt, now);
                        self.relay.touch(key, outstanding.to, now);
                    }
                    let after = peer.paths.best();
                    return Ok((after != before).then_some((*key, after)));
                }
                Ok(None)
            }
            wire::CHALLENGE if control => {
                let Some((server, vni, _)) = crate::relay::geneve::parts(from) else {
                    return Ok(None);
                };
                let Some((key, path)) = self.relay.challenge(
                    self.local.disco_key(),
                    (server, vni, &sender),
                    payload,
                    send,
                )?
                else {
                    return Ok(None);
                };
                let Some(peer) = self.peers.get_mut(&key) else {
                    return Ok(None);
                };
                let cipher = boxed(&peer.cipher, self.local.disco_key(), &peer.disco)
                    .ok_or(DiscoveryError::Encrypt)?;
                let Some(peer) = self.schedule.live(&mut peer.state, &key, &self.nested, now)
                else {
                    return Ok(None);
                };
                let before = peer.paths.best();
                peer.paths.add(path, Some(now + Duration::from_secs(60)));
                let sender = (self.local.disco_key(), &self.node, cipher);
                let bytes = ping(sender, peer, path, now)?;
                send(&key, &bytes, path);
                let after = peer.paths.best();
                Ok((after != before).then_some((key, after)))
            }
            wire::ALLOC_RESPONSE if via_derp.is_some() => {
                self.relay.alloc_response(
                    self.local.disco_key(),
                    (src, &sender),
                    payload,
                    now,
                    send,
                )?;
                Ok(None)
            }
            wire::ALLOC_REQUEST if via_derp.is_some() => {
                let Some((key, peer)) = from_key.and_then(|key| Some((key, self.peers.get(&key)?)))
                else {
                    return Ok(None);
                };
                let who = (key, peer.disco, peer.derp_home());
                self.relay.alloc_request(
                    self.local.disco_key(),
                    who,
                    src,
                    payload,
                    (&self.endpoints, now),
                    send,
                )?;
                Ok(None)
            }
            wire::VIA if via_derp.is_some() => {
                let Some((key, peer)) =
                    from_key.and_then(|key| Some((key, self.peers.get_mut(&key)?)))
                else {
                    return Ok(None);
                };
                let who = (key, peer.disco, peer.derp_home());
                let live = self.schedule.live(&mut peer.state, &key, &self.nested, now);
                let want = live.map_or(crate::paths::Want::Required, |l| l.paths.relay_want(now));
                self.relay.via(
                    self.local.disco_key(),
                    who,
                    (&self.node, src, want),
                    payload,
                    now,
                    send,
                )?;
                Ok(None)
            }
            // Only accepted over DERP, as in magicsock.
            CALL_ME_MAYBE if via_derp.is_some() => {
                let body = &payload[2..];
                if body.len() % ENDPOINT_LEN != 0 {
                    return Ok(None);
                }
                let endpoints: Vec<SocketAddr> = body
                    .as_chunks::<ENDPOINT_LEN>()
                    .0
                    .iter()
                    .filter_map(|chunk| decode_endpoint(chunk))
                    .collect();
                let Some(key) = from_key else {
                    return Ok(None);
                };
                let Some(peer) = self
                    .peers
                    .get_mut(&key)
                    .and_then(|peer| self.schedule.live(&mut peer.state, &key, &self.nested, now))
                else {
                    return Ok(None);
                };
                if let Some(region) = via_derp {
                    peer.paths.note_derp_rx(region);
                }
                peer.paths.note_call_me_maybe(&endpoints, now);
                self.probe_with(key, None, now, false, send)
                    .map(|p| p.map(|p| (key, p)))
            }
            _ => Ok(None),
        }
    }
}

fn call_me_maybe_to(
    (local, _, cipher): Sender<'_>,
    key: &NodeKey,
    home: u16,
    endpoints: &[SocketAddr],
    send: &mut Send<'_>,
) -> Result<()> {
    let nonce = nonce()?;
    let len = 2 + ENDPOINT_LEN * endpoints.len();
    let mut cmm = [0; HEADER + TAG_LEN + 2 + ENDPOINT_LEN * crate::paths::MAX_CANDIDATES];
    let cmm = &mut cmm[..HEADER + TAG_LEN + len];
    seal_into(cmm, cipher, &local.public(), nonce, |out| {
        out[..2].copy_from_slice(&[CALL_ME_MAYBE, 0]);
        for (chunk, ep) in out[2..]
            .as_chunks_mut::<ENDPOINT_LEN>()
            .0
            .iter_mut()
            .zip(endpoints)
        {
            encode_endpoint(chunk, *ep);
        }
    });
    send(key, cmm, ermine_derp::synthetic(home));
    Ok(())
}

type Sender<'a> = (&'a DiscoKeyPair, &'a NodeKey, &'a SecretBox);

fn ping(
    sender: Sender<'_>,
    peer: &mut Live,
    to: SocketAddr,
    now: Instant,
) -> Result<[u8; HEADER + TAG_LEN + PING_LEN]> {
    let (bytes, sent) = prepare_ping(sender, &peer.paths, to, now)?;
    peer.pending
        .retain(|s| now.saturating_duration_since(s.at) <= PROBE_LIFETIME);
    if peer.pending.len() >= PENDING {
        peer.pending.remove(0);
    }
    if peer.pending.is_empty() && peer.pending.capacity() > PENDING_KEPT {
        peer.pending.shrink_to(PENDING_KEPT);
    }
    peer.pending.push(sent);
    Ok(bytes)
}

fn prepare_ping(
    (local, node, cipher): Sender<'_>,
    paths: &PeerPaths,
    to: SocketAddr,
    now: Instant,
) -> Result<([u8; HEADER + TAG_LEN + PING_LEN], Sent)> {
    let mut transaction = [0; 12];
    random(&mut transaction)?;
    let nonce = nonce()?;
    let mut buffer = [0; HEADER + TAG_LEN + PING_LEN];
    seal_into(&mut buffer, cipher, &local.public(), nonce, |payload| {
        payload[..2].copy_from_slice(&[PING, 0]);
        payload[2..14].copy_from_slice(&transaction);
        payload[14..46].copy_from_slice(node.bytes());
    });
    let sent = Sent {
        tx: TransactionId(transaction),
        // Raw: canonical() would unmap a synthetic DERP address.
        to,
        at: now,
        generation: paths.generation(to),
    };
    Ok((buffer, sent))
}

pub fn encode_endpoint(out: &mut [u8], ep: SocketAddr) {
    let ip = match ep.ip() {
        std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        std::net::IpAddr::V6(ip) => ip,
    };
    out[..16].copy_from_slice(&ip.octets());
    out[16..18].copy_from_slice(&ep.port().to_be_bytes());
}

pub fn decode_endpoint(chunk: &[u8]) -> Option<SocketAddr> {
    let ip: [u8; 16] = chunk.get(..16)?.try_into().ok()?;
    let port = u16::from_be_bytes([*chunk.get(16)?, *chunk.get(17)?]);
    let ip = std::net::Ipv6Addr::from(ip).to_canonical();
    (!ip.is_unspecified() && port != 0).then(|| SocketAddr::new(ip, port))
}

pub use crate::relay::geneve::DISCO_MAGIC as MAGIC;
const HEADER: usize = 6 + 32 + 24;
const TAG_LEN: usize = 16;
// What sealing adds to a payload.
pub(crate) const SEALED: usize = HEADER + TAG_LEN;

#[cfg(test)]
thread_local! {
    static DERIVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
pub(crate) fn derived() -> usize {
    DERIVED.with(std::cell::Cell::get)
}

pub fn box_for(local: &DiscoKeyPair, remote: &DiscoPublicKey) -> Option<SecretBox> {
    #[cfg(test)]
    DERIVED.with(|c| c.set(c.get() + 1));
    SecretBox::from_dh(
        &StaticSecret::from(*local.private().bytes()),
        &PublicKey::from(*remote.bytes()),
    )
}

#[cfg(test)]
pub fn seal(
    local: &DiscoKeyPair,
    remote: &DiscoPublicKey,
    nonce: [u8; 24],
    len: usize,
    init: impl FnOnce(&mut [u8]),
) -> Result<Vec<u8>> {
    let cipher = box_for(local, remote).ok_or(DiscoveryError::Encrypt)?;
    Ok(seal_with(&cipher, &local.public(), nonce, len, init))
}

pub fn seal_with(
    cipher: &SecretBox,
    sender: &DiscoPublicKey,
    nonce: [u8; 24],
    len: usize,
    init: impl FnOnce(&mut [u8]),
) -> Vec<u8> {
    let mut result = vec![0; HEADER + TAG_LEN + len];
    seal_into(&mut result, cipher, sender, nonce, init);
    result
}
pub(crate) fn seal_into(
    result: &mut [u8],
    cipher: &SecretBox,
    sender: &DiscoPublicKey,
    nonce: [u8; 24],
    init: impl FnOnce(&mut [u8]),
) {
    result[..6].copy_from_slice(MAGIC);
    result[6..38].copy_from_slice(sender.bytes());
    result[38..HEADER].copy_from_slice(&nonce);
    init(&mut result[HEADER + TAG_LEN..]);
    let tag = cipher.seal_detached(&nonce, &mut result[HEADER + TAG_LEN..]);
    result[HEADER..HEADER + TAG_LEN].copy_from_slice(&tag);
}

pub fn claimed_sender(data: &[u8]) -> Option<&[u8; 32]> {
    if data.len() < HEADER + TAG_LEN + 2 || &data[..6] != MAGIC {
        return None;
    }
    data[6..38].try_into().ok()
}

#[cfg(test)]
pub fn open<'a>(local: &DiscoKeyPair, data: &'a mut [u8]) -> Option<(DiscoPublicKey, &'a [u8])> {
    let sender =
        ermine_crypto::keys::Export::<DiscoPublicKey>::from_bytes(*claimed_sender(data)?).import();
    let payload = open_with(&box_for(local, &sender)?, data)?;
    Some((sender, payload))
}

pub fn open_with<'a>(cipher: &SecretBox, data: &'a mut [u8]) -> Option<&'a [u8]> {
    claimed_sender(data)?;
    let nonce: [u8; 24] = data[38..HEADER].try_into().ok()?;
    let tag: [u8; TAG_LEN] = data[HEADER..HEADER + TAG_LEN].try_into().ok()?;
    let payload = &mut data[HEADER + TAG_LEN..];
    cipher.open_detached(&nonce, payload, &tag).ok()?;
    if payload[1] != 0 {
        return None;
    }
    Some(payload)
}

pub fn random(bytes: &mut [u8]) -> Result<()> {
    #[cfg(test)]
    if ENTROPY_FAILURE.with(std::cell::Cell::get) {
        return Err(DiscoveryError::Random("injected".into()));
    }
    ermine_crypto::random::fill(bytes).map_err(|error| DiscoveryError::Random(error.to_string()))
}

pub fn nonce() -> Result<[u8; 24]> {
    let mut n = [0; 24];
    random(&mut n)?;
    Ok(n)
}

#[cfg(test)]
thread_local! { static ENTROPY_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
#[cfg(test)]
pub(crate) fn failing_entropy<T>(run: impl FnOnce() -> T) -> T {
    let old = ENTROPY_FAILURE.with(|flag| flag.replace(true));
    let out = run();
    ENTROPY_FAILURE.with(|flag| flag.set(old));
    out
}
#[cfg(test)]
pub(crate) fn peer(key: NodeKey, disco: DiscoPublicKey, home: u16) -> ermine_control::Peer {
    ermine_control::Peer {
        public_key: key,
        disco_key: Some(disco),
        home_derp: Some(home),
        ..Default::default()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    type TestResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;
    use ermine_crypto::keys::{Export, NodePrivateKey};

    type Sent = Vec<(NodeKey, Vec<u8>, SocketAddr)>;

    fn test_discovery(disco_key: DiscoKeyPair, node: NodePublicKey) -> Discovery {
        Discovery::new(
            Arc::new(Identity::new(NodePrivateKey::random(), disco_key)),
            node,
        )
    }

    fn node(bytes: [u8; 32]) -> NodeKey {
        Export::<NodePublicKey>::from_bytes(bytes).import()
    }

    fn peer(
        node: NodeKey,
        disco: DiscoPublicKey,
        endpoints: &[SocketAddr],
    ) -> ermine_control::Peer {
        ermine_control::Peer {
            endpoints: endpoints.to_vec(),
            ..super::peer(node, disco, 900)
        }
    }

    fn collect(out: &mut Sent) -> impl FnMut(&NodeKey, &[u8], SocketAddr) + '_ {
        |key, bytes, to| out.push((*key, bytes.to_vec(), to))
    }

    struct Pair {
        a: Discovery,
        b: Discovery,
        a_node: NodeKey,
        b_node: NodeKey,
        a_addr: SocketAddr,
        b_addr: SocketAddr,
    }

    fn pair() -> TestResult<Pair> {
        let a_keys = DiscoKeyPair::random();
        let b_keys = DiscoKeyPair::random();
        let a_node = NodePrivateKey::random().public_key();
        let b_node = NodePrivateKey::random().public_key();
        let a_addr: SocketAddr = "192.0.2.1:41641".parse()?;
        let b_addr: SocketAddr = "192.0.2.2:41641".parse()?;
        let mut a = test_discovery(a_keys.clone(), a_node);
        let mut b = test_discovery(b_keys.clone(), b_node);
        a.update(&[peer(b_node, b_keys.public(), &[b_addr])]);
        b.update(&[peer(a_node, a_keys.public(), &[a_addr])]);
        let now = Instant::now();
        a.note_tx(&b_node, 1, now);
        b.note_tx(&a_node, 1, now);
        Ok(Pair {
            a,
            b,
            a_node,
            b_node,
            a_addr,
            b_addr,
        })
    }

    #[test]
    fn newer_handshakes_move_learned_homes_but_keep_advertised_homes() -> TestResult<()> {
        let Pair {
            mut a,
            b_node,
            b_addr,
            ..
        } = pair()?;
        let disco = a.peers.get(&b_node).ok_or("peer")?.disco;
        let mut spec = peer(b_node, disco, &[b_addr]);
        spec.home_derp = None;
        a.update(&[spec.clone()]);
        let now = Instant::now();
        for home in [901, 902] {
            assert_eq!(
                a.handshake(&b_node, ermine_derp::synthetic(home), now),
                Path::Derp(home)
            );
        }
        spec.home_derp = Some(903);
        a.update(&[spec]);
        assert_eq!(
            a.handshake(&b_node, ermine_derp::synthetic(904), now),
            Path::Derp(903)
        );
        Ok(())
    }

    #[test]
    fn update_drops_removed_peers_and_keeps_state_of_kept_ones() -> TestResult<()> {
        let Pair {
            mut a,
            b_node,
            b_addr,
            ..
        } = pair()?;
        let keys = DiscoKeyPair::random();
        let other = node([9; 32]);
        let b_disco = a.peers.get(&b_node).ok_or("peer")?.disco;
        a.update(&[
            peer(b_node, b_disco, &[b_addr]),
            peer(other, keys.public(), &[]),
        ]);
        a.note_tx(&b_node, 7, Instant::now());
        let index = |a: &Discovery| with_disco(&a.by_disco, &keys.public()).first().map(|e| e.1);
        assert_eq!(index(&a), Some(other));
        a.update(&[peer(b_node, b_disco, &[b_addr])]);
        assert!(!a.peers.contains_key(&other));
        assert_eq!(a.by_disco.len(), 1);
        assert_eq!(index(&a), None);
        let kept = a.peers.get(&b_node).and_then(Peer::live).ok_or("kept")?;
        assert_eq!(kept.tx_seen, 7);
        let mut no_disco = peer(b_node, b_disco, &[]);
        no_disco.disco_key = None;
        a.update(&[no_disco]);
        assert!(a.peers.is_empty() && a.by_disco.is_empty());
        Ok(())
    }

    #[test]
    fn removed_and_readded_candidate_rejects_the_old_pong() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            b_node,
            a_addr,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let mut sent = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut sent))?;
        let (_, mut ping, _) = sent.into_iter().find(|s| s.2 == b_addr).ok_or("ping")?;
        let mut replies = Sent::new();
        b.receive(&mut ping, a_addr, now, &mut collect(&mut replies))?;
        let mut reply = replies.pop().ok_or("pong")?.1;
        let disco = a.peers.get(&b_node).ok_or("peer")?.disco;
        a.update(&[peer(b_node, disco, &[])]);
        a.update(&[peer(b_node, disco, &[b_addr])]);
        a.receive(&mut reply, b_addr, now, &mut |_, _, _| {})?;
        assert!(!matches!(a.path(&b_node), Path::Direct(_)));
        Ok(())
    }

    #[test]
    fn user_ping_survives_background_probe_eviction_and_refuses_overflow() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            b_node,
            a_addr,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let mut sent = Sent::new();
        let id = a
            .user_ping(b_node, b_addr, now, &mut collect(&mut sent))?
            .ok_or("id")?;
        let mut request = sent.pop().ok_or("ping")?.1;
        let mut replies = Sent::new();
        b.receive(&mut request, a_addr, now, &mut collect(&mut replies))?;
        for _ in 0..=PENDING {
            let local = a.local.disco_key();
            let peer = a.peers.get_mut(&b_node).ok_or("peer")?;
            let cipher = boxed(&peer.cipher, local, &peer.disco).ok_or("box")?;
            let State::Live(live) = &mut peer.state else {
                return Err("idle".into());
            };
            super::ping((local, &a.node, cipher), live, b_addr, now)?;
        }
        a.receive(
            &mut replies[0].1,
            b_addr,
            now + Duration::from_millis(1),
            &mut |_, _, _| {},
        )?;
        assert_eq!(a.user_result(id, false), Some(Duration::from_millis(1)));
        for _ in 0..USER_PINGS {
            assert!(
                a.user_ping(b_node, b_addr, now, &mut |_, _, _| {})?
                    .is_some()
            );
        }
        assert!(
            a.user_ping(b_node, b_addr, now, &mut |_, _, _| panic!(
                "sent beyond admission"
            ))?
            .is_none()
        );
        Ok(())
    }

    #[test]
    fn ordinary_probes_and_pongs_do_not_allocate() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            b_node,
            a_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let mut ping = [0; HEADER + TAG_LEN + PING_LEN];
        a.probe(b_node, None, now, &mut |_, bytes, _| {
            if bytes.len() == ping.len() {
                ping.copy_from_slice(bytes);
            }
        })?;
        b.receive(&mut ping, a_addr, now, &mut |_, _, _| {})?;
        ermine_core::profile_memory::count_allocations(true);
        let result = a.probe(
            b_node,
            None,
            now + Duration::from_secs(5),
            &mut |_, bytes, _| {
                if bytes.len() == ping.len() {
                    ping.copy_from_slice(bytes);
                }
            },
        );
        let allocations = ermine_core::profile_memory::count_allocations(false);
        result?;
        assert_eq!(allocations, 0);
        ermine_core::profile_memory::count_allocations(true);
        let result = b.receive(&mut ping, a_addr, now, &mut |_, _, _| {});
        let allocations = ermine_core::profile_memory::count_allocations(false);
        result?;
        assert_eq!(allocations, 0);
        Ok(())
    }

    #[test]
    fn a_large_tailnet_is_answered_and_a_flood_is_capped_per_peer() -> TestResult<()> {
        let a_keys = DiscoKeyPair::random();
        let a_node = NodePrivateKey::random().public_key();
        let a_addr: SocketAddr = "192.0.2.1:41641".parse()?;
        let mut a = test_discovery(a_keys.clone(), a_node);
        let mut others = Vec::new();
        let mut map = Vec::new();
        for port in (10_000..).take(RELAY_RECEIVED_PER_SECOND + 1) {
            let keys = DiscoKeyPair::random();
            let node = NodePrivateKey::random().public_key();
            let addr = SocketAddr::from(([198, 51, 100, 1], port));
            let mut d = test_discovery(keys.clone(), node);
            d.update(&[peer(a_node, a_keys.public(), &[a_addr])]);
            map.push(peer(node, keys.public(), &[addr]));
            others.push((d, node, addr));
        }
        a.update(&map);
        let now = Instant::now();
        let ping_from = |d: &mut Discovery| -> TestResult<Vec<u8>> {
            d.user.clear();
            let mut out = Sent::new();
            d.user_ping(a_node, a_addr, now, &mut collect(&mut out))?;
            Ok(out.pop().ok_or("no ping")?.1)
        };
        let mut pongs = Sent::new();
        for (d, _, addr) in &mut others {
            let mut ping = ping_from(d)?;
            a.receive(&mut ping, *addr, now, &mut collect(&mut pongs))?;
        }
        assert_eq!(pongs.len(), others.len());
        pongs.clear();
        let (first, rest) = others.split_at_mut(1);
        let (flooder, _, from) = &mut first[0];
        for _ in 0..=PEER_RECEIVED_PER_SECOND {
            let mut ping = ping_from(flooder)?;
            a.receive(&mut ping, *from, now, &mut collect(&mut pongs))?;
        }
        assert_eq!(pongs.len(), usize::from(PEER_RECEIVED_PER_SECOND) - 1);
        let (other, other_node, other_addr) = &mut rest[0];
        let mut ping = ping_from(other)?;
        pongs.clear();
        a.receive(&mut ping, *other_addr, now, &mut collect(&mut pongs))?;
        assert_eq!(pongs.len(), 1);
        assert_eq!(pongs[0].0, *other_node);
        Ok(())
    }

    fn garbage_from(disco: &DiscoPublicKey) -> Vec<u8> {
        let mut data = vec![0xa5; HEADER + TAG_LEN + 2];
        data[..6].copy_from_slice(MAGIC);
        data[6..38].copy_from_slice(disco.bytes());
        data
    }

    #[test]
    fn forged_senders_cannot_use_up_a_peers_budget() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            a_node,
            b_node,
            a_addr,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let b_disco = b.local.disco_key().public();
        let junk = garbage_from(&b_disco);
        let mut sink = Sent::new();
        for _ in 0..200 {
            a.receive(&mut junk.clone(), b_addr, now, &mut collect(&mut sink))?;
        }
        assert_eq!(sink.len(), 0);
        let mut out = Sent::new();
        b.user_ping(a_node, a_addr, now, &mut collect(&mut out))?;
        let mut ping = out.pop().ok_or("ping")?.1;
        a.receive(&mut ping, b_addr, now, &mut collect(&mut sink))?;
        assert_eq!(sink.len(), 1);
        assert_eq!(sink[0].0, b_node);
        let derp = ermine_derp::synthetic(900);
        let foreign = node([0x42; 32]);
        let mut sink = Sent::new();
        let later = now + Duration::from_secs(2);
        for _ in 0..200 {
            a.receive_from(
                &mut junk.clone(),
                derp,
                Some(&foreign),
                later,
                &mut collect(&mut sink),
            )?;
            a.receive_from(
                &mut junk.clone(),
                derp,
                Some(&b_node),
                later,
                &mut collect(&mut sink),
            )?;
        }
        assert_eq!(sink.len(), 0);
        let mut out = Sent::new();
        b.user_ping(a_node, derp, later, &mut collect(&mut out))?;
        let mut ping = out.pop().ok_or("ping")?.1;
        a.receive_from(
            &mut ping,
            derp,
            Some(&b_node),
            later,
            &mut collect(&mut sink),
        )?;
        assert_eq!(sink.len(), 1);
        Ok(())
    }

    #[test]
    fn replayed_pings_do_not_block_a_peers_own_messages() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            a_node,
            b_node,
            a_addr,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let stranger: SocketAddr = "203.0.113.66:9".parse()?;
        let mut out = Sent::new();
        b.user_ping(a_node, a_addr, now, &mut collect(&mut out))?;
        let captured = out.pop().ok_or("ping")?.1;
        let mut sink = Sent::new();
        let mut flood = |a: &mut Discovery, at| -> TestResult<()> {
            for _ in 0..200 {
                a.receive(&mut captured.clone(), stranger, at, &mut collect(&mut sink))?;
            }
            Ok(())
        };
        flood(&mut a, now)?;
        a.user_ping(b_node, b_addr, now, &mut collect(&mut out))?;
        let mut ping = out.pop().ok_or("ping")?.1;
        b.receive(&mut ping, a_addr, now, &mut collect(&mut out))?;
        let mut reply = out.pop().ok_or("pong")?.1;
        a.receive(&mut reply, b_addr, now, &mut |_, _, _| ())?;
        assert_eq!(a.path(&b_node), Path::Direct(b_addr));
        let later = now + Duration::from_secs(2);
        flood(&mut a, later)?;
        out.clear();
        b.user_ping(a_node, a_addr, later, &mut collect(&mut out))?;
        let mut ping = out.pop().ok_or("ping")?.1;
        out.clear();
        a.receive(&mut ping, b_addr, later, &mut collect(&mut out))?;
        assert_eq!(out.len(), 1);
        Ok(())
    }

    #[test]
    fn forged_relay_server_frames_do_not_block_a_challenge() -> TestResult<()> {
        let Pair { mut a, .. } = pair()?;
        let server_keys = DiscoKeyPair::random();
        let server_node = node([0x33; 32]);
        let spec = peer(server_node, server_keys.public(), &[]);
        let caps = ermine_control::shared::RelayCaps {
            client: true,
            servers: vec![server_node],
            ..Default::default()
        };
        a.relay_update(&caps, &[spec]);
        a.peers.clear();
        a.by_disco.clear();
        let now = Instant::now();
        let junk = garbage_from(&server_keys.public());
        for _ in 0..(RELAY_RECEIVED_PER_SECOND * 2) {
            a.receive(
                &mut junk.clone(),
                "192.0.2.50:4000".parse()?,
                now,
                &mut |_, _, _| {},
            )?;
        }
        assert_eq!(a.received, 0);
        let mut frame = seal(
            &server_keys,
            &a.local.disco_key().public(),
            [1; 24],
            2,
            |out| out.copy_from_slice(&[99, 0]),
        )?;
        a.receive(
            &mut frame,
            "192.0.2.50:4000".parse()?,
            now,
            &mut |_, _, _| {},
        )?;
        assert_eq!(a.received, 1);
        assert_eq!(a.relay.boxes(), 1);
        a.relay_update(&ermine_control::shared::RelayCaps::default(), &[]);
        assert_eq!(a.relay.boxes(), 0);
        Ok(())
    }

    fn cmm_count(out: &Sent) -> usize {
        out.iter()
            .filter(|(_, _, to)| ermine_derp::region_of(*to).is_some())
            .count()
    }

    #[test]
    fn call_me_maybe_waits_for_fresh_endpoints() -> TestResult<()> {
        let Pair {
            mut a,
            b_node,
            a_addr,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let old = now
            .checked_sub(crate::paths::ENDPOINTS_FRESH + Duration::from_secs(5))
            .ok_or("clock")?;
        a.set_local_endpoints(&[a_addr], Some(old));
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        assert!(out.iter().any(|(_, _, to)| *to == b_addr));
        assert_eq!(cmm_count(&out), 0);
        assert!(a.take_refresh());
        assert!(!a.take_refresh());
        assert_eq!(a.next_due(now), Some(now + CALL_ME_MAYBE_WAIT));
        let mut out = Sent::new();
        a.probe(
            b_node,
            None,
            now + Duration::from_secs(1),
            &mut collect(&mut out),
        )?;
        assert_eq!(cmm_count(&out), 0);
        let fresh = now + Duration::from_secs(2);
        a.set_local_endpoints(&[a_addr], Some(fresh));
        assert_eq!(a.next_due(fresh), Some(fresh));
        a.probe(b_node, None, fresh, &mut collect(&mut out))?;
        assert_eq!(cmm_count(&out), 1);
        let mut out = Sent::new();
        a.probe(
            b_node,
            None,
            fresh + Duration::from_millis(1),
            &mut collect(&mut out),
        )?;
        assert_eq!(cmm_count(&out), 0);
        assert!(!a.take_refresh());
        let Pair { mut a, b_node, .. } = pair()?;
        a.set_local_endpoints(&[a_addr], None);
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        assert_eq!(cmm_count(&out), 1);
        assert!(!a.take_refresh());
        Ok(())
    }

    #[test]
    fn call_me_maybe_waits_while_no_endpoint_is_known() -> TestResult<()> {
        let Pair {
            mut a,
            b_node,
            a_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        // An address change withdraws the endpoints a moment after a round.
        a.set_local_endpoints(&[], Some(now));
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        assert_eq!(cmm_count(&out), 0);
        assert!(a.take_refresh());
        let fresh = now + Duration::from_secs(1);
        a.set_local_endpoints(&[a_addr], Some(fresh));
        a.probe(b_node, None, fresh, &mut collect(&mut out))?;
        assert_eq!(cmm_count(&out), 1);
        Ok(())
    }

    #[test]
    fn call_me_maybe_goes_anyway_after_the_wait() -> TestResult<()> {
        let Pair {
            mut a,
            b_node,
            a_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let old = now
            .checked_sub(crate::paths::ENDPOINTS_FRESH + Duration::from_secs(5))
            .ok_or("clock")?;
        a.set_local_endpoints(&[a_addr], Some(old));
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        assert_eq!(cmm_count(&out), 0);
        let mut out = Sent::new();
        let after = now + CALL_ME_MAYBE_WAIT;
        a.probe(b_node, None, after, &mut collect(&mut out))?;
        assert_eq!(cmm_count(&out), 1);
        assert_eq!(a.next_due(after).filter(|t| *t <= after), None);
        Ok(())
    }

    #[test]
    fn wire_format_matches_upstream() -> TestResult<()> {
        let sender =
            ermine_crypto::keys::Export::<ermine_crypto::keys::DiscoPrivateKey>::from_bytes(
                [7; 32],
            )
            .import();
        let recipient =
            ermine_crypto::keys::Export::<ermine_crypto::keys::DiscoPrivateKey>::from_bytes(
                [9; 32],
            )
            .import();
        let local = DiscoKeyPair::from_bytes(*sender.bytes());
        let node = node([3; 32]);
        let mut payload = vec![1, 0];
        payload.extend_from_slice(&[4; 12]);
        payload.extend_from_slice(node.export().as_bytes());
        let ours = seal(
            &local,
            &recipient.public_key(),
            [5; 24],
            payload.len(),
            |out| out.copy_from_slice(&payload),
        )?;
        // Generated independently using ts_disco_protocol 0.6.1.
        let upstream = [
            84, 83, 240, 159, 146, 172, 19, 190, 79, 234, 234, 242, 4, 199, 253, 51, 88, 252, 156,
            0, 114, 24, 129, 209, 116, 39, 129, 40, 34, 126, 198, 116, 243, 127, 127, 233, 123,
            109, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 81, 65,
            210, 222, 218, 151, 176, 218, 4, 110, 75, 140, 132, 12, 142, 149, 238, 173, 177, 171,
            90, 156, 99, 83, 219, 110, 121, 39, 4, 159, 244, 74, 177, 125, 125, 44, 139, 24, 103,
            213, 81, 88, 249, 148, 159, 123, 140, 245, 177, 229, 81, 206, 111, 148, 109, 178, 180,
            115, 55, 7, 75, 48,
        ];
        assert_eq!(ours, upstream);
        Ok(())
    }

    #[test]
    fn call_me_maybe_layout_matches_disco_go() -> TestResult<()> {
        // disco.go CallMeMaybe.AppendMarshal: 16-byte IP (v4-mapped) + BE port.
        let mut out = [0; 2 * ENDPOINT_LEN];
        encode_endpoint(&mut out[..18], "192.0.2.7:41641".parse()?);
        encode_endpoint(&mut out[18..], "[2001:db8::1]:9".parse()?);
        let mut expected = vec![0; 10];
        expected.extend_from_slice(&[0xff, 0xff, 192, 0, 2, 7, 0xa2, 0xa9]);
        expected.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        expected.extend_from_slice(&[0; 11]);
        expected.extend_from_slice(&[1, 0, 9]);
        assert_eq!(out.to_vec(), expected);
        assert_eq!(
            decode_endpoint(&out[..18]),
            Some("192.0.2.7:41641".parse()?)
        );
        assert_eq!(decode_endpoint(&[0; 18]), None);
        Ok(())
    }

    #[test]
    fn ping_pong_promotes_direct_path() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            b_node,
            a_addr,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let mut out = Sent::new();
        assert_eq!(a.probe(b_node, None, now, &mut collect(&mut out))?, None);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].2, b_addr);
        assert_eq!(out[1].2, ermine_derp::synthetic(900));
        let mut replies = Sent::new();
        assert!(
            b.receive(&mut out[0].1, a_addr, now, &mut collect(&mut replies))?
                .is_none()
        );
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].2, a_addr);
        let changed = a.receive(
            &mut replies[0].1.clone(),
            b_addr,
            now,
            &mut collect(&mut Sent::new()),
        )?;
        assert!(matches!(changed, Some((k, Path::Direct(addr))) if k == b_node && addr == b_addr));
        assert_eq!(a.path(&b_node), Path::Direct(b_addr));
        assert!(
            a.receive(
                &mut replies[0].1,
                b_addr,
                now,
                &mut collect(&mut Sent::new())
            )?
            .is_none()
        );
        let later = now + crate::paths::TRUST + Duration::from_secs(11);
        let mut sink = Sent::new();
        assert_eq!(
            a.probe(b_node, None, later, &mut collect(&mut sink))?,
            Some(Path::Derp(900))
        );
        Ok(())
    }

    #[test]
    fn a_user_ping_keeps_an_idle_peer_probed() -> TestResult<()> {
        let Pair {
            mut a,
            b_node,
            b_addr,
            ..
        } = pair()?;
        let t = Instant::now() + SESSION_ACTIVE;
        let mut out = Sent::new();
        a.user_ping(b_node, b_addr, t, &mut collect(&mut out))?;
        a.probe(b_node, None, t, &mut collect(&mut out))?;
        out.clear();
        a.probe(
            b_node,
            None,
            t + Duration::from_secs(6),
            &mut collect(&mut out),
        )?;
        assert!(out.iter().any(|(_, _, to)| *to == b_addr));
        out.clear();
        a.probe(
            b_node,
            None,
            t + SESSION_ACTIVE + Duration::from_secs(1),
            &mut collect(&mut out),
        )?;
        a.probe(
            b_node,
            None,
            t + SESSION_ACTIVE + Duration::from_secs(10),
            &mut collect(&mut out),
        )?;
        assert!(out.is_empty(), "idle again once the session lapses");
        Ok(())
    }

    #[test]
    fn user_ping_reports_rtt_over_udp_and_derp() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            a_addr,
            b_addr,
            b_node,
            ..
        } = pair()?;
        let now = Instant::now();
        for (to, from) in [(b_addr, a_addr), (ermine_derp::synthetic(900), a_addr)] {
            let mut out = Sent::new();
            let id = a
                .user_ping(b_node, to, now, &mut collect(&mut out))?
                .ok_or("no peer")?;
            assert_eq!((out.len(), out[0].2), (1, to));
            assert_eq!(a.user_result(id, false), None);
            let mut replies = Sent::new();
            b.receive(&mut out[0].1, from, now, &mut collect(&mut replies))?;
            let rtt = Duration::from_millis(3);
            a.receive(
                &mut replies[0].1,
                b_addr,
                now + rtt,
                &mut collect(&mut Sent::new()),
            )?;
            assert_eq!(a.user_result(id, false), Some(rtt));
            assert_eq!(a.user_result(id, true), None);
        }
        let mut sink = Sent::new();
        let mut first = None;
        for _ in 0..=USER_PINGS {
            let id = a.user_ping(b_node, b_addr, now, &mut collect(&mut sink))?;
            first = first.or(id);
        }
        assert_eq!(a.user.len(), USER_PINGS);
        assert!(
            a.user_ping(node([0x55; 32]), b_addr, now, &mut collect(&mut sink))?
                .is_none()
        );
        assert_eq!(a.user_result(first.ok_or("id")?, true), None);
        Ok(())
    }

    #[test]
    fn a_packet_waiting_on_the_handshake_starts_pings() -> TestResult<()> {
        let keys = DiscoKeyPair::random();
        let b_node = NodePrivateKey::random().public_key();
        let b_addr: SocketAddr = "192.0.2.2:41641".parse()?;
        let mut a = test_discovery(keys, NodePrivateKey::random().public_key());
        a.update(&[peer(b_node, DiscoKeyPair::random().public(), &[b_addr])]);
        let now = Instant::now();
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        assert!(out.is_empty(), "an idle peer is quiet");
        a.wake(&b_node, now);
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        assert!(out.iter().any(|(k, _, to)| *k == b_node && *to == b_addr));
        Ok(())
    }

    #[test]
    fn steady_call_me_maybe_does_not_silence_our_own() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            a_node,
            b_node,
            a_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let derp = ermine_derp::synthetic(900);
        a.set_local_endpoints(&[a_addr], None);
        b.set_local_endpoints(&["192.0.2.2:41641".parse()?], None);
        let mut first = Sent::new();
        b.probe(a_node, None, now, &mut collect(&mut first))?;
        assert!(first.iter().any(|(_, _, to)| *to == derp));
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        let cmm = out.pop().ok_or("no CallMeMaybe")?;
        let mut told = 0;
        for at in [5, 10, 15, 20] {
            let mut sent = Sent::new();
            let at = now + Duration::from_secs(at);
            b.receive(&mut cmm.1.clone(), derp, at, &mut collect(&mut sent))?;
            told += sent.iter().filter(|(_, _, to)| *to == derp).count();
        }
        assert_eq!(told, 2);
        Ok(())
    }

    #[test]
    fn pongs_match_for_a_full_table_over_two_rounds() -> TestResult<()> {
        const { assert!(PENDING >= 2 * crate::paths::SLOTS) };
        let Pair {
            mut a,
            b_node,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let local = a.local.disco_key();
        let peer = a.peers.get_mut(&b_node).ok_or("peer")?;
        let cipher = boxed(&peer.cipher, local, &peer.disco).ok_or("box")?;
        let State::Live(live) = &mut peer.state else {
            return Err("idle".into());
        };
        let sender = (local, &a.node, cipher);
        let first = prepare_ping(sender, &live.paths, b_addr, now)?.1.tx;
        for _ in 0..PENDING {
            super::ping(sender, live, b_addr, now)?;
        }
        let oldest = live.pending.first().ok_or("none tracked")?.tx;
        assert_eq!(live.pending.len(), PENDING);
        super::ping(sender, live, b_addr, now)?;
        assert_eq!(live.pending.len(), PENDING);
        assert!(live.pending.iter().all(|s| s.tx != oldest && s.tx != first));
        let late = now + PROBE_LIFETIME + Duration::from_secs(1);
        super::ping(sender, live, b_addr, late)?;
        assert_eq!(live.pending.len(), 1);
        assert!(live.pending.capacity() >= PENDING_KEPT);
        let later = late + PROBE_LIFETIME + Duration::from_secs(1);
        super::ping(sender, live, b_addr, later)?;
        assert!(live.pending.capacity() < PENDING);
        Ok(())
    }

    fn many(count: usize, endpoints: &[SocketAddr]) -> Vec<ermine_control::Peer> {
        (1..=count)
            .map(|i| {
                let mut key = [0; 32];
                key[..8].copy_from_slice(&(i as u64).to_le_bytes());
                let mut disco = key;
                disco[31] = 0x40;
                let disco = Export::<DiscoPublicKey>::from_bytes(disco).import();
                peer(node(key), disco, endpoints)
            })
            .collect()
    }

    fn table_bytes<K, V>(map: &HashMap<K, V>) -> usize {
        (map.capacity() * 8).div_ceil(7).next_power_of_two() * (size_of::<(K, V)>() + 1)
    }

    #[test]
    fn a_peer_never_talked_to_is_small_and_costs_no_tick() -> TestResult<()> {
        const PEERS: usize = 1024;
        let endpoints: Vec<SocketAddr> = (1..=4)
            .map(|i| SocketAddr::from(([192, 0, 2, i], 41641)))
            .collect();
        let specs = many(PEERS, &endpoints);
        let mut a = test_discovery(DiscoKeyPair::random(), node([0xa1; 32]));
        ermine_core::profile_memory::count_allocations(true);
        a.update(&specs);
        let allocations = ermine_core::profile_memory::count_allocations(false);
        assert!(allocations <= PEERS as u64 + 3, "{allocations}");
        assert!(a.peers.values().all(|p| p.live().is_none()));
        let index = a.by_disco.capacity() * size_of::<(DiscoPublicKey, NodeKey)>();
        let lists = PEERS * endpoints.len() * size_of::<SocketAddr>();
        let idle = (table_bytes(&a.peers) + index + lists) / PEERS;
        let sent = size_of::<super::Sent>();
        let live = size_of::<Live>() + PENDING_KEPT * sent;
        println!(
            "disco sizes: Peer {} B, Live {} B (+{} B of pings), PeerPaths {} B, Candidate {} B, \
             Sent {} B; per idle peer of {PEERS} with {} endpoints {idle} B",
            size_of::<Peer>(),
            size_of::<Live>(),
            PENDING_KEPT * sent,
            size_of::<PeerPaths>(),
            size_of::<crate::paths::Candidate>(),
            sent,
            endpoints.len(),
        );
        assert!(size_of::<Peer>() <= 96);
        assert!(idle <= 512, "{idle}");
        assert!(live <= 3200, "{live}");
        let now = Instant::now();
        assert!(a.schedule.awake.is_empty() && a.schedule.sleeping.is_empty());
        assert_eq!(a.next_due(now), None);
        assert!(!a.sent_within(Duration::from_secs(300), now));
        for spec in &specs {
            a.note_tx(&spec.public_key, 0, now);
            let path = a.probe(spec.public_key, None, now, &mut |_, _, _| {
                panic!("an idle peer was probed")
            })?;
            assert_eq!((path, a.path(&spec.public_key)), (None, Path::None));
            assert_eq!(a.derp_home(&spec.public_key), 900);
        }
        assert!(a.peers.values().all(|p| p.live().is_none()));
        let mut ips = Vec::new();
        a.candidate_ips_into(&mut ips);
        assert_eq!(ips.len(), endpoints.len());
        ermine_core::profile_memory::count_allocations(true);
        a.candidate_ips_into(&mut ips);
        assert_eq!(ermine_core::profile_memory::count_allocations(false), 0);
        assert_eq!(ips.len(), endpoints.len());
        let key = specs[7].public_key;
        a.note_tx(&key, 1, now);
        assert_eq!(a.peers.values().filter(|p| p.live().is_some()).count(), 1);
        assert_eq!(a.schedule.awake.len(), 1);
        let mut out = Sent::new();
        a.probe(key, None, now, &mut collect(&mut out))?;
        let pinged: Vec<SocketAddr> = out.iter().map(|(_, _, to)| *to).collect();
        assert!(endpoints.iter().all(|e| pinged.contains(e)), "{pinged:?}");
        assert!(a.sent_within(Duration::from_secs(300), now));
        ermine_core::profile_memory::count_allocations(true);
        a.update(&specs);
        // Only for the live peer.
        assert_eq!(ermine_core::profile_memory::count_allocations(false), 2);
        assert!(a.peers.get(&key).is_some_and(|p| p.live().is_some()));
        a.update(&specs[..7]);
        assert!(a.schedule.awake.is_empty() && a.schedule.sleeping.is_empty());
        assert!(!a.sent_within(Duration::from_secs(300), now));
        Ok(())
    }

    #[test]
    fn a_peer_gone_quiet_sleeps_until_its_deadline_or_an_event() -> TestResult<()> {
        let Pair {
            mut a,
            b_node,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        assert!(!out.is_empty() && a.schedule.awake.contains(&b_node));
        let quiet = now + SESSION_ACTIVE + Duration::from_secs(1);
        a.note_pong(&b_node, b_addr, quiet);
        let refuse = &mut |_: &NodeKey, _: &[u8], _: SocketAddr| panic!("a quiet peer was probed");
        a.probe(b_node, None, quiet, refuse)?;
        let trust_ends = quiet + crate::paths::TRUST + Duration::from_millis(1);
        assert!(a.schedule.awake.is_empty());
        assert_eq!(a.schedule.sleeping.first(), Some(&(trust_ends, b_node)));
        assert_eq!(a.next_due(quiet), Some(trust_ends));
        let early = quiet + Duration::from_secs(10);
        assert_eq!(a.probe(b_node, None, early, refuse)?, None);
        assert_eq!(a.path(&b_node), Path::Direct(b_addr));
        assert_eq!(a.next_due(early), Some(trust_ends));
        assert_eq!(
            a.probe(b_node, None, trust_ends, refuse)?,
            Some(Path::Derp(900))
        );
        assert!(a.schedule.awake.is_empty() && a.schedule.sleeping.is_empty());
        let later = trust_ends + Duration::from_secs(3600);
        assert_eq!(a.next_due(later), None);
        assert_eq!(a.probe(b_node, None, later, refuse)?, None);
        a.note_tx(&b_node, 2, later);
        assert!(a.schedule.awake.contains(&b_node));
        let mut out = Sent::new();
        a.probe(b_node, None, later, &mut collect(&mut out))?;
        assert!(out.iter().any(|(_, _, to)| *to == b_addr));
        assert!(a.next_due(later).is_some_and(|at| at > later));
        Ok(())
    }

    #[test]
    fn a_dead_path_is_left_in_time_when_ticks_are_a_second_apart() -> TestResult<()> {
        let ms = Duration::from_millis;
        for lead in (0..1000).step_by(50) {
            let Pair {
                mut a,
                b_node,
                b_addr,
                ..
            } = pair()?;
            let heard = Instant::now();
            a.note_pong(&b_node, b_addr, heard);
            let mut now = heard + ms(lead);
            let mut tx = 1;
            while a.path(&b_node) == Path::Direct(b_addr) {
                tx += 1;
                a.upkeep(b_node, tx, None, now, &mut |_, _, _| ())?;
                let after = now.saturating_duration_since(heard);
                assert!(after <= ms(3250), "{lead} ms: {after:?}");
                // As the engine's loop with traffic.
                let due = a.next_due(now).ok_or("no deadline")?;
                now = due.min(now + ms(1000)).max(now + ms(250));
            }
            assert!(now.saturating_duration_since(heard) >= ms(3000));
        }
        Ok(())
    }

    #[test]
    fn upkeep_probes_a_peer_with_work_and_only_reads_a_resting_one() -> TestResult<()> {
        let Pair {
            mut a,
            b_node,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let mut out = Sent::new();
        a.upkeep(b_node, 0, None, now, &mut collect(&mut out))?;
        assert!(out.iter().any(|(_, _, to)| *to == b_addr));
        let quiet = now + SESSION_ACTIVE + Duration::from_secs(1);
        a.note_pong(&b_node, b_addr, quiet);
        let refuse = &mut |_: &NodeKey, _: &[u8], _: SocketAddr| panic!("a quiet peer was probed");
        a.upkeep(b_node, 0, None, quiet, refuse)?;
        assert!(a.schedule.awake.is_empty());
        let early = quiet + Duration::from_secs(10);
        let read = a.upkeep(b_node, 0, None, early, refuse)?;
        assert_eq!(read, (Path::Direct(b_addr), a.lapsed(&b_node)));
        assert!(a.schedule.awake.is_empty());
        let trust_ends = quiet + crate::paths::TRUST + Duration::from_millis(1);
        let demoted = a.upkeep(b_node, 0, None, trust_ends, refuse)?;
        assert_eq!(demoted.0, Path::Derp(900));
        let later = trust_ends + Duration::from_secs(3600);
        let mut out = Sent::new();
        let roused = a.upkeep(b_node, 2, None, later, &mut collect(&mut out))?;
        assert!(out.iter().any(|(_, _, to)| *to == b_addr));
        assert!(a.schedule.awake.contains(&b_node));
        assert_eq!(roused, (a.path(&b_node), a.lapsed(&b_node)));
        let unknown = a.upkeep(node([0xee; 32]), 2, None, later, refuse)?;
        assert_eq!(unknown, (Path::None, None));
        Ok(())
    }

    #[test]
    fn a_pong_reaches_the_node_it_answers_when_two_share_a_disco_key() -> TestResult<()> {
        let a_keys = DiscoKeyPair::random();
        let b_keys = DiscoKeyPair::random();
        let a_node = node([0xa1; 32]);
        let a_addr: SocketAddr = "192.0.2.1:41641".parse()?;
        let mut a = test_discovery(a_keys.clone(), a_node);
        let mut b = test_discovery(b_keys.clone(), node([0xb1; 32]));
        b.update(&[peer(a_node, a_keys.public(), &[a_addr])]);
        let nodes = [node([0xb1; 32]), node([0xb2; 32])];
        let addrs: [SocketAddr; 2] = ["192.0.2.2:41641".parse()?, "192.0.2.3:41641".parse()?];
        a.update(&[
            peer(nodes[0], b_keys.public(), &addrs[..1]),
            peer(nodes[1], b_keys.public(), &addrs[1..]),
        ]);
        assert_eq!(with_disco(&a.by_disco, &b_keys.public()).len(), 2);
        let now = Instant::now();
        for (key, addr) in nodes.into_iter().zip(addrs) {
            a.note_tx(&key, 1, now);
            let mut out = Sent::new();
            a.probe(key, None, now, &mut collect(&mut out))?;
            let mut request = out
                .into_iter()
                .find(|(_, _, to)| *to == addr)
                .ok_or("no ping")?
                .1;
            let mut replies = Sent::new();
            b.receive(&mut request, a_addr, now, &mut collect(&mut replies))?;
            let mut reply = replies.pop().ok_or("no pong")?.1;
            let action = a.receive(&mut reply, addr, now, &mut |_, _, _| {})?;
            assert!(matches!(action, Some((k, Path::Direct(to))) if k == key && to == addr));
        }
        Ok(())
    }

    #[test]
    fn derp_ping_and_call_me_maybe_reach_new_endpoints() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            a_node,
            b_node,
            ..
        } = pair()?;
        let now = Instant::now();
        let derp = ermine_derp::synthetic(900);
        let hidden: SocketAddr = "[2001:db8::7]:41641".parse()?;
        a.set_local_endpoints(&[hidden], None);
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        let mut cmm = out.pop().ok_or("no CallMeMaybe")?;
        let mut sink = Sent::new();
        assert!(
            b.receive(&mut cmm.1.clone(), hidden, now, &mut collect(&mut sink))?
                .is_none()
        );
        assert_eq!(sink.len(), 0);
        let mut pings = Sent::new();
        b.receive(
            &mut cmm.1,
            derp,
            now + Duration::from_millis(1),
            &mut collect(&mut pings),
        )?;
        assert!(pings.iter().any(|(k, _, to)| *k == a_node && *to == hidden));
        let mut out = Sent::new();
        a.probe(
            b_node,
            None,
            now + Duration::from_secs(5),
            &mut collect(&mut out),
        )?;
        let mut replies = Sent::new();
        let changed = b.receive(&mut out[0].1, derp, now, &mut collect(&mut replies))?;
        assert!(changed.is_none());
        assert_eq!(b.path(&a_node), Path::Derp(900));
        assert_eq!(replies[0].2, derp);
        Ok(())
    }

    #[test]
    fn peers_with_unknown_endpoints_still_find_a_direct_path() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            a_node,
            b_node,
            a_addr,
            b_addr,
        } = pair()?;
        let a_disco = a.local.disco_key().public();
        let b_disco = b.local.disco_key().public();
        a.update(&[peer(b_node, b_disco, &[])]);
        b.update(&[peer(a_node, a_disco, &[])]);
        let now = Instant::now();
        let derp = ermine_derp::synthetic(900);
        a.set_local_endpoints(&[a_addr], None);
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        assert_eq!(out.len(), 1, "one CallMeMaybe");
        assert_eq!(out[0].2, derp);
        let mut soon = Sent::new();
        let later = now + Duration::from_secs(1);
        a.probe(b_node, None, later, &mut collect(&mut soon))?;
        assert_eq!(soon.len(), 0);
        let mut pings = Sent::new();
        b.receive(&mut out[0].1, derp, now, &mut collect(&mut pings))?;
        let ping = pings.iter_mut().find(|p| p.2 == a_addr).ok_or("no ping")?;
        let mut replies = Sent::new();
        a.receive(&mut ping.1, b_addr, later, &mut collect(&mut replies))?;
        let mut rest = Sent::new();
        for (_, bytes, to) in &mut replies {
            assert_eq!(*to, b_addr);
            b.receive(bytes, a_addr, later, &mut collect(&mut rest))?;
        }
        assert_eq!(b.path(&a_node), Path::Direct(a_addr));
        Ok(())
    }

    #[test]
    fn call_me_maybe_is_not_answered_with_call_me_maybe() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            a_node,
            b_node,
            a_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let derp = ermine_derp::synthetic(900);
        a.set_local_endpoints(&[a_addr], None);
        b.set_local_endpoints(&["192.0.2.2:41641".parse()?], None);
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        let mut cmm = out.pop().ok_or("no CallMeMaybe")?;
        assert_eq!(cmm.2, derp);
        let mut replies = Sent::new();
        b.receive(&mut cmm.1.clone(), derp, now, &mut collect(&mut replies))?;
        assert_ne!(replies.len(), 0);
        assert!(
            replies
                .iter()
                .all(|(k, _, to)| *k == a_node && *to == a_addr)
        );
        let mut again = Sent::new();
        let later = now + Duration::from_secs(1);
        b.receive(&mut cmm.1, derp, later, &mut collect(&mut again))?;
        assert_ne!(again.len(), 0);
        assert!(again.iter().all(|(_, _, to)| *to == a_addr));
        let mut own = Sent::new();
        b.probe(a_node, None, later, &mut collect(&mut own))?;
        assert_eq!(own.len(), 0);
        Ok(())
    }

    #[test]
    fn rejects_tampering_late_pongs_and_unknown_nodes() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            b_node,
            a_addr,
            b_addr,
            ..
        } = pair()?;
        let now = Instant::now();
        let mut out = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        let mut corrupt = out[0].1.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        let mut replies = Sent::new();
        assert!(
            b.receive(&mut corrupt, a_addr, now, &mut collect(&mut replies))?
                .is_none()
        );
        assert_eq!(replies.len(), 0);
        b.receive(&mut out[0].1, a_addr, now, &mut collect(&mut replies))?;
        let late = now + PROBE_LIFETIME + Duration::from_millis(1);
        assert!(
            a.receive(
                &mut replies[0].1,
                b_addr,
                late,
                &mut collect(&mut Sent::new())
            )?
            .is_none()
        );
        assert_eq!(a.path(&b_node), Path::None);
        let mut c = test_discovery(DiscoKeyPair::random(), node([6; 32]));
        let a_disco = a.local.disco_key().public();
        c.update(&[peer(node([5; 32]), a_disco, &[])]);
        let mut out = Sent::new();
        a.probe(
            b_node,
            None,
            now + Duration::from_secs(5),
            &mut collect(&mut out),
        )?;
        let mut sink = Sent::new();
        assert!(
            c.receive(&mut out[0].1, a_addr, now, &mut collect(&mut sink))?
                .is_none()
        );
        assert_eq!(sink.len(), 0);
        Ok(())
    }

    #[test]
    fn a_rotated_disco_key_replaces_the_cached_box() -> TestResult<()> {
        let Pair {
            mut a,
            b: mut old,
            b_node,
            a_node,
            a_addr,
            b_addr,
        } = pair()?;
        let a_disco = a.local.disco_key().public();
        let now = Instant::now();
        let rotated = DiscoKeyPair::random();
        let mut b = test_discovery(rotated.clone(), b_node);
        b.update(&[peer(a_node, a_disco, &[a_addr])]);
        a.update(&[peer(b_node, rotated.public(), &[b_addr])]);
        let ping_from = |d: &mut Discovery| -> TestResult<Vec<u8>> {
            d.user.clear();
            let mut out = Sent::new();
            d.note_tx(&a_node, 1, now);
            d.probe(a_node, None, now, &mut collect(&mut out))?;
            Ok(out.swap_remove(0).1)
        };
        let mut pongs = Sent::new();
        a.receive(
            &mut ping_from(&mut old)?,
            b_addr,
            now,
            &mut collect(&mut pongs),
        )?;
        assert_eq!(pongs.len(), 0);
        a.receive(
            &mut ping_from(&mut b)?,
            b_addr,
            now,
            &mut collect(&mut pongs),
        )?;
        assert_eq!(pongs.len(), 1);
        let (sender, _) =
            open(&rotated, &mut pongs[0].1).ok_or("pong not sealed to the new key")?;
        assert_eq!(sender, a_disco);
        Ok(())
    }

    #[test]
    fn reject_noncontributory_discovery_key() -> TestResult<()> {
        let local = DiscoKeyPair::random();
        let mut discovery = test_discovery(local, node([1; 32]));
        let weak = Export::<DiscoPublicKey>::from_bytes([0; 32]).import();
        discovery.update(&[peer(node([2; 32]), weak, &["192.0.2.1:1".parse()?])]);
        let mut out = Sent::new();
        let derived = DERIVED.with(std::cell::Cell::get);
        discovery.note_tx(&node([2; 32]), 1, Instant::now());
        discovery.probe(node([2; 32]), None, Instant::now(), &mut collect(&mut out))?;
        let later = Instant::now() + Duration::from_secs(10);
        discovery.probe(node([2; 32]), None, later, &mut collect(&mut out))?;
        assert_eq!(out.len(), 0);
        assert_eq!(DERIVED.with(std::cell::Cell::get) - derived, 1);
        Ok(())
    }

    #[test]
    fn a_peers_box_is_derived_at_first_use_and_again_for_a_new_disco_key() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            b_node,
            a_addr,
            b_addr,
            ..
        } = pair()?;
        assert_eq!(DERIVED.with(std::cell::Cell::get), 0);
        let now = Instant::now();
        let mut out = Vec::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        let ping = out
            .iter()
            .find(|(_, bytes, _)| bytes.starts_with(MAGIC))
            .map(|(_, bytes, _)| bytes.clone())
            .ok_or("no ping")?;
        assert_eq!(DERIVED.with(std::cell::Cell::get), 1);
        let mut pongs = Vec::new();
        b.receive(&mut ping.clone(), a_addr, now, &mut collect(&mut pongs))?;
        b.receive(&mut ping.clone(), a_addr, now, &mut collect(&mut pongs))?;
        assert_eq!(pongs.len(), 2);
        assert_eq!(DERIVED.with(std::cell::Cell::get), 2);
        let rotated = DiscoKeyPair::random();
        a.update(&[peer(b_node, rotated.public(), &[b_addr])]);
        a.note_tx(&b_node, 2, now);
        let mut out = Vec::new();
        a.probe(
            b_node,
            None,
            now + Duration::from_secs(10),
            &mut collect(&mut out),
        )?;
        let ping = out
            .iter()
            .find(|(_, bytes, _)| bytes.starts_with(MAGIC))
            .ok_or("no ping")?;
        assert_eq!(DERIVED.with(std::cell::Cell::get), 3);
        assert!(open(&rotated, &mut ping.1.clone()).is_some());
        Ok(())
    }

    #[test]
    fn the_geneve_o_bit_is_only_valid_on_challenges() -> TestResult<()> {
        use crate::relay::geneve::relay_addr;
        let Pair {
            mut a,
            mut b,
            a_node,
            b_node,
            ..
        } = pair()?;
        let now = Instant::now();
        let mut out = Vec::new();
        a.probe(b_node, None, now, &mut collect(&mut out))?;
        let ping = out
            .iter()
            .find(|(_, bytes, _)| bytes.starts_with(MAGIC))
            .map(|(_, bytes, _)| bytes.clone())
            .ok_or("no ping")?;
        let server: SocketAddr = "192.0.2.50:4000".parse()?;
        let mut replies = Vec::new();
        let mut data = ping.clone();
        b.receive(
            &mut data,
            relay_addr(server, 1, false),
            now,
            &mut collect(&mut replies),
        )?;
        assert_eq!(replies.len(), 1, "a data-path ping gets a pong");
        let mut replies = Vec::new();
        let mut data = ping;
        b.receive(
            &mut data,
            relay_addr(server, 1, true),
            now,
            &mut collect(&mut replies),
        )?;
        assert!(replies.is_empty(), "O=1 is reserved for challenges");
        let _ = a_node;
        Ok(())
    }

    #[test]
    fn a_ping_naming_another_peers_node_key_is_ignored() -> TestResult<()> {
        let Pair {
            a,
            mut b,
            a_node,
            b_node,
            a_addr,
            b_addr,
        } = pair()?;
        let c_keys = DiscoKeyPair::random();
        let c_node = NodePrivateKey::random().public_key();
        let c_addr: SocketAddr = "192.0.2.3:41641".parse()?;
        let now = Instant::now();
        b.update(&[
            peer(a_node, a.local.disco_key().public(), &[a_addr]),
            peer(c_node, c_keys.public(), &[c_addr]),
        ]);
        b.note_tx(&c_node, 1, now);
        for (named, pongs) in [(a_node, 0), (c_node, 1)] {
            let mut c = test_discovery(c_keys.clone(), named);
            c.update(&[peer(b_node, b.local.disco_key().public(), &[b_addr])]);
            c.note_tx(&b_node, 1, now);
            let mut sent = Sent::new();
            c.probe(b_node, None, now, &mut collect(&mut sent))?;
            let (_, mut ping, _) = sent.into_iter().find(|s| s.2 == b_addr).ok_or("ping")?;
            let mut replies = Sent::new();
            b.receive(&mut ping, c_addr, now, &mut collect(&mut replies))?;
            assert_eq!(replies.len(), pongs);
        }
        Ok(())
    }

    #[test]
    fn a_ping_through_another_vpn_is_not_answered() -> TestResult<()> {
        let Pair {
            mut a,
            mut b,
            b_node,
            a_addr,
            b_addr,
            ..
        } = pair()?;
        b.set_nested(&crate::paths::Nested {
            prefixes: vec!["198.18.0.0/15".parse()?],
            ..Default::default()
        });
        let now = Instant::now();
        let mut sent = Sent::new();
        a.probe(b_node, None, now, &mut collect(&mut sent))?;
        let (_, ping, _) = sent.into_iter().find(|s| s.2 == b_addr).ok_or("ping")?;
        for (from, pongs) in [("198.18.0.9:41641".parse()?, 0), (a_addr, 1)] {
            let mut replies = Sent::new();
            b.receive(&mut ping.clone(), from, now, &mut collect(&mut replies))?;
            assert_eq!(replies.len(), pongs, "{from}");
        }
        Ok(())
    }
}
