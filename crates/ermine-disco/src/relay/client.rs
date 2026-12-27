//! Peer relay client: allocate, bind and keep relay paths for peers stuck on DERP.
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::wire::{self, Bind, Endpoint};
use crate::discovery::{DiscoveryError, Send, box_for, nonce, random, seal_with};
use crate::paths::{TRUST, Want};
use crate::relay::geneve;
use ermine_control::Peer;
use ermine_control::shared::RelayCaps;
use ermine_core::health::{self, Warnable};
use ermine_core::small::lock;
use ermine_crypto::keys::{DiscoKeyPair, DiscoPublicKey, ExportableKey, NodePublicKey};
use ermine_crypto::salsa20::SecretBox;

type Result<T> = std::result::Result<T, DiscoveryError>;

const MAX_JOBS: usize = 8;
const MAX_SERVERS: usize = 16;
const MAX_BOXES: usize = MAX_SERVERS + 3 * MAX_JOBS + 8;
// All that an endpoint may carry: a server lists its interfaces before what STUN found.
const MAX_BIND_ADDRS: usize = wire::MAX_ADDRS;
const MAX_OPTIONAL: usize = 4;
const MAX_BACKOFF: usize = 256;
pub(crate) const DERP_ONLY: Duration = Duration::from_secs(8);
const ALLOC_TIMEOUT: Duration = Duration::from_secs(10);
const BIND_TIMEOUT: Duration = Duration::from_secs(30);
const BACKOFF: Duration = Duration::from_secs(60);
// A relay only tried for speed, beside a working direct path, retries this rarely.
const OPTIONAL_BACKOFF: Duration = Duration::from_mins(10);
const FAILURE_MEMORY: Duration = Duration::from_mins(10);
const NEXT_SERVER: Duration = Duration::from_secs(2);
const VIA_GAP: Duration = Duration::from_secs(1);
const RESEND: Duration = Duration::from_secs(1);
const ACTIVE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug)]
enum Room {
    Free,
    Instead(NodePublicKey),
}

#[derive(Clone, Copy)]
struct Server {
    node: NodePublicKey,
    disco: DiscoPublicKey,
    derp: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Alloc,
    Bind,
    Active,
}

#[derive(Clone, Copy)]
struct Job {
    peer: NodePublicKey,
    peer_disco: DiscoPublicKey,
    peer_home: u16,
    server_node: Option<NodePublicKey>,
    server_disco: DiscoPublicKey,
    // Seals binds. tailscaled's relay socket has a key apart from its node's disco key.
    relay_disco: DiscoPublicKey,
    vni: u32,
    generation: u32,
    addrs: [Option<SocketAddr>; MAX_BIND_ADDRS],
    challenges: [Option<[u8; 32]>; MAX_BIND_ADDRS],
    stage: Stage,
    want: Want,
    at: Instant,
    next: Instant,
    until: Instant,
}

// Boxes by disco key, derived once. None: a key that cannot be sealed to.
#[derive(Default)]
struct Boxes(Vec<(DiscoPublicKey, Option<SecretBox>)>);

impl Boxes {
    fn get(&mut self, local: &DiscoKeyPair, remote: &DiscoPublicKey) -> Option<&SecretBox> {
        let at = if let Some(at) = self.0.iter().position(|(d, _)| d == remote) {
            at
        } else {
            if self.0.len() >= MAX_BOXES {
                self.0.remove(0);
            }
            self.0.push((*remote, box_for(local, remote)));
            self.0.len() - 1
        };
        self.0.get(at)?.1.as_ref()
    }
    fn binds(&mut self, local: &DiscoKeyPair, job: &Job) -> Result<Vec<(Vec<u8>, SocketAddr)>> {
        let cipher = self
            .get(local, &job.relay_disco)
            .ok_or(DiscoveryError::Encrypt)?;
        job.binds(cipher, &local.public())
    }
    fn seal(
        &mut self,
        local: &DiscoKeyPair,
        remote: &DiscoPublicKey,
        nonce: [u8; 24],
        len: usize,
        init: impl FnOnce(&mut [u8]),
    ) -> Result<Vec<u8>> {
        let cipher = self.get(local, remote).ok_or(DiscoveryError::Encrypt)?;
        Ok(seal_with(cipher, &local.public(), nonce, len, init))
    }
}

fn pinned(servers: &[Server], jobs: &[Job], d: &DiscoPublicKey) -> bool {
    servers.iter().any(|s| s.disco == *d)
        || jobs
            .iter()
            .any(|j| j.server_disco == *d || j.relay_disco == *d || j.peer_disco == *d)
}

#[derive(Default)]
pub struct Client {
    on: bool,
    boxes: Boxes,
    servers: Vec<Server>,
    jobs: Vec<Job>,
    // Per peer incarnation (node and disco key): backing off until, the position in the round
    // of servers, and whether the relay was optional.
    backoff: Vec<(NodePublicKey, DiscoPublicKey, Instant, u8, bool)>,
    withdrawn: Vec<(NodePublicKey, SocketAddr)>,
    failing: Vec<NodePublicKey>,
    serve: bool,
    allowed: Vec<NodePublicKey>,
    // Peers with capability version 121+.
    capable: Vec<NodePublicKey>,
    server: Option<super::server::Server>,
    server_tried: bool,
}

fn addr_rank(ip: std::net::IpAddr) -> u8 {
    use std::net::IpAddr;
    let (local, private) = match ip.to_canonical() {
        IpAddr::V4(v4) => (
            v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
            v4.is_private() || (v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64),
        ),
        IpAddr::V6(v6) => (
            v6.is_loopback() || v6.is_unicast_link_local() || v6.is_unspecified(),
            v6.is_unique_local(),
        ),
    };
    if local { 2 } else { u8::from(private) }
}

fn generation() -> Result<u32> {
    let mut g = [0; 4];
    random(&mut g)?;
    Ok(u32::from_be_bytes(g).max(1))
}

impl Job {
    /// All binds are sealed before any is sent, so a failure leaves nothing half done.
    fn binds(
        &self,
        cipher: &SecretBox,
        sender: &DiscoPublicKey,
    ) -> Result<Vec<(Vec<u8>, SocketAddr)>> {
        let mut out = Vec::new();
        for (i, addr) in self.addrs.iter().enumerate() {
            let Some(addr) = addr else { continue };
            let msg = Bind {
                vni: self.vni,
                generation: self.generation,
                remote: *self.peer_disco.bytes(),
                challenge: self.challenges[i].unwrap_or([0; 32]),
            };
            let ty = if self.challenges[i].is_some() {
                wire::ANSWER
            } else {
                wire::BIND
            };
            let bytes = seal_with(cipher, sender, nonce()?, wire::BIND_LEN, |o| {
                msg.encode(ty, o);
            });
            out.push((bytes, geneve::relay_addr(*addr, self.vni, true)));
        }
        Ok(out)
    }
    fn paths(&self) -> impl Iterator<Item = (NodePublicKey, SocketAddr)> + '_ {
        let live = self.stage != Stage::Alloc;
        self.addrs
            .iter()
            .flatten()
            .filter(move |_| live)
            .map(|a| (self.peer, geneve::relay_addr(*a, self.vni, false)))
    }
}

fn send_all(peer: &NodePublicKey, packets: Vec<(Vec<u8>, SocketAddr)>, send: &mut Send<'_>) {
    for (bytes, to) in packets {
        send(peer, &bytes, to);
    }
}

impl Client {
    pub fn update<'a>(
        &mut self,
        local: &DiscoKeyPair,
        caps: &RelayCaps,
        peers: impl IntoIterator<Item = &'a Peer> + Copy,
    ) {
        self.on = caps.client;
        self.serve = caps.server;
        self.allowed.clone_from(&caps.allowed);
        self.capable.clone_from(&caps.capable);
        let boxes = &mut self.boxes;
        let servers: HashSet<_> = caps.servers.iter().collect();
        self.servers = peers
            .into_iter()
            .filter(|p| servers.contains(&p.public_key))
            .filter_map(|p| {
                let disco = p.disco_key?;
                boxes.get(local, &disco).is_some().then_some(Server {
                    node: p.public_key,
                    disco,
                    derp: p.home_derp.unwrap_or(0),
                })
            })
            .take(MAX_SERVERS)
            .collect();
        let on = self.on;
        let key_is = |node: &NodePublicKey, disco: &DiscoPublicKey| {
            on && peers
                .into_iter()
                .any(|p| p.public_key == *node && p.disco_key == Some(*disco))
        };
        self.retain_jobs(|j| {
            key_is(&j.peer, &j.peer_disco)
                && j.server_node.is_none_or(|s| key_is(&s, &j.server_disco))
        });
        self.backoff.retain(|b| key_is(&b.0, &b.1));
        // Boxes go with their servers and jobs; a refused key is remembered while in the map.
        let (servers, jobs) = (&self.servers, &self.jobs);
        self.boxes.0.retain(|(d, cipher)| {
            pinned(servers, jobs, d)
                || (cipher.is_none() && peers.into_iter().any(|p| p.disco_key == Some(*d)))
        });
        self.update_server(caps, peers);
        self.failing
            .retain(|f| on && peers.into_iter().any(|p| p.public_key == *f));
        self.report();
    }

    // Every job removal goes through here, so its relay paths are withdrawn with it.
    fn retain_jobs(&mut self, mut keep: impl FnMut(&Job) -> bool) {
        let withdrawn = &mut self.withdrawn;
        self.jobs.retain(|j| {
            let kept = keep(j);
            if !kept {
                withdrawn.extend(j.paths());
            }
            kept
        });
    }

    // Makes room for a key from the network, but never drops a box in use.
    fn make_room(&mut self) {
        if self.boxes.0.len() >= MAX_BOXES {
            let (servers, jobs) = (&self.servers, &self.jobs);
            self.boxes.0.retain(|(d, _)| pinned(servers, jobs, d));
        }
    }

    pub fn cipher(&mut self, local: &DiscoKeyPair, remote: &DiscoPublicKey) -> Option<&SecretBox> {
        self.make_room();
        self.boxes.get(local, remote)
    }

    #[cfg(test)]
    pub(crate) fn boxes(&self) -> usize {
        self.boxes.0.len()
    }

    pub fn has_job(&self, peer: &NodePublicKey) -> bool {
        self.jobs.iter().any(|j| j.peer == *peer)
    }

    pub fn take_withdrawn(&mut self) -> Vec<(NodePublicKey, SocketAddr)> {
        std::mem::take(&mut self.withdrawn)
    }

    fn report(&self) {
        health::set(Warnable::RelayAllocation, !self.failing.is_empty());
    }

    fn settle(&mut self, peer: NodePublicKey) {
        if let Some(i) = self.failing.iter().position(|f| *f == peer) {
            self.failing.swap_remove(i);
            self.report();
        }
    }

    fn update_server<'a>(
        &self,
        caps: &RelayCaps,
        peers: impl IntoIterator<Item = &'a Peer> + Copy,
    ) {
        let Some(server) = &self.server else { return };
        let mut table = lock(&server.shared.table);
        table.set_enabled(caps.server);
        let allowed: HashSet<_> = caps.allowed.iter().collect();
        let allowed: Vec<DiscoPublicKey> = peers
            .into_iter()
            .filter(|p| allowed.contains(&p.public_key))
            .filter_map(|p| p.disco_key)
            .collect();
        table.revoke(&allowed);
    }
    pub fn suspend(&mut self) {
        self.retain_jobs(|_| false);
        self.backoff.clear();
        self.failing.clear();
        self.report();
        self.update_server(&RelayCaps::default(), &[]);
    }

    pub fn ensure_server(&mut self, identity: &std::sync::Arc<ermine_control::Identity>) {
        if self.server.is_some() || self.server_tried || !self.serve {
            return;
        }
        let Some(port) = ermine_core::settings::relay_server_port() else {
            return;
        };
        self.server_tried = true;
        match super::server::start(std::sync::Arc::clone(identity), port) {
            Ok(s) => {
                tracing::info!("peer relay server on UDP port {}", s.port);
                self.server = Some(s);
            }
            Err(e) => tracing::warn!("peer relay server failed: {e}"),
        }
    }
    pub fn alloc_request(
        &mut self,
        local: &DiscoKeyPair,
        (peer, peer_disco, home): (NodePublicKey, DiscoPublicKey, u16),
        src: Option<&NodePublicKey>,
        payload: &[u8],
        (endpoints, now): (&[SocketAddr], Instant),
        send: &mut Send<'_>,
    ) -> Result<()> {
        self.make_room();
        let Some(server) = &self.server else {
            return Ok(());
        };
        // The DERP source must be the peer, which must hold the relay grant.
        if !self.serve || src != Some(&peer) || !self.allowed.contains(&peer) {
            return Ok(());
        }
        let Some((clients, generation)) = wire::parse_alloc_request(payload) else {
            return Ok(());
        };
        let [a, b] =
            clients.map(|k| ermine_crypto::keys::Export::<DiscoPublicKey>::from_bytes(k).import());
        if a != peer_disco && b != peer_disco {
            return Ok(());
        }
        let other = if a == peer_disco { b } else { a };
        // As Go, `other` may be unknown: our netmap can lack a peer of the requester.
        if other == peer_disco || other == local.public() || other.bytes() == &[0; 32] {
            return Ok(());
        }
        let mut table = lock(&server.shared.table);
        let Some((vni, lamport)) = table.allocate_for(&peer_disco, &a, &b, now) else {
            return Ok(());
        };
        drop(table);
        // Only addresses that reach the relay socket: our WireGuard endpoints on the usual port.
        // STUN mappings with a remapped port are dead ends.
        let wg_port = endpoints
            .iter()
            .map(SocketAddr::port)
            .max_by_key(|p| endpoints.iter().filter(|e| e.port() == *p).count());
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for e in endpoints.iter().filter(|e| Some(e.port()) == wg_port) {
            let a = SocketAddr::new(e.ip(), server.port);
            if !addrs.contains(&a) && addrs.len() < wire::MAX_ADDRS {
                addrs.push(a);
            }
        }
        let ep = Endpoint {
            server: *local.public().bytes(),
            clients: [clients[0], clients[1]],
            lamport,
            vni,
            bind_ns: const { super::server::BIND_LIFETIME.as_secs() * 1_000_000_000 },
            steady_ns: const { super::server::STEADY_LIFETIME.as_secs() * 1_000_000_000 },
            addrs,
        };
        let bytes = self
            .boxes
            .seal(local, &peer_disco, nonce()?, 6 + ep.len(), |o| {
                o[..2].copy_from_slice(&[wire::ALLOC_RESPONSE, 0]);
                o[2..6].copy_from_slice(&generation.to_be_bytes());
                ep.encode(&mut o[6..]);
            })?;
        send(&peer, &bytes, ermine_derp::synthetic(home));
        Ok(())
    }
    pub fn is_server_disco(&self, d: &DiscoPublicKey) -> bool {
        self.servers.iter().any(|s| s.disco == *d)
            || self
                .jobs
                .iter()
                .any(|j| j.server_disco == *d || j.relay_disco == *d)
    }

    pub fn knows(&self, server: SocketAddr, vni: u32) -> bool {
        self.jobs
            .iter()
            .any(|j| j.stage != Stage::Alloc && j.vni == vni && j.addrs.contains(&Some(server)))
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.jobs
            .iter()
            .map(|j| match j.stage {
                // Timeouts are strict: just after the bound.
                Stage::Alloc => j.at + ALLOC_TIMEOUT + Duration::from_millis(1),
                Stage::Bind => j.next.min(j.at + BIND_TIMEOUT + Duration::from_millis(1)),
                Stage::Active => j.until,
            })
            .min()
    }

    pub fn is_binding(&self, peer: &NodePublicKey) -> bool {
        self.jobs
            .iter()
            .any(|j| j.peer == *peer && j.stage == Stage::Bind)
    }

    pub fn drop_unheld(&mut self, peer: &NodePublicKey, held: impl Fn(SocketAddr) -> bool) {
        self.retain_jobs(|j| {
            j.peer != *peer
                || j.stage != Stage::Active
                || j.addrs
                    .iter()
                    .flatten()
                    .any(|a| held(geneve::relay_addr(*a, j.vni, false)))
        });
    }

    pub fn touch(&mut self, peer: &NodePublicKey, addr: SocketAddr, now: Instant) {
        if let Some((server, vni, _)) = geneve::parts(addr)
            && let Some(job) = self.jobs.iter_mut().find(|j| {
                j.peer == *peer
                    && j.stage != Stage::Alloc
                    && j.vni == vni
                    && j.addrs.contains(&Some(server))
            })
        {
            job.stage = Stage::Active;
            job.until = now + ACTIVE;
            let peer = job.peer;
            self.backoff.retain(|b| b.0 != peer);
            self.settle(peer);
        }
    }

    fn fail(&mut self, peer: NodePublicKey, disco: DiscoPublicKey, now: Instant, optional: bool) {
        if !optional && !self.failing.contains(&peer) {
            if self.failing.len() >= MAX_JOBS * 2 {
                self.failing.remove(0);
            }
            self.failing.push(peer);
        }
        self.report();
        let tries = self
            .backoff
            .iter()
            .position(|b| b.0 == peer)
            .map_or(0, |i| self.backoff.remove(i).3);
        if self.backoff.len() >= MAX_BACKOFF {
            self.backoff.remove(0);
        }
        let servers = self.servers.iter().filter(|s| s.node != peer).count();
        // The position within one round of servers.
        let tries = u8::try_from((usize::from(tries) + 1) % servers.max(1)).unwrap_or(0);
        let wait = match (tries, optional) {
            (0, true) => OPTIONAL_BACKOFF,
            (0, false) => BACKOFF,
            _ => NEXT_SERVER,
        };
        self.backoff
            .push((peer, disco, now + wait, tries, optional));
    }

    // An idle peer may ask at once when it is back; that its relay failed is remembered.
    fn end_wait(&mut self, peer: &NodePublicKey, now: Instant) {
        self.backoff.retain_mut(|b| {
            if b.0 != *peer {
                return true;
            }
            b.2 = b.2.min(now);
            !b.4 && now < b.2 + FAILURE_MEMORY
        });
    }

    #[cfg(test)]
    fn has_room(&mut self, peer: &NodePublicKey, want: Want, now: Instant) -> bool {
        let Some(out) = self.room(peer, want, now) else {
            return false;
        };
        self.evict(out);
        true
    }

    fn server_for(&self, peer: &NodePublicKey, attempts: u8) -> Option<Server> {
        let others = || self.servers.iter().filter(|s| s.node != *peer);
        let count = others().count();
        let pick = (usize::from(attempts) + usize::from(peer.bytes()[0])).checked_rem(count)?;
        others().nth(pick).copied()
    }

    // A peer without a direct path may take the place of one with. One that failed lately takes
    // only a spare. The caller evicts only once the new job is ready.
    fn room(&self, peer: &NodePublicKey, want: Want, now: Instant) -> Option<Room> {
        let optional = self.jobs.iter().filter(|j| j.want < Want::Required);
        if want < Want::Required {
            let fits = self.jobs.len() < MAX_JOBS && optional.count() < MAX_OPTIONAL;
            return fits.then_some(Room::Free);
        }
        if self.jobs.len() < MAX_JOBS {
            return Some(Room::Free);
        }
        let failed =
            (self.backoff.iter()).any(|b| b.0 == *peer && !b.4 && now < b.2 + FAILURE_MEMORY);
        let least = optional.filter(|j| !failed || j.want < Want::Chosen);
        least.min_by_key(|j| j.want).map(|j| Room::Instead(j.peer))
    }

    fn evict(&mut self, room: Room) {
        if let Room::Instead(out) = room {
            self.retain_jobs(|j| j.peer != out);
        }
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn poll(
        &mut self,
        local: &DiscoKeyPair,
        (key, disco, home): (NodePublicKey, DiscoPublicKey, u16),
        (want, active): (Want, bool),
        since: &mut Option<Instant>,
        now: Instant,
        send: &mut Send<'_>,
    ) -> Result<()> {
        if !self.on {
            return Ok(());
        }
        let optional = want < Want::Required;
        if optional || !active {
            self.settle(key);
        }
        if let Some(job) = self.jobs.iter_mut().find(|j| j.peer == key) {
            job.want = want;
            let timed_out = match job.stage {
                Stage::Alloc => now.saturating_duration_since(job.at) > ALLOC_TIMEOUT,
                Stage::Bind => now.saturating_duration_since(job.at) > BIND_TIMEOUT,
                Stage::Active => now >= job.until,
            };
            let failed = job.stage != Stage::Active;
            let mut ended = timed_out;
            if !timed_out && job.stage == Stage::Bind && now >= job.next {
                job.next = now + RESEND;
                match self.boxes.binds(local, job) {
                    Ok(packets) => send_all(&key, packets, send),
                    Err(_) => ended = true,
                }
            }
            if ended {
                self.retain_jobs(|j| j.peer != key);
                if failed {
                    self.fail(key, disco, now, optional);
                    if !active {
                        self.settle(key);
                    }
                }
            }
            return Ok(());
        }
        // A failure outlasts a dip of the RTT; an idle gap ends its wait, and later the memory.
        if !active {
            self.end_wait(&key, now);
        }
        if want == Want::None || !active {
            *since = None;
            return Ok(());
        }
        let since = *since.get_or_insert(now);
        let attempts = match self.backoff.iter().find(|b| b.0 == key) {
            // The long wait of a relay for speed does not hold up one that is needed.
            Some(b) if b.2 > now && (optional || !b.4) => return Ok(()),
            Some(b) => b.3,
            None => 0,
        };
        if now.saturating_duration_since(since) < DERP_ONLY {
            return Ok(());
        }
        let (Some(out), Some(server)) =
            (self.room(&key, want, now), self.server_for(&key, attempts))
        else {
            return Ok(());
        };
        // A key or randomness failure is this allocation's failure, not the daemon's.
        let boxes = &mut self.boxes;
        let built = generation().and_then(|g| {
            boxes
                .seal(
                    local,
                    &server.disco,
                    nonce()?,
                    wire::ALLOC_REQUEST_LEN,
                    |o| {
                        wire::alloc_request([local.public().bytes(), disco.bytes()], g, o);
                    },
                )
                .map(|b| (g, b))
        });
        let Ok((gen_, bytes)) = built else {
            self.fail(key, disco, now, optional);
            return Ok(());
        };
        self.evict(out);
        send(&server.node, &bytes, ermine_derp::synthetic(server.derp));
        self.jobs.push(Job {
            peer: key,
            peer_disco: disco,
            peer_home: home,
            server_node: Some(server.node),
            server_disco: server.disco,
            relay_disco: server.disco,
            vni: 0,
            generation: gen_,
            addrs: [None; MAX_BIND_ADDRS],
            challenges: [None; MAX_BIND_ADDRS],
            stage: Stage::Alloc,
            want,
            at: now,
            next: now,
            until: now + ACTIVE,
        });
        Ok(())
    }

    fn valid(ep: &Endpoint, local: &DiscoKeyPair, peer: &DiscoPublicKey) -> bool {
        ep.vni != 0
            && ep.vni <= geneve::MAX_VNI
            && !ep.addrs.is_empty()
            && ep.clients.contains(local.public().bytes())
            && ep.clients.contains(peer.bytes())
    }

    fn bind_addrs(ep: &Endpoint) -> [Option<SocketAddr>; MAX_BIND_ADDRS] {
        let mut out = [None; MAX_BIND_ADDRS];
        let mut n = 0;
        for rank in 0..3 {
            for a in ep.addrs.iter().filter(|a| addr_rank(a.ip()) == rank) {
                if n < MAX_BIND_ADDRS && !out.contains(&Some(*a)) {
                    out[n] = Some(*a);
                    n += 1;
                }
            }
        }
        out
    }

    pub fn alloc_response(
        &mut self,
        local: &DiscoKeyPair,
        (src, sender): (Option<&NodePublicKey>, &DiscoPublicKey),
        payload: &[u8],
        now: Instant,
        send: &mut Send<'_>,
    ) -> Result<()> {
        let (Some(src), Some(gen_bytes)) = (src, payload.get(2..6)) else {
            return Ok(());
        };
        let generation =
            u32::from_be_bytes([gen_bytes[0], gen_bytes[1], gen_bytes[2], gen_bytes[3]]);
        let Some(ep) = payload.get(6..).and_then(Endpoint::parse) else {
            return Ok(());
        };
        self.make_room();
        let Some(job) = self.jobs.iter_mut().find(|j| {
            j.stage == Stage::Alloc
                && j.server_node == Some(*src)
                && j.server_disco == *sender
                && j.generation == generation
        }) else {
            return Ok(());
        };
        if !Self::valid(&ep, local, &job.peer_disco) {
            return Ok(());
        }
        let relay_disco =
            ermine_crypto::keys::Export::<DiscoPublicKey>::from_bytes(ep.server).import();
        if ep.server == [0; 32] || self.boxes.get(local, &relay_disco).is_none() {
            return Ok(());
        }
        let next = Job {
            relay_disco,
            vni: ep.vni,
            addrs: Self::bind_addrs(&ep),
            stage: Stage::Bind,
            at: now,
            next: now + RESEND,
            ..*job
        };
        let boxes = &mut self.boxes;
        let prepared = boxes
            .seal(local, &next.peer_disco, nonce()?, 2 + ep.len(), |o| {
                o[..2].copy_from_slice(&[wire::VIA, 0]);
                ep.encode(&mut o[2..]);
            })
            .and_then(|via| Ok((via, boxes.binds(local, &next)?)));
        let Ok((via, binds)) = prepared else {
            let (peer, disco, optional) = (next.peer, next.peer_disco, next.want < Want::Required);
            self.retain_jobs(|j| j.peer != peer);
            self.fail(peer, disco, now, optional);
            return Ok(());
        };
        *job = next;
        send(&next.peer, &via, ermine_derp::synthetic(next.peer_home));
        send_all(&next.peer, binds, send);
        Ok(())
    }

    pub fn via(
        &mut self,
        local: &DiscoKeyPair,
        (peer, peer_disco, home): (NodePublicKey, DiscoPublicKey, u16),
        (me, src, want): (&NodePublicKey, Option<&NodePublicKey>, Want),
        payload: &[u8],
        now: Instant,
        send: &mut Send<'_>,
    ) -> Result<()> {
        // Only relay-capable peers (capability version 121+) speak this.
        if !self.on || src != Some(&peer) || !self.capable.contains(&peer) {
            return Ok(());
        }
        let Some(ep) = payload.get(2..).and_then(Endpoint::parse) else {
            return Ok(());
        };
        if !Self::valid(&ep, local, &peer_disco) {
            return Ok(());
        }
        let server_disco =
            ermine_crypto::keys::Export::<DiscoPublicKey>::from_bytes(ep.server).import();
        let old = self.jobs.iter().find(|j| j.peer == peer);
        let mut out = Room::Free;
        if let Some(j) = old {
            if j.relay_disco == server_disco && j.vni == ep.vni {
                return Ok(());
            }
            // `touch` sets `until` at each pong.
            let works = j.stage == Stage::Active && now + ACTIVE < j.until + TRUST;
            // A Go peer offers every server again each minute: a path that works stays.
            if works && j.relay_disco != server_disco && j.peer_disco == peer_disco {
                return Ok(());
            }
            // Each server key costs a key agreement.
            if j.server_node.is_none() && now < j.at + VIA_GAP {
                return Ok(());
            }
            // Both sides allocated: the lower node key keeps its own endpoint.
            if j.server_node.is_some()
                && (works || j.stage == Stage::Bind)
                && me.bytes() < peer.bytes()
            {
                return Ok(());
            }
        } else {
            let Some(room) = self.room(&peer, want, now) else {
                return Ok(());
            };
            out = room;
        }
        // A zero or low-order key cannot be sealed to; drop the message, not the daemon.
        self.make_room();
        if ep.server == [0; 32] || self.boxes.get(local, &server_disco).is_none() {
            return Ok(());
        }
        let job = Job {
            peer,
            peer_disco,
            peer_home: home,
            server_node: None,
            server_disco,
            relay_disco: server_disco,
            vni: ep.vni,
            generation: generation()?,
            addrs: Self::bind_addrs(&ep),
            challenges: [None; MAX_BIND_ADDRS],
            stage: Stage::Bind,
            want,
            at: now,
            next: now + RESEND,
            until: now + ACTIVE,
        };
        // Prepared before the old job goes: a local failure keeps a live allocation.
        let binds = self.boxes.binds(local, &job)?;
        self.evict(out);
        self.retain_jobs(|j| j.peer != peer);
        send_all(&peer, binds, send);
        self.jobs.push(job);
        Ok(())
    }

    pub fn challenge(
        &mut self,
        local: &DiscoKeyPair,
        (from, vni, sender): (SocketAddr, u32, &DiscoPublicKey),
        payload: &[u8],
        send: &mut Send<'_>,
    ) -> Result<Option<(NodePublicKey, SocketAddr)>> {
        let Some(msg) = Bind::parse(payload).filter(|m| m.vni == vni) else {
            return Ok(None);
        };
        let Some(job) = self.jobs.iter_mut().find(|j| {
            j.stage != Stage::Alloc
                && j.relay_disco == *sender
                && j.vni == msg.vni
                && j.addrs.contains(&Some(from))
        }) else {
            return Ok(None);
        };
        if msg.generation != job.generation || msg.remote != *job.peer_disco.bytes() {
            return Ok(None);
        }
        let Some(i) = job.addrs.iter().position(|a| *a == Some(from)) else {
            return Ok(None);
        };
        let bytes = self
            .boxes
            .seal(local, &job.relay_disco, nonce()?, wire::BIND_LEN, |o| {
                msg.encode(wire::ANSWER, o);
            })?;
        send(&job.peer, &bytes, geneve::relay_addr(from, job.vni, true));
        let first = job.challenges[i].is_none();
        job.challenges[i] = Some(msg.challenge);
        let (peer, vni) = (job.peer, job.vni);
        // The path is usable once a pong arrives over it (`touch`).
        Ok(first.then(|| (peer, geneve::relay_addr(from, vni, false))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    type Sent = Vec<(NodePublicKey, Vec<u8>, SocketAddr)>;

    struct Rig {
        me: DiscoKeyPair,
        me_node: NodePublicKey,
        peer_kp: DiscoKeyPair,
        peer: NodePublicKey,
        server_kp: DiscoKeyPair,
        server: NodePublicKey,
        client: Client,
        since: Option<Instant>,
        sent: Rc<RefCell<Sent>>,
    }

    #[test]
    fn a_failed_server_hands_over_to_the_next_before_backing_off() {
        let mut rig = Rig::new();
        rig.client.servers.push(Server {
            node: NodePublicKey::random(),
            disco: DiscoKeyPair::random().public(),
            derp: 2,
        });
        let t0 = Instant::now();
        let wait = |c: &Client| c.backoff.iter().find(|b| b.0 == rig.peer).map(|b| b.2 - t0);
        let disco = rig.peer_kp.public();
        for round in 0..300 {
            rig.client.fail(rig.peer, disco, t0, false);
            let gap = if round % 2 == 0 { NEXT_SERVER } else { BACKOFF };
            assert_eq!(wait(&rig.client), Some(gap), "{round}");
        }
        let idle = (false, false);
        rig.poll(idle, t0);
        assert!(rig.client.backoff.iter().all(|b| b.2 <= t0) && rig.since.is_none());
        rig.client.fail(rig.peer, disco, t0, false);
        rig.client.suspend();
        assert_eq!(rig.client.backoff, []);
    }

    impl Rig {
        fn new() -> Self {
            let (me, peer_kp, server_kp) = (
                DiscoKeyPair::random(),
                DiscoKeyPair::random(),
                DiscoKeyPair::random(),
            );
            let (peer, server) = (NodePublicKey::random(), NodePublicKey::random());
            let mk = |key, kp: &DiscoKeyPair| crate::discovery::peer(key, kp.public(), 2);
            let caps = RelayCaps {
                client: true,
                server: true,
                servers: vec![server],
                allowed: vec![peer],
                capable: vec![peer, server],
            };
            let mut client = Client::default();
            client.update(&me, &caps, &[mk(peer, &peer_kp), mk(server, &server_kp)]);
            Self {
                me,
                me_node: NodePublicKey::random(),
                peer_kp,
                peer,
                server_kp,
                server,
                client,
                since: None,
                sent: Rc::default(),
            }
        }
        #[track_caller]
        fn poll(&mut self, (derp_only, active): (bool, bool), now: Instant) {
            self.poll3((derp_only, false, active), now);
        }
        fn poll3(&mut self, (derp_only, slow, active): (bool, bool, bool), now: Instant) {
            let want = match (derp_only, slow) {
                (true, _) => Want::Required,
                (_, true) => Want::Spare,
                _ => Want::None,
            };
            let (who, mut sink) = (self.who(), self.sink());
            let state = (want, active);
            self.client
                .poll(&self.me, who, state, &mut self.since, now, &mut sink)
                .expect("poll");
        }
        #[track_caller]
        fn via(&mut self, payload: &[u8], now: Instant) {
            self.client
                .via(
                    &self.me,
                    self.who(),
                    (&self.me_node, Some(&self.peer), Want::Required),
                    payload,
                    now,
                    &mut self.sink(),
                )
                .expect("via");
        }
        fn job(&self, peer: NodePublicKey, addr: &str, stage: Stage, now: Instant) -> Job {
            Job {
                peer,
                peer_disco: self.peer_kp.public(),
                peer_home: 2,
                server_node: Some(self.server),
                server_disco: self.server_kp.public(),
                relay_disco: self.server_kp.public(),
                vni: 5,
                generation: 1,
                addrs: {
                    let mut a = [None; MAX_BIND_ADDRS];
                    a[0] = addr.parse().ok();
                    a
                },
                challenges: [None; MAX_BIND_ADDRS],
                stage,
                want: Want::Required,
                at: now,
                next: now,
                until: now + ACTIVE,
            }
        }
        fn sink(&self) -> impl FnMut(&NodePublicKey, &[u8], SocketAddr) + use<> {
            let log = Rc::clone(&self.sent);
            move |k, b, to| log.borrow_mut().push((*k, b.to_vec(), to))
        }
        fn who(&self) -> (NodePublicKey, DiscoPublicKey, u16) {
            (self.peer, self.peer_kp.public(), 2)
        }
        fn via_payload(&self, server: [u8; 32], vni: u32) -> Vec<u8> {
            let ep = Endpoint {
                server,
                clients: [*self.peer_kp.public().bytes(), *self.me.public().bytes()],
                lamport: 1,
                vni,
                bind_ns: 30_000_000_000,
                steady_ns: 300_000_000_000,
                addrs: vec!["192.0.2.50:4000".parse().expect("addr")],
            };
            let mut p = vec![0u8; 2 + ep.len()];
            p[..2].copy_from_slice(&[wire::VIA, 0]);
            ep.encode(&mut p[2..]);
            p
        }
    }

    #[test]
    fn each_box_is_derived_once_for_binds_maps_and_refused_keys() {
        use crate::discovery::derived;
        let before = derived();
        let mut rig = Rig::new();
        assert_eq!(derived() - before, 1);
        let now = Instant::now();
        let p = rig.via_payload(*rig.server_kp.public().bytes(), 1);
        rig.via(&p, now);
        for second in 1..30 {
            rig.poll((true, true), now + Duration::from_secs(second));
        }
        assert_eq!(rig.sent.borrow().len(), 30);
        assert_eq!(derived() - before, 1);
        let mut bind = rig.sent.borrow().last().expect("bind").1.clone();
        assert!(crate::discovery::open(&rig.server_kp, &mut bind).is_some());
        let before = before + 1;
        let mk = |key, kp: &DiscoKeyPair| crate::discovery::peer(key, kp.public(), 2);
        let caps = RelayCaps {
            client: true,
            servers: vec![rig.server],
            capable: vec![rig.peer, rig.server],
            ..RelayCaps::default()
        };
        let peers = [mk(rig.peer, &rig.peer_kp), mk(rig.server, &rig.server_kp)];
        for _ in 0..3 {
            rig.client.update(&rig.me, &caps, &peers);
        }
        assert_eq!(derived() - before, 1);
        let mut low = [0u8; 32];
        low[0] = 1;
        let p = rig.via_payload(low, 2);
        let mut at = now + VIA_GAP;
        for _ in 0..3 {
            rig.via(&p, at);
        }
        assert_eq!(derived() - before, 2);
        for _ in 0..2 * MAX_BOXES {
            let p = rig.via_payload(*DiscoKeyPair::random().public().bytes(), 3);
            at += VIA_GAP;
            rig.via(&p, at);
        }
        let flood = derived();
        let p = rig.via_payload(*DiscoKeyPair::random().public().bytes(), 3);
        rig.via(&p, at);
        assert_eq!(derived(), flood, "one server at a time");
        assert!(rig.client.boxes() <= MAX_BOXES);
        rig.poll((true, true), now + Duration::from_secs(1));
        assert_eq!(derived(), flood);
        rig.client.update(&rig.me, &RelayCaps::default(), &[]);
        assert_eq!(rig.client.boxes(), 0);
    }

    #[test]
    fn an_offer_of_another_server_leaves_a_working_path() {
        let mut rig = Rig::new();
        let now = Instant::now();
        let mut job = rig.job(rig.peer, "192.0.2.60:1", Stage::Active, now);
        job.server_node = None;
        rig.client.jobs.push(job);
        let at = now + Duration::from_secs(60);
        let relayed = geneve::relay_addr("192.0.2.60:1".parse().expect("a"), 5, false);
        rig.client.touch(&rig.peer, relayed, at);
        let other = rig.via_payload(*DiscoKeyPair::random().public().bytes(), 9);
        rig.via(&other, at);
        assert!(rig.client.knows("192.0.2.60:1".parse().expect("a"), 5));
        // The same server's new endpoint replaces its old one.
        let same = rig.via_payload(*rig.server_kp.public().bytes(), 6);
        rig.via(&same, at);
        assert!(!rig.client.knows("192.0.2.60:1".parse().expect("a"), 5));
        assert!(rig.client.knows("192.0.2.50:4000".parse().expect("a"), 6));
        // Once the path is silent, another server is welcome.
        rig.client.jobs[0].stage = Stage::Active;
        rig.via(&other, at + TRUST);
        assert!(rig.client.knows("192.0.2.50:4000".parse().expect("a"), 9));
    }

    #[test]
    fn via_with_an_unusable_server_key_is_dropped_quietly() {
        let mut rig = Rig::new();
        let now = Instant::now();
        let mut out = rig.sink();
        for bad in [[0u8; 32], {
            let mut k = [0u8; 32];
            k[0] = 1;
            k
        }] {
            let p = rig.via_payload(bad, 1);
            let (me, who, peer) = (rig.me_node, rig.who(), rig.peer);
            rig.client
                .via(
                    &rig.me,
                    who,
                    (&me, Some(&peer), Want::Required),
                    &p,
                    now,
                    &mut out,
                )
                .expect("a bad message is not an error");
        }
        assert!(rig.sent.borrow().is_empty());
        assert!(!rig.client.knows("192.0.2.50:4000".parse().expect("a"), 1));
        let p = rig.via_payload(*rig.server_kp.public().bytes(), 1);
        let (me, who, peer) = (rig.me_node, rig.who(), rig.peer);
        rig.client
            .via(
                &rig.me,
                who,
                (&me, Some(&peer), Want::Required),
                &p,
                now,
                &mut out,
            )
            .expect("via");
        assert_eq!(rig.sent.borrow().len(), 1);
        assert!(rig.client.knows("192.0.2.50:4000".parse().expect("a"), 1));
        let mut rig = Rig::new();
        rig.client.capable.clear();
        let p = rig.via_payload(*rig.server_kp.public().bytes(), 1);
        rig.via(&p, now);
        assert!(rig.sent.borrow().is_empty());
    }

    #[test]
    fn allocation_waits_for_live_traffic() {
        let mut rig = Rig::new();
        let t0 = Instant::now();
        rig.poll((true, false), t0);
        rig.poll((true, false), t0 + DERP_ONLY * 3);
        assert!(rig.sent.borrow().is_empty());
        for at in [3, 4] {
            rig.poll((true, true), t0 + DERP_ONLY * at);
        }
        assert_eq!(rig.sent.borrow().len(), 1);
    }

    #[test]
    fn a_slow_direct_path_tries_a_relay_quietly_and_rarely() {
        let mut rig = Rig::new();
        let t0 = Instant::now();
        rig.poll3((false, false, true), t0);
        rig.poll3((false, true, true), t0);
        assert!(rig.sent.borrow().is_empty());
        rig.poll3((false, true, true), t0 + DERP_ONLY);
        assert_eq!(rig.sent.borrow().len(), 1);
        let late = t0 + DERP_ONLY + ALLOC_TIMEOUT + Duration::from_secs(1);
        rig.poll3((false, true, true), late);
        assert!(rig.client.jobs.is_empty() && rig.client.failing.is_empty());
        let wait = rig
            .client
            .backoff
            .iter()
            .find(|b| b.0 == rig.peer)
            .map(|b| b.2 - late);
        assert_eq!(wait, Some(OPTIONAL_BACKOFF));
        rig.poll3((false, true, true), late + BACKOFF);
        assert_eq!(rig.sent.borrow().len(), 1);
        rig.poll3((false, false, true), late + BACKOFF);
        rig.poll3((false, true, true), late + BACKOFF);
        rig.poll3((false, true, true), late + BACKOFF + DERP_ONLY);
        assert_eq!(rig.sent.borrow().len(), 1);
        let late = late + BACKOFF + DERP_ONLY;
        rig.poll3((true, false, true), late);
        assert_eq!(rig.sent.borrow().len(), 2);
        rig.poll3((true, false, true), late + ALLOC_TIMEOUT * 2);
        assert_eq!(rig.client.failing, [rig.peer]);
        rig.poll3((false, true, true), late + BACKOFF * 2);
        assert_eq!(rig.client.failing, []);
    }

    #[test]
    fn a_timeout_while_idle_is_no_health_warning() {
        let mut rig = Rig::new();
        let now = Instant::now();
        let job = rig.job(rig.peer, "192.0.2.50:4000", Stage::Alloc, now);
        rig.client.jobs.push(job);
        rig.poll3(
            (true, true, false),
            now + ALLOC_TIMEOUT + Duration::from_secs(1),
        );
        assert!(!rig.client.has_job(&rig.peer));
        assert_eq!(rig.client.failing.len(), 0);
    }

    #[test]
    fn a_peer_without_a_direct_path_gets_a_place() {
        let mut rig = Rig::new();
        let now = Instant::now();
        let late = now + DERP_ONLY;
        let disco = rig.peer_kp.public();
        let base = rig.job(rig.peer, "192.0.2.50:4000", Stage::Active, now);
        let job = |want| Job {
            peer: NodePublicKey::random(),
            want,
            ..base
        };
        let spare: Vec<Job> = (0..MAX_OPTIONAL).map(|_| job(Want::Spare)).collect();
        rig.client.jobs.clone_from(&spare);
        let me = rig.peer;
        assert!(
            !rig.client.has_room(&me, Want::Spare, late)
                && !rig.client.has_room(&me, Want::Chosen, late)
        );
        assert!(
            rig.client.has_room(&me, Want::Required, late) && rig.client.jobs.len() == MAX_OPTIONAL
        );
        let mut jobs = vec![job(Want::Chosen); MAX_JOBS];
        jobs[3] = job(Want::Spare);
        rig.client.jobs.clone_from(&jobs);
        let mut since = Some(now);
        let who = (rig.peer, disco, 2);
        let state = (Want::Required, true);
        let mut sink = rig.sink();
        rig.client
            .poll(&rig.me, who, state, &mut since, late, &mut sink)
            .expect("poll");
        assert!(rig.client.has_job(&rig.peer) && !rig.client.has_job(&jobs[3].peer));
        assert_eq!(rig.client.take_withdrawn().len(), 1);
        rig.client.retain_jobs(|j| j.peer != me);
        rig.client.servers.push(Server {
            node: NodePublicKey::random(),
            disco: DiscoKeyPair::random().public(),
            derp: 2,
        });
        rig.client.fail(me, disco, late, false);
        rig.client.jobs.push(job(Want::Chosen));
        assert!(!rig.client.has_room(&me, Want::Required, late));
        rig.client
            .poll(
                &rig.me,
                who,
                (Want::Required, false),
                &mut since,
                late,
                &mut sink,
            )
            .expect("poll");
        assert!(!rig.client.has_room(&me, Want::Required, late));
        rig.client.jobs[0].want = Want::Spare;
        assert!(rig.client.has_room(&me, Want::Required, late));
        rig.client.jobs.push(job(Want::Chosen));
        let forgotten = late + BACKOFF + FAILURE_MEMORY;
        assert!(rig.client.has_room(&me, Want::Required, forgotten));
        rig.client.backoff.clear();
        rig.client.jobs = vec![job(Want::Required); MAX_JOBS];
        assert!(!rig.client.has_room(&me, Want::Required, late));
    }

    #[test]
    fn many_waiting_peers_all_get_their_turn() {
        let mut rig = Rig::new();
        let t0 = Instant::now();
        let disco = rig.peer_kp.public();
        let mut peers: Vec<_> = (0..40).map(|_| (NodePublicKey::random(), None)).collect();
        for step in 0..240 {
            for (key, since) in &mut peers {
                let (who, at) = ((*key, disco, 2), t0 + Duration::from_secs(step));
                let state = (Want::Required, true);
                let mut sink = rig.sink();
                rig.client
                    .poll(&rig.me, who, state, since, at, &mut sink)
                    .expect("poll");
            }
        }
        let asked = rig.sent.borrow().len();
        assert!(asked >= 40, "{asked}");
    }

    #[test]
    fn binds_reach_past_container_bridges_to_public_addresses() {
        let addr = |s: &str| s.parse::<SocketAddr>().expect("addr");
        let ep = Endpoint {
            server: [1; 32],
            clients: [[2; 32], [3; 32]],
            lamport: 1,
            vni: 7,
            bind_ns: 0,
            steady_ns: 0,
            addrs: [
                "172.19.0.1:41642",
                "172.21.0.1:41642",
                "172.22.0.1:41642",
                "172.30.242.1:41642",
                "[fe80::1]:41642",
                "192.168.77.20:41642",
                "198.51.100.7:41642",
                "[2001:db8::7]:41642",
            ]
            .map(addr)
            .to_vec(),
        };
        let got = Client::bind_addrs(&ep);
        assert_eq!(got[0], Some(addr("198.51.100.7:41642")));
        assert_eq!(got[1], Some(addr("[2001:db8::7]:41642")));
        assert_eq!(got[2], Some(addr("172.19.0.1:41642")));
        assert_eq!(got[6], Some(addr("192.168.77.20:41642")));
        assert_eq!(got[7], Some(addr("[fe80::1]:41642")));
    }

    #[test]
    fn allocation_binds_with_the_relay_key_from_the_response() {
        let mut rig = Rig::new();
        let t0 = Instant::now();
        let mut out = rig.sink();
        rig.poll((true, true), t0);
        rig.poll((true, true), t0 + DERP_ONLY);
        let generation = rig.client.jobs[0].generation;
        let relay = DiscoKeyPair::random();
        let response = |server: [u8; 32]| {
            let ep = Endpoint {
                server,
                clients: [*rig.me.public().bytes(), *rig.peer_kp.public().bytes()],
                lamport: 1,
                vni: 7,
                bind_ns: 30_000_000_000,
                steady_ns: 300_000_000_000,
                addrs: vec!["192.0.2.50:4000".parse().expect("addr")],
            };
            let mut p = vec![0u8; 6 + ep.len()];
            p[..2].copy_from_slice(&[wire::ALLOC_RESPONSE, 0]);
            p[2..6].copy_from_slice(&generation.to_be_bytes());
            ep.encode(&mut p[6..]);
            p
        };
        let from = (Some(&rig.server), &rig.server_kp.public());
        rig.client
            .alloc_response(&rig.me, from, &response([0; 32]), t0, &mut out)
            .expect("zero key");
        assert_eq!(rig.client.jobs[0].stage, Stage::Alloc);
        rig.client
            .alloc_response(
                &rig.me,
                from,
                &response(*relay.public().bytes()),
                t0,
                &mut out,
            )
            .expect("response");
        let job = &rig.client.jobs[0];
        assert_eq!(job.stage, Stage::Bind);
        assert_eq!(job.relay_disco, relay.public());
        assert_eq!(job.server_disco, rig.server_kp.public());
        assert!(rig.client.is_server_disco(&relay.public()));
        let mut bind = rig.sent.borrow().last().expect("bind").1.clone();
        let (sender, _) = crate::discovery::open(&relay, &mut bind).expect("sealed to the relay");
        assert_eq!(sender, rig.me.public());
    }

    #[test]
    fn a_job_stays_binding_and_resends_until_a_pong_arrives() {
        let mut rig = Rig::new();
        let t0 = Instant::now();
        let server: SocketAddr = "192.0.2.50:4000".parse().expect("a");
        let mut out = rig.sink();
        let p = rig.via_payload(*rig.server_kp.public().bytes(), 7);
        rig.via(&p, t0);
        let generation = rig.client.jobs[0].generation;
        let challenge = Bind {
            vni: 7,
            generation,
            remote: *rig.peer_kp.public().bytes(),
            challenge: [9; 32],
        };
        let mut body = [0u8; wire::BIND_LEN];
        challenge.encode(wire::CHALLENGE, &mut body);
        rig.sent.borrow_mut().clear();
        let first = rig
            .client
            .challenge(
                &rig.me,
                (server, 7, &rig.server_kp.public()),
                &body,
                &mut out,
            )
            .expect("challenge");
        assert_eq!(first.map(|f| f.0), Some(rig.peer));
        assert_eq!(rig.sent.borrow().len(), 1);
        assert!(
            rig.client.jobs[0].stage == Stage::Bind,
            "not usable before a pong"
        );
        rig.sent.borrow_mut().clear();
        rig.poll((false, false), t0 + RESEND * 2);
        let again = rig.sent.borrow().clone();
        assert_eq!(again.len(), 1);
        let mut sealed = again[0].1.clone();
        let (_, payload) = crate::discovery::open(&rig.server_kp, &mut sealed).expect("open");
        assert_eq!(
            (payload[0], Bind::parse(payload).map(|b| b.challenge)),
            (wire::ANSWER, Some([9; 32]))
        );
        rig.poll((false, false), t0 + BIND_TIMEOUT + RESEND);
        assert!(rig.client.jobs.is_empty());
        assert_eq!(rig.client.backoff.len(), 1);
        let p = rig.via_payload(*rig.server_kp.public().bytes(), 8);
        rig.via(&p, t0);
        rig.client
            .touch(&rig.peer, geneve::relay_addr(server, 8, false), t0);
        assert_eq!(rig.client.jobs[0].stage, Stage::Active);
    }

    #[test]
    fn the_lower_node_key_keeps_its_own_allocation() {
        let now = Instant::now();
        for we_are_lower in [true, false] {
            let mut rig = Rig::new();
            let (low, high) = if rig.me_node.bytes() < rig.peer.bytes() {
                (rig.me_node, rig.peer)
            } else {
                (rig.peer, rig.me_node)
            };
            let _ = (low, high);
            let me_node = if we_are_lower == (rig.me_node.bytes() < rig.peer.bytes()) {
                rig.me_node
            } else {
                rig.peer
            };
            let peer = if me_node == rig.me_node {
                rig.peer
            } else {
                rig.me_node
            };
            rig.client.capable.push(peer);
            rig.client.jobs.push(Job {
                peer,
                peer_disco: rig.peer_kp.public(),
                peer_home: 2,
                server_node: Some(rig.server),
                server_disco: rig.server_kp.public(),
                relay_disco: rig.server_kp.public(),
                vni: 5,
                generation: 1,
                addrs: {
                    let mut a = [None; MAX_BIND_ADDRS];
                    a[0] = Some("192.0.2.60:1".parse().expect("a"));
                    a
                },
                challenges: [None; MAX_BIND_ADDRS],
                stage: Stage::Bind,
                want: Want::Required,
                at: now,
                next: now,
                until: now,
            });
            let p = rig.via_payload(*rig.server_kp.public().bytes(), 6);
            let mut out = rig.sink();
            rig.client
                .via(
                    &rig.me,
                    (peer, rig.peer_kp.public(), 2),
                    (&me_node, Some(&peer), Want::Required),
                    &p,
                    now,
                    &mut out,
                )
                .expect("via");
            let ours_kept = rig.client.jobs[0].vni == 5;
            assert_eq!(
                ours_kept,
                me_node.bytes() < peer.bytes(),
                "lower key keeps its endpoint"
            );
        }
    }

    #[test]
    fn allocation_requests_are_validated_and_endpoints_filtered() {
        let mut rig = Rig::new();
        let now = Instant::now();
        let server = super::super::server::Server::new(4000, now).expect("server");
        let shared = std::sync::Arc::clone(&server.shared);
        rig.client.server = Some(server);
        let who = rig.who();
        let mut out = rig.sink();
        let request = |other: [u8; 32]| {
            let mut r = [0u8; wire::ALLOC_REQUEST_LEN];
            wire::alloc_request([rig.peer_kp.public().bytes(), &other], 5, &mut r);
            r
        };
        for other in [
            [0u8; 32],
            *rig.peer_kp.public().bytes(),
            *rig.me.public().bytes(),
        ] {
            let endpoints: [SocketAddr; 1] = ["192.0.2.1:41641".parse().expect("a")];
            rig.client
                .alloc_request(
                    &rig.me,
                    who,
                    Some(&rig.peer),
                    &request(other),
                    (&endpoints, now),
                    &mut out,
                )
                .expect("request");
        }
        assert!(rig.sent.borrow().is_empty());
        assert_eq!(shared.table.lock().expect("lock").len(), 0);
        let stranger = DiscoKeyPair::random();
        let endpoints: [SocketAddr; 3] = [
            "192.0.2.1:41641".parse().expect("a"),
            "198.51.100.7:41641".parse().expect("b"),
            "203.0.113.9:55555".parse().expect("c"),
        ];
        rig.client
            .alloc_request(
                &rig.me,
                who,
                Some(&rig.peer),
                &request(*stranger.public().bytes()),
                (&endpoints, now),
                &mut out,
            )
            .expect("request");
        let sent = rig.sent.borrow();
        assert_eq!(sent.len(), 1);
        let mut sealed = sent[0].1.clone();
        let (_, payload) = crate::discovery::open(&rig.peer_kp, &mut sealed).expect("open");
        let ep = Endpoint::parse(&payload[6..]).expect("endpoint");
        assert_eq!(
            ep.addrs,
            vec![
                "192.0.2.1:4000".parse::<SocketAddr>().expect("a"),
                "198.51.100.7:4000".parse().expect("b"),
            ]
        );
    }

    #[test]
    fn low_order_servers_are_not_candidates_and_seal_failures_are_recoverable() {
        let mut rig = Rig::new();
        let low = {
            let mut k = [0u8; 32];
            k[0] = 1;
            ermine_crypto::keys::Export::<DiscoPublicKey>::from_bytes(k).import()
        };
        let bad = NodePublicKey::random();
        let mk = |key, disco| crate::discovery::peer(key, disco, 1);
        let caps = RelayCaps {
            client: true,
            servers: vec![bad, rig.server],
            capable: vec![rig.peer, rig.server, bad],
            ..RelayCaps::default()
        };
        let peers = [
            mk(rig.peer, rig.peer_kp.public()),
            mk(rig.server, rig.server_kp.public()),
            mk(bad, low),
        ];
        rig.client.update(&rig.me, &caps, &peers);
        assert_eq!(
            rig.client.servers.len(),
            1,
            "the low-order server is dropped at update"
        );
        rig.client.servers = vec![Server {
            node: bad,
            disco: low,
            derp: 1,
        }];
        let t0 = Instant::now();
        rig.poll((true, true), t0);
        rig.poll((true, true), t0 + DERP_ONLY);
        assert_eq!(rig.client.backoff.len(), 1);
        assert!(rig.client.jobs.is_empty());
        assert_eq!(rig.client.failing, [rig.peer]);
        let later = t0 + DERP_ONLY + Duration::from_secs(1);
        rig.poll((true, true), later);
        assert_eq!(rig.client.failing, [rig.peer]);
        rig.poll((false, true), later);
        assert!(rig.client.failing.is_empty(), "a direct path clears it");
        rig.client.failing.push(rig.peer);
        rig.poll((true, false), later);
        assert!(rig.client.failing.is_empty(), "an idle peer clears it");
        rig.client.failing.push(rig.peer);
        rig.client.update(&rig.me, &caps, &peers[1..]);
        assert!(rig.client.failing.is_empty(), "a removed peer clears it");
        rig.client.failing.push(rig.server);
        rig.client.suspend();
        assert!(rig.client.failing.is_empty(), "suspension clears it");
    }

    #[test]
    fn an_active_binding_ends_with_its_path() {
        let mut rig = Rig::new();
        let now = Instant::now();
        let server: SocketAddr = "192.0.2.60:1".parse().expect("a");
        let job = |stage| rig.job(rig.peer, "192.0.2.60:1", stage, now);
        let (bind, active) = (job(Stage::Bind), job(Stage::Active));
        rig.client.jobs.push(bind);
        assert!(rig.client.is_binding(&rig.peer));
        rig.client.drop_unheld(&rig.peer, |_| false);
        assert_eq!(rig.client.jobs.len(), 1);
        rig.client.jobs[0] = active;
        assert!(!rig.client.is_binding(&rig.peer));
        let path = geneve::relay_addr(server, 5, false);
        rig.client.drop_unheld(&rig.peer, |p| p == path);
        assert_eq!(rig.client.jobs.len(), 1, "a held path keeps its binding");
        rig.client.drop_unheld(&rig.server, |_| false);
        assert_eq!(rig.client.jobs.len(), 1, "another peer's paths say nothing");
        rig.client.drop_unheld(&rig.peer, |_| false);
        assert!(
            rig.client.jobs.is_empty(),
            "the lapsed path's binding stays behind"
        );
    }

    #[test]
    fn jobs_die_when_either_key_changes() {
        let mut rig = Rig::new();
        let now = Instant::now();
        rig.client
            .jobs
            .push(rig.job(rig.peer, "192.0.2.60:1", Stage::Active, now));
        let mk = |key, disco: DiscoPublicKey| crate::discovery::peer(key, disco, 1);
        let caps = RelayCaps {
            client: true,
            servers: vec![rig.server],
            capable: vec![rig.peer, rig.server],
            ..RelayCaps::default()
        };
        let same = [
            mk(rig.peer, rig.peer_kp.public()),
            mk(rig.server, rig.server_kp.public()),
        ];
        rig.client.update(&rig.me, &caps, &same);
        assert_eq!(rig.client.jobs.len(), 1, "unchanged keys keep the job");
        let restarted = [
            mk(rig.peer, DiscoKeyPair::random().public()),
            mk(rig.server, rig.server_kp.public()),
        ];
        rig.client.update(&rig.me, &caps, &restarted);
        assert!(rig.client.jobs.is_empty());
        let mut rig = Rig::new();
        rig.client
            .jobs
            .push(rig.job(rig.peer, "192.0.2.60:1", Stage::Active, now));
        let moved = [
            mk(rig.peer, rig.peer_kp.public()),
            mk(rig.server, DiscoKeyPair::random().public()),
        ];
        rig.client.update(&rig.me, &caps, &moved);
        assert!(rig.client.jobs.is_empty());
    }
    #[test]
    fn netmap_updates_and_suspension_revoke_server_bindings() {
        let mut rig = Rig::new();
        let now = Instant::now();
        let server = super::super::server::Server::new(4000, now).expect("server");
        let shared = std::sync::Arc::clone(&server.shared);
        rig.client.server = Some(server);
        let other = DiscoKeyPair::random();
        let mk = |key, disco: DiscoPublicKey| crate::discovery::peer(key, disco, 1);
        let onode = NodePublicKey::random();
        let peers = [
            mk(rig.peer, rig.peer_kp.public()),
            mk(onode, other.public()),
        ];
        let caps = |allowed: Vec<NodePublicKey>, server: bool| RelayCaps {
            client: true,
            server,
            allowed,
            ..RelayCaps::default()
        };
        let len = || shared.table.lock().expect("lock").len();
        let alloc = || {
            let (a, b) = (rig.peer_kp.public(), other.public());
            shared.table.lock().ok()?.allocate_for(&a, &a, &b, now)
        };
        rig.client
            .update(&rig.me, &caps(vec![rig.peer], true), &peers);
        assert!(alloc().is_some());
        rig.client
            .update(&rig.me, &caps(vec![rig.peer], true), &peers);
        assert_eq!(len(), 1, "an unchanged map keeps bindings");
        rig.client.update(&rig.me, &caps(Vec::new(), true), &peers);
        assert_eq!(len(), 0);
        assert!(alloc().is_some());
        rig.client
            .update(&rig.me, &caps(vec![rig.peer], true), &peers);
        assert!(alloc().is_some());
        rig.client
            .update(&rig.me, &caps(vec![rig.peer], true), &peers[..1]);
        assert_eq!(len(), 1, "the other client may be absent from our map");
        rig.client.suspend();
        assert_eq!(len(), 0);
        rig.client
            .update(&rig.me, &caps(vec![rig.peer], false), &peers);
        assert!(alloc().is_none());
    }
}
