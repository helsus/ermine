//! Status shared between the engine (writer) and `LocalAPI` (reader).
use ermine_core::small::lock;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::task::Waker;
use std::time::{Duration, SystemTime};

use ermine_crypto::keys::NodePublicKey;
use ermine_disco::paths::Path;

#[derive(Clone, Debug, Default)]
pub struct SelfStatus {
    pub key: Option<NodePublicKey>,
    pub host: String,
    pub dns_name: String,
    pub id: String,
    pub tailnet_id: String,
    pub addresses: Vec<IpAddr>,
    pub tags: Vec<String>,
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub primary_routes: Vec<ipnet::IpNet>,
}

#[derive(Clone, Debug, Default)]
pub struct PeerStatus {
    pub key: NodePublicKey,
    pub addresses: Vec<IpAddr>,
    pub path: Path,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake: Option<SystemTime>,
    pub last_active: Option<SystemTime>,
    pub host: String,
    pub dns_name: String,
    pub tags: Vec<String>,
    pub home_derp: Option<u16>,
    /// Offers both default routes, as tailscaled's `ExitNodeOption`.
    pub exit_option: bool,
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub primary_routes: Vec<ipnet::IpNet>,
    pub pq: crate::pq::Pq,
    pub last_session: Option<crate::pq::PqKind>,
    /// Tunnel identity and raw (tx, rx) counters at the last sample.
    pub counted: (Option<NonZeroU32>, usize, usize),
}

impl PeerStatus {
    /// tailscaled's `sessionActiveTimeout`.
    const ACTIVE: Duration = Duration::from_secs(45);

    #[must_use]
    pub fn new(key: NodePublicKey) -> Self {
        Self {
            key,
            ..Self::default()
        }
    }

    fn fill(&mut self, peer: &ermine_control::Peer) {
        self.addresses.clear();
        self.addresses
            .extend(peer.addresses.iter().map(ipnet::IpNet::addr));
        self.tags.clone_from(&peer.tags);
        self.allowed_ips.clone_from(&peer.allowed_ips);
        self.primary_routes.clone_from(&peer.primary_routes);
        self.home_derp = peer.home_derp;
        let (_, v4, v6) = crate::exit_offer(peer);
        self.exit_option = v4 && v6;
        self.host.clear();
        self.host.push_str(crate::local::short_name(peer));
        self.dns_name.clone_from(&peer.name);
    }

    /// As tailscaled's `Active`: data moved within the last 45 s. Handshakes and keepalives don't
    /// count.
    pub fn active_at(&self, now: SystemTime) -> bool {
        self.last_active
            .and_then(|at| now.duration_since(at).ok())
            .is_some_and(|age| age < Self::ACTIVE)
    }
}

pub use ermine_io::dataplane::PerfLine;

#[derive(Clone, Debug, Default)]
pub struct StatusSnapshot {
    pub self_: SelfStatus,
    pub peers: Vec<PeerStatus>,
    pub derp_home: u16,
    pub derp_map: Arc<ermine_control::DerpMap>,
    pub exit_node: Option<NodePublicKey>,
    /// No IPv6 comes back through it.
    pub exit_ipv4_only: bool,
    pub backend_state: &'static str,
    /// Problems control reports; local warnables come from `health`.
    pub control_health: Vec<String>,
    pub key_expiry: Option<SystemTime>,
    pub perf: Vec<PerfLine>,
    pub drops: Vec<(&'static str, u64)>,
    pub codel_marked: u64,
    pub traffic: Traffic,
    pub tka: Option<Arc<ermine_control::LockView>>,
    pub exit_watch: ExitWatch,
    /// `--state mem:`.
    pub ephemeral: bool,
}

/// Whether the selected exit is silent while data goes to it, as `--keenetic-exits` tells.
#[derive(Clone, Debug, Default)]
pub struct ExitWatch {
    key: Option<NodePublicKey>,
    last_tx: Option<SystemTime>,
    warned: bool,
}

impl ExitWatch {
    /// As `exits::CONTACT_WINDOW`.
    const SILENCE: Duration = Duration::from_secs(45);

    fn sent(&mut self, key: NodePublicKey, now: SystemTime) {
        (self.key, self.last_tx) = (Some(key), Some(now));
    }

    fn silence(&self, key: NodePublicKey, contact: Duration, now: SystemTime) -> Option<Duration> {
        let sending = (self.last_tx.and_then(|at| now.duration_since(at).ok()))
            .is_some_and(|d| d < Self::SILENCE);
        (self.key == Some(key) && sending && contact >= Self::SILENCE).then_some(contact)
    }
}

/// tailscaled's user-metric `path` labels, the index into `Traffic` byte arrays.
pub const PATHS: [&str; 5] = [
    "direct_ipv4",
    "direct_ipv6",
    "derp",
    "peer_relay_ipv4",
    "peer_relay_ipv6",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub rx_bytes: [u64; 5],
    pub tx_bytes: [u64; 5],
    pub udp_rx: u64,
    pub udp_tx: u64,
    pub derp_rx: u64,
    pub derp_tx: u64,
}

fn path_index(path: Path) -> Option<usize> {
    // The address of a relay is always in IPv6 form.
    let v6 = |a: SocketAddr| usize::from(a.ip().to_canonical().is_ipv6());
    match path {
        Path::Direct(a) => Some(v6(a)),
        Path::Derp(_) => Some(2),
        Path::Relay(a) => Some(3 + v6(a)),
        Path::None => None,
    }
}

/// One peer at a report tick: key, tunnel identity, tx and rx paths, handshake age, tx/rx counters, pq state.
pub type Sample = (
    NodePublicKey,
    NonZeroU32,
    [Path; 2],
    Option<Duration>,
    usize,
    usize,
    crate::pq::Pq,
);

pub type SharedStatus = Arc<Status>;

/// The status behind its lock. A reader takes the snapshot and renders it without the lock. The
/// writer copies it only while a reader still holds the last one.
#[derive(Debug, Default)]
pub struct Status(Mutex<Arc<StatusSnapshot>>);

impl Status {
    pub fn lock(&self) -> StatusGuard<'_> {
        StatusGuard(lock(&self.0))
    }
    pub fn snapshot(&self) -> Arc<StatusSnapshot> {
        Arc::clone(&lock(&self.0))
    }
}

pub struct StatusGuard<'a>(std::sync::MutexGuard<'a, Arc<StatusSnapshot>>);

impl std::ops::Deref for StatusGuard<'_> {
    type Target = StatusSnapshot;
    fn deref(&self) -> &StatusSnapshot {
        &self.0
    }
}
impl std::ops::DerefMut for StatusGuard<'_> {
    fn deref_mut(&mut self) -> &mut StatusSnapshot {
        Arc::make_mut(&mut self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PingKind {
    Disco,
    Tsmp,
}

#[derive(Clone, Debug, Default)]
pub struct PingResult {
    pub ip: Option<IpAddr>,
    pub node_name: String,
    pub err: Option<String>,
    pub latency: Option<Duration>,
    pub endpoint: Option<SocketAddr>,
    pub peer_relay: Option<String>,
    pub derp_region: Option<u16>,
    pub derp_code: String,
}

// Declared after the sender: a waiter woken by the drop finds the channel closed.
#[derive(Debug)]
struct WakeOnDrop(Waker);
impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.0.wake_by_ref();
    }
}

/// Where a ping's result goes; a waker is woken after the result is queued or the request drops.
#[derive(Debug)]
pub struct PingReply {
    tx: SyncSender<PingResult>,
    wake: Option<WakeOnDrop>,
}

impl PingReply {
    pub fn try_send(&self, result: PingResult) -> bool {
        let sent = self.tx.try_send(result).is_ok();
        if let Some(wake) = &self.wake {
            wake.0.wake_by_ref();
        }
        sent
    }
}

#[derive(Debug)]
pub struct PingRequest {
    pub ip: IpAddr,
    pub kind: PingKind,
    pub reply: PingReply,
    pub deadline: std::time::Instant,
    pub cancel: Arc<std::sync::atomic::AtomicBool>,
}

impl PingRequest {
    pub fn new(
        ip: IpAddr,
        kind: PingKind,
        tx: SyncSender<PingResult>,
        wake: Option<Waker>,
    ) -> Self {
        let wake = wake.map(WakeOnDrop);
        Self {
            ip,
            kind,
            reply: PingReply { tx, wake },
            deadline: std::time::Instant::now() + Duration::from_millis(4500),
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }
    pub fn active(&self, now: std::time::Instant) -> bool {
        now < self.deadline && !self.cancel.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl StatusSnapshot {
    pub fn starting() -> SharedStatus {
        Arc::new(Status(Mutex::new(Arc::new(Self {
            backend_state: "Starting",
            ..Self::default()
        }))))
    }

    #[cold]
    pub fn health_lines(&self) -> Vec<String> {
        ermine_core::health::key_expiry(self.key_expiry, SystemTime::now());
        let mut lines = self.control_health.clone();
        ermine_core::health::lines(&mut lines);
        lines
    }

    /// Keeps the counters of known peers.
    #[cold]
    pub fn apply_control(&mut self, snapshot: &ermine_control::Snapshot) {
        let host =
            |p: &[ipnet::IpNet]| -> Vec<IpAddr> { p.iter().map(ipnet::IpNet::addr).collect() };
        self.backend_state = "Running";
        self.tka.clone_from(&snapshot.tka);
        self.self_.key = Some(snapshot.identity.private_key().public_key());
        self.self_.addresses = host(&snapshot.addresses);
        self.self_.host.clear();
        self.self_.host.push_str(
            snapshot
                .self_node
                .name
                .split('.')
                .next()
                .unwrap_or_default(),
        );
        self.self_.dns_name.clone_from(&snapshot.self_node.dns_name);
        self.self_.id.clone_from(&snapshot.self_node.stable_id);
        self.self_
            .tailnet_id
            .clone_from(&snapshot.self_node.stable_tailnet_id);
        self.self_.tags.clone_from(&snapshot.self_node.tags);
        self.self_
            .allowed_ips
            .clone_from(&snapshot.self_node.addresses);
        (self.self_.allowed_ips).extend_from_slice(&snapshot.self_node.routes_approved);
        (self.self_.primary_routes).clone_from(&snapshot.self_node.primary_routes);
        self.derp_map = Arc::clone(&snapshot.derp_map);
        self.control_health.clone_from(&snapshot.self_node.health);
        self.key_expiry = snapshot.self_node.key_expiry;
        // Fast path, no allocation: the same keys in the same places need no check for duplicates.
        if self.peers.len() == snapshot.peers.len()
            && (self.peers.iter().zip(&snapshot.peers))
                .all(|(known, peer)| known.key == peer.public_key)
        {
            for (known, peer) in self.peers.iter_mut().zip(&snapshot.peers) {
                known.fill(peer);
            }
            return;
        }
        // One pass: a map of hundreds of peers must not cost a scan per peer.
        let mut mapped: Vec<&ermine_control::Peer> = Vec::with_capacity(snapshot.peers.len());
        mapped.extend(crate::mapped_peers(snapshot));
        let keys: std::collections::HashSet<_> = mapped.iter().map(|p| p.public_key).collect();
        self.peers.retain(|p| keys.contains(&p.key));
        (self.peers).reserve_exact(mapped.len().saturating_sub(self.peers.len()));
        let mut index: std::collections::HashMap<_, usize> = self
            .peers
            .iter()
            .enumerate()
            .map(|(i, p)| (p.key, i))
            .collect();
        for peer in mapped {
            let at = *index.entry(peer.public_key).or_insert_with(|| {
                self.peers.push(PeerStatus::new(peer.public_key));
                self.peers.len() - 1
            });
            self.peers[at].fill(peer);
        }
    }

    /// `places` is the writer's memory of where each peer was: a checked guess, one pass a tick.
    pub fn sample_all(&mut self, samples: &[Sample], places: &mut Vec<usize>) {
        let now = SystemTime::now();
        places.resize(samples.len(), 0);
        let mut index: Option<std::collections::HashMap<NodePublicKey, usize>> = None;
        for (sample, place) in samples.iter().zip(places) {
            if self.peers.get(*place).is_none_or(|p| p.key != sample.0) {
                let peers = &self.peers;
                let index = index.get_or_insert_with(|| {
                    peers.iter().enumerate().map(|(i, p)| (p.key, i)).collect()
                });
                let Some(&at) = index.get(&sample.0) else {
                    continue;
                };
                *place = at;
            }
            self.record(*place, sample, now);
        }
    }

    fn record(&mut self, at: usize, sample: &Sample, now: SystemTime) {
        let &(key, tunnel, [path, from], since_handshake, tx, rx, pq) = sample;
        let Some(peer) = self.peers.get_mut(at) else {
            return;
        };
        peer.path = path;
        peer.pq = pq;
        if let Some(kind @ (crate::pq::PqKind::Hybrid | crate::pq::PqKind::Classical)) = pq.kind() {
            peer.last_session = Some(kind);
        }
        peer.last_handshake = since_handshake.and_then(|d| now.checked_sub(d));
        let (previous, last_tx, last_rx) = peer.counted;
        let same = previous == Some(tunnel);
        let sent = grown(if same { last_tx } else { 0 }, tx);
        let received = grown(if same { last_rx } else { 0 }, rx);
        if sent != 0 || received != 0 {
            peer.last_active = Some(now);
        }
        peer.tx_bytes = peer.tx_bytes.saturating_add(sent);
        peer.rx_bytes = peer.rx_bytes.saturating_add(received);
        peer.counted = (Some(tunnel), tx, rx);
        for (bytes, path, more) in [
            (&mut self.traffic.tx_bytes, path, sent),
            (&mut self.traffic.rx_bytes, from, received),
        ] {
            if let Some(i) = path_index(path) {
                bytes[i] = bytes[i].saturating_add(more);
            }
        }
        if self.exit_node == Some(key) && sent != 0 {
            self.exit_watch.sent(key, now);
        }
    }

    /// The exit warning, once per report tick after the samples; `contact` is the time
    /// since the exit peer sent anything.
    pub fn check_exit(&mut self, contact: Option<Duration>, now: SystemTime) {
        use ermine_core::health::{Warnable, set_detail};
        let silent = self.exit_node.zip(contact).and_then(|(key, contact)| {
            let quiet = self.exit_watch.silence(key, contact, now)?;
            let peer = self.peers.iter().find(|p| p.key == key);
            let name = peer.map_or_else(|| key.to_string(), |p| p.host.clone());
            Some(format!(
                "Exit node {name} has not answered for {} s",
                quiet.as_secs()
            ))
        });
        match silent {
            Some(detail) => {
                if !std::mem::replace(&mut self.exit_watch.warned, true) {
                    tracing::warn!("health: {detail}");
                }
                set_detail(Warnable::ExitSilent, Some(&detail));
            }
            None if std::mem::take(&mut self.exit_watch.warned) => {
                tracing::info!("health: resolved: the exit node answers again");
                set_detail(Warnable::ExitSilent, None);
            }
            None => {}
        }
    }
}

// Raw counters wrap within one tunnel. A replaced tunnel is told by its identity.
fn grown(last: usize, now: usize) -> u64 {
    u64::try_from(now.wrapping_sub(last)).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    impl StatusSnapshot {
        fn sample(
            &mut self,
            key: &NodePublicKey,
            tunnel: NonZeroU32,
            path: Path,
            since: Option<Duration>,
            (tx, rx): (usize, usize),
            pq: crate::pq::Pq,
        ) {
            self.sample_all(
                &[(*key, tunnel, [path; 2], since, tx, rx, pq)],
                &mut Vec::new(),
            );
        }
    }

    #[test]
    fn a_new_map_keeps_known_peers_drops_gone_ones_and_appends_new_ones()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::tests::{empty_snapshot, node, route_peer};
        let map = |keys: &[u8]| -> Result<ermine_control::Snapshot, Box<dyn std::error::Error>> {
            let mut snapshot = (*empty_snapshot()?).clone();
            snapshot.peers = keys
                .iter()
                .map(|&k| route_peer(i64::from(k), [k; 32], Vec::new()))
                .collect();
            Ok(snapshot)
        };
        let mut s = StatusSnapshot::default();
        s.apply_control(&map(&[1, 2, 3])?);
        s.peers[2].rx_bytes = 7;
        s.apply_control(&map(&[4, 3, 1, 4])?);
        let keys: Vec<_> = s.peers.iter().map(|p| p.key).collect();
        assert_eq!(keys, [node([1; 32]), node([3; 32]), node([4; 32])]);
        assert_eq!(s.peers[1].rx_bytes, 7);
        let mut moved = map(&[1, 3, 4])?;
        moved.peers[1].home_derp = Some(7);
        moved.peers[1].addresses = vec!["100.64.0.3/32".parse()?];
        moved.peers[1].allowed_ips = vec!["100.64.0.3/32".parse()?, "10.0.0.5/32".parse()?];
        s.apply_control(&moved);
        let keys: Vec<_> = s.peers.iter().map(|p| p.key).collect();
        assert_eq!(keys, [node([1; 32]), node([3; 32]), node([4; 32])]);
        let peer = &s.peers[1];
        assert_eq!((peer.home_derp, peer.rx_bytes), (Some(7), 7));
        assert_eq!(peer.addresses, ["100.64.0.3".parse::<IpAddr>()?]);
        s.apply_control(&map(&[1, 5, 4])?);
        let keys: Vec<_> = s.peers.iter().map(|p| p.key).collect();
        assert_eq!(keys, [node([1; 32]), node([4; 32]), node([5; 32])]);
        Ok(())
    }

    fn sampled(n: u16) -> Result<(StatusSnapshot, Vec<Sample>), Box<dyn std::error::Error>> {
        use crate::tests::{empty_snapshot, node, route_peer};
        let key = |k: u16| {
            let mut bytes = [5; 32];
            bytes[..2].copy_from_slice(&k.to_be_bytes());
            bytes
        };
        let mut snapshot = (*empty_snapshot()?).clone();
        snapshot.peers = (0..n)
            .map(|k| route_peer(i64::from(k), key(k), Vec::new()))
            .collect();
        let mut status = StatusSnapshot::default();
        status.apply_control(&snapshot);
        let samples = (0..n)
            .rev()
            .map(|k| {
                let tunnel = NonZeroU32::MIN.saturating_add(u32::from(k));
                let rx = usize::from(k) + 1;
                (
                    node(key(k)),
                    tunnel,
                    [Path::Derp(900); 2],
                    None,
                    0,
                    rx,
                    crate::pq::Pq::default(),
                )
            })
            .collect();
        Ok((status, samples))
    }

    #[test]
    fn a_tick_of_samples_finds_each_peer() -> Result<(), Box<dyn std::error::Error>> {
        let (mut status, mut samples) = sampled(50)?;
        let mut places = Vec::new();
        let check = |status: &StatusSnapshot, samples: &[Sample]| {
            for sample in samples {
                let peer = status.peers.iter().find(|p| p.key == sample.0);
                if let Some(peer) = peer {
                    assert_eq!(peer.counted, (Some(sample.1), sample.4, sample.5));
                }
            }
        };
        status.sample_all(&samples, &mut places);
        check(&status, &samples);
        assert_eq!(status.peers[7].rx_bytes, 8);
        assert_eq!(places[0], 49);
        for sample in &mut samples {
            sample.5 += 10;
        }
        status.sample_all(&samples, &mut places);
        check(&status, &samples);
        assert_eq!(status.peers[7].rx_bytes, 18);
        status.peers.swap(3, 40);
        status.peers.remove(10);
        for sample in &mut samples {
            sample.5 += 10;
        }
        status.sample_all(&samples, &mut places);
        check(&status, &samples);
        assert_eq!(status.peers.len(), 49);
        assert!(
            status
                .peers
                .iter()
                .all(|p| p.rx_bytes == p.counted.2 as u64)
        );
        samples.truncate(5);
        status.sample_all(&samples, &mut places);
        status.sample_all(&[], &mut places);
        check(&status, &samples);
        Ok(())
    }

    #[test]
    #[ignore = "explicit status-sample performance harness"]
    fn profile_sample_time() -> Result<(), Box<dyn std::error::Error>> {
        let (mut status, samples) = sampled(1000)?;
        let rounds = 20_u32;
        let mut places = Vec::new();
        let start = std::time::Instant::now();
        status.sample_all(&samples, &mut places);
        println!("one_pass first us={}", start.elapsed().as_micros());
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            status.sample_all(&samples, &mut places);
        }
        println!("one_pass us={}", (start.elapsed() / rounds).as_micros());
        Ok(())
    }

    #[test]
    fn replacement_after_high_counter_does_not_look_like_wrap() {
        let key = ermine_crypto::keys::NodePrivateKey::random().public_key();
        let mut status = StatusSnapshot::default();
        status.peers.push(PeerStatus {
            counted: (NonZeroU32::new(1), usize::MAX / 2 + 1, usize::MAX / 2 + 1),
            ..PeerStatus::new(key)
        });
        status.sample(
            &key,
            NonZeroU32::new(2).unwrap(),
            Path::None,
            None,
            (0, 0),
            crate::pq::Pq::default(),
        );
        assert_eq!((status.peers[0].tx_bytes, status.peers[0].rx_bytes), (0, 0));
        let hybrid = crate::pq::Peer::default().status(Some(ermine_wg::pq::Keyed::Hybrid));
        for pq in [hybrid, crate::pq::Pq::default()] {
            status.sample(
                &key,
                NonZeroU32::new(2).unwrap(),
                Path::None,
                None,
                (0, 0),
                pq,
            );
            assert_eq!(
                status.peers[0].last_session,
                Some(crate::pq::PqKind::Hybrid)
            );
        }
    }

    #[test]
    fn samples_accumulate_across_wraps_and_new_tunnels() -> Result<(), Box<dyn std::error::Error>> {
        let key: NodePublicKey = ermine_crypto::keys::NodePrivateKey::random().public_key();
        let mut s = StatusSnapshot::default();
        s.peers.push(PeerStatus {
            counted: (NonZeroU32::new(1), usize::MAX - 9, 0),
            ..PeerStatus::new(key)
        });
        let direct: SocketAddr = "192.0.2.1:41641".parse()?;
        s.sample(
            &key,
            NonZeroU32::new(1).unwrap(),
            Path::Direct(direct),
            Some(Duration::from_secs(5)),
            (usize::MAX - 4, 40),
            crate::pq::Pq::default(),
        );
        // tx wraps; then rx restarts at 7 on a new tunnel.
        s.sample(
            &key,
            NonZeroU32::new(1).unwrap(),
            Path::Derp(900),
            None,
            (10, 50),
            crate::pq::Pq::default(),
        );
        s.sample(
            &key,
            NonZeroU32::new(2).unwrap(),
            Path::Derp(900),
            None,
            (0, 7),
            crate::pq::Pq::default(),
        );
        let p = &s.peers[0];
        assert_eq!(p.path, Path::Derp(900));
        assert_eq!(p.tx_bytes, 20);
        assert_eq!(p.rx_bytes, 57);
        assert!(p.last_handshake.is_none());
        assert_eq!(s.traffic.tx_bytes, [5, 0, 15, 0, 0]);
        assert_eq!(s.traffic.rx_bytes, [40, 0, 17, 0, 0]);
        s.sample(
            &key,
            NonZeroU32::new(2).unwrap(),
            Path::Direct(direct),
            Some(Duration::from_secs(5)),
            (0, 7),
            crate::pq::Pq::default(),
        );
        let at = s.peers[0].last_handshake.ok_or("handshake")?;
        let age = SystemTime::now().duration_since(at)?;
        assert!(age >= Duration::from_secs(5) && age < Duration::from_secs(60));
        Ok(())
    }

    #[test]
    fn bytes_count_on_the_path_that_carried_them() -> Result<(), Box<dyn std::error::Error>> {
        use ermine_disco::relay::geneve::relay_addr;
        let key = ermine_crypto::keys::NodePrivateKey::random().public_key();
        let mut s = StatusSnapshot::default();
        s.peers.push(PeerStatus::new(key));
        let relay4 = Path::Relay(relay_addr("192.0.2.7:41642".parse()?, 7, false));
        let relay6 = Path::Relay(relay_addr("[2001:db8::7]:41642".parse()?, 7, false));
        let direct = Path::Direct("192.0.2.1:41641".parse()?);
        let mut at = |paths, tx, rx| {
            let sample = (
                key,
                NonZeroU32::MIN,
                paths,
                None,
                tx,
                rx,
                crate::pq::Pq::default(),
            );
            s.sample_all(&[sample], &mut Vec::new());
        };
        at([relay4, direct], 5, 7);
        at([relay6, relay4], 16, 20);
        assert_eq!(s.traffic.tx_bytes, [0, 0, 0, 5, 11]);
        assert_eq!(s.traffic.rx_bytes, [7, 0, 0, 13, 0]);
        Ok(())
    }

    #[test]
    fn a_silent_exit_warns_until_it_answers() {
        let key: NodePublicKey = ermine_crypto::keys::NodePrivateKey::random().public_key();
        let other: NodePublicKey = ermine_crypto::keys::NodePrivateKey::random().public_key();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let at = |s: u64| t0 + Duration::from_secs(s);
        let quiet = |s: u64| Duration::from_secs(s);
        let mut w = ExitWatch::default();
        assert_eq!(w.silence(key, quiet(100), at(0)), None);
        w.sent(key, at(50));
        assert_eq!(w.silence(key, quiet(44), at(50)), None);
        assert_eq!(w.silence(key, quiet(45), at(50)), Some(quiet(45)));
        assert_eq!(w.silence(other, quiet(45), at(50)), None);
        assert_eq!(w.silence(key, quiet(100), at(95)), None);
        w.sent(other, at(96));
        assert_eq!(w.silence(key, quiet(100), at(96)), None);

        let mut s = StatusSnapshot {
            exit_node: Some(other),
            exit_watch: w,
            ..StatusSnapshot::default()
        };
        let warned = |s: &StatusSnapshot| {
            s.health_lines()
                .iter()
                .any(|l| l.starts_with("Exit node ") && l.ends_with(" has not answered for 60 s"))
        };
        s.check_exit(Some(quiet(60)), at(97));
        assert!(warned(&s));
        s.check_exit(Some(quiet(1)), at(98));
        assert!(!warned(&s));
        s.check_exit(Some(quiet(60)), at(99));
        assert!(warned(&s));
        s.exit_node = None;
        s.check_exit(None, at(100));
        assert!(!warned(&s));
    }

    #[test]
    fn active_follows_data_not_handshakes() -> Result<(), Box<dyn std::error::Error>> {
        let key: NodePublicKey = ermine_crypto::keys::NodePrivateKey::random().public_key();
        let mut s = StatusSnapshot::default();
        s.peers.push(PeerStatus::new(key));
        let tunnel = NonZeroU32::new(1).ok_or("tunnel")?;
        let fresh = Some(Duration::from_secs(1));
        s.sample(
            &key,
            tunnel,
            Path::Derp(900),
            fresh,
            (0, 0),
            crate::pq::Pq::default(),
        );
        assert!(s.peers[0].last_active.is_none(), "a handshake is not data");
        assert!(!s.peers[0].active_at(SystemTime::now()));
        s.sample(
            &key,
            tunnel,
            Path::Derp(900),
            fresh,
            (0, 100),
            crate::pq::Pq::default(),
        );
        let at = s.peers[0].last_active.ok_or("received data")?;
        assert!(s.peers[0].active_at(at + Duration::from_secs(44)));
        assert!(!s.peers[0].active_at(at + Duration::from_secs(45)));
        s.sample(
            &key,
            tunnel,
            Path::Derp(900),
            fresh,
            (0, 100),
            crate::pq::Pq::default(),
        );
        assert_eq!(s.peers[0].last_active, Some(at));
        assert!(!s.peers[0].active_at(at - Duration::from_secs(1)));
        s.peers[0].last_active = None;
        s.sample(
            &key,
            tunnel,
            Path::Derp(900),
            fresh,
            (60, 100),
            crate::pq::Pq::default(),
        );
        assert!(s.peers[0].last_active.is_some(), "sent data");
        Ok(())
    }
}
