//! `LocalAPI` work in the RX loop: disco pings and the per-peer status sample.
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use super::{Engine, Snapshot};
use crate::status::{PingKind, PingRequest, PingResult, Sample, SharedStatus};
use ermine_core::poll::Wake;
use ermine_crypto::keys::NodePublicKey;
use ermine_disco::discovery::Send;
use ermine_disco::paths::Path;
use ipnet::IpNet;

static PING_WAKE: OnceLock<Option<Wake>> = OnceLock::new();
pub fn notify_ping() {
    if let Some(Some(wake)) = PING_WAKE.get() {
        wake.wake();
    }
}

// Pings in flight at once.
const MAX_WAITING: usize = 8;

pub struct Local {
    status: SharedStatus,
    pings: Receiver<PingRequest>,
    wake: Option<&'static Wake>,
    next: Option<PingRequest>,
    waiting: Vec<Waiting>,
    exit: Option<NodePublicKey>,
    exit_ipv4_only: bool,
    exit_contact: Option<Duration>,
    samples: Vec<Sample>,
    // Where each sample's peer is in the status: see `StatusSnapshot::sample_all`.
    places: Vec<usize>,
}

impl Drop for Local {
    fn drop(&mut self) {
        self.status.lock().backend_state = "Stopped";
    }
}

struct Waiting {
    id: [u8; 12],
    // TSMP: data, (source, destination), sealed and sent yet.
    tsmp: Option<([u8; 8], (std::net::IpAddr, std::net::IpAddr), bool)>,
    key: NodePublicKey,
    to: SocketAddr,
    req: PingRequest,
}

impl Local {
    pub fn new(status: SharedStatus, pings: Receiver<PingRequest>) -> Self {
        Self {
            status,
            pings,
            wake: PING_WAKE.get_or_init(|| Wake::new().ok()).as_ref(),
            next: None,
            waiting: Vec::new(),
            exit: None,
            exit_ipv4_only: false,
            exit_contact: None,
            samples: Vec::new(),
            places: Vec::new(),
        }
    }

    #[cold]
    pub fn set_perf(&self, name: &str, value: String, note: Option<String>) {
        let mut status = self.status.lock();
        if let Some(line) = status.perf.iter_mut().find(|l| l.name == name) {
            line.value = value;
            if let Some(note) = note {
                line.note = note;
            }
        }
    }

    /// Publishes the drop counters and CE marks, once per report tick.
    #[cold]
    pub fn set_drops(&self, drops: &[(&'static str, u64)], codel_marked: u64) {
        let mut status = self.status.lock();
        status.drops.clear();
        status.drops.extend_from_slice(drops);
        if !drops.is_empty() {
            let refused = ermine_core::source::refused();
            status.drops.push(("source-refused", refused));
        }
        status.codel_marked = codel_marked;
    }

    #[cold]
    pub fn set_wire_packets(&self, [udp_rx, udp_tx, derp_rx, derp_tx]: [u64; 4]) {
        let mut status = self.status.lock();
        let t = &mut status.traffic;
        (t.udp_rx, t.udp_tx, t.derp_rx, t.derp_tx) = (udp_rx, udp_tx, derp_rx, derp_tx);
    }

    pub(super) fn wake(&self) -> Option<&Wake> {
        self.wake
    }
    pub(super) fn busy(&self) -> bool {
        self.next.is_some() || !self.waiting.is_empty()
    }
    #[inline]
    pub(super) fn due(&mut self) -> bool {
        if self.next.is_none() {
            self.next = self.pings.try_recv().ok();
        }
        self.next.is_some() || !self.waiting.is_empty()
    }

    #[cold]
    pub(super) fn pings(
        &mut self,
        mut engine: Option<&mut Engine>,
        map: Option<&Snapshot>,
        home: u16,
        send: &mut Send<'_>,
    ) {
        for _ in 0..MAX_WAITING {
            let Some(req) = self.next.take().or_else(|| self.pings.try_recv().ok()) else {
                break;
            };
            if !req.active(Instant::now()) {
                continue;
            }
            if self.waiting.len() >= MAX_WAITING {
                fail(&req, "too many pings in flight");
                continue;
            }
            let Some(e) = engine.as_deref_mut() else {
                fail(&req, "not running");
                continue;
            };
            // Longest prefix: advertised subnets resolve as in forwarding.
            let Some(key) = e.ownership.peer(&req.ip) else {
                fail(&req, "no matching peer");
                continue;
            };
            if req.kind == PingKind::Tsmp {
                self.start_tsmp(e, key, req, send);
                continue;
            }
            let to = match e.discovery.path(&key) {
                Path::Direct(addr) | Path::Relay(addr) => addr,
                Path::Derp(region) => ermine_derp::synthetic(region),
                Path::None => e
                    .peers
                    .get_mut(&key)
                    .and_then(|p| p.roaming)
                    .unwrap_or_else(|| ermine_derp::synthetic(e.discovery.derp_home(&key))),
            };
            let now = Instant::now();
            match e.discovery.user_ping(key, to, now, send) {
                Ok(Some(id)) => self.waiting.push(Waiting {
                    id,
                    tsmp: None,
                    key,
                    to,
                    req,
                }),
                Ok(None) => fail(&req, "peer has no discovery key"),
                Err(_) => fail(&req, "cannot send ping"),
            }
        }
        let now = Instant::now();
        let mut i = 0;
        while let Some(w) = self.waiting.get_mut(i) {
            let expired = !w.req.active(now);
            let rtt = engine.as_deref_mut().and_then(|e| match &mut w.tsmp {
                // Retry until a handshake gives the ping a session.
                Some((data, addrs, out)) => {
                    if !*out && !expired {
                        *out = super::tsmp::ping(e, &w.key, *addrs, *data, send);
                    }
                    e.tsmp.result(*data, expired)
                }
                None => e.discovery.user_result(w.id, expired),
            });
            if rtt.is_none() && !expired {
                i += 1;
                continue;
            }
            let w = self.waiting.swap_remove(i);
            // Dropped without an answer, which the LocalAPI reports as a timeout.
            let Some(rtt) = rtt else {
                continue;
            };
            let peer = map.and_then(|m| m.peers.iter().find(|p| p.public_key == w.key));
            // A disco pong comes from the peer itself, a TSMP one from the address asked.
            let own = peer.filter(|_| w.tsmp.is_none());
            let own = own.and_then(|p| p.addresses.first()).map(IpNet::addr);
            let mut result = PingResult {
                ip: own.or(Some(w.req.ip)),
                node_name: peer.map_or_default(short_name).to_owned(),
                latency: Some(rtt),
                ..PingResult::default()
            };
            match ermine_derp::region_of(w.to) {
                // TSMP reports no path; tailscale prints "via TSMP".
                _ if w.tsmp.is_some() => (),
                None => {
                    result.peer_relay = ermine_io::geneve::describe(w.to);
                    result.endpoint = (result.peer_relay.is_none())
                        .then(|| ermine_core::underlay::normalize(w.to));
                }
                Some(region) => {
                    let region = if region == 0 { home } else { region };
                    result.derp_region = Some(region);
                    if let Some(r) = map.and_then(|m| m.derp_map.regions.get(&region)) {
                        result.derp_code.clone_from(&r.code);
                    }
                }
            }
            let _ = w.req.reply.try_send(result);
        }
    }

    fn start_tsmp(
        &mut self,
        e: &mut Engine,
        key: NodePublicKey,
        req: PingRequest,
        send: &mut Send<'_>,
    ) {
        let mut data = [0; 8];
        let Some(src) = super::tsmp::source(&e.addresses, req.ip)
            .filter(|_| ermine_crypto::random::fill(&mut data).is_ok())
        else {
            return fail(&req, "no local address for that family");
        };
        let delivered = super::tsmp::ping(e, &key, (src, req.ip), data, send);
        self.waiting.push(Waiting {
            id: [0; 12],
            tsmp: Some((data, (src, req.ip), delivered)),
            key,
            to: ermine_derp::synthetic(0),
            req,
        });
    }

    pub(super) fn sample(&mut self, engine: Option<&mut Engine>, home: u16) {
        self.samples.clear();
        self.exit_contact = None;
        let Some(e) = engine else {
            return;
        };
        self.exit = e.exit_peer;
        self.exit_ipv4_only = e.exit6.closed();
        let now = ermine_wg::Clock::now();
        if let Some(peer) = self.exit.and_then(|key| e.peers.get_mut(&key)) {
            self.exit_contact = Some(peer.tunnel.time_since_contact(now));
        }
        let at = |addr| match ermine_derp::region_of(addr) {
            Some(0) => Path::Derp(home),
            Some(region) => Path::Derp(region),
            None if ermine_disco::relay::geneve::is_relay(addr) => Path::Relay(addr),
            None => Path::Direct(ermine_core::underlay::normalize(addr)),
        };
        for (key, peer) in e.peers.iter_mut() {
            let path = match e.discovery.path(key) {
                Path::None => peer.roaming.map_or(Path::None, at),
                Path::Direct(addr) => at(addr),
                Path::Derp(0) => Path::Derp(home),
                path => path,
            };
            let from = peer.received_from.map_or(path, at);
            let (since, tx, rx) = peer.tunnel.stats(now);
            let pq = peer.pq_status();
            self.samples
                .push((*key, peer.index.0, [path, from], since, tx, rx, pq));
        }
    }

    pub(super) fn publish(&mut self, home: u16) {
        let mut status = self.status.lock();
        status.derp_home = home;
        status.exit_node = self.exit;
        status.exit_ipv4_only = self.exit_ipv4_only;
        status.sample_all(&self.samples, &mut self.places);
        status.check_exit(self.exit_contact, std::time::SystemTime::now());
    }
}

pub(crate) fn short_name(peer: &ermine_control::Peer) -> &str {
    match peer.name.split('.').next() {
        Some(label) if !label.is_empty() => label,
        _ => &peer.host,
    }
}

#[cold]
fn fail(req: &PingRequest, err: &'static str) {
    let _ = req.reply.try_send(PingResult {
        ip: Some(req.ip),
        err: Some(err.to_owned()),
        ..PingResult::default()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{PingKind, StatusSnapshot};
    use ermine_control::shared::{DerpMap, DerpRegion};
    use ermine_control::{Identity, Peer};
    use ermine_crypto::keys::{DiscoKeyPair, NodePrivateKey};
    use std::sync::{Arc, mpsc};
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
    type Out = Vec<(Vec<u8>, SocketAddr)>;

    struct Node {
        engine: Engine,
        snapshot: Snapshot,
    }

    // Two committed engines that know each other; B is 100.64.0.2 at `B_ADDR`, home DERP 900.
    const A_ADDR: &str = "192.0.2.1:41641";
    const B_ADDR: &str = "192.0.2.2:41641";
    fn pair() -> Result<(Node, Node)> {
        let ids = [0, 1].map(|_| {
            Arc::new(Identity::new(
                NodePrivateKey::random(),
                DiscoKeyPair::random(),
            ))
        });
        let node = |me: usize, ip: &str, name: &str, at: &str| -> Result<Node> {
            let other = &ids[1 - me];
            let peer = Peer {
                public_key: other.private_key().public_key(),
                disco_key: Some(other.disco_key().public()),
                addresses: vec![ip.parse()?],
                allowed_ips: vec![ip.parse()?],
                endpoints: vec![at.parse()?],
                home_derp: Some(900),
                name: format!("{name}.example.ts.net."),
                host: name.to_uppercase(),
                ..Default::default()
            };
            let mut derp_map = DerpMap::default();
            derp_map.regions.insert(
                900,
                DerpRegion {
                    id: 900,
                    code: "fra".into(),
                    ..Default::default()
                },
            );
            let snapshot = Snapshot {
                identity: Arc::clone(&ids[me]),
                addresses: vec![
                    if me == 0 {
                        "100.64.0.1/32"
                    } else {
                        "100.64.0.2/32"
                    }
                    .parse()?,
                ],
                peers: vec![peer].into(),
                derp_map: Arc::new(derp_map),
                ..(*crate::tests::empty_snapshot()?).clone()
            };
            let mut engine = Engine::new(Arc::clone(&ids[me]));
            engine.commit(&snapshot, 7)?;
            Ok(Node { engine, snapshot })
        };
        Ok((
            node(0, "100.64.0.2/32", "b", B_ADDR)?,
            node(1, "100.64.0.1/32", "a", A_ADDR)?,
        ))
    }

    fn request(tx: &mpsc::SyncSender<PingRequest>, ip: &str) -> Result<mpsc::Receiver<PingResult>> {
        let (reply, result) = mpsc::sync_channel(1);
        tx.send(PingRequest::new(ip.parse()?, PingKind::Disco, reply, None))?;
        Ok(result)
    }

    fn deliver(out: &mut Out, to: &mut Node, from: SocketAddr) -> Result<Out> {
        let mut replies = Out::new();
        for (mut bytes, _) in out.drain(..) {
            to.engine
                .discovery
                .receive(&mut bytes, from, Instant::now(), &mut |_, b, dst| {
                    replies.push((b.to_vec(), dst));
                })?;
        }
        Ok(replies)
    }

    #[test]
    fn published_drops_carry_the_refused_sources() {
        let status = StatusSnapshot::starting();
        let (_tx, rx) = mpsc::sync_channel(1);
        let local = Local::new(Arc::clone(&status), rx);
        local.set_drops(&[("acl", 1)], 0);
        let drops = status.lock().drops.clone();
        assert_eq!(drops[0], ("acl", 1));
        assert_eq!(drops[1].0, "source-refused");
        local.set_drops(&[], 0);
        let drops = status.lock().drops.clone();
        assert_eq!(drops, []);
    }

    #[test]
    fn a_pong_over_a_peer_relay_is_not_a_direct_path() -> Result<()> {
        let (mut a, mut b) = pair()?;
        let relay = ermine_io::geneve::relay_addr("203.0.113.9:40000".parse()?, 7, false);
        let b_key = b.snapshot.identity.private_key().public_key();
        a.engine.peers.get_mut(&b_key).ok_or("peer")?.roaming = Some(relay);
        let (tx, rx) = mpsc::sync_channel(8);
        let mut local = Local::new(StatusSnapshot::starting(), rx);
        let mut out = Out::new();
        let run = |local: &mut Local, a: &mut Node, out: &mut Out| {
            local.pings(
                Some(&mut a.engine),
                Some(&a.snapshot),
                900,
                &mut |_, b, to| {
                    out.push((b.to_vec(), to));
                },
            );
        };
        let result = request(&tx, "100.64.0.2")?;
        run(&mut local, &mut a, &mut out);
        out.retain(|(_, to)| *to == relay);
        let mut pong = deliver(&mut out, &mut b, A_ADDR.parse()?)?;
        deliver(&mut pong, &mut a, relay)?;
        run(&mut local, &mut a, &mut out);
        let res = result.try_recv()?;
        assert_eq!(res.endpoint, None);
        assert_eq!(res.peer_relay.as_deref(), Some("203.0.113.9:40000:vni:7"));
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One scenario across paths and ping kinds.
    fn pings_report_rtt_and_path_and_status_has_peer_values() -> Result<()> {
        let (mut a, mut b) = pair()?;
        let (a_addr, b_addr): (SocketAddr, SocketAddr) = (A_ADDR.parse()?, B_ADDR.parse()?);
        let status = StatusSnapshot::starting();
        let (tx, rx) = mpsc::sync_channel(8);
        let mut local = Local::new(Arc::clone(&status), rx);
        assert!(!local.due());
        let mut out = Out::new();
        let run = |local: &mut Local, a: &mut Node, out: &mut Out| {
            local.pings(
                Some(&mut a.engine),
                Some(&a.snapshot),
                900,
                &mut |_, b, to| {
                    out.push((b.to_vec(), to));
                },
            );
        };

        let result = request(&tx, "100.64.0.2")?;
        assert!(local.due());
        run(&mut local, &mut a, &mut out);
        assert_eq!(out[0].1, ermine_derp::synthetic(900));
        let derp = ermine_derp::synthetic(900);
        let mut pong = deliver(&mut out, &mut b, derp)?;
        std::thread::sleep(Duration::from_millis(2));
        deliver(&mut pong, &mut a, derp)?;
        run(&mut local, &mut a, &mut out);
        let res = result.try_recv()?;
        assert_eq!(
            (res.err, res.derp_region, res.endpoint),
            (None, Some(900), None)
        );
        assert_eq!(
            (res.derp_code.as_str(), res.node_name.as_str()),
            ("fra", "b")
        );
        assert!(res.latency.ok_or("latency")? >= Duration::from_millis(2));
        assert!(!local.due());

        let b_key = b.snapshot.identity.private_key().public_key();
        a.engine
            .discovery
            .probe(b_key, None, Instant::now(), &mut |_, bytes, to| {
                out.push((bytes.to_vec(), to));
            })?;
        out.retain(|(_, to)| *to == b_addr);
        let mut pong = deliver(&mut out, &mut b, a_addr)?;
        deliver(&mut pong, &mut a, b_addr)?;
        let result = request(&tx, "100.64.0.2")?;
        run(&mut local, &mut a, &mut out);
        assert_eq!(out[0].1, b_addr);
        let mut pong = deliver(&mut out, &mut b, a_addr)?;
        deliver(&mut pong, &mut a, b_addr)?;
        run(&mut local, &mut a, &mut out);
        let res = result.try_recv()?;
        assert_eq!(
            (res.err, res.endpoint, res.derp_region),
            (None, Some(b_addr), None)
        );
        assert!(res.latency.ok_or("latency")? > Duration::ZERO);

        let (reply, tsmp) = mpsc::sync_channel(1);
        tx.send(PingRequest::new(
            "100.64.0.2".parse()?,
            PingKind::Tsmp,
            reply,
            None,
        ))?;
        out.clear();
        run(&mut local, &mut a, &mut out);
        assert!(tsmp.try_recv().is_err());
        assert!(
            out.iter()
                .any(|(bytes, _)| bytes.len() == 148 && bytes[0] == 1)
        );
        assert!(
            local
                .waiting
                .last()
                .is_some_and(|w| w.tsmp.is_some_and(|t| !t.2))
        );
        if let Some(w) = local.waiting.last_mut() {
            w.req.deadline = Instant::now();
        }
        run(&mut local, &mut a, &mut out);
        assert!(matches!(
            tsmp.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        out.clear();

        a.engine
            .ownership
            .set_prefixes(vec![("10.9.0.0/24".parse()?, b_key)]);
        let subnet = request(&tx, "10.9.0.5")?;
        run(&mut local, &mut a, &mut out);
        assert!(subnet.try_recv().is_err());
        assert_eq!(local.waiting.last().map(|w| w.key), Some(b_key));
        let mut pong = deliver(&mut out, &mut b, a_addr)?;
        deliver(&mut pong, &mut a, b_addr)?;
        run(&mut local, &mut a, &mut out);
        assert_eq!(subnet.try_recv()?.ip, Some("100.64.0.2".parse()?));
        out.clear();

        let unknown = request(&tx, "100.64.0.9")?;
        let lost = request(&tx, "100.64.0.2")?;
        run(&mut local, &mut a, &mut out);
        assert_eq!(unknown.try_recv()?.err.as_deref(), Some("no matching peer"));
        local.waiting[0].req.deadline = Instant::now();
        run(&mut local, &mut a, &mut out);
        assert!(matches!(
            lost.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        let stopped = request(&tx, "100.64.0.2")?;
        local.pings(None, None, 900, &mut |_, _, _| {});
        assert_eq!(stopped.try_recv()?.err.as_deref(), Some("not running"));

        status.lock().apply_control(&a.snapshot);
        a.engine.exit6 = super::super::exit6::tests::closed();
        // The peer answers over a relay while we send directly.
        let relay = ermine_io::geneve::relay_addr("203.0.113.9:40000".parse()?, 7, false);
        for (_, peer) in a.engine.peers.iter_mut() {
            peer.received_from = Some(relay);
        }
        local.sample(Some(&mut a.engine), 900);
        let paths = [Path::Direct(b_addr), Path::Relay(relay)];
        assert_eq!(local.samples[0].2, paths);
        local.publish(900);
        let snap = status.lock();
        assert_eq!(snap.derp_home, 900);
        assert!(snap.exit_ipv4_only);
        let p = &snap.peers[0];
        assert_eq!(
            (p.host.as_str(), p.dns_name.as_str()),
            ("b", "b.example.ts.net.")
        );
        assert_eq!(p.path, Path::Direct(b_addr));
        assert_eq!((p.rx_bytes, p.tx_bytes, p.last_handshake), (0, 0, None));
        Ok(())
    }
}
