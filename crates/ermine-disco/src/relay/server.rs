//! Peer relay server: a fixed table of endpoints, one UDP socket, one thread.
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::wire::{self, Bind};
use crate::discovery::{SEALED, box_for, claimed_sender, nonce, open_with, random, seal_into};
use crate::relay::geneve;
use ermine_control::Identity;
use ermine_core::backoff::Backoff;
use ermine_core::poll::{PollFd, PollFlags, Stop, poll};
use ermine_core::small::lock;
use ermine_core::underlay::{Family, ManagedSocket};
use ermine_crypto::blake2s;
use ermine_crypto::keys::{DiscoKeyPair, DiscoPublicKey, ExportableKey};
use ermine_crypto::salsa20::SecretBox;
use ermine_io::dataplane::Stats;
use ermine_io::pages::Quiet;
use ermine_io::udp_batch::{self, Receiver, Sender};

pub const CAPACITY: usize = 64;
pub const MAX_PER_CLIENT: usize = 8;
const INDEX: usize = 128;
pub const BIND_LIFETIME: Duration = Duration::from_secs(30);
pub const STEADY_LIFETIME: Duration = Duration::from_secs(300);
const ROTATE: Duration = Duration::from_secs(120);
const DRAW_RETRY_MIN: Duration = Duration::from_secs(1);
const DRAW_RETRY_MAX: Duration = Duration::from_secs(30);
const SEND_BUDGET: Duration = Duration::from_millis(2);

struct Ep {
    vni: u32,
    lamport: u64,
    clients: [DiscoPublicKey; 2],
    requester: DiscoPublicKey,
    at: Instant,
    generation: [u32; 2],
    bound: [Option<SocketAddr>; 2],
    seen: [Instant; 2],
    // The shared box with each client, derived at first use; the inner None is a low-order key.
    boxes: [std::cell::OnceCell<Option<SecretBox>>; 2],
}

impl Ep {
    fn is_bound(&self) -> bool {
        self.bound.iter().all(Option::is_some)
    }
    fn expires(&self) -> Instant {
        if self.is_bound() {
            self.seen[0].min(self.seen[1]) + STEADY_LIFETIME
        } else {
            self.at + BIND_LIFETIME
        }
    }
    fn expired(&self, now: Instant) -> bool {
        if self.is_bound() {
            self.seen
                .iter()
                .any(|t| now.saturating_duration_since(*t) > STEADY_LIFETIME)
        } else {
            now.saturating_duration_since(self.at) > BIND_LIFETIME
        }
    }
}

pub struct Table {
    eps: Vec<Option<Ep>>,
    lamport: u64,
    // Current and previous challenge secrets; the previous one exists only after a rotation.
    secrets: [Option<[u8; 32]>; 2],
    enabled: bool,
    stopped: bool,
    rotate_at: Instant,
    rotate_backoff: Backoff,
    next_vni: u32,
    index: [u8; INDEX],
    epoch: u32,
}

struct Authorization {
    epoch: u32,
    expires: Option<Instant>,
}

impl Authorization {
    fn deadline(&self, now: Instant) -> Instant {
        let budget = now + SEND_BUDGET;
        self.expires.map_or(budget, |expires| expires.min(budget))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Reply(usize),
    Forward(SocketAddr),
}

fn sorted(a: &DiscoPublicKey, b: &DiscoPublicKey) -> [DiscoPublicKey; 2] {
    if a.bytes() <= b.bytes() {
        [*a, *b]
    } else {
        [*b, *a]
    }
}

// None when randomness failed: no predictable MAC key is ever installed.
fn fresh_secret() -> Option<[u8; 32]> {
    let mut secret = [0; 32];
    random(&mut secret).ok().map(|()| secret)
}

impl Table {
    pub fn new(now: Instant) -> Self {
        let secrets = [fresh_secret(), None];
        let drawn = secrets[0].is_some();
        let mut vni = [0; 4];
        let _ = random(&mut vni);
        Self {
            eps: (0..CAPACITY).map(|_| None).collect(),
            lamport: 0,
            secrets,
            enabled: true,
            stopped: false,
            rotate_at: if drawn { now + ROTATE } else { now },
            rotate_backoff: Backoff::new(DRAW_RETRY_MIN, DRAW_RETRY_MAX),
            next_vni: u32::from_be_bytes(vni) % geneve::MAX_VNI + 1,
            index: [0; INDEX],
            epoch: 1,
        }
    }

    fn authorization(&self) -> Authorization {
        Authorization {
            epoch: self.epoch,
            expires: None,
        }
    }

    fn permits(&self, auth: &Authorization) -> bool {
        self.epoch == auth.epoch
    }

    fn invalidate(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }

    fn hash(vni: u32) -> usize {
        (vni.wrapping_mul(0x9E37_79B1) >> 25) as usize % INDEX
    }

    fn rebuild(&mut self) {
        self.index = [0; INDEX];
        for (i, e) in self.eps.iter().enumerate() {
            let Some(e) = e else { continue };
            let mut h = Self::hash(e.vni);
            while self.index[h] != 0 {
                h = (h + 1) % INDEX;
            }
            self.index[h] = u8::try_from(i + 1).unwrap_or(0);
        }
    }

    #[inline]
    fn slot_of(&self, vni: u32) -> Option<usize> {
        let mut h = Self::hash(vni);
        for _ in 0..INDEX {
            let at = usize::from(self.index[h]).checked_sub(1)?;
            if self.eps[at].as_ref().is_some_and(|e| e.vni == vni) {
                return Some(at);
            }
            h = (h + 1) % INDEX;
        }
        None
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn len(&self) -> usize {
        self.eps.iter().flatten().count()
    }

    pub fn set_enabled(&mut self, on: bool) {
        let on = on && !self.stopped;
        if self.enabled != on {
            self.invalidate();
        }
        self.enabled = on;
        if !on {
            self.eps.iter_mut().for_each(|e| *e = None);
            self.rebuild();
        }
    }

    pub fn revoke(&mut self, allowed: &[DiscoPublicKey]) {
        self.remove_where(|e| !allowed.contains(&e.requester));
    }

    fn remove_where(&mut self, f: impl Fn(&Ep) -> bool) {
        let mut removed = false;
        for slot in &mut self.eps {
            if slot.as_ref().is_some_and(&f) {
                *slot = None;
                removed = true;
            }
        }
        if removed {
            self.invalidate();
            self.rebuild();
        }
    }

    fn stop(&mut self) {
        self.stopped = true;
        self.set_enabled(false);
    }

    pub fn maintain(&mut self, now: Instant) {
        self.remove_where(|e| e.expired(now));
        if now >= self.rotate_at {
            self.rotate(now);
        }
    }

    pub fn due(&self, now: Instant) -> Instant {
        let rotate = self.rotate_at.max(now);
        self.eps
            .iter()
            .flatten()
            .map(|e| e.expires() + Duration::from_millis(1))
            .fold(rotate, Instant::min)
    }

    // A failed draw keeps the current ring, so forwarding goes on.
    fn rotate(&mut self, now: Instant) {
        if let Some(fresh) = fresh_secret() {
            self.secrets = [Some(fresh), self.secrets[0]];
            self.rotate_at = now + ROTATE;
            self.rotate_backoff.reset();
        } else {
            self.rotate_at = now + self.rotate_backoff.step();
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn allocate(
        &mut self,
        a: &DiscoPublicKey,
        b: &DiscoPublicKey,
        now: Instant,
    ) -> Option<(u32, u64)> {
        self.allocate_for(a, a, b, now)
    }

    pub fn allocate_for(
        &mut self,
        requester: &DiscoPublicKey,
        a: &DiscoPublicKey,
        b: &DiscoPublicKey,
        now: Instant,
    ) -> Option<(u32, u64)> {
        let pair = sorted(a, b);
        self.remove_where(|e| e.expired(now));
        if let Some(e) = self.eps.iter().flatten().find(|e| e.clients == pair) {
            return Some((e.vni, e.lamport));
        }
        if !self.enabled || self.secrets[0].is_none() {
            return None;
        }
        let lamport = self.lamport.checked_add(1)?;
        let held = self
            .eps
            .iter()
            .flatten()
            .filter(|e| e.requester == *requester)
            .count();
        if held >= MAX_PER_CLIENT {
            return None;
        }
        let free = self.eps.iter().position(Option::is_none)?;
        let mut vni = self.next_vni;
        for _ in 0..=CAPACITY {
            if !self.eps.iter().flatten().any(|e| e.vni == vni) {
                break;
            }
            vni = vni % geneve::MAX_VNI + 1;
        }
        self.next_vni = vni % geneve::MAX_VNI + 1;
        self.lamport = lamport;
        self.eps[free] = Some(Ep {
            vni,
            lamport: self.lamport,
            clients: pair,
            requester: *requester,
            at: now,
            generation: [0; 2],
            bound: [None; 2],
            seen: [now; 2],
            boxes: Default::default(),
        });
        self.rebuild();
        Some((vni, self.lamport))
    }

    fn mac(
        secret: &[u8; 32],
        vni: u32,
        lamport: u64,
        generation: u32,
        remote: &[u8; 32],
        src: SocketAddr,
    ) -> [u8; 32] {
        let mut ep = [0; 18];
        crate::discovery::encode_endpoint(&mut ep, src);
        blake2s::mac32(
            secret,
            &[
                &vni.to_be_bytes(),
                &lamport.to_be_bytes(),
                &generation.to_be_bytes(),
                remote,
                &ep,
            ],
        )
    }

    pub fn handle(
        &mut self,
        local: &DiscoKeyPair,
        from: SocketAddr,
        pkt: &[u8],
        now: Instant,
        reply: &mut [u8],
    ) -> Option<Verdict> {
        self.handle_queued(local, from, pkt, now, reply, &mut None)
    }

    fn handle_queued(
        &mut self,
        local: &DiscoKeyPair,
        from: SocketAddr,
        pkt: &[u8],
        now: Instant,
        reply: &mut [u8],
        expires: &mut Option<Instant>,
    ) -> Option<Verdict> {
        let (vni, proto, control) = geneve::parse(pkt)?;
        let at = self.slot_of(vni)?;
        let ep = self.eps[at].as_mut()?;
        if ep.expired(now) {
            return None;
        }
        if !control {
            if !ep.is_bound() {
                return None;
            }
            for i in 0..2 {
                if ep.bound[i] == Some(from) {
                    ep.seen[i] = now;
                    let until = ep.expires();
                    *expires = Some(expires.map_or(until, |old| old.min(until)));
                    return ep.bound[1 - i].map(Verdict::Forward);
                }
            }
            return None;
        }
        if proto != geneve::PROTO_DISCO {
            return None;
        }
        // Only the endpoint's two clients get a key agreement.
        let body = pkt.get(geneve::HEADER..).filter(|b| b.len() <= 2048)?;
        let claimed = claimed_sender(body)?;
        let i = ep.clients.iter().position(|c| c.bytes() == claimed)?;
        let sender = ep.clients[i];
        let cipher = ep.boxes[i].get_or_init(|| box_for(local, &sender));
        let cipher = cipher.as_ref()?;
        let mut scratch = [0u8; 2048];
        let scratch = &mut scratch[..body.len()];
        scratch.copy_from_slice(body);
        let payload = open_with(cipher, scratch)?;
        let other = *ep.clients[1 - i].bytes();
        let msg = Bind::parse(payload)?;
        if msg.vni != ep.vni || msg.remote != other {
            return None;
        }
        match payload[0] {
            wire::BIND if msg.generation != 0 => {
                let secret = self.secrets[0]?;
                ep.generation[i] = msg.generation;
                let challenge = Bind {
                    challenge: Self::mac(&secret, vni, ep.lamport, msg.generation, &other, from),
                    ..msg
                };
                let nonce = nonce().ok()?;
                let total = geneve::HEADER + SEALED + wire::BIND_LEN;
                let (header, body) = reply.get_mut(..total)?.split_first_chunk_mut()?;
                geneve::encode(header, vni, geneve::PROTO_DISCO, true);
                seal_into(body, cipher, &local.public(), nonce, |o| {
                    challenge.encode(wire::CHALLENGE, o);
                });
                let until = ep.expires();
                *expires = Some(expires.map_or(until, |old| old.min(until)));
                Some(Verdict::Reply(total))
            }
            wire::ANSWER => {
                if ep.generation[i] == 0 || ep.generation[i] != msg.generation {
                    return None;
                }
                if self.secrets.iter().flatten().any(|s| {
                    let mac = Self::mac(s, vni, ep.lamport, msg.generation, &other, from);
                    ermine_crypto::ct_eq(&mac, &msg.challenge)
                }) {
                    let rebound = ep.bound[i].is_some_and(|old| old != from);
                    ep.bound[i] = Some(from);
                    ep.seen[i] = now;
                    ep.generation[i] = 0;
                    if rebound {
                        self.invalidate();
                    }
                }
                None
            }
            _ => None,
        }
    }
}

pub struct Shared {
    pub table: Mutex<Table>,
    stop: Stop,
}

pub struct Server {
    pub shared: Arc<Shared>,
    pub port: u16,
    _hook: ermine_core::poll::Hook,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    pub(super) fn new(port: u16, now: Instant) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            table: Mutex::new(Table::new(now)),
            stop: Stop::new()?,
        });
        let woken = Arc::clone(&shared);
        let hook: ermine_core::poll::Hook = Arc::new(move || woken.stop.wake.wake());
        ermine_core::selection::on_change(&hook);
        Ok(Self {
            shared,
            port,
            _hook: hook,
            thread: None,
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shared.stop.request();
        lock(&self.shared.table).stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub fn start(identity: Arc<Identity>, port: u16) -> io::Result<Server> {
    let (socket, family) = ermine_core::underlay::open(port)?;
    let port = socket.local_addr()?.port();
    socket.set_nonblocking(true)?;
    let sending = ManagedSocket::new(socket.try_clone()?);
    let mut server = Server::new(port, Instant::now())?;
    let shared = Arc::clone(&server.shared);
    server.thread = Some(
        std::thread::Builder::new()
            .name("er-relay".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                run(
                    &shared.table,
                    &shared.stop,
                    identity.disco_key(),
                    (&socket, &sending),
                    family,
                );
            })?,
    );
    Ok(server)
}

fn socket_features(off: bool) -> udp_batch::Features {
    udp_batch::Features {
        timestamps: false,
        offload: if off {
            ermine_io::dataplane::Offload::Off
        } else {
            ermine_io::dataplane::Offload::Auto
        },
    }
}

/// recvmmsg in, sendmmsg out (GRO/GSO where available); one table lock per bounded chunk.
fn run(
    table: &Mutex<Table>,
    stop: &Stop,
    local: &DiscoKeyPair,
    (socket, sending): (&std::net::UdpSocket, &ManagedSocket),
    family: Family,
) {
    let mut stats = Stats::default();
    let off = ermine_core::settings::relay_offload_off();
    let features = socket_features(off);
    let _ = udp_batch::configure_with(
        socket,
        udp_batch::default_socket_buffer(),
        &mut stats,
        features,
    );
    let mut rx = if stats.udp_gro {
        Receiver::new()
    } else {
        Receiver::without_gro()
    };
    let mut tx = Sender::new(family);
    tx.gso = !off;
    let mut maintained = Instant::now();
    let mut due = maintained;
    let (mut quiet, mut received) = (Quiet::new(due), 0_usize);
    while !stop.requested() {
        // After a WAN change; retried on every wake until it succeeds.
        if let Err(error) = sending.follow() {
            tracing::debug!("peer relay: underlay bind: {error}");
        }
        let mut fds = [
            PollFd::new(socket, PollFlags::IN),
            PollFd::new(stop.wake.fd(), PollFlags::IN),
        ];
        let next = quiet.deadline().map_or(due, |at| at.min(due));
        let left = next.saturating_duration_since(Instant::now()).min(ROTATE);
        let timeout = ermine_core::poll::timespec(left);
        let _ = poll(&mut fds, Some(&timeout));
        stop.wake.drain();
        while let Ok(n) = rx.receive(socket, &mut stats) {
            if stop.requested() {
                return;
            }
            if n == 0 {
                break;
            }
            received = received.wrapping_add(n);
            let now = Instant::now();
            if now.saturating_duration_since(maintained) >= Duration::from_secs(1) {
                maintained = now;
                lock(table).maintain(now);
            }
            let packets = (0..n)
                .filter_map(|i| rx.packet(i))
                .flat_map(|(bytes, from, segment)| {
                    bytes.chunks(segment.max(1)).map(move |part| (part, from))
                });
            forward_batch(
                table,
                stop,
                local,
                packets,
                Instant::now,
                &mut tx,
                &mut stats,
                |tx, auth, stats| {
                    let until = Some(auth.deadline(Instant::now()));
                    let sent = sending.send(|socket| {
                        tx.flush_guarded(socket, until, stats, |send| {
                            locked_send(table, stop, auth, send)
                        });
                    });
                    if sent.is_err() {
                        tx.discard(stats);
                    }
                },
            );
        }
        let now = Instant::now();
        if quiet.due(received, now) {
            rx.release_idle();
            tx.release_idle();
        }
        let mut table = lock(table);
        if now >= due || now.saturating_duration_since(maintained) >= Duration::from_secs(1) {
            maintained = now;
            table.maintain(now);
        }
        due = table.due(now);
    }
}

fn locked_send(
    table: &Mutex<Table>,
    stop: &Stop,
    auth: &Authorization,
    send: &mut dyn FnMut() -> io::Result<usize>,
) -> Option<io::Result<usize>> {
    let table = lock(table);
    (table.permits(auth) && !stop.requested()).then(send)
}

#[allow(clippy::too_many_arguments)]
fn forward_batch<'a>(
    table: &Mutex<Table>,
    stop: &Stop,
    local: &DiscoKeyPair,
    packets: impl Iterator<Item = (&'a [u8], SocketAddr)>,
    mut now: impl FnMut() -> Instant,
    tx: &mut Sender,
    stats: &mut Stats,
    mut flush: impl FnMut(&mut Sender, &Authorization, &mut Stats),
) {
    let mut packets = packets.peekable();
    let mut reply = [0u8; 512];
    while packets.peek().is_some() && !stop.requested() {
        let mut table = lock(table);
        let mut auth = table.authorization();
        let now = now();
        for (part, from) in packets.by_ref().take(tx.capacity()) {
            match table.handle_queued(local, from, part, now, &mut reply, &mut auth.expires) {
                None => {}
                Some(Verdict::Reply(len)) => tx.queue(&reply[..len], from, stats),
                Some(Verdict::Forward(to)) => tx.queue(part, to, stats),
            }
        }
        // A rebind in this chunk does not refuse its own packets.
        auth.epoch = table.epoch;
        drop(table);
        flush(tx, &auth, stats);
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::many_single_char_names,
        clippy::similar_names,
        clippy::too_many_lines,
        clippy::items_after_statements
    )]
    use super::*;
    use crate::discovery::{open, seal};
    use crate::relay::Client;
    use crate::relay::client::DERP_ONLY;
    use ermine_control::shared::RelayCaps;
    use ermine_crypto::keys::NodePublicKey;

    #[test]
    fn due_is_the_next_expiry_or_rotation() {
        let now = Instant::now();
        let [_, a, b] = keys();
        let mut table = Table::new(now);
        table.maintain(now);
        assert_eq!(table.due(now), table.rotate_at);
        table
            .allocate(&a.public(), &b.public(), now)
            .expect("allocate");
        let due = table.due(now);
        assert!(due > now + BIND_LIFETIME && due < now + BIND_LIFETIME + Duration::from_secs(1));
        table.maintain(due);
        assert!(table.eps.iter().all(Option::is_none));
    }

    #[test]
    fn expired_endpoint_cannot_be_revived_before_maintenance() {
        let now = Instant::now();
        let [server, a, b] = keys();
        let mut table = Table::new(now);
        let (vni, _) = table
            .allocate(&a.public(), &b.public(), now)
            .expect("allocate");
        let from = addr("127.0.0.1:1234");
        let slot = table.slot_of(vni).expect("slot");
        table.eps[slot].as_mut().expect("ep").bound = [Some(from), Some(addr("127.0.0.1:5678"))];
        let packet = data(vni);
        assert_eq!(
            table.handle(
                &server,
                from,
                &packet,
                now + STEADY_LIFETIME + Duration::from_nanos(1),
                &mut [0; 512]
            ),
            None
        );
    }

    fn data(vni: u32) -> [u8; 32] {
        let mut packet = [4; 32];
        geneve::encode(
            (&mut packet[..geneve::HEADER]).try_into().expect("header"),
            vni,
            geneve::PROTO_WG,
            false,
        );
        packet
    }
    fn keys<const N: usize>() -> [DiscoKeyPair; N] {
        std::array::from_fn(|_| DiscoKeyPair::random())
    }

    #[test]
    fn entropy_failures_install_no_key_and_keep_the_old_one() {
        use crate::discovery::failing_entropy;
        let now = Instant::now();
        let [server, a, b] = keys();
        let mut t = failing_entropy(|| Table::new(now));
        assert!(t.allocate(&a.public(), &b.public(), now).is_none());
        t.maintain(now + Duration::from_secs(1));
        let (vni, _) = t.allocate(&a.public(), &b.public(), now).expect("seeded");
        let bind = Bind {
            vni,
            generation: 7,
            remote: *b.public().bytes(),
            challenge: [0; 32],
        };
        let pkt = bind_pkt(&a, &server.public(), wire::BIND, &bind);
        let from = addr("192.0.2.1:1");
        let mut reply = [0; 512];
        assert_eq!(
            failing_entropy(|| t.handle(&server, from, &pkt, now, &mut reply)),
            None
        );
        let Some(Verdict::Reply(n)) = t.handle(&server, from, &pkt, now, &mut reply) else {
            panic!("retried challenge");
        };
        let answer = open_reply(&a, &mut reply[..n]);
        let slot = t.slot_of(vni).expect("slot");
        let side = usize::from(t.eps[slot].as_ref().expect("ep").clients[0] != a.public());
        t.eps[slot].as_mut().expect("ep").bound[1 - side] = Some(addr("192.0.2.2:2"));
        let current = t.secrets[0];
        t.rotate_at = now;
        failing_entropy(|| t.maintain(now));
        assert_eq!(t.secrets[0], current);
        assert_eq!(t.due(now), now + DRAW_RETRY_MIN);
        failing_entropy(|| t.maintain(now + DRAW_RETRY_MIN));
        assert_eq!(t.due(now), now + DRAW_RETRY_MIN * 3);
        let pkt = bind_pkt(&a, &server.public(), wire::ANSWER, &answer);
        t.handle(&server, from, &pkt, now, &mut reply);
        assert_eq!(
            t.handle(&server, from, &data(vni), now, &mut reply),
            Some(Verdict::Forward(addr("192.0.2.2:2")))
        );
        t.stop();
        t.set_enabled(true);
        assert!(t.allocate(&a.public(), &b.public(), now).is_none());
    }

    #[test]
    fn expiry_exhaustion_and_vni_reuse_do_not_revive_answers() {
        let now = Instant::now();
        let [a, b, server] = keys();
        let mut t = Table::new(now);
        let (vni, lamport) = t.allocate(&a.public(), &b.public(), now).expect("allocate");
        let from = addr("192.0.2.1:1");
        let mut msg = Bind {
            vni,
            generation: 7,
            remote: *b.public().bytes(),
            challenge: [0; 32],
        };
        msg.challenge = Table::mac(
            &t.secrets[0].expect("seeded"),
            vni,
            lamport,
            7,
            &msg.remote,
            from,
        );
        t.revoke(&[]);
        t.next_vni = vni;
        let (again, fresh) = t
            .allocate(&a.public(), &b.public(), now)
            .expect("reallocate");
        assert_eq!((again, fresh == lamport), (vni, false));
        let mut reply = [0; 512];
        t.handle(
            &server,
            from,
            &bind_pkt(&a, &server.public(), wire::BIND, &msg),
            now,
            &mut reply,
        );
        t.handle(
            &server,
            from,
            &bind_pkt(&a, &server.public(), wire::ANSWER, &msg),
            now,
            &mut reply,
        );
        let slot = t.slot_of(vni).expect("slot");
        assert!(
            t.eps[slot]
                .as_ref()
                .expect("ep")
                .bound
                .iter()
                .all(Option::is_none)
        );
        let later = now + BIND_LIFETIME + Duration::from_nanos(1);
        assert_ne!(
            t.allocate(&a.public(), &b.public(), later).expect("new").1,
            fresh
        );
        t.revoke(&[]);
        t.lamport = u64::MAX;
        assert!(t.allocate(&a.public(), &b.public(), later).is_none());
    }

    #[test]
    fn sends_hold_the_table_lock_and_stop_after_revocation() -> io::Result<()> {
        let f = Forwarding::new(Instant::now());
        let stop = Stop::new()?;
        let auth = f.table.lock().expect("table").authorization();
        let mut calls = 0;
        let sent = locked_send(&f.table, &stop, &auth, &mut || {
            assert!(f.table.try_lock().is_err());
            calls += 1;
            Ok(1)
        });
        assert_eq!(sent.map(Result::ok), Some(Some(1)));
        f.table.lock().expect("table").revoke(&[]);
        assert!(locked_send(&f.table, &stop, &auth, &mut || Ok(1)).is_none());
        assert_eq!(calls, 1);
        Ok(())
    }

    struct Forwarding {
        table: Mutex<Table>,
        server: DiscoKeyPair,
        clients: [DiscoKeyPair; 2],
        vni: u32,
        from: SocketAddr,
        packet: [u8; 32],
    }

    impl Forwarding {
        fn new(now: Instant) -> Self {
            let mut clients = [DiscoKeyPair::random(), DiscoKeyPair::random()];
            if clients[0].public().bytes() > clients[1].public().bytes() {
                clients.swap(0, 1);
            }
            let mut table = Table::new(now);
            let (vni, _) = table
                .allocate(&clients[0].public(), &clients[1].public(), now)
                .expect("allocate");
            let from = addr("127.0.0.1:1234");
            let slot = table.slot_of(vni).expect("slot");
            table.eps[slot].as_mut().expect("ep").bound =
                [Some(from), Some(addr("127.0.0.1:5678"))];
            let packet = data(vni);
            Self {
                table: Mutex::new(table),
                server: DiscoKeyPair::random(),
                clients,
                vni,
                from,
                packet,
            }
        }

        fn rebind(&self, table: &mut Table, now: Instant) {
            let from = addr("127.0.0.1:6789");
            let bind = Bind {
                vni: self.vni,
                generation: 9,
                remote: *self.clients[0].public().bytes(),
                challenge: [0; 32],
            };
            let pkt = bind_pkt(&self.clients[1], &self.server.public(), wire::BIND, &bind);
            let mut reply = [0; 512];
            let Some(Verdict::Reply(n)) = table.handle(&self.server, from, &pkt, now, &mut reply)
            else {
                panic!("challenge");
            };
            let answer = open_reply(&self.clients[1], &mut reply[..n]);
            let pkt = bind_pkt(
                &self.clients[1],
                &self.server.public(),
                wire::ANSWER,
                &answer,
            );
            table.handle(&self.server, from, &pkt, now, &mut reply);
            let slot = table.slot_of(self.vni).expect("slot");
            assert_eq!(table.eps[slot].as_ref().expect("ep").bound[1], Some(from));
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Invalidation {
        Grant,
        Disable,
        Expire,
        Rebind,
    }

    impl Invalidation {
        fn apply(self, f: &Forwarding, table: &mut Table, now: Instant) {
            match self {
                Self::Grant => table.revoke(&[]),
                Self::Disable => {
                    table.set_enabled(false);
                    table.set_enabled(true);
                    // Reuse the VNI and slot: the old authorization must stay invalid.
                    table.next_vni = f.vni;
                    assert_eq!(
                        table
                            .allocate(&f.clients[0].public(), &f.clients[1].public(), now)
                            .expect("allocate")
                            .0,
                        f.vni
                    );
                }
                Self::Expire => table.maintain(now + STEADY_LIFETIME + Duration::from_nanos(1)),
                Self::Rebind => f.rebind(table, now),
            }
        }
    }

    #[test]
    fn policy_invalidations_stop_queued_sends_and_retries() -> io::Result<()> {
        use std::cell::Cell;
        let failures = [
            None,
            Some(Ok(1)),
            Some(Err(rustix::io::Errno::AGAIN)),
            Some(Err(rustix::io::Errno::INTR)),
            Some(Err(rustix::io::Errno::MSGSIZE)),
        ];
        for invalidation in [
            Invalidation::Grant,
            Invalidation::Disable,
            Invalidation::Expire,
            Invalidation::Rebind,
        ] {
            for failure in failures {
                let now = Instant::now();
                let f = Forwarding::new(now);
                let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
                let stop = Stop::new()?;
                let mut tx = Sender::new(Family::V4);
                tx.gso = failure == Some(Err(rustix::io::Errno::MSGSIZE));
                let mut stats = Stats::default();
                let mut calls = 0;
                let invalidated = Cell::new(false);
                forward_batch(
                    &f.table,
                    &stop,
                    &f.server,
                    std::iter::repeat_n((f.packet.as_slice(), f.from), 3),
                    || now,
                    &mut tx,
                    &mut stats,
                    |tx, auth, stats| {
                        let invalidate = || {
                            let mut table = f
                                .table
                                .try_lock()
                                .expect("table available during send/retry");
                            invalidation.apply(&f, &mut table, now);
                            invalidated.set(true);
                        };
                        if failure.is_none() {
                            invalidate();
                        }
                        tx.flush_injected(
                            &socket,
                            Some(auth.deadline(now)),
                            stats,
                            || lock(&f.table).permits(auth),
                            || now,
                            |_| invalidate(),
                            |_| {
                                assert!(
                                    !invalidated.get(),
                                    "post-invalidation syscall: {invalidation:?} {failure:?}"
                                );
                                calls += 1;
                                if failure != Some(Err(rustix::io::Errno::AGAIN)) {
                                    invalidate();
                                }
                                failure.unwrap_or(Ok(0)).map_err(io::Error::from)
                            },
                        );
                    },
                );
                let sent = u64::from(failure == Some(Ok(1)));
                assert_eq!(stats.udp_sent, sent, "{invalidation:?} {failure:?}");
                assert_eq!(stats.policy_drop, 3 - sent, "{invalidation:?} {failure:?}");
                assert_eq!(calls, usize::from(failure.is_some()));
                assert!(tx.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn a_rebind_does_not_drop_the_other_packets_of_its_batch() -> io::Result<()> {
        let now = Instant::now();
        let f = Forwarding::new(now);
        let client = addr("127.0.0.1:6789");
        let bind = Bind {
            vni: f.vni,
            generation: 9,
            remote: *f.clients[0].public().bytes(),
            challenge: [0; 32],
        };
        let server = f.server.public();
        let pkt = bind_pkt(&f.clients[1], &server, wire::BIND, &bind);
        let mut reply = [0; 512];
        let Some(Verdict::Reply(n)) =
            lock(&f.table).handle(&f.server, client, &pkt, now, &mut reply)
        else {
            panic!("challenge");
        };
        let answer = open_reply(&f.clients[1], &mut reply[..n]);
        let answer = bind_pkt(&f.clients[1], &server, wire::ANSWER, &answer);
        let packets = [
            (f.packet.as_slice(), f.from),
            (answer.as_slice(), client),
            (f.packet.as_slice(), f.from),
        ];
        let mut flushed = 0;
        forward_batch(
            &f.table,
            &Stop::new()?,
            &f.server,
            packets.into_iter(),
            || now,
            &mut Sender::new(Family::V4),
            &mut Stats::default(),
            |_, auth, _| {
                assert!(lock(&f.table).permits(auth));
                flushed += 1;
            },
        );
        assert_eq!(flushed, 1);
        Ok(())
    }

    #[test]
    fn queued_expiry_and_backpressure_budget_are_absolute() -> io::Result<()> {
        use std::cell::Cell;
        for expire_endpoint in [false, true] {
            let start = Instant::now();
            let f = Forwarding::new(start);
            let stop = Stop::new()?;
            let now = if expire_endpoint {
                (start + STEADY_LIFETIME)
                    .checked_sub(Duration::from_micros(1))
                    .expect("before expiry")
            } else {
                start
            };
            let clock = Cell::new(now);
            let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
            let mut tx = Sender::new(Family::V4);
            tx.gso = false;
            let mut stats = Stats::default();
            forward_batch(
                &f.table,
                &stop,
                &f.server,
                std::iter::repeat_n((f.packet.as_slice(), f.from), 3),
                || clock.get(),
                &mut tx,
                &mut stats,
                |tx, auth, stats| {
                    let deadline = auth.deadline(now);
                    assert_eq!(
                        deadline,
                        if expire_endpoint {
                            start + STEADY_LIFETIME
                        } else {
                            now + SEND_BUDGET
                        }
                    );
                    tx.flush_injected(
                        &socket,
                        Some(deadline),
                        stats,
                        || lock(&f.table).permits(auth),
                        || clock.get(),
                        |_| clock.set(deadline),
                        |_| Err(rustix::io::Errno::AGAIN.into()),
                    );
                },
            );
            assert_eq!(
                (stats.udp_send_calls, stats.udp_sent, stats.deadline_drop),
                (1, 0, 3)
            );
        }
        Ok(())
    }

    #[test]
    fn an_invalidation_ends_outstanding_authorizations() {
        let mut table = Table::new(Instant::now());
        let first = table.authorization();
        table.epoch = u32::MAX;
        let last = table.authorization();
        table.invalidate();
        let fresh = table.authorization();
        assert!(!table.permits(&first) && !table.permits(&last));
        assert!(table.permits(&fresh));
    }

    #[test]
    fn chunks_bound_valid_and_rejected_gro_input() -> io::Result<()> {
        use std::cell::Cell;
        for valid in [false, true] {
            let now = Instant::now();
            let f = Forwarding::new(now);
            let stop = Stop::new()?;
            let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
            let mut tx = Sender::new(Family::V4);
            tx.gso = false;
            let capacity = tx.capacity();
            let count = 2 * capacity + 3;
            let packet = if valid { f.packet } else { [0; 32] };
            let gro = packet.repeat(count);
            let consumed = Cell::new(0);
            let mut chunks = Vec::new();
            let mut stats = Stats::default();
            forward_batch(
                &f.table,
                &stop,
                &f.server,
                gro.chunks(packet.len()).map(|part| {
                    consumed.set(consumed.get() + 1);
                    (part, f.from)
                }),
                || now,
                &mut tx,
                &mut stats,
                |tx, auth, stats| {
                    chunks.push((consumed.get(), tx.len()));
                    assert!(f.table.try_lock().is_ok());
                    tx.flush_injected(
                        &socket,
                        Some(auth.deadline(now)),
                        stats,
                        || lock(&f.table).permits(auth),
                        || now,
                        |_| {},
                        Ok,
                    );
                },
            );
            let sent = |n| if valid { n } else { 0 };
            assert_eq!(
                chunks,
                [
                    (capacity, sent(capacity)),
                    (2 * capacity, sent(capacity)),
                    (count, sent(3))
                ]
            );
            assert_eq!(stats.udp_sent, sent(count) as u64);
        }
        Ok(())
    }

    #[test]
    fn socket_features_follow_offload_and_skip_timestamps() {
        use ermine_io::dataplane::Offload;
        let f = socket_features(true);
        assert!(!f.timestamps && f.offload == Offload::Off);
        let f = socket_features(false);
        assert!(!f.timestamps && f.offload == Offload::Auto);
    }

    #[test]
    fn a_dropped_server_releases_socket_and_identity() -> io::Result<()> {
        use ermine_crypto::keys::NodePrivateKey;
        let identity = Arc::new(Identity::new(
            NodePrivateKey::random(),
            DiscoKeyPair::random(),
        ));
        for traffic in [false, true] {
            let server = start(Arc::clone(&identity), 0)?;
            let port = server.port;
            assert!(ermine_core::underlay::open(port).is_err());
            if traffic {
                let sender = std::net::UdpSocket::bind("127.0.0.1:0")?;
                for _ in 0..512 {
                    sender.send_to(&[0; 32], (std::net::Ipv4Addr::LOCALHOST, port))?;
                }
            }
            drop(server);
            let _rebound = ermine_core::underlay::open(port)?;
            assert_eq!(Arc::strong_count(&identity), 1);
        }
        Ok(())
    }

    #[test]
    fn the_socket_follows_the_underlay() -> io::Result<()> {
        use ermine_core::{selection::set_selection, settings::Selection};
        let (socket, family) = ermine_core::underlay::open(0)?;
        socket.set_nonblocking(true)?;
        let sending = ManagedSocket::new(socket.try_clone()?);
        let server = Server::new(0, Instant::now())?;
        let shared = &server.shared;
        let local = DiscoKeyPair::random();
        let followed = std::thread::scope(|s| {
            s.spawn(|| {
                run(
                    &shared.table,
                    &shared.stop,
                    &local,
                    (&socket, &sending),
                    family,
                );
            });
            let wait = || {
                let give_up = Instant::now() + Duration::from_secs(10);
                while !sending.current() && Instant::now() < give_up {
                    std::thread::sleep(Duration::from_millis(5));
                }
                sending.current()
            };
            let first = wait();
            ermine_core::selection::set_bind(true);
            set_selection(Selection {
                listed: vec!["wan9".to_owned()],
                blocked: true,
                ..Selection::default()
            });
            let second = wait();
            shared.stop.request();
            (first, second)
        });
        assert_eq!(followed, (true, true));
        Ok(())
    }

    fn ctl(vni: u32, sealed: &[u8]) -> Vec<u8> {
        let mut h = [0; geneve::HEADER];
        geneve::encode(&mut h, vni, geneve::PROTO_DISCO, true);
        [h.as_slice(), sealed].concat()
    }

    fn bind_pkt(from: &DiscoKeyPair, to: &DiscoPublicKey, ty: u8, b: &Bind) -> Vec<u8> {
        let sealed = seal(from, to, [3; 24], wire::BIND_LEN, |o| b.encode(ty, o)).expect("seal");
        ctl(b.vni, &sealed)
    }

    fn open_reply(client: &DiscoKeyPair, reply: &mut [u8]) -> Bind {
        let (sender, payload) = open(client, &mut reply[geneve::HEADER..]).expect("open");
        assert_eq!(payload[0], wire::CHALLENGE);
        let _ = sender;
        Bind::parse(payload).expect("bind")
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("addr")
    }

    #[test]
    fn handshake_forwarding_rotation_and_expiry() {
        let [server, a, b] = keys();
        let t0 = Instant::now();
        let mut t = Table::new(t0);
        let (vni, lamport) = t.allocate(&a.public(), &b.public(), t0).expect("alloc");
        assert_eq!(
            t.allocate(&b.public(), &a.public(), t0),
            Some((vni, lamport))
        );
        let other = t
            .allocate(&a.public(), &server.public(), t0)
            .expect("second");
        assert_ne!(other.0, vni);
        let (a_addr, b_addr) = (
            addr("[::ffff:192.0.2.1]:1111"),
            addr("[::ffff:192.0.2.2]:2222"),
        );
        let mut reply = [0u8; 512];
        let bind = |t: &mut Table, who: &DiscoKeyPair, peer: &DiscoKeyPair, from, gen_| {
            let mut reply = [0u8; 512];
            let b0 = Bind {
                vni,
                generation: gen_,
                remote: *peer.public().bytes(),
                challenge: [0; 32],
            };
            let pkt = bind_pkt(who, &server.public(), wire::BIND, &b0);
            let v = t.handle(&server, from, &pkt, t0, &mut reply);
            let Some(Verdict::Reply(n)) = v else {
                panic!("no challenge: {v:?}")
            };
            open_reply(who, &mut reply[..n])
        };
        let pkt = bind_pkt(
            &a,
            &server.public(),
            wire::BIND,
            &Bind {
                vni,
                generation: 0,
                remote: *b.public().bytes(),
                challenge: [0; 32],
            },
        );
        assert_eq!(t.handle(&server, a_addr, &pkt, t0, &mut reply), None);
        let pkt = bind_pkt(
            &a,
            &server.public(),
            wire::BIND,
            &Bind {
                vni,
                generation: 1,
                remote: *a.public().bytes(),
                challenge: [0; 32],
            },
        );
        assert_eq!(t.handle(&server, a_addr, &pkt, t0, &mut reply), None);
        let ca = bind(&mut t, &a, &b, a_addr, 7);
        let cb = bind(&mut t, &b, &a, b_addr, 9);
        assert_ne!(ca.challenge, cb.challenge, "MAC covers the source address");
        let forged = Bind {
            challenge: [1; 32],
            ..ca
        };
        let pkt = bind_pkt(&a, &server.public(), wire::ANSWER, &forged);
        assert_eq!(t.handle(&server, a_addr, &pkt, t0, &mut reply), None);
        let data = |vni: u32| {
            let mut h = [0; geneve::HEADER];
            geneve::encode(&mut h, vni, geneve::PROTO_WG, false);
            [h.as_slice(), &[4, 0, 0, 0, 1, 2, 3, 4]].concat()
        };
        assert_eq!(
            t.handle(&server, a_addr, &data(vni), t0, &mut reply),
            None,
            "unbound"
        );
        let pkt = bind_pkt(
            &a,
            &server.public(),
            wire::ANSWER,
            &Bind {
                challenge: ca.challenge,
                ..ca
            },
        );
        assert_eq!(
            t.handle(&server, addr("[::ffff:192.0.2.9]:1"), &pkt, t0, &mut reply),
            None
        );
        t.rotate(t0);
        let pkt = bind_pkt(
            &a,
            &server.public(),
            wire::ANSWER,
            &Bind {
                challenge: ca.challenge,
                ..ca
            },
        );
        assert_eq!(t.handle(&server, a_addr, &pkt, t0, &mut reply), None);
        let pkt = bind_pkt(
            &b,
            &server.public(),
            wire::ANSWER,
            &Bind {
                challenge: cb.challenge,
                ..cb
            },
        );
        assert_eq!(t.handle(&server, b_addr, &pkt, t0, &mut reply), None);
        assert_eq!(
            t.handle(&server, a_addr, &data(vni), t0, &mut reply),
            Some(Verdict::Forward(b_addr))
        );
        assert_eq!(
            t.handle(&server, b_addr, &data(vni), t0, &mut reply),
            Some(Verdict::Forward(a_addr))
        );
        assert_eq!(
            t.handle(
                &server,
                addr("[::ffff:192.0.2.9]:1"),
                &data(vni),
                t0,
                &mut reply
            ),
            None
        );
        assert_eq!(
            t.handle(&server, a_addr, &data(vni + 1), t0, &mut reply),
            None
        );
        t.maintain(t0 + STEADY_LIFETIME + Duration::from_secs(1));
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn capacity_is_bounded() {
        let now = Instant::now();
        let mut t = Table::new(now);
        let hub = DiscoKeyPair::random();
        for _ in 0..CAPACITY {
            let x = DiscoKeyPair::random();
            assert!(
                t.allocate_for(&x.public(), &hub.public(), &x.public(), now)
                    .is_some()
            );
        }
        let x = DiscoKeyPair::random();
        assert!(
            t.allocate_for(&x.public(), &hub.public(), &x.public(), now)
                .is_none()
        );
        t.maintain(now + BIND_LIFETIME + Duration::from_secs(1));
        assert!(
            t.allocate_for(&x.public(), &hub.public(), &x.public(), now)
                .is_some()
        );
    }

    #[test]
    fn a_share_is_counted_by_who_asks() {
        let now = Instant::now();
        let mut t = Table::new(now);
        let greedy = DiscoKeyPair::random();
        for _ in 0..MAX_PER_CLIENT {
            let x = DiscoKeyPair::random();
            assert!(
                t.allocate_for(&greedy.public(), &greedy.public(), &x.public(), now)
                    .is_some()
            );
        }
        let y = DiscoKeyPair::random();
        assert!(
            t.allocate_for(&greedy.public(), &greedy.public(), &y.public(), now)
                .is_none()
        );
        let z = DiscoKeyPair::random();
        assert!(
            t.allocate_for(&z.public(), &z.public(), &y.public(), now)
                .is_some()
        );
        assert_eq!(t.len(), MAX_PER_CLIENT + 1);
        // Asked by others, so it is not the victim's own share.
        let victim = DiscoKeyPair::random().public();
        for _ in 0..MAX_PER_CLIENT {
            let x = DiscoKeyPair::random().public();
            assert!(t.allocate_for(&x, &x, &victim, now).is_some());
        }
        assert!(t.allocate_for(&victim, &victim, &y.public(), now).is_some());
    }

    #[test]
    fn control_from_strangers_costs_no_key_agreement() {
        let [server, a, b, stranger] = keys();
        let t0 = Instant::now();
        let mut t = Table::new(t0);
        let (vni, _) = t.allocate(&a.public(), &b.public(), t0).expect("alloc");
        let mut reply = [0u8; 512];
        let b0 = Bind {
            vni,
            generation: 1,
            remote: *b.public().bytes(),
            challenge: [0; 32],
        };
        let pkt = bind_pkt(&stranger, &server.public(), wire::BIND, &b0);
        assert_eq!(
            t.handle(&server, addr("[::ffff:192.0.2.1]:1"), &pkt, t0, &mut reply),
            None
        );
        let e = t.eps[t.slot_of(vni).expect("slot")].as_ref().expect("ep");
        assert!(
            e.boxes.iter().all(|b| b.get().is_none()),
            "no box was derived for the stranger"
        );
        let pkt = bind_pkt(&a, &server.public(), wire::BIND, &b0);
        assert!(matches!(
            t.handle(&server, addr("[::ffff:192.0.2.1]:1"), &pkt, t0, &mut reply),
            Some(Verdict::Reply(_))
        ));
        let e = t.eps[t.slot_of(vni).expect("slot")].as_ref().expect("ep");
        assert_eq!(e.boxes.iter().filter(|b| b.get().is_some()).count(), 1);
    }

    #[test]
    fn client_allocates_binds_and_answers_against_the_table() {
        let [me, peer_kp, server_kp] = keys();
        let (peer_node, server_node) = (NodePublicKey::random(), NodePublicKey::random());
        let mk =
            |key, disco: &DiscoKeyPair, home| crate::discovery::peer(key, disco.public(), home);
        let peers = [mk(peer_node, &peer_kp, 2), mk(server_node, &server_kp, 3)];
        let caps = RelayCaps {
            client: true,
            server: false,
            servers: vec![server_node],
            allowed: Vec::new(),
            capable: vec![peer_node, server_node],
        };
        let mut c = Client::default();
        c.update(&me, &caps, &peers);
        let t0 = Instant::now();
        type Sent = Vec<(NodePublicKey, Vec<u8>, SocketAddr)>;
        let sent: std::rc::Rc<std::cell::RefCell<Sent>> = std::rc::Rc::default();
        let log = std::rc::Rc::clone(&sent);
        let mut out =
            move |k: &NodePublicKey, b: &[u8], to| log.borrow_mut().push((*k, b.to_vec(), to));
        let who = (peer_node, peer_kp.public(), 2);
        let (state, mut since) = ((crate::paths::Want::Required, true), None);
        c.poll(&me, who, state, &mut since, t0, &mut out)
            .expect("poll");
        assert!(sent.borrow().is_empty());
        c.poll(&me, who, state, &mut since, t0 + DERP_ONLY, &mut out)
            .expect("poll");
        assert_eq!(sent.borrow().len(), 1);
        let (to_node, mut req, to) = sent.borrow_mut().remove(0);
        assert_eq!(
            (to_node, ermine_derp::region_of(to)),
            (server_node, Some(3))
        );
        let (sender, payload) = open(&server_kp, &mut req).expect("open request");
        assert_eq!(sender, me.public());
        let (clients, generation) = wire::parse_alloc_request(payload).expect("request");
        assert!(
            clients.contains(me.public().bytes()) && clients.contains(peer_kp.public().bytes())
        );
        let mut table = Table::new(t0);
        let (vni, lamport) = table
            .allocate(&me.public(), &peer_kp.public(), t0)
            .expect("alloc");
        let ep = wire::Endpoint {
            server: *server_kp.public().bytes(),
            clients: [clients[0], clients[1]],
            lamport,
            vni,
            bind_ns: 30_000_000_000,
            steady_ns: 300_000_000_000,
            addrs: vec![addr("192.0.2.50:4000")],
        };
        let mut body = vec![0u8; 6 + ep.len()];
        body[..2].copy_from_slice(&[wire::ALLOC_RESPONSE, 0]);
        body[2..6].copy_from_slice(&generation.to_be_bytes());
        ep.encode(&mut body[6..]);
        let resp = seal(&server_kp, &me.public(), [5; 24], body.len(), |o| {
            o.copy_from_slice(&body);
        })
        .expect("seal");
        let t1 = t0 + DERP_ONLY;
        let mut bad = resp.clone();
        c.alloc_response(
            &me,
            (Some(&peer_node), &server_kp.public()),
            open(&me, &mut bad).expect("o").1,
            t1,
            &mut out,
        )
        .expect("ok");
        assert!(sent.borrow().is_empty());
        let mut good = resp;
        c.alloc_response(
            &me,
            (Some(&server_node), &server_kp.public()),
            open(&me, &mut good).expect("o").1,
            t1,
            &mut out,
        )
        .expect("ok");
        assert_eq!(sent.borrow().len(), 2);
        assert_eq!(
            (
                sent.borrow()[0].0,
                ermine_derp::region_of(sent.borrow()[0].2)
            ),
            (peer_node, Some(2))
        );
        let (_, mut via, _) = sent.borrow_mut().remove(0);
        let (via_sender, via_payload) = open(&peer_kp, &mut via).expect("open via");
        assert_eq!((via_sender, via_payload[0]), (me.public(), wire::VIA));
        assert_eq!(wire::Endpoint::parse(&via_payload[2..]), Some(ep));
        let (_, mut bind_pkt_, to) = sent.borrow_mut().remove(0);
        let (server_addr, v, control) = geneve::parts(to).expect("relay addr");
        assert_eq!(
            (server_addr, v, control),
            (addr("192.0.2.50:4000"), vni, true)
        );
        assert!(c.knows(server_addr, vni));
        let mut hdr = [0; geneve::HEADER];
        geneve::encode(&mut hdr, vni, geneve::PROTO_DISCO, true);
        let pkt = [hdr.as_slice(), bind_pkt_.as_mut_slice()].concat();
        let me_addr = addr("[::ffff:198.51.100.1]:777");
        let mut reply = [0u8; 512];
        let Some(Verdict::Reply(n)) = table.handle(&server_kp, me_addr, &pkt, t1, &mut reply)
        else {
            panic!("no challenge")
        };
        let (_, challenge) = open(&me, &mut reply[geneve::HEADER..n]).expect("open challenge");
        let challenge = challenge.to_vec();
        sent.borrow_mut().clear();
        let bound = c
            .challenge(
                &me,
                (server_addr, vni, &server_kp.public()),
                &challenge,
                &mut out,
            )
            .expect("challenge");
        assert_eq!(
            bound,
            Some((peer_node, geneve::relay_addr(server_addr, vni, false)))
        );
        let (_, answer, _) = sent.borrow_mut().remove(0);
        let pkt = [hdr.as_slice(), answer.as_slice()].concat();
        assert_eq!(
            table.handle(&server_kp, me_addr, &pkt, t1, &mut reply),
            None
        );
        let again = c
            .challenge(
                &me,
                (server_addr, vni, &server_kp.public()),
                &challenge,
                &mut |_, _, _| {},
            )
            .expect("again");
        assert_eq!(again, None, "only the first challenge reports the path");
    }

    #[test]
    #[ignore = "benchmark"]
    fn bench_forwarding() {
        use ermine_control::Identity;
        use ermine_crypto::keys::NodePrivateKey;
        use std::net::UdpSocket;
        let identity = Arc::new(Identity::new(
            NodePrivateKey::random(),
            DiscoKeyPair::random(),
        ));
        let server_pub = identity.disco_key().public();
        let (a, b) = (DiscoKeyPair::random(), DiscoKeyPair::random());

        let t0 = Instant::now();
        let mut table = Table::new(t0);
        let (vni, _) = table.allocate(&a.public(), &b.public(), t0).expect("alloc");
        let (aa, ba) = (addr("192.0.2.1:1"), addr("192.0.2.2:2"));
        let slot = table.slot_of(vni).expect("slot");
        table.eps[slot].as_mut().expect("ep").bound = [Some(aa), Some(ba)];
        let mut h = [0u8; geneve::HEADER];
        geneve::encode(&mut h, vni, geneve::PROTO_WG, false);
        let pkt = [h.as_slice(), &[4u8; 1400]].concat();
        let mut reply = [0u8; 512];
        let n = 20_000_000u32;
        let t = Instant::now();
        let mut forwarded = 0u32;
        for i in 0..n {
            let from = if i & 1 == 0 { aa } else { ba };
            if matches!(
                table.handle(identity.disco_key(), from, &pkt, t0, &mut reply),
                Some(Verdict::Forward(_))
            ) {
                forwarded += 1;
            }
        }
        let e = t.elapsed();
        println!(
            "table: {:.1} ns/packet, {:.1} Mpps (forwarded {forwarded})",
            e.as_secs_f64() * 1e9 / f64::from(n),
            f64::from(n) / e.as_secs_f64() / 1e6
        );

        let running = start(Arc::clone(&identity), 0).expect("start");
        let shared = &running.shared;
        let server = addr(&format!("127.0.0.1:{}", running.port));
        let vni = shared
            .table
            .lock()
            .expect("lock")
            .allocate(&a.public(), &b.public(), Instant::now())
            .expect("alloc")
            .0;
        let bind_up = |who: &DiscoKeyPair, peer: &DiscoKeyPair| {
            let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
            sock.set_read_timeout(Some(Duration::from_secs(2)))
                .expect("timeout");
            let b0 = Bind {
                vni,
                generation: 1,
                remote: *peer.public().bytes(),
                challenge: [0; 32],
            };
            sock.send_to(&bind_pkt(who, &server_pub, wire::BIND, &b0), server)
                .expect("send");
            let mut buf = [0u8; 2048];
            let (n, _) = sock.recv_from(&mut buf).expect("challenge");
            let c = open_reply(who, &mut buf[..n]);
            sock.send_to(
                &bind_pkt(
                    who,
                    &server_pub,
                    wire::ANSWER,
                    &Bind {
                        challenge: c.challenge,
                        ..b0
                    },
                ),
                server,
            )
            .expect("answer");
            sock
        };
        let (sa, sb) = (bind_up(&a, &b), bind_up(&b, &a));
        std::thread::sleep(Duration::from_millis(100));
        {
            let t = shared.table.lock().expect("lock");
            let e = t.eps[t.slot_of(vni).expect("slot")].as_ref().expect("ep");
            assert!(e.is_bound());
        }
        geneve::encode(&mut h, vni, geneve::PROTO_WG, false);
        let pkt = [h.as_slice(), &[4u8; 1400]].concat();
        let count = 3_000_000u32;
        let rx = std::thread::spawn(move || {
            sb.set_nonblocking(true).expect("nonblocking");
            let mut stats = Stats::default();
            let mut rcv = Receiver::without_gro();
            let (mut got, mut first) = (0u32, None);
            let mut last = Instant::now();
            let mut idle = Instant::now();
            while idle.elapsed() < Duration::from_millis(500) {
                match rcv.receive(&sb, &mut stats) {
                    Ok(n) if n > 0 => {
                        first.get_or_insert_with(Instant::now);
                        got += u32::try_from(n).expect("n");
                        last = Instant::now();
                        idle = last;
                    }
                    _ => std::thread::sleep(Duration::from_micros(50)),
                }
            }
            (got, first.map_or(Duration::ZERO, |f| last - f))
        });
        let mut stats = Stats::default();
        let mut snd = Sender::new(Family::V4);
        let t = Instant::now();
        for _ in 0..count {
            snd.queue(&pkt, server, &mut stats);
            if snd.room() == 0 {
                snd.flush(&sa, None, &mut stats);
            }
        }
        snd.flush(&sa, None, &mut stats);
        let sent = t.elapsed();
        let (got, span) = rx.join().expect("rx");
        println!(
            "loopback: sent {count} in {:.2}s ({:.2} Mpps offered); forwarded {got} ({:.1}%), {:.2} Mpps over {:.2}s, {:.2} Gbit/s",
            sent.as_secs_f64(),
            f64::from(count) / sent.as_secs_f64() / 1e6,
            100.0 * f64::from(got) / f64::from(count),
            f64::from(got) / span.as_secs_f64() / 1e6,
            span.as_secs_f64(),
            f64::from(got) * 1408.0 * 8.0 / span.as_secs_f64() / 1e9,
        );
    }

    #[test]
    fn an_uninitialized_previous_secret_never_validates() {
        let [server, a, b] = keys();
        let t0 = Instant::now();
        let mut t = Table::new(t0);
        let (vni, _) = t.allocate(&a.public(), &b.public(), t0).expect("alloc");
        let from = addr("[::ffff:192.0.2.1]:1111");
        let mut reply = [0u8; 512];
        let b0 = Bind {
            vni,
            generation: 4,
            remote: *b.public().bytes(),
            challenge: [0; 32],
        };
        let pkt = bind_pkt(&a, &server.public(), wire::BIND, &b0);
        assert!(matches!(
            t.handle(&server, from, &pkt, t0, &mut reply),
            Some(Verdict::Reply(_))
        ));
        let forged = Table::mac(&[0; 32], vni, t.lamport, 4, b.public().bytes(), from);
        let pkt = bind_pkt(
            &a,
            &server.public(),
            wire::ANSWER,
            &Bind {
                challenge: forged,
                ..b0
            },
        );
        assert_eq!(t.handle(&server, from, &pkt, t0, &mut reply), None);
        let e = t.eps[t.slot_of(vni).expect("slot")].as_ref().expect("ep");
        assert!(e.bound[0].is_none());
    }

    #[test]
    fn bindings_end_with_the_grant_or_the_service() {
        let t0 = Instant::now();
        let mut t = Table::new(t0);
        let [a, b, c] = keys();
        t.allocate_for(&a.public(), &a.public(), &b.public(), t0)
            .expect("ab");
        t.allocate_for(&c.public(), &c.public(), &b.public(), t0)
            .expect("cb");
        t.revoke(&[a.public(), c.public()]);
        assert_eq!(t.len(), 2);
        t.revoke(&[a.public()]);
        assert_eq!(t.len(), 1);
        t.revoke(&[]);
        assert_eq!(t.len(), 0);
        t.allocate_for(&a.public(), &a.public(), &b.public(), t0)
            .expect("again");
        t.set_enabled(false);
        assert_eq!(t.len(), 0);
        assert!(
            t.allocate_for(&a.public(), &a.public(), &b.public(), t0)
                .is_none()
        );
        t.set_enabled(true);
        assert!(
            t.allocate_for(&a.public(), &a.public(), &b.public(), t0)
                .is_some()
        );
    }
}
