//! Drivers for each direction, with bounded, ordered crypto pipelines.
use super::exit6::Gate;
use super::handshakes::{self, Done, Handshakes, Job as HsJob, LOAD, Looked, Message};
use super::{
    Arc, CommandRun, DataPlane, Duration, EngineError, Installed, Instant, MAX_ENDPOINTS, Mailbox,
    Op, Ops, Packet, PeerIndex, Plane, PollFd, PollFlags, Result, Snapshot, SocketAddr, TICK_ROOM,
    TunnResult, WirePacket, check_tun_write, deadline_reached, debug_drop, error_allowed,
    ingress_check, io_error, poll, tsmp,
};
use ermine_core::poll::{ReadySet, Wake, sooner, timespec};
pub(super) use ermine_core::small::lock;
use ermine_io::dataplane::{BATCH, Config, Offload, Reject, Reporter, SLOT, Stats, histogram};
use ermine_io::pipeline::{Batch, CryptoPool, DEPTH, Job, Pipeline};
use ermine_io::routes::MAX_OPEN;
use ermine_io::tun::exit_nat::{ExitMap, Outbound};
use ermine_io::tun::offload::{Flows, Gro, Header, MAX_AGGREGATE, Push, Segments, VNET_LEN};
use ermine_io::tun::refuse::{Limit, refuse};
use ermine_io::udp_batch::{Receiver, Sender};
use ermine_net::netlink::{self, RouteEntry};
use ermine_wg::{Clock, WireGuardError};
use std::fs::File;
use std::io::{Read, Write};
use std::net::UdpSocket;
use std::os::fd::AsFd;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU32, Ordering},
    mpsc::{self, SyncSender},
};

// An exit device in one loop. An error stops its use, not the daemon.
struct ExitTun {
    file: ermine_io::tun::ExitQueue,
    live: bool,
    map: Option<ExitMap>,
    // Logged: a source a stale SNAT rule translated.
    stale: bool,
}
// TX: how the loop learns which devices have data.
#[derive(Default)]
struct Watch {
    stale: bool,
    set: Option<ReadySet>,
    watched: usize,
}
// Spins first: lanes hold the lock for a few us, less than a sleep and a wake take.
#[inline]
fn lock_hot(shared: &Plane) -> std::sync::MutexGuard<'_, DataPlane> {
    if shared.lanes.len() > 1 {
        for _ in 0..LOCK_SPINS {
            if let Ok(guard) = shared.state.try_lock() {
                return guard;
            }
            for _ in 0..16 {
                std::hint::spin_loop();
            }
        }
    }
    lock(shared)
}
const LOCK_SPINS: u32 = 64;
struct Io<'a> {
    sending: Arc<ermine_core::underlay::ManagedSocket>,
    socket: &'a UdpSocket,
    tun: File,
    exit_tuns: Vec<ExitTun>,
    exit_maps: usize,
    read_next: usize,
    // TX: devices found empty this turn. With many exits, a read of each per packet costs more.
    empty: u16,
    watch: Watch,
    sender: Sender,
    receiver: Option<Receiver>,
    received: usize,
    cursor: (usize, usize),
    stats: Stats,
    refused: Limit,
    pipeline: Pipeline,
    gro: Flows,
    control_seen: u32,
    gro_auth: (usize, Option<Instant>),
    mtu: usize,
    batch: usize,
    output: [u8; 2048],
    tun_buffer: Vec<u8>,
    // A TSO packet being segmented, with its device: `tun_buffer` is shared, so it finishes first.
    pending: Option<(usize, (usize, u16), u8)>,
    derp: Option<ermine_derp::DerpHandle>,
    derp_rx: Option<ermine_io::relay_queue::Consumer<{ ermine_derp::RX_SLOTS }>>,
    // This driver's way to er-derp.
    derp_out: Option<ermine_derp::Out>,
    netcheck: Option<ermine_disco::netcheck::Driver>,
    derp_online: Option<bool>,
    derp_src: Option<ermine_crypto::keys::NodePublicKey>,
    // The kernel's receive time of the control packet in hand; 0 is unknown.
    stamp: u64,
    home: u16,
    endpoints: Vec<SocketAddr>,
    nested: ermine_disco::paths::Nested,
    candidates: (Vec<std::net::IpAddr>, Instant),
    timers: Timers,
    handshakes: Vec<Held>,
    local: Option<super::Local>,
    local_at: Instant,
    sojourn: ermine_io::sojourn::Sojourn,
    send_codel: ermine_io::sojourn::Sojourn,
    // TX on a pinned router: packets read on while the pipeline is full, so the TUN ring never
    // tail-drops.
    fq: Option<ermine_io::fq::FqCodel>,
    // Wall time of the last receive call: queue delay ends there, not at our own backlog.
    recv_wall: u64,
    routes: Option<ermine_io::routes::Manager>,
    // The connected sockets lent to an RX lane, which does not read the main one.
    lent: Option<Vec<ermine_io::routes::Source>>,
    // Sockets with data waiting: bit 0 the main one, then `routes.open`.
    readable: u16,
    reading: usize,
    full_reads: u8,
    main_overflow: AtomicU32,
    hot: ermine_io::routes::Hot,
    stage: Option<TxStage>,
    // The send thread is only for bursts. False on pinned routers and aarch64, where it takes every
    // batch over `SMALL_SEND`.
    lazy: bool,
    writer: Option<TunWriter>,
    stage_deadline: Option<Instant>,
    stage_generation: usize,
    // RX: user data arrived since the last look. Keepalives, handshakes, disco and STUN don't
    // count, so the idle cadence stays.
    data_rx: bool,
    control_due: Option<Instant>,
    hs: Option<&'a Handshakes>,
}
#[allow(clippy::large_enum_variant)]
enum Step<'p> {
    Packet(WirePacket<'p>, Option<ermine_wg::HalfHandshake>),
    Reply(Box<ermine_wg::PreparedReply>),
    Session(Box<ermine_wg::PreparedSession>),
}
const COMMITS: usize = 8;
// From the last RX tick: the next WG, discovery or plane timer, the summed peer byte
// counters, whether they moved in the last second, and recent data to a peer.
#[derive(Default)]
struct Timers {
    at: Option<Instant>,
    bytes: usize,
    moved_at: Option<Instant>,
    traffic: bool,
    peers_active: bool,
    runs: u64,
}
impl Timers {
    fn update(
        &mut self,
        engine: Option<&super::Engine>,
        wg: Option<Duration>,
        bytes: usize,
        deadline: Option<Instant>,
    ) {
        let now = Instant::now();
        let disco = engine.and_then(|e| e.discovery.next_due(now));
        self.at = [wg.map(|d| now + d), disco, deadline]
            .into_iter()
            .flatten()
            .min();
        self.peers_active = engine.is_some_and(|e| e.discovery.sent_within(PEERS_ACTIVE, now));
        if bytes != self.bytes {
            self.moved_at = Some(now);
        }
        // A slow flow can have a tick between two packets.
        self.traffic = self
            .moved_at
            .is_some_and(|t| now.saturating_duration_since(t) < TRAFFIC_TICK);
        self.bytes = bytes;
    }
}
struct ReceiveDrain<'a, 's> {
    io: &'a mut Io<'s>,
    state: &'a Plane,
}
impl Drop for ReceiveDrain<'_, '_> {
    fn drop(&mut self) {
        while self.io.pipeline.depth() != 0 {
            if let Some(mut batch) = self.io.pipeline.completed() {
                discard_opened(self.state, &mut batch);
                self.io.pipeline.recycle(batch);
            } else if self.io.pipeline.failed() {
                break;
            } else {
                std::thread::yield_now();
            }
        }
    }
}
fn discard_opened(shared: &Plane, batch: &mut Batch) {
    let mut state = lock(shared);
    let Some(engine) = state.retained_mut() else {
        return;
    };
    for work in &mut batch.slots[..batch.count] {
        if let (Some(opened), Some(session), Some(key)) = (
            work.take_opened(),
            work.session.and_then(|s| batch.sessions.get(s)),
            work.peer,
        ) && let Some(peer) = engine.peers.get_at(work.peer_slot, &key)
        {
            peer.tunnel.discard_received(session, opened);
        }
    }
}
// Up to this many are sent inline while the send thread is idle.
const SMALL_SEND: usize = 4;
const MAX_THINNED_ACK: usize = 92;
// Send CoDel keeps these: an IPv6 ACK with full options is 100, a default IPv6 ping 104.
const MAX_UNSHED: usize = 104;
const TX_QUEUE: usize = 1024;
fn publish_queue(stats: &mut Stats, fq: &ermine_io::fq::FqCodel) {
    stats.tx_queue_overflow = fq.stats.overflow;
    stats.tx_queue_shed = fq.stats.shed;
    stats.tx_queue_marked = fq.stats.marked;
    stats.tx_queue_thinned = fq.stats.thinned;
}
fn flow_seed() -> u32 {
    use std::hash::BuildHasher;
    let [a, b, c, d, ..] = std::hash::RandomState::new().hash_one(0_u8).to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}
// The same packets sealed: data header, padding to 16, tag. Receive CoDel keeps them.
const MAX_UNSHED_SEALED: usize = 16 + MAX_UNSHED.next_multiple_of(16) + 16;
const KEEPALIVE_SEALED: usize = 32;
// The sending half of TX: sendmmsg on its own thread. The rest stays on er-tx-io.
struct TxStage {
    stage: Arc<ermine_io::pipeline::SendStage>,
    thread: std::thread::Thread,
    next: usize,
}
// Multicast, broadcast or link-local traffic that the kernel sends on every interface: no peer
// routes it.
#[inline]
fn link_scoped(src: std::net::IpAddr, dst: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => d.is_multicast() || d.is_broadcast() || s.is_link_local(),
        (IpAddr::V6(s), IpAddr::V6(d)) => d.is_multicast() || s.is_unicast_link_local(),
        _ => false,
    }
}
// Send rechecks after the lock was released: a map may have moved the destination or dropped the
// source route.
#[inline]
fn egress_recheck(
    addresses: &[ipnet::IpNet],
    ownership: &super::table::Table,
    wanted: Option<&ermine_crypto::keys::NodePublicKey>,
    key: &ermine_crypto::keys::NodePublicKey,
    src: &std::net::IpAddr,
) -> Option<Reject> {
    if wanted != Some(key) {
        Some(Reject::Destination)
    } else if !super::own_or_forwarded(addresses, ownership, src) {
        Some(Reject::Source)
    } else {
        None
    }
}
// A source the exit device should not show: a stale SNAT translation, or the router's own
// connection opened while ndm had dropped our rule. It works once conntrack forgets it.
#[cold]
fn refused_source(device: u8, exit: &mut ExitTun, frame: &[u8]) {
    if let Some(packet) = frame.get(VNET_LEN..) {
        ermine_io::tun::exit_nat::note_refused(packet);
    }
    let stale = exit.map.is_some_and(|map| map.from_outside(frame));
    if stale && !exit.stale {
        exit.stale = true;
        tracing::warn!(
            "exit device {device}: a connection has the node's address as its source: ndm had \
             dropped ermine's SNAT rule when it opened. It recovers once its conntrack entry \
             is removed, or expires on a kernel without conntrack netlink"
        );
    }
    tracing::debug!(
        target: "ermine_engine::drops",
        device,
        stale,
        head = ?&frame[..frame.len().min(VNET_LEN + 20)],
        "drop out source: exit device"
    );
}
#[cold]
fn debug_malformed(what: &str, bytes: &[u8]) {
    tracing::debug!(
        target: "ermine_engine::drops",
        len = bytes.len(),
        head = ?&bytes[..bytes.len().min(48)],
        "drop malformed {what}"
    );
}
// A map update since authorization revokes the batch, as `flush_udp` does.
fn send_stage_batch(
    sender: &mut Sender,
    socket: &ermine_core::underlay::ManagedSocket,
    batch: &Batch,
    plane: &Plane,
    stats: &mut Stats,
) {
    let generation = batch.generation;
    if plane.generation() != generation {
        stats.reject(Reject::Stale, batch.out.len() as u64);
        return;
    }
    let unsent = sender.load(&batch.out);
    debug_assert_eq!(unsent, 0, "a send batch exceeds the sender");
    stats.udp_unsent += unsent as u64;
    if socket
        .send(|fd| {
            sender.flush_checked(batch.arena.bytes(), fd, batch.deadline, stats, || {
                socket.current() && plane.generation() == generation
            });
        })
        .is_err()
    {
        sender.discard(stats);
    }
}
fn new_gro(config: &Config, tun: &File) -> Gro {
    use ermine_io::control::{GLOBAL, TUN_UDP_GRO_OFF};
    let mut gro = Gro::new();
    if config.offload == Offload::Off {
        return gro.single();
    }
    // The helper set up the TUN: ask again here whether the kernel has USO.
    if GLOBAL.get() & TUN_UDP_GRO_OFF == 0 && !ermine_io::tun::uso() {
        if let Err(error) = ermine_io::tun::set_offload(tun, true, true) {
            tracing::debug!("offload: TUN offload probe: {error}");
        }
        // Control may have switched USO off meanwhile; the device setting is shared.
        if GLOBAL.get() & TUN_UDP_GRO_OFF != 0 {
            let _ = ermine_io::tun::set_offload(tun, true, false);
        }
    }
    gro.udp(GLOBAL.get() & TUN_UDP_GRO_OFF == 0 && ermine_io::tun::uso());
    gro
}
#[allow(clippy::too_many_arguments)]
fn write_gro(
    arena: &[u8],
    gro: &mut Gro,
    file: &mut File,
    main: bool,
    shared: &Plane,
    (generation, deadline): (usize, Option<Instant>),
    mut now: Instant,
    stats: &mut Stats,
) -> Result<()> {
    if gro.is_empty() {
        return Ok(());
    }
    let segments = gro.count();
    gro.prepare();
    let frame = gro.frame_len();
    let mut retries = 0;
    let written = loop {
        if shared.generation() != generation {
            stats.reject(Reject::Stale, u64::from(segments));
            break Ok(());
        }
        if deadline_reached(deadline, now) {
            stats.deadline_drop += u64::from(segments);
            break Ok(());
        }
        match gro.write_to(arena, &mut *file) {
            // A full exit device drops: waiting would stall the others.
            Err(error)
                if main
                    && matches!(
                        error.raw_os_error(),
                        Some(libc::EINTR | libc::EAGAIN | libc::ENOBUFS)
                    )
                    && retries < 5 =>
            {
                retries += 1;
                stats.tun_retry += 1;
                ermine_io::udp_batch::wait_writable_for(
                    &*file,
                    retries - 1,
                    error.raw_os_error() == Some(libc::ENOBUFS),
                );
                now = Instant::now();
            }
            result => {
                if let Err(error) = &result {
                    stats.tun_error(error);
                    stats.tun_dropped += u64::from(segments);
                } else {
                    stats.tun_written += 1;
                }
                break if main {
                    check_tun_write(result, frame)
                } else {
                    Ok(())
                };
            }
        }
    };
    gro.clear();
    written
}
// RX of a fast host: a thread that coalesces and writes to the TUN.
struct TunWriter {
    batches: SyncSender<(usize, Box<Batch>)>,
    report: Arc<Mutex<WriterReport>>,
    next: usize,
}
#[derive(Default)]
struct WriterReport {
    stats: Stats,
    error: Option<EngineError>,
}
impl TunWriter {
    fn spawn<'scope, 'env: 'scope>(
        scope: &'scope std::thread::Scope<'scope, 'env>,
        config: &'env Config,
        owner: &Io<'env>,
        plane: &'env Plane,
    ) -> Result<Self> {
        let failed = |e| io_error("TUN writer", e);
        let (sender, batches) = mpsc::sync_channel::<(usize, Box<Batch>)>(DEPTH);
        let this = Self {
            batches: sender,
            report: Arc::default(),
            next: 0,
        };
        let report = Arc::clone(&this.report);
        let returns = owner.pipeline.returns();
        let socket = owner.socket;
        let tun = owner.tun.try_clone().map_err(failed)?;
        let run = move |batches: &mpsc::Receiver<(usize, Box<Batch>)>,
                        report: &Mutex<WriterReport>|
              -> Result<()> {
            let pipeline = Pipeline::sized(0, "write", false).map_err(failed)?;
            let mut io = Io::with_pipeline(socket, tun, config, false, pipeline).map_err(failed)?;
            let mut unpublished = 0_u32;
            let mut next = None;
            loop {
                let item = next.take().or_else(|| {
                    lock(report).stats = io.stats.clone();
                    unpublished = 0;
                    batches.recv().ok()
                });
                let Some((index, batch)) = item else {
                    return Ok(());
                };
                unpublished += 1;
                if unpublished == 256 {
                    unpublished = 0;
                    lock(report).stats = io.stats.clone();
                }
                next = batches.try_recv().ok();
                let auth = (batch.generation, batch.deadline);
                // `follow_control` reaches only the RX loop's `Io`.
                io.switch_gro(config);
                io.write_batch(plane, &batch, auth, next.is_some(), Instant::now())?;
                returns.give(index, batch);
            }
        };
        std::thread::Builder::new()
            .name("er-rx-write".into())
            .stack_size(256 * 1024)
            .spawn_scoped(scope, move || {
                // `batches` closes after the error is set: `put` reads it then.
                if let Err(e) = run(&batches, &report) {
                    lock(&report).error = Some(e);
                }
            })
            .map_err(failed)?;
        Ok(this)
    }
    fn failed(&self) -> Option<EngineError> {
        lock(&self.report).error.take()
    }
    fn put(&mut self, batch: Box<Batch>) -> Result<()> {
        if self.batches.send((self.next, batch)).is_err() {
            return Err(self.failed().unwrap_or(EngineError::Stopped));
        }
        self.next = self.next.wrapping_add(1);
        Ok(())
    }
}
impl Drop for TxStage {
    fn drop(&mut self) {
        self.stage.shut(&self.thread);
    }
}
struct Held {
    start: usize,
    end: usize,
    key: ermine_crypto::keys::NodePublicKey,
    index: PeerIndex,
}
const HELD: usize = 8;
const MAX_EXIT_POLL: usize = 8;
const BASE_FDS: usize = 9;
// Before the frame, so the IP header after the 10-byte vnet header is word aligned.
const TUN_PAD: usize = 2;
#[cfg(feature = "keenetic")]
const _: () = assert!(ermine_keenetic::exits::MAX_EXITS == MAX_EXIT_POLL);
impl<'a> Io<'a> {
    #[cfg(test)]
    fn new(
        socket: &'a UdpSocket,
        tun: File,
        config: &Config,
        outgoing: bool,
    ) -> std::io::Result<Self> {
        let mut io = Self::on_pool(socket, tun, config, outgoing, None)?;
        if !outgoing {
            io.receiver = Some(Receiver::new().limit(io.batch));
        }
        Ok(io)
    }
    fn on_pool(
        socket: &'a UdpSocket,
        tun: File,
        config: &Config,
        outgoing: bool,
        pool: Option<Arc<CryptoPool>>,
    ) -> std::io::Result<Self> {
        let deep = if outgoing {
            config.pinned() || config.send_thread()
        } else {
            config.tun_writer()
        };
        let pipeline = match pool {
            Some(pool) => Pipeline::on_pool(pool, usize::from(outgoing), deep),
            None => Pipeline::sized(
                if outgoing {
                    config.tx_worker_count()
                } else {
                    config.rx_workers()
                },
                if outgoing { "tx" } else { "rx" },
                deep,
            )?,
        };
        Self::with_pipeline(socket, tun, config, outgoing, pipeline)
    }
    fn with_pipeline(
        socket: &'a UdpSocket,
        tun: File,
        config: &Config,
        outgoing: bool,
        pipeline: Pipeline,
    ) -> std::io::Result<Self> {
        let mut sender = Sender::new(ermine_core::underlay::family_of(socket)).limit(BATCH);
        sender.gso = config.offload != Offload::Off;
        let gro = Flows::new(new_gro(config, &tun));
        Ok(Self {
            sending: Arc::new(ermine_core::underlay::ManagedSocket::new(
                socket.try_clone()?,
            )),
            socket,
            tun,
            exit_tuns: Vec::new(),
            exit_maps: 0,
            read_next: 0,
            empty: 0,
            watch: Watch::default(),
            sender,
            receiver: None,
            received: 0,
            cursor: (0, 0),
            stats: Stats {
                workers: pipeline.count(),
                ..Stats::default()
            },
            refused: Limit::default(),
            pipeline,
            gro,
            control_seen: 0,
            gro_auth: (0, None),
            mtu: usize::from(config.mtu),
            batch: BATCH,
            output: [0; 2048],
            tun_buffer: if outgoing {
                vec![0; TUN_PAD + MAX_AGGREGATE + VNET_LEN + 1]
            } else {
                Vec::new()
            },
            pending: None,
            derp: None,
            derp_rx: None,
            derp_out: None,
            netcheck: None,
            derp_online: None,
            derp_src: None,
            stamp: 0,
            home: 0,
            endpoints: Vec::new(),
            nested: ermine_disco::paths::Nested::default(),
            candidates: (Vec::new(), Instant::now()),
            timers: Timers::default(),
            handshakes: Vec::with_capacity(HELD),
            local: None,
            local_at: Instant::now(),
            sojourn: ermine_io::sojourn::Sojourn::new(ermine_io::sojourn::Tuning::default()),
            send_codel: ermine_io::sojourn::Sojourn::new(ermine_io::sojourn::Tuning::send(
                config.pinned(),
            )),
            fq: (outgoing && config.pinned()).then(|| {
                ermine_io::fq::FqCodel::new(
                    ermine_io::fq::Config {
                        limit: TX_QUEUE,
                        stride: usize::from(config.mtu),
                        keep: MAX_UNSHED,
                    },
                    flow_seed(),
                )
            }),
            recv_wall: 0,
            routes: None,
            lent: None,
            readable: u16::MAX,
            reading: 0,
            full_reads: 0,
            main_overflow: AtomicU32::new(0),
            hot: ermine_io::routes::Hot::default(),
            stage: None,
            lazy: !config.pinned() && !cfg!(target_arch = "aarch64"),
            writer: None,
            stage_deadline: None,
            stage_generation: 0,
            data_rx: false,
            control_due: None,
            hs: None,
        })
    }
    fn release_idle(&mut self) {
        use ermine_io::pages;
        self.pipeline.release_idle();
        self.sender.release_idle();
        if let Some(fq) = self.fq.as_mut() {
            fq.release_idle();
        }
        if self.pending.is_none() {
            pages::release(&mut self.tun_buffer);
        }
        if self.cursor.0 == self.received
            && let Some(receiver) = self.receiver.as_mut()
        {
            receiver.release_idle();
        }
        for buffer in self.gro.idle_buffers() {
            pages::release_spare(buffer);
        }
        if let Some(ring) = &self.derp_out {
            ring.release_idle();
        }
    }
    #[inline]
    fn sync_exits(&mut self, shared: &Plane) {
        // Relaxed: no barrier on each pass, and `add_exits` takes the lock.
        if shared.exit_count.load(Ordering::Relaxed) != self.exit_tuns.len()
            || shared.exit_maps.load(Ordering::Relaxed) != self.exit_maps
        {
            self.add_exits(shared);
        }
    }
    #[cold]
    fn add_exits(&mut self, shared: &Plane) {
        let tuns = lock(&shared.exit_tuns);
        // The lock orders this after the bump.
        self.exit_maps = shared.exit_maps.load(Ordering::Relaxed);
        for (exit, (_, _, map)) in self.exit_tuns.iter_mut().zip(tuns.iter()) {
            exit.map = *map;
        }
        for (tun, _, map) in tuns.iter().skip(self.exit_tuns.len()) {
            match tun.try_clone() {
                Ok(file) => self.exit_tuns.push(ExitTun {
                    file,
                    live: true,
                    map: *map,
                    stale: false,
                }),
                Err(error) => {
                    tracing::warn!("exit device: {error}");
                    return;
                }
            }
        }
    }
    // Starts a turn of reads. Each turn looks at every device, so a busy one cannot hide
    // another; with an exit, `look_at_devices` does that at the first read.
    #[inline]
    fn start_reads(&mut self) {
        self.empty = 0;
        self.watch.stale = !self.exit_tuns.is_empty();
    }
    // With an exit, all devices go in one set, so the cost of waiting doesn't grow with the exits.
    // Without epoll, every turn reads every device.
    #[inline]
    fn watch_devices(&mut self) {
        if self.watch.watched != self.exit_tuns.len() {
            self.watch_new();
        }
    }
    #[cold]
    fn watch_new(&mut self) {
        if self.watch.watched == 0 {
            self.watch.set = ReadySet::new()
                .and_then(|set| set.add(&self.tun, 0).map(|()| set))
                .map_err(|error| tracing::warn!("exit devices: no ready set: {error}"))
                .ok();
        }
        for (index, exit) in self.exit_tuns.iter().enumerate().skip(self.watch.watched) {
            let added = match (&self.watch.set, u8::try_from(index + 1)) {
                (Some(set), Ok(device)) if exit.live => set.add(&exit.file, device),
                _ => Ok(()),
            };
            if let Err(error) = added {
                tracing::warn!("exit devices: no ready set: {error}");
                self.watch.set = None;
            }
        }
        self.watch.watched = self.exit_tuns.len();
    }
    #[cold]
    fn look_at_devices(&mut self) {
        self.watch_devices();
        let ready = self.watch.set.as_ref().and_then(|set| set.ready().ok());
        self.empty = ready.map_or(0, |ready| !ready);
    }
    #[inline]
    fn read_tun(&mut self) -> Result<Option<(usize, u8)>> {
        if self.watch.stale {
            self.watch.stale = false;
            self.look_at_devices();
        }
        let count = self.exit_tuns.len() + 1;
        for _ in 0..count {
            let device = self.read_next;
            // No `%`: a MIPS divide on every read.
            self.read_next = if device + 1 == count { 0 } else { device + 1 };
            if self.empty & (1 << device) != 0 {
                continue;
            }
            let result = if device == 0 {
                self.tun.read(&mut self.tun_buffer[TUN_PAD..])
            } else {
                let exit = &mut self.exit_tuns[device - 1];
                if !exit.live {
                    continue;
                }
                exit.file.read(&mut self.tun_buffer[TUN_PAD..])
            };
            match result {
                Ok(0) if device == 0 => return Err(EngineError::TunClosed),
                Ok(n) if n > 0 => return Ok(Some((n, u8::try_from(device).unwrap_or(0)))),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.empty |= 1 << device;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                // Down, not gone: ndm or the admin can bring it back.
                Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                    self.empty |= 1 << device;
                }
                Err(e) if device == 0 => {
                    self.stats.tun_error(&e);
                    return Err(io_error("TUN read failed", e));
                }
                _ => self.exit_lost(device, &result),
            }
        }
        Ok(None)
    }
    // The `n` bytes just read from exit `device` leave under the node's IPv4 address. False:
    // refused. Once per read: a second pass would refuse what the first translated.
    #[inline]
    fn exit_outbound(&mut self, device: u8, n: usize) -> bool {
        let frame = &mut self.tun_buffer[TUN_PAD..TUN_PAD + n];
        let exit = self.exit_tuns.get_mut(usize::from(device) - 1);
        let verdict = match exit.as_ref().and_then(|exit| exit.map.as_ref()) {
            Some(map) => map.outbound(frame),
            None if frame.get(VNET_LEN).is_some_and(|b| b >> 4 == 4) => Outbound::Refused,
            None => Outbound::Other,
        };
        if verdict != Outbound::Refused {
            return true;
        }
        self.stats.reject(Reject::Source, 1);
        if let Some(exit) = exit {
            refused_source(device, exit, frame);
        }
        false
    }
    #[cold]
    fn exit_lost(&mut self, device: usize, result: &std::io::Result<usize>) {
        let why = result
            .as_ref()
            .err()
            .map_or_else(|| "closed".to_owned(), ToString::to_string);
        tracing::info!(device, "exit device: stopped using it: {why}");
        if let Some(exit) = self.exit_tuns.get_mut(device - 1) {
            exit.live = false;
            // Its clones keep the device open, so the set would keep reporting it.
            if let Some(set) = &self.watch.set {
                set.remove(&exit.file);
            }
        }
    }
    // GRO sockets need 64 KiB slots to split; plain ones read straight into the batch.
    fn choose_receiver(&mut self) {
        let receiver = if self.stats.udp_gro {
            Receiver::new()
        } else {
            Receiver::direct()
        };
        self.receiver = Some(receiver.limit(self.batch));
    }
    fn report(&mut self, reporter: &mut Reporter, tx: &Stats) {
        self.stats.firewall_reapplied = u64::from(ermine_net::routing::firewall_reapplied());
        if let Err(error) = reporter.write(&self.stats, tx) {
            if self.stats.report_errors == 0 {
                tracing::warn!("statistics write failed: {error}");
            }
            self.stats.report_errors += 1;
        }
    }
    // Flows, staged packets and limiter, once per tick. True while packets stay staged.
    fn upkeep(&mut self, e: &mut super::Engine, clock: Clock, reset: bool) -> bool {
        if let Some(hs) = &self.hs {
            self.stats.handshake_queue_drop += hs.take_dropped() as u64;
            self.stats.crypto_drop += hs.take_failed() as u64;
            self.stats.duplicate_drop += hs.take_duplicates() as u64;
        }
        if Instant::now() >= self.candidates.1 {
            e.discovery.candidate_ips_into(&mut self.candidates.0);
            self.candidates.1 = Instant::now() + Duration::from_secs(5);
        }
        e.publish_exit_paths();
        e.flows.expire(Instant::now());
        if !e.staged.is_empty() {
            self.stats.no_session_drop += e.staged.expire(Instant::now()) as u64;
            for key in e.staged.keys() {
                self.flush_staged(e, &key, clock);
            }
        }
        for slot in &mut e.exits {
            let now = Instant::now();
            slot.flows.expire(now);
            slot.tcp_flows.expire(now);
            slot.main_tcp.expire(now);
        }
        if reset {
            e.limiter.reset_count(clock);
        }
        !e.staged.is_empty()
    }
    // Datagrams are queued under the lock in chunks and sent after unlocking.
    fn tick(&mut self, shared: &Plane, reset: bool) -> Result<()> {
        if ermine_core::helper::failed() {
            return Err(io_error(
                "network helper",
                std::io::Error::other("helper died"),
            ));
        }
        if self
            .derp
            .as_ref()
            .is_some_and(ermine_derp::DerpHandle::failed)
        {
            return Err(io_error(
                "DERP worker",
                std::io::Error::other("worker stopped"),
            ));
        }
        let mut skip = 0;
        let (mut due, mut bytes) = (None::<Duration>, 0_usize);
        loop {
            let mut state = lock(shared);
            let generation = shared.generation();
            let deadline = state.deadline();
            let mut done = true;
            let clock = Clock::now();
            if let Some(e) = state.running_mut(Instant::now()) {
                if skip == 0 && self.upkeep(e, clock, reset) {
                    due = Some(Duration::ZERO);
                }
                // Only this thread mutates the peer map, so order is stable across chunks.
                for (key, peer) in e.peers.iter_mut().skip(skip) {
                    let now = Instant::now();
                    if deadline_reached(deadline, now) {
                        due = Some(Duration::ZERO);
                        break;
                    }
                    if self.sender.room() < TICK_ROOM.min(self.sender.capacity()) {
                        done = false;
                        break;
                    }
                    skip += 1;
                    let ring = self.derp_out.as_ref();
                    let direct_rx = peer
                        .roaming
                        .filter(|a| ermine_derp::region_of(*a).is_none())
                        .and(peer.last_direct_rx);
                    let (udp, counters) = (&mut self.sender, &mut self.stats);
                    let (_, tx, rx) = peer.tunnel.stats(clock);
                    bytes = bytes.wrapping_add(tx).wrapping_add(rx);
                    // The disco key sent after each handshake is not a session.
                    let data = tx.wrapping_sub(peer.control_tx);
                    let (path, lapsed) =
                        e.discovery
                            .upkeep(*key, data, direct_rx, now, &mut |k, b, to| {
                                route(udp, ring, counters, k, b, to);
                            })?;
                    peer.set_path(path);
                    peer.lapsed = lapsed;
                    if let Some(next) = self.wg_timers(&e.discovery, key, peer, clock) {
                        due = Some(due.map_or(next, |d| d.min(next)));
                    }
                }
                if e.discovery.take_refresh()
                    && let Some(driver) = self.netcheck.as_mut()
                {
                    driver.refresh(Instant::now());
                }
                if done {
                    self.timers.update(Some(e), due, bytes, deadline);
                }
            } else if done {
                self.timers.update(None, None, 0, deadline);
            }
            drop(state);
            self.flush_udp(&[], shared, generation, deadline);
            if done {
                return Ok(());
            }
        }
    }
    // One peer's WireGuard timers; returns the time to its next one.
    fn wg_timers(
        &mut self,
        discovery: &ermine_disco::discovery::Discovery,
        key: &ermine_crypto::keys::NodePublicKey,
        peer: &mut super::Peer,
        clock: Clock,
    ) -> Option<Duration> {
        if !peer.tunnel.timers_due(clock) {
            return peer.tunnel.parked_timer(clock);
        }
        self.timers.runs = self.timers.runs.wrapping_add(1);
        let ring = self.derp_out.as_ref();
        let mut job = None;
        let timed = if self.hs.is_some() {
            peer.tunnel
                .update_timers_deferred(clock, &mut self.output, &mut job)
        } else {
            peer.tunnel.update_timers(clock, &mut self.output)
        };
        let home = discovery.derp_home(key);
        let (sender, stats) = (&mut self.sender, &mut self.stats);
        let mut send = |bytes: &[u8], peer: &super::Peer| {
            queue_all(sender, (ring, home), discovery, key, bytes, peer, stats);
        };
        if let TunnResult::WriteToNetwork(bytes) = timed {
            send(bytes, peer);
        }
        // The queue is full: build our own handshake here instead of holding it back.
        if let (Some(job), Some(hs)) = (job, &self.hs)
            && hs.push(HsJob::Initiate { key: *key, job }).is_err()
            && let TunnResult::WriteToNetwork(bytes) =
                peer.tunnel
                    .format_handshake_initiation(clock, &mut self.output, true)
        {
            send(bytes, peer);
        }
        peer.tunnel.park_timers(clock)
    }
    // Pings wait at most a few ms beyond the poll timeout.
    #[inline]
    fn local_due(&mut self, shared: &Plane, map: Option<&Snapshot>, now: Instant) {
        if now < self.local_at {
            return;
        }
        self.local_at = now + Duration::from_millis(2);
        if self.local.as_mut().is_some_and(super::Local::due) {
            self.local(shared, map, false);
        }
    }
    #[cold]
    fn local(&mut self, shared: &Plane, map: Option<&Snapshot>, sample: bool) {
        let home = self.derp_home();
        let Some(local) = self.local.as_mut() else {
            return;
        };
        let mut state = lock(shared);
        let mut engine = state.running_mut(Instant::now());
        let ring = self.derp_out.as_ref();
        let (udp, counters) = (&mut self.sender, &mut self.stats);
        local.pings(engine.as_deref_mut(), map, home, &mut |k, b, to| {
            route(udp, ring, counters, k, b, to);
        });
        if sample {
            local.sample(engine, home);
        }
        drop(state);
        flush_now(&self.sending, &mut self.sender, &mut self.stats);
        if sample {
            local.publish(home);
        }
    }
    // STUN probes need no authorization and go out at once.
    fn netcheck(
        &mut self,
        shared: &Plane,
        map: Option<&Arc<ermine_control::DerpMap>>,
        now: Instant,
    ) -> bool {
        let Some(driver) = self.netcheck.as_mut() else {
            return false;
        };
        if let Some(derp) = &self.derp {
            driver.set_held(derp.held());
            if derp.take_recheck() {
                driver.recheck(now);
            }
        }
        let (sender, stats, sending) = (&mut self.sender, &mut self.stats, &self.sending);
        flush_now(sending, sender, stats);
        let measured_before = driver.measured();
        let mut waited = false;
        let report = driver.tick(map, now, &mut |bytes, to| {
            if ermine_core::underlay::routable(to) {
                send_probe(sender, stats, &mut waited, (bytes, to), |sender, stats| {
                    flush_now(sending, sender, stats);
                });
            }
        });
        flush_now(sending, sender, stats);
        driver.set_home(self.derp.as_ref().map_or(0, ermine_derp::DerpHandle::home));
        // With no region reachable, failed DERP dials say nothing about their region.
        if let (Some(derp), Some(online)) = (&self.derp, driver.reachable())
            && self.derp_online != Some(online)
        {
            self.derp_online = Some(online);
            derp.set_online(online);
        }
        driver.set_candidates(&self.candidates.0);
        let nested = driver.nested();
        let vpn_changed = self.nested != *nested;
        if vpn_changed {
            self.nested = nested.clone();
        }
        let endpoints_changed = driver.sync_endpoints(now, &mut self.endpoints);
        let (advertise, ended) = round_outcome(
            report.is_some(),
            (vpn_changed, endpoints_changed),
            measured_before,
            driver.measured(),
        );
        let Some((home, _)) = report else {
            if advertise {
                self.advertise(shared);
            }
            return ended;
        };
        if home != 0 && home != self.home {
            self.home = home;
            if let Some(derp) = &self.derp {
                derp.set_home(home);
            }
        }
        self.advertise(shared);
        true
    }
    fn derp_home(&self) -> u16 {
        match self.derp.as_ref().map_or(0, ermine_derp::DerpHandle::home) {
            0 => self.home,
            home => home,
        }
    }
    fn advertise(&self, shared: &Plane) {
        if let Some(e) = lock(shared).running_mut(Instant::now()) {
            let measured = self
                .netcheck
                .as_ref()
                .and_then(ermine_disco::netcheck::Driver::measured);
            e.discovery.set_local_endpoints(&self.endpoints, measured);
            e.discovery.set_nested(&self.nested);
            // A map applied before the topology was known may list our own addresses.
            let discovery = &e.discovery;
            for (_, peer) in e.peers.iter_mut() {
                peer.endpoints.retain(|&a| !discovery.is_own(a));
            }
        }
    }
    fn applied(&mut self, shared: &Plane, maps: &Refresh, config: &Config) {
        self.sender.discard(&mut self.stats);
        // A map that changes only paths keeps the generation, and so the open aggregates.
        if self.gro_auth.0 != shared.generation() {
            self.drop_gro();
        }
        self.follow_control(shared, config);
        self.handshakes.clear();
        self.derp_map(maps, config);
        self.advertise(shared);
    }
    // For later packets: an open aggregate stays as it is.
    fn switch_gro(&mut self, config: &Config) {
        use ermine_io::control::{GLOBAL, TUN_TCP_GRO_OFF, TUN_UDP_GRO_OFF};
        let flags = GLOBAL.get();
        self.gro.pause(flags & TUN_TCP_GRO_OFF != 0);
        if config.offload != Offload::Off {
            (self.gro).udp(flags & TUN_UDP_GRO_OFF == 0 && ermine_io::tun::uso());
        }
    }
    // Follows control's offload node attributes. UDP GRO and the TUN offloads change live, and a
    // failure retries on the next tick. Each flush reads GSO.
    #[cold]
    fn follow_control(&mut self, shared: &Plane, config: &Config) {
        use ermine_io::control::{GLOBAL, TUN_UDP_GRO_OFF, UDP_GRO_OFF};
        let seen = GLOBAL.generation();
        if seen == self.control_seen {
            return;
        }
        self.sync_exits(shared);
        let flags = GLOBAL.get();
        let mut failed = None;
        if self.stats.udp_gro {
            let on = flags & UDP_GRO_OFF == 0;
            failed = ermine_io::udp_batch::set_gro(self.socket, on).err();
            if let Some(routes) = &self.routes
                && let Err(error) = routes.set_gro(on)
            {
                failed = Some(error);
            }
        }
        if config.offload != Offload::Off {
            let udp = flags & TUN_UDP_GRO_OFF == 0;
            for file in std::iter::once(&self.tun)
                .chain(self.exit_tuns.iter().filter(|e| e.live).map(|e| &*e.file))
            {
                if let Err(error) = ermine_io::tun::set_offload(file, true, udp) {
                    failed = Some(error);
                }
            }
        }
        // After the ioctls, which may show USO first.
        self.switch_gro(config);
        match failed {
            None => {
                self.control_seen = seen;
                tracing::info!("offload: applied the switches of control, {flags:#04x}");
            }
            Some(error) => {
                tracing::warn!(
                    "offload: the switches of control, {flags:#04x}, failed: {error}, retrying"
                );
            }
        }
    }
    fn flush_udp(
        &mut self,
        arena: &[u8],
        shared: &Plane,
        generation: usize,
        deadline: Option<Instant>,
    ) {
        if self.sender.is_empty() {
            self.handshakes.clear();
            return;
        }
        // First: a map can revoke the datagrams during this wait.
        if !self.settle_stage() {
            self.handshakes.clear();
            self.sender.abandon(&mut self.stats);
            return;
        }
        let current = shared.generation();
        if current != generation {
            self.revalidate(shared);
        }
        self.handshakes.clear();
        let (sending, sender, stats) = (&self.sending, &mut self.sender, &mut self.stats);
        if sending
            .send(|socket| {
                sender.flush_checked(arena, socket, deadline, stats, || {
                    sending.current() && shared.generation() == current
                });
            })
            .is_err()
        {
            sender.discard(stats);
        }
    }
    // A send from this thread must not overtake batches the send thread still holds.
    fn settle_stage(&mut self) -> bool {
        let Some(stage) = &self.stage else {
            return true;
        };
        if self.sender.is_empty() {
            return true;
        }
        let limit = Instant::now() + Duration::from_secs(1);
        loop {
            self.pipeline.reclaim();
            if stage.next == self.pipeline.reclaimed() {
                return true;
            }
            let Some(left) = limit.checked_duration_since(Instant::now()) else {
                return false;
            };
            self.pipeline.wait_returned(left);
        }
    }
    fn revalidate(&mut self, shared: &Plane) {
        let mut live = [false; HELD];
        if !self.handshakes.is_empty()
            && let Some(e) = lock(shared).running_mut(Instant::now())
        {
            for (ok, held) in live.iter_mut().zip(&self.handshakes) {
                *ok = e
                    .peers
                    .get_mut(&held.key)
                    .is_some_and(|p| p.index == held.index);
            }
        }
        let handshakes = &self.handshakes;
        self.sender.retain(
            |i| {
                handshakes
                    .iter()
                    .zip(live)
                    .any(|(h, ok)| ok && (h.start..h.end).contains(&i))
            },
            &mut self.stats,
        );
    }
    fn held(&mut self, start: usize, key: ermine_crypto::keys::NodePublicKey, index: PeerIndex) {
        let end = self.sender.len();
        if end > start && self.handshakes.len() < HELD {
            self.handshakes.push(Held {
                start,
                end,
                key,
                index,
            });
        }
    }
    fn drop_gro(&mut self) {
        if !self.gro.is_empty() {
            self.stats.reject(Reject::Stale, self.gro.count());
            self.gro.clear();
        }
    }
    #[inline]
    fn push_gro(
        &mut self,
        arena: &[u8],
        shared: &Plane,
        auth: (usize, Option<Instant>),
        device: u8,
        at: std::ops::Range<usize>,
        now: Instant,
    ) -> Result<()> {
        if !self.gro.is_empty() && self.gro_auth.0 != auth.0 {
            self.drop_gro();
        }
        self.push_gro_packet(arena, shared, auth, device, at, now)?;
        if let Some(deadline) = auth.1 {
            self.gro_auth.1 = Some(self.gro_auth.1.map_or(deadline, |d| d.min(deadline)));
        }
        Ok(())
    }
    // After the first packet, every aggregate already has this batch's authorization.
    #[inline]
    fn push_gro_packet(
        &mut self,
        arena: &[u8],
        shared: &Plane,
        auth: (usize, Option<Instant>),
        device: u8,
        at: std::ops::Range<usize>,
        now: Instant,
    ) -> Result<()> {
        if self.gro.is_empty() {
            self.gro_auth = auth;
        }
        loop {
            let pushed = self.gro.push(arena, device, at.clone());
            if pushed == Push::Oversize {
                self.stats.tun_dropped += 1;
            }
            let Push::Flush(lane) = pushed else {
                return Ok(());
            };
            self.flush_lane(arena, shared, lane, now)?;
            if self.gro.is_empty() {
                self.gro_auth = auth;
            }
        }
    }
    fn flush_tun(&mut self, arena: &[u8], shared: &Plane, now: Instant) -> Result<()> {
        self.flush_except(arena, shared, 0, now)
    }
    // On an error, drops the lanes not yet written: none may keep this batch's payloads.
    fn flush_except(&mut self, arena: &[u8], shared: &Plane, keep: u8, now: Instant) -> Result<()> {
        for lane in (0..self.gro.len()).filter(|lane| keep & 1 << lane == 0) {
            if let Err(error) = self.flush_lane(arena, shared, lane, now) {
                self.stats.tun_dropped += self.gro.count();
                self.gro.clear();
                return Err(error);
            }
        }
        Ok(())
    }
    fn flush_lane(
        &mut self,
        arena: &[u8],
        shared: &Plane,
        lane: usize,
        now: Instant,
    ) -> Result<()> {
        let (device, gro) = self.gro.lane(lane);
        if gro.is_empty() {
            return Ok(());
        }
        if device != 0 {
            self.sync_exits(shared);
        }
        let (device, gro) = self.gro.lane(lane);
        let device = usize::from(device);
        let file = if device == 0 {
            Some(&mut self.tun)
        } else {
            self.exit_tuns
                .get_mut(device - 1)
                .filter(|exit| exit.live)
                .map(|exit| &mut *exit.file)
        };
        let Some(file) = file else {
            self.stats.tun_dropped += u64::from(gro.count());
            gro.clear();
            return Ok(());
        };
        write_gro(
            arena,
            gro,
            file,
            device == 0,
            shared,
            self.gro_auth,
            now,
            &mut self.stats,
        )
    }
    fn drain(&mut self, shared: &Plane, outgoing: bool) -> Result<bool> {
        let mut progress = false;
        self.pipeline.reclaim();
        while let Some(mut batch) = self.pipeline.completed() {
            let write = match self.complete(shared, &mut batch, outgoing) {
                Ok(write) => write,
                Err(error) => {
                    discard_opened(shared, &mut batch);
                    self.sender.abandon(&mut self.stats);
                    self.drop_gro();
                    self.pipeline.recycle(batch);
                    return Err(error);
                }
            };
            if let Some(stage) = &mut self.stage {
                // A wake costs more than a few sends: an idle stage is passed by small batches,
                // and on fast hosts by any batch without another behind it.
                let idle = stage.next == self.pipeline.reclaimed()
                    && (self.sender.len() <= SMALL_SEND || self.lazy && self.pipeline.depth() == 0);
                if !idle && !self.sender.is_empty() && self.sender.take_borrowed(&mut batch.out) {
                    batch.deadline = self.stage_deadline;
                    batch.generation = self.stage_generation;
                    stage.stage.put(stage.next, batch, &stage.thread);
                    stage.next = stage.next.wrapping_add(1);
                    progress = true;
                    continue;
                }
                self.flush_udp(
                    batch.arena.bytes(),
                    shared,
                    self.stage_generation,
                    self.stage_deadline,
                );
            }
            debug_assert!(!self.sender.has_borrowed());
            match &mut self.writer {
                Some(writer) if write => writer.put(batch)?,
                _ => self.pipeline.recycle(batch),
            }
            progress = true;
        }
        Ok(progress)
    }
    // True leaves the batch to the TUN writer.
    #[allow(clippy::too_many_lines)] // Completion order and policy checks share slot ownership.
    fn complete(&mut self, shared: &Plane, batch: &mut Batch, outgoing: bool) -> Result<bool> {
        if shared.lanes.len() > 1 {
            batch.fetch();
        }
        let mut state = lock_hot(shared);
        let mut generation = shared.generation();
        self.stats.crypto_ns += batch.crypto_ns;
        self.stats.crypto_batches += 1;
        if !outgoing {
            self.sojourn
                .observe(batch.crypto_ns, batch.count, self.batch);
        }
        let now = Instant::now();
        let age = u64::try_from(now.saturating_duration_since(batch.queued).as_nanos())
            .unwrap_or(u64::MAX);
        self.stats.queue_total_ns += age;
        let mut deadline = state.deadline();
        let observed = batch
            .observed
            .filter(|at| now.saturating_duration_since(*at) <= Duration::from_secs(10));
        let clock = Clock::now();
        let mut confirmed = Vec::new();
        // A packet used a session old enough to rekey: its timers run now.
        let mut timers_due = false;
        let mut recorded: Option<usize> = None;
        // RX, one hold: the last packet the ACL passed, and its peer.
        let mut admitted = None;
        for (i, &epoch) in batch.path_epochs[..batch.count].iter().enumerate() {
            let (previous, rest) = batch.slots.split_at_mut(i);
            let work = &mut rest[0];
            if outgoing
                && self.sender.room() < MAX_ENDPOINTS
                && self.sender.room()
                    < work
                        .peer
                        .as_ref()
                        .and_then(|key| state.running_mut(now)?.peers.get_at(work.peer_slot, key))
                        .map_or(1, |p| {
                            if p.roaming.is_some() {
                                1
                            } else {
                                p.endpoints.len()
                            }
                        })
                        .max(1)
            {
                drop(state);
                self.flush_udp(batch.arena.bytes(), shared, generation, deadline);
                state = lock_hot(shared);
                generation = shared.generation();
                deadline = state.deadline();
                recorded = None;
            }
            if work.session.is_none() && work.error.is_none() {
                work.result = None;
                continue;
            }
            let counted = match work.error {
                Some(WireGuardError::InvalidCounter | WireGuardError::DuplicateCounter) => {
                    self.stats.replay_drop += 1;
                    true
                }
                Some(WireGuardError::InvalidAeadTag) => {
                    self.stats.auth_drop += 1;
                    true
                }
                Some(WireGuardError::ConnectionExpired) => {
                    self.stats.session_expired += 1;
                    true
                }
                _ => false,
            };
            let Some(e) = state.running_mut(now) else {
                // Control expired but the tunnel stays: use up the counter, so a resumed plane
                // can't accept the same ciphertext. Nothing is delivered.
                if let (Some(ticket), Some(session), Some(key)) = (
                    work.take_opened(),
                    work.session.and_then(|s| batch.sessions.get(s)),
                    work.peer.as_ref(),
                ) && let Some(retained) = state.retained_mut()
                    && let Some(peer) = retained.peers.get_at(work.peer_slot, key)
                {
                    peer.tunnel.discard_received(session, ticket);
                }
                self.stats.deadline_drop += 1;
                work.result = None;
                continue;
            };
            if outgoing {
                let (Some(key), Some(n), Some(sealed), Some(packet)) = (
                    work.peer.as_ref(),
                    work.result,
                    work.sealed.as_ref(),
                    work.classification(previous),
                ) else {
                    if !counted {
                        self.stats.crypto_drop += 1;
                    }
                    work.result = None;
                    continue;
                };
                // Checks and records a run of one flow once per hold.
                let same = recorded.is_some_and(|i| {
                    let last = &previous[i];
                    last.device == work.device
                        && last.peer.as_ref() == Some(key)
                        && last
                            .classification(previous)
                            .is_some_and(|p| std::ptr::eq(p, packet) || p == packet)
                });
                let wanted = if same {
                    None
                } else {
                    e.destination(work.device, &packet.dst)
                };
                let Some(peer) = e.peers.get_at(work.peer_slot, key) else {
                    self.stats.reject(Reject::Stale, 1);
                    work.result = None;
                    continue;
                };
                if !same
                    && let Some(why) = egress_recheck(
                        &e.addresses,
                        &e.ownership,
                        wanted.as_ref(),
                        key,
                        &packet.src,
                    )
                {
                    self.stats.reject(why, 1);
                    debug_drop("out", why, packet);
                    work.result = None;
                    continue;
                }
                if !peer.tunnel.transport_sent_at(clock, sealed, work.len) {
                    self.stats.session_expired += 1;
                    work.result = None;
                    continue;
                }
                timers_due |= peer.tunnel.take_timer_wake();
                self.stats.encrypted += 1;
                if !derp_queued(
                    self.derp_out.as_ref(),
                    key,
                    peer.roaming,
                    || e.discovery.derp_home(key),
                    &batch.arena.slot(i)[..n],
                    &mut self.stats,
                ) {
                    if let Some(addr) = peer.roaming {
                        self.sender.queue_ref(
                            batch.arena.bytes(),
                            i * SLOT..i * SLOT + n,
                            addr,
                            &mut self.stats,
                        );
                    } else {
                        for addr in &peer.endpoints {
                            if e.discovery.unroutable(*addr) {
                                continue;
                            }
                            self.sender.queue_ref(
                                batch.arena.bytes(),
                                i * SLOT..i * SLOT + n,
                                *addr,
                                &mut self.stats,
                            );
                        }
                    }
                } else if let Some(addr) = peer.lapsed {
                    self.sender.queue_ref(
                        batch.arena.bytes(),
                        i * SLOT..i * SLOT + n,
                        addr,
                        &mut self.stats,
                    );
                }
                if !same {
                    record_flow(e, work.device, packet, now);
                    recorded = Some(i);
                }
                continue;
            }
            let (Some(ticket), Some(session), Some(key)) = (
                work.take_opened(),
                work.session.and_then(|s| batch.sessions.get(s)),
                work.peer.as_ref(),
            ) else {
                if !counted {
                    self.stats.crypto_drop += 1;
                }
                work.result = None;
                continue;
            };
            let normalized = if let Some(from @ SocketAddr::V6(_)) = &work.address
                && ermine_derp::region_of(*from).is_some()
            {
                let home = e.discovery.derp_home(key);
                (home != 0).then(|| ermine_derp::synthetic(home))
            } else {
                None
            };
            let address = normalized.as_ref().or(work.address.as_ref());
            let Some(peer) = e.peers.get_at(work.peer_slot, key) else {
                self.stats.reject(Reject::Stale, 1);
                work.result = None;
                continue;
            };
            let current = |p: &super::Peer| {
                p.tunnel
                    .transport_sender_ref_at(clock)
                    .is_some_and(|s| Arc::ptr_eq(s, session))
            };
            let was_current = current(peer);
            let result = peer.tunnel.transport_received_unowned_at(
                clock,
                session,
                ticket,
                &mut batch.arena.slot_mut(i)[16..work.len],
            );
            if !was_current && current(peer) {
                confirmed.push(*key);
            }
            timers_due |= peer.tunnel.take_timer_wake();
            match result {
                TunnResult::WriteToTunnel(bytes) => {
                    self.stats.decrypted += 1;
                    if let Some(at) = observed {
                        peer.received_fresh(address, epoch, at);
                    }
                    if let Some(alias) = &peer.alias {
                        alias.inbound(bytes);
                    }
                    let jailed = peer.jailed;
                    let parsed = Packet::parse(bytes);
                    // As tstun does, answer TSMP before the filter.
                    if let Some(packet) = parsed.filter(|p| p.proto == tsmp::PROTO) {
                        if let Some(pong) = tsmp::receive(
                            bytes,
                            packet.src,
                            packet.dst,
                            *key,
                            (&e.ownership, &e.addresses),
                            peer,
                            &mut e.tsmp,
                            &mut self.output,
                        ) {
                            let to = peer.roaming.or(work.address);
                            if let Some(to) = to {
                                let ring = self.derp_out.as_ref();
                                route(&mut self.sender, ring, &mut self.stats, key, pong, to);
                            }
                        }
                        work.result = None;
                        continue;
                    }
                    let slot = if e.exits.is_empty() {
                        None
                    } else {
                        e.exit_index(key)
                    };
                    let exit = match (&parsed, slot) {
                        (Some(packet), Some(index)) if Packet::is_fragment(bytes) => {
                            e.exit_fragment_at(index, key, packet, bytes, now)
                        }
                        (Some(packet), Some(index)) => {
                            e.exit_reply_at(index, key, packet, now).or_else(|| {
                                packet
                                    .may_be_error()
                                    .then(|| e.exit_error_at(index, key, packet, bytes, now))
                                    .flatten()
                            })
                        }
                        _ => None,
                    };
                    work.device = exit.unwrap_or(0);
                    let verdict = match (&parsed, exit) {
                        (_, Some(device)) => {
                            e.exit_inbound(device, bytes);
                            Ok(())
                        }
                        (None, None) => Err(Reject::Destination),
                        (Some(packet), None) if admitted == Some((*packet, *key)) => Ok(()),
                        (Some(packet), None) => ingress_check(
                            &e.ownership,
                            &e.addresses,
                            &mut e.flows,
                            &e.filter,
                            (
                                key,
                                slot.is_some_and(|i| !e.exits[i].main_open(packet, now)),
                                jailed,
                            ),
                            packet,
                            now,
                        )
                        .inspect(|()| admitted = Some((*packet, *key)))
                        .or_else(|why| {
                            if packet.may_be_error()
                                && error_allowed(
                                    &e.ownership,
                                    &e.addresses,
                                    &mut e.flows,
                                    key,
                                    packet,
                                    bytes,
                                    now,
                                )
                            {
                                Ok(())
                            } else {
                                Err(why)
                            }
                        }),
                    };
                    let why = match verdict {
                        Ok(()) => {
                            if let Some(packet) = &parsed
                                && e.answered6(work.device, key, packet, bytes)
                            {
                                // The device was refused long ago: reset the connection at the
                                // server too.
                                self.reset_trial(e, key, bytes, work.address, clock);
                                work.result = None;
                                continue;
                            }
                            work.result = Some(bytes.len());
                            continue;
                        }
                        Err(why) => why,
                    };
                    if let Some(packet) = &parsed {
                        debug_drop("in", why, packet);
                    }
                    self.stats.reject(why, 1);
                }
                TunnResult::Done => {
                    if let Some(at) = observed {
                        peer.received_fresh(address, epoch, at);
                    }
                }
                TunnResult::Err(
                    WireGuardError::InvalidCounter | WireGuardError::DuplicateCounter,
                ) => self.stats.replay_drop += 1,
                TunnResult::Err(WireGuardError::ConnectionExpired) => {
                    self.stats.session_expired += 1;
                }
                _ => self.stats.crypto_drop += 1,
            }

            work.result = None;
        }
        for key in confirmed {
            if let Some(e) = state.running_mut(now) {
                self.flush_staged(e, &key, clock);
                self.advertise_disco(e, &key, clock);
            }
        }
        drop(state);
        if timers_due {
            self.timers_now(shared, outgoing || self.lent.is_some());
        }
        if self.stage.is_some() {
            let current = shared.generation();
            if current != generation {
                self.revalidate(shared);
            }
            self.handshakes.clear();
            self.stage_deadline = deadline;
            self.stage_generation = current;
        } else {
            self.flush_udp(batch.arena.bytes(), shared, generation, deadline);
        }
        if outgoing {
            return Ok(false);
        }
        let more = self.pipeline.depth() > 0;
        if let Some(writer) = &self.writer
            && (more || writer.next != self.pipeline.reclaimed())
        {
            batch.generation = generation;
            batch.deadline = deadline;
            let mut slots = batch.slots[..batch.count].iter();
            return Ok(slots.any(|work| work.result.is_some()));
        }
        // Waking an idle writer costs more than it saves: this thread writes a lone batch itself.
        self.write_batch(shared, batch, (generation, deadline), more, now)?;
        Ok(false)
    }
    #[inline]
    fn write_batch(
        &mut self,
        shared: &Plane,
        batch: &Batch,
        auth: (usize, Option<Instant>),
        more: bool,
        now: Instant,
    ) -> Result<()> {
        let mut packets = batch.slots[..batch.count]
            .iter()
            .enumerate()
            .filter_map(|(i, work)| {
                let at = i * SLOT + 16;
                work.result.map(|n| (work.device, at..at + n))
            });
        let arena = batch.arena.bytes();
        if let Some((device, at)) = packets.next() {
            self.push_gro(arena, shared, auth, device, at, now)?;
            for (device, at) in packets {
                self.push_gro_packet(arena, shared, auth, device, at, now)?;
            }
        }
        // Open aggregates of flows active here wait for the next batch to extend or flush.
        let held = self.gro.hold();
        if held != 0 && more {
            self.flush_except(arena, shared, held, now)?;
            for lane in (0..self.gro.len()).filter(|lane| held & 1 << lane != 0) {
                self.gro.lane(lane).1.detach(arena);
            }
            return Ok(());
        }
        self.flush_tun(arena, shared, now)
    }
    // Pipeline full: moves TUN packets into the queue, where CoDel sees their wait. Reading goes on
    // when full, dropping from the longest flow: the TUN ring would tail-drop all flows alike.
    fn read_ahead(&mut self) -> Result<bool> {
        let Some(mut fq) = self.fq.take() else {
            return Ok(false);
        };
        let result = self.fill_queue(&mut fq);
        publish_queue(&mut self.stats, &fq);
        self.fq = Some(fq);
        result
    }
    fn fill_queue(&mut self, fq: &mut ermine_io::fq::FqCodel) -> Result<bool> {
        let now = ermine_io::sojourn::mono_ns();
        let mut moved = false;
        let mut reads = 0;
        self.start_reads();
        while reads < self.batch {
            reads += 1;
            let pending = self.pending.take();
            let (n, device) = if let Some((n, _, device)) = pending {
                (n, device)
            } else {
                match self.read_tun()? {
                    Some(read) => read,
                    None => break,
                }
            };
            if pending.is_none() {
                self.stats.tun_read += 1;
                if device != 0 && !self.exit_outbound(device, n) {
                    continue;
                }
            }
            let Some(header) = Header::decode(&self.tun_buffer[TUN_PAD..TUN_PAD + n]) else {
                self.stats.malformed += 1;
                debug_malformed("tun vnet header", &self.tun_buffer[TUN_PAD..TUN_PAD + n]);
                continue;
            };
            let Some(mut segments) = Segments::new(
                header,
                &self.tun_buffer[TUN_PAD + VNET_LEN..TUN_PAD + n],
                self.mtu,
            ) else {
                self.stats.malformed += 1;
                continue;
            };
            if let Some((_, position, _)) = pending {
                let _ = segments.resume(position);
            }
            while !segments.finished() {
                if fq
                    .enqueue_with(device, now, |slot| segments.next(slot))
                    .is_none()
                {
                    break;
                }
                self.stats.tun_segments += 1;
                moved = true;
            }
            if !segments.finished() {
                self.stats.malformed += 1;
            }
        }
        Ok(moved)
    }
    #[allow(clippy::too_many_lines)] // Retain a borrowed segmentation cursor across the batch.
    fn outbound(&mut self, shared: &Plane) -> Result<bool> {
        let Some(mut batch) = self.pipeline.take() else {
            self.stats.pipeline_full += 1;
            return self.read_ahead();
        };
        // Only a busy send thread has a queue. Otherwise its last figure is stale.
        let send_delay = match &self.stage {
            Some(stage) if stage.next != self.pipeline.reclaimed() => self.pipeline.residence_ns(),
            _ => 0,
        };
        let send_now = if send_delay > 0 || self.fq.is_some() {
            ermine_io::sojourn::mono_ns()
        } else {
            0
        };
        let mut packets = 0;
        let mut reads = 0;
        self.start_reads();
        if let Some(fq) = self.fq.as_mut() {
            let now = send_now;
            while batch.count < self.batch {
                let work = &mut batch.slots[batch.count];
                let Some((len, device)) =
                    fq.dequeue(now, &mut batch.arena.slot_mut(batch.count)[16..])
                else {
                    break;
                };
                work.len = len;
                work.device = device;
                batch.count += 1;
                packets += 1;
            }
            publish_queue(&mut self.stats, fq);
        }
        while packets < self.batch
            && reads < self.batch
            && self
                .fq
                .as_ref()
                .is_none_or(ermine_io::fq::FqCodel::is_empty)
        {
            reads += 1;
            let pending = self.pending.take();
            let (n, device) = if let Some((n, _, device)) = pending {
                (n, device)
            } else {
                match self.read_tun()? {
                    Some(read) => read,
                    None => break,
                }
            };
            if pending.is_none() {
                self.stats.tun_read += 1;
                if device != 0 && !self.exit_outbound(device, n) {
                    continue;
                }
            }
            let Some(header) = Header::decode(&self.tun_buffer[TUN_PAD..TUN_PAD + n]) else {
                self.stats.malformed += 1;
                debug_malformed("tun vnet header", &self.tun_buffer[TUN_PAD..TUN_PAD + n]);
                continue;
            };
            let Some(mut segments) = Segments::new(
                header,
                &self.tun_buffer[TUN_PAD + VNET_LEN..TUN_PAD + n],
                self.mtu,
            ) else {
                self.stats.malformed += 1;
                continue;
            };
            if let Some((_, position, _)) = pending {
                let _ = segments.resume(position);
            }
            let before = (batch.count, packets);
            while packets < self.batch {
                let (done, rest) = batch.slots.split_at_mut(batch.count);
                let work = &mut rest[0];
                let Some(len) = segments.next(&mut batch.arena.slot_mut(batch.count)[16..]) else {
                    break;
                };
                self.stats.tun_segments += 1;
                if len <= MAX_THINNED_ACK
                    && let Some(last) = done.last_mut()
                    && last.len == len
                    && last.device == device
                    && ermine_io::tun::offload::ack_supersedes(
                        &batch.arena.slot(batch.count - 1)[16..16 + len],
                        &batch.arena.slot(batch.count)[16..16 + len],
                    )
                {
                    let (to, from) = batch.arena.slots_mut().split_at_mut(batch.count);
                    to[batch.count - 1][16..16 + len].copy_from_slice(&from[0][16..16 + len]);
                    continue;
                }
                // ACKs and pings stay: they carry no queue and signal nothing.
                if len > MAX_UNSHED && self.send_codel.late(send_delay, send_now, 0) {
                    if !self.send_codel.flooded(send_delay, 0)
                        && ermine_io::sojourn::mark_ce(
                            &mut batch.arena.slot_mut(batch.count)[16..16 + len],
                        )
                    {
                        self.stats.tun_codel_marked += 1;
                    } else {
                        self.stats.tun_codel_shed += 1;
                        continue;
                    }
                }
                packets += 1;
                work.len = len;
                work.device = device;
                work.packet_head = (segments.shares_classification() && batch.count > before.0)
                    .then(|| u8::try_from(before.0).ok())
                    .flatten();
                batch.count += 1;
                if batch.count == self.batch || packets >= self.batch {
                    break;
                }
            }
            if !segments.finished() {
                // No segment fits an empty slot: a retry would never progress.
                if (batch.count, packets) == before && before.1 < self.batch {
                    self.stats.malformed += 1;
                    self.pending = None;
                    continue;
                }
                self.pending = Some((n, segments.position(), device));
                break;
            }
            if batch.count >= self.batch {
                break;
            }
        }
        if batch.count == 0 && self.sender.is_empty() {
            histogram(&mut self.stats.tun_batches, packets);
            self.pipeline.recycle(batch);
            return Ok(false);
        }
        let mut state = lock_hot(shared);
        let mut generation = shared.generation();
        let now = Instant::now();
        let clock = Clock::now();
        let mut accepted = 0;
        let mut handshake = false;
        let mut staged = false;
        let mut held_packets = 0;
        let mut refusals = Vec::new();
        // This hold's last routed packet: segments of one read share their route.
        let mut routed = None;
        for i in 0..batch.count {
            let (previous, rest) = batch.slots.split_at_mut(i);
            let work = &mut rest[0];
            // Handshake DH is slow: release the lock after each initiation.
            if self.sender.room() <= MAX_ENDPOINTS || handshake {
                handshake = false;
                let deadline = state.deadline();
                drop(state);
                self.end_hold(&mut held_packets);
                self.flush_udp(&[], shared, generation, deadline);
                state = lock_hot(shared);
                generation = shared.generation();
                routed = None;
            }
            let mut len = work.len;
            work.len = 0;
            let Some(e) = state.running_mut(now) else {
                self.stats.deadline_drop += 1;
                continue;
            };
            if work.device == 0
                && let Some(reset) = e.reset_open(&mut batch.arena.slot_mut(i)[16..16 + len])
            {
                len = reset;
            }
            work.classify(previous, &batch.arena.slot(i)[16..16 + len]);
            let Some(packet) = work.classification(previous) else {
                self.stats.malformed += 1;
                debug_malformed("tun packet", &batch.arena.slot(i)[16..16 + len]);
                continue;
            };
            let first = work.packet_head.map_or(i, usize::from);
            let (key, slot) = match routed {
                Some((of, key, slot)) if of == first => (key, slot),
                _ => {
                    if link_scoped(packet.src, packet.dst) {
                        self.stats.multicast += 1;
                        continue;
                    }
                    // TSMP speaks for this node: a LAN host behind our SNAT could give peers its
                    // own disco key as ours.
                    let key = if packet.proto == tsmp::PROTO
                        || !e.egress_source(&packet.src)
                        || !e.exit_source_in_band(work.device, packet)
                    {
                        Err(Reject::Source)
                    } else {
                        (e.destination(work.device, &packet.dst)).ok_or(Reject::Destination)
                    };
                    let gate = match &key {
                        Ok(key) => e.gate6(work.device, key, packet, now, clock),
                        Err(_) if e.strays6(work.device, packet) => Gate::Refuse,
                        Err(_) => Gate::Pass,
                    };
                    if gate != Gate::Pass {
                        let bytes = &batch.arena.slot(i)[16..16 + len];
                        let answer = self.refused.answer(packet, bytes, now);
                        refusals.extend(answer.map(|frame| (work.device, frame)));
                    }
                    let key = match key {
                        // Not the exit's fault: another source would get through.
                        Err(Reject::Source)
                            if e.destination(work.device, &packet.dst).is_some() =>
                        {
                            key
                        }
                        _ if gate == Gate::Refuse => Err(Reject::NoIpv6),
                        _ => key,
                    };
                    let key = match key {
                        Ok(key) => key,
                        Err(why) => {
                            // IPv6 here, as in `refused_source`.
                            if why == Reject::Source && work.device != 0 {
                                let bytes = &batch.arena.slot(i)[16..16 + len];
                                ermine_io::tun::exit_nat::note_refused(bytes);
                            }
                            self.stats.reject(why, 1);
                            debug_drop("out", why, packet);
                            continue;
                        }
                    };
                    let found = if work.device == 0 {
                        e.peers.slot(&key)
                    } else {
                        e.exit_peer_slot(work.device, &key)
                    };
                    let Some(slot) = found else {
                        self.stats.reject(Reject::Stale, 1);
                        continue;
                    };
                    routed = Some((first, key, slot));
                    (key, slot)
                }
            };
            let Some(peer) = e.peers.at(slot) else {
                self.stats.reject(Reject::Stale, 1);
                continue;
            };
            if let Some(session) = peer.tunnel.transport_sender_ref_at(clock) {
                let Ok(ticket) = session.reserve_unowned_at(clock, self.mtu) else {
                    self.stats.crypto_drop += 1;
                    continue;
                };
                peer.alias_out(&mut batch.arena.slot_mut(i)[16..16 + len]);
                work.len = len;
                work.peer = Some(key);
                work.peer_slot = slot;
                work.session = Some(Batch::intern(&mut batch.sessions, session));
                work.job = Some(Job::Seal(ticket));
                accepted += 1;
            } else {
                let displaced =
                    e.staged
                        .push(key, work.device, &batch.arena.slot(i)[16..16 + len], now);
                self.stats.no_session_drop += displaced as u64;
                // As magicsock: with no path yet, pings start with the handshake.
                e.discovery.wake(&key, now);
                held_packets += 1;
                let queued = match &self.hs {
                    Some(hs) => match peer.tunnel.begin_initiation(clock, false) {
                        Some(job) => {
                            staged = true;
                            hs.push(HsJob::Initiate { key, job }).ok()
                        }
                        None => Some(()),
                    },
                    None => None,
                };
                let force = self.hs.is_some();
                if queued.is_none()
                    && let TunnResult::WriteToNetwork(bytes) = peer
                        .tunnel
                        .format_handshake_initiation(clock, &mut self.output, force)
                {
                    let derp = (self.derp_out.as_ref(), e.discovery.derp_home(&key));
                    let start = self.sender.len();
                    queue_all(
                        &mut self.sender,
                        derp,
                        &e.discovery,
                        &key,
                        bytes,
                        peer,
                        &mut self.stats,
                    );
                    self.held(start, key, peer.index);
                    handshake = true;
                    staged = true;
                }
            }
        }
        histogram(&mut self.stats.tun_batches, packets);
        let deadline = state.deadline();
        drop(state);
        for (device, frame) in refusals {
            self.answer(device, &frame);
        }
        self.end_hold(&mut held_packets);
        self.flush_udp(&[], shared, generation, deadline);
        if staged {
            self.timers_now(shared, true);
        }
        if accepted == 0 {
            self.pipeline.recycle(batch);
        } else {
            self.pipeline.submit(batch);
        }
        Ok(packets != 0)
    }
    // Back to the device it came from. A full or lost device drops it.
    #[cold]
    fn answer(&self, device: u8, frame: &[u8]) {
        let mut file: &File = match usize::from(device).checked_sub(1) {
            None => &self.tun,
            Some(i) => match self.exit_tuns.get(i) {
                Some(exit) => &exit.file,
                None => return,
            },
        };
        let _ = file.write(frame);
    }
    fn timers_now(&mut self, shared: &Plane, tx: bool) {
        if tx {
            shared.rx_wake().wake();
        } else {
            sooner(&mut self.control_due, Some(Instant::now()));
        }
    }
    fn end_hold(&mut self, packets: &mut u64) {
        self.stats.lock_hold_packets_max = self.stats.lock_hold_packets_max.max(*packets);
        *packets = 0;
    }
    #[allow(clippy::too_many_lines)] // UDP and DERP share control decoding.
    fn control_packet(&mut self, state: &mut DataPlane, bytes: &mut [u8], from: SocketAddr) {
        if ermine_disco::netcheck::Netcheck::is_stun(bytes) {
            if let Some(driver) = self.netcheck.as_mut() {
                let now = Instant::now();
                driver.receive(bytes, from, arrival(now, self.stamp));
                sooner(&mut self.control_due, Some(driver.next_due(now)));
            }
            return;
        }
        let Some(e) = state.running_mut(Instant::now()) else {
            self.stats.deadline_drop += 1;
            return;
        };
        let ring = self.derp_out.as_ref();
        if bytes.starts_with(ermine_disco::discovery::MAGIC) {
            let (udp, counters) = (&mut self.sender, &mut self.stats);
            let mut out = |k: &ermine_crypto::keys::NodePublicKey, b: &[u8], to| {
                route(udp, ring, counters, k, b, to);
            };
            match e.discovery.receive_from(
                bytes,
                from,
                self.derp_src.as_ref(),
                Instant::now(),
                &mut out,
            ) {
                Ok(Some((key, path))) => {
                    if let Some(peer) = e.peers.get_mut(&key) {
                        peer.set_path(path);
                        peer.lapsed = e.discovery.lapsed(&key);
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    self.stats.malformed += 1;
                    tracing::warn!("discovery: dropped a message: {error}");
                }
            }
            sooner(&mut self.control_due, e.discovery.next_due(Instant::now()));
            return;
        }
        if let Some(hs) = &self.hs {
            e.limiter.backlog(Clock::now(), hs.initiations(), LOAD);
        }
        let known = || match &self.derp_src {
            Some(src) => e.peers.contains_key(src),
            None => e.peers.values().any(|peer| peer.is_at(from.ip())),
        };
        let parsed = match e.limiter.verify_from(
            Clock::now(),
            Some(self.derp_src.as_ref().map_or_else(
                || ermine_wg::Origin::Addr(from.ip()),
                |src| {
                    ermine_wg::Origin::Node(
                        *ermine_crypto::keys::ExportableKey::export(src).as_bytes(),
                    )
                },
            )),
            known,
            bytes,
            &mut self.output,
        ) {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                if let Some(src) = self.derp_src {
                    route(&mut self.sender, ring, &mut self.stats, &src, cookie, from);
                } else {
                    self.sender.queue(cookie, from, &mut self.stats);
                }
                return;
            }
            Err(_) => {
                self.stats.malformed += 1;
                tracing::debug!(
                    target: "ermine_engine::drops",
                    %from,
                    len = bytes.len(),
                    head = ?&bytes[..bytes.len().min(16)],
                    "drop malformed datagram"
                );
                return;
            }
        };
        if let Some(hs) = self.hs {
            // The slots past LOAD are for peers.
            let full = hs.initiations() >= LOAD && !known();
            // As in wireguard-go, a full queue drops, and counts as load. Room is kept for
            // responses, so a flood of initiations can't block ours.
            let job = match &parsed {
                WirePacket::HandshakeInit(_) => {
                    let message = Message::copy(bytes);
                    Some(HsJob::Initiation { message, from })
                }
                WirePacket::HandshakeResponse(_) if hs.queued() >= handshakes::QUEUE => None,
                WirePacket::HandshakeResponse(response) => {
                    let Some((key, _)) = e.peer_for_datagram(bytes, &parsed) else {
                        self.stats.crypto_drop += 1;
                        return;
                    };
                    let Some(job) = e
                        .peers
                        .get_mut(&key)
                        .and_then(|peer| peer.tunnel.begin_response(response).ok())
                    else {
                        return;
                    };
                    let job = Box::new(job);
                    Some(HsJob::Response { key, job, from })
                }
                _ => None,
            };
            if let Some(job) = job {
                let received = matches!(job, HsJob::Initiation { .. });
                if (received && full) || hs.push(job).is_err() {
                    self.stats.handshake_queue_drop += 1;
                    if received {
                        e.limiter.backlog(Clock::now(), LOAD, LOAD);
                    }
                }
                return;
            }
        }
        let Some((key, half)) = e.peer_for_datagram(bytes, &parsed) else {
            self.stats.crypto_drop += 1;
            return;
        };
        self.handshake_step(e, key, from, Step::Packet(parsed, half));
    }
    // One message or result through the peer's tunnel, then its effects: path, staged, timer.
    fn handshake_step(
        &mut self,
        e: &mut super::Engine,
        key: ermine_crypto::keys::NodePublicKey,
        from: SocketAddr,
        step: Step<'_>,
    ) {
        let ring = self.derp_out.as_ref();
        let (handshake, initiated) = match &step {
            Step::Packet(WirePacket::HandshakeInit(_), _) | Step::Reply(_) => (true, false),
            Step::Packet(WirePacket::HandshakeResponse(_), _) | Step::Session(_) => (true, true),
            Step::Packet(..) => (false, false),
        };
        let home = e.discovery.derp_home(&key);
        let Some(peer) = e.peers.get_mut(&key) else {
            return;
        };
        let answer = match step {
            Step::Packet(WirePacket::HandshakeInit(init), Some(half)) => peer
                .tunnel
                .handle_handshake_init_with(Clock::now(), &init, &half, &mut self.output),
            Step::Packet(parsed, _) => {
                peer.tunnel
                    .handle_verified_packet(Clock::now(), parsed, &mut self.output)
            }
            Step::Reply(reply) => peer
                .tunnel
                .finish_reply(Clock::now(), &reply, &mut self.output),
            Step::Session(keys) => {
                peer.tunnel
                    .finish_response(Clock::now(), &keys, &mut self.output)
            }
        };
        if handshake
            && !initiated
            && let TunnResult::Err(error) = answer
        {
            match error {
                WireGuardError::DuplicateInitiation => self.stats.duplicate_drop += 1,
                WireGuardError::ClassicalRefused => self.stats.classical_refused += 1,
                _ => self.stats.crypto_drop += 1,
            }
            peer.pq.note(error);
        }
        if let TunnResult::WriteToNetwork(bytes) = answer {
            if handshake && bytes.len() != 64 {
                peer.pq.established();
                peer.path_epoch = peer.path_epoch.saturating_add(1);
                peer.set_path(e.discovery.handshake(&key, from, Instant::now()));
                if !peer.pinned {
                    peer.invalidate_path();
                    let derp = peer.probed || ermine_derp::region_of(from).is_some();
                    peer.roaming = Some(if derp && home != 0 {
                        ermine_derp::synthetic(home)
                    } else {
                        from
                    });
                }
            }
            let start = self.sender.len();
            route(&mut self.sender, ring, &mut self.stats, &key, bytes, from);
            mirror(ring, home, &mut self.stats, &key, bytes, from);
            if handshake {
                self.held(start, key, peer.index);
            }
        }
        if handshake {
            self.flush_staged(e, &key, Clock::now());
            let clock = Clock::now();
            let next = e
                .peers
                .get_mut(&key)
                .and_then(|p| p.tunnel.next_timer(clock));
            sooner(&mut self.control_due, next.map(|d| Instant::now() + d));
        }
        if initiated {
            self.advertise_disco(e, &key, Clock::now());
        }
    }
    fn commit_handshakes(&mut self, shared: &Plane) -> bool {
        if !self.hs.as_ref().is_some_and(|hs| hs.take_ready()) {
            return false;
        }
        let Some(hs) = self.hs else {
            return false;
        };
        loop {
            let mut state = lock(shared);
            let generation = shared.generation();
            let mut empty = false;
            for _ in 0..COMMITS {
                if self.sender.room() < TICK_ROOM.min(self.sender.capacity()) {
                    break;
                }
                let Some(done) = hs.pop_done() else {
                    empty = true;
                    break;
                };
                let Some(e) = state.running_mut(Instant::now()) else {
                    continue;
                };
                match done {
                    Done::Reply { key, reply, from } => {
                        self.handshake_step(e, key, from, Step::Reply(reply));
                    }
                    Done::Session { key, keys, from } => {
                        self.handshake_step(e, key, from, Step::Session(keys));
                    }
                    Done::Refused { key, error } => {
                        self.stats.classical_refused +=
                            u64::from(error == WireGuardError::ClassicalRefused);
                        if let Some(peer) = e.peers.get_mut(&key) {
                            peer.pq.note(error);
                        }
                    }
                    Done::Initiation { key, built } => self.initiation_built(e, key, &built),
                }
            }
            let deadline = state.deadline();
            drop(state);
            self.flush_udp(&[], shared, generation, deadline);
            if empty {
                return true;
            }
        }
    }
    fn initiation_built(
        &mut self,
        e: &mut super::Engine,
        key: ermine_crypto::keys::NodePublicKey,
        built: &ermine_wg::PreparedInitiation,
    ) {
        let home = e.discovery.derp_home(&key);
        let Some(peer) = e.peers.get_mut(&key) else {
            return;
        };
        let clock = Clock::now();
        if let TunnResult::WriteToNetwork(bytes) =
            peer.tunnel
                .finish_initiation(clock, built, &mut self.output)
        {
            let start = self.sender.len();
            let derp = (self.derp_out.as_ref(), home);
            queue_all(
                &mut self.sender,
                derp,
                &e.discovery,
                &key,
                bytes,
                peer,
                &mut self.stats,
            );
            self.held(start, key, peer.index);
        }
        let next = peer.tunnel.next_timer(clock);
        sooner(&mut self.control_due, next.map(|d| Instant::now() + d));
    }
    // Capver 144: a peer learns our disco key from the session itself, not only from control.
    fn advertise_disco(
        &mut self,
        e: &mut super::Engine,
        key: &ermine_crypto::keys::NodePublicKey,
        clock: Clock,
    ) {
        use ermine_crypto::keys::ExportableKey as _;
        let Some(&dst) = e.advertise.get(key) else {
            return;
        };
        let Some(src) = tsmp::source(&e.addresses, dst) else {
            return;
        };
        let mut plain = [0; tsmp::ADVERTISEMENT_MAX];
        let disco = e.disco_public.bytes();
        let Some(len) = tsmp::message(src, dst, tsmp::ADVERTISEMENT, disco, &mut plain) else {
            return;
        };
        let home = e.discovery.derp_home(key);
        let Some(peer) = e.peers.get_mut(key) else {
            return;
        };
        if peer.tunnel.transport_sender_ref_at(clock).is_none() {
            return;
        }
        peer.alias_out(&mut plain[..len]);
        let TunnResult::WriteToNetwork(bytes) =
            peer.tunnel
                .encapsulate(clock, &plain[..len], &mut self.output)
        else {
            return;
        };
        peer.control_tx = peer.control_tx.wrapping_add(len);
        self.stats.encrypted += 1;
        queue_data(
            &mut self.sender,
            (self.derp_out.as_ref(), home),
            &e.discovery,
            key,
            bytes,
            peer,
            &mut self.stats,
        );
    }
    #[cold]
    fn reset_trial(
        &mut self,
        e: &mut super::Engine,
        key: &ermine_crypto::keys::NodePublicKey,
        accepted: &[u8],
        from: Option<SocketAddr>,
        clock: Clock,
    ) {
        let (Some(mut frame), Some(peer)) = (refuse(accepted), e.peers.get_mut(key)) else {
            return;
        };
        let plain = &mut frame[VNET_LEN..];
        peer.alias_out(plain);
        if let TunnResult::WriteToNetwork(bytes) =
            peer.tunnel.encapsulate(clock, plain, &mut self.output)
            && let Some(to) = peer.roaming.or(from)
        {
            let ring = self.derp_out.as_ref();
            route(&mut self.sender, ring, &mut self.stats, key, bytes, to);
        }
    }
    // Under the control lock, so staged packets precede any sealed after the handshake.
    fn flush_staged(
        &mut self,
        e: &mut super::Engine,
        key: &ermine_crypto::keys::NodePublicKey,
        clock: Clock,
    ) {
        let now = Instant::now();
        let home = e.discovery.derp_home(key);
        while self.sender.room() > MAX_ENDPOINTS {
            let live = e
                .peers
                .get_mut(key)
                .is_some_and(|p| p.tunnel.transport_sender_ref_at(clock).is_some());
            if !live {
                return;
            }
            let Some(mut entry) = e.staged.take(key) else {
                return;
            };
            let Some(packet) = Packet::parse(&entry.bytes) else {
                continue;
            };
            let wanted = e.destination(entry.device, &packet.dst);
            if let Some(why) = egress_recheck(
                &e.addresses,
                &e.ownership,
                wanted.as_ref(),
                key,
                &packet.src,
            ) {
                self.stats.reject(why, 1);
                debug_drop("out", why, &packet);
                continue;
            }
            let Some(peer) = e.peers.get_mut(key) else {
                return;
            };
            peer.alias_out(&mut entry.bytes);
            let TunnResult::WriteToNetwork(bytes) =
                peer.tunnel
                    .encapsulate(clock, &entry.bytes, &mut self.output)
            else {
                self.stats.crypto_drop += 1;
                continue;
            };
            self.stats.encrypted += 1;
            queue_data(
                &mut self.sender,
                (self.derp_out.as_ref(), home),
                &e.discovery,
                key,
                bytes,
                peer,
                &mut self.stats,
            );
            record_flow(e, entry.device, &packet, now);
        }
    }
    #[allow(clippy::too_many_lines)] // Receive cursor, authorization and unlocked flush share state.
    fn inbound(&mut self, shared: &Plane) -> Result<bool> {
        let Some(mut batch) = self.pipeline.take() else {
            self.stats.pipeline_full += 1;
            return Ok(false);
        };
        let Some(receiver) = self.receiver.as_mut() else {
            self.pipeline.recycle(batch);
            return Ok(false);
        };
        if self.cursor.0 == self.received {
            self.cursor = (0, 0);
            self.received = 0;
            let sources = match (&self.lent, &self.routes) {
                (Some(lent), _) => &lent[..],
                (None, Some(manager)) => &manager.open[..],
                (None, None) => &[],
            };
            let count = 1 + sources.len();
            let start = (self.reading + 1) % count;
            let turn = (0..count)
                .map(|k| (start + k) % count)
                .find(|&i| self.readable & (1 << i) != 0);
            if let Some(i) = turn {
                self.reading = i;
                let route = i
                    .checked_sub(1)
                    .and_then(|n| sources.get(n))
                    .map(|s| &s.route);
                let (socket, overflow) = match route {
                    Some(route) => (&route.socket, &route.overflow),
                    None => (self.socket, &self.main_overflow),
                };
                receiver.set_overflow(overflow.load(Ordering::Relaxed));
                let outcome = if receiver.is_direct() {
                    let buffers = batch.arena.slots_mut().iter_mut().map(|slot| &mut slot[..]);
                    receiver.receive_into(socket, buffers, &mut self.stats)
                } else {
                    receiver.receive(socket, &mut self.stats)
                };
                overflow.store(receiver.overflow(), Ordering::Relaxed);
                self.received = match outcome {
                    Ok(n) => n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        0
                    }
                    Err(_) if i > 0 => 0,
                    // A local address went away; tailscale 1.104.6 retries it too.
                    Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => {
                        self.stats.udp_recv_error += 1;
                        0
                    }
                    Err(e) => return Err(io_error("UDP receive failed", e)),
                };
                // Level-triggered poll sets it again: a short read saves an empty one.
                if self.received < receiver.capacity() {
                    self.readable &= !(1 << i);
                } else {
                    // A socket that stays full keeps us from the poll: look at the others too.
                    self.full_reads = (self.full_reads + 1) % 16;
                    if self.full_reads == 0 {
                        self.readable |= LENT | u16::from(self.lent.is_none());
                    }
                }
                if i > 0 {
                    if let Some(route) = route {
                        route.used.fetch_add(
                            u32::try_from(self.received).unwrap_or(0),
                            Ordering::Relaxed,
                        );
                    }
                } else if self.received > 0
                    && let Some(manager) = &self.routes
                    && let Some((from, _)) = receiver.meta(0)
                {
                    let packets = u32::try_from(self.received).unwrap_or(0);
                    self.hot.note(from, packets, manager.shared());
                }
            }
            if self.received > 0 && self.sojourn.enabled() {
                self.recv_wall = ermine_io::sojourn::wall_ns();
            }
            // `sojourn` is for all sockets: one that still waits may hold the queue.
            if self.received < receiver.capacity()
                && self.readable.trailing_zeros() as usize >= count
            {
                self.sojourn.drained();
            }
        }
        if self.cursor.0 == self.received && self.sender.is_empty() {
            self.pipeline.recycle(batch);
            return Ok(false);
        }
        // GRO payloads go to the slots before the lock: other lanes wait for it.
        if let Some(receiver) = self.receiver.as_ref().filter(|r| !r.is_direct()) {
            let (mut index, mut start) = self.cursor;
            let mut slots = batch.arena.slots_mut().iter_mut().take(self.batch);
            while index < self.received {
                let (Some((_, segment)), Some(bytes)) =
                    (receiver.meta(index), receiver.payload(index))
                else {
                    (index, start) = (index + 1, 0);
                    continue;
                };
                let Some(slot) = slots.next() else {
                    break;
                };
                let (end, next) = segment_end((index, start), segment, receiver.message_len(index));
                if let Some(slot) = slot.get_mut(..end - start) {
                    slot.copy_from_slice(&bytes[start..end]);
                }
                (index, start) = next;
            }
        }
        let mut state = lock_hot(shared);
        let mut generation = shared.generation();
        let now = Instant::now();
        let clock = Clock::now();
        batch.observed = Some(now);
        let mut packets = 0;
        let mut control = false;
        let mut data = false;
        let mut held_packets = 0;
        let (wall, mono) = (self.recv_wall, ermine_io::sojourn::mono_at(now));
        while self.cursor.0 < self.received && packets < self.batch {
            if self.sender.room() == 0 || control {
                control = false;
                let deadline = state.deadline();
                drop(state);
                self.end_hold(&mut held_packets);
                self.flush_udp(&[], shared, generation, deadline);
                state = lock_hot(shared);
                generation = shared.generation();
            }
            let Some(receiver) = self.receiver.as_ref() else {
                break;
            };
            let index = self.cursor.0;
            let direct = receiver.is_direct();
            let Some((mut from, segment)) = receiver.meta(index) else {
                self.cursor = (index + 1, 0);
                continue;
            };
            let total = receiver.message_len(index);
            let stamp = receiver.stamp(index);
            let slot = if direct { index } else { packets };
            let start = if direct { 0 } else { self.cursor.1 };
            let (end, next) = segment_end(self.cursor, segment, total);
            self.cursor = next;
            packets += 1;
            self.stats.udp_received += 1;
            if end - start > 2048 {
                self.stats.malformed += 1;
                continue;
            }
            let part = &batch.arena.slot(slot)[..end - start];
            // Relayed datagrams are unwrapped by slicing. From here on, their source is the relay
            // path (server, VNI, O bit).
            let mut skip = 0;
            if part.len() > ermine_disco::relay::geneve::HEADER
                && part[2] == 0x7a
                && let Some((vni, proto, control)) = ermine_disco::relay::geneve::parse(part)
            {
                let server = ermine_disco::paths::canonical(from);
                // The O bit means a handshake message and only disco carries those.
                let known = (!control || proto == ermine_disco::relay::geneve::PROTO_DISCO)
                    && state
                        .running_mut(now)
                        .is_some_and(|e| e.discovery.relay_knows(server, vni));
                if !known {
                    self.stats.malformed += 1;
                    tracing::debug!(
                        target: "ermine_engine::drops",
                        %from,
                        vni,
                        control,
                        "drop malformed datagram: relay binding unknown"
                    );
                    continue;
                }
                skip = ermine_disco::relay::geneve::HEADER;
                from = ermine_disco::relay::geneve::relay_addr(server, vni, control);
            }
            let part = &part[skip..];
            let length = part.len();
            let is_data = length >= 32 && part[..4] == [4, 0, 0, 0];
            let receiver_index = part
                .get(4..8)
                .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            let work = &mut batch.slots[slot];
            let buf = batch.arena.slot_mut(slot);
            if skip > 0 {
                buf.copy_within(skip..skip + length, 0);
            }
            if is_data {
                if length > MAX_UNSHED_SEALED && stamp != 0 && self.sojourn.late(wall, mono, stamp)
                {
                    self.stats.sojourn_drop += 1;
                    continue;
                }
                let index = receiver_index;
                let Some(e) = state.running_mut(now) else {
                    self.stats.deadline_drop += 1;
                    continue;
                };
                let Some(key) = PeerIndex::from_receiver_index(index)
                    .and_then(|p| e.receiver_indices.lookup(&p))
                else {
                    self.stats.crypto_drop += 1;
                    continue;
                };
                let Some((slot_index, session, epoch)) = e.peers.slot(&key).and_then(|i| {
                    let peer = e.peers.at(i)?;
                    Some((
                        i,
                        peer.tunnel.transport_receiver_ref_at(clock, index)?,
                        peer.path_epoch,
                    ))
                }) else {
                    self.stats.crypto_drop += 1;
                    continue;
                };
                work.len = length;
                work.peer = Some(key);
                work.peer_slot = slot_index;
                work.session = Some(Batch::intern(&mut batch.sessions, session));
                work.address = Some(from);
                batch.path_epochs[slot] = epoch;
                work.job = Some(Job::Open);
                batch.count = slot + 1;
                data |= length > KEEPALIVE_SEALED;
            } else {
                if self.lent.is_some() {
                    match shared.forward_control(&buf[..length], from) {
                        super::Forwarded::First => match &self.hs {
                            // Unlike `rx_wake`, this one brings no tick.
                            Some(hs) => hs.wake().wake(),
                            None => shared.rx_wake().wake(),
                        },
                        super::Forwarded::Queued => (),
                        super::Forwarded::Full => self.stats.handshake_queue_drop += 1,
                    }
                    work.clear();
                    continue;
                }
                held_packets += 1;
                self.stamp = stamp;
                self.control_packet(&mut state, &mut buf[..length], from);
                self.stamp = 0;
                work.clear();
                control = true;
            }
        }
        let deadline = state.deadline();
        drop(state);
        self.end_hold(&mut held_packets);
        self.flush_udp(&[], shared, generation, deadline);
        self.data_rx |= data;
        if batch.count == 0 {
            self.pipeline.recycle(batch);
        } else {
            self.pipeline.submit(batch);
        }
        Ok(packets != 0)
    }
}
impl Io<'_> {
    // Handshakes and disco that arrived on the lanes' sockets.
    fn forwarded(&mut self, shared: &Plane) -> bool {
        if !shared.forwarding_control.swap(false, Ordering::Acquire) {
            return false;
        }
        let packets = std::mem::take(&mut *lock(&shared.control));
        for (mut bytes, from) in packets {
            let mut state = lock(shared);
            let generation = shared.generation();
            self.control_packet(&mut state, &mut bytes, from);
            let deadline = state.deadline();
            drop(state);
            self.flush_udp(&[], shared, generation, deadline);
        }
        true
    }
    // UDP and DERP take turns when one batch is free at a time.
    fn receive(&mut self, shared: &Plane, udp_last: &mut bool) -> Result<bool> {
        let mut derp = *udp_last && self.drain_derp(shared);
        let udp = self.inbound(shared)?;
        derp |= self.drain_derp(shared);
        if udp || derp {
            *udp_last = !derp;
        }
        let other = self.forwarded(shared) || derp;
        if other {
            // The loop skips the poll now, which would find waiting sockets.
            self.readable = u16::MAX;
        }
        Ok(udp || other)
    }
    fn drain_derp(&mut self, shared: &Plane) -> bool {
        // Out of `self` for the call: popped packets go through `&mut self` methods.
        let Some(ring) = self.derp_rx.take() else {
            return false;
        };
        let result = self.drain_derp_from(&ring, shared);
        self.derp_rx = Some(ring);
        result
    }
    // Popped slots take the inbound path with a synthetic source address.
    fn drain_derp_from(
        &mut self,
        ring: &ermine_io::relay_queue::Consumer<{ ermine_derp::RX_SLOTS }>,
        shared: &Plane,
    ) -> bool {
        let Some(derp) = self.derp.as_ref() else {
            return false;
        };
        self.stats.derp_rx_drop = derp.shared.rx_drop.load(Ordering::Relaxed) as u64;
        // Taken, not copied: `derp_push` counts here too.
        if derp.shared.tx_drop.load(Ordering::Relaxed) != 0 {
            self.stats.derp_tx_drop += derp.shared.tx_drop.swap(0, Ordering::Relaxed) as u64;
        }
        if ring.is_empty() {
            return false;
        }
        let Some(mut batch) = self.pipeline.take() else {
            self.stats.pipeline_full += 1;
            return false;
        };
        let mut state = lock(shared);
        let generation = shared.generation();
        let now = Instant::now();
        let clock = Clock::now();
        batch.observed = Some(now);
        let mut control = false;
        let mut packets = 0;
        // One control packet per hold: handshakes may run DH under the lock.
        while packets < self.batch && !control {
            let popped = ring.pop_tagged(|region, src, bytes| {
                packets += 1;
                self.stats.derp_received += 1;
                let from = ermine_derp::synthetic(region);
                let work = &mut batch.slots[batch.count];
                let buf = batch.arena.slot_mut(batch.count);
                if bytes.len() > buf.len() {
                    self.stats.malformed += 1;
                    return;
                }
                buf[..bytes.len()].copy_from_slice(bytes);
                work.len = bytes.len();
                if bytes.len() >= 32 && bytes[..4] == [4, 0, 0, 0] {
                    let index = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                    let Some(e) = state.running_mut(now) else {
                        self.stats.deadline_drop += 1;
                        return;
                    };
                    // DERP authenticates the sender key; it must own the session.
                    let Some(key) = PeerIndex::from_receiver_index(index)
                        .and_then(|p| e.receiver_indices.lookup(&p))
                        .filter(|key| key == src)
                    else {
                        self.stats.crypto_drop += 1;
                        return;
                    };
                    let Some((slot, session, epoch)) = e.peers.slot(&key).and_then(|i| {
                        let peer = e.peers.at(i)?;
                        Some((
                            i,
                            peer.tunnel.transport_receiver_ref_at(clock, index)?,
                            peer.path_epoch,
                        ))
                    }) else {
                        self.stats.crypto_drop += 1;
                        return;
                    };
                    work.peer = Some(key);
                    work.peer_slot = slot;
                    work.session = Some(Batch::intern(&mut batch.sessions, session));
                    work.address = Some(from);
                    batch.path_epochs[batch.count] = epoch;
                    work.job = Some(Job::Open);
                    batch.count += 1;
                    self.data_rx |= bytes.len() > KEEPALIVE_SEALED;
                } else {
                    self.derp_src = Some(*src);
                    self.control_packet(&mut state, &mut buf[..work.len], from);
                    self.derp_src = None;
                    work.clear();
                    control = true;
                }
            });
            if !popped {
                break;
            }
        }
        let deadline = state.deadline();
        drop(state);
        self.flush_udp(&[], shared, generation, deadline);
        if batch.count == 0 {
            self.pipeline.recycle(batch);
        } else {
            self.pipeline.submit(batch);
        }
        true
    }
    fn derp_map(&self, maps: &Refresh, config: &Config) {
        let (Some(derp), Some(map)) = (self.derp.as_ref(), maps.applied.as_ref()) else {
            return;
        };
        if map.derp_map.regions.is_empty() {
            return;
        }
        derp.set_map(Arc::clone(&map.derp_map));
        if derp.started() {
            return;
        }
        let started = ermine_control::derp_tls_config(config.ca_file.as_deref())
            .and_then(|tls| derp.start(Arc::clone(&map.identity), tls));
        if let Err(error) = started {
            tracing::warn!("DERP disabled: {error}");
        }
    }
}

// When the kernel took a datagram stamped `stamp` (ns, REALTIME): a STUN answer waits while we send
// the rest of the round. A wait over `LIMIT` is a clock step.
fn arrival(now: Instant, stamp: u64) -> Instant {
    const LIMIT: Duration = Duration::from_secs(1);
    let waited = Duration::from_nanos(ermine_io::sojourn::wall_ns().saturating_sub(stamp));
    now.checked_sub(waited)
        .filter(|_| waited < LIMIT)
        .unwrap_or(now)
}
// One by one: in a batch, the last probes would wait for the first. After a full socket made us
// wait, the rest go in batches, as each flush may wait and nothing is received meanwhile.
fn send_probe(
    sender: &mut Sender,
    stats: &mut Stats,
    waited: &mut bool,
    (bytes, to): (&[u8], SocketAddr),
    flush: impl FnOnce(&mut Sender, &mut Stats),
) {
    sender.queue(bytes, to, stats);
    if !*waited || sender.room() == 0 {
        let before = stats.udp_retry;
        flush(sender, stats);
        *waited |= stats.udp_retry != before;
    }
}
fn flush_now(
    sending: &ermine_core::underlay::ManagedSocket,
    sender: &mut Sender,
    stats: &mut Stats,
) {
    if sending
        .send(|socket| sender.flush_checked(&[], socket, None, stats, || sending.current()))
        .is_err()
    {
        sender.discard(stats);
    }
}
// Synthetic DERP addresses go to the DERP ring, the rest to UDP. False: DERP didn't take it.
fn route(
    sender: &mut Sender,
    ring: Option<&ermine_derp::Out>,
    stats: &mut Stats,
    key: &ermine_crypto::keys::NodePublicKey,
    bytes: &[u8],
    to: SocketAddr,
) -> bool {
    let Some(region) = ermine_derp::region_of(to) else {
        sender.queue(bytes, to, stats);
        return true;
    };
    let Some(ring) = ring else {
        return false;
    };
    derp_push(ring, region, stats, key, bytes)
}

#[inline]
fn derp_push(
    ring: &ermine_derp::Out,
    region: u16,
    stats: &mut Stats,
    key: &ermine_crypto::keys::NodePublicKey,
    bytes: &[u8],
) -> bool {
    let pushed = ring.push_tagged(region, key, bytes);
    if pushed {
        stats.derp_sent += 1;
    } else {
        stats.derp_tx_drop += 1;
    }
    pushed
}

fn record_flow(e: &mut super::Engine, device: u8, packet: &Packet, now: Instant) {
    match usize::from(device).checked_sub(1) {
        None => {
            e.flows.record(packet, now);
            if packet.proto == 6
                && !e.exits.is_empty()
                && let Some(slot) =
                    (e.ownership.peer(&packet.dst)).and_then(|key| e.exit_index(&key))
            {
                e.exits[slot].main_tcp.record(packet, now);
            }
        }
        Some(slot) => {
            if let Some(slot) = e.exits.get_mut(slot) {
                slot.record(packet, now, (&e.addresses, &e.ownership));
            }
        }
    }
}

// Direct peers: one compare. DERP peers: ring only. No path yet: DERP and UDP.
#[inline]
fn derp_queued(
    ring: Option<&ermine_derp::Out>,
    peer: &ermine_crypto::keys::NodePublicKey,
    roaming: Option<SocketAddr>,
    home: impl FnOnce() -> u16,
    sealed: &[u8],
    stats: &mut Stats,
) -> bool {
    let Some(ring) = ring else {
        return false;
    };
    let (region, only) = match roaming {
        Some(addr) => match ermine_derp::region_of(addr) {
            Some(region) => (region, true),
            None => return false,
        },
        None => (home(), false),
    };
    derp_push(ring, region, stats, peer, sealed);
    only
}

fn queue_data(
    sender: &mut Sender,
    (ring, home): (Option<&ermine_derp::Out>, u16),
    discovery: &ermine_disco::discovery::Discovery,
    key: &ermine_crypto::keys::NodePublicKey,
    bytes: &[u8],
    peer: &super::Peer,
    stats: &mut Stats,
) {
    if derp_queued(ring, key, peer.roaming, || home, bytes, stats) {
        return;
    }
    if let Some(addr) = peer.roaming {
        sender.queue(bytes, addr, stats);
        return;
    }
    for &endpoint in &peer.endpoints {
        if !discovery.unroutable(endpoint) {
            sender.queue(bytes, endpoint, stats);
        }
    }
}

// Timer output takes only the path: copies fail the peer's replay checks. It goes to every endpoint
// if DERP may not deliver or nothing else finds a direct path.
fn queue_all(
    sender: &mut Sender,
    (ring, home): (Option<&ermine_derp::Out>, u16),
    discovery: &ermine_disco::discovery::Discovery,
    key: &ermine_crypto::keys::NodePublicKey,
    bytes: &[u8],
    peer: &super::Peer,
    stats: &mut Stats,
) {
    let to = peer.roaming.unwrap_or(ermine_derp::synthetic(home));
    let taken = route(sender, ring, stats, key, bytes, to);
    mirror(ring, home, stats, key, bytes, to);
    let Some(region) = ermine_derp::region_of(to) else {
        return;
    };
    let delivers = taken && ring.is_some_and(|ring| ring.connected(region));
    let retry = bytes.first() == Some(&1) && peer.tunnel.has_older_initiation();
    if delivers && home != 0 && discovery.probes(key) && !retry {
        return;
    }
    for &endpoint in &peer.endpoints {
        if Some(endpoint) != peer.roaming && !discovery.unroutable(endpoint) {
            sender.queue(bytes, endpoint, stats);
        }
    }
}
// As in magicsock, a hybrid handshake message marked as a retry also goes over DERP: the direct
// path may be too small for it.
fn mirror(
    ring: Option<&ermine_derp::Out>,
    home: u16,
    stats: &mut Stats,
    key: &ermine_crypto::keys::NodePublicKey,
    bytes: &[u8],
    to: SocketAddr,
) {
    if home == 0 || ermine_derp::region_of(to).is_some() || !ermine_wg::is_retry(bytes) {
        return;
    }
    if let Some(ring) = ring {
        derp_push(ring, home, stats, key, bytes);
    }
}
fn crypto_failed() -> EngineError {
    io_error("crypto worker", std::io::Error::other("thread exited"))
}
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // independent flags
struct Refresh {
    run: Option<(CommandRun, Option<Arc<Snapshot>>)>,
    repair_result: Option<bool>,
    // The run only sets the TUN queue length, and a failure is logged as that.
    queue_run: bool,
    deferred: Option<(Ops, Arc<Snapshot>)>,
    pending: Option<Arc<Snapshot>>,
    applied: Option<Arc<Snapshot>>,
    // The running ops move the node's addresses: the policy rules read them once applied.
    readdressed: bool,
    // `applied` committed fully but not yet given to `on_applied`: a newer map was due.
    unpublished: bool,
    // Node addresses wait for ndm's write; `Reconcile` adds them after it.
    owed: bool,
    // `applied` has no duplicate keys or excess peers; else every map is a full commit.
    plain: bool,
    logged: Option<(usize, usize)>,
    // The clocks key expiry was last converted on; none until a look after a full commit.
    clocks: Option<Clocks>,
}
impl Refresh {
    fn publish(&mut self, mailbox: &mut Mailbox, map: &Arc<Snapshot>) {
        self.unpublished = false;
        mailbox.publish_applied(map);
        log_map(&mut self.logged, map);
    }
}
const CLOCK_STEP: Duration = Duration::from_secs(2);
#[derive(Clone, Copy)]
struct Clocks {
    epoch: usize,
    wall: std::time::SystemTime,
    mono: Instant,
}
impl Clocks {
    fn read(mono: Instant) -> Self {
        Self {
            epoch: ermine_core::backoff::clock_epoch(),
            wall: std::time::SystemTime::now(),
            mono,
        }
    }
    fn stepped(&self, now: &Self) -> bool {
        let mono = now.mono.saturating_duration_since(self.mono);
        let skew = match now.wall.duration_since(self.wall) {
            Ok(wall) => wall.abs_diff(mono),
            Err(back) => back.duration().saturating_add(mono),
        };
        self.epoch != now.epoch || skew > CLOCK_STEP
    }
}
impl Refresh {
    fn ready(&self) -> bool {
        self.run.as_ref().is_some_and(|(run, _)| run.finished())
    }
    fn wake(&self) -> Option<&std::os::fd::OwnedFd> {
        self.run.as_ref().map(|(run, _)| &run.wake)
    }
}
// Ops run on a helper thread so forwarding, handshakes and timers continue;
// any failure stops the plane.
fn refresh_with(
    shared: &Plane,
    mailbox: &mut Mailbox,
    ifindex: u32,
    refresh: &mut Refresh,
    start: impl FnMut(Ops) -> Result<CommandRun>,
) -> Result<bool> {
    match apply_latest(shared, mailbox, ifindex, refresh, start) {
        Ok(changed) => {
            let now = Instant::now();
            let mut state = lock(shared);
            let clocks = Clocks::read(now);
            match (&refresh.clocks, refresh.applied.as_deref()) {
                (Some(old), Some(map)) if old.stepped(&clocks) => {
                    tracing::info!("the clock was set: key expiry follows");
                    state.reclock(map, now);
                    refresh.clocks = Some(clocks);
                    // Committed again: what expired by the old clock may be valid.
                    refresh.plain = false;
                    if refresh.pending.is_none() {
                        refresh.pending.clone_from(&refresh.applied);
                    }
                }
                (None, _) => refresh.clocks = Some(clocks),
                _ => {}
            }
            state.expire(now);
            Ok(changed)
        }
        Err(error) => {
            refresh.run = None;
            refresh.deferred = None;
            refresh.pending = None;
            let mut state = lock(shared);
            *state = DataPlane::Stopped;
            shared.bump();
            Err(error)
        }
    }
}
// Applies the latest map. Engine state commits before routes: no route without its peer, and a
// removed peer loses authorization first.
fn apply_latest(
    shared: &Plane,
    mailbox: &mut Mailbox,
    ifindex: u32,
    refresh: &mut Refresh,
    mut start: impl FnMut(Ops) -> Result<CommandRun>,
) -> Result<bool> {
    if mailbox
        .shutdown_requested()
        .map_err(|e| io_error("shutdown read", e))?
    {
        return Err(EngineError::Shutdown);
    }
    if let Some(latest) = mailbox
        .take()
        .map_err(|e| io_error("control connection failed", e))?
    {
        refresh.pending = Some(latest);
    }
    let mut changed = false;
    loop {
        let mut repairing = false;
        if let Some((run, map)) = &refresh.run
            && !run.finished()
        {
            run.check_deadline(Instant::now())?;
            if map.is_some() || refresh.pending.is_none() || refresh.deferred.is_some() {
                return Ok(changed);
            }
            repairing = true;
        }
        if !repairing && let Some((run, map)) = refresh.run.take() {
            if let Some(map) = map {
                run.join()?;
                if std::mem::take(&mut refresh.readdressed) {
                    ermine_net::routing::kick();
                }
                if refresh.pending.is_none() {
                    refresh.publish(mailbox, &map);
                }
            } else {
                let result = run.join();
                if std::mem::take(&mut refresh.readdressed) {
                    ermine_net::routing::kick();
                }
                refresh.repair_result = Some(result.is_err());
                if let Err(error) = result {
                    tracing::warn!("{}: {error}", repair_name(refresh.queue_run));
                }
            }
        }
        if !repairing && let Some((ops, map)) = refresh.deferred.take() {
            refresh.readdressed = readdresses(&ops);
            refresh.run = Some((start(ops)?, Some(map)));
            continue;
        }
        let Some(map) = refresh.pending.take() else {
            return Ok(changed);
        };
        let _apply = tracing::info_span!("apply").entered();
        if fast_path(shared, mailbox, refresh, &map) {
            changed |= refresh
                .applied
                .as_ref()
                .is_some_and(|a| Arc::ptr_eq(a, &map));
            continue;
        }
        // Capture the monotonic clock first so conversion cannot extend expiry.
        let ops = {
            let mut state = lock(shared);
            let since = Instant::now();
            let ops = state.update_with(&map, ifindex, since, &shared.forwarding);
            refresh.owed |= state.retained_mut().is_some_and(|e| e.owed.is_some());
            shared.sync_exit_maps(&mut state);
            shared.bump();
            drop(state);
            ops?
        };
        refresh.applied = Some(Arc::clone(&map));
        refresh.clocks = None;
        refresh.plain = crate::plain(&map);
        refresh.unpublished = true;
        changed = true;
        if ops.is_empty() {
            refresh.publish(mailbox, &map);
        } else if repairing {
            refresh.deferred = Some((ops, map));
            return Ok(changed);
        } else {
            refresh.readdressed = readdresses(&ops);
            refresh.run = Some((start(ops)?, Some(map)));
        }
    }
}
// Takes a map that the engine already runs, or that moved only peers' paths, without the full
// commit. True when taken.
fn fast_path(
    shared: &Plane,
    mailbox: &mut Mailbox,
    refresh: &mut Refresh,
    map: &Arc<Snapshot>,
) -> bool {
    let class = match refresh.applied.as_deref() {
        Some(old) if refresh.plain && refresh.run.is_none() && refresh.deferred.is_none() => {
            crate::delta::delta(old, map)
        }
        _ => crate::delta::Delta::Full,
    };
    let moved = match class {
        crate::delta::Delta::Same => {
            if refresh.unpublished {
                refresh.publish(mailbox, map);
            }
            return true;
        }
        crate::delta::Delta::Paths(moved) => moved,
        crate::delta::Delta::Full => return false,
    };
    let since = Instant::now();
    let mut state = lock(shared);
    // No `bump`: such a map revokes nothing, so what is under way still goes out.
    let fast = state.update_paths(map, &moved, since);
    drop(state);
    if !fast {
        return false;
    }
    tracing::debug!(
        "map: paths of {} peers in {} us",
        moved.len(),
        since.elapsed().as_micros()
    );
    refresh.applied = Some(Arc::clone(map));
    if refresh.unpublished {
        refresh.publish(mailbox, map);
    } else {
        mailbox.publish_paths(map);
    }
    true
}
fn readdresses(ops: &[Op]) -> bool {
    ops.iter()
        .any(|op| matches!(op, Op::AddAddress { .. } | Op::DelAddress { .. }))
}
// Deletes run first and only log a failure; ENOENT and ESRCH are success. Only our own objects are
// deleted; unresolved add intents survive failures.
pub(super) fn apply_ops_with(
    ops: &[Op],
    installed: &mut Installed,
    mut apply: impl FnMut(&[Op], &mut Vec<Op>) -> Result<()>,
) -> Result<()> {
    let (mut deletes, rest): (Ops, Ops) = ops.iter().partition(|op| op.is_delete());
    deletes.retain(|&op| installed.owns(op));
    if !deletes.is_empty() {
        let mut done = Vec::new();
        let result = apply(&deletes, &mut done);
        let mut changed = false;
        for op in done {
            changed |= installed.forget(op);
        }
        if changed {
            installed
                .persist_checked()
                .map_err(|e| io_error("ledger delete", e))?;
        }
        if let Err(error) = result {
            if matches!(error, EngineError::Shutdown) {
                return Err(error);
            }
            tracing::warn!("netlink delete: {error}");
        }
    }
    if rest.is_empty() {
        return Ok(());
    }
    let mut prepared = rest.clone();
    prepared.retain(|&op| installed.created(op));
    if let Err(error) = installed.persist_checked() {
        for op in prepared {
            installed.forget(op);
        }
        return Err(io_error("ledger intent", error));
    }
    let mut created = Vec::new();
    let result = apply(&rest, &mut created);
    let mut changed = false;
    if result.is_ok() {
        for op in prepared.into_iter().filter(|op| !created.contains(op)) {
            changed |= installed.forget(op);
        }
    }
    for op in created {
        changed |= installed.created(op);
    }
    if changed {
        installed
            .persist_checked()
            .map_err(|e| io_error("ledger update", e))?;
    }
    result
}

// Leaves out routes that are there: the kernel announces each replaced one, even unchanged.
// A throw is an allowed LAN's: the routing thread keeps it in place of the peer's route.
fn missing(mut ops: Ops, dump: impl Fn(u8) -> std::io::Result<Vec<RouteEntry>>) -> Ops {
    for family in [netlink::AF_INET, netlink::AF_INET6] {
        let ours = |op: &Op| match *op {
            Op::RouteReplace { prefix, ifindex }
                if prefix.addr().is_ipv4() == (family == netlink::AF_INET) =>
            {
                Some((netlink::tunnel_table(prefix), ifindex, prefix.trunc()))
            }
            _ => None,
        };
        if !ops.iter().any(|op| ours(op).is_some()) {
            continue;
        }
        let Ok(routes) = dump(family) else { continue };
        let throw = |r: &RouteEntry| r.is(netlink::RouteKind::Throw);
        let mut present: Vec<_> = (routes.iter().filter(|r| r.is_unicast() || throw(r)))
            .map(|r| (r.table, if throw(r) { 0 } else { r.oif }, r.prefix))
            .collect();
        ermine_core::small::sort(&mut present);
        let there = |route| present.binary_search(&route).is_ok();
        ops.retain(|op| {
            ours(op).is_none_or(|(table, oif, prefix)| {
                !there((table, oif, prefix)) && !there((table, 0, prefix))
            })
        });
    }
    ops
}

fn start_ops(shared: &Plane, ops: Ops, repair: bool) -> Result<CommandRun> {
    let worker = shared.netlink.clone().ok_or(EngineError::Stopped)?;
    let stop = Arc::clone(&worker);
    let mut run = CommandRun::spawn(move || {
        let ops = if repair {
            missing(ops, netlink::routes)
        } else {
            ops
        };
        if ops.is_empty() {
            return Ok(());
        }
        worker
            .apply(&ops)
            .map_err(|e| io_error("netlink helper", e))
    })?;
    run.stop = Some(stop);
    Ok(run)
}
// Node addresses that wait for ndm's write are left out: true then. Without `full`,
// only the node addresses, once they are free.
pub(super) fn reconcile_ops_at(
    shared: &Plane,
    ifindex: u32,
    now: Instant,
    full: bool,
) -> (Ops, bool) {
    let mut state = lock(shared);
    let Some(e) = state.running_mut(now) else {
        return (Ops::new(), false);
    };
    let held = e.address_hold(now);
    let add = |&prefix| Op::AddAddress { prefix, ifindex };
    let mut ops = Ops::new();
    if !held {
        // Kept: this run can fail, and the helper skips what it has deleted.
        let del = |&prefix| Op::DelAddress { prefix, ifindex };
        ops.extend(e.stale.iter().map(del));
        ops.extend(e.addresses.iter().map(add));
    }
    if full {
        ops.extend(e.service.iter().map(add));
        let route = |&prefix| Op::RouteReplace { prefix, ifindex };
        ops.extend(e.routes.iter().map(route));
    }
    (ops, held)
}
// The kernel drops a device's routes and IPv6 addresses when its link goes down, which ndm may do.
// Reapplies them on link up, on a link or address event, and on a slow period. Failures only log.
struct Reconcile {
    backoff: Duration,
    hold: Instant,
    up: bool,
    next: Instant,
    watch: Option<ermine_net::netlink::Monitor>,
    dirty: bool,
    buf: Vec<u8>,
    owed_at: Instant,
    resets: Resets,
    // No queue set before this: something else keeps changing the length back.
    queue_hold: Instant,
}
const RECONCILE: Duration = Duration::from_secs(60);
fn queue_only(ops: &[Op]) -> bool {
    matches!(ops, [Op::LinkTxQueueLen { .. }])
}
fn repair_name(queue_run: bool) -> &'static str {
    if queue_run {
        "tun-queue"
    } else {
        "route reconcile"
    }
}
// TUN queue lengths that did not stick: after `RESETS` close together, the device is left alone for
// a doubling time.
#[derive(Clone, Copy, Debug, Default)]
struct Resets {
    count: u8,
    wait: Duration,
    last: Option<Instant>,
}
const RESETS: u8 = 3;
// Sets closer than this, or than twice the current wait, are one fight.
const RESET_SOON: Duration = Duration::from_secs(10);
impl Resets {
    fn set(&mut self, now: Instant) -> Duration {
        let soon = RESET_SOON.max(self.wait * 2);
        let again = self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < soon);
        if !again {
            *self = Self::default();
        }
        self.last = Some(now);
        self.count = self.count.saturating_add(1);
        if self.count < RESETS {
            return Duration::ZERO;
        }
        self.wait = (self.wait * 2).clamp(Duration::from_secs(2), RECONCILE);
        self.wait
    }
}
const OWED_POLL: Duration = Duration::from_secs(1);
impl Reconcile {
    fn new() -> Self {
        Self {
            backoff: Duration::from_secs(2),
            hold: Instant::now(),
            up: true,
            next: Instant::now() + RECONCILE,
            watch: ermine_net::netlink::link_monitor().ok(),
            dirty: false,
            buf: vec![0; 16 * 1024],
            owed_at: Instant::now(),
            resets: Resets::default(),
            queue_hold: Instant::now(),
        }
    }
    // Whether to reapply now. A link event stays pending while the link is down. A link-up during a
    // run is kept for the next check.
    fn due(&mut self, up: bool, event: bool, busy: bool, now: Instant) -> bool {
        let raised = up && !self.up;
        self.up = up;
        self.dirty |= event;
        if busy || !up || (!raised && now < self.hold) {
            self.dirty |= raised;
            return false;
        }
        let event = self.dirty && up && self.backoff == Duration::from_secs(2);
        if !(raised || event || now >= self.next) {
            return false;
        }
        self.dirty = false;
        self.next = now + RECONCILE;
        true
    }
    fn check(
        &mut self,
        shared: &Plane,
        interface: &str,
        ifindex: u32,
        maps: &mut Refresh,
        now: Instant,
    ) {
        let up = link_up(interface);
        let event = self
            .watch
            .as_ref()
            .is_some_and(|watch| ermine_net::netlink::link_changed(watch, ifindex, &mut self.buf));
        let live = || ermine_io::tun::tx_queue_len(interface);
        if let Some(ops) = self.due_ops(shared, ifindex, maps, (up, event), now, live) {
            self.start(shared, ops, maps, now);
        }
    }
    // What to run now: the reapply when due, node addresses that ndm has freed, and the TUN queue
    // length when it is not the wanted one.
    fn due_ops(
        &mut self,
        shared: &Plane,
        ifindex: u32,
        maps: &mut Refresh,
        (up, event): (bool, bool),
        now: Instant,
        live: impl FnOnce() -> Option<u32>,
    ) -> Option<Ops> {
        if let Some(failed) = maps.repair_result.take() {
            self.finished(failed, now);
        }
        let busy = maps.run.is_some();
        let due = self.due(up, event, busy, now);
        if !due && !owed_due(maps.owed, up, busy, now, self.owed_at) {
            if maps.owed && now >= self.owed_at {
                self.owed_at = now + OWED_POLL;
            }
            // ndm may recreate the link with its own length: don't wait for the period.
            return self
                .queue_op(shared, ifindex, (up, busy), now, live)
                .map(|op| vec![op]);
        }
        let (mut ops, held) = reconcile_ops_at(shared, ifindex, now, due);
        if maps.owed {
            self.owed_at = now + OWED_POLL;
            maps.readdressed = !held;
        }
        maps.owed = held;
        // Whether or not the rest is due: owed addresses do not make the queue wait.
        ops.extend(self.queue_op(shared, ifindex, (up, busy), now, live));
        (!ops.is_empty()).then_some(ops)
    }
    // Sets the main TUN's queue length when due. `live`, a read of the device, comes last.
    fn queue_op(
        &mut self,
        shared: &Plane,
        ifindex: u32,
        (up, busy): (bool, bool),
        now: Instant,
        live: impl FnOnce() -> Option<u32>,
    ) -> Option<Op> {
        let len = shared.tun_queue;
        let clear = now >= self.hold && now >= self.queue_hold;
        if !queue_due(len, up, busy, clear, live) {
            return None;
        }
        let wait = self.resets.set(now);
        if !wait.is_zero() {
            self.queue_hold = now + wait;
            tracing::warn!(
                "tun-queue {len} does not stay set; next try in {}s",
                wait.as_secs()
            );
        }
        Some(Op::LinkTxQueueLen { ifindex, len })
    }
    fn start(&mut self, shared: &Plane, ops: Ops, maps: &mut Refresh, now: Instant) {
        maps.queue_run = queue_only(&ops);
        match start_ops(shared, ops, true) {
            Ok(run) => maps.run = Some((run, None)),
            Err(error) => {
                self.finished(true, now);
                tracing::warn!("{}: {error}", repair_name(maps.queue_run));
            }
        }
    }
    fn next_due(&self, now: Instant, owed: bool) -> Instant {
        let next = if self.watch.is_none() || self.dirty {
            now + Duration::from_secs(1)
        } else {
            self.next
        };
        if owed {
            next.min(self.owed_at.max(now))
        } else {
            next
        }
    }
    fn finished(&mut self, failed: bool, now: Instant) {
        if failed {
            self.dirty = true;
            self.hold = now + self.backoff;
            self.next = self.hold;
            self.backoff = (self.backoff * 2).min(RECONCILE);
        } else {
            self.backoff = Duration::from_secs(2);
            self.hold = now;
        }
    }
}
fn queue_due(
    wanted: u32,
    up: bool,
    busy: bool,
    clear: bool,
    live: impl FnOnce() -> Option<u32>,
) -> bool {
    wanted != 0 && up && !busy && clear && live().is_some_and(|live| live != wanted)
}
fn owed_due(owed: bool, up: bool, busy: bool, now: Instant, at: Instant) -> bool {
    owed && up && !busy && now >= at
}
fn link_up(interface: &str) -> bool {
    // On the stack: runs every second.
    let mut path = [0_u8; 64];
    let mut len = 0;
    for part in ["/sys/class/net/", interface, "/flags"] {
        let Some(slot) = path.get_mut(len..len + part.len()) else {
            return true;
        };
        slot.copy_from_slice(part.as_bytes());
        len += part.len();
    }
    let mut flags = [0_u8; 16];
    let read = std::str::from_utf8(&path[..len])
        .map_err(std::io::Error::other)
        .and_then(File::open)
        .and_then(|mut file| file.read(&mut flags));
    let Ok(read) = read else {
        return true;
    };
    std::str::from_utf8(&flags[..read])
        .ok()
        .is_none_or(|flags| {
            u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
                .is_ok_and(|flags| flags & 1 != 0)
        })
}
// Each endpoint or key change brings a map: log only a new count.
fn log_map(last: &mut Option<(usize, usize)>, map: &Snapshot) {
    let counts = Some((map.addresses.len(), map.peers.len()));
    if std::mem::replace(last, counts) != counts {
        tracing::info!(
            addresses = map.addresses.len(),
            peers = map.peers.len(),
            "network map"
        );
    }
}
fn offload_text(offload: Offload, stats: &Stats) -> String {
    if offload == Offload::Off {
        return "off".into();
    }
    let mut text = String::from("auto (tun-tso");
    if ermine_io::udp_batch::kernel_gso() {
        text.push_str(", udp-gso");
    }
    if stats.udp_gro {
        text.push_str(", udp-gro");
    }
    text.push(')');
    text
}
#[allow(clippy::too_many_lines, clippy::too_many_arguments)] // Setup, TX thread and teardown in one scope.
pub fn run(
    interface: &str,
    socket: &UdpSocket,
    mailbox: &mut Mailbox,
    config: &Config,
    netcheck: Option<ermine_disco::netcheck::Driver>,
    forwarding: super::Forwarding,
    local: Option<super::Local>,
    lifecycle: (impl FnOnce() -> bool, impl FnOnce(), impl FnOnce()),
) -> Result<()> {
    let (start, stopping, stopped) = lifecycle;
    socket
        .set_nonblocking(true)
        .map_err(|e| io_error("UDP nonblocking", e))?;
    // A device that outlives us (ndm's opkgtun0) keeps what we add to it.
    let existed = ermine_net::netlink::ifindex(interface).is_ok();
    #[cfg(feature = "keenetic")]
    if let Some(warning) = ermine_keenetic::warning(interface, existed) {
        tracing::warn!("{warning}");
    }
    let (tun, more_tuns) = open_tuns(interface, config).map_err(|e| io_error("TUN create", e))?;
    // These wakes end a loop's sleep when the other loop exits, a new exit device appears or, for
    // RX, the TX loop saw traffic.
    let mut state = Plane::with_forwarding(DataPlane::AwaitingMap, forwarding)
        .map_err(|e| io_error("loop wakes", e))?;
    let queue = config.tun_queue();
    state.tun_queue = queue;
    let netlink =
        super::netlink_worker::Owner::spawn(interface, config.ledger.as_deref(), queue, existed)
            .map_err(|e| io_error("netlink helper", e))?;
    state.netlink = Some(Arc::clone(&netlink.worker));
    let (was_queue, queue_set) = netlink.ready(mailbox)?;
    let queue_text = ermine_io::dataplane::tun_queue_text(
        queue,
        was_queue,
        ermine_io::tun::tx_queue_len(interface),
        queue_set,
    );
    let ifindex =
        ermine_net::netlink::ifindex(interface).map_err(|e| io_error("TUN interface index", e))?;
    // One reader and one writer share a queue; a second RX-only TUN queue would strand TX packets.
    let tx_tuns = std::iter::once(&tun)
        .chain(&more_tuns)
        .map(File::try_clone)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| io_error("TUN clone", e))?;
    ermine_dns::start().map_err(|e| io_error("DNS resolver", e))?;
    #[cfg(feature = "keenetic")]
    ermine_keenetic::device_ready();
    let stop = AtomicBool::new(false);
    let lane_done = AtomicBool::new(false);
    for _ in &more_tuns {
        let lane = Lane::new().map_err(|e| io_error("lane wakes", e))?;
        state.lanes.push(lane);
    }
    let lanes = &state.lanes;
    // Each of its two lanes takes one owner, so several data plane lanes cannot share it.
    let pool = match config.shared_workers() {
        workers if workers > 0 && lanes.len() == 1 => Some(
            CryptoPool::new(workers, "er-crypto", 2).map_err(|e| io_error("crypto workers", e))?,
        ),
        _ => None,
    };
    let tx_pool = pool.clone();
    let handshakes = Handshakes::new().ok();
    let mut io =
        Io::on_pool(socket, tun, config, false, pool).map_err(|e| io_error("RX pipeline", e))?;
    io.netcheck = netcheck;
    io.local = local;
    let features = ermine_io::udp_batch::Features {
        timestamps: true,
        offload: config.offload,
    };
    ermine_io::udp_batch::configure_with(socket, config.socket_buffer, &mut io.stats, features)
        .map_err(|e| io_error("UDP options", e))?;
    io.choose_receiver();
    match ermine_io::routes::Manager::new(socket, config.socket_buffer, features, Instant::now()) {
        Ok(manager) => {
            let manager = manager.lanes(lanes.len());
            io.sender.attach(manager.routes());
            io.routes = Some(manager);
        }
        Err(error) => tracing::warn!("connected sockets unavailable: {error}"),
    }
    let tx_routes = io.routes.as_ref().map(ermine_io::routes::Manager::routes);
    if let Some(local) = &io.local {
        local.set_perf("offload", offload_text(config.offload, &io.stats), None);
        local.set_perf("tun-queue", queue_text.0, Some(queue_text.1));
    }
    let mut tx_derp = None;
    if let Ok((handle, rx_ends, tx_out)) = ermine_derp::DerpHandle::new() {
        tx_derp = Some((handle.clone(), tx_out));
        io.derp = Some(handle);
        io.derp_rx = Some(rx_ends.rx);
        io.derp_out = Some(rx_ends.ctl);
        if lanes.len() > 1 {
            tx_derp = tx_derp.map(|(handle, out)| (handle, out.shared()));
            io.derp_out = io.derp_out.map(ermine_derp::Out::shared);
        }
    }
    if !start() {
        return Err(EngineError::Shutdown);
    }
    let sending = Arc::clone(&io.sending);
    let work = deferred_scope(|scope| {
        // Dropped when this closure ends, before the scope joins the thread.
        let _hs_stop = handshakes
            .as_ref()
            .filter(|hs| spawn_handshakes(scope, hs, &state))
            .map(|hs| {
                io.hs = Some(hs);
                super::handshakes::Stop(hs)
            });
        let mut threads = Vec::new();
        let mut start_lane = |index: usize, lane, tx_tun, rx_tun: Option<File>| -> Result<()> {
            let derp = if lanes.len() == 1 {
                tx_derp.take()
            } else {
                tx_derp
                    .as_ref()
                    .and_then(|(handle, out)| Some((handle.clone(), out.another()?)))
            };
            let parts = |tun, derp| LaneParts {
                tun,
                pool: tx_pool.clone(),
                sending: Arc::clone(&sending),
                hs: io.hs,
                derp,
                routes: tx_routes.clone(),
            };
            let (tx, rx) = (
                parts(tx_tun, derp),
                rx_tun.map(|tun| {
                    let out = io.derp_out.as_ref().and_then(ermine_derp::Out::another);
                    parts(tun, io.derp.clone().zip(out))
                }),
            );
            let (state, stop, done) = (&state, &stop, &lane_done);
            let gro = io.stats.udp_gro;
            let builder = |name: &str| {
                std::thread::Builder::new()
                    .name(name.into())
                    .stack_size(256 * 1024)
            };
            let thread = builder("er-tx-io")
                .spawn_scoped(scope, move || {
                    let _end = Finished(done, state.rx_wake());
                    transmit(scope, socket, config, state, (lane, index == 0), stop, tx)
                })
                .map_err(|e| io_error("TX thread", e))?;
            threads.push(thread);
            // Without connected sockets the main loop receives everything.
            if let Some((rx, routes)) = rx.and_then(|rx| rx.routes.clone().map(|r| (rx, r))) {
                let thread = builder("er-rx-io")
                    .spawn_scoped(scope, move || {
                        let _end = Finished(done, state.rx_wake());
                        let at = (index, lane, gro);
                        receive_lane(scope, socket, config, state, at, stop, (rx, &routes))
                    })
                    .map_err(|e| io_error("RX lane", e))?;
                threads.push(thread);
            }
            Ok(())
        };
        // The main loop is the first lane's receiver.
        let rx_tuns = std::iter::once(None).chain(more_tuns.into_iter().map(Some));
        let started = (lanes.iter().zip(tx_tuns).zip(rx_tuns))
            .enumerate()
            .try_for_each(|(i, ((lane, tx), rx))| start_lane(i, lane, tx, rx));
        let writer = config
            .tun_writer()
            .then(|| TunWriter::spawn(scope, config, &io, &state));
        // On an error, the threads below still have to stop.
        let result = started.and(writer.transpose()).and_then(|writer| {
            io.writer = writer;
            receive_loop(
                &mut io, &state, mailbox, interface, ifindex, config, &lane_done,
            )
        });
        // Ends it before the scope joins it.
        io.writer = None;
        stop.store(true, Ordering::Release);
        for lane in lanes {
            lane.tx_wake.wake();
            lane.rx_wake.wake();
        }
        let ended = threads.into_iter().map(|thread| {
            thread.join().unwrap_or_else(|_| {
                Err(io_error(
                    "packet thread",
                    std::io::Error::other("thread panicked"),
                ))
            })
        });
        ended.fold(Ok(()), std::result::Result::and).and(result)
    });
    let result = with_exits(&state, &stop, config, (stopping, stopped), work);
    if existed {
        remove_added(&state);
    }
    result
}

// What a lane's thread takes over; it builds its own `Io`, which holds raw pointers.
struct LaneParts<'a> {
    tun: File,
    pool: Option<Arc<CryptoPool>>,
    sending: Arc<ermine_core::underlay::ManagedSocket>,
    hs: Option<&'a Handshakes>,
    derp: Option<(ermine_derp::DerpHandle, ermine_derp::Out)>,
    routes: Option<Arc<ermine_io::routes::Routes>>,
}
// One packet path: a TUN queue with a sending and a receiving thread. The first one's receiver is
// the main loop, which also has the main socket, control packets, DERP and the exit devices.
pub(super) struct Lane {
    pub(super) tx_wake: Arc<Wake>,
    pub(super) rx_wake: Arc<Wake>,
    tx_stats: Mutex<Stats>,
    // Of the sending loop's send thread.
    send_stats: Mutex<Stats>,
    rx_stats: Mutex<Stats>,
}
impl Lane {
    pub(super) fn new() -> std::io::Result<Self> {
        Ok(Self {
            tx_wake: Arc::new(Wake::new()?),
            rx_wake: Arc::new(Wake::new()?),
            tx_stats: Mutex::default(),
            send_stats: Mutex::default(),
            rx_stats: Mutex::default(),
        })
    }
}
// The main queue and one per further lane. Without multi-queue there is one lane.
fn open_tuns(interface: &str, config: &Config) -> std::io::Result<(File, Vec<File>)> {
    let offload = config.offload != Offload::Off;
    let count = config.lane_count();
    if config.lanes > count {
        tracing::warn!("--lanes: one lane, as it needs a server with more than 4 CPUs");
    }
    if count > 1 {
        let queues: std::io::Result<Vec<_>> = (0..count)
            .map(|_| ermine_io::tun::create_queue(interface, config.mtu, offload))
            .collect();
        match queues {
            Ok(mut queues) => {
                let first = queues.remove(0);
                return Ok((first, queues));
            }
            Err(error) => tracing::warn!("--lanes: one lane, as the TUN has one queue: {error}"),
        }
    }
    Ok((
        ermine_io::tun::create(interface, config.mtu, offload)?,
        Vec::new(),
    ))
}
// How often the running TX loop copies its counters out.
const PUBLISH: Duration = Duration::from_millis(500);
// When the copy after one made at `now` may follow: at once after a pause, unless the send thread
// may still count a batch.
fn next_publish(report: Instant, now: Instant, handed: bool) -> Instant {
    if now >= report + PUBLISH && !handed {
        now
    } else {
        now + PUBLISH
    }
}
// How long unpublished counters let it sleep: past `report`, as the next packet may publish them.
fn publish_wait(unpublished: bool, report: Instant, now: Instant) -> Option<Duration> {
    unpublished.then(|| (report + PUBLISH).saturating_duration_since(now))
}
#[allow(clippy::too_many_lines)] // The loop and its send thread.
fn transmit<'scope, 'env: 'scope>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    socket: &'env UdpSocket,
    config: &'env Config,
    state: &'env Plane,
    (lane, main): (&'env Lane, bool),
    stop: &AtomicBool,
    LaneParts {
        tun,
        pool,
        sending,
        hs,
        derp,
        routes,
    }: LaneParts<'env>,
) -> Result<()> {
    let mut io =
        Io::on_pool(socket, tun, config, true, pool).map_err(|e| io_error("TX pipeline", e))?;
    io.sending = sending;
    io.hs = hs;
    if let Some((handle, out)) = derp {
        io.derp = Some(handle);
        io.derp_out = Some(out);
    }
    // A new route table wakes the idle loop and send thread to release retired sockets.
    let mut publish_hooks: Vec<ermine_core::poll::Hook> = Vec::new();
    if let Some(routes) = &routes {
        io.sender.attach(Arc::clone(routes));
        let hook = lane.tx_wake.hook();
        routes.on_publish(&hook);
        publish_hooks.push(hook);
    }
    if config.send_thread() && io.pipeline.count() > 0 {
        let send_stage = Arc::new(ermine_io::pipeline::SendStage::new());
        let returns = io.pipeline.returns();
        let (send_routes, limit) = (routes.clone(), io.batch);
        let from = Arc::clone(&send_stage);
        let plane = state;
        let sending = Arc::clone(&io.sending);
        let thread = std::thread::Builder::new()
            .name("er-tx-send".into())
            .stack_size(128 * 1024)
            .spawn_scoped(scope, move || {
                // Built on its own thread: it holds raw pointers.
                let mut sender = Sender::new(ermine_core::underlay::family_of(socket)).limit(limit);
                sender.gso = config.offload != Offload::Off;
                if let Some(routes) = send_routes {
                    sender.attach(routes);
                }
                let mut counts = Stats::default();
                let mut index = 0_usize;
                let mut unpublished = 0_u32;
                while let Some(mut batch) = from.next(index, || {
                    *lock(&lane.send_stats) = counts.clone();
                    sender.refresh();
                    if from.take_release() {
                        sender.release_idle();
                    }
                }) {
                    send_stage_batch(&mut sender, &sending, &batch, plane, &mut counts);
                    batch.out.clear();
                    returns.give(index, batch);
                    index = index.wrapping_add(1);
                    unpublished += 1;
                    if unpublished == 256 {
                        unpublished = 0;
                        *lock(&lane.send_stats) = counts.clone();
                    }
                }
            })
            .map_err(|e| io_error("TX send thread", e))?;
        if let Some(routes) = &routes {
            let unpark = thread.thread().clone();
            let hook: ermine_core::poll::Hook = Arc::new(move || unpark.unpark());
            routes.on_publish(&hook);
            publish_hooks.push(hook);
        }
        io.stage = Some(TxStage {
            stage: send_stage,
            thread: thread.thread().clone(),
            next: 0,
        });
    }
    let mut report = Instant::now();
    // Counters moved since the last published copy; batches for the send stage since then
    // take one more copy, for its last counts.
    let (mut dirty, mut settle, mut staged) = (false, false, 0);
    let mut quiet = ermine_io::pages::Quiet::new(report);
    // A bare flag: the stopper also writes `tx_wake`, and the scope joins this thread.
    while !stop.load(Ordering::Relaxed) {
        if main {
            io.sync_exits(state);
        }
        let progress = io.drain(state, true)?;
        dirty |= progress;
        let now = Instant::now();
        // Before the read: a lone packet is copied once, after its send.
        if (dirty || settle) && now >= report {
            let copy = {
                let send = io.stage.as_ref().map(|_| lock(&lane.send_stats));
                send.map_or_else(|| io.stats.clone(), |send| io.stats.combined(&send))
            };
            *lock(&lane.tx_stats) = copy;
            let put = io.stage.as_ref().map_or(0, |stage| stage.next);
            settle = std::mem::replace(&mut staged, put) != put;
            report = next_publish(report, now, settle);
            dirty = false;
        }
        let read = io.outbound(state)?;
        dirty |= read;
        if !read {
            io.pipeline.spin_full();
        }
        if read || !io.pipeline.arm() {
            continue;
        }
        if io.pipeline.failed() {
            return Err(crypto_failed());
        }
        // An idle sender must not keep a retired socket open.
        io.sender.refresh();
        let now = Instant::now();
        if quiet.due(io.pipeline.submitted(), now) {
            io.release_idle();
            if let Some(stage) = &io.stage {
                stage.stage.release(&stage.thread);
            }
        }
        let room = io.pipeline.depth() < io.pipeline.capacity() && io.pipeline.has_free();
        let flags = if room || io.fq.is_some() {
            PollFlags::IN
        } else {
            PollFlags::empty()
        };
        io.watch_devices();
        let polled = if io.watch.set.is_some() {
            0
        } else {
            io.exit_tuns.len()
        };
        let exits = polled.min(MAX_EXIT_POLL);
        let mut fds: [PollFd<'_>; 3 + MAX_EXIT_POLL] = std::array::from_fn(|i| match i {
            0 => match &io.watch.set {
                Some(set) => PollFd::new(set.fd(), flags),
                None => PollFd::new(&io.tun, flags),
            },
            1 => PollFd::new(io.pipeline.wake(), PollFlags::IN),
            2 => PollFd::new(lane.tx_wake.fd(), PollFlags::IN),
            i => match io.exit_tuns.get(i - 3).filter(|exit| exit.live) {
                Some(exit) => PollFd::new(&exit.file, flags),
                None => PollFd::new(lane.tx_wake.fd(), PollFlags::IN),
            },
        });
        io.stats.polls += 1;
        // Idle: only unpublished counters have a deadline. New tables, exit devices and stops come
        // through the wake fd.
        let wait = publish_wait(dirty || settle, report, now);
        let idle = quiet.deadline().map(|at| at.saturating_duration_since(now));
        let wait = [wait, idle].into_iter().flatten().min();
        match poll(&mut fds[..3 + exits], wait.map(timespec).as_ref()) {
            Ok(_) => (),
            Err(e) if e == rustix::io::Errno::INTR => (),
            Err(e) => return Err(io_error("TX poll", e.into())),
        }
        if fds[1].revents().contains(PollFlags::IN) {
            io.pipeline.drain_wake();
        } else {
            io.pipeline.disarm();
        }
        if fds[2].revents().contains(PollFlags::IN) {
            lane.tx_wake.drain();
        }
        let read = fds[0].revents().contains(PollFlags::IN)
            || fds[3..3 + exits]
                .iter()
                .any(|fd| fd.revents().contains(PollFlags::IN));
        if read && state.rx_asleep.load(Ordering::Relaxed) {
            state.rx_asleep.store(false, Ordering::Relaxed);
            state.rx_wake().wake();
        }
    }
    *lock(&lane.tx_stats) = io.stats.clone();
    Ok(())
}
// An RX lane: the connected sockets lent to it. Control packets go to the main loop.
#[allow(clippy::too_many_lines)] // Setup, I/O and poll in one loop.
fn receive_lane<'scope, 'env: 'scope>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    socket: &'env UdpSocket,
    config: &'env Config,
    state: &'env Plane,
    (index, lane, gro): (usize, &'env Lane, bool),
    stop: &AtomicBool,
    (parts, routes): (LaneParts<'env>, &Arc<ermine_io::routes::Routes>),
) -> Result<()> {
    let mut io = Io::on_pool(socket, parts.tun, config, false, parts.pool)
        .map_err(|e| io_error("RX lane", e))?;
    io.sending = parts.sending;
    io.hs = parts.hs;
    io.sender.attach(Arc::clone(routes));
    io.lent = Some(Vec::new());
    io.stats.udp_gro = gro;
    io.choose_receiver();
    if let Some((handle, out)) = parts.derp {
        io.derp = Some(handle);
        io.derp_out = Some(out);
    }
    if config.tun_writer() {
        io.writer = Some(TunWriter::spawn(scope, config, &io, state)?);
    }
    let drain = ReceiveDrain { io: &mut io, state };
    let io = &mut *drain.io;
    let hook = lane.rx_wake.hook();
    routes.on_publish(&hook);
    let mut seen = None;
    let mut report = Instant::now();
    let mut dirty = false;
    let mut quiet = ermine_io::pages::Quiet::new(report);
    while !stop.load(Ordering::Relaxed) {
        let generation = Some(routes.generation());
        if seen != generation {
            seen = generation;
            if let Some(sources) = &mut io.lent {
                ermine_io::routes::Source::follow(index, &routes.table(), sources);
            }
            io.readable = LENT;
            io.sender.refresh();
        }
        io.switch_gro(config);
        let progress = io.drain(state, false)?;
        let progress = io.inbound(state)? || progress;
        dirty |= progress;
        let now = Instant::now();
        if dirty && now >= report {
            let mut copy = io.stats.clone();
            if let Some(writer) = &io.writer {
                copy = copy.combined(&lock(&writer.report).stats);
            }
            *lock(&lane.rx_stats) = copy;
            report = now + Duration::from_secs(1);
            dirty = false;
        }
        if !progress {
            io.pipeline.spin_full();
        }
        if progress || !io.pipeline.arm() {
            continue;
        }
        if io.pipeline.failed() {
            return Err(crypto_failed());
        }
        if let Some(error) = io.writer.as_ref().and_then(TunWriter::failed) {
            return Err(error);
        }
        if quiet.due(io.pipeline.submitted(), now) {
            io.release_idle();
        }
        let flags = if io.pipeline.depth() < io.pipeline.capacity() && io.pipeline.has_free() {
            PollFlags::IN
        } else {
            PollFlags::empty()
        };
        let sources = io.lent.as_deref().unwrap_or_default();
        let polled = 2 + sources.len().min(MAX_OPEN);
        let mut fds: [PollFd<'_>; 2 + MAX_OPEN] = std::array::from_fn(|i| match i {
            0 => PollFd::new(lane.rx_wake.fd(), PollFlags::IN),
            1 => PollFd::new(io.pipeline.wake(), PollFlags::IN),
            i => match sources.get(i - 2) {
                Some(source) => PollFd::from_borrowed_fd(source.fd(), flags),
                None => PollFd::new(lane.rx_wake.fd(), PollFlags::empty()),
            },
        });
        io.stats.polls += 1;
        let wait = dirty.then(|| report.saturating_duration_since(now));
        let idle = quiet.deadline().map(|at| at.saturating_duration_since(now));
        let wait = [wait, idle].into_iter().flatten().min();
        match poll(&mut fds[..polled], wait.map(timespec).as_ref()) {
            Ok(_) => (),
            Err(e) if e == rustix::io::Errno::INTR => (),
            Err(e) => return Err(io_error("RX lane poll", e.into())),
        }
        let mut data = false;
        for (i, fd) in fds[2..polled].iter().enumerate() {
            if !fd.revents().is_empty() {
                io.readable |= 2 << i;
                data = true;
            }
        }
        if fds[1].revents().contains(PollFlags::IN) {
            io.pipeline.drain_wake();
        } else {
            io.pipeline.disarm();
        }
        if fds[0].revents().contains(PollFlags::IN) {
            lane.rx_wake.drain();
        }
        // The main loop's ticks follow the traffic.
        if data && state.rx_asleep.load(Ordering::Relaxed) {
            state.rx_asleep.store(false, Ordering::Relaxed);
            state.rx_wake().wake();
        }
    }
    Ok(())
}
// Bit 0 of `readable` is the main socket.
const LENT: u16 = !1;

// Where the segment at `cursor` (message, offset) ends, and the cursor after it.
#[inline]
fn segment_end(
    (index, start): (usize, usize),
    segment: usize,
    total: usize,
) -> (usize, (usize, usize)) {
    let end = (start + segment).min(total);
    (
        end,
        if end == total {
            (index + 1, 0)
        } else {
            (index, end)
        },
    )
}

// What `er-hs` reads in one hold of the lock: the answer started in the tunnel of
// the peer an initiation names, or the node key when it is not the one it used.
fn hs_lookup(
    plane: &Plane,
    have: Option<&ermine_crypto::x25519::PublicKey>,
    peer: Option<&ermine_crypto::keys::NodePublicKey>,
) -> Looked {
    let mut state = lock(plane);
    let Some(e) = state.retained_mut() else {
        return Looked::Unknown;
    };
    if have != Some(&e.public) {
        return Looked::Keys(e.private.clone(), e.public);
    }
    match peer.and_then(|key| e.peers.get_mut(key)) {
        Some(peer) => Looked::Reply(peer.tunnel.begin_reply()),
        None => Looked::Unknown,
    }
}
fn spawn_handshakes<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    hs: &'scope Handshakes,
    plane: &'scope Plane,
) -> bool {
    super::handshakes::builder()
        .spawn_scoped(scope, move || {
            hs.run(&|have, peer| hs_lookup(plane, have, peer));
        })
        .inspect_err(|error| tracing::warn!("handshake thread unavailable: {error}"))
        .is_ok()
}

fn deferred_scope<'env, F, T>(work: F) -> impl FnOnce() -> T
where
    F: for<'scope> FnOnce(&'scope std::thread::Scope<'scope, 'env>) -> T,
{
    move || std::thread::scope(work)
}

fn with_exits(
    state: &Plane,
    stop: &AtomicBool,
    config: &Config,
    lifecycle: (impl FnOnce(), impl FnOnce()),
    work: impl FnOnce() -> Result<()>,
) -> Result<()> {
    with_stopped_workers(stop, lifecycle, |scope| {
        #[cfg(feature = "keenetic")]
        if ermine_keenetic::exits::configured()
            && let Err(e) = std::thread::Builder::new()
                .name("er-exits".into())
                .stack_size(256 * 1024)
                .spawn_scoped(scope, || {
                    ermine_keenetic::exits::run(
                        stop,
                        config.mtu,
                        config.offload != Offload::Off,
                        config.exit_queue(),
                        &|id, ports, inside, tun| state.attach_exit(id, ports, inside, tun),
                        &|id| state.exit_contact(id),
                    );
                })
        {
            ermine_keenetic::health::report(
                ermine_keenetic::health::Area::Exits,
                Some(format!("--keenetic-exits is off: exit thread: {e}")),
            );
        }
        #[cfg(not(feature = "keenetic"))]
        let _ = (state, config, scope);
        work()
    })
}

fn with_stopped_workers<'env, F, T>(
    stop: &AtomicBool,
    (stopping, stopped): (impl FnOnce(), impl FnOnce()),
    work: F,
) -> T
where
    F: for<'scope> FnOnce(&'scope std::thread::Scope<'scope, 'env>) -> T,
{
    struct Stopped<F: FnOnce()>(Option<F>);
    impl<F: FnOnce()> Drop for Stopped<F> {
        fn drop(&mut self) {
            if let Some(notify) = self.0.take() {
                notify();
            }
        }
    }
    let _stopped = Stopped(Some(stopped));
    std::thread::scope(|scope| {
        let _stop = Stopped(Some(|| {
            stopping();
            stop.store(true, Ordering::Release);
            #[cfg(feature = "keenetic")]
            ermine_keenetic::exits::wake();
        }));
        work(scope)
    })
}
// RX sleeps to the next tick. Events and the TX loop's exit have their own fds. Pending pings need
// reply and deadline checks. Without an eventfd, poll briefly for new ones.
fn rx_wait(to_tick: Duration, local: Option<(bool, bool)>) -> Duration {
    match local {
        Some((true, _)) => to_tick.min(Duration::from_millis(2)),
        Some((false, false)) => to_tick.min(Duration::from_millis(10)),
        _ => to_tick,
    }
}
// The least time between ticks, and the first one after a wake from idle.
const ACTIVE_TICK: Duration = Duration::from_millis(250);
// While packets move.
const TRAFFIC_TICK: Duration = Duration::from_secs(1);
// Idle, the tick follows the earliest timer, at least this often.
const IDLE_CAP: Duration = Duration::from_secs(5);
// Netcheck repeats its rounds while data went to a peer this recently.
const PEERS_ACTIVE: Duration = Duration::from_secs(45);
// Placing threads reads /proc for each of them: not for this few datagrams in a report.
const PIN_TRICKLE: u64 = 64;
fn worth_pinning(datagrams: u64, last: u64) -> bool {
    datagrams.saturating_sub(last) > PIN_TRICKLE
}
fn round_outcome(
    report: bool,
    (vpn, endpoints): (bool, bool),
    before: Option<Instant>,
    after: Option<Instant>,
) -> (bool, bool) {
    let ended = report || after != before;
    (ended || vpn || endpoints, ended)
}
// The next tick: the earliest deadline within the cap. Never sooner than `ACTIVE_TICK`, so a
// stuck timer cannot spin.
fn next_tick(now: Instant, cap: Duration, deadlines: impl IntoIterator<Item = Instant>) -> Instant {
    deadlines
        .into_iter()
        .fold(now + cap, Instant::min)
        .max(now + ACTIVE_TICK)
}
struct Finished<'a>(&'a AtomicBool, &'a Wake);
impl Drop for Finished<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
        self.1.wake();
    }
}
// Disconnect starts ordered cleanup in the process holding the ledger lock.
fn remove_added(state: &Plane) {
    if let Some(worker) = &state.netlink {
        worker.close();
    }
}
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Maps, ticks, I/O and poll in one loop.
fn receive_loop(
    io: &mut Io<'_>,
    state: &Plane,
    mailbox: &mut Mailbox,
    interface: &str,
    ifindex: u32,
    config: &Config,
    lane_done: &AtomicBool,
) -> Result<()> {
    let drain = ReceiveDrain { io, state };
    let io = &mut *drain.io;
    let mut reporter = Reporter::new(config.stats_file.as_deref());
    if let Some(driver) = io.netcheck.as_mut() {
        driver.set_tun(ifindex);
    }
    let mut tick = Instant::now();
    let mut report = tick;
    let mut maps = Refresh::default();
    let mut quiet = ermine_io::pages::Quiet::new(tick);
    let mut woken = false;
    let mut tx_copy = Stats::default();
    let mut reconcile = Reconcile::new();
    let layout = ermine_io::placement::detect();
    let mut pinner = layout.map(ermine_io::placement::Pinner::new);
    let mut rps = layout.and_then(|l| ermine_io::placement::ReceiveRps::new(l, interface));
    let mut moved = true;
    let mut idle = false;
    let mut udp_last = false;
    let mut counted = 0;
    let (mut tun_seen, mut tun_drops) = (0, super::tun_drops::TunDrops::default());
    let mut link_event = false;
    let rx_hook = state.rx_wake().hook();
    ermine_core::selection::on_change(&rx_hook);
    if let Some(derp) = &io.derp {
        derp.on_recheck(Arc::clone(&rx_hook));
    }
    loop {
        // A bare flag, as `stop` in the TX loop; `Finished` writes `rx_wake` after it.
        if lane_done.load(Ordering::Relaxed) {
            return Err(EngineError::Stopped);
        }
        let now = Instant::now();
        io.local_due(state, maps.applied.as_deref(), now);
        if now >= tick || mailbox.signaled() || woken || maps.ready() {
            woken = false;
            if refresh_with(state, mailbox, ifindex, &mut maps, |ops| {
                start_ops(state, ops, false)
            })? {
                io.applied(state, &maps, config);
                tick = now;
            }
            if now >= tick {
                // A tick this near the report makes it, or it would need one of its own.
                let reset = now + ACTIVE_TICK >= report;
                if quiet.due(io.pipeline.submitted(), now) {
                    io.release_idle();
                }
                io.follow_control(state, config);
                io.tick(state, reset)?;
                if let Some(driver) = io.netcheck.as_mut() {
                    driver.set_active(io.timers.peers_active, now);
                }
                let round_ended =
                    io.netcheck(state, maps.applied.as_ref().map(|m| &m.derp_map), now);
                if let Err(error) = io.sending.follow() {
                    tracing::warn!("underlay bind: {error}");
                }
                io.sender.refresh();
                if let Some(manager) = io.routes.as_mut() {
                    manager.tick(now, |addr| lock(state).sends_to(addr));
                }
                // Backstop: whatever poll said, read every socket.
                io.readable = u16::MAX;
                if reset || link_event {
                    link_event = false;
                    reconcile.check(state, interface, ifindex, &mut maps, now);
                }
                if reset {
                    // Copy so the TX thread never waits on the file write.
                    tx_copy.clone_from(&lock(&state.lanes[0].tx_stats));
                    for lane in &state.lanes[1..] {
                        tx_copy = tx_copy.combined(&lock(&lane.tx_stats));
                        tx_copy = tx_copy.combined(&lock(&lane.rx_stats));
                    }
                    if let Some(writer) = &io.writer {
                        tx_copy = tx_copy.combined(&lock(&writer.report).stats);
                    }
                    if tx_copy.tun_read - tun_seen >= 64 {
                        tun_seen = tx_copy.tun_read;
                        io.stats.tun_queue_drop = tun_drops.read(state, interface);
                    }
                    if let Some(rps) = rps.as_mut() {
                        let receiving = rps.tick(io.stats.udp_received, tx_copy.udp_sent);
                        if let Some(pinner) = pinner.as_mut() {
                            pinner.set_receiving(receiving);
                        }
                    }
                    let datagrams = io.stats.udp_received + tx_copy.udp_sent;
                    if let Some(pinner) = pinner.as_mut() {
                        pinner.tick(worth_pinning(datagrams, counted));
                    }
                    counted = datagrams;
                    io.report(&mut reporter, &tx_copy);
                    if let Some(local) = io.local.as_ref() {
                        local.set_drops(
                            &io.stats.drop_counters(&tx_copy),
                            io.stats.codel_marked(&tx_copy),
                        );
                        local.set_wire_packets(io.stats.wire_packets(&tx_copy));
                    }
                    io.local(state, maps.applied.as_deref(), true);
                    report = now + Duration::from_secs(1);
                }
                let netcheck = io.netcheck.as_ref().map(|d| d.next_due(now));
                let routes = io.routes.as_ref().and_then(|m| m.next_due(now));
                let file = config.stats_file.is_some().then_some(report);
                let traffic = io.timers.traffic;
                idle = !moved && !traffic;
                let cap = match (moved, traffic) {
                    (true, _) => ACTIVE_TICK,
                    (false, true) => TRAFFIC_TICK,
                    (false, false) => IDLE_CAP,
                };
                tick = next_tick(
                    now,
                    cap,
                    [
                        io.timers.at,
                        netcheck,
                        routes,
                        Some(reconcile.next_due(now, maps.owed)),
                        file,
                        traffic.then_some(report + ACTIVE_TICK),
                        round_ended.then_some(now),
                    ]
                    .into_iter()
                    .flatten(),
                );
                moved = false;
            }
        }
        let progress = io.drain(state, false)?;
        let progress = io.receive(state, &mut udp_last)? || progress;
        let progress = io.commit_handshakes(state) || progress;
        if progress {
            // Data after an idle sleep: back to the cadence of traffic. A control packet only
            // brings the tick to the timer it set.
            if std::mem::take(&mut io.data_rx) {
                tick = tick.min(now + TRAFFIC_TICK);
            }
            if let Some(at) = io.control_due.take() {
                tick = tick.min(at.max(now + ACTIVE_TICK));
            }
        } else {
            io.pipeline.spin_full();
        }
        if progress || !io.pipeline.arm() {
            continue;
        }
        if io.pipeline.failed() {
            return Err(crypto_failed());
        }
        // A dead writer may hold every batch, and then no `put` finds its error.
        if let Some(error) = io.writer.as_ref().and_then(TunWriter::failed) {
            return Err(error);
        }
        let flags = if io.pipeline.depth() < io.pipeline.capacity() && io.pipeline.has_free() {
            PollFlags::IN
        } else {
            PollFlags::empty()
        };
        let opt = |fd: Option<_>| {
            let flags = if fd.is_some() {
                PollFlags::IN
            } else {
                PollFlags::empty()
            };
            PollFd::from_borrowed_fd(fd.unwrap_or(mailbox.wake.as_fd()), flags)
        };
        let base = [
            PollFd::new(&mailbox.wake, PollFlags::IN),
            PollFd::new(&mailbox.signal, PollFlags::IN),
            PollFd::new(io.socket, flags),
            PollFd::new(io.pipeline.wake(), PollFlags::IN),
            opt(maps.wake().map(AsFd::as_fd)),
            opt(io.derp_rx.as_ref().map(|r| r.wake())),
            PollFd::new(state.rx_wake().fd(), PollFlags::IN),
            opt(io
                .local
                .as_ref()
                .and_then(super::Local::wake)
                .map(|w| w.fd().as_fd())),
            opt(io.hs.as_ref().map(|hs| hs.wake().fd().as_fd())),
        ];
        let open = io.routes.as_ref().map_or(&[][..], |m| &m.open[..]);
        let routed = BASE_FDS + open.len();
        let wait = rx_wait(
            tick.saturating_duration_since(Instant::now()),
            io.local.as_ref().map(|l| (l.busy(), l.wake().is_some())),
        );
        // Idle and asleep past the shortest tick: the TX loop wakes us for traffic, and link
        // changes for the reconcile, which the tick would otherwise check.
        let asleep = idle && wait > ACTIVE_TICK;
        let link = reconcile.watch.as_ref().filter(|_| asleep);
        let polled = routed + usize::from(link.is_some());
        let mut base = base.into_iter();
        let mut fds: [PollFd<'_>; BASE_FDS + MAX_OPEN + 1] = std::array::from_fn(|i| {
            base.next().unwrap_or_else(|| match open.get(i - BASE_FDS) {
                Some(source) => PollFd::from_borrowed_fd(source.fd(), flags),
                None => match link {
                    Some(watch) if i == routed => PollFd::new(watch, PollFlags::IN),
                    _ => PollFd::new(&mailbox.wake, PollFlags::empty()),
                },
            })
        });
        io.stats.polls += 1;
        if asleep {
            state.rx_asleep.store(true, Ordering::Release);
        }
        match poll(&mut fds[..polled], Some(&timespec(wait))) {
            Ok(_) => (),
            Err(e) if e == rustix::io::Errno::INTR => (),
            Err(e) => return Err(io_error("RX poll", e.into())),
        }
        if asleep {
            state.rx_asleep.store(false, Ordering::Relaxed);
        }
        // Errors count: a read is what clears a pending ICMP error.
        if !fds[2].revents().is_empty() {
            io.readable |= 1;
        }
        for (i, fd) in fds[BASE_FDS..routed].iter().enumerate() {
            if !fd.revents().is_empty() {
                io.readable |= 2 << i;
            }
        }
        if link.is_some() && !fds[routed].revents().is_empty() {
            link_event = true;
            tick = tick.min(Instant::now());
        }
        if fds[3].revents().contains(PollFlags::IN) {
            io.pipeline.drain_wake();
        } else {
            io.pipeline.disarm();
        }
        woken = fds[0].revents().contains(PollFlags::IN);
        if fds[5].revents().contains(PollFlags::IN)
            && let Some(ring) = &io.derp_rx
        {
            ring.drain_wake();
        }
        if fds[6].revents().contains(PollFlags::IN) {
            state.rx_wake().drain();
            moved = true;
            tick = tick.min(Instant::now());
        }
        if fds[7].revents().contains(PollFlags::IN)
            && let Some(wake) = io.local.as_ref().and_then(super::Local::wake)
        {
            wake.drain();
            // A request must not wait out the 2 ms throttle.
            io.local_at = Instant::now();
        }
        if fds[8].revents().contains(PollFlags::IN)
            && let Some(hs) = &io.hs
        {
            hs.wake().drain();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn clock_steps_are_told_from_time_passing() {
        let at = Clocks::read(Instant::now());
        let later = |wall: Duration, mono: Duration, epoch: usize| Clocks {
            epoch: at.epoch + epoch,
            wall: at.wall + wall,
            mono: at.mono + mono,
        };
        let s = Duration::from_secs;
        assert!(!at.stepped(&later(s(60), s(60), 0)));
        assert!(!at.stepped(&later(s(61), s(60), 0)));
        assert!(at.stepped(&later(s(3600), s(60), 0)));
        assert!(at.stepped(&later(s(0), s(60), 0)));
        assert!(at.stepped(&later(s(60), s(60), 1)));
        let back = Clocks {
            wall: at.wall - s(10),
            ..at
        };
        assert!(at.stepped(&back));
    }

    #[test]
    fn a_round_that_changed_nothing_still_advertises_and_ends() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(30);
        let table = [
            (false, false, false, Some(t0), Some(t0), (false, false)),
            (false, false, false, Some(t0), Some(t1), (true, true)),
            (false, false, false, None, Some(t1), (true, true)),
            (false, true, false, Some(t0), Some(t0), (true, false)),
            (false, false, true, Some(t0), Some(t0), (true, false)),
            (true, false, false, Some(t0), Some(t1), (true, true)),
            (true, false, false, Some(t0), Some(t0), (true, true)),
        ];
        for (report, vpn, endpoints, before, after, want) in table {
            assert_eq!(
                super::round_outcome(report, (vpn, endpoints), before, after),
                want,
                "{report} {vpn} {endpoints} {before:?} {after:?}"
            );
        }
    }
    use super::super::exit6::tests as exit6;
    use crate::tests::{IFINDEX, running, test_identity};
    use ermine_crypto::keys::{Export, NodePublicKey};
    use ermine_io::tun::exit_nat::tests::ones;
    use ermine_io::udp_batch::tests::injected_socket;
    use std::os::unix::net::UnixDatagram;
    use std::sync::Arc;

    #[test]
    fn flow_records_keep_exit_devices_separate() -> TestResult {
        let mut engine = super::super::Engine::new(test_identity());
        let unspecified = std::net::Ipv4Addr::UNSPECIFIED;
        let mut slot = super::super::ExitSlot::new(1, (0, u16::MAX), unspecified, None);
        slot.set(None, true, true);
        engine.exits.push(slot);
        let (_, bytes) = ermine_io::tun::offload::tests::fixture(false, false, 100);
        let packet = Packet::parse(&bytes).ok_or("packet")?;
        let now = Instant::now();
        record_flow(&mut engine, 0, &packet, now);
        record_flow(&mut engine, 1, &packet, now);
        assert!(engine.flows.contains(packet.reverse(), now));
        assert!(engine.exits[0].knows(packet.reverse(), now));
        Ok(())
    }
    fn null_tun() -> std::io::Result<File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
    }
    fn io(socket: &UdpSocket, outgoing: bool) -> std::io::Result<Io<'_>> {
        Io::new(socket, null_tun()?, &Config::default(), outgoing)
    }

    fn test_peer(
        tunnel: ermine_wg::Tunn,
        index: PeerIndex,
        endpoints: Vec<SocketAddr>,
    ) -> super::super::Peer {
        super::super::Peer {
            endpoints,
            ..super::super::Peer::new(index, tunnel)
        }
    }
    fn permit_reply(engine: &mut super::super::Engine, packet: Packet, key: NodePublicKey) {
        engine.addresses.push(packet.dst.into());
        engine.ownership.insert(packet.src, key);
        engine.flows.record(&packet.reverse(), Instant::now());
    }
    type OpenedBatch = (Box<Batch>, Vec<Vec<u8>>);
    fn open_batch(
        mut batch: Box<Batch>,
        send: &ermine_wg::Session,
        session: &Arc<ermine_wg::Session>,
        packet: &[u8],
        key: NodePublicKey,
        address: SocketAddr,
        count: usize,
    ) -> TestResult<OpenedBatch> {
        batch.count = count;
        let mut ciphertexts = Vec::new();
        for i in 0..count {
            batch.bind(i, session);
            let slot = &mut batch.slots[i];
            batch.arena.slot_mut(i)[16..16 + packet.len()].copy_from_slice(packet);
            slot.len = send
                .seal_test(1280, batch.arena.slot_mut(i), packet.len())
                .map_err(|e| format!("{e:?}"))?;
            ciphertexts.push(batch.arena.slot_mut(i)[..slot.len].to_vec());
            slot.peer = Some(key);
            slot.address = Some(address);
            slot.job = Some(Job::Open);
        }
        Ok((batch, ciphertexts))
    }
    fn assert_replays(
        tunnel: &mut ermine_wg::Tunn,
        session: &Arc<ermine_wg::Session>,
        ciphertexts: Vec<Vec<u8>>,
    ) -> TestResult {
        for mut wire in ciphertexts {
            let opened = session
                .open_unowned_at(Clock::now(), &mut wire)
                .map_err(|e| format!("{e:?}"))?;
            assert!(matches!(
                tunnel.transport_received_unowned_at(
                    Clock::now(),
                    session,
                    opened,
                    &mut wire[16..],
                ),
                TunnResult::Err(WireGuardError::DuplicateCounter)
            ));
        }
        Ok(())
    }

    fn fake(existing: &'static str) -> impl FnMut(&[Op], &mut Vec<Op>) -> Result<()> {
        move |ops, created| {
            for &op in ops {
                if !matches!(op, Op::AddAddress { prefix, .. } if prefix.to_string() == existing) {
                    created.push(op);
                }
            }
            Ok(())
        }
    }
    fn command_run(done: bool) -> std::io::Result<CommandRun> {
        let (wake, _) = rustix::pipe::pipe_with(
            rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK,
        )?;
        Ok(CommandRun {
            started: Instant::now(),
            stop: None,
            done: Arc::new(AtomicBool::new(done)),
            wake,
            thread: None,
        })
    }
    #[test]
    fn superseding_maps_preserve_the_repair_and_original_watchdog() -> TestResult {
        let (mut mailbox, mut publisher) = Mailbox::new()?;
        let shared = Plane::new(DataPlane::AwaitingMap);
        let map = crate::tests::empty_snapshot()?;
        lock(&shared).update(&map, IFINDEX, Instant::now())?;
        let mut maps = Refresh {
            applied: Some(Arc::clone(&map)),
            plain: true,
            ..Refresh::default()
        };
        let publications = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::clone(&publications);
        mailbox.on_applied(move |_| {
            observed.fetch_add(1, Ordering::Relaxed);
        });
        let run = command_run(false)?;
        let since = run.started;
        maps.run = Some((run, None));
        for _ in 0..3 {
            publisher.publish(Arc::clone(&map))?;
            assert!(refresh_with(
                &shared,
                &mut mailbox,
                IFINDEX,
                &mut maps,
                |_| panic!("replacement worker started")
            )?);
            assert_eq!(maps.run.as_ref().map(|(run, _)| run.started), Some(since));
        }
        assert_eq!(publications.load(Ordering::Relaxed), 3);
        let mut changed = Arc::unwrap_or_clone(Arc::clone(&map));
        changed.peers.push(ermine_control::Peer {
            id: 2,
            public_key: Export::<NodePublicKey>::from_bytes([2; 32]).import(),
            allowed_ips: vec!["100.64.0.2/32".parse()?],
            ..Default::default()
        });
        publisher.publish(Arc::new(changed))?;
        assert!(refresh_with(
            &shared,
            &mut mailbox,
            IFINDEX,
            &mut maps,
            |_| panic!("parallel map worker")
        )?);
        assert!(maps.deferred.is_some());
        assert_eq!(publications.load(Ordering::Relaxed), 3);
        maps.run.as_mut().ok_or("repair")?.0.started =
            since.checked_sub(Duration::from_mins(5)).ok_or("clock")?;
        assert!(
            refresh_with(&shared, &mut mailbox, IFINDEX, &mut maps, |_| panic!(
                "watchdog bypassed"
            ))
            .is_err()
        );
        assert!(matches!(*lock(&shared), DataPlane::Stopped));
        Ok(())
    }

    #[test]
    fn map_commands_wait_for_repair_completion_and_then_publish() -> TestResult {
        let (mut mailbox, _publisher) = Mailbox::new()?;
        let map = crate::tests::empty_snapshot()?;
        let shared = Plane::new(DataPlane::AwaitingMap);
        lock(&shared).update(&map, IFINDEX, Instant::now())?;
        let observed = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&observed);
        mailbox.on_applied(move |_| {
            flag.store(true, Ordering::Relaxed);
        });
        let mut maps = Refresh {
            run: Some((command_run(true)?, None)),
            deferred: Some((vec![Op::LinkUp { ifindex: IFINDEX }], Arc::clone(&map))),
            applied: Some(map),
            plain: true,
            ..Refresh::default()
        };
        let mut calls = 0;
        refresh_with(&shared, &mut mailbox, IFINDEX, &mut maps, |ops| {
            calls += 1;
            assert_eq!(ops, [Op::LinkUp { ifindex: IFINDEX }]);
            command_run(true).map_err(|error| io_error("command", error))
        })?;
        assert_eq!(calls, 1);
        assert!(observed.load(Ordering::Relaxed));
        assert!(maps.run.is_none() && maps.deferred.is_none());
        Ok(())
    }

    #[test]
    fn a_same_map_after_a_run_still_publishes_the_full_one() -> TestResult {
        for moves in [false, true] {
            let (mut mailbox, _publisher) = Mailbox::new()?;
            let mut first = Arc::unwrap_or_clone(crate::tests::empty_snapshot()?);
            first.peers.push(crate::tests::route_peer(
                2,
                [2; 32],
                vec!["100.64.0.2/32".parse()?],
            ));
            let first = Arc::new(first);
            let shared = Plane::new(DataPlane::AwaitingMap);
            lock(&shared).update(&first, IFINDEX, Instant::now())?;
            let published = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = Arc::clone(&published);
            mailbox.on_applied(move |_| {
                count.fetch_add(1, Ordering::Relaxed);
            });
            mailbox.on_paths(|_| ());
            let mut second = (*first).clone();
            if moves {
                second.peers[0].endpoints = vec!["192.0.2.9:41641".parse()?];
            }
            let mut maps = Refresh {
                run: Some((command_run(true)?, Some(Arc::clone(&first)))),
                pending: Some(Arc::new(second)),
                applied: Some(first),
                plain: true,
                unpublished: true,
                ..Refresh::default()
            };
            refresh_with(&shared, &mut mailbox, IFINDEX, &mut maps, |_| {
                panic!("the second map runs no ops")
            })?;
            assert_eq!(published.load(Ordering::Relaxed), 1, "{moves}");
            assert!(!maps.unpublished);
            assert_eq!(maps.logged.map(|c| c.1), Some(1), "{moves}");
        }
        Ok(())
    }

    #[test]
    fn a_map_with_a_duplicate_key_is_always_a_full_commit() -> TestResult {
        for twin in [false, true] {
            let (mut mailbox, mut publisher) = Mailbox::new()?;
            let mut first = Arc::unwrap_or_clone(crate::tests::empty_snapshot()?);
            first.peers.push(crate::tests::route_peer(
                2,
                [2; 32],
                vec!["100.64.0.2/32".parse()?],
            ));
            if twin {
                first.peers.push(crate::tests::route_peer(
                    3,
                    [2; 32],
                    vec!["100.64.0.3/32".parse()?],
                ));
            }
            let mut second = first.clone();
            second.peers[0].endpoints = vec!["192.0.2.9:41641".parse()?];
            assert_eq!(crate::plain(&first), !twin);
            assert_eq!(
                crate::delta::delta(&first, &second),
                crate::delta::Delta::Paths(vec![0])
            );
            let counts = Arc::new((
                std::sync::atomic::AtomicUsize::new(0),
                std::sync::atomic::AtomicUsize::new(0),
            ));
            let (full, paths) = (Arc::clone(&counts), Arc::clone(&counts));
            mailbox.on_applied(move |_| {
                full.0.fetch_add(1, Ordering::Relaxed);
            });
            mailbox.on_paths(move |_| {
                paths.1.fetch_add(1, Ordering::Relaxed);
            });
            let shared = Plane::new(DataPlane::AwaitingMap);
            let installed = Arc::new(Mutex::new(Installed::default()));
            let mut maps = Refresh::default();
            for map in [first, second] {
                publisher.publish(Arc::new(map))?;
                settle(&shared, &mut mailbox, &mut maps, |ops| {
                    let installed = Arc::clone(&installed);
                    CommandRun::spawn(move || {
                        apply_ops_with(&ops, &mut ermine_core::small::lock(&installed), fake(""))
                    })
                })?;
            }
            assert_eq!(maps.plain, !twin);
            let seen = (
                counts.0.load(Ordering::Relaxed),
                counts.1.load(Ordering::Relaxed),
            );
            assert_eq!(seen, if twin { (2, 0) } else { (1, 1) });
        }
        Ok(())
    }

    #[test]
    fn failed_tun_write_releases_aggregate() -> TestResult {
        let (_, bytes) = ermine_io::tun::offload::tests::fixture(false, false, 100);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let read_only = std::fs::File::open("/dev/null")?;
        let mut io = Io::new(&socket, read_only, &Config::default(), false)?;
        let plane = Plane::new(DataPlane::AwaitingMap);
        let now = Instant::now();
        io.push_gro(
            &bytes,
            &plane,
            (plane.generation(), None),
            0,
            0..bytes.len(),
            now,
        )?;
        assert!(io.flush_tun(&bytes, &plane, now).is_err());
        assert!(io.gro.is_empty());
        Ok(())
    }

    #[test]
    fn shutdown_does_not_join_a_stalled_predecessor() -> TestResult {
        let (entered, started) = std::sync::mpsc::sync_channel(1);
        let (release, stalled) = std::sync::mpsc::sync_channel(1);
        let run = CommandRun::spawn(move || {
            let _ = entered.send(());
            let _ = stalled.recv_timeout(Duration::from_secs(10));
            Ok(())
        })?;
        started.recv_timeout(Duration::from_secs(10))?;
        drop(run);
        let (done, finished) = std::sync::mpsc::sync_channel(1);
        let shutdown = std::thread::spawn(move || {
            let state = Plane::new(DataPlane::Stopped);
            remove_added(&state);
            let _ = done.send(());
        });
        let prompt = finished.recv_timeout(Duration::from_secs(5)).is_ok();
        release.send(())?;
        shutdown.join().map_err(|_| "shutdown panicked")?;
        assert!(
            prompt,
            "shutdown joined cleanup behind a stalled netlink send"
        );
        Ok(())
    }

    #[test]
    fn exit_cleanup_uses_the_live_helper_before_stop_notification() {
        for fail in [false, true] {
            let stop = AtomicBool::new(false);
            let helper_live = AtomicBool::new(true);
            let cleaned = AtomicBool::new(false);
            let grace_started = AtomicBool::new(false);
            let result = with_stopped_workers(
                &stop,
                (
                    || grace_started.store(true, Ordering::Release),
                    || helper_live.store(false, Ordering::Release),
                ),
                |scope| {
                    scope.spawn(|| {
                        while !stop.load(Ordering::Acquire) {
                            std::thread::yield_now();
                        }
                        assert!(grace_started.load(Ordering::Acquire));
                        assert!(helper_live.load(Ordering::Acquire));
                        cleaned.store(true, Ordering::Release);
                    });
                    if fail { Err(()) } else { Ok(()) }
                },
            );
            assert_eq!(result.is_err(), fail);
            assert!(cleaned.load(Ordering::Acquire));
            assert!(!helper_live.load(Ordering::Acquire));
        }
    }

    #[test]
    fn forwarding_stop_waits_for_every_scoped_packet_worker() -> TestResult {
        let (entered, running) = std::sync::mpsc::sync_channel(1);
        let (release, gate) = std::sync::mpsc::sync_channel(1);
        let (notify, stopped) = std::sync::mpsc::sync_channel(1);
        let done = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&done);
        let driver = std::thread::spawn(move || {
            let state = Plane::new(DataPlane::Stopped);
            let stop = AtomicBool::new(false);
            let work = deferred_scope(|scope| {
                scope.spawn(move || {
                    let _ = entered.send(());
                    let _ = gate.recv_timeout(Duration::from_secs(30));
                    done.store(true, Ordering::Release);
                });
                Ok(())
            });
            with_exits(
                &state,
                &stop,
                &Config::default(),
                (
                    || {},
                    || {
                        assert!(
                            seen.load(Ordering::Acquire),
                            "packet worker still forwarding at stop acknowledgement"
                        );
                        let _ = notify.send(());
                    },
                ),
                work,
            )
        });
        running.recv_timeout(Duration::from_secs(10))?;
        assert!(stopped.recv_timeout(Duration::from_millis(30)).is_err());
        release.send(())?;
        stopped.recv_timeout(Duration::from_secs(10))?;
        driver.join().map_err(|_| "driver panicked")??;
        Ok(())
    }

    #[test]
    fn send_stage_drops_a_batch_from_an_older_map() -> TestResult {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let peer = UdpSocket::bind("127.0.0.1:0")?;
        peer.set_nonblocking(true)?;
        let mut sender = Sender::new(ermine_core::underlay::family_of(&socket));
        let mut stats = Stats::default();
        let mut pipeline = Pipeline::sized(0, "test", false)?;
        let mut batch = pipeline.take().ok_or("no batch")?;
        let bytes = [7_u8; 32];
        batch.arena.slot_mut(0)[..32].copy_from_slice(&bytes);
        sender.queue_ref(batch.arena.bytes(), 0..32, peer.local_addr()?, &mut stats);
        assert!(sender.take_borrowed(&mut batch.out));
        let plane = Plane::new(DataPlane::AwaitingMap);
        batch.generation = plane.generation();
        plane.bump();
        let sending = ermine_core::underlay::ManagedSocket::new(socket.try_clone()?);

        send_stage_batch(&mut sender, &sending, &batch, &plane, &mut stats);
        assert_eq!(stats.policy_drop, 1);
        let mut got = [0_u8; 64];
        assert!(peer.recv(&mut got).is_err());

        batch.generation = plane.generation();
        send_stage_batch(&mut sender, &sending, &batch, &plane, &mut stats);
        assert_eq!(stats.policy_drop, 1);
        peer.set_nonblocking(false)?;
        peer.set_read_timeout(Some(Duration::from_secs(10)))?;
        assert_eq!(peer.recv(&mut got)?, bytes.len());
        Ok(())
    }
    #[test]
    fn ledger_records_only_accepted_adds_and_guards_deletes() -> TestResult {
        let mut installed = Installed::default();
        let add = |p: &str| -> TestResult<Op> {
            Ok(Op::AddAddress {
                prefix: p.parse()?,
                ifindex: IFINDEX,
            })
        };
        let ours = add("100.100.100.100/32")?;
        let theirs = add("100.64.0.1/32")?;
        apply_ops_with(&[ours, theirs], &mut installed, fake("100.64.0.1/32"))?;
        assert_eq!(installed.addresses.len(), 1);
        let mut sent = Vec::new();
        let del = Op::DelAddress {
            prefix: "100.64.0.1/32".parse()?,
            ifindex: IFINDEX,
        };
        apply_ops_with(&[del], &mut installed, |ops, _| {
            sent.extend_from_slice(ops);
            Ok(())
        })?;
        assert_eq!(sent.len(), 0);
        let teardown = installed.teardown(IFINDEX);
        assert_eq!(
            teardown,
            vec![Op::DelAddress {
                prefix: "100.100.100.100/32".parse()?,
                ifindex: IFINDEX
            }]
        );
        apply_ops_with(&teardown, &mut installed, fake(""))?;
        assert_eq!(installed.teardown(IFINDEX).len(), 0);
        Ok(())
    }
    #[test]
    fn failed_deletes_stay_in_the_ledger() -> TestResult {
        let mut installed = Installed::default();
        let add = |p: &str| -> TestResult<Op> {
            Ok(Op::AddAddress {
                prefix: p.parse()?,
                ifindex: IFINDEX,
            })
        };
        apply_ops_with(
            &[add("100.100.100.1/32")?, add("100.100.100.2/32")?],
            &mut installed,
            fake(""),
        )?;
        let teardown = installed.teardown(IFINDEX);
        assert_eq!(teardown.len(), 2);
        let result = apply_ops_with(&teardown, &mut installed, |_, _| Err(EngineError::Shutdown));
        assert!(result.is_err());
        assert_eq!(installed.addresses.len(), 2);
        let first = teardown[0];
        let result = apply_ops_with(&teardown, &mut installed, |_, done| {
            done.push(first);
            Err(EngineError::Shutdown)
        });
        assert!(result.is_err());
        assert_eq!(installed.teardown(IFINDEX), vec![teardown[1]]);
        Ok(())
    }
    #[test]
    fn accepted_ops_rewrite_the_ledger_file() -> TestResult {
        let dir = ermine_core::testing::TempDir::new("io")?;
        let path = dir.join("ledger");
        let mut installed = Installed {
            store: Some((path.clone(), "t0".into())),
            ..Installed::default()
        };
        let prefix: ipnet::IpNet = "100.100.100.100/32".parse()?;
        let add = Op::AddAddress {
            prefix,
            ifindex: IFINDEX,
        };
        let recorded = || {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            text.contains("iface t0") && text.contains("addr 100.100.100.100/32")
        };
        let mut intent = false;
        apply_ops_with(&[add], &mut installed, |ops, done| {
            intent = recorded();
            done.extend_from_slice(ops);
            Ok(())
        })?;
        assert!(intent, "the kernel got an address with no cleanup intent");
        assert!(recorded());
        let del = Op::DelAddress {
            prefix,
            ifindex: IFINDEX,
        };
        apply_ops_with(&[del], &mut installed, fake(""))?;
        assert!(!path.exists());
        Ok(())
    }
    #[test]
    fn an_address_change_applies_live_and_keeps_ndms_address() -> TestResult {
        let (mut mailbox, mut publisher) = Mailbox::new()?;
        let mut first = Arc::unwrap_or_clone(crate::tests::empty_snapshot()?);
        first.addresses = vec!["100.64.0.1/32".parse()?, "100.64.0.9/32".parse()?];
        let mut changed = first.clone();
        publisher.publish(Arc::new(first))?;
        let shared = Plane::new(DataPlane::AwaitingMap);
        let installed = Arc::new(Mutex::new(Installed::default()));
        let mut maps = Refresh::default();
        settle(&shared, &mut mailbox, &mut maps, |ops| {
            let installed = Arc::clone(&installed);
            CommandRun::spawn(move || {
                apply_ops_with(
                    &ops,
                    &mut ermine_core::small::lock(&installed),
                    fake("100.64.0.1/32"),
                )
            })
        })?;
        changed.addresses = vec!["100.64.0.2/32".parse()?];
        publisher.publish(Arc::new(changed))?;
        let applied = Arc::new(Mutex::new(Vec::new()));
        settle(&shared, &mut mailbox, &mut maps, |ops| {
            let (installed, applied) = (Arc::clone(&installed), Arc::clone(&applied));
            CommandRun::spawn(move || {
                applied
                    .lock()
                    .map_err(|_| EngineError::Stopped)?
                    .extend(ops.clone());
                apply_ops_with(&ops, &mut ermine_core::small::lock(&installed), fake(""))
            })
        })?;
        let applied = applied.lock().map_err(|_| "poisoned")?.clone();
        let add = Op::AddAddress {
            prefix: "100.64.0.2/32".parse()?,
            ifindex: IFINDEX,
        };
        assert!(applied.contains(&add), "{applied:?}");
        assert!(!matches!(*lock(&shared), DataPlane::Stopped));
        assert_eq!(
            ermine_core::small::lock(&installed).teardown(IFINDEX),
            vec![Op::DelAddress {
                prefix: "100.64.0.2/32".parse()?,
                ifindex: IFINDEX
            }]
        );
        Ok(())
    }
    // On a Keenetic ndm writes the moved address first: the kernel add waits for it, the
    // address reconcile too, and what ndm added is not ours.
    #[test]
    fn a_moved_address_waits_for_ndms_write() -> TestResult {
        let (mut mailbox, mut publisher) = Mailbox::new()?;
        let mut first = Arc::unwrap_or_clone(crate::tests::empty_snapshot()?);
        first.addresses = vec!["100.64.0.1/32".parse()?];
        let mut changed = first.clone();
        publisher.publish(Arc::new(first))?;
        let shared = Plane::new(DataPlane::AwaitingMap);
        let installed = Arc::new(Mutex::new(Installed::default()));
        let mut maps = Refresh::default();
        let run = |applied: &Arc<Mutex<Vec<Op>>>, existing: &'static str| {
            let (installed, applied) = (Arc::clone(&installed), Arc::clone(applied));
            move |ops: Ops| {
                let (installed, applied) = (Arc::clone(&installed), Arc::clone(&applied));
                CommandRun::spawn(move || {
                    applied
                        .lock()
                        .map_err(|_| EngineError::Stopped)?
                        .extend(ops.clone());
                    apply_ops_with(
                        &ops,
                        &mut ermine_core::small::lock(&installed),
                        fake(existing),
                    )
                })
            }
        };
        let applied = Arc::new(Mutex::new(Vec::new()));
        settle(&shared, &mut mailbox, &mut maps, run(&applied, ""))?;
        assert!(!maps.owed);
        crate::NDM_SHOWN.set(Some(false));
        changed.addresses = vec!["100.64.0.2/32".parse()?];
        publisher.publish(Arc::new(changed))?;
        let applied = Arc::new(Mutex::new(Vec::new()));
        settle(&shared, &mut mailbox, &mut maps, run(&applied, ""))?;
        let (old, new) = ("100.64.0.1/32".parse()?, "100.64.0.2/32".parse()?);
        let add = |prefix| Op::AddAddress {
            prefix,
            ifindex: IFINDEX,
        };
        let del = Op::DelAddress {
            prefix: old,
            ifindex: IFINDEX,
        };
        assert_eq!(*applied.lock().map_err(|_| "poisoned")?, []);
        assert!(maps.owed);
        let now = Instant::now();
        let (ops, held) = reconcile_ops_at(&shared, IFINDEX, now, true);
        assert!(held && !ops.contains(&add(new)), "{ops:?}");
        assert_eq!(
            reconcile_ops_at(&shared, IFINDEX, now, false),
            (vec![], true)
        );
        crate::NDM_SHOWN.set(Some(true));
        let (ops, held) = reconcile_ops_at(&shared, IFINDEX, now, false);
        assert_eq!((ops.clone(), held), (vec![del, add(new)], false));
        // That run failed: the retry still removes the old address.
        assert_eq!(reconcile_ops_at(&shared, IFINDEX, now, true).0[0], del);
        apply_ops_with(
            &ops,
            &mut ermine_core::small::lock(&installed),
            fake("100.64.0.2/32"),
        )?;
        assert_eq!(
            ermine_core::small::lock(&installed).teardown(IFINDEX),
            vec![]
        );
        assert!(!reconcile_ops_at(&shared, IFINDEX, now, true).1);
        if let Some(e) = lock(&shared).retained_mut() {
            e.owed = Some(now);
        }
        crate::NDM_SHOWN.set(Some(false));
        assert!(reconcile_ops_at(&shared, IFINDEX, now + Duration::from_secs(9), false).1);
        let late = now + Duration::from_secs(10);
        assert_eq!(
            reconcile_ops_at(&shared, IFINDEX, late, false),
            (vec![del, add(new)], false)
        );
        assert!(owed_due(true, true, false, now, now));
        assert!(!owed_due(true, true, false, now, now + OWED_POLL));
        assert!(!owed_due(true, true, true, now, now));
        assert!(!owed_due(true, false, false, now, now));
        assert!(!owed_due(false, true, false, now, now));
        let mut rc = Reconcile::new();
        rc.next = now + RECONCILE;
        rc.owed_at = now + OWED_POLL;
        if rc.watch.is_some() {
            assert_eq!(rc.next_due(now, true), now + OWED_POLL);
            assert_eq!(rc.next_due(now, false), now + RECONCILE);
        }
        Ok(())
    }
    // ndm's write takes the device's first labelled address, so our old /32 goes before the map is
    // published.
    #[test]
    fn beside_ndms_copy_the_old_address_goes_before_ndm_writes() -> TestResult {
        let (mut mailbox, mut publisher) = Mailbox::new()?;
        let mut first = Arc::unwrap_or_clone(crate::tests::empty_snapshot()?);
        first.addresses = vec!["100.64.0.1/32".parse()?, "fd7a:115c:a1e0::1/128".parse()?];
        let mut changed = first.clone();
        changed.addresses = vec!["100.64.0.2/32".parse()?, "fd7a:115c:a1e0::2/128".parse()?];
        let shared = Plane::new(DataPlane::AwaitingMap);
        let installed = Arc::new(Mutex::new(Installed::default()));
        let mut maps = Refresh::default();
        let applied = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (ran, at) = (Arc::clone(&applied), Arc::clone(&seen));
        mailbox.on_applied(move |_| {
            lock(&at).push(lock(&ran).clone());
        });
        crate::NDM_SHOWN.set(Some(false));
        crate::NDM_COPIES.set(true);
        let del = |s: &str| -> TestResult<Op> {
            Ok(Op::DelAddress {
                prefix: s.parse()?,
                ifindex: IFINDEX,
            })
        };
        let add = |s: &str| -> TestResult<Op> {
            Ok(Op::AddAddress {
                prefix: s.parse()?,
                ifindex: IFINDEX,
            })
        };
        for (n, map) in [first, changed].into_iter().enumerate() {
            if n == 1 {
                applied.lock().map_err(|_| "poisoned")?.clear();
            }
            publisher.publish(Arc::new(map))?;
            settle(&shared, &mut mailbox, &mut maps, |ops| {
                let (installed, applied) = (Arc::clone(&installed), Arc::clone(&applied));
                CommandRun::spawn(move || {
                    applied
                        .lock()
                        .map_err(|_| EngineError::Stopped)?
                        .extend(ops.clone());
                    apply_ops_with(&ops, &mut ermine_core::small::lock(&installed), fake(""))
                })
            })?;
        }
        let old = del("100.64.0.1/32")?;
        assert_eq!(*applied.lock().map_err(|_| "poisoned")?, [old]);
        let seen = seen.lock().map_err(|_| "poisoned")?;
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1], [old]);
        assert!(maps.owed);
        let now = Instant::now();
        assert_eq!(
            reconcile_ops_at(&shared, IFINDEX, now, false),
            (vec![], true)
        );
        crate::NDM_SHOWN.set(Some(true));
        assert_eq!(
            reconcile_ops_at(&shared, IFINDEX, now, false),
            (
                vec![
                    del("fd7a:115c:a1e0::1/128")?,
                    add("100.64.0.2/32")?,
                    add("fd7a:115c:a1e0::2/128")?
                ],
                false
            )
        );
        Ok(())
    }
    #[test]
    fn the_owed_poll_frees_the_address_once_ndm_wrote_it() -> TestResult {
        let (mut mailbox, mut publisher) = Mailbox::new()?;
        let mut first = Arc::unwrap_or_clone(crate::tests::empty_snapshot()?);
        first.addresses = vec!["100.64.0.1/32".parse()?];
        let mut changed = first.clone();
        changed.addresses = vec!["100.64.0.2/32".parse()?];
        let shared = Plane::new(DataPlane::AwaitingMap);
        let installed = Arc::new(Mutex::new(Installed::default()));
        let mut maps = Refresh::default();
        crate::NDM_SHOWN.set(Some(false));
        for map in [first, changed] {
            publisher.publish(Arc::new(map))?;
            settle(&shared, &mut mailbox, &mut maps, |ops| {
                let installed = Arc::clone(&installed);
                CommandRun::spawn(move || {
                    apply_ops_with(&ops, &mut ermine_core::small::lock(&installed), fake(""))
                })
            })?;
        }
        assert!(maps.owed && !maps.readdressed);
        let mut rc = Reconcile::new();
        let now = Instant::now();
        rc.owed_at = now;
        rc.check(&shared, "ermine-none", IFINDEX, &mut maps, now);
        assert!(maps.owed && !maps.readdressed);
        assert_eq!(rc.next_due(now, maps.owed), now + OWED_POLL);
        crate::NDM_SHOWN.set(Some(true));
        let later = now + OWED_POLL;
        rc.check(&shared, "ermine-none", IFINDEX, &mut maps, later);
        assert!(!maps.owed && maps.readdressed);
        assert!(!reconcile_ops_at(&shared, IFINDEX, later, true).1);
        maps.run = Some((CommandRun::spawn(|| Ok(()))?, None));
        settle(&shared, &mut mailbox, &mut maps, |_| {
            Err(EngineError::Stopped)
        })?;
        assert!(maps.run.is_none() && !maps.readdressed);
        Ok(())
    }
    #[test]
    fn the_queue_length_is_set_between_periods_only_when_it_can_be() {
        assert!(queue_due(1000, true, false, true, || Some(4096)));
        assert!(queue_due(128, true, false, true, || Some(150)));
        assert!(!queue_due(128, true, false, true, || Some(128)));
        assert!(!queue_due(128, true, false, true, || None));
        let asked = std::cell::Cell::new(0);
        let live = || {
            asked.set(asked.get() + 1);
            Some(150)
        };
        assert!(!queue_due(0, true, false, true, live));
        assert!(!queue_due(128, false, false, true, live));
        assert!(!queue_due(128, true, true, true, live));
        assert!(!queue_due(128, true, false, false, live));
        assert_eq!(asked.get(), 0);
    }
    #[test]
    fn reconcile_sets_the_wanted_length() {
        let mut shared = Plane::new(DataPlane::AwaitingMap);
        let mut rc = Reconcile::new();
        let now = Instant::now();
        assert_eq!(
            rc.queue_op(&shared, IFINDEX, (true, false), now, || Some(500)),
            None
        );
        shared.tun_queue = 777;
        let set = Some(Op::LinkTxQueueLen {
            ifindex: IFINDEX,
            len: 777,
        });
        let op = |rc: &mut Reconcile, at, live| {
            rc.queue_op(&shared, IFINDEX, (true, false), at, || live)
        };
        assert_eq!(op(&mut rc, now, Some(500)), set);
        assert_eq!(op(&mut rc, now, Some(777)), None);
        assert_eq!(
            rc.queue_op(&shared, IFINDEX, (false, false), now, || Some(1)),
            None
        );
        assert_eq!(
            rc.queue_op(&shared, IFINDEX, (true, true), now, || Some(1)),
            None
        );
        rc.finished(true, now);
        assert_eq!(op(&mut rc, now, Some(4096)), None);
        assert_eq!(op(&mut rc, now + Duration::from_secs(2), Some(4096)), set);
    }
    #[test]
    fn a_length_that_does_not_stick_is_set_less_and_less_often() {
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        let mut r = Resets::default();
        assert_eq!(r.set(at(0)), Duration::ZERO);
        assert_eq!(r.set(at(1)), Duration::ZERO);
        let mut second = 2;
        let mut waits = Vec::new();
        for _ in 0..7 {
            let wait = r.set(at(second)).as_secs();
            waits.push(wait);
            second += wait;
        }
        assert_eq!(waits, [2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(r.set(at(second + 59)).as_secs(), 60);
        assert_eq!(r.set(at(second + 59 + 120)), Duration::ZERO);
    }
    #[test]
    fn a_link_ndm_recreates_now_and_then_is_no_fight() {
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        let mut r = Resets::default();
        for i in 0..50 {
            assert_eq!(r.set(at(i * 120)), Duration::ZERO, "set {i}");
        }
        let mut r = Resets::default();
        r.set(at(0));
        r.set(at(9));
        assert_eq!(r.set(at(18)).as_secs(), 2);
        let mut r = Resets::default();
        r.set(at(0));
        r.set(at(10));
        assert_eq!(r.set(at(20)), Duration::ZERO);
    }
    #[test]
    fn a_length_that_does_not_stick_is_held() {
        let mut shared = Plane::new(DataPlane::AwaitingMap);
        shared.tun_queue = 128;
        let mut rc = Reconcile::new();
        let base = Instant::now();
        let at = |s| base + Duration::from_secs(s);
        let op = |rc: &mut Reconcile, s| {
            rc.queue_op(&shared, IFINDEX, (true, false), at(s), || Some(150))
        };
        assert!(op(&mut rc, 0).is_some() && op(&mut rc, 1).is_some());
        assert!(op(&mut rc, 2).is_some());
        assert!(op(&mut rc, 3).is_none());
        assert!(op(&mut rc, 4).is_some());
        assert!(op(&mut rc, 5).is_none() && op(&mut rc, 7).is_none());
    }
    #[test]
    fn the_queue_is_set_between_periods_and_with_owed_addresses() {
        let mut shared = Plane::new(DataPlane::AwaitingMap);
        shared.tun_queue = 777;
        let set = Some(vec![Op::LinkTxQueueLen {
            ifindex: IFINDEX,
            len: 777,
        }]);
        let mut rc = Reconcile::new();
        let mut maps = Refresh::default();
        let now = Instant::now();
        let up = (true, false);
        assert_eq!(
            rc.due_ops(&shared, IFINDEX, &mut maps, up, now, || Some(4096)),
            set
        );
        assert_eq!(
            rc.due_ops(&shared, IFINDEX, &mut maps, up, now, || Some(777)),
            None
        );
        let mut rc = Reconcile::new();
        let mut maps = Refresh {
            owed: true,
            ..Refresh::default()
        };
        let now = Instant::now();
        rc.owed_at = now;
        assert_eq!(
            rc.due_ops(&shared, IFINDEX, &mut maps, up, now, || Some(4096)),
            set
        );
        assert_eq!(rc.owed_at, now + OWED_POLL);
        let queue = Op::LinkTxQueueLen {
            ifindex: IFINDEX,
            len: 777,
        };
        let link = Op::LinkUp { ifindex: IFINDEX };
        assert!(queue_only(&[queue]));
        assert!(!queue_only(&[link, queue]) && !queue_only(&[link]) && !queue_only(&[]));
        rc.start(&shared, vec![link, queue], &mut maps, now);
        assert!(!maps.queue_run && maps.run.is_none());
        rc.start(&shared, vec![queue], &mut maps, now);
        assert!(maps.queue_run);
    }
    #[test]
    fn a_repair_is_named_by_what_it_sets() {
        assert_eq!(repair_name(true), "tun-queue");
        assert_eq!(repair_name(false), "route reconcile");
    }
    // A poll time in the past would make the loop tick at its active cadence.
    #[test]
    fn an_owed_address_that_cannot_be_looked_at_waits_a_period() -> TestResult {
        let shared = Plane::new(DataPlane::AwaitingMap);
        let mut maps = Refresh {
            run: Some((CommandRun::spawn(|| Ok(()))?, None)),
            owed: true,
            ..Refresh::default()
        };
        let mut rc = Reconcile::new();
        let now = Instant::now();
        rc.owed_at = now;
        rc.check(&shared, "ermine-none", IFINDEX, &mut maps, now);
        assert!(maps.owed && maps.run.is_some());
        assert_eq!(rc.next_due(now, true), now + OWED_POLL);
        Ok(())
    }
    #[test]
    fn reconcile_keeps_events_while_down_and_reapplies_on_link_up() {
        let mut rc = Reconcile::new();
        rc.watch = None;
        let t0 = Instant::now();
        rc.next = t0 + Duration::from_secs(60);
        assert!(!rc.due(true, false, false, t0));
        assert!(!rc.due(false, false, false, t0));
        assert!(!rc.due(false, true, false, t0));
        assert!(rc.dirty);
        assert!(!rc.due(false, false, false, t0));
        assert!(rc.due(true, false, false, t0));
        assert!(!rc.dirty);
        assert!(!rc.due(true, false, false, t0));
        assert_eq!(rc.next, t0 + RECONCILE);
        assert!(rc.due(true, true, false, t0));
        assert!(rc.due(true, false, false, t0 + RECONCILE));
    }
    #[test]
    fn reconcile_busy_run_defers_link_up_instead_of_dropping_it() {
        let mut rc = Reconcile::new();
        rc.watch = None;
        let t0 = Instant::now();
        rc.next = t0 + Duration::from_secs(60);
        assert!(!rc.due(false, false, false, t0));
        assert!(!rc.due(true, false, true, t0));
        assert!(rc.due(true, false, false, t0));
        assert!(!rc.due(true, true, true, t0));
        assert!(rc.due(true, false, false, t0));
    }
    #[test]
    fn failed_repairs_retry_with_bounded_backoff() {
        let mut rc = Reconcile::new();
        let now = Instant::now();
        rc.finished(true, now);
        assert!(!rc.due(true, true, false, now + Duration::from_secs(1)));
        assert!(rc.due(true, false, false, now + Duration::from_secs(2)));
        for _ in 0..10 {
            rc.finished(true, now);
        }
        assert_eq!(rc.backoff, RECONCILE);
        rc.finished(false, now);
        assert_eq!(rc.backoff, Duration::from_secs(2));
    }

    #[test]
    fn a_repair_sends_only_the_routes_that_are_missing() -> TestResult {
        let op = |prefix: &str, ifindex| -> std::result::Result<Op, ipnet::AddrParseError> {
            let prefix = prefix.parse()?;
            Ok(Op::RouteReplace { prefix, ifindex })
        };
        let entry = |prefix: &str, oif| -> std::result::Result<RouteEntry, ipnet::AddrParseError> {
            let prefix = prefix.parse()?;
            let table = netlink::tunnel_table(prefix);
            Ok(RouteEntry {
                prefix,
                table,
                rtn: 1,
                oif,
                metric: 1024,
                source: None,
            })
        };
        let address = Op::AddAddress {
            prefix: "100.64.0.1/32".parse()?,
            ifindex: 7,
        };
        let (kept, moved) = (op("100.64.0.2/32", 7)?, op("100.64.0.3/32", 7)?);
        let (gone, v6) = (op("10.0.0.0/8", 7)?, op("fd7a:115c:a1e0::2/128", 7)?);
        let lan = op("192.168.1.0/24", 7)?;
        let ops = vec![address, kept, moved, gone, lan, v6];
        let mut throw = entry("192.168.1.0/24", 0)?;
        throw.rtn = 9;
        let mut blocked = entry("10.0.0.0/8", 7)?;
        blocked.rtn = 7;
        let there = [
            entry("100.64.0.2/32", 7)?,
            entry("100.64.0.3/32", 8)?,
            blocked,
            throw,
        ];
        let dump = |family| match family {
            netlink::AF_INET => Ok(there.to_vec()),
            _ => Err(std::io::ErrorKind::TimedOut.into()),
        };
        assert_eq!(missing(ops, dump), [address, moved, gone, v6]);
        Ok(())
    }
    #[test]
    fn queued_crypto_rechecks_routes_sessions_and_deadline() -> TestResult {
        for revocation in 0..10 {
            let (a, _b) = ermine_io::pipeline::tests::pair()?;
            let session = a.transport_sender().ok_or("session")?;
            let identity = test_identity();
            let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
            let other = Export::<NodePublicKey>::from_bytes([3; 32]).import();
            let mut engine = super::super::Engine::new(identity);
            let (_, bytes) = ermine_io::tun::offload::tests::fixture(false, false, 100);
            let packet = Packet::parse(&bytes).ok_or("packet")?;
            engine.addresses.push(packet.src.into());
            if revocation >= 6 {
                let unspecified = std::net::Ipv4Addr::UNSPECIFIED;
                let mut slot = super::super::ExitSlot::new(1, (0, u16::MAX), unspecified, None);
                slot.set(Some(key), true, false);
                engine.exits.push(slot);
            } else {
                engine.ownership.insert(packet.dst, key);
            }
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            let receiver = UdpSocket::bind("127.0.0.1:0")?;
            receiver.set_nonblocking(true)?;
            engine.peers.insert(
                key,
                super::super::Peer {
                    endpoints: vec![receiver.local_addr()?],
                    ..super::super::Peer::new(PeerIndex::new(1).ok_or("index")?, a)
                },
            );
            let mut io = io(&socket, true)?;
            let mut batch = io.pipeline.take().ok_or("batch")?;
            batch.count = 1;
            batch.bind(0, &session);
            let slot = &mut batch.slots[0];
            batch.arena.slot_mut(0)[16..16 + bytes.len()].copy_from_slice(&bytes);
            slot.len = bytes.len();
            slot.packet = Some(packet);
            slot.peer = Some(key);
            slot.device = u8::from(revocation >= 6);
            slot.job = Some(Job::Seal(
                session
                    .reserve_unowned_at(Clock::now(), 1280)
                    .map_err(|e| format!("{e:?}"))?,
            ));
            io.pipeline.submit(batch);
            let mut batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
            match revocation {
                1 => engine.ownership.clear(),
                2 => engine.addresses.clear(),
                3 => engine.peers.retain(|_, _| false),
                5 => {
                    engine.peers.get_mut(&key).ok_or("peer")?.tunnel =
                        ermine_io::pipeline::tests::pair()?.0;
                }
                7 => engine.exits[0].set(None, false, false),
                8 => engine.exits[0].set(Some(key), false, true),
                9 => engine.exits[0].set(Some(other), true, true),
                _ => (),
            }
            let state = DataPlane::Running {
                engine,
                deadline: (revocation == 4).then(Instant::now),
            };
            let plane = Plane::new(state);
            io.complete(&plane, &mut batch, true)?;
            let mut out = [0; 2048];
            if revocation == 0 || revocation == 6 {
                assert!(receiver.recv(&mut out)? > 32);
                let mut state = plane.state.lock().map_err(|_| "lock")?;
                let e = state.retained_mut().ok_or("engine")?;
                assert_eq!(
                    e.flows.contains(packet.reverse(), Instant::now()),
                    revocation == 0
                );
                if revocation == 6 {
                    let now = Instant::now();
                    assert!(e.exits[0].knows(packet.reverse(), now));
                }
            } else {
                assert!(receiver.recv(&mut out).is_err());
                let session = u64::from(revocation == 5);
                assert_eq!(io.stats.session_expired, session);
                assert_eq!(io.stats.policy_drop + io.stats.deadline_drop, 1 - session);
            }
        }
        Ok(())
    }
    #[test]
    fn a_corrected_clock_brings_back_what_it_expired() -> TestResult {
        let hour = Duration::from_secs(3600);
        for own_key in [true, false] {
            let (mut mailbox, mut publisher) = Mailbox::new()?;
            let shared = Plane::new(DataPlane::AwaitingMap);
            let mut map = Arc::unwrap_or_clone(crate::tests::empty_snapshot()?);
            let expiry = std::time::SystemTime::now() + Duration::from_secs(600);
            if own_key {
                map.expires_at = Some(expiry);
            }
            let peer = crate::tests::expiring_peer(
                crate::tests::node([2; 32]),
                (!own_key).then_some(expiry),
            );
            map.peers = vec![peer].into();
            let map = Arc::new(map);
            publisher.publish(Arc::clone(&map))?;
            let mut maps = Refresh::default();
            let mut start = |_| CommandRun::spawn(|| Ok(()));
            settle(&shared, &mut mailbox, &mut maps, &mut start)?;
            // The wall clock an hour ahead, and set right again.
            lock(&shared).expire(Instant::now() + hour);
            maps.clocks.as_mut().ok_or("clocks")?.wall += hour;
            publisher.publish(map)?;
            settle(&shared, &mut mailbox, &mut maps, &mut start)?;
            let mut state = lock(&shared);
            let engine = state.running_mut(Instant::now()).ok_or("not running")?;
            assert!(engine.peers.get_mut(&crate::tests::node([2; 32])).is_some());
        }
        Ok(())
    }

    fn settle(
        shared: &Plane,
        mailbox: &mut Mailbox,
        maps: &mut Refresh,
        mut start: impl FnMut(Ops) -> Result<CommandRun>,
    ) -> Result<bool> {
        let mut changed = false;
        for _ in 0..3000 {
            let step = refresh_with(shared, mailbox, IFINDEX, maps, &mut start)?;
            changed |= step;
            if maps.run.is_none() && !step {
                return Ok(changed);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(EngineError::Netlink(ermine_net::netlink::Error::Timeout(
            Duration::from_secs(5),
        )))
    }
    #[test]
    fn failed_command_stops_plane() -> TestResult {
        let (mut mailbox, mut publisher) = Mailbox::new()?;
        publisher.publish(crate::tests::empty_snapshot()?)?;
        let shared = Plane::new(DataPlane::AwaitingMap);
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let mut maps = Refresh::default();
        let mut wait = Some(wait);
        assert!(refresh_with(
            &shared,
            &mut mailbox,
            IFINDEX,
            &mut maps,
            |ops| {
                assert_eq!(ops.len(), 2);
                let wait = wait.take().ok_or(EngineError::Stopped)?;
                CommandRun::spawn(move || {
                    let _ = wait.recv();
                    Err(EngineError::TunClosed)
                })
            }
        )?);
        assert!(lock(&shared).running_mut(Instant::now()).is_some());
        release.send(())?;
        let result = settle(&shared, &mut mailbox, &mut maps, |_| {
            Err(EngineError::Stopped)
        });
        assert!(matches!(result, Err(EngineError::TunClosed)));
        assert!(matches!(*lock(&shared), DataPlane::Stopped));
        Ok(())
    }
    #[test]
    fn refresh_coalesces_maps_arriving_during_commands() -> TestResult {
        let (mut mailbox, mut publisher) = Mailbox::new()?;
        let first = crate::tests::empty_snapshot()?;
        let mut latest = Arc::unwrap_or_clone(Arc::clone(&first));
        latest.peers.push(ermine_control::Peer {
            public_key: Export::<NodePublicKey>::from_bytes([2; 32]).import(),
            allowed_ips: vec!["100.64.0.2/32".parse()?],
            ..Default::default()
        });
        let latest = Arc::new(latest);
        publisher.publish(first)?;
        let shared = Plane::new(DataPlane::AwaitingMap);
        let mut maps = Refresh::default();
        let mut runs = Vec::new();
        let generation = shared.generation();
        let changed = settle(&shared, &mut mailbox, &mut maps, |ops| {
            if runs.is_empty() {
                publisher
                    .publish(crate::tests::empty_snapshot().map_err(|_| EngineError::Stopped)?)
                    .map_err(|e| io_error("publish", e))?;
                publisher
                    .publish(Arc::clone(&latest))
                    .map_err(|e| io_error("publish", e))?;
            }
            runs.push(ops);
            CommandRun::spawn(|| Ok(()))
        })?;
        assert!(changed);
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].len(), 2);
        assert_eq!(
            runs[1],
            vec![Op::RouteReplace {
                prefix: "100.64.0.2/32".parse()?,
                ifindex: IFINDEX
            }]
        );
        assert_eq!(shared.generation(), generation + 2);
        let mut state = lock(&shared);
        let engine = state.running_mut(Instant::now()).ok_or("not running")?;
        assert_eq!(engine.peers.values_mut().count(), 1);
        drop(state);
        assert!(!settle(&shared, &mut mailbox, &mut maps, |_| Err(
            EngineError::Stopped
        ))?);
        Ok(())
    }
    #[test]
    fn handshakes_survive_a_map_update_only_while_the_peer_stays() -> TestResult {
        let (mut mailbox, mut publisher) = Mailbox::new()?;
        let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
        let mut map = Arc::unwrap_or_clone(crate::tests::empty_snapshot()?);
        map.peers.push(ermine_control::Peer {
            public_key: key,
            allowed_ips: vec!["100.64.0.2/32".parse()?],
            ..Default::default()
        });
        let map = Arc::new(map);
        let shared = Plane::new(DataPlane::AwaitingMap);
        let mut maps = Refresh::default();
        let mut apply = |snapshot| -> TestResult {
            publisher.publish(snapshot)?;
            settle(&shared, &mut mailbox, &mut maps, |_| {
                CommandRun::spawn(|| Ok(()))
            })?;
            Ok(())
        };
        apply(Arc::clone(&map))?;
        let index = lock(&shared)
            .running_mut(Instant::now())
            .and_then(|e| Some(e.peers.get_mut(&key)?.index))
            .ok_or("no peer")?;
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let receiver = UdpSocket::bind("127.0.0.1:0")?;
        receiver.set_nonblocking(true)?;
        let null = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
        let mut io = Io::new(&socket, null, &Config::default(), true)?;
        let to = receiver.local_addr()?;
        let generation = shared.generation();
        io.sender.queue(&[1; 32], to, &mut io.stats);
        io.sender.queue(&[2; 92], to, &mut io.stats);
        io.held(1, key, index);
        apply(Arc::clone(&map))?;
        assert_eq!(shared.generation(), generation);
        let mut moved = (*map).clone();
        moved.peers[0].endpoints = vec!["192.0.2.7:7".parse()?];
        apply(Arc::new(moved))?;
        assert_eq!(shared.generation(), generation, "new paths revoke nothing");
        let mut tagged = (*map).clone();
        tagged.peers[0].tags.push("tag:x".into());
        apply(Arc::new(tagged))?;
        assert_ne!(shared.generation(), generation);
        io.flush_udp(&[], &shared, generation, None);
        assert_eq!((io.stats.policy_drop, io.stats.udp_sent), (1, 1));
        let mut buffer = [0; 128];
        assert_eq!(receiver.recv(&mut buffer)?, 92);
        assert_eq!(buffer[0], 2);
        let generation = shared.generation();
        io.sender.queue(&[3; 92], to, &mut io.stats);
        io.held(0, key, index);
        let mut removed = Arc::unwrap_or_clone(Arc::clone(&map));
        removed.peers.clear();
        apply(Arc::new(removed))?;
        io.flush_udp(&[], &shared, generation, None);
        assert_eq!((io.stats.policy_drop, io.stats.udp_sent), (2, 1));
        // No handshake among them.
        let generation = shared.generation();
        io.sender.queue(&[1; 64], to, &mut io.stats);
        shared.bump();
        io.flush_udp(&[], &shared, generation, None);
        assert_eq!((io.stats.policy_drop, io.stats.udp_sent), (3, 1));
        assert!(receiver.recv(&mut buffer).is_err());
        Ok(())
    }
    #[test]
    fn packet_io_roundtrip_has_no_drops_or_allocations() -> TestResult {
        for workers in [0, 1, 4] {
            for direct in [false, true] {
                io_roundtrip(12, workers, direct, false)?;
                if workers > 0 {
                    io_roundtrip(12, workers, direct, true)?;
                }
            }
        }
        Ok(())
    }
    fn readable(socket: &UdpSocket) -> std::io::Result<()> {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        let peeked = socket.peek(&mut [0; 1]).map(|_| ());
        socket.set_nonblocking(true)?;
        peeked
    }

    #[allow(clippy::too_many_lines)] // Both production directions with socket-backed TUN fds.
    fn io_roundtrip(iterations: u32, workers: usize, direct: bool, shared: bool) -> TestResult {
        use std::os::fd::OwnedFd;
        let (tx_tunnel, rx_tunnel) = ermine_io::pipeline::tests::pair()?;
        let (header, packet) = ermine_io::tun::offload::tests::fixture(false, true, 60000);
        let parsed = Packet::parse(&packet).ok_or("packet")?;
        let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
        let identity = test_identity();
        let outgoing = UdpSocket::bind("127.0.0.1:0")?;
        let incoming = UdpSocket::bind("127.0.0.1:0")?;
        let mut engine_tx = super::super::Engine::new(Arc::clone(&identity));
        let mut engine_rx = super::super::Engine::new(identity);
        for (engine, tunnel, index, address, source, destination) in [
            (
                &mut engine_tx,
                tx_tunnel,
                1,
                incoming.local_addr()?,
                parsed.src,
                parsed.dst,
            ),
            (
                &mut engine_rx,
                rx_tunnel,
                2,
                outgoing.local_addr()?,
                parsed.dst,
                parsed.src,
            ),
        ] {
            let index = PeerIndex::new(index).ok_or("index")?;
            engine.addresses.push(source.into());
            engine.ownership.insert(destination, key);
            engine.receiver_indices.insert(index, key);
            engine.peers.insert(
                key,
                super::super::Peer {
                    endpoints: vec![address],
                    roaming: Some(address),
                    ..super::super::Peer::new(index, tunnel)
                },
            );
        }
        engine_rx.flows.record(
            &Packet {
                src: parsed.dst,
                dst: parsed.src,
                src_port: parsed.dst_port,
                dst_port: parsed.src_port,
                ..parsed
            },
            Instant::now(),
        );
        let tx_state = running(engine_tx);
        let rx_state = running(engine_rx);
        let (tx_fd, inject) = UnixDatagram::pair()?;
        let (rx_fd, collect) = UnixDatagram::pair()?;
        tx_fd.set_nonblocking(true)?;
        rx_fd.set_nonblocking(true)?;
        collect.set_nonblocking(true)?;
        let config = Config {
            workers,
            manual: ermine_io::dataplane::Manual {
                workers: true,
                ..ermine_io::dataplane::Manual::default()
            },
            ..Config::default()
        };
        let pool = shared
            .then(|| CryptoPool::new(workers, "er-crypto", 2))
            .transpose()?;
        let mut tx = Io::on_pool(
            &outgoing,
            File::from(OwnedFd::from(tx_fd)),
            &config,
            true,
            pool.clone(),
        )?;
        let mut rx = Io::on_pool(
            &incoming,
            File::from(OwnedFd::from(rx_fd)),
            &config,
            false,
            pool,
        )?;
        rx.receiver = Some(Receiver::new().limit(rx.batch));
        // A slow CPU's burst outlasts the target, and a shed packet would fail the count.
        rx.sojourn = ermine_io::sojourn::Sojourn::new(ermine_io::sojourn::Tuning {
            enabled: false,
            ..ermine_io::sojourn::Tuning::default()
        });
        let features = ermine_io::udp_batch::Features {
            offload: if direct { Offload::Off } else { Offload::Auto },
            ..ermine_io::udp_batch::Features::default()
        };
        ermine_io::udp_batch::configure_with(&incoming, 1_048_576, &mut rx.stats, features)?;
        // The sender as in production: probes UDP_SEGMENT, which 4.9 lacks.
        ermine_io::udp_batch::configure_with(
            &outgoing,
            1_048_576,
            &mut tx.stats,
            ermine_io::udp_batch::Features::default(),
        )?;
        if direct {
            rx.choose_receiver();
            assert!(rx.receiver.as_ref().is_some_and(Receiver::is_direct));
        }
        let mut input = vec![0; VNET_LEN + packet.len()];
        header.encode(&mut input[..VNET_LEN]);
        input[VNET_LEN..].copy_from_slice(&packet);
        let mut output = vec![0; MAX_AGGREGATE + VNET_LEN];
        let mut delivered = Vec::with_capacity(2 * MAX_AGGREGATE);
        for repetition in 0..=iterations {
            if repetition == 1 {
                ermine_core::profile_memory::count_allocations(true);
            }
            inject.send(&input)?;
            assert!(tx.outbound(&tx_state)?);
            let mut batch = ermine_io::pipeline::tests::wait(&mut tx.pipeline)?;
            tx.complete(&tx_state, &mut batch, true)?;
            tx.pipeline.recycle(batch);
            // Without UDP GSO or GRO one packet can take several receive batches.
            delivered.clear();
            let mut segment = [0; 2048];
            while rx.stats.decrypted < tx.stats.encrypted {
                // Loopback delivery can lag on a busy CPU. On a timeout, the assert below reports
                // the counters.
                let _ = readable(&incoming);
                rx.readable = u16::MAX;
                assert!(
                    rx.inbound(&rx_state)?,
                    "workers={workers} direct={direct} repetition={repetition} tx={:?} rx={:?}",
                    tx.stats,
                    rx.stats
                );
                assert!(std::mem::take(&mut rx.data_rx));
                let mut batch = ermine_io::pipeline::tests::wait(&mut rx.pipeline)?;
                rx.complete(&rx_state, &mut batch, false)?;
                rx.pipeline.recycle(batch);
                while let Ok(n) = collect.recv(&mut output) {
                    let actual = Header::decode(&output[..n]).ok_or("header")?;
                    let mut actual =
                        Segments::new(actual, &output[VNET_LEN..n], 1280).ok_or("segments")?;
                    while let Some(n) = actual.next(&mut segment) {
                        delivered.extend_from_slice(&segment[..n]);
                    }
                }
            }
            let mut expected = Segments::new(header, &packet, 1280).ok_or("original")?;
            let mut offset = 0;
            while let Some(n) = expected.next(&mut segment) {
                assert_eq!(delivered.get(offset..offset + n), Some(&segment[..n]));
                offset += n;
            }
            assert_eq!(offset, delivered.len());
        }
        assert_eq!(ermine_core::profile_memory::count_allocations(false), 0);
        assert_eq!(
            tx.stats.udp_unsent
                + rx.stats.udp_kernel_drop
                + rx.stats.tun_dropped
                + rx.stats.crypto_drop
                + rx.stats.policy_drop,
            0
        );
        assert_eq!(tx.stats.encrypted, rx.stats.decrypted);
        assert!(rx.stats.tun_written > u64::from(iterations));
        assert!(rx.stats.tun_written <= rx.stats.crypto_batches);
        Ok(())
    }
    type Fixture = (UdpSocket, UdpSocket, ermine_wg::Tunn, super::super::Engine);
    fn handshake_fixture() -> TestResult<Fixture> {
        use ermine_crypto::x25519::{PublicKey, StaticSecret};
        use ermine_wg::Tunn;
        let local = StaticSecret::from([1; 32]);
        let remote = StaticSecret::from([2; 32]);
        let key =
            Export::<NodePublicKey>::from_bytes(*PublicKey::from(&remote).as_bytes()).import();
        let identity = test_identity();
        let mut engine = super::super::Engine::new(identity);
        let index = PeerIndex::new(2).ok_or("index")?;
        let tunnel = Tunn::new(
            &local,
            &PublicKey::from(&local),
            &PublicKey::from(&remote),
            None,
            None,
            index.wireguard_value(),
        );
        engine
            .peers
            .insert(key, super::super::Peer::new(index, tunnel));
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        let peer_socket = UdpSocket::bind("127.0.0.1:0")?;
        let peer = Tunn::new(
            &remote,
            &PublicKey::from(&remote),
            &PublicKey::from(&local),
            None,
            None,
            7,
        );
        Ok((socket, peer_socket, peer, engine))
    }
    fn responder_fixture() -> TestResult<(
        UdpSocket,
        UdpSocket,
        ermine_wg::Tunn,
        super::super::Engine,
        NodePublicKey,
    )> {
        let (socket, peer_socket, peer, mut engine) = handshake_fixture()?;
        peer_socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        let key = engine
            .peers
            .iter_mut()
            .next()
            .map(|(k, _)| *k)
            .ok_or("peer")?;
        engine
            .receiver_indices
            .insert(PeerIndex::new(2).ok_or("index")?, key);
        engine.addresses.push("100.64.0.1/32".parse()?);
        Ok((socket, peer_socket, peer, engine, key))
    }
    #[test]
    fn rx_sleeps_to_the_tick_unless_a_ping_is_outstanding() {
        let tick = Duration::from_millis(250);
        assert_eq!(rx_wait(tick, None), tick);
        assert_eq!(rx_wait(IDLE_CAP, None), IDLE_CAP);
        assert_eq!(rx_wait(tick, Some((false, true))), tick);
        assert_eq!(rx_wait(tick, Some((true, true))), Duration::from_millis(2));
        assert_eq!(
            rx_wait(tick, Some((false, false))),
            Duration::from_millis(10)
        );
        assert_eq!(rx_wait(Duration::ZERO, None), Duration::ZERO);
    }
    #[test]
    fn idle_ticks_follow_deadlines_within_the_cap() {
        let now = Instant::now();
        let s = Duration::from_secs;
        assert_eq!(
            next_tick(now, ACTIVE_TICK, [now + s(60)]),
            now + ACTIVE_TICK
        );
        assert_eq!(next_tick(now, IDLE_CAP, []), now + IDLE_CAP);
        let due = [now + s(60), now + s(2)];
        assert_eq!(next_tick(now, IDLE_CAP, due), now + s(2));
        assert_eq!(next_tick(now, IDLE_CAP, [now]), now + ACTIVE_TICK);
        assert_eq!(next_tick(now, TRAFFIC_TICK, due), now + s(1));
        let near = now + Duration::from_millis(400);
        assert_eq!(next_tick(now, TRAFFIC_TICK, [due[0], near]), near);
        assert_eq!(next_tick(now, TRAFFIC_TICK, [now]), now + ACTIVE_TICK);
    }
    #[test]
    fn traffic_lasts_a_second_after_the_last_byte() {
        let mut timers = Timers::default();
        let s = Duration::from_secs;
        timers.update(None, None, 100, None);
        assert!(timers.traffic);
        // As at an early tick, with the next packet of a slow flow still to come.
        timers.moved_at = Some(Instant::now() + s(60));
        timers.update(None, None, 100, None);
        assert!(timers.traffic);
        timers.moved_at = Instant::now().checked_sub(s(1));
        timers.update(None, None, 100, None);
        assert!(!timers.traffic);
    }
    #[test]
    fn a_minute_after_the_last_packet_no_peer_is_active() -> TestResult {
        let (tunnel, _) = ermine_io::pipeline::tests::pair()?;
        let (mut engine, key) = exit_engine(tunnel, "192.0.2.1:41641".parse()?)?;
        engine.discovery.update(&[ermine_control::Peer {
            id: 1,
            public_key: key,
            disco_key: Some(ermine_crypto::keys::DiscoKeyPair::random().public()),
            ..Default::default()
        }]);
        let mut timers = Timers::default();
        for (ago, active) in [(60, false), (0, true)] {
            let sent = Instant::now().checked_sub(Duration::from_secs(ago));
            engine.discovery.wake(&key, sent.ok_or("clock")?);
            timers.update(Some(&engine), None, 0, None);
            assert_eq!(timers.peers_active, active, "{ago} s");
        }
        Ok(())
    }
    #[test]
    fn a_trickle_does_not_place_threads() {
        assert!(!worth_pinning(1000, 1000));
        assert!(!worth_pinning(1000 + PIN_TRICKLE, 1000));
        assert!(worth_pinning(1001 + PIN_TRICKLE, 1000));
    }
    #[test]
    fn finished_guard_marks_done_and_wakes_the_other_loop() -> TestResult {
        let done = AtomicBool::new(false);
        let wake = Wake::new()?;
        let ready = |wake: &Wake| -> std::result::Result<bool, rustix::io::Errno> {
            let mut fds = [PollFd::new(wake.fd(), PollFlags::IN)];
            Ok(poll(&mut fds, Some(&timespec(Duration::ZERO)))? == 1)
        };
        {
            let _end = Finished(&done, &wake);
            assert!(!done.load(Ordering::Acquire) && !ready(&wake)?);
        }
        // The flag is visible before the poller can run, so it never sleeps through the exit.
        assert!(done.load(Ordering::Acquire) && ready(&wake)?);
        wake.drain();
        assert!(!ready(&wake)?);
        Ok(())
    }
    #[test]
    fn handshake_burst_releases_lock_per_packet() -> TestResult {
        for direct in [false, true] {
            handshake_burst(direct)?;
        }
        Ok(())
    }
    #[test]
    fn rejected_derp_packets_count_toward_receive_budget() -> TestResult {
        let (socket, _, _, engine) = handshake_fixture()?;
        let plane = running(engine);
        let mut io = Io::new(&socket, File::open("/dev/null")?, &Config::default(), false)?;
        io.batch = 2;
        let (handle, _, _) = ermine_derp::DerpHandle::new()?;
        io.derp = Some(handle);
        let (producer, ring) = ermine_io::relay_queue::channel::<{ ermine_derp::RX_SLOTS }>()?;
        let src = Export::<NodePublicKey>::from_bytes([99; 32]).import();
        let mut data = [0; 32];
        data[0] = 4;
        for _ in 0..6 {
            assert!(producer.push_tagged(1, &src, &data));
        }
        for round in 1..=3 {
            assert!(io.drain_derp_from(&ring, &plane));
            assert_eq!(io.stats.derp_received, round * 2);
            assert_eq!(io.stats.crypto_drop, round * 2);
            assert_eq!(ring.is_empty(), round == 3);
        }
        assert!(!io.drain_derp_from(&ring, &plane));
        Ok(())
    }
    #[test]
    fn drops_at_a_full_control_ring_add_to_those_of_er_derp() -> TestResult {
        let (socket, _, _, engine) = handshake_fixture()?;
        let plane = running(engine);
        let mut io = io(&socket, false)?;
        let (handle, ends, _data) = ermine_derp::DerpHandle::new()?;
        io.derp = Some(handle.clone());
        io.derp_rx = Some(ends.rx);
        let key = Export::<NodePublicKey>::from_bytes([99; 32]).import();
        for i in 0..ermine_derp::CTL_SLOTS + 8 {
            let pushed = derp_push(&ends.ctl, 1, &mut io.stats, &key, &[0; 32]);
            assert_eq!(pushed, i < ermine_derp::CTL_SLOTS);
        }
        handle.shared.tx_drop.fetch_add(3, Ordering::Relaxed);
        for _ in 0..2 {
            io.receive(&plane, &mut false)?;
            assert_eq!(io.stats.derp_tx_drop, 8 + 3);
        }
        Ok(())
    }
    #[test]
    fn derp_gets_its_turn_under_a_udp_flood() -> TestResult {
        let (peer, tunnel) = ermine_io::pipeline::tests::pair()?;
        let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
        let index = PeerIndex::new(2).ok_or("index")?;
        let mut engine = super::super::Engine::new(test_identity());
        engine
            .peers
            .insert(key, super::super::Peer::new(index, tunnel));
        engine.receiver_indices.insert(index, key);
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        let mut io = Io::new(&socket, File::open("/dev/null")?, &Config::default(), false)?;
        io.batch = 1;
        io.pipeline = Pipeline::sized(0, "test", false)?;
        let (handle, _, _) = ermine_derp::DerpHandle::new()?;
        io.derp = Some(handle);
        let (producer, ring) = ermine_io::relay_queue::channel::<{ ermine_derp::RX_SLOTS }>()?;
        io.derp_rx = Some(ring);
        let sender = UdpSocket::bind("127.0.0.1:0")?;
        let session = peer.transport_sender().ok_or("sender")?;
        let mut udp_last = false;
        for _ in 0..8 {
            let mut data = [0; 64];
            let n = (session.seal_test(1280, &mut data, 0)).map_err(|e| format!("{e:?}"))?;
            sender.send_to(&data[..n], socket.local_addr()?)?;
            assert!(producer.push_tagged(1, &key, &data[..n]));
        }
        for _ in 0..8 {
            io.drain(&plane, false)?;
            assert!(io.receive(&plane, &mut udp_last)?);
        }
        assert!(io.stats.udp_received >= 3 && io.stats.derp_received >= 3);
        Ok(())
    }
    #[test]
    fn a_lone_datagram_is_read_once_and_busy_derp_does_not_hide_the_next() -> TestResult {
        let (socket, peer, _, engine) = handshake_fixture()?;
        let plane = running(engine);
        let mut io = io(&socket, false)?;
        let (handle, ..) = ermine_derp::DerpHandle::new()?;
        io.derp = Some(handle);
        let (producer, ring) = ermine_io::relay_queue::channel::<{ ermine_derp::RX_SLOTS }>()?;
        io.derp_rx = Some(ring);
        let turn = |io: &mut Io<'_>, derp: bool| -> TestResult {
            if derp {
                let key = Export::<NodePublicKey>::from_bytes([99; 32]).import();
                assert!(producer.push_tagged(1, &key, &[4; 32]));
            }
            io.drain(&plane, false)?;
            assert!(io.receive(&plane, &mut false)? || !derp);
            Ok(())
        };
        peer.send_to(&[4; 32], socket.local_addr()?)?;
        for _ in 0..3 {
            turn(&mut io, false)?;
        }
        assert_eq!((io.stats.udp_received, io.stats.udp_recv_calls), (1, 1));
        peer.send_to(&[4; 32], socket.local_addr()?)?;
        for _ in 0..3 {
            turn(&mut io, true)?;
        }
        assert_eq!(io.stats.udp_received, 2);
        Ok(())
    }
    const COLD: [u8; 28] = [
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2, 0x12, 0x34, 0, 53,
        0, 8, 0, 0,
    ];
    fn staged_handshake(owned: bool) -> TestResult {
        use ermine_wg::TunnResult;
        let (socket, peer_socket, mut peer, mut engine, key) = responder_fixture()?;
        if owned {
            engine.ownership.insert("100.64.0.2".parse()?, key);
        }
        let addr = peer_socket.local_addr()?;
        let mut wire = [0; 2048];
        let mut reply = [0; 2048];
        let tunnel = engine.peers.get_mut(&key).ok_or("peer")?;
        tunnel.roaming = Some(addr);
        let TunnResult::WriteToNetwork(init) =
            tunnel
                .tunnel
                .format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        let init = init.to_vec();
        engine.staged.push(key, 0, &COLD, Instant::now());
        let (own, alias) = ([100, 64, 0, 1], [100, 99, 0, 7]);
        let peer_alias = ermine_io::tun::alias::Alias::new(Some((own.into(), alias.into())), None);
        let known = engine.peers.get_mut(&key).ok_or("peer")?;
        known.alias = peer_alias.map(Box::new);
        let mut limiter = ermine_io::pipeline::tests::limiter();
        let TunnResult::WriteToNetwork(response) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &init, &mut reply)
        else {
            return Err("response".into());
        };
        peer_socket.send_to(response, socket.local_addr()?)?;
        let mut io = io(&socket, false)?;
        let shared = running(engine);
        inbound_until(&mut io, &shared, 1)?;
        let expected = u64::from(owned);
        assert_eq!(io.stats.encrypted, expected);
        assert_eq!(io.stats.policy_drop, 1 - expected);
        let n = peer_socket.recv(&mut wire)?;
        assert!(matches!(
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply),
            TunnResult::Done
        ));
        if owned {
            let n = peer_socket.recv(&mut wire)?;
            let TunnResult::WriteToTunnel(plain) =
                peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply)
            else {
                return Err("staged packet".into());
            };
            assert_eq!(plain[12..16], alias);
            assert_eq!(plain[16..], COLD[16..]);
        }
        let mut state = lock(&shared);
        let DataPlane::Running { engine, .. } = &mut *state else {
            return Err("state".into());
        };
        assert!(engine.staged.is_empty());
        let sent = Packet::parse(&COLD).ok_or("packet")?;
        let answered = engine.flows.contains(sent.reverse(), Instant::now());
        assert_eq!(answered, owned);
        Ok(())
    }
    fn assert_advertises(plain: &[u8], disco: ermine_crypto::keys::DiscoPublicKey) -> TestResult {
        use ermine_crypto::keys::ExportableKey as _;
        let mut expected = [0; crate::tsmp::ADVERTISEMENT_MAX];
        let len = crate::tsmp::message(
            "100.64.0.1".parse()?,
            "100.64.0.2".parse()?,
            crate::tsmp::ADVERTISEMENT,
            disco.bytes(),
            &mut expected,
        )
        .ok_or("build")?;
        assert_eq!(plain, &expected[..len]);
        Ok(())
    }
    #[test]
    fn handshake_is_followed_by_a_disco_key_advertisement() -> TestResult {
        use ermine_wg::TunnResult;
        let (socket, peer_socket, mut peer, mut engine, key) = responder_fixture()?;
        engine.advertise.insert(key, "100.64.0.2".parse()?);
        let disco = engine.disco_public;
        let mut wire = [0; 2048];
        let mut reply = [0; 2048];
        let tunnel = engine.peers.get_mut(&key).ok_or("peer")?;
        tunnel.roaming = Some(peer_socket.local_addr()?);
        let TunnResult::WriteToNetwork(init) =
            tunnel
                .tunnel
                .format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        let init = init.to_vec();
        let mut limiter = ermine_io::pipeline::tests::limiter();
        let TunnResult::WriteToNetwork(response) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &init, &mut reply)
        else {
            return Err("response".into());
        };
        peer_socket.send_to(response, socket.local_addr()?)?;
        let mut io = io(&socket, false)?;
        let shared = running(engine);
        inbound_until(&mut io, &shared, 1)?;
        assert_eq!(io.stats.encrypted, 1);
        let n = peer_socket.recv(&mut wire)?;
        assert!(matches!(
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply),
            TunnResult::Done
        ));
        let n = peer_socket.recv(&mut wire)?;
        let TunnResult::WriteToTunnel(plain) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply)
        else {
            return Err("advertisement".into());
        };
        assert_advertises(plain, disco)?;
        let sent = plain.len();
        let mut state = lock(&shared);
        let DataPlane::Running { engine, .. } = &mut *state else {
            return Err("state".into());
        };
        let p = engine.peers.get_mut(&key).ok_or("peer")?;
        let (_, tx, _) = p.tunnel.stats(Clock::now());
        assert_eq!((tx, p.control_tx), (sent, sent));
        Ok(())
    }
    #[test]
    fn a_first_incoming_initiation_costs_five_scalar_mults_in_the_engine() -> TestResult {
        use ermine_wg::TunnResult;
        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let mut wire = [0; 2048];
        let TunnResult::WriteToNetwork(init) =
            peer.format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        peer_socket.send_to(init, socket.local_addr()?)?;
        let mut io = io(&socket, false)?;
        let shared = running(engine);
        let before = ermine_wg::scalar_mults();
        inbound_until(&mut io, &shared, 1)?;
        // Four, plus the static secret once per peer.
        assert_eq!(ermine_wg::scalar_mults() - before, 5);
        Ok(())
    }
    mod hybrid {
        use super::*;
        use ermine_wg::pq::Hybrid;
        use ermine_wg::{Packet, TunnResult, parse_incoming};

        fn initiation<'a>(peer: &mut ermine_wg::Tunn, out: &'a mut [u8]) -> &'a [u8] {
            match peer.format_handshake_initiation(Clock::now(), out, true) {
                TunnResult::WriteToNetwork(b) => b,
                other => panic!("{other:?}"),
            }
        }

        fn fixture() -> TestResult<Fixture> {
            let (socket, peer_socket, peer, mut engine) = handshake_fixture()?;
            for (_, p) in engine.peers.iter_mut() {
                p.tunnel.set_hybrid(Hybrid::Answer, false);
            }
            peer_socket.set_read_timeout(Some(Duration::from_secs(10)))?;
            Ok((socket, peer_socket, peer, engine))
        }

        #[test]
        fn answers_in_kind() -> TestResult {
            for threaded in [false, true] {
                for hybrid in [false, true] {
                    let (socket, peer_socket, mut peer, engine) = fixture()?;
                    if hybrid {
                        peer.set_hybrid(Hybrid::Use, false);
                    }
                    let (mut wire, mut reply) = ([0; 2048], [0; 2048]);
                    let init = initiation(&mut peer, &mut wire);
                    assert_eq!(init.len(), if hybrid { 1348 } else { 148 });
                    peer_socket.send_to(init, socket.local_addr()?)?;
                    let hs = Handshakes::new()?;
                    let mut io = io(&socket, false)?;
                    let shared = running(engine);
                    io.hs = threaded.then_some(&hs);
                    receive(&mut io, &shared, 1)?;
                    if threaded {
                        let mut worker = crate::handshakes::Worker::default();
                        assert_eq!(serve(&hs, &mut worker, &shared), 1);
                        assert!(io.commit_handshakes(&shared));
                    }
                    let n = peer_socket.recv(&mut wire)?;
                    assert_eq!(n, if hybrid { 1196 } else { 92 });
                    let Ok(Packet::HandshakeResponse(p)) = parse_incoming(&wire[..n]) else {
                        return Err("response".into());
                    };
                    let keys = peer.begin_response(&p).and_then(|job| job.run());
                    let keys = keys.map_err(|e| format!("{e:?}"))?;
                    peer.finish_response(Clock::now(), &keys, &mut reply);
                    let want = if hybrid {
                        ermine_wg::pq::Keyed::Hybrid
                    } else {
                        ermine_wg::pq::Keyed::Classical
                    };
                    assert_eq!(peer.current_keyed(Clock::now()), Some(want));
                }
            }
            Ok(())
        }

        #[test]
        fn a_refused_classical_initiation_is_counted() -> TestResult {
            let (socket, peer_socket, mut peer, mut engine) = fixture()?;
            for (_, p) in engine.peers.iter_mut() {
                p.tunnel.set_hybrid(Hybrid::Require, false);
                p.pq.set(Hybrid::Require, ermine_control::HybridSupport::Yes);
            }
            let mut wire = [0; 2048];
            let init = initiation(&mut peer, &mut wire);
            peer_socket.send_to(init, socket.local_addr()?)?;
            let mut io = io(&socket, false)?;
            let shared = running(engine);
            receive(&mut io, &shared, 1)?;
            assert_eq!((io.stats.classical_refused, io.stats.crypto_drop), (1, 0));
            assert_eq!(io.stats.udp_sent, 0);
            let mut state = lock(&shared);
            let e = state.retained_mut().ok_or("engine")?;
            let (_, p) = e.peers.iter_mut().next().ok_or("peer")?;
            assert_eq!(
                p.pq_status().to_string(),
                "blocked: peer sent a classical handshake"
            );
            Ok(())
        }

        #[test]
        fn a_refusal_off_the_thread_is_counted_until_a_hybrid_session() -> TestResult {
            let (socket, peer_socket, mut peer, mut engine) = fixture()?;
            for (_, p) in engine.peers.iter_mut() {
                p.tunnel.set_hybrid(Hybrid::Require, false);
                p.pq.set(Hybrid::Require, ermine_control::HybridSupport::Yes);
            }
            let hs = Handshakes::new()?;
            let (mut io, shared, mut worker, key) = offloaded(&socket, &peer_socket, &hs, engine)?;
            let blocked = || -> TestResult<String> {
                let mut state = lock(&shared);
                let e = state.retained_mut().ok_or("engine")?;
                let p = e.peers.get_mut(&key).ok_or("peer")?;
                Ok(p.pq.status(None).to_string())
            };
            let mut wire = [0; 2048];
            for (mode, refused, status) in [
                (
                    Hybrid::Answer,
                    1,
                    "blocked: peer sent a classical handshake",
                ),
                (Hybrid::Use, 1, ""),
            ] {
                peer.set_hybrid(mode, false);
                let init = initiation(&mut peer, &mut wire);
                peer_socket.send_to(init, socket.local_addr()?)?;
                receive(&mut io, &shared, 1)?;
                assert_eq!(serve(&hs, &mut worker, &shared), 1);
                assert!(io.commit_handshakes(&shared));
                assert_eq!((io.stats.classical_refused, hs.take_failed()), (refused, 0));
                assert_eq!(blocked()?, status);
            }
            assert_eq!(peer_socket.recv(&mut wire)?, 1196);
            Ok(())
        }

        #[test]
        fn a_retry_is_mirrored_to_derp() -> TestResult {
            use ermine_wg::is_retry;
            let (socket, peer_socket, mut peer, engine) = fixture()?;
            peer.set_hybrid(Hybrid::Use, false);
            let (_handle, _rx, ring) = ermine_derp::DerpHandle::new()?;
            let mut wire = [0; 2048];
            let mut io = io(&socket, false)?;
            io.derp_out = Some(ring);
            let shared = running(engine);
            {
                let mut state = lock(&shared);
                let e = state.retained_mut().ok_or("engine")?;
                let (key, _) = e.peers.iter_mut().next().ok_or("peer")?;
                let mut spec = derp_peer(*key);
                spec.disco_key = Some(ermine_crypto::keys::DiscoKeyPair::random().public());
                e.discovery.update(&[spec]);
                assert_eq!(e.discovery.derp_home(key), 900);
            }
            for n in 1..=3u64 {
                let init = initiation(&mut peer, &mut wire);
                assert_eq!(is_retry(init), n > 1);
                peer_socket.send_to(init, socket.local_addr()?)?;
                receive(&mut io, &shared, 1)?;
                let len = peer_socket.recv(&mut wire)?;
                assert_eq!((len, is_retry(&wire[..len])), (1196, n > 1));
                assert_eq!(io.stats.derp_sent + io.stats.derp_tx_drop, n - 1);
            }
            Ok(())
        }

        fn derp_peer(key: NodePublicKey) -> ermine_control::Peer {
            ermine_control::Peer {
                hybrid: ermine_control::HybridSupport::Yes,
                id: 1,
                public_key: key,
                home_derp: Some(900),
                ..Default::default()
            }
        }

        #[test]
        fn many_hybrid_initiations_are_bounded() -> TestResult {
            const SENT: u16 = 80;
            let (socket, _peer_socket, mut peer, engine) = fixture()?;
            peer.set_hybrid(Hybrid::Use, false);
            let hs = Handshakes::new()?;
            let mut io = io(&socket, false)?;
            io.hs = Some(&hs);
            let shared = running(engine);
            let mut wire = [0; 2048];
            let mut replies = 0;
            for n in 0..SENT {
                let mut init = initiation(&mut peer, &mut wire).to_vec();
                let from = SocketAddr::from(([192, 0, 2, 1 + (n % 200) as u8], 1000 + n));
                let before = io.sender.len();
                let mut state = lock(&shared);
                io.control_packet(&mut state, &mut init, from);
                replies += io.sender.len() - before;
            }
            assert_eq!((hs.initiations(), hs.queued()), (LOAD, LOAD));
            assert_eq!(replies, usize::from(SENT) - LOAD);
            Ok(())
        }
    }
    #[test]
    fn a_flood_of_strangers_does_not_lock_out_a_peer() -> TestResult {
        use ermine_crypto::x25519::{PublicKey, StaticSecret};
        let (socket, _peer_socket, mut peer, mut engine) = handshake_fixture()?;
        let home = SocketAddr::from(([192, 0, 2, 1], 41641));
        for known in engine.peers.values_mut() {
            known.set_path(ermine_disco::paths::Path::Direct(home));
        }
        let hs = Handshakes::new()?;
        let mut io = io(&socket, false)?;
        io.hs = Some(&hs);
        let plane = running(engine);
        let mut limiter = ermine_io::pipeline::tests::limiter();
        let mut wire = [0; 2048];
        // Sends copies with a valid cookie; tells if one was refused.
        let mut attempt = |tunnel: &mut ermine_wg::Tunn, from, copies: u8| -> TestResult<bool> {
            let mut state = lock(&plane);
            state
                .running_mut(Instant::now())
                .ok_or("engine")?
                .limiter
                .backlog(Clock::now(), 1, 1);
            for _ in 0..2 {
                let ermine_wg::TunnResult::WriteToNetwork(init) =
                    tunnel.format_handshake_initiation(Clock::now(), &mut wire, true)
                else {
                    return Err("initiation".into());
                };
                let init = init.to_vec();
                let malformed = io.stats.malformed;
                io.output[..4].fill(0);
                for _ in 0..copies {
                    io.control_packet(&mut state, &mut init.clone(), from);
                }
                if io.stats.malformed != malformed {
                    return Ok(true);
                }
                let mut reply = [0; 64];
                reply.copy_from_slice(&io.output[..64]);
                if reply[0] != 3 {
                    return Ok(false);
                }
                tunnel.decapsulate(Clock::now(), &mut limiter, None, &reply, &mut [0; 256]);
            }
            Err("no valid cookie".into())
        };
        let secret = StaticSecret::from([9; 32]);
        let node = PublicKey::from(&StaticSecret::from([1; 32]));
        let mut refused = false;
        for n in 0..=u8::MAX {
            let mut other =
                ermine_wg::Tunn::new(&secret, &PublicKey::from(&secret), &node, None, None, 9);
            refused |= attempt(&mut other, SocketAddr::from(([198, 51, 100, n], 1)), 8)?;
        }
        assert!(refused);
        assert_eq!(hs.initiations(), LOAD);
        assert!(!attempt(&mut peer, home, 1)?);
        assert_eq!(hs.initiations(), LOAD + 1);
        Ok(())
    }
    #[test]
    fn a_wait_in_the_socket_is_not_latency() {
        let now = Instant::now() + Duration::from_secs(60);
        let stamp = |ms: u64| ermine_io::sojourn::wall_ns() - ms * 1_000_000;
        let waited = now - arrival(now, stamp(50));
        assert!(waited >= Duration::from_millis(50) && waited < Duration::from_secs(1));
        // No stamp, and a clock step either way.
        let future = stamp(0) + 60_000_000_000;
        for stamp in [0, stamp(5000), future] {
            assert_eq!(arrival(now, stamp), now);
        }
    }
    #[test]
    fn probes_leave_one_by_one_until_the_socket_is_full() -> TestResult {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let to = socket.local_addr()?;
        for (full, calls) in [(false, 56), (true, 0)] {
            let mut sender = Sender::new(ermine_core::underlay::Family::V4).limit(16);
            let mut stats = Stats::default();
            let (mut waited, mut waits) = (false, 0);
            for _ in 0..56 {
                let probe = (&[0; 40][..], to);
                send_probe(&mut sender, &mut stats, &mut waited, probe, |tx, stats| {
                    let transmit = |n| {
                        if full {
                            return Err(std::io::Error::from_raw_os_error(libc::EAGAIN));
                        }
                        assert_eq!(n, 1);
                        Ok(n)
                    };
                    let wait = |_| waits += 1;
                    tx.flush_injected(&socket, None, stats, || true, Instant::now, wait, transmit);
                });
            }
            assert_eq!((waited, stats.udp_sent), (full, calls));
            assert!(waits <= 5 * 4, "{waits}");
        }
        Ok(())
    }
    #[test]
    fn a_relay_is_timed_by_the_socket_and_not_by_the_round() -> TestResult {
        use ermine_control::shared::{DerpNode, DerpRegion};
        if !ermine_io::udp_batch::tests::timestamps_delivered() {
            return Ok(());
        }
        let relays = [
            UdpSocket::bind("127.0.0.1:0")?,
            UdpSocket::bind("127.0.0.1:0")?,
        ];
        let mut map = ermine_control::DerpMap::default();
        for (id, relay) in (1..).zip(&relays) {
            relay.set_read_timeout(Some(Duration::from_secs(10)))?;
            let node = DerpNode {
                ipv4: Some([127, 0, 0, 1].into()),
                stun_port: relay.local_addr()?.port(),
                ..DerpNode::default()
            };
            let region = DerpRegion {
                id,
                nodes: vec![node],
                ..DerpRegion::default()
            };
            map.regions.insert(id, region);
        }
        let map = Arc::new(map);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        ermine_io::udp_batch::configure(&socket, 1_048_576, &mut Stats::default())?;
        let mut driver = ermine_disco::netcheck::Driver::new(
            Arc::default(),
            0,
            ermine_core::underlay::Family::V4,
            Vec::new(),
        );
        let tasks = driver.tasks().ok_or("tasks")?;
        let _runtime = ermine_core::rt::spawn_thread("er-test", 256 * 1024, |stop| async move {
            ermine_core::rt::spawn(ermine_disco::netcheck::serve(tasks));
            stop.stopped().await;
        })?;
        let plane = running(super::super::Engine::new(test_identity()));
        let mut io = io(&socket, false)?;
        io.netcheck = Some(driver);
        let limit = Instant::now() + Duration::from_secs(10);
        let begin = loop {
            let begin = Instant::now();
            io.netcheck(&plane, Some(&map), begin);
            if io.stats.udp_sent > 0 {
                break begin;
            }
            assert!(begin < limit, "no probes");
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!((io.stats.udp_sent, io.stats.udp_send_calls), (2, 2));
        for relay in &relays {
            let mut probe = [0; 64];
            let (_, from) = relay.recv_from(&mut probe)?;
            let txid = probe[8..20].try_into()?;
            relay.send_to(&ermine_disco::stun::success(&txid, from), from)?;
        }
        let most = begin.elapsed() + Duration::from_millis(10);
        std::thread::sleep(Duration::from_millis(30));
        inbound_until(&mut io, &plane, 2)?;
        io.netcheck(&plane, Some(&map), Instant::now());
        let latency = ermine_disco::netcheck::published()
            .ok_or("no round")?
            .latency;
        assert_eq!(latency.len(), 2);
        assert!(latency.iter().all(|l| l.1 <= most), "{latency:?}, {most:?}");
        Ok(())
    }
    #[test]
    fn stun_waits_for_a_route_of_either_family() -> TestResult {
        use ermine_control::shared::{DerpNode, DerpRegion};
        const CHILD: &str = "ERMINE_TEST_STUN_ROUTE";
        let Ok(has) = std::env::var(CHILD) else {
            for has in ["192.0.2.1", "2001:db8::1"] {
                ermine_core::testing::in_user_namespace(
                    "io::tests::stun_waits_for_a_route_of_either_family",
                    CHILD,
                    has,
                    "STUN route test",
                )?;
            }
            return Ok(());
        };
        let ip = |args: &str| {
            let done = std::process::Command::new("ip")
                .args(args.split(' '))
                .status();
            done.is_ok_and(|s| s.success()).then_some(()).ok_or("ip")
        };
        let lacks = if has == "192.0.2.1" {
            "2001:db8::1"
        } else {
            "192.0.2.1"
        };
        if ip("link set lo up").is_err() {
            eprintln!("skipping STUN route test: no ip binary");
            return Ok(());
        }
        ip(&format!("address add {has} dev lo nodad"))?;
        let near = UdpSocket::bind((has.parse::<std::net::IpAddr>()?, 0))?;
        let port = near.local_addr()?.port();
        let node = DerpNode {
            ipv4: Some("192.0.2.1".parse()?),
            ipv6: Some("2001:db8::1".parse()?),
            stun_port: port,
            ..DerpNode::default()
        };
        let region = DerpRegion {
            id: 1,
            nodes: vec![node],
            ..DerpRegion::default()
        };
        let mut map = ermine_control::DerpMap::default();
        map.regions.insert(1, region);
        let map = Arc::new(map);
        let (socket, family) = ermine_core::underlay::open(0)?;
        socket.set_nonblocking(true)?;
        let mut driver = ermine_disco::netcheck::Driver::new(Arc::default(), 0, family, Vec::new());
        let tasks = driver.tasks().ok_or("tasks")?;
        let _runtime = ermine_core::rt::spawn_thread("er-test", 256 * 1024, |stop| async move {
            ermine_core::rt::spawn(ermine_disco::netcheck::serve(tasks));
            stop.stopped().await;
        })?;
        let plane = running(super::super::Engine::new(test_identity()));
        let mut io = io(&socket, false)?;
        io.netcheck = Some(driver);
        let mut ahead = Duration::ZERO;
        let mut probe = |io: &mut Io<'_>, relay: &UdpSocket| -> TestResult {
            relay.set_nonblocking(true)?;
            let limit = Instant::now() + Duration::from_secs(10);
            while relay.recv(&mut [0; 64]).is_err() {
                assert!(Instant::now() < limit, "no probe");
                io.netcheck(&plane, Some(&map), Instant::now() + ahead);
                ahead += Duration::from_millis(100);
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        };
        probe(&mut io, &near)?;
        assert_eq!(io.stats.udp_errors.unreachable, 0);
        ip(&format!("address add {lacks} dev lo nodad"))?;
        let far = UdpSocket::bind((lacks.parse::<std::net::IpAddr>()?, port))?;
        probe(&mut io, &far)?;
        assert_eq!(io.stats.udp_errors.unreachable, 0);
        Ok(())
    }
    #[test]
    fn confirmed_responder_session_carries_staged_packets_and_the_disco_key() -> TestResult {
        use ermine_wg::TunnResult;
        let (socket, peer_socket, mut peer, mut engine, key) = responder_fixture()?;
        engine.advertise.insert(key, "100.64.0.2".parse()?);
        engine.ownership.insert("100.64.0.2".parse()?, key);
        engine.staged.push(key, 0, &COLD, Instant::now());
        let disco = engine.disco_public;
        let mut wire = [0; 2048];
        let mut reply = [0; 2048];
        let TunnResult::WriteToNetwork(init) =
            peer.format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        peer_socket.send_to(init, socket.local_addr()?)?;
        let mut io = io(&socket, false)?;
        let shared = running(engine);
        inbound_until(&mut io, &shared, 1)?;
        assert_eq!(io.stats.encrypted, 0);
        let mut limiter = ermine_io::pipeline::tests::limiter();
        let n = peer_socket.recv(&mut wire)?;
        let TunnResult::WriteToNetwork(keepalive) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply)
        else {
            return Err("keepalive".into());
        };
        peer_socket.send_to(keepalive, socket.local_addr()?)?;
        let until = Instant::now() + Duration::from_secs(10);
        while io.stats.encrypted == 0 && Instant::now() < until {
            io.readable = u16::MAX;
            io.inbound(&shared)?;
            io.drain(&shared, false)?;
        }
        assert_eq!(io.stats.encrypted, 2);
        let n = peer_socket.recv(&mut wire)?;
        let TunnResult::WriteToTunnel(plain) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply)
        else {
            return Err("staged packet".into());
        };
        assert_eq!(plain, COLD);
        let n = peer_socket.recv(&mut wire)?;
        let TunnResult::WriteToTunnel(plain) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply)
        else {
            return Err("advertisement".into());
        };
        assert_advertises(plain, disco)?;
        let TunnResult::WriteToNetwork(more) = peer.encapsulate(Clock::now(), &[], &mut reply)
        else {
            return Err("keepalive".into());
        };
        peer_socket.send_to(more, socket.local_addr()?)?;
        let until = Instant::now() + Duration::from_secs(10);
        while io.stats.crypto_batches < 2 && Instant::now() < until {
            io.readable = u16::MAX;
            io.inbound(&shared)?;
            io.drain(&shared, false)?;
        }
        assert_eq!(io.stats.crypto_batches, 2);
        assert_eq!(io.stats.encrypted, 2);
        Ok(())
    }
    type Offloaded<'a> = (Io<'a>, Plane, crate::handshakes::Worker, NodePublicKey);
    fn offloaded<'a>(
        socket: &'a UdpSocket,
        peer_socket: &UdpSocket,
        hs: &'a Handshakes,
        mut engine: super::super::Engine,
    ) -> TestResult<Offloaded<'a>> {
        peer_socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        let key = *engine.peers.iter_mut().next().ok_or("peer")?.0;
        engine
            .receiver_indices
            .insert(PeerIndex::new(2).ok_or("index")?, key);
        engine.peers.get_mut(&key).ok_or("peer")?.roaming = Some(peer_socket.local_addr()?);
        let mut io = io(socket, false)?;
        io.hs = Some(hs);
        let shared = running(engine);
        let worker = crate::handshakes::Worker::default();
        Ok((io, shared, worker, key))
    }
    fn serve(hs: &Handshakes, worker: &mut crate::handshakes::Worker, plane: &Plane) -> usize {
        let mut served = 0;
        while hs.serve_one(worker, &|have, peer| hs_lookup(plane, have, peer)) {
            served += 1;
        }
        served
    }
    fn inbound_until(io: &mut Io<'_>, shared: &Plane, n: u64) -> TestResult {
        for _ in 0..1000 {
            if io.stats.udp_received == n {
                break;
            }
            io.readable = u16::MAX;
            io.inbound(shared)?;
        }
        assert_eq!(io.stats.udp_received, n);
        Ok(())
    }
    fn receive(io: &mut Io<'_>, shared: &Plane, datagrams: u64) -> TestResult {
        let want = io.stats.udp_received + datagrams;
        for _ in 0..100_000 {
            if io.stats.udp_received == want {
                break;
            }
            io.readable = u16::MAX;
            io.inbound(shared)?;
            io.drain(shared, false)?;
        }
        assert_eq!(io.stats.udp_received, want);
        for _ in 0..100_000 {
            if io.pipeline.depth() == 0 {
                break;
            }
            io.drain(shared, false)?;
            std::thread::yield_now();
        }
        Ok(())
    }
    // DERP and an endpoint can each deliver a copy of one initiation: it has its own drop reason.
    #[test]
    fn a_second_copy_of_an_initiation_is_a_duplicate() -> TestResult {
        use ermine_wg::TunnResult;
        let mut wire = [0; 2048];
        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let hs = Handshakes::new()?;
        let (mut io, shared, mut worker, _) = offloaded(&socket, &peer_socket, &hs, engine)?;
        let TunnResult::WriteToNetwork(init) =
            peer.format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        let init = init.to_vec();
        for _ in 0..2 {
            peer_socket.send_to(&init, socket.local_addr()?)?;
        }
        receive(&mut io, &shared, 2)?;
        assert_eq!(serve(&hs, &mut worker, &shared), 2);
        assert!(io.commit_handshakes(&shared));
        assert_eq!(io.stats.duplicate_drop, 1);
        peer_socket.send_to(&init, socket.local_addr()?)?;
        receive(&mut io, &shared, 1)?;
        assert_eq!(serve(&hs, &mut worker, &shared), 1);
        {
            let mut state = lock(&shared);
            let e = state.retained_mut().ok_or("engine")?;
            io.upkeep(e, Clock::now(), false);
        }
        assert_eq!((io.stats.duplicate_drop, io.stats.crypto_drop), (2, 0));
        let drops = io.stats.drop_counters(&Stats::default());
        assert!(drops.contains(&("duplicate", 2)), "{drops:?}");
        assert!(drops.contains(&("crypto", 0)), "{drops:?}");

        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let TunnResult::WriteToNetwork(init) =
            peer.format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        for _ in 0..2 {
            peer_socket.send_to(init, socket.local_addr()?)?;
        }
        let mut io = self::io(&socket, false)?;
        let shared = running(engine);
        receive(&mut io, &shared, 2)?;
        assert_eq!(io.stats.udp_sent, 1);
        assert_eq!((io.stats.duplicate_drop, io.stats.crypto_drop), (1, 0));
        Ok(())
    }

    #[test]
    fn a_lane_reads_its_quiet_socket_beside_a_full_one() -> TestResult {
        use ermine_io::routes::{Hot, Manager, Source};
        let (socket, _, _, engine) = handshake_fixture()?;
        let shared = running(engine);
        let now = Instant::now();
        let features = ermine_io::udp_batch::Features {
            timestamps: false,
            offload: Offload::Off,
        };
        // Four routes: the last two go to lane 1, as the first two did to lanes 1 and 0.
        let mut manager = Manager::new(&socket, 1 << 20, features, now)?.lanes(2);
        let mut peers = Vec::new();
        for _ in 0..4 {
            let peer = UdpSocket::bind("127.0.0.1:0")?;
            Hot::default().note(peer.local_addr()?, 1 << 20, manager.shared());
            assert!(manager.tick(now, |_| true));
            peers.push(peer);
        }
        let mut lane = self::io(&socket, false)?;
        let mut sources = Vec::new();
        Source::follow(1, &manager.routes().table(), &mut sources);
        assert_eq!(sources.len(), 2);
        let routes: Vec<_> = sources.iter().map(|s| Arc::clone(&s.route)).collect();
        let sender = |i: usize| {
            peers
                .iter()
                .find(|p| p.local_addr().ok() == Some(routes[i].addr))
        };
        let (quiet, busy) = (sender(0).ok_or("peer")?, sender(1).ok_or("peer")?);
        lane.lent = Some(sources);
        // The poll saw only the busy one.
        lane.readable = 2 << 1;
        let full = lane.receiver.as_ref().ok_or("receiver")?.capacity();
        quiet.send_to(&[4, 0, 0, 0], socket.local_addr()?)?;
        for _ in 0..64 {
            for _ in 0..full {
                busy.send_to(&[4, 0, 0, 0], socket.local_addr()?)?;
            }
            lane.inbound(&shared)?;
        }
        assert!(routes[1].used.load(Ordering::Relaxed) > 0);
        assert_eq!(routes[0].used.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    fn shedding_goes_on_until_every_socket_is_read_empty() -> TestResult {
        use ermine_io::routes::{Hot, Manager};
        use ermine_io::sojourn::Sojourn;
        let (socket, peer_socket, _, engine) = handshake_fixture()?;
        let shared = running(engine);
        let now = Instant::now();
        let features = ermine_io::udp_batch::Features {
            timestamps: false,
            offload: Offload::Off,
        };
        // While dropping, any delay is a flood to this one.
        let shedding = |io: &Io<'_>| io.sojourn.flooded(1, 0);
        let mut io = self::io(&socket, false)?;
        io.sojourn = Sojourn::shed_all();
        assert!(shedding(&io));
        io.inbound(&shared)?;
        assert!(!shedding(&io));

        let mut manager = Manager::new(&socket, 1 << 20, features, now)?;
        Hot::default().note(peer_socket.local_addr()?, 1 << 20, manager.shared());
        assert!(manager.tick(now, |_| true));
        assert_eq!(manager.open.len(), 1);
        io.routes = Some(manager);
        io.sojourn = Sojourn::shed_all();
        // The main socket is next, the connected one has data waiting.
        (io.reading, io.readable) = (1, 0b11);
        io.inbound(&shared)?;
        assert_eq!((io.reading, io.readable), (0, 0b10));
        assert!(shedding(&io));
        io.inbound(&shared)?;
        assert_eq!((io.reading, io.readable), (1, 0));
        assert!(!shedding(&io));
        Ok(())
    }

    #[test]
    fn a_lane_hands_control_packets_to_the_main_loop() -> TestResult {
        use ermine_wg::TunnResult;
        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let hs = Handshakes::new()?;
        let (mut io, shared, ..) = offloaded(&socket, &peer_socket, &hs, engine)?;
        let mut lane = self::io(&socket, false)?;
        lane.lent = Some(Vec::new());
        lane.hs = io.hs;
        let mut wire = [0; 2048];
        let TunnResult::WriteToNetwork(init) =
            peer.format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        assert!(!io.receive(&shared, &mut false)?);
        peer_socket.send_to(init, socket.local_addr()?)?;
        receive(&mut lane, &shared, 1)?;
        assert_eq!(hs.queued(), 0);
        // It wakes the main loop without a tick.
        let mut woken = [PollFd::new(hs.wake().fd(), PollFlags::IN)];
        assert_eq!(poll(&mut woken, Some(&timespec(Duration::ZERO)))?, 1);
        assert!(!rx_woken(&shared)?);
        assert!(io.receive(&shared, &mut false)?);
        assert_eq!(hs.queued(), 1);
        assert!(!io.receive(&shared, &mut false)?);
        // One sender fills only its share, all senders together the queue.
        let kept = |port: u16| {
            let from = std::net::SocketAddr::from(([192, 0, 2, 1], port));
            (0..1000)
                .filter(|_| shared.forward_control(init, from) != crate::Forwarded::Full)
                .count()
        };
        assert_eq!((kept(1), kept(2)), (32, 32));
        assert_eq!((3..100).map(kept).sum::<usize>(), 256 - 64);
        Ok(())
    }

    #[test]
    fn offloaded_handshakes_complete_in_both_roles() -> TestResult {
        use ermine_wg::TunnResult;
        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let hs = Handshakes::new()?;
        let (mut io, shared, mut worker, key) = offloaded(&socket, &peer_socket, &hs, engine)?;
        let mut limiter = ermine_io::pipeline::tests::limiter();
        let (mut wire, mut reply) = ([0; 2048], [0; 2048]);
        let rx = ermine_wg::scalar_mults();
        let mut served = 0;

        let TunnResult::WriteToNetwork(init) =
            peer.format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        let peer_work = ermine_wg::scalar_mults() - rx;
        peer_socket.send_to(init, socket.local_addr()?)?;
        receive(&mut io, &shared, 1)?;
        assert_eq!(hs.queued(), 1);
        assert!(!io.commit_handshakes(&shared));
        let before = ermine_wg::scalar_mults();
        assert_eq!(serve(&hs, &mut worker, &shared), 1);
        served += ermine_wg::scalar_mults() - before;
        assert!(io.commit_handshakes(&shared));
        let n = peer_socket.recv(&mut wire)?;
        assert_eq!(n, 92);
        let before = ermine_wg::scalar_mults();
        let TunnResult::WriteToNetwork(keepalive) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply)
        else {
            return Err("keepalive".into());
        };
        let peer_work = peer_work + ermine_wg::scalar_mults() - before;
        peer_socket.send_to(keepalive, socket.local_addr()?)?;
        receive(&mut io, &shared, 1)?;
        assert_eq!(io.stats.crypto_batches, 1);
        let live = |shared: &Plane| {
            lock(shared).retained_mut().is_some_and(|e| {
                e.peers
                    .get_mut(&key)
                    .is_some_and(|p| p.tunnel.transport_sender_ref_at(Clock::now()).is_some())
            })
        };
        assert!(live(&shared));

        let job = lock(&shared)
            .retained_mut()
            .and_then(|e| e.peers.get_mut(&key))
            .and_then(|p| p.tunnel.begin_initiation(Clock::now(), true))
            .ok_or("job")?;
        assert!(hs.push(HsJob::Initiate { key, job }).is_ok());
        let before = ermine_wg::scalar_mults();
        assert_eq!(serve(&hs, &mut worker, &shared), 1);
        served += ermine_wg::scalar_mults() - before;
        assert!(io.commit_handshakes(&shared));
        let n = peer_socket.recv(&mut wire)?;
        assert_eq!(n, 148);
        let before = ermine_wg::scalar_mults();
        let TunnResult::WriteToNetwork(response) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply)
        else {
            return Err("response".into());
        };
        let peer_work = peer_work + ermine_wg::scalar_mults() - before;
        peer_socket.send_to(response, socket.local_addr()?)?;
        receive(&mut io, &shared, 1)?;
        assert_eq!(hs.queued(), 1);
        let before = ermine_wg::scalar_mults();
        assert_eq!(serve(&hs, &mut worker, &shared), 1);
        served += ermine_wg::scalar_mults() - before;
        assert!(io.commit_handshakes(&shared));
        let n = peer_socket.recv(&mut wire)?;
        assert_eq!(n, 32);
        assert!(matches!(
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply),
            TunnResult::Done
        ));
        assert!(live(&shared));
        assert_eq!(served, 9);
        assert_eq!(ermine_wg::scalar_mults() - rx, served + peer_work);
        assert_eq!(io.stats.handshake_queue_drop, 0);
        Ok(())
    }
    #[test]
    fn a_handshake_flood_does_not_hold_up_data_on_the_rx_path() -> TestResult {
        use ermine_wg::TunnResult;
        const FLOOD: usize = 80;
        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let hs = Handshakes::new()?;
        let (mut io, shared, mut worker, _) = offloaded(&socket, &peer_socket, &hs, engine)?;
        let remote = ermine_crypto::x25519::StaticSecret::from([2; 32]);
        let mut limiter = ermine_io::pipeline::tests::limiter();
        let (mut wire, mut reply) = ([0; 2048], [0; 2048]);
        let to = socket.local_addr()?;

        let TunnResult::WriteToNetwork(init) =
            peer.format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        peer_socket.send_to(init, to)?;
        receive(&mut io, &shared, 1)?;
        serve(&hs, &mut worker, &shared);
        assert!(io.commit_handshakes(&shared));
        let n = peer_socket.recv(&mut wire)?;
        let TunnResult::WriteToNetwork(keepalive) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply)
        else {
            return Err("keepalive".into());
        };
        peer_socket.send_to(keepalive, to)?;
        receive(&mut io, &shared, 1)?;
        assert_eq!(io.stats.crypto_batches, 1);

        let mut flood = Vec::new();
        let mut other = ermine_wg::Tunn::new(
            &remote,
            &ermine_crypto::x25519::PublicKey::from(&remote),
            &ermine_crypto::x25519::PublicKey::from(&ermine_crypto::x25519::StaticSecret::from(
                [1; 32],
            )),
            None,
            None,
            9,
        );
        for _ in 0..FLOOD {
            let TunnResult::WriteToNetwork(init) =
                other.format_handshake_initiation(Clock::now(), &mut wire, true)
            else {
                return Err("flood".into());
            };
            flood.push(init.to_vec());
        }
        let TunnResult::WriteToNetwork(data) = peer.encapsulate(Clock::now(), &[], &mut wire)
        else {
            return Err("data".into());
        };
        let data = data.to_vec();
        for init in &flood {
            peer_socket.send_to(init, to)?;
        }
        peer_socket.send_to(&data, to)?;

        let before = ermine_wg::scalar_mults();
        receive(&mut io, &shared, FLOOD as u64 + 1)?;
        assert_eq!(ermine_wg::scalar_mults(), before);
        assert_eq!(io.stats.crypto_batches, 2);
        assert_eq!((hs.queued(), hs.initiations()), (LOAD, LOAD));
        assert_eq!(io.stats.handshake_queue_drop, 0);
        for _ in 0..FLOOD - LOAD {
            assert_eq!(peer_socket.recv(&mut wire)?, 64);
        }

        assert_eq!(serve(&hs, &mut worker, &shared), LOAD);
        assert!(io.commit_handshakes(&shared));
        for _ in 0..LOAD {
            assert_eq!(peer_socket.recv(&mut wire)?, 92);
        }
        assert!(!io.commit_handshakes(&shared));
        Ok(())
    }
    #[test]
    fn a_burst_of_our_own_initiations_does_not_refuse_a_response() -> TestResult {
        use ermine_wg::TunnResult;
        const BURST: usize = LOAD + 8;
        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let hs = Handshakes::new()?;
        let (mut io, shared, mut worker, key) = offloaded(&socket, &peer_socket, &hs, engine)?;
        let mut limiter = ermine_io::pipeline::tests::limiter();
        let (mut wire, mut reply) = ([0; 2048], [0; 2048]);
        let begin = |shared: &Plane| {
            lock(shared)
                .retained_mut()
                .and_then(|e| e.peers.get_mut(&key))
                .and_then(|p| p.tunnel.begin_initiation(Clock::now(), true))
                .ok_or("job")
        };
        let job = begin(&shared)?;
        assert!(hs.push(HsJob::Initiate { key, job }).is_ok());
        serve(&hs, &mut worker, &shared);
        assert!(io.commit_handshakes(&shared));
        let n = peer_socket.recv(&mut wire)?;
        let TunnResult::WriteToNetwork(response) =
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply)
        else {
            return Err("response".into());
        };
        for _ in 0..BURST {
            let job = begin(&shared)?;
            assert!(hs.push(HsJob::Initiate { key, job }).is_ok());
        }
        assert_eq!((hs.queued(), hs.initiations()), (BURST, 0));
        peer_socket.send_to(response, socket.local_addr()?)?;
        receive(&mut io, &shared, 1)?;
        assert_eq!(hs.queued(), BURST + 1);
        assert_eq!(serve(&hs, &mut worker, &shared), BURST + 1);
        assert!(io.commit_handshakes(&shared));
        assert_eq!(peer_socket.recv(&mut wire)?, 148);
        let n = peer_socket.recv(&mut wire)?;
        assert_eq!(n, 32);
        assert!(matches!(
            peer.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut reply),
            TunnResult::Done
        ));
        assert_eq!(io.stats.handshake_queue_drop, 0);
        Ok(())
    }
    #[test]
    fn a_result_for_a_replaced_tunnel_is_not_sent() -> TestResult {
        use ermine_crypto::x25519::{PublicKey, StaticSecret};
        use ermine_wg::TunnResult;
        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let hs = Handshakes::new()?;
        let (mut io, shared, mut worker, key) = offloaded(&socket, &peer_socket, &hs, engine)?;
        let mut wire = [0; 2048];
        let TunnResult::WriteToNetwork(init) =
            peer.format_handshake_initiation(Clock::now(), &mut wire, false)
        else {
            return Err("initiation".into());
        };
        peer_socket.send_to(init, socket.local_addr()?)?;
        receive(&mut io, &shared, 1)?;
        assert_eq!(serve(&hs, &mut worker, &shared), 1);
        {
            let mut state = lock(&shared);
            let peer = state
                .retained_mut()
                .and_then(|e| e.peers.get_mut(&key))
                .ok_or("peer")?;
            let local = StaticSecret::from([1; 32]);
            let memory = peer.tunnel.memory();
            peer.tunnel = ermine_wg::Tunn::new(
                &local,
                &PublicKey::from(&local),
                &PublicKey::from(&StaticSecret::from([2; 32])),
                None,
                None,
                peer.index.wireguard_value(),
            );
            peer.tunnel.restore(memory);
        }
        assert!(io.commit_handshakes(&shared));
        peer_socket.set_nonblocking(true)?;
        assert!(peer_socket.recv(&mut wire).is_err());
        let mut state = lock(&shared);
        let peer = state
            .retained_mut()
            .and_then(|e| e.peers.get_mut(&key))
            .ok_or("peer")?;
        assert!(
            peer.tunnel
                .time_since_last_handshake(Clock::now())
                .is_none()
        );
        Ok(())
    }
    #[test]
    fn a_staged_packet_follows_the_handshake_if_its_peer_still_owns_the_address() -> TestResult {
        for owned in [true, false] {
            staged_handshake(owned).map_err(|e| format!("owned {owned}: {e}"))?;
        }
        Ok(())
    }
    fn handshake_burst(direct: bool) -> TestResult {
        use ermine_wg::TunnResult;
        const BURST: u64 = 16;
        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let mut wire = [0; 256];
        for _ in 0..BURST {
            let TunnResult::WriteToNetwork(init) =
                peer.format_handshake_initiation(Clock::now(), &mut wire, true)
            else {
                return Err("initiation".into());
            };
            peer_socket.send_to(init, socket.local_addr()?)?;
        }
        let mut io = io(&socket, false)?;
        if direct {
            io.receiver = Some(Receiver::direct().limit(io.batch));
        }
        let shared = running(engine);
        inbound_until(&mut io, &shared, BURST)?;
        assert_eq!(io.stats.udp_sent, BURST);
        assert!(!io.data_rx && io.control_due.is_some());
        assert_eq!(io.stats.lock_hold_packets_max, 1);
        Ok(())
    }
    #[test]
    fn shed_only_drops_transport_data() -> TestResult {
        use ermine_wg::TunnResult;
        if !ermine_io::udp_batch::tests::timestamps_delivered() {
            return Ok(());
        }
        let (socket, peer_socket, mut peer, engine) = handshake_fixture()?;
        let mut stats = Stats::default();
        ermine_io::udp_batch::configure(&socket, 1_048_576, &mut stats)?;
        let mut wire = [0; 256];
        let TunnResult::WriteToNetwork(init) =
            peer.format_handshake_initiation(Clock::now(), &mut wire, true)
        else {
            return Err("initiation".into());
        };
        let to = socket.local_addr()?;
        let mut data = [0; 1200];
        data[0] = 4;
        for _ in 0..BATCH - 3 {
            peer_socket.send_to(&data, to)?;
        }
        peer_socket.send_to(&data[..MAX_UNSHED_SEALED], to)?;
        peer_socket.send_to(init, to)?;
        let mut disco = [0; 80];
        disco[..6].copy_from_slice(&[b'T', b'S', 0xf0, 0x9f, 0x92, 0xac]);
        peer_socket.send_to(&disco, to)?;
        std::thread::sleep(Duration::from_millis(5));
        let mut io = io(&socket, false)?;
        io.sojourn = ermine_io::sojourn::Sojourn::shed_all();
        let shared = running(engine);
        inbound_until(&mut io, &shared, BATCH as u64)?;
        assert_eq!(io.stats.sojourn_drop, BATCH as u64 - 3);
        assert_eq!(io.stats.udp_sent, 1);
        Ok(())
    }
    #[test]
    fn receive_batch_observations_keep_packet_epochs_and_authentication() -> TestResult {
        for (first, last) in [
            ("192.0.2.1:41641", "192.0.2.2:41641"),
            ("[2001:db8::1]:41641", "[2001:db8::2]:41641"),
            ("[::ffff:127.3.3.40]:1", "[::ffff:127.3.3.40]:2"),
        ] {
            let first: SocketAddr = first.parse()?;
            let last: SocketAddr = last.parse()?;
            for age in [0, 11] {
                let (sender, receiver) = ermine_io::pipeline::tests::pair()?;
                let socket = UdpSocket::from(std::os::fd::OwnedFd::from(File::open("/dev/null")?));
                let mut io = io(&socket, false)?;
                let mut engine = super::super::Engine::new(test_identity());
                let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
                let mut peer = test_peer(receiver, PeerIndex::new(2).ok_or("index")?, Vec::new());
                peer.path_epoch = 7;
                let mut batch = io.pipeline.take().ok_or("batch")?;
                let at = Instant::now()
                    .checked_sub(Duration::from_secs(age))
                    .ok_or("observation time")?;
                batch.observed = Some(at);
                batch.count = 4;
                for (i, (epoch, from)) in [(7, first), (6, last), (7, last), (7, first)]
                    .into_iter()
                    .enumerate()
                {
                    let slot = &mut batch.slots[i];
                    slot.len = sender
                        .transport_sender()
                        .ok_or("sender")?
                        .seal_test(1280, batch.arena.slot_mut(i), 0)
                        .map_err(|e| format!("{e:?}"))?;
                    let index = u32::from_le_bytes(batch.arena.slot_mut(i)[4..8].try_into()?);
                    let session = peer.tunnel.transport_receiver(index).ok_or("receiver")?;
                    if i == 3 {
                        batch.arena.slot_mut(i)[slot.len - 1] ^= 1;
                    }
                    slot.peer = Some(key);
                    slot.address = Some(from);
                    batch.path_epochs[i] = epoch;
                    slot.job = Some(Job::Open);
                    batch.bind(i, &session);
                }
                engine.peers.insert(key, peer);
                let plane = running(engine);
                io.pipeline.submit(batch);
                let mut batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
                io.complete(&plane, &mut batch, false)?;
                let mut state = lock(&plane);
                let peer = state
                    .retained_mut()
                    .ok_or("engine")?
                    .peers
                    .get_mut(&key)
                    .ok_or("peer")?;
                assert_eq!(peer.roaming, (age == 0).then_some(last));
                assert_eq!(peer.last_direct_rx, (age == 0).then_some(at));
                assert_eq!(io.stats.auth_drop, 1);
                drop(state);
                io.pipeline.recycle(batch);
                while let Some(batch) = io.pipeline.take() {
                    assert!(batch.observed.is_none());
                }
            }
        }
        Ok(())
    }
    #[test]
    fn an_allowed_packet_does_not_admit_the_next_flow() -> TestResult {
        const OTHER: [u8; 4] = [198, 51, 100, 9];
        let good = udp(FAR, NODE, (53, 40000));
        let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
        for outgoing in [false, true] {
            let (ours, theirs) = ermine_io::pipeline::tests::pair()?;
            let session = ours.transport_sender().ok_or("session")?;
            let remote = theirs.transport_sender().ok_or("remote")?;
            let wire = UdpSocket::bind("127.0.0.1:0")?;
            let mut engine = super::super::Engine::new(test_identity());
            permit_reply(&mut engine, Packet::parse(&good).ok_or("packet")?, key);
            let peer = test_peer(
                ours,
                PeerIndex::new(1).ok_or("index")?,
                vec![wire.local_addr()?],
            );
            engine.peers.insert(key, peer);
            let plane = running(engine);
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            let (tun, tun_peer) = datagrams()?;
            let mut io = Io::new(&socket, tun, &Config::default(), outgoing)?;
            let mut batch = io.pipeline.take().ok_or("batch")?;
            let packets = if outgoing {
                [(NODE, FAR), (OTHER, FAR), (NODE, FAR), (NODE, OTHER)]
                    .map(|(src, dst)| udp(src, dst, (40000, 53)))
            } else {
                [(53, 40000), (53, 40001), (53, 40000), (54, 40000)]
                    .map(|ports| udp(FAR, NODE, ports))
            };
            batch.count = packets.len();
            for (i, packet) in packets.iter().enumerate() {
                batch.bind(i, &session);
                let (slot, bytes) = (&mut batch.slots[i], batch.arena.slot_mut(i));
                bytes[16..16 + packet.len()].copy_from_slice(packet);
                slot.peer = Some(key);
                slot.len = packet.len();
                if outgoing {
                    slot.packet = Packet::parse(packet);
                    let ticket = session.reserve_unowned_at(Clock::now(), 1280);
                    slot.job = Some(Job::Seal(ticket.map_err(|e| format!("{e:?}"))?));
                } else {
                    let sealed = remote.seal_test(1280, bytes, packet.len());
                    slot.len = sealed.map_err(|e| format!("{e:?}"))?;
                    slot.address = Some(wire.local_addr()?);
                    slot.job = Some(Job::Open);
                }
            }
            io.pipeline.submit(batch);
            let mut batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
            io.complete(&plane, &mut batch, outgoing)?;
            assert_eq!(io.stats.policy_drop, 2, "outgoing {outgoing}");
            let passed = batch.slots[..4].iter().map(|work| work.result.is_some());
            assert!(passed.eq([true, false, true, false]), "outgoing {outgoing}");
            if !outgoing {
                let mut frame = [0; 2048];
                assert!(tun_peer.recv(&mut frame)? > VNET_LEN);
            }
        }
        Ok(())
    }
    #[test]
    fn the_writer_keeps_the_order_and_returns_every_batch() -> TestResult {
        const ROUNDS: u16 = 100;
        let packet = udp(FAR, NODE, (53, 40000));
        let plane = running(super::super::Engine::new(test_identity()));
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (tun, tun_peer) = datagrams()?;
        tun_peer.set_read_timeout(Some(Duration::from_secs(10)))?;
        let config = Config {
            offload: Offload::Off,
            ..Config::default()
        };
        let pool = CryptoPool::new(1, "test", 2)?;
        let mut io = Io::on_pool(&socket, tun, &config, false, Some(pool))?;
        std::thread::scope(|scope| -> TestResult {
            let mut writer = TunWriter::spawn(scope, &config, &io, &plane)?;
            let mut frame = [0; 2048];
            for round in 0..ROUNDS {
                let mut ids = round * 4..;
                for _ in 0..4 {
                    let mut batch = io.pipeline.take().ok_or("batch")?;
                    batch.count = 1;
                    batch.generation = plane.generation();
                    let bytes = &mut batch.arena.slot_mut(0)[16..16 + packet.len()];
                    bytes.copy_from_slice(&packet);
                    bytes[4..6].copy_from_slice(&ids.next().ok_or("id")?.to_be_bytes());
                    batch.slots[0].result = Some(packet.len());
                    writer.put(batch)?;
                }
                for id in round * 4..round * 4 + 4 {
                    let n = tun_peer.recv(&mut frame)?;
                    assert_eq!(n, VNET_LEN + packet.len());
                    let at = VNET_LEN + 4;
                    assert_eq!(frame[at..at + 2], id.to_be_bytes());
                }
                let limit = Instant::now() + Duration::from_secs(10);
                while io.pipeline.reclaimed() != usize::from(round * 4 + 4) {
                    assert!(Instant::now() < limit, "a batch is lost");
                    io.pipeline.reclaim();
                    std::thread::yield_now();
                }
            }
            Ok(())
        })
    }
    #[test]
    fn the_writer_follows_the_gro_switch() -> TestResult {
        let (header, packet) = ermine_io::tun::offload::tests::fixture(false, false, 2000);
        let plane = running(super::super::Engine::new(test_identity()));
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (tun, tun_peer) = datagrams()?;
        tun_peer.set_read_timeout(Some(Duration::from_secs(10)))?;
        let config = Config::default();
        let pool = CryptoPool::new(1, "test", 2)?;
        let mut io = Io::on_pool(&socket, tun, &config, false, Some(pool))?;
        std::thread::scope(|scope| -> TestResult {
            let mut writer = TunWriter::spawn(scope, &config, &io, &plane)?;
            let mut frame = [0; 4096];
            for (off, frames) in [(false, 1), (true, 2), (false, 1)] {
                let flag = if off {
                    ermine_io::control::TUN_TCP_GRO_OFF
                } else {
                    0
                };
                ermine_io::control::GLOBAL.set(flag);
                let mut segments = Segments::new(header, &packet, 1420).ok_or("segments")?;
                let mut batch = io.pipeline.take().ok_or("batch")?;
                batch.generation = plane.generation();
                while let Some(n) = segments.next(&mut batch.arena.slot_mut(batch.count)[16..]) {
                    let i = batch.count;
                    batch.slots[i].result = Some(n);
                    batch.count += 1;
                }
                assert_eq!(batch.count, 2);
                writer.put(batch)?;
                let mut payload = 0;
                for _ in 0..frames {
                    payload += tun_peer.recv(&mut frame)? - VNET_LEN - 40;
                }
                assert_eq!(payload, 2000);
            }
            Ok(())
        })
    }
    #[test]
    fn a_dead_writer_shows_its_error_without_a_put() -> TestResult {
        let packet = udp(FAR, NODE, (53, 40000));
        let plane = running(super::super::Engine::new(test_identity()));
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let config = Config::default();
        let pool = CryptoPool::new(1, "test", 2)?;
        // Opened for reading only: every write fails.
        let mut io = Io::on_pool(
            &socket,
            File::open("/dev/null")?,
            &config,
            false,
            Some(pool),
        )?;
        std::thread::scope(|scope| -> TestResult {
            let mut writer = TunWriter::spawn(scope, &config, &io, &plane)?;
            let mut batch = io.pipeline.take().ok_or("batch")?;
            batch.count = 1;
            batch.generation = plane.generation();
            batch.arena.slot_mut(0)[16..16 + packet.len()].copy_from_slice(&packet);
            batch.slots[0].result = Some(packet.len());
            writer.put(batch)?;
            let limit = Instant::now() + Duration::from_secs(10);
            while writer.failed().is_none() {
                assert!(Instant::now() < limit, "the error is lost");
                std::thread::yield_now();
            }
            Ok(())
        })
    }
    #[test]
    fn inbound_completion_rechecks_authorization() -> TestResult {
        for revocation in 0..5 {
            let (sender, receiver) = ermine_io::pipeline::tests::pair()?;
            let (_, bytes) = ermine_io::tun::offload::tests::fixture(false, false, 100);
            let packet = Packet::parse(&bytes).ok_or("packet")?;
            let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
            let identity = test_identity();
            let mut engine = super::super::Engine::new(identity);
            permit_reply(&mut engine, packet, key);
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            let mut io = io(&socket, false)?;
            let send = sender.transport_sender().ok_or("sender")?;
            let session = receiver.transport_sender().ok_or("receiver")?;
            let batch = io.pipeline.take().ok_or("batch")?;
            let from = socket.local_addr()?;
            let (batch, ciphertexts) = open_batch(batch, &send, &session, &bytes, key, from, 1)?;
            engine.peers.insert(
                key,
                super::super::Peer::new(PeerIndex::new(2).ok_or("index")?, receiver),
            );
            io.pipeline.submit(batch);
            let mut batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
            match revocation {
                0 => engine.ownership.clear(),
                1 => engine.addresses.clear(),
                2 => engine.peers.retain(|_, _| false),
                3 => {
                    engine.peers.get_mut(&key).ok_or("peer")?.tunnel =
                        ermine_io::pipeline::tests::pair()?.1;
                }
                _ => (),
            }
            let state = DataPlane::Running {
                engine,
                deadline: (revocation == 4).then(Instant::now),
            };
            let plane = Plane::new(state);
            io.complete(&plane, &mut batch, false)?;
            assert_eq!(io.stats.tun_written, 0, "{revocation}");
            let expired = u64::from(revocation == 4);
            assert_eq!(io.stats.deadline_drop, expired, "{revocation}");
            assert_eq!(
                io.stats.policy_drop + io.stats.crypto_drop,
                1 - expired,
                "{revocation}"
            );
            // A packet that is refused still uses its counter.
            if matches!(revocation, 0 | 1 | 4) {
                let mut state = lock(&plane);
                let engine = state.retained_mut().ok_or("retained engine")?;
                let peer = engine.peers.get_mut(&key).ok_or("peer")?;
                assert!(revocation != 4 || peer.roaming.is_none());
                assert_replays(&mut peer.tunnel, &session, ciphertexts)?;
            }
        }
        Ok(())
    }
    fn datagrams() -> std::io::Result<(File, UnixDatagram)> {
        let (ours, theirs) = UnixDatagram::pair()?;
        ours.set_nonblocking(true)?;
        Ok((File::from(std::os::fd::OwnedFd::from(ours)), theirs))
    }
    fn exit_tun(file: File, map: Option<ExitMap>) -> ExitTun {
        ExitTun {
            file: file.into(),
            live: true,
            map,
            stale: false,
        }
    }
    fn exit_io(
        socket: &UdpSocket,
        outgoing: bool,
        map: Option<ExitMap>,
    ) -> TestResult<(Io<'_>, UnixDatagram, UnixDatagram)> {
        let (main, main_peer) = datagrams()?;
        let (exit, exit_peer) = datagrams()?;
        let mut io = Io::new(socket, main, &Config::default(), outgoing)?;
        io.exit_tuns.push(exit_tun(exit, map));
        Ok((io, main_peer, exit_peer))
    }
    fn inside_map() -> ExitMap {
        ExitMap::new(INSIDE.into(), NODE.into())
    }
    #[allow(clippy::vec_box)] // Pipeline::recycle takes the box.
    fn queue_full(io: &mut Io<'_>) -> Vec<Box<Batch>> {
        io.fq = Some(ermine_io::fq::FqCodel::new(
            ermine_io::fq::Config {
                limit: 64,
                stride: io.mtu,
                keep: MAX_UNSHED,
            },
            1,
        ));
        let mut held = Vec::new();
        while let Some(batch) = io.pipeline.take() {
            held.push(batch);
        }
        held
    }
    const NODE: [u8; 4] = [100, 64, 0, 1];
    const INSIDE: [u8; 4] = [192, 0, 2, 1];
    const FAR: [u8; 4] = [8, 8, 8, 8];
    fn sums(p: &[u8]) -> (u16, u16) {
        let pseudo = if p[9] == 1 {
            0
        } else {
            u32::from(ones(&p[12..20], 0))
                + u32::try_from(p.len() - 20).unwrap_or(0)
                + u32::from(p[9])
        };
        (ones(&p[..20], 0), ones(&p[20..], pseudo))
    }
    fn ip_packet(proto: u8, src: [u8; 4], dst: [u8; 4], body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 7, 0x40, 0, 64, proto, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(body);
        let total = u16::try_from(p.len()).unwrap_or(0);
        p[2..4].copy_from_slice(&total.to_be_bytes());
        let field = if proto == 17 { 26 } else { 22 };
        let (header, body) = sums(&p);
        p[10..12].copy_from_slice(&(!header).to_be_bytes());
        p[field..field + 2].copy_from_slice(&(!body).to_be_bytes());
        assert_eq!(sums(&p), (0xffff, 0xffff));
        p
    }
    fn udp(src: [u8; 4], dst: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
        let mut body = [ports.0.to_be_bytes(), ports.1.to_be_bytes()].concat();
        body.extend_from_slice(&[0, 13, 0, 0, b'e', b'x', b'i', b't', 1]);
        ip_packet(17, src, dst, &body)
    }
    // An open connection's segment, without a TCP checksum.
    fn tcp(src: [u8; 4], dst: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 41, 0, 7, 0x40, 0, 64, 6, 0, 0];
        p.extend([src, dst].concat());
        p.extend([ports.0.to_be_bytes(), ports.1.to_be_bytes()].concat());
        p.extend([0, 0, 0, 1, 0, 0, 0, 9, 0x50, 0x18, 1, 0, 0, 0, 0, 0, 5]);
        let sum = !ones(&p[..20], 0);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p
    }
    fn exit_engine(
        tunnel: ermine_wg::Tunn,
        endpoint: SocketAddr,
    ) -> TestResult<(super::super::Engine, NodePublicKey)> {
        let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
        let mut engine = super::super::Engine::new(test_identity());
        engine.addresses.push(std::net::IpAddr::from(NODE).into());
        let map = Some(ExitMap::new(INSIDE.into(), NODE.into()));
        let mut slot = super::super::ExitSlot::new(1, (0, u16::MAX), INSIDE.into(), map);
        slot.set(Some(key), true, false);
        engine.exits.push(slot);
        let mut peer = test_peer(tunnel, PeerIndex::new(1).ok_or("index")?, vec![endpoint]);
        peer.roaming = Some(endpoint);
        engine.peers.insert(key, peer);
        Ok((engine, key))
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn timer_output_follows_the_path_alone() -> TestResult {
        let (tunnel, _) = ermine_io::pipeline::tests::pair()?;
        let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
        let ends: Vec<SocketAddr> = vec![
            "192.0.2.1:41641".parse()?,
            "198.51.100.1:41641".parse()?,
            "[2001:db8::1]:41641".parse()?,
        ];
        let mut peer = test_peer(tunnel, PeerIndex::new(1).ok_or("index")?, ends.clone());
        let identity = test_identity();
        let node = identity.private_key().public_key();
        let mut discovery = ermine_disco::discovery::Discovery::new(identity, node);
        let mut stats = Stats::default();
        let keepalive = [4; 32];
        let derp = Some(ermine_derp::synthetic(900));
        let home = std::cell::Cell::new(900);
        let mut queued = |peer: &mut super::super::Peer,
                          discovery: &ermine_disco::discovery::Discovery,
                          ring: Option<&ermine_derp::Out>,
                          bytes: &[u8],
                          roaming| {
            peer.roaming = roaming;
            let mut sender = Sender::new(ermine_core::underlay::Family::Dual);
            queue_all(
                &mut sender,
                (ring, home.get()),
                discovery,
                &key,
                bytes,
                peer,
                &mut stats,
            );
            sender.len()
        };
        assert_eq!(
            queued(&mut peer, &discovery, None, &keepalive, Some(ends[0])),
            1
        );
        assert_eq!(queued(&mut peer, &discovery, None, &keepalive, derp), 3);
        assert_eq!(queued(&mut peer, &discovery, None, &keepalive, None), 3);
        {
            let (_handle, _rx, ring) = ermine_derp::DerpHandle::new()?;
            let ring = Some(&ring);
            assert_eq!(queued(&mut peer, &discovery, ring, &keepalive, derp), 3);
            discovery.update(&[ermine_control::Peer {
                id: 1,
                public_key: key,
                disco_key: Some(ermine_crypto::keys::DiscoKeyPair::random().public()),
                endpoints: ends.clone(),
                home_derp: Some(900),
                ..Default::default()
            }]);
            assert_eq!(queued(&mut peer, &discovery, ring, &keepalive, derp), 3);
            ring.map(ermine_derp::Out::live)
                .ok_or("live")?
                .publish([900]);
            // Over DERP alone: copies would fail the peer's replay and timestamp checks.
            assert_eq!(queued(&mut peer, &discovery, ring, &keepalive, derp), 0);
            assert_eq!(queued(&mut peer, &discovery, ring, &keepalive, None), 0);
            home.set(0);
            assert_eq!(queued(&mut peer, &discovery, ring, &keepalive, None), 3);
            home.set(900);
            let mut out = [0; 256];
            let clock = Clock::now();
            let first = peer
                .tunnel
                .format_handshake_initiation(clock, &mut out, true);
            let TunnResult::WriteToNetwork(first) = first else {
                return Err("initiation".into());
            };
            let first = first.to_vec();
            assert_eq!(queued(&mut peer, &discovery, ring, &first, derp), 0);
            let retry = peer
                .tunnel
                .format_handshake_initiation(clock, &mut out, true);
            let TunnResult::WriteToNetwork(retry) = retry else {
                return Err("retry".into());
            };
            let retry = retry.to_vec();
            assert_eq!(queued(&mut peer, &discovery, ring, &retry, derp), 3);
            // Never where the kernel has no route for our sockets.
            let nested = ermine_disco::paths::Nested {
                unroutable: vec![ends[2].ip()],
                ..Default::default()
            };
            discovery.set_nested(&nested);
            assert_eq!(queued(&mut peer, &discovery, ring, &retry, derp), 2);
            discovery.set_nested(&ermine_disco::paths::Nested::default());
            let full = ring.ok_or("ring")?;
            while full.push_tagged(900, &key, &keepalive) {}
            assert_eq!(queued(&mut peer, &discovery, ring, &keepalive, derp), 3);
            peer.roaming = Some(ends[0]);
            for (mark, copies) in [(0, 0), (0x80, 1)] {
                let mut hybrid = [0; 1348];
                (hybrid[0], hybrid[3]) = (1, mark);
                let mut stats = Stats::default();
                let mut sender = Sender::new(ermine_core::underlay::Family::Dual);
                let derp = (ring, 900);
                queue_all(
                    &mut sender,
                    derp,
                    &discovery,
                    &key,
                    &hybrid,
                    &peer,
                    &mut stats,
                );
                assert_eq!((sender.len(), stats.derp_tx_drop), (1, copies));
            }
        }
        Ok(())
    }

    fn rx_woken(plane: &Plane) -> TestResult<bool> {
        let wake = plane.rx_wake();
        let mut fds = [PollFd::new(wake.fd(), PollFlags::IN)];
        let woken = poll(&mut fds, Some(&timespec(Duration::ZERO)))? == 1;
        wake.drain();
        Ok(woken)
    }

    #[test]
    fn a_tick_passes_over_tunnels_whose_timers_are_parked() -> TestResult {
        use ermine_crypto::x25519::{PublicKey, StaticSecret};
        const IDLE: u8 = 100;
        let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (mut engine, active) = exit_engine(ours, wire.local_addr()?)?;
        let secret = StaticSecret::from([1; 32]);
        let public = PublicKey::from(&secret);
        let idle = |i: u8| Export::<NodePublicKey>::from_bytes([100 + i; 32]).import();
        for i in 0..IDLE {
            let theirs = PublicKey::from(&StaticSecret::from([100 + i; 32]));
            let keepalive = (i == IDLE - 1).then_some(25);
            let tunnel = ermine_wg::Tunn::new(&secret, &public, &theirs, None, keepalive, 2);
            let index = PeerIndex::new(u32::from(i) + 2).ok_or("index")?;
            engine
                .peers
                .insert(idle(i), test_peer(tunnel, index, vec![]));
        }
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let mut io = io(&socket, false)?;
        io.tick(&plane, false)?;
        assert_eq!(io.timers.runs, u64::from(IDLE) + 1);
        let at = io.timers.at.ok_or("no deadline")?;
        assert!(at <= Instant::now() + Duration::from_secs(10));
        io.tick(&plane, false)?;
        io.tick(&plane, false)?;
        assert_eq!(io.timers.runs, u64::from(IDLE) + 1);
        {
            let mut state = plane.state.lock().map_err(|_| "lock")?;
            let e = state.retained_mut().ok_or("engine")?;
            let peer = e.peers.get_mut(&active).ok_or("peer")?;
            let mut out = [0; 256];
            let sealed =
                peer.tunnel
                    .encapsulate(Clock::now(), &udp(NODE, FAR, (40000, 53)), &mut out);
            assert!(matches!(sealed, TunnResult::WriteToNetwork(_)));
            peer.tunnel.backdate(Duration::from_secs(121));
        }
        io.tick(&plane, false)?;
        assert_eq!(io.timers.runs, u64::from(IDLE) + 2);
        io.tick(&plane, false)?;
        assert_eq!(io.timers.runs, u64::from(IDLE) + 2);

        let mut state = plane.state.lock().map_err(|_| "lock")?;
        let e = state.retained_mut().ok_or("engine")?;
        let key = idle(IDLE - 1);
        let (discovery, peers) = (&e.discovery, &mut e.peers);
        let peer = peers.get_mut(&key).ok_or("peer")?;
        let now = Clock::now();
        let runs = io.timers.runs;
        let left = io
            .wg_timers(discovery, &key, peer, now.plus(Duration::from_secs(20)))
            .ok_or("no keepalive deadline")?;
        assert!(left <= Duration::from_secs(5), "{left:?}");
        assert_eq!(io.timers.runs, runs);
        assert!(io.sender.is_empty());
        let later = now.plus(Duration::from_secs(26));
        assert!(io.wg_timers(discovery, &key, peer, later).is_some());
        assert_eq!(io.timers.runs, runs + 1);
        io.sender.abandon(&mut io.stats);
        Ok(())
    }

    // Runs the TX loop: `queued` packets wait for its start, `more` find it asleep. Returns the
    // copy it published by itself, and its final counters.
    fn transmitted(queued: u64, more: u64) -> TestResult<(Stats, Stats)> {
        const PEER: [u8; 4] = [100, 64, 0, 2];
        let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (mut engine, key) = exit_engine(ours, wire.local_addr()?)?;
        engine.ownership.insert(PEER.into(), key);
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let config = Config::default();
        let (tun, host) = datagrams()?;
        let parts = LaneParts {
            tun,
            pool: None,
            sending: Arc::new(ermine_core::underlay::ManagedSocket::new(
                socket.try_clone()?,
            )),
            hs: None,
            derp: None,
            routes: None,
        };
        let lane = &plane.lanes[0];
        let stop = AtomicBool::new(false);
        let frame = [&[0; VNET_LEN][..], &udp(NODE, PEER, (40000, 53))].concat();
        let feed = |count| (0..count).try_for_each(|_| host.send(&frame).map(|_| ()));
        feed(queued)?;
        let copy = std::thread::scope(|scope| -> TestResult<Stats> {
            let (socket, config, plane, stop) = (&socket, &config, &plane, &stop);
            let tx = scope
                .spawn(move || transmit(scope, socket, config, plane, (lane, true), stop, parts));
            if more > 0 {
                std::thread::sleep(Duration::from_millis(200));
            }
            let written = feed(more);
            let limit = Instant::now() + Duration::from_secs(20);
            while Instant::now() < limit && lock(&lane.tx_stats).udp_sent < queued + more {
                std::thread::sleep(Duration::from_millis(5));
            }
            if more > 0 {
                // An idle loop that keeps a deadline wakes within two periods.
                std::thread::sleep(PUBLISH * 3);
            }
            let copy = lock(&lane.tx_stats).clone();
            stop.store(true, Ordering::Release);
            lane.tx_wake.wake();
            tx.join().map_err(|_| "TX loop panicked")??;
            written?;
            Ok(copy)
        })?;
        let end = lock(&lane.tx_stats).clone();
        Ok((copy, end))
    }

    #[test]
    fn a_steady_flow_publishes_without_a_timer() {
        let ms = Duration::from_millis;
        let start = Instant::now();
        for gap in [100, 700, 1000, 1024, 3000] {
            // The last copy came from the timer, just before a packet.
            let mut report = next_publish(start, start + PUBLISH, false);
            let mut now = start + PUBLISH + ms(140);
            for _ in 0..50 {
                let copied = now >= report;
                if copied {
                    report = next_publish(report, now, false);
                }
                let wait = publish_wait(!copied, report, now);
                assert!(wait.is_none_or(|wait| wait > ms(gap)), "{gap} ms: {wait:?}");
                now += ms(gap);
            }
        }
        assert_eq!(publish_wait(true, start, start + PUBLISH), Some(ms(0)));
        let now = start + ms(3000);
        assert_eq!(next_publish(start, now, true), now + PUBLISH);
    }

    #[test]
    fn a_lone_packet_wakes_the_tx_loop_once() -> TestResult {
        let (copy, end) = transmitted(0, 1)?;
        assert_eq!(copy.udp_sent, 1);
        // One sleep ends with the packet, one with the stop, each after one look at an empty TUN.
        assert!(end.polls <= 2, "{}", end.polls);
        assert!(end.tun_batches[0] <= 2, "{:?}", end.tun_batches);
        Ok(())
    }

    #[test]
    fn the_send_threads_last_counts_are_published() -> TestResult {
        // Over `SMALL_SEND`: pinned hosts and aarch64 hand it to the send thread.
        let (copy, _) = transmitted(8, 0)?;
        assert_eq!(copy.udp_sent, 8);
        Ok(())
    }

    #[test]
    fn a_send_on_an_aged_session_wakes_the_rx_tick() -> TestResult {
        let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (engine, key) = exit_engine(ours, wire.local_addr()?)?;
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, _main_peer, exit_peer) = exit_io(&socket, true, Some(inside_map()))?;
        let frame = [&[0; VNET_LEN][..], &udp(INSIDE, FAR, (40000, 53))].concat();
        let send = |io: &mut Io| -> TestResult {
            exit_peer.send(&frame)?;
            assert!(io.outbound(&plane)?);
            let mut batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
            io.complete(&plane, &mut batch, true)?;
            io.pipeline.recycle(batch);
            Ok(())
        };
        send(&mut io)?;
        assert!(!rx_woken(&plane)?);
        {
            let mut state = plane.state.lock().map_err(|_| "lock")?;
            let e = state.retained_mut().ok_or("engine")?;
            let peer = e.peers.get_mut(&key).ok_or("peer")?;
            peer.tunnel.backdate(Duration::from_secs(121));
        }
        send(&mut io)?;
        assert!(rx_woken(&plane)?);
        send(&mut io)?;
        assert!(!rx_woken(&plane)?);
        Ok(())
    }

    #[test]
    fn tsmp_from_the_tun_is_not_sent() -> TestResult {
        let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (engine, _key) = exit_engine(ours, wire.local_addr()?)?;
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, _main_peer, exit_peer) = exit_io(&socket, true, Some(inside_map()))?;
        let mut forged = [0; tsmp::ADVERTISEMENT_MAX];
        let len = tsmp::message(
            INSIDE.into(),
            FAR.into(),
            tsmp::ADVERTISEMENT,
            &[7; 32],
            &mut forged,
        )
        .ok_or("message")?;
        for (packet, sent) in [(&forged[..len], 0), (&udp(INSIDE, FAR, (40000, 53))[..], 1)] {
            exit_peer.send(&[&[0; VNET_LEN][..], packet].concat())?;
            io.outbound(&plane)?;
            assert_eq!(io.stats.drops.source, 1);
            if sent == 1 {
                let batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
                assert_eq!(batch.slots[0].len, packet.len());
                io.pipeline.recycle(batch);
            }
        }
        Ok(())
    }

    #[test]
    fn a_peer_that_knows_us_by_another_address_gets_and_uses_it() -> TestResult {
        const ALIAS: [u8; 4] = [100, 99, 0, 7];
        let (ours, mut theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (mut engine, key) = exit_engine(ours, wire.local_addr()?)?;
        let index = PeerIndex::new(1).ok_or("index")?;
        engine.receiver_indices.insert(index, key);
        let peer = engine.peers.get_mut(&key).ok_or("peer")?;
        let pair = Some((NODE.into(), ALIAS.into()));
        peer.alias = ermine_io::tun::alias::Alias::new(pair, None).map(Box::new);
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        let (mut tx, _main, exit_peer) = exit_io(&socket, true, Some(inside_map()))?;
        exit_peer.send(&[&[0; VNET_LEN][..], &udp(INSIDE, FAR, (40000, 53))].concat())?;
        assert!(tx.outbound(&plane)?);
        let mut batch = ermine_io::pipeline::tests::wait(&mut tx.pipeline)?;
        tx.complete(&plane, &mut batch, true)?;
        let (mut sealed, mut plain) = ([0; 2048], [0; 2048]);
        let n = wire.recv(&mut sealed)?;
        let mut limiter = ermine_io::pipeline::tests::limiter();
        let TunnResult::WriteToTunnel(sent) =
            theirs.decapsulate(Clock::now(), &mut limiter, None, &sealed[..n], &mut plain)
        else {
            return Err("no packet".into());
        };
        assert_eq!(sent, udp(ALIAS, FAR, (40000, 53)));

        let (mut rx, _main, exit_peer) = exit_io(&socket, false, Some(inside_map()))?;
        let TunnResult::WriteToNetwork(reply) =
            theirs.encapsulate(Clock::now(), &udp(FAR, ALIAS, (53, 40000)), &mut sealed)
        else {
            return Err("sealed".into());
        };
        wire.send_to(reply, socket.local_addr()?)?;
        receive(&mut rx, &plane, 1)?;
        let n = exit_peer.recv(&mut plain)?;
        assert_eq!(plain[VNET_LEN..n], udp(FAR, INSIDE, (53, 40000)));
        Ok(())
    }

    #[test]
    fn a_receive_on_an_aged_session_runs_the_tick_now() -> TestResult {
        let (ours, mut theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (mut engine, key) = exit_engine(ours, wire.local_addr()?)?;
        engine
            .receiver_indices
            .insert(PeerIndex::new(1).ok_or("index")?, key);
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        let mut io = io(&socket, false)?;
        let mut deliver = |io: &mut Io| -> TestResult {
            let mut out = [0; 2048];
            let TunnResult::WriteToNetwork(sealed) =
                theirs.encapsulate(Clock::now(), &udp(FAR, NODE, (53, 40000)), &mut out)
            else {
                return Err("sealed".into());
            };
            wire.send_to(sealed, socket.local_addr()?)?;
            io.control_due = None;
            receive(io, &plane, 1)
        };
        let due_now = |io: &Io| io.control_due.is_some_and(|t| t <= Instant::now());
        deliver(&mut io)?;
        assert!(!due_now(&io));
        {
            let mut state = plane.state.lock().map_err(|_| "lock")?;
            let e = state.retained_mut().ok_or("engine")?;
            let peer = e.peers.get_mut(&key).ok_or("peer")?;
            peer.tunnel.backdate(Duration::from_secs(166));
        }
        deliver(&mut io)?;
        assert!(due_now(&io));
        deliver(&mut io)?;
        assert!(!due_now(&io));
        Ok(())
    }

    #[test]
    fn a_packet_without_a_session_wakes_discovery_and_the_rx_tick() -> TestResult {
        packet_without_a_session(false)?;
        packet_without_a_session(true)
    }

    fn packet_without_a_session(offload: bool) -> TestResult {
        use ermine_crypto::x25519::{PublicKey, StaticSecret};
        let (ka, kb) = (StaticSecret::from([1; 32]), StaticSecret::from([2; 32]));
        let fresh = ermine_wg::Tunn::new(
            &ka,
            &PublicKey::from(&ka),
            &PublicKey::from(&kb),
            None,
            None,
            1,
        );
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (mut engine, key) = exit_engine(fresh, wire.local_addr()?)?;
        engine.discovery.update(&[ermine_control::Peer {
            id: 1,
            public_key: key,
            disco_key: Some(ermine_crypto::keys::DiscoKeyPair::random().public()),
            endpoints: vec![wire.local_addr()?],
            ..Default::default()
        }]);
        let idle = Duration::from_secs(60);
        assert!(!engine.discovery.sent_within(idle, Instant::now()));
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let hs = Handshakes::new()?;
        let (mut io, _main_peer, exit_peer) = exit_io(&socket, true, Some(inside_map()))?;
        io.hs = offload.then_some(&hs);
        exit_peer.send(&[&[0; VNET_LEN][..], &udp(INSIDE, FAR, (40000, 53))].concat())?;
        while io.outbound(&plane)? {}
        assert!(rx_woken(&plane)?);
        let mut state = plane.state.lock().map_err(|_| "lock")?;
        let e = state.retained_mut().ok_or("engine")?;
        assert!(e.discovery.sent_within(idle, Instant::now()));
        assert!(e.staged.take(&key).is_some());
        Ok(())
    }

    #[test]
    fn packets_for_a_silent_peer_are_not_crypto_errors() -> TestResult {
        use ermine_crypto::x25519::{PublicKey, StaticSecret};
        let (ka, kb) = (StaticSecret::from([1; 32]), StaticSecret::from([2; 32]));
        let (ours, theirs) = (PublicKey::from(&ka), PublicKey::from(&kb));
        let fresh = ermine_wg::Tunn::new(&ka, &ours, &theirs, None, None, 1);
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (mut engine, key) = exit_engine(fresh, wire.local_addr()?)?;
        let old = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .ok_or("uptime")?;
        for _ in 0..16 {
            engine.staged.push(key, 1, &COLD, old);
        }
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, _main_peer, exit_peer) = exit_io(&socket, true, Some(inside_map()))?;
        exit_peer.send(&[&[0; VNET_LEN][..], &udp(INSIDE, FAR, (40000, 53))].concat())?;
        while io.outbound(&plane)? {}
        let count = |stats: &Stats, name| {
            let drops = Stats::default().drop_counters(stats);
            drops.iter().find(|d| d.0 == name).map(|d| d.1)
        };
        assert_eq!(count(&io.stats, "no-session"), Some(1), "displaced");
        let mut state = plane.state.lock().map_err(|_| "lock")?;
        let e = state.retained_mut().ok_or("engine")?;
        io.upkeep(e, Clock::now(), false);
        assert_eq!(count(&io.stats, "no-session"), Some(16), "expired");
        assert_eq!(count(&io.stats, "crypto"), Some(0));
        assert!(e.staged.take(&key).is_some());
        Ok(())
    }

    #[test]
    fn packets_with_no_path_skip_endpoints_without_a_route() -> TestResult {
        let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let dead: SocketAddr = "192.0.2.99:41641".parse()?;
        let (mut engine, key) = exit_engine(ours, wire.local_addr()?)?;
        engine.advertise.insert(key, std::net::IpAddr::from(FAR));
        engine.discovery.set_nested(&ermine_disco::paths::Nested {
            unroutable: vec![dead.ip()],
            ..Default::default()
        });
        {
            let peer = engine.peers.get_mut(&key).ok_or("peer")?;
            peer.roaming = None;
            peer.endpoints.push(dead);
        }
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, _main_peer, exit_peer) = exit_io(&socket, true, Some(inside_map()))?;
        exit_peer.send(&[&[0; VNET_LEN][..], &udp(INSIDE, FAR, (40000, 53))].concat())?;
        assert!(io.outbound(&plane)?);
        let mut batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
        io.complete(&plane, &mut batch, true)?;
        io.pipeline.recycle(batch);
        assert_eq!(io.stats.udp_sent + io.stats.udp_unsent, 1);
        let mut state = plane.state.lock().map_err(|_| "lock")?;
        let e = state.retained_mut().ok_or("engine")?;
        {
            let before = io.sender.len();
            io.advertise_disco(e, &key, Clock::now());
            assert_eq!(io.sender.len(), before + 1);
            e.staged
                .push(key, 1, &udp(NODE, FAR, (40000, 53)), Instant::now());
            io.flush_staged(e, &key, Clock::now());
            assert_eq!(io.sender.len(), before + 2);
        }
        assert!(e.peers.get_mut(&key).is_some());
        Ok(())
    }

    #[test]
    fn host_link_scoped_traffic_is_its_own_reason() {
        let ip = |s: &str| {
            s.parse::<std::net::IpAddr>()
                .unwrap_or(std::net::IpAddr::from([0; 4]))
        };
        assert!(link_scoped(ip("fe80::1"), ip("ff02::16")));
        assert!(link_scoped(ip("100.64.0.1"), ip("224.0.0.251")));
        assert!(link_scoped(ip("fd7a:115c:a1e0::1"), ip("ff02::fb")));
        assert!(link_scoped(ip("100.64.0.1"), ip("255.255.255.255")));
        assert!(link_scoped(ip("169.254.1.1"), ip("100.64.0.2")));
        assert!(!link_scoped(ip("100.64.0.1"), ip("100.64.0.2")));
        assert!(!link_scoped(
            ip("fd7a:115c:a1e0::1"),
            ip("fd7a:115c:a1e0::2")
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One device, every source it can show.
    fn exit_device_packets_leave_under_the_node_address() -> TestResult {
        let (ours, mut theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        wire.set_read_timeout(Some(Duration::from_secs(10)))?;
        let (engine, _) = exit_engine(ours, wire.local_addr()?)?;
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, _main_peer, exit_peer) = exit_io(&socket, true, Some(inside_map()))?;
        let mut limiter = ermine_io::pipeline::tests::limiter();
        let mut drain = |io: &mut Io| {
            let mut opened = Vec::new();
            while io.outbound(&plane)? {
                let mut batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
                io.complete(&plane, &mut batch, true)?;
                let sent = batch.count;
                io.pipeline.recycle(batch);
                for _ in 0..sent {
                    let (mut datagram, mut out) = ([0; 2048], [0; 2048]);
                    let n = wire.recv(&mut datagram)?;
                    let now = Clock::now();
                    match theirs.decapsulate(now, &mut limiter, None, &datagram[..n], &mut out) {
                        TunnResult::WriteToTunnel(packet) => opened.push(packet.to_vec()),
                        other => return Err(format!("{other:?}").into()),
                    }
                }
            }
            Ok::<_, Box<dyn std::error::Error>>(opened)
        };
        let mut carry = |io: &mut Io, frame: &[u8]| {
            exit_peer.send(frame)?;
            drain(io)
        };
        let framed = |packet: &[u8]| [&[0; VNET_LEN][..], packet].concat();
        let inside = udp(INSIDE, FAR, (40000, 53));
        let opened = carry(&mut io, &framed(&inside))?;
        assert_eq!(opened, [udp(NODE, FAR, (40000, 53))]);
        assert_eq!(sums(&opened[0]), (0xffff, 0xffff));
        {
            let mut state = plane.state.lock().map_err(|_| "lock")?;
            let e = state.retained_mut().ok_or("engine")?;
            let now = Instant::now();
            let sent = |bytes: &[u8]| Packet::parse(bytes).map(Packet::reverse).ok_or("packet");
            assert!(e.exits[0].knows(sent(&opened[0])?, now));
            assert!(!e.exits[0].knows(sent(&inside)?, now));
            assert!(!e.flows.contains(sent(&opened[0])?, now));
        }
        for (i, src) in [[192, 168, 1, 5], [192, 0, 2, 2], NODE]
            .into_iter()
            .enumerate()
        {
            assert_eq!(
                carry(&mut io, &framed(&udp(src, FAR, (40000, 53))))?.len(),
                0
            );
            assert_eq!(io.stats.drops.source, i as u64 + 1);
            assert_eq!(io.stats.tun_read, i as u64 + 2);
            assert_eq!(io.exit_tuns[0].stale, src == NODE);
        }
        let waiting = ermine_io::tun::exit_nat::take_refused();
        for src in [[192, 168, 1, 5], [192, 0, 2, 2], NODE] {
            let flow = ermine_io::tun::exit_nat::Flow {
                proto: 17,
                src: FAR.into(),
                dst: src.into(),
                a: 53,
                b: 40000,
            };
            assert!(waiting.contains(&flow), "{src:?}");
        }
        let map = io.exit_tuns[0].map.take();
        assert_eq!(carry(&mut io, &framed(&inside))?.len(), 0);
        assert_eq!((io.stats.drops.source, io.stats.policy_drop), (4, 4));
        io.exit_tuns[0].map = map;
        let (header, mut tso) = ermine_io::tun::offload::tests::fixture(false, false, 5000);
        tso[12..16].copy_from_slice(&INSIDE);
        let mut frame = vec![0; VNET_LEN];
        header.encode(&mut frame);
        frame.extend_from_slice(&tso);
        io.batch = 2;
        let read = io.stats.tun_read;
        let opened = carry(&mut io, &frame)?;
        assert_eq!(opened.len(), 5);
        let mut payload = Vec::new();
        for segment in &opened {
            assert_eq!(segment[12..16], NODE);
            assert_eq!(sums(segment), (0xffff, 0xffff));
            payload.extend_from_slice(&segment[40..]);
        }
        assert_eq!(payload, tso[40..]);
        assert_eq!((io.stats.tun_read, io.stats.drops.source), (read + 1, 4));
        let held = queue_full(&mut io);
        exit_peer.send(&framed(&udp(NODE, FAR, (40000, 53))))?;
        assert!(!io.outbound(&plane)?);
        exit_peer.send(&framed(&inside))?;
        assert!(io.outbound(&plane)?);
        let queued = io.fq.as_ref().map_or(0, ermine_io::fq::FqCodel::len);
        assert_eq!((io.stats.drops.source, queued), (5, 1));
        for batch in held {
            io.pipeline.recycle(batch);
        }
        assert_eq!(carry(&mut io, &framed(&inside))?.len(), 2);
        assert_eq!(io.stats.drops.source, 5);
        Ok(())
    }

    #[test]
    fn exit_replies_reach_the_device_under_its_own_address() -> TestResult {
        let (sender, receiver) = ermine_io::pipeline::tests::pair()?;
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut engine, key) = exit_engine(receiver, socket.local_addr()?)?;
        let sent = udp(NODE, FAR, (40000, 53));
        let recorded = Packet::parse(&sent).ok_or("sent")?;
        engine.exits[0].record(
            &recorded,
            Instant::now(),
            (&engine.addresses, &engine.ownership),
        );
        let host = [100, 64, 0, 3];
        let plain = udp(host, NODE, (7, 40001));
        let parsed = Packet::parse(&plain).ok_or("plain")?;
        engine.ownership.insert(parsed.src, key);
        // Our idle TCP to the exit itself: only the slot still knows it.
        let (idle, unknown) = (tcp(host, NODE, (22, 40002)), tcp(host, NODE, (22, 40003)));
        let ours = Packet::parse(&idle).ok_or("idle")?.reverse();
        record_flow(&mut engine, 0, &ours, Instant::now());
        engine.flows.clear();
        engine.flows.record(&parsed.reverse(), Instant::now());
        let reply = udp(FAR, NODE, (53, 40000));
        let quote = [&[3, 4, 0, 0, 0, 0, 5, 0][..], &sent].concat();
        let error = ip_packet(1, [198, 51, 100, 1], NODE, &quote);
        let whole = udp(FAR, NODE, (53, 40000));
        let piece = |dst: [u8; 4], id: u8, offset: u8| {
            let mut p = whole.clone();
            p.resize(whole.len() + 80, 3);
            p[16..20].copy_from_slice(&dst);
            let total = u16::try_from(p.len()).unwrap_or(0);
            p[2..8].copy_from_slice(&[0, 0, 0, id, if offset == 0 { 0x20 } else { 0 }, offset]);
            p[2..4].copy_from_slice(&total.to_be_bytes());
            p[24..26].copy_from_slice(&512_u16.to_be_bytes());
            p[10..12].fill(0);
            let sum = !ones(&p[..20], 0);
            p[10..12].copy_from_slice(&sum.to_be_bytes());
            p
        };
        let (first, later, stray) = (piece(NODE, 8, 0), piece(NODE, 8, 12), piece(NODE, 9, 12));
        let (mut io, main_peer, exit_peer) = exit_io(&socket, false, Some(inside_map()))?;
        main_peer.set_nonblocking(true)?;
        exit_peer.set_nonblocking(true)?;
        let mut batch = io.pipeline.take().ok_or("batch")?;
        let packets = [
            &reply, &error, &plain, &first, &stray, &later, &idle, &unknown,
        ];
        batch.count = packets.len();
        let seal = sender.transport_sender().ok_or("sender")?;
        for (i, packet) in packets.into_iter().enumerate() {
            let slot = &mut batch.slots[i];
            batch.arena.slot_mut(i)[16..16 + packet.len()].copy_from_slice(packet);
            slot.len = seal
                .seal_test(1280, batch.arena.slot_mut(i), packet.len())
                .map_err(|e| format!("{e:?}"))?;
            let index = u32::from_le_bytes(batch.arena.slot_mut(i)[4..8].try_into()?);
            slot.peer = Some(key);
            slot.address = Some(socket.local_addr()?);
            slot.job = Some(Job::Open);
            let session = engine
                .peers
                .get_mut(&key)
                .and_then(|peer| peer.tunnel.transport_receiver(index))
                .ok_or("receiver")?;
            batch.bind(i, &session);
        }
        let plane = running(engine);
        io.pipeline.submit(batch);
        let mut batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
        io.complete(&plane, &mut batch, false)?;
        let drops = (io.stats.drops.source, io.stats.drops.acl);
        assert_eq!((io.stats.tun_written, drops), (6, (1, 1)));
        let mut frame = [0; 2048];
        let n = exit_peer.recv(&mut frame)?;
        let got = &frame[VNET_LEN..n];
        assert_eq!(got, udp(FAR, INSIDE, (53, 40000)));
        assert_eq!(sums(got), (0xffff, 0xffff));
        let mut rest = Vec::new();
        while let Ok(n) = exit_peer.recv(&mut frame) {
            rest.push(frame[VNET_LEN..n].to_vec());
        }
        assert_eq!(rest.len(), 3);
        let at = rest.iter().position(|p| p[9] == 1).ok_or("no error")?;
        let got = rest.remove(at);
        let inside_quote = [&quote[..8], &udp(INSIDE, FAR, (40000, 53))].concat();
        assert_eq!(got, ip_packet(1, [198, 51, 100, 1], INSIDE, &inside_quote));
        assert_eq!(sums(&got), (0xffff, 0xffff));
        assert_eq!(sums(&got[28..]), (0xffff, 0xffff));
        let mut translated = piece(INSIDE, 8, 0);
        let pair = |p: &[u8]| u32::from(ones(&p[12..20], 0)) + u32::from(ones(&p[26..28], 0));
        assert_eq!(pair(&first) % 0xffff, pair(&rest[0]) % 0xffff);
        translated[26..28].copy_from_slice(&rest[0][26..28]);
        assert_eq!(rest, [translated, piece(INSIDE, 8, 12)]);
        let n = main_peer.recv(&mut frame)?;
        assert_eq!(frame[VNET_LEN..n], plain[..]);
        let n = main_peer.recv(&mut frame)?;
        assert_eq!(frame[VNET_LEN..n], idle[..]);
        assert!(main_peer.recv(&mut frame).is_err());
        Ok(())
    }

    const NODE6: [u8; 16] = [
        0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];
    fn far6(net: u8) -> [u8; 16] {
        [0x20, 1, 0xd, 0xb8, 0, net, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    }
    fn tcp6(src: [u8; 16], dst: [u8; 16], ports: [u8; 4], flags: u8) -> Vec<u8> {
        let head = [0x60, 0, 0, 0, 0, 20, 6, 64];
        let tcp = [0, 0, 0, 1, 0, 0, 0, 9, 0x50, flags, 1, 0, 0, 0, 0, 0];
        [&head[..], &src, &dst, &ports, &tcp].concat()
    }
    // An exit that offers IPv6, as an exit device or with `--exit-node`.
    fn engine6(
        tunnel: ermine_wg::Tunn,
        endpoint: SocketAddr,
        device: u8,
        state: super::super::exit6::Exit6,
    ) -> TestResult<(super::super::Engine, NodePublicKey)> {
        let (mut engine, key) = exit_engine(tunnel, endpoint)?;
        engine.addresses.push(std::net::IpAddr::from(NODE6).into());
        if device == 0 {
            engine.exits.clear();
            engine.exit_node = Some(super::super::ExitNode::parse("exit"));
            engine.exit_peer = Some(key);
            engine.ownership.set_prefixes(vec![("::/0".parse()?, key)]);
            engine.exit6 = state;
        } else {
            engine.exits[0].set(Some(key), true, true);
            engine.exits[0].exit6 = state;
        }
        Ok((engine, key))
    }

    #[test]
    fn an_exit_without_ipv6_is_refused_for() -> TestResult {
        for device in [0_u8, 1] {
            let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
            let wire = UdpSocket::bind("127.0.0.1:0")?;
            let long_ago = Instant::now()
                .checked_sub(Duration::from_secs(30))
                .ok_or("clock")?;
            let silent = exit6::silent(long_ago);
            let (engine, key) = engine6(ours, wire.local_addr()?, device, silent)?;
            let plane = running(engine);
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            let (mut io, main_peer, exit_peer) = exit_io(&socket, true, Some(inside_map()))?;
            let host = if device == 0 { &main_peer } else { &exit_peer };
            host.set_nonblocking(true)?;
            let ports = [0x9c, 0x40, 1, 187];
            let syn = |net| tcp6(NODE6, far6(net), ports, 2);
            let mut udp = syn(3);
            udp[6] = 17;
            udp[44..46].copy_from_slice(&[0, 20]);
            let mut subnet = tcp6(NODE6, far6(1), ports, 2);
            subnet[24..26].copy_from_slice(&[0xfd, 0]);
            // The first closes it and is a trial. (packet, sent to the exit, answer's protocol)
            for (i, (packet, sent, answer)) in [
                (syn(1), true, Some(6)),
                (syn(2), false, Some(6)),
                (udp.clone(), true, Some(58)),
                (udp.clone(), false, Some(58)),
                (tcp6(NODE6, far6(1), ports, 16), true, None),
                (subnet, true, None),
            ]
            .into_iter()
            .enumerate()
            {
                host.send(&[&[0; VNET_LEN][..], &packet].concat())?;
                io.outbound(&plane)?;
                assert_eq!(io.pipeline.depth() != 0, sent, "device {device}, {i}");
                if i == 0 {
                    let mut state = lock(&plane);
                    let e = state.retained_mut().ok_or("engine")?;
                    exit6::hold(e.exit6_of(device, &key).ok_or("exit")?);
                }
                if sent {
                    let batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
                    io.pipeline.recycle(batch);
                }
                let mut frame = [0; 2048];
                let got = host.recv(&mut frame).ok().map(|n| &frame[VNET_LEN..n]);
                assert_eq!(got.map(|p| p[6]), answer, "device {device}, {i}");
                if let Some(got) = got {
                    assert_eq!((&got[8..24], &got[24..40]), (&packet[24..40], &NODE6[..]));
                }
            }
            assert_eq!(io.stats.drops.no_ipv6, 2);
            // A UDP flood takes none of the resets.
            let far = Packet::parse(&udp).ok_or("udp")?;
            let later = Instant::now() + Duration::from_mins(1);
            (0..1000).for_each(|_| drop(io.refused.answer(&far, &udp, later)));
            for (packet, answered) in [(syn(4), true), (udp, false)] {
                host.send(&[&[0; VNET_LEN][..], &packet].concat())?;
                io.outbound(&plane)?;
                assert_eq!(host.recv(&mut [0; 2048]).is_ok(), answered);
            }
            // Exit 1 of the status.
            let told = (device == 1).then_some(false);
            assert_eq!(ermine_io::tun::exit_nat::ipv6(1), told);
        }
        Ok(())
    }

    #[test]
    fn ipv6_of_a_foreign_source_is_forgotten_by_conntrack() -> TestResult {
        let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let state = super::super::exit6::Exit6::default();
        let (mut engine, _) = engine6(ours, wire.local_addr()?, 1, state)?;
        engine.exits[0].ports = (1024, 40000);
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, main_peer, exit_peer) = exit_io(&socket, true, Some(inside_map()))?;
        let lan = far6(9);
        // A LAN address, and the port of another exit. Not from the main device.
        for (host, src, port) in [
            (&exit_peer, lan, 40000_u16),
            (&exit_peer, NODE6, 40001),
            (&main_peer, lan, 40002),
        ] {
            let [a, b] = port.to_be_bytes();
            let packet = tcp6(src, far6(1), [a, b, 1, 187], 2);
            host.send(&[&[0; VNET_LEN][..], &packet].concat())?;
            assert!(!io.outbound(&plane)? || io.pipeline.depth() == 0);
        }
        let waiting = ermine_io::tun::exit_nat::take_refused();
        let waiting: Vec<_> = waiting.iter().map(|flow| (flow.dst, flow.b)).collect();
        assert_eq!(waiting, [(lan.into(), 40000), (NODE6.into(), 40001)]);
        Ok(())
    }

    #[test]
    fn an_exit_resets_open_connections_of_a_family_it_lacks() -> TestResult {
        let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (mut engine, key) = exit_engine(ours, wire.local_addr()?)?;
        engine.addresses.push(std::net::IpAddr::from(NODE6).into());
        let mut client = NODE6;
        client[15] = 2;
        engine.ownership =
            super::super::table::Table::new(vec!["::/0".parse()?, "0.0.0.0/0".parse()?]);
        engine.ownership.set_prefixes(vec![
            (std::net::IpAddr::from(client).into(), key),
            ("100.64.0.2/32".parse()?, key),
        ]);
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, main_peer, _exit) = exit_io(&socket, true, None)?;
        let error = |from: [u8; 16], to, flags| {
            let quoted = tcp6(client, to, [0x9c, 0x40, 1, 187], flags);
            let head = [0x60, 0, 0, 0, 0, 68, 58, 64];
            [
                &head[..],
                &from,
                &client,
                &[1, 3, 0, 0, 0, 0, 0, 0],
                &quoted,
            ]
            .concat()
        };
        let mut private = NODE6;
        private[1] = 0;
        let long = Duration::from_mins(2);
        // (IPv4 and IPv6 work, for how long, sender, destination, flags, protocol of the answer)
        for (i, (ipv4, ipv6, age, from, to, flags, proto)) in [
            (true, false, long, NODE6, far6(1), 16, 6),
            (true, false, long, NODE6, far6(1), 2, 58),
            (true, false, long, NODE6, private, 16, 58),
            (true, false, long, far6(2), far6(1), 16, 58),
            (true, false, Duration::ZERO, NODE6, far6(1), 16, 58),
            (false, false, long, NODE6, far6(1), 16, 58),
            (true, true, long, NODE6, far6(1), 16, 58),
        ]
        .into_iter()
        .enumerate()
        {
            ermine_disco::netcheck::publish_families(ipv4, ipv6, age);
            main_peer.send(&[&[0; VNET_LEN][..], &error(from, to, flags)].concat())?;
            io.outbound(&plane)?;
            let batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
            let sent = batch.slots[0].classification(&[]).ok_or("packet")?;
            assert_eq!((sent.proto, sent.dst), (proto, client.into()), "{i}");
            let src = if proto == 6 { to } else { from };
            assert_eq!(sent.src, std::net::IpAddr::from(src), "{i}");
            io.pipeline.recycle(batch);
        }
        // The same for IPv4: (whether an IPv4 server answered, protocol of the answer)
        for (ipv4, proto) in [(false, 6), (true, 1)] {
            ermine_disco::netcheck::publish_families(ipv4, true, long);
            let (client, far) = ([100, 64, 0, 2], [192, 0, 2, 7]);
            let head = |len, proto| [0x45, 0, 0, len, 0, 0, 0, 0, 64, proto, 0, 0];
            let tcp = [
                1, 2, 1, 187, 0, 0, 0, 1, 0, 0, 0, 9, 0x50, 16, 1, 0, 0, 0, 0, 0,
            ];
            let quoted = [&head(40, 6)[..], &client, &far, &tcp].concat();
            let icmp = [3, 0, 0, 0, 0, 0, 0, 0];
            let error = [&head(68, 1)[..], &NODE, &client, &icmp, &quoted].concat();
            main_peer.send(&[&[0; VNET_LEN][..], &error].concat())?;
            io.outbound(&plane)?;
            let batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
            let sent = batch.slots[0].classification(&[]).ok_or("packet")?;
            let src = if proto == 6 { far } else { NODE };
            assert_eq!((sent.proto, sent.src), (proto, src.into()));
            io.pipeline.recycle(batch);
        }
        Ok(())
    }

    #[test]
    fn ipv6_that_no_exit_takes_is_refused() -> TestResult {
        let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let state = super::super::exit6::Exit6::default();
        let (mut engine, _) = engine6(ours, wire.local_addr()?, 0, state)?;
        engine.exit_peer = None;
        engine.ownership.set_prefixes(Vec::new());
        let syn = |dst| Packet::parse(&tcp6(NODE6, dst, [1; 4], 2)).ok_or("syn");
        let far = syn(far6(1))?;
        assert!(engine.strays6(0, &far) && !engine.strays6(1, &far));
        assert!(!engine.strays6(0, &syn(NODE6)?));
        let exit_node = engine.exit_node.take();
        assert!(!engine.strays6(0, &far));
        engine.exit_node = exit_node;
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, main_peer, _exit) = exit_io(&socket, true, None)?;
        main_peer.set_nonblocking(true)?;
        // The second has a source that is not ours: this node may have no IPv6 address.
        for src in [NODE6, far6(9)] {
            let packet = tcp6(src, far6(1), [0x9c, 0x40, 1, 187], 2);
            main_peer.send(&[&[0; VNET_LEN][..], &packet].concat())?;
            io.outbound(&plane)?;
            let mut frame = [0; 2048];
            let n = main_peer.recv(&mut frame)?;
            assert_eq!(frame[VNET_LEN + 24..VNET_LEN + 40], src);
            assert!(ermine_io::tun::refuse::resets(&frame[VNET_LEN..n]));
        }
        assert_eq!((io.stats.drops.no_ipv6, io.stats.drops.source), (2, 0));
        Ok(())
    }

    #[test]
    fn a_foreign_ipv6_source_is_not_the_fault_of_the_exit() -> TestResult {
        let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
        let wire = UdpSocket::bind("127.0.0.1:0")?;
        let (engine, _) = engine6(ours, wire.local_addr()?, 0, exit6::closed())?;
        let plane = running(engine);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, main_peer, _exit) = exit_io(&socket, true, None)?;
        main_peer.set_nonblocking(true)?;
        let packet = tcp6(far6(9), far6(1), [0x9c, 0x40, 1, 187], 2);
        main_peer.send(&[&[0; VNET_LEN][..], &packet].concat())?;
        io.outbound(&plane)?;
        let n = main_peer.recv(&mut [0; 2048])?;
        assert!(n > VNET_LEN);
        assert_eq!((io.stats.drops.no_ipv6, io.stats.drops.source), (0, 1));
        Ok(())
    }

    #[test]
    fn a_reply_from_the_internet_opens_an_exit_for_ipv6() -> TestResult {
        const ALIAS6: [u8; 16] = [
            0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 77,
        ];
        for device in [0_u8, 1] {
            let (sender, receiver) = ermine_io::pipeline::tests::pair()?;
            let mut sender = sender;
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            let wire = UdpSocket::bind("127.0.0.1:0")?;
            wire.set_read_timeout(Some(Duration::from_secs(10)))?;
            let (mut engine, key) = engine6(receiver, wire.local_addr()?, device, exit6::closed())?;
            // The exit knows this node by another address.
            engine.peers.get_mut(&key).ok_or("peer")?.alias =
                ermine_io::tun::alias::Alias::new(None, Some((NODE6.into(), ALIAS6.into())))
                    .map(Box::new);
            let ports = [1, 187, 0x9c, 0x40];
            let trial = tcp6(NODE6, far6(1), [0x9c, 0x40, 1, 187], 2);
            let trial = Packet::parse(&trial).ok_or("trial")?;
            record_flow(&mut engine, device, &trial, Instant::now());
            let gate = engine.gate6(device, &key, &trial, Instant::now(), Clock::now());
            assert_eq!(gate, Gate::Trial);
            let session = |e: &mut super::super::Engine, index| {
                let peer = e.peers.get_mut(&key)?;
                peer.tunnel.transport_receiver(index)
            };
            let (mut io, main_peer, exit_peer) = exit_io(&socket, false, Some(inside_map()))?;
            let host = if device == 0 { &main_peer } else { &exit_peer };
            host.set_nonblocking(true)?;
            let plane = running(engine);
            // A reset may be a userspace exit's own; the accepted trial opens it, and ends here.
            for (flags, delivered, opened) in
                [(0x14, true, false), (0x12, false, true), (0x10, true, true)]
            {
                let packet = tcp6(far6(1), ALIAS6, ports, flags);
                let mut batch = io.pipeline.take().ok_or("batch")?;
                batch.count = 1;
                batch.arena.slot_mut(0)[16..16 + packet.len()].copy_from_slice(&packet);
                let seal = sender.transport_sender().ok_or("sender")?;
                let len = seal
                    .seal_test(1280, batch.arena.slot_mut(0), packet.len())
                    .map_err(|e| format!("{e:?}"))?;
                let index = u32::from_le_bytes(batch.arena.slot_mut(0)[4..8].try_into()?);
                let slot = &mut batch.slots[0];
                (slot.len, slot.peer, slot.job) = (len, Some(key), Some(Job::Open));
                slot.address = Some(wire.local_addr()?);
                {
                    let mut state = lock(&plane);
                    let e = state.retained_mut().ok_or("engine")?;
                    let session = session(e, index).ok_or("receiver")?;
                    batch.bind(0, &session);
                }
                io.pipeline.submit(batch);
                let mut batch = ermine_io::pipeline::tests::wait(&mut io.pipeline)?;
                io.complete(&plane, &mut batch, false)?;
                io.pipeline.recycle(batch);
                let got = host.recv(&mut [0; 2048]).is_ok();
                assert_eq!(got, delivered, "device {device}, {flags:#x}");
                let mut state = lock(&plane);
                let e = state.retained_mut().ok_or("engine")?;
                let exit6 = e.exit6_of(device, &key).ok_or("exit")?;
                assert_eq!(!exit6.closed(), opened, "device {device}, {flags:#x}");
            }
            let mut sealed = [0; 2048];
            let n = wire.recv(&mut sealed)?;
            let mut limiter =
                ermine_wg::RateLimiter::new(&ermine_crypto::x25519::PublicKey::from([0; 32]), 100);
            let mut plain = [0; 2048];
            let TunnResult::WriteToTunnel(reset) =
                sender.decapsulate(Clock::now(), &mut limiter, None, &sealed[..n], &mut plain)
            else {
                return Err("no reset for the server".into());
            };
            assert!(ermine_io::tun::refuse::resets(reset));
            assert_eq!((&reset[8..24], &reset[24..40]), (&ALIAS6[..], &far6(1)[..]));
        }
        Ok(())
    }

    #[test]
    fn only_a_reply_of_the_exits_internet_proves_ipv6() -> TestResult {
        let subnet = [0x20, 1, 0xd, 0xb8, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let exit = [
            0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
        ];
        let ports = [1, 187, 0x9c, 0x40];
        let error = |from| {
            let mut bytes = tcp6(from, NODE6, [1, 1, 0, 0], 0);
            bytes[6] = 58;
            bytes
        };
        for device in [0_u8, 1] {
            let (ours, _theirs) = ermine_io::pipeline::tests::pair()?;
            let (mut e, key) = engine6(ours, "192.0.2.1:9".parse()?, device, exit6::closed())?;
            let routes = vec![("::/0".parse()?, key), ("2001:db8:5::/48".parse()?, key)];
            e.ownership.set_prefixes(routes);
            let stranger = Export::<NodePublicKey>::from_bytes([3; 32]).import();
            let syn = tcp6(NODE6, far6(1), [0x9c, 0x40, 1, 187], 2);
            let syn = Packet::parse(&syn).ok_or("packet")?;
            let closed =
                |e: &mut super::super::Engine| e.exit6_of(device, &key).is_some_and(|x| x.closed());
            let mut reset_from_afar = tcp6(far6(1), NODE6, ports, 0x14);
            (reset_from_afar[7], reset_from_afar[47]) = (62, 0);
            for (from, bytes, proves) in [
                (key, error(exit), false),
                (key, error(far6(9)), false),
                (key, tcp6(far6(1), NODE6, ports, 0x14), false),
                (key, tcp6(exit, NODE6, ports, 0x12), false),
                (key, tcp6(subnet, NODE6, ports, 0x12), false),
                // Of an older connection: the server may have heard nothing for minutes.
                (key, tcp6(far6(1), NODE6, ports, 0x10), false),
                (key, tcp6(far6(1), NODE6, ports, 0x12), true),
                (key, reset_from_afar, true),
            ] {
                *e.exit6_of(device, &key).ok_or("exit")? = exit6::closed();
                let packet = Packet::parse(&bytes).ok_or("packet")?;
                assert!(!e.answered6(device, &from, &packet, &bytes));
                assert!(closed(&mut e), "without a connection: {packet:?}");
                let trial = e.gate6(device, &key, &syn, Instant::now(), Clock::now());
                assert_eq!(trial, Gate::Trial);
                if device == 0 {
                    assert!(!e.answered6(device, &stranger, &packet, &bytes) && closed(&mut e));
                }
                let accepts = proves && bytes[53] == 0x12;
                assert_eq!(e.answered6(device, &from, &packet, &bytes), accepts);
                assert_eq!(!closed(&mut e), proves, "device {device}, {packet:?}");
            }
            let told = (device == 1).then_some(true);
            assert_eq!(ermine_io::tun::exit_nat::ipv6(1), told);
            // So does the first reply through an unjudged exit.
            if device == 1 {
                e.exits[0].exit6 = super::super::exit6::Exit6::default();
                ermine_io::tun::exit_nat::set_ipv6(1, None);
                let bytes = tcp6(far6(1), NODE6, ports, 0x10);
                let packet = Packet::parse(&bytes).ok_or("packet")?;
                assert!(!e.answered6(device, &key, &packet, &bytes));
                assert_eq!(ermine_io::tun::exit_nat::ipv6(1), told);
            }
            // Two networks are silent, then a third answers.
            let start = Instant::now();
            let gate = |e: &mut super::super::Engine, proto, net, second| {
                let mut bytes = tcp6(NODE6, far6(net), [0x9c, 0x40, 1, 187], 2);
                if proto == 17 {
                    bytes[6] = 17;
                    bytes[44..46].copy_from_slice(&[0, 20]);
                }
                let packet = Packet::parse(&bytes).ok_or("packet")?;
                let now = start + Duration::from_secs(second);
                TestResult::Ok(e.gate6(device, &key, &packet, now, Clock::now()))
            };
            for (net, second) in [(1, 0), (2, 0), (1, 1)] {
                assert_eq!(gate(&mut e, 6, net, second)?, Gate::Pass);
            }
            let bytes = tcp6(far6(3), NODE6, ports, 0x10);
            let packet = Packet::parse(&bytes).ok_or("packet")?;
            assert!(!e.answered6(device, &key, &packet, &bytes));
            assert_eq!(gate(&mut e, 6, 1, 9)?, Gate::Pass, "device {device}");
            // UDP without a reply is no sign.
            *e.exit6_of(device, &key).ok_or("exit")? = super::super::exit6::Exit6::default();
            for (proto, second) in [(17, 10), (17, 11), (17, 20), (6, 21), (6, 22)] {
                assert_eq!(gate(&mut e, proto, 1, second)?, Gate::Pass, "{second}");
            }
            assert_eq!(gate(&mut e, 6, 1, 25)?, Gate::Trial);
            // The answer to a connection from before the closing proves it once. The server repeats
            // the answer if the exit drops all that leaves.
            let bytes = tcp6(far6(1), NODE6, ports, 0x12);
            let packet = Packet::parse(&bytes).ok_or("packet")?;
            *e.exit6_of(device, &key).ok_or("exit")? = super::super::exit6::Exit6::default();
            assert_eq!(gate(&mut e, 6, 1, 30)?, Gate::Pass);
            for proves in [true, false] {
                exit6::close(e.exit6_of(device, &key).ok_or("exit")?);
                assert!(!e.answered6(device, &key, &packet, &bytes));
                assert_eq!(!closed(&mut e), proves, "device {device}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_turn_reads_only_devices_with_data() -> TestResult {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (main, main_peer) = datagrams()?;
        let mut io = Io::new(&socket, main, &Config::default(), true)?;
        let mut peers = Vec::new();
        for _ in 0..MAX_EXIT_POLL {
            let (exit, peer) = datagrams()?;
            io.exit_tuns.push(exit_tun(exit, None));
            peers.push(peer);
        }
        main_peer.send(&[0; 10])?;
        peers[5].send(&[0; 20])?;
        io.start_reads();
        assert_eq!(io.read_tun()?, Some((10, 0)));
        assert_eq!(io.empty & 0x1ff, 0b1_1011_1110);
        assert_eq!(io.read_tun()?, Some((20, 6)));
        assert_eq!(io.read_tun()?, None);
        {
            let set = io.watch.set.as_ref().ok_or("set")?;
            let mut fds = [PollFd::new(set.fd(), PollFlags::IN)];
            assert_eq!(poll(&mut fds, Some(&timespec(Duration::ZERO)))?, 0);
            peers[2].send(&[0; 30])?;
            assert_eq!(poll(&mut fds, None)?, 1);
        }
        io.start_reads();
        assert_eq!(io.read_tun()?, Some((30, 3)));
        peers[7].send(&[0; 40])?;
        assert_eq!(io.read_tun()?, None);
        io.start_reads();
        assert_eq!(io.read_tun()?, Some((40, 8)));
        assert_eq!(io.read_tun()?, None);
        for _ in 0..3 {
            main_peer.send(&[0; 10])?;
        }
        io.start_reads();
        assert_eq!(io.read_tun()?, Some((10, 0)));
        peers[0].send(&[0; 20])?;
        io.start_reads();
        let mut read = Vec::new();
        while let Some(got) = io.read_tun()? {
            read.push(got);
        }
        read.sort_unstable();
        assert_eq!(read, [(10, 0), (10, 0), (20, 1)]);
        io.exit_lost(5, &Ok(0));
        peers[4].send(&[0; 20])?;
        main_peer.send(&[0; 10])?;
        io.start_reads();
        assert_eq!(io.read_tun()?, Some((10, 0)));
        assert_eq!(io.empty & 0x1ff, 0b1_1111_1110);
        assert_eq!(io.read_tun()?, None);
        io.watch.set = None;
        peers[1].send(&[0; 20])?;
        io.start_reads();
        assert_eq!(io.read_tun()?, Some((20, 2)));
        assert_eq!(io.read_tun()?, None);
        Ok(())
    }

    #[test]
    fn devices_take_turns_and_a_lost_exit_stops_only_itself() -> TestResult {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, main_peer, exit_peer) = exit_io(&socket, true, None)?;
        for _ in 0..2 {
            main_peer.send(&[0; 10])?;
            exit_peer.send(&[0; 20])?;
        }
        let mut read = Vec::new();
        while let Some(got) = io.read_tun()? {
            read.push(got);
        }
        assert_eq!(read, [(10, 0), (20, 1), (10, 0), (20, 1)]);
        exit_peer.send(&[0; 20])?;
        assert_eq!(io.read_tun()?, None);
        io.empty = 0;
        assert_eq!(io.read_tun()?, Some((20, 1)));
        let closed = || File::open("/dev/null");
        io.exit_tuns[0].file = closed()?.into();
        io.empty = 0;
        assert_eq!(io.read_tun()?, None);
        assert!(!io.exit_tuns[0].live);
        main_peer.send(&[0; 10])?;
        io.empty = 0;
        assert_eq!(io.read_tun()?, Some((10, 0)));
        io.tun = closed()?;
        io.empty = 0;
        assert!(matches!(io.read_tun(), Err(EngineError::TunClosed)));
        Ok(())
    }

    #[test]
    fn a_tso_packet_finishes_before_another_device_is_read() -> TestResult {
        let (header, packet) = ermine_io::tun::offload::tests::fixture(false, false, 5000);
        let mut bytes = vec![0; VNET_LEN];
        header.encode(&mut bytes);
        bytes.extend_from_slice(&packet);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let map = Some(ExitMap::new([0, 0, 0, 1].into(), NODE.into()));
        let (mut io, main_peer, exit_peer) = exit_io(&socket, true, map)?;
        io.batch = 2;
        io.read_next = 1;
        exit_peer.send(&bytes)?;
        main_peer.send(&bytes)?;
        let plane = Plane::new(DataPlane::AwaitingMap);
        io.outbound(&plane)?;
        let Some((_, _, device)) = io.pending else {
            return Err("the packet did not need another batch".into());
        };
        assert_eq!((device, io.stats.tun_read), (1, 1));
        while io.pending.is_some_and(|(_, _, device)| device == 1) {
            assert_eq!(io.stats.tun_read, 1);
            io.outbound(&plane)?;
        }
        assert_eq!(io.stats.tun_read, 2);
        assert_eq!(io.pending.map(|(_, _, device)| device), Some(0));
        Ok(())
    }

    #[test]
    fn reads_ahead_of_a_full_pipeline_count_exit_devices_apart() -> TestResult {
        let (header, packet) = ermine_io::tun::offload::tests::fixture(false, false, 5000);
        let mut bytes = vec![0; VNET_LEN];
        header.encode(&mut bytes);
        bytes.extend_from_slice(&packet);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, main_peer, exit_peer) = exit_io(&socket, true, None)?;
        let _held = queue_full(&mut io);
        exit_peer.send(&bytes)?;
        main_peer.send(&bytes)?;
        main_peer.send(&bytes)?;
        let plane = Plane::new(DataPlane::AwaitingMap);
        while io.outbound(&plane)? {}
        assert_eq!(io.stats.tun_read, 3);
        Ok(())
    }

    #[test]
    fn a_full_pipeline_queues_reads_and_sends_them_later() -> TestResult {
        let (header, packet) = ermine_io::tun::offload::tests::fixture(false, false, 5000);
        let mut bytes = vec![0; VNET_LEN];
        header.encode(&mut bytes);
        bytes.extend_from_slice(&packet);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (main, main_peer) = datagrams()?;
        let mut io = Io::new(&socket, main, &Config::default(), true)?;
        let held = queue_full(&mut io);
        main_peer.send(&bytes)?;
        let plane = Plane::new(DataPlane::AwaitingMap);
        assert!(io.outbound(&plane)?);
        let queued = io.fq.as_ref().map_or(0, ermine_io::fq::FqCodel::len);
        assert!(queued > 1);
        assert_eq!(
            (io.stats.tun_read, io.stats.tun_segments),
            (1, queued as u64)
        );
        assert!(io.pending.is_none());
        assert!(!io.outbound(&plane)?);
        for _ in 0..5 {
            for _ in 0..8 {
                main_peer.send(&bytes)?;
            }
            while io.outbound(&plane)? {}
        }
        assert_eq!(io.stats.tun_read, 41);
        assert_eq!(io.fq.as_ref().map_or(0, ermine_io::fq::FqCodel::len), 64);
        assert!(io.stats.tx_queue_overflow > 0);
        for batch in held {
            io.pipeline.recycle(batch);
        }
        while io.outbound(&plane)? {}
        assert!(io.fq.as_ref().is_some_and(ermine_io::fq::FqCodel::is_empty));
        assert_eq!(io.stats.deadline_drop, 64);
        Ok(())
    }

    #[test]
    fn an_aggregate_reaches_its_own_device() -> TestResult {
        let (_, bytes) = ermine_io::tun::offload::tests::fixture(false, false, 100);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let (mut io, main_peer, exit_peer) = exit_io(&socket, false, None)?;
        main_peer.set_nonblocking(true)?;
        exit_peer.set_nonblocking(true)?;
        let plane = Plane::new(DataPlane::AwaitingMap);
        let now = Instant::now();
        let generation = plane.generation();
        let mut out = [0; 2048];
        io.push_gro(&bytes, &plane, (generation, None), 1, 0..bytes.len(), now)?;
        io.push_gro(&bytes, &plane, (generation, None), 0, 0..bytes.len(), now)?;
        assert!(exit_peer.recv(&mut out).is_err());
        assert!(main_peer.recv(&mut out).is_err());
        io.flush_tun(&bytes, &plane, now)?;
        assert!(main_peer.recv(&mut out)? > 0);
        assert!(exit_peer.recv(&mut out)? > 0);
        assert!(main_peer.recv(&mut out).is_err());
        assert!(exit_peer.recv(&mut out).is_err());
        let written = io.stats.tun_written;
        io.exit_tuns[0].live = false;
        io.push_gro(&bytes, &plane, (generation, None), 1, 0..bytes.len(), now)?;
        io.flush_tun(&bytes, &plane, now)?;
        assert_eq!(io.stats.tun_written, written);
        assert_eq!(io.stats.tun_dropped, 1);
        io.exit_tuns[0].live = true;
        drop(exit_peer);
        io.push_gro(&bytes, &plane, (generation, None), 1, 0..bytes.len(), now)?;
        io.flush_tun(&bytes, &plane, now)?;
        assert!(io.gro.is_empty());
        Ok(())
    }

    #[test]
    fn retained_gro_is_dropped_after_policy_change_or_expiry() -> TestResult {
        let (_, bytes) = ermine_io::tun::offload::tests::fixture(false, false, 100);
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let mut io = io(&socket, false)?;
        let plane = Plane::new(DataPlane::AwaitingMap);
        let now = Instant::now();
        let generation = plane.generation();
        io.push_gro(&bytes, &plane, (generation, None), 0, 0..bytes.len(), now)?;
        io.flush_tun(&bytes, &plane, now)?;
        assert_eq!(io.stats.tun_written, 1);
        io.push_gro(&bytes, &plane, (generation, None), 0, 0..bytes.len(), now)?;
        io.applied(&plane, &Refresh::default(), &Config::default());
        assert_eq!(io.gro.count(), 1);
        plane.bump();
        io.flush_tun(&bytes, &plane, now)?;
        assert_eq!((io.stats.tun_written, io.stats.policy_drop), (1, 1));
        io.push_gro(&bytes, &plane, (generation, None), 0, 0..bytes.len(), now)?;
        io.push_gro(
            &bytes,
            &plane,
            (plane.generation(), None),
            0,
            0..bytes.len(),
            now,
        )?;
        assert_eq!((io.gro.count(), io.stats.policy_drop), (1, 2));
        io.drop_gro();
        io.push_gro(
            &bytes,
            &plane,
            (plane.generation(), Some(now)),
            0,
            0..bytes.len(),
            now,
        )?;
        io.flush_tun(&bytes, &plane, now)?;
        assert_eq!((io.stats.tun_written, io.stats.deadline_drop), (1, 1));
        Ok(())
    }
    #[test]
    fn discarded_batch_marks_all_counters_without_output() -> TestResult {
        let (sender, receiver) = ermine_io::pipeline::tests::pair()?;
        let (_, packet) = ermine_io::tun::offload::tests::fixture(false, false, 100);
        let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
        let identity = test_identity();
        let mut engine = super::super::Engine::new(identity);
        let mut pipeline = Pipeline::new(1, "discard-test")?;
        let send = sender.transport_sender().ok_or("sender")?;
        let session = receiver.transport_sender().ok_or("receiver")?;
        let (batch, ciphertexts) = open_batch(
            pipeline.take().ok_or("batch")?,
            &send,
            &session,
            &packet,
            key,
            "127.0.0.1:1".parse()?,
            8,
        )?;
        pipeline.submit(batch);
        let mut batch = ermine_io::pipeline::tests::wait(&mut pipeline)?;
        engine.peers.insert(
            key,
            test_peer(receiver, PeerIndex::new(2).ok_or("index")?, Vec::new()),
        );
        let plane = Plane::new(DataPlane::Running {
            engine,
            deadline: Some(Instant::now()),
        });
        discard_opened(&plane, &mut batch);
        discard_opened(&plane, &mut batch);
        pipeline.recycle(batch);
        let mut state = lock(&plane);
        let engine = state.retained_mut().ok_or("engine")?;
        assert!(engine.peers.get_mut(&key).ok_or("peer")?.roaming.is_none());
        let peer = engine.peers.get_mut(&key).ok_or("peer")?;
        assert_replays(&mut peer.tunnel, &session, ciphertexts)?;
        Ok(())
    }

    #[test]
    fn abandoned_rx_batches_consume_every_authenticated_counter() -> TestResult {
        for mode in 0..3 {
            let (sender, receiver) = ermine_io::pipeline::tests::pair()?;
            let (_, bytes) = ermine_io::tun::offload::tests::fixture(false, false, 100);
            let packet = Packet::parse(&bytes).ok_or("packet")?;
            let key = Export::<NodePublicKey>::from_bytes([2; 32]).import();
            let identity = test_identity();
            let mut engine = super::super::Engine::new(identity);
            permit_reply(&mut engine, packet, key);
            let socket = injected_socket()?;
            let config = Config::default();
            let mut io = Io::new(&socket, File::open("/dev/null")?, &config, false)?;
            io.pipeline = Pipeline::new(usize::from(mode != 0), "test-rx-discard")?;
            let send = sender.transport_sender().ok_or("sender")?;
            let session = receiver.transport_sender().ok_or("receiver")?;
            let mut ciphertexts = Vec::new();
            for _ in 0..2 {
                let (batch, wire) = open_batch(
                    io.pipeline.take().ok_or("batch")?,
                    &send,
                    &session,
                    &bytes,
                    key,
                    "127.0.0.1:9".parse()?,
                    8,
                )?;
                ciphertexts.extend(wire);
                io.pipeline.submit(batch);
            }
            engine.peers.insert(
                key,
                test_peer(receiver, PeerIndex::new(2).ok_or("index")?, Vec::new()),
            );
            let plane = running(engine);
            if mode == 2 {
                let limit = Instant::now() + Duration::from_secs(10);
                while io.drain(&plane, false).is_ok() && Instant::now() < limit {
                    std::thread::yield_now();
                }
                assert_eq!(io.pipeline.depth(), 1);
            }
            drop(ReceiveDrain {
                io: &mut io,
                state: &plane,
            });
            let mut state = lock(&plane);
            let peer = state
                .retained_mut()
                .ok_or("engine")?
                .peers
                .get_mut(&key)
                .ok_or("peer")?;
            assert_replays(&mut peer.tunnel, &session, ciphertexts)?;
        }
        Ok(())
    }

    #[test]
    fn an_aggregate_expires_with_its_earliest_packet() -> TestResult {
        let (h, b) = ermine_io::tun::offload::tests::fixture(false, false, 2000);
        let mut split = Segments::new(h, &b, 1280).ok_or("split")?;
        let mut out = [0; 1500];
        let mut kept = Vec::new();
        while let Some(n) = split.next(&mut out) {
            kept.push(out[..n].to_vec());
        }
        let first = kept[0].len();
        let both = kept.concat();
        let socket = injected_socket()?;
        let null = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
        let mut io = Io::new(&socket, null, &Config::default(), false)?;
        let plane = Plane::new(DataPlane::AwaitingMap);
        let (now, generation) = (Instant::now(), plane.generation());
        let late = now + Duration::from_secs(60);
        io.push_gro(&both, &plane, (generation, Some(late)), 0, 0..first, now)?;
        io.push_gro(
            &both,
            &plane,
            (generation, Some(now)),
            0,
            first..first + kept[1].len(),
            now,
        )?;
        assert_eq!(io.gro.count(), 2);
        io.flush_tun(&both, &plane, now)?;
        assert_eq!((io.stats.tun_written, io.stats.deadline_drop), (0, 2));
        io.push_gro(&both, &plane, (generation, Some(late)), 0, 0..first, now)?;
        io.push_gro(&both, &plane, (generation, Some(now)), 0, 0..first, now)?;
        assert_eq!(io.stats.tun_written, 1);
        io.flush_tun(&both, &plane, now)?;
        assert_eq!(io.stats.deadline_drop, 3);
        let huge = vec![0x45; MAX_AGGREGATE + 1];
        io.push_gro(&huge, &plane, (generation, None), 0, 0..huge.len(), now)?;
        assert!(io.gro.is_empty());
        assert_eq!(io.stats.tun_dropped, 1);
        Ok(())
    }

    #[test]
    fn inline_send_drops_when_the_stage_does_not_finish() -> TestResult {
        let socket = injected_socket()?;
        let mut io = io(&socket, true)?;
        let batch = io.pipeline.take().ok_or("batch")?;
        io.stage = Some(TxStage {
            stage: Arc::new(ermine_io::pipeline::SendStage::new()),
            thread: std::thread::current(),
            next: 1,
        });
        let plane = Plane::new(DataPlane::AwaitingMap);
        io.sender
            .queue(&[4; 16], "127.0.0.1:9".parse()?, &mut io.stats);
        io.flush_udp(&[], &plane, plane.generation(), None);
        assert_eq!((io.stats.udp_unsent, io.stats.udp_sent), (1, 0));
        assert!(io.sender.is_empty());
        io.pipeline.returns().give(0, batch);
        io.sender
            .queue(&[5; 16], "127.0.0.1:9".parse()?, &mut io.stats);
        assert!(io.settle_stage());
        assert_eq!(io.pipeline.reclaimed(), 1);
        io.sender.abandon(&mut io.stats);
        Ok(())
    }

    #[test]
    fn offload_failure_keeps_the_generation_pending() -> TestResult {
        let socket = injected_socket()?;
        let config = Config::default();
        let mut io = Io::new(&socket, null_tun()?, &config, false)?;
        let pending = ermine_io::control::GLOBAL.generation().wrapping_sub(1);
        io.control_seen = pending;
        let plane = Plane::new(DataPlane::AwaitingMap);
        io.follow_control(&plane, &config);
        assert_eq!(io.control_seen, pending);
        Ok(())
    }
}
