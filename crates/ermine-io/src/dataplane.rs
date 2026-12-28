//! Packet-loop configuration, bounded scheduling and counters.
use crate::host::{self, Class, router};
use serde::Serialize;
use std::io;
use std::io::Write;
use std::path::PathBuf;

pub const BATCH: usize = 64;
pub const SLOT: usize = 2048;
// A full-MTU segment plus WireGuard header and tag must fit one slot, or TX segmentation stalls.
const _: () = assert!(1420 + 32 <= SLOT);
// Two batches: one in the pipeline while a line-rate burst fills the next.
const BURST_TUN_QUEUE: u32 = 128;
const _: () = assert!(BURST_TUN_QUEUE as usize == 2 * BATCH);
// What bursts from a fast link need at a server that forwards.
const FORWARD_TUN_QUEUE: u32 = 1000;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
struct QueueHost {
    router: bool,
    bits32: bool,
    pinned_tx: bool,
    forwards: bool,
}
// 0 keeps the kernel's length. A router drains slowly, and a full ring blocks a local socket but
// drops a forwarded packet.
fn auto_queue(host: QueueHost) -> u32 {
    match host {
        QueueHost {
            router: false,
            forwards: true,
            ..
        } => FORWARD_TUN_QUEUE,
        QueueHost { router: false, .. } => 0,
        QueueHost {
            forwards: false,
            pinned_tx: false,
            ..
        } => 16,
        QueueHost {
            bits32: true,
            pinned_tx: false,
            ..
        } => BURST_TUN_QUEUE / 2,
        _ => BURST_TUN_QUEUE,
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Offload {
    #[default]
    Auto,
    Off,
}
#[derive(Clone, Debug)]
pub struct PerfLine {
    pub name: &'static str,
    pub value: String,
    pub manual: bool,
    pub note: String,
}
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Manual {
    pub workers: bool,
    pub mtu: bool,
    pub socket_buffer: bool,
    pub offload: bool,
}
pub const MAX_LANES: usize = 8;
#[derive(Debug)]
pub struct Config {
    pub workers: usize,
    pub tx_workers: usize,
    /// Parallel packet paths, each with its own TUN queue and threads; see `lane_count`.
    pub lanes: usize,
    pub mtu: u16,
    pub socket_buffer: i32,
    pub offload: Offload,
    /// Length of every TUN queue; None: `auto_queue`.
    pub tun_queue: Option<u32>,
    /// Other hosts' packets enter the TUN: exit node, subnet router, or router with a LAN.
    pub forwards: bool,
    pub manual: Manual,
    pub stats_file: Option<PathBuf>,
    pub ledger: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
}
impl Default for Config {
    fn default() -> Self {
        let (workers, tx_workers) = host::workers();
        Self {
            workers,
            tx_workers,
            lanes: 1,
            mtu: 1280,
            socket_buffer: crate::udp_batch::default_socket_buffer(),
            offload: Offload::Auto,
            tun_queue: None,
            forwards: false,
            manual: Manual::default(),
            stats_file: None,
            ledger: None,
            ca_file: None,
        }
    }
}
// `was` is the value at attach, `now` the kernel's after our change, `set` whether it worked.
#[cold]
pub fn tun_queue_text(
    wanted: u32,
    was: Option<u32>,
    now: Option<u32>,
    set: bool,
) -> (String, String) {
    let num = |n: Option<u32>| n.map_or_else(|| "?".to_owned(), |n| n.to_string());
    if wanted != 0 && set {
        return (wanted.to_string(), String::new());
    }
    let note = if wanted == 0 {
        String::new()
    } else {
        format!("(wanted {wanted})")
    };
    (format!("kernel {}", num(now.or(was))), note)
}
impl Config {
    pub fn rx_workers(&self) -> usize {
        self.workers
    }
    /// `--workers` applies to both directions.
    pub fn tx_worker_count(&self) -> usize {
        if self.manual.workers {
            self.workers
        } else {
            self.tx_workers
        }
    }
    /// Lanes are for servers only.
    pub fn lane_count(&self) -> usize {
        if Class::detect() == Class::Server {
            self.lanes.clamp(1, MAX_LANES)
        } else {
            1
        }
    }
    /// Workers both directions share: pinned hosts have one per physical core to place;
    /// 0 keeps a pool per direction.
    pub fn shared_workers(&self) -> usize {
        let (rx, tx) = (self.rx_workers(), self.tx_worker_count());
        if self.pinned() && rx > 0 && tx > 0 {
            rx.max(tx)
        } else {
            0
        }
    }
    pub fn pinned(&self) -> bool {
        crate::placement::detect().is_some()
    }
    /// Needs TX workers; takes `sendmmsg` off `er-tx-io`.
    pub fn send_thread(&self) -> bool {
        matches!(
            Class::detect(),
            Class::Mt7621 | Class::SmallArm64 | Class::Server
        ) && self.tx_worker_count() > 0
    }
    /// A thread of its own writes received packets to the TUN.
    pub fn tun_writer(&self) -> bool {
        Class::detect() == Class::Server && self.rx_workers() > 0
    }
    fn long_tun_queue(&self) -> bool {
        self.pinned() && self.tx_worker_count() > 0
    }
    fn queue_host(&self, forwards: bool) -> QueueHost {
        QueueHost {
            router: router(),
            bits32: cfg!(target_pointer_width = "32"),
            pinned_tx: self.long_tun_queue(),
            forwards,
        }
    }
    fn queue_len(&self, forwards: bool) -> u32 {
        self.tun_queue
            .unwrap_or_else(|| auto_queue(self.queue_host(forwards)))
    }
    /// 0 keeps the length of the kernel.
    pub fn tun_queue(&self) -> u32 {
        self.queue_len(self.forwards)
    }
    pub fn exit_queue(&self) -> u32 {
        self.queue_len(true)
    }
    #[cold]
    pub fn describe(&self) -> Vec<PerfLine> {
        let m = &self.manual;
        let offload = match self.offload {
            Offload::Auto => "auto",
            Offload::Off => "off",
        };
        let line = |name, value, manual| PerfLine {
            name,
            value,
            manual,
            note: String::new(),
        };
        let queue = match self.tun_queue() {
            0 => "kernel".to_owned(),
            n => n.to_string(),
        };
        let workers = match (self.rx_workers(), self.tx_worker_count()) {
            (receive, send) if receive == send => receive.to_string(),
            (receive, send) => format!("{receive} receive, {send} send"),
        };
        vec![
            line("workers", workers, m.workers),
            line("mtu", self.mtu.to_string(), m.mtu),
            line(
                "socket-buffer",
                self.socket_buffer.to_string(),
                m.socket_buffer,
            ),
            line("offload", offload.into(), m.offload),
            line("tun-queue", queue, self.tun_queue.is_some()),
        ]
    }
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct Stats {
    pub tun_read: u64,
    pub tun_segments: u64,
    pub tun_written: u64,
    pub udp_received: u64,
    pub udp_sent: u64,
    pub encrypted: u64,
    pub decrypted: u64,
    pub policy_drop: u64,
    // The host's own multicast, broadcast and link-local packets read from the TUN, such as
    // MLD reports and mDNS: no tailnet route takes them. Not in `policy_drop`.
    pub multicast: u64,
    pub malformed: u64,
    pub crypto_drop: u64,
    // Outgoing, waiting for a handshake.
    pub no_session_drop: u64,
    // A second copy of the handshake initiation a peer's tunnel accepted last.
    pub duplicate_drop: u64,
    pub classical_refused: u64,
    pub crypto_ns: u64,
    pub lock_hold_packets_max: u64,
    pub queue_total_ns: u64,
    pub crypto_batches: u64,
    pub udp_would_block: u64,
    pub udp_enobufs: u64,
    pub udp_error: u64,
    pub udp_truncated: u64,
    pub udp_kernel_drop: u64,
    pub udp_unsent: u64,
    pub tun_error: u64,
    pub deadline_drop: u64,
    pub sojourn_drop: u64,
    pub gso_fallback: u64,
    pub report_errors: u64,
    pub tun_batches: [u64; 8],
    pub polls: u64,
    pub udp_gro: bool,
    pub rxq_ovfl: bool,
    pub udp_gro_segments: [u64; 8],
    pub udp_gso_segments: [u64; 8],
    pub pipeline_full: u64,
    pub udp_partial: u64,
    pub udp_retry: u64,
    pub udp_backpressure_drop: u64,
    pub handshake_queue_drop: u64,
    pub tun_retry: u64,
    pub tun_codel_shed: u64,
    pub tun_codel_marked: u64,
    pub tx_queue_overflow: u64,
    pub tx_queue_shed: u64,
    pub tx_queue_marked: u64,
    pub tx_queue_thinned: u64,
    pub tun_dropped: u64,
    // Kernel drops at the main and exit TUN queues since start, mostly at a full queue.
    pub tun_queue_drop: u64,
    pub replay_drop: u64,
    pub auth_drop: u64,
    pub session_expired: u64,
    pub udp_send_calls: u64,
    pub udp_recv_calls: u64,
    pub udp_recv_empty: u64,
    pub sndbuf: i32,
    pub rcvbuf: i32,
    pub workers: usize,
    pub derp_received: u64,
    pub derp_sent: u64,
    pub derp_rx_drop: u64,
    pub derp_tx_drop: u64,
    pub firewall_reapplied: u64,
    pub drops: Drops,
    pub udp_errors: UdpErrors,
    // Receive errors the loop rides out; nothing was dropped.
    pub udp_recv_error: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Acl,
    /// Source not ours on send, or outside the peer's allowed IPs on receive.
    Source,
    /// No peer routes the destination on send; not ours or forwarded on receive.
    Destination,
    Stale,
    /// IPv6 to an exit node without it: refused, not lost.
    NoIpv6,
}
impl Reject {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Acl => "acl",
            Self::Source => "source",
            Self::Destination => "destination",
            Self::Stale => "stale",
            Self::NoIpv6 => "no-ipv6",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Drops {
    pub acl: u64,
    pub source: u64,
    pub destination: u64,
    pub stale: u64,
    pub no_ipv6: u64,
}
impl Drops {
    fn add(&mut self, other: &Self) {
        self.acl += other.acl;
        self.source += other.source;
        self.destination += other.destination;
        self.stale += other.stale;
        self.no_ipv6 += other.no_ipv6;
    }
}

/// Datagrams the kernel refused to send, by errno; the rest of `udp_error` is other errnos.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UdpErrors {
    /// ENETUNREACH, EHOSTUNREACH, ENETDOWN, EHOSTDOWN: no route or neighbour.
    pub unreachable: u64,
    /// EADDRNOTAVAIL: the source address is gone.
    pub no_address: u64,
    /// EPERM, EACCES: a firewall output rule.
    pub denied: u64,
    /// ECONNREFUSED: an ICMP port unreachable came back.
    pub refused: u64,
}
impl UdpErrors {
    fn add(&mut self, other: &Self) {
        self.unreachable += other.unreachable;
        self.no_address += other.no_address;
        self.denied += other.denied;
        self.refused += other.refused;
    }
    fn total(&self) -> u64 {
        self.unreachable + self.no_address + self.denied + self.refused
    }
}

impl Stats {
    #[inline]
    pub fn reject(&mut self, why: Reject, n: u64) {
        self.policy_drop += n;
        let field = match why {
            Reject::Acl => &mut self.drops.acl,
            Reject::Source => &mut self.drops.source,
            Reject::Destination => &mut self.drops.destination,
            Reject::Stale => &mut self.drops.stale,
            Reject::NoIpv6 => &mut self.drops.no_ipv6,
        };
        *field += n;
    }

    pub fn drop_counters(&self, tx: &Self) -> [(&'static str, u64); DROP_REASONS] {
        let t = self.combined(tx);
        let d = &t.drops;
        let known = d.acl + d.source + d.destination + d.stale + d.no_ipv6;
        [
            ("acl", t.drops.acl),
            ("source", t.drops.source),
            ("destination", t.drops.destination),
            ("stale", t.drops.stale),
            ("no-ipv6", t.drops.no_ipv6),
            ("policy-other", t.policy_drop.saturating_sub(known)),
            ("malformed", t.malformed),
            ("replay", t.replay_drop),
            ("auth", t.auth_drop),
            ("crypto", t.crypto_drop),
            ("no-session", t.no_session_drop),
            ("duplicate", t.duplicate_drop),
            ("handshake-classical-refused", t.classical_refused),
            ("handshake-queue", t.handshake_queue_drop),
            ("session-expired", t.session_expired),
            ("deadline", t.deadline_drop),
            ("receive-queue", t.sojourn_drop),
            ("send-codel", t.tun_codel_shed + t.tx_queue_shed),
            ("queue-full", t.tx_queue_overflow + t.tun_dropped),
            ("tun-queue", t.tun_queue_drop),
            ("udp-blocked", t.udp_would_block),
            ("udp-enobufs", t.udp_enobufs),
            ("udp-unreachable", t.udp_errors.unreachable),
            ("udp-no-address", t.udp_errors.no_address),
            ("udp-denied", t.udp_errors.denied),
            ("udp-refused", t.udp_errors.refused),
            (
                "udp-error",
                t.udp_error.saturating_sub(t.udp_errors.total()),
            ),
            // Not an errno: a full or abandoned send queue, an oversize datagram,
            // a send call that took nothing.
            (
                "udp-unsent",
                t.udp_unsent
                    .saturating_sub(t.udp_would_block + t.udp_enobufs + t.udp_error),
            ),
            ("udp-kernel", t.udp_kernel_drop),
            ("tun-error", t.tun_error),
            ("derp", t.derp_rx_drop + t.derp_tx_drop),
            ("multicast", t.multicast),
        ]
    }
    pub fn codel_marked(&self, tx: &Self) -> u64 {
        let t = self.combined(tx);
        t.tun_codel_marked + t.tx_queue_marked
    }
    pub fn wire_packets(&self, tx: &Self) -> [u64; 4] {
        [
            self.udp_received + tx.udp_received,
            self.udp_sent + tx.udp_sent,
            self.derp_received + tx.derp_received,
            self.derp_sent + tx.derp_sent,
        ]
    }
    pub fn combined(&self, tx: &Self) -> Self {
        let mut total = self.clone();
        total.tun_read += tx.tun_read;
        total.tun_segments += tx.tun_segments;
        total.tun_written += tx.tun_written;
        total.udp_received += tx.udp_received;
        total.udp_sent += tx.udp_sent;
        total.encrypted += tx.encrypted;
        total.decrypted += tx.decrypted;
        total.policy_drop += tx.policy_drop;
        total.drops.add(&tx.drops);
        total.multicast += tx.multicast;
        total.malformed += tx.malformed;
        total.crypto_drop += tx.crypto_drop;
        total.no_session_drop += tx.no_session_drop;
        total.duplicate_drop += tx.duplicate_drop;
        total.classical_refused += tx.classical_refused;
        total.crypto_ns += tx.crypto_ns;
        total.lock_hold_packets_max = total.lock_hold_packets_max.max(tx.lock_hold_packets_max);
        total.queue_total_ns += tx.queue_total_ns;
        total.crypto_batches += tx.crypto_batches;
        total.udp_would_block += tx.udp_would_block;
        total.udp_enobufs += tx.udp_enobufs;
        total.udp_error += tx.udp_error;
        total.udp_errors.add(&tx.udp_errors);
        total.udp_truncated += tx.udp_truncated;
        total.udp_kernel_drop += tx.udp_kernel_drop;
        total.udp_unsent += tx.udp_unsent;
        total.tun_error += tx.tun_error;
        total.deadline_drop += tx.deadline_drop;
        total.sojourn_drop += tx.sojourn_drop;
        total.gso_fallback += tx.gso_fallback;
        total.report_errors += tx.report_errors;
        add_bins(&mut total.tun_batches, &tx.tun_batches);
        total.polls += tx.polls;
        add_bins(&mut total.udp_gro_segments, &tx.udp_gro_segments);
        add_bins(&mut total.udp_gso_segments, &tx.udp_gso_segments);
        total.pipeline_full += tx.pipeline_full;
        total.udp_partial += tx.udp_partial;
        total.udp_retry += tx.udp_retry;
        total.udp_backpressure_drop += tx.udp_backpressure_drop;
        total.handshake_queue_drop += tx.handshake_queue_drop;
        total.tun_retry += tx.tun_retry;
        total.tun_codel_shed += tx.tun_codel_shed;
        total.tun_codel_marked += tx.tun_codel_marked;
        total.tx_queue_overflow += tx.tx_queue_overflow;
        total.tun_queue_drop += tx.tun_queue_drop;
        total.tx_queue_shed += tx.tx_queue_shed;
        total.tx_queue_marked += tx.tx_queue_marked;
        total.tx_queue_thinned += tx.tx_queue_thinned;
        total.tun_dropped += tx.tun_dropped;
        total.replay_drop += tx.replay_drop;
        total.auth_drop += tx.auth_drop;
        total.session_expired += tx.session_expired;
        total.udp_send_calls += tx.udp_send_calls;
        total.udp_recv_calls += tx.udp_recv_calls;
        total.udp_recv_empty += tx.udp_recv_empty;
        total.udp_recv_error += tx.udp_recv_error;
        total.derp_received += tx.derp_received;
        total.derp_sent += tx.derp_sent;
        total.derp_rx_drop += tx.derp_rx_drop;
        total.derp_tx_drop += tx.derp_tx_drop;
        total.firewall_reapplied += tx.firewall_reapplied;
        total
    }

    #[inline]
    pub fn udp_error(&mut self, error: &io::Error, packets: usize) {
        self.udp_unsent += packets as u64;
        match error.raw_os_error() {
            Some(libc::EAGAIN) => self.udp_would_block += packets as u64,
            Some(libc::ENOBUFS) => self.udp_enobufs += packets as u64,
            errno => {
                self.udp_error += packets as u64;
                let class = match errno {
                    Some(
                        libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENETDOWN | libc::EHOSTDOWN,
                    ) => &mut self.udp_errors.unreachable,
                    Some(libc::EADDRNOTAVAIL) => &mut self.udp_errors.no_address,
                    Some(libc::EPERM | libc::EACCES) => &mut self.udp_errors.denied,
                    Some(libc::ECONNREFUSED) => &mut self.udp_errors.refused,
                    _ => return,
                };
                *class += packets as u64;
            }
        }
    }
    #[inline]
    pub fn tun_error(&mut self, error: &io::Error) {
        match error.raw_os_error() {
            // A full device: `tun_dropped` counts the packets.
            Some(libc::EAGAIN | libc::ENOBUFS) => (),
            _ => self.tun_error += 1,
        }
    }
}
fn add_bins(bins: &mut [u64; 8], other: &[u64; 8]) {
    for (a, b) in bins.iter_mut().zip(other) {
        *a += b;
    }
}
#[inline]
pub fn histogram(bins: &mut [u64; 8], count: usize) {
    let index = if count == 0 {
        0
    } else {
        count.bit_width() as usize
    };
    bins[index.min(7)] += 1;
}
#[derive(Debug)]
pub struct Reporter {
    path: Option<PathBuf>,
    temp: PathBuf,
    buffer: Vec<u8>,
    last: Vec<u8>,
}
pub const DROP_REASONS: usize = 32;

impl Reporter {
    pub fn new(path: Option<&std::path::Path>) -> Self {
        Self {
            path: path.map(std::path::Path::to_path_buf),
            temp: path.map_or_else(PathBuf::new, |path| {
                let mut temp = path.as_os_str().to_os_string();
                temp.push(".tmp");
                PathBuf::from(temp)
            }),
            buffer: Vec::with_capacity(16384),
            last: Vec::new(),
        }
    }
    pub fn write(&mut self, stats: &Stats, tx: &Stats) -> io::Result<()> {
        #[derive(Serialize)]
        struct Snapshot<'a> {
            #[serde(flatten)]
            total: Stats,
            tx: &'a Stats,
            rx: &'a Stats,
        }
        use std::os::unix::fs::OpenOptionsExt;
        let Some(path) = &self.path else {
            return Ok(());
        };
        self.buffer.clear();
        serde_json::to_writer(
            &mut self.buffer,
            &Snapshot {
                total: stats.combined(tx),
                tx,
                rx: stats,
            },
        )?;
        self.buffer.push(b'\n');
        if self.buffer == self.last {
            return Ok(());
        }
        let temp = &self.temp;
        let result = std::fs::OpenOptions::new()
            .write(true)
            // Never a file or a FIFO that another user put there.
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(temp)
            .and_then(|mut file| file.write_all(&self.buffer))
            .and_then(|()| std::fs::rename(temp, path));
        if result.is_err() {
            let _ = std::fs::remove_file(temp);
        } else {
            std::mem::swap(&mut self.buffer, &mut self.last);
        }
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::router_class;
    use crate::host::tests::{CPUS, ROUTER};
    #[test]
    fn workers_apply_to_both_directions() {
        let mut c = Config {
            workers: 1,
            tx_workers: 0,
            ..Config::default()
        };
        assert_eq!((c.rx_workers(), c.tx_worker_count()), (1, 0));
        // --workers by hand covers TX too.
        c.manual.workers = true;
        c.workers = 2;
        assert_eq!((c.rx_workers(), c.tx_worker_count()), (2, 2));
    }
    #[test]
    fn only_servers_get_a_tun_writer() {
        let c = Config {
            workers: 1,
            ..Config::default()
        };
        CPUS.set(Some(8));
        ROUTER.set(Some(true));
        assert!(!c.tun_writer());
        ROUTER.set(Some(false));
        assert_eq!(c.tun_writer(), cfg!(target_pointer_width = "64"));
    }
    #[test]
    fn lanes_are_for_servers() {
        let c = Config {
            lanes: 100,
            ..Config::default()
        };
        ROUTER.set(Some(true));
        assert_eq!(c.lane_count(), 1);
        ROUTER.set(Some(false));
        CPUS.set(Some(8));
        let bits32 = cfg!(target_pointer_width = "32");
        assert_eq!(c.lane_count(), if bits32 { 1 } else { MAX_LANES });
        CPUS.set(Some(4));
        assert_eq!(c.lane_count(), 1);
        CPUS.set(None);
        ROUTER.set(None);
        assert_eq!(Config::default().lanes, 1);
    }
    #[test]
    fn tun_queue_defaults_by_host_class_and_role() {
        const KERNEL: u32 = 0;
        let host = |bits32, flash, pinned_tx, forwards| QueueHost {
            router: router_class(bits32, flash, false),
            bits32,
            pinned_tx,
            forwards,
        };
        let server = |forwards| host(false, false, false, forwards);
        let openwrt_x86 = QueueHost {
            router: router_class(false, true, true),
            ..host(false, true, false, true)
        };
        let rows = [
            ("x86_64 server, client", server(false), KERNEL, 1000),
            ("x86_64 server, exit node", server(true), 1000, 1000),
            ("OpenWrt on x86_64", openwrt_x86, 1000, 1000),
            ("KEENETIC", host(false, true, false, true), 128, 128),
            ("MT7621, pinned", host(true, true, true, true), 128, 128),
            ("MT7621, not pinned", host(true, true, false, true), 64, 64),
            (
                "32-bit, own traffic",
                host(true, false, false, false),
                16,
                64,
            ),
            (
                "32-bit, subnet router",
                host(true, false, false, true),
                64,
                64,
            ),
        ];
        for (what, host, main, exit) in rows {
            assert_eq!(auto_queue(host), main, "{what}");
            let forwarding = QueueHost {
                forwards: true,
                ..host
            };
            assert_eq!(auto_queue(forwarding), exit, "{what}: exit device");
        }
    }
    #[test]
    fn few_cpus_alone_never_shorten_the_tun_queue() {
        // The queue follows the host class, not the CPU count; both are set so they cannot agree.
        let bits32 = cfg!(target_pointer_width = "32");
        for cpus in [1, 2, 3, 4, 8] {
            CPUS.set(Some(cpus));
            for (router, forwards) in [(false, false), (false, true), (true, false), (true, true)] {
                ROUTER.set(Some(router));
                let c = Config {
                    forwards,
                    ..Config::default()
                };
                let pinned = c.long_tun_queue();
                let burst = if bits32 && !pinned { 64 } else { 128 };
                let own = if pinned { 128 } else { 16 };
                let want = match (router, forwards) {
                    (false, false) => (0, 1000),
                    (false, true) => (1000, 1000),
                    (true, false) => (own, burst),
                    (true, true) => (burst, burst),
                };
                assert_eq!(
                    (c.tun_queue(), c.exit_queue()),
                    want,
                    "{cpus} CPUs, router {router}, forwards {forwards}"
                );
            }
        }
    }
    #[test]
    fn a_set_length_is_for_every_queue() {
        let c = Config {
            tun_queue: Some(300),
            ..Config::default()
        };
        assert_eq!((c.tun_queue(), c.exit_queue()), (300, 300));
        assert!(
            c.describe()
                .iter()
                .any(|l| l.name == "tun-queue" && l.value == "300" && l.manual)
        );
    }
    #[test]
    fn tun_queue_text_shows_origin_value() {
        let t = |w, was, now, set| tun_queue_text(w, was, now, set);
        assert_eq!(
            t(16, Some(150), Some(16), true),
            ("16".into(), String::new())
        );
        assert_eq!(
            t(16, Some(16), Some(16), true),
            ("16".into(), String::new())
        );
        assert_eq!(
            t(0, Some(500), Some(500), true),
            ("kernel 500".into(), String::new())
        );
        assert_eq!(t(0, None, None, true), ("kernel ?".into(), String::new()));
        assert_eq!(
            t(16, Some(500), Some(500), false),
            ("kernel 500".into(), "(wanted 16)".into())
        );
    }
    #[test]
    fn a_planted_fifo_does_not_block_the_report() -> io::Result<()> {
        let dir = ermine_core::testing::TempDir::new("stats-fifo")?;
        let path = dir.join("stats.json");
        rustix::fs::mkfifoat(rustix::fs::CWD, dir.join("stats.json.tmp"), 0o600.into())?;
        let (done, results) = std::sync::mpsc::channel();
        let file = path.clone();
        std::thread::spawn(move || {
            let mut reporter = Reporter::new(Some(&file));
            for _ in 0..2 {
                let _ = done.send(reporter.write(&Stats::default(), &Stats::default()).is_ok());
            }
        });
        let next = || results.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!((next(), next()), (Ok(false), Ok(true)));
        assert!(std::fs::symlink_metadata(path)?.is_file());
        Ok(())
    }

    #[test]
    fn stats_file_is_replaced_atomically() -> io::Result<()> {
        let dir = ermine_core::testing::TempDir::new("stats")?;
        let path = dir.join("stats.json");
        std::fs::write(&path, vec![b'x'; 100_000])?;
        let mut reporter = Reporter::new(Some(&path));
        reporter.write(&Stats::default(), &Stats::default())?;
        let text = std::fs::read_to_string(&path)?;
        assert!(text.starts_with('{') && text.ends_with("}\n"));
        assert!(!dir.join("stats.json.tmp").exists());
        let inode = |p: &std::path::Path| {
            std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(p).unwrap())
        };
        let before = inode(&path);
        reporter.write(&Stats::default(), &Stats::default())?;
        assert_eq!(inode(&path), before);
        let changed = Stats {
            udp_unsent: 1,
            ..Stats::default()
        };
        reporter.write(&changed, &Stats::default())?;
        assert_ne!(inode(&path), before);
        assert!(std::fs::read_to_string(&path)?.contains("\"udp_unsent\":1"));
        let mut failing = Reporter::new(Some(&dir.join("missing").join("stats.json")));
        assert!(failing.write(&Stats::default(), &Stats::default()).is_err());
        Ok(())
    }
    #[test]
    fn rejects_count_by_reason_in_both_loops() -> Result<(), Box<dyn std::error::Error>> {
        let (mut rx, mut tx) = (Stats::default(), Stats::default());
        rx.reject(Reject::Acl, 2);
        tx.reject(Reject::Destination, 1);
        tx.reject(Reject::NoIpv6, 3);
        tx.policy_drop += 4; // a site that knows no reason
        let drops = rx.drop_counters(&tx);
        let get = |name| drops.iter().find(|(n, _)| *n == name).map(|&(_, c)| c);
        assert_eq!(get("acl"), Some(2));
        assert_eq!(get("destination"), Some(1));
        assert_eq!(get("no-ipv6"), Some(3));
        assert_eq!(get("policy-other"), Some(4));
        let json: serde_json::Value = serde_json::to_value(rx.combined(&tx))?;
        assert_eq!(json["drops"]["acl"], 2);
        assert_eq!(json["policy_drop"], 10);
        (rx.tun_codel_marked, tx.tun_codel_marked, tx.tx_queue_marked) = (1, 2, 4);
        assert_eq!(rx.codel_marked(&tx), 7);
        Ok(())
    }
    #[test]
    fn unsent_datagrams_show_by_cause() {
        let (rx, mut tx) = (Stats::default(), Stats::default());
        let errno = io::Error::from_raw_os_error;
        tx.udp_error(&errno(libc::EAGAIN), 1);
        tx.udp_error(&errno(libc::ENOBUFS), 2);
        tx.udp_error(&errno(libc::ENETUNREACH), 3);
        tx.udp_error(&errno(libc::EHOSTUNREACH), 1);
        tx.udp_error(&errno(libc::EADDRNOTAVAIL), 5);
        tx.udp_error(&errno(libc::EPERM), 6);
        tx.udp_error(&errno(libc::ECONNREFUSED), 7);
        tx.udp_error(&errno(libc::EMSGSIZE), 8);
        tx.udp_unsent += 9;
        let drops = rx.drop_counters(&tx);
        let udp: Vec<_> = drops
            .into_iter()
            .filter(|(name, _)| name.starts_with("udp-") && *name != "udp-kernel")
            .collect();
        assert_eq!(
            udp,
            [
                ("udp-blocked", 1),
                ("udp-enobufs", 2),
                ("udp-unreachable", 4),
                ("udp-no-address", 5),
                ("udp-denied", 6),
                ("udp-refused", 7),
                ("udp-error", 8),
                ("udp-unsent", 9),
            ]
        );
        assert_eq!((tx.udp_unsent, tx.udp_error), (42, 30));
    }
    // With several lanes their receive counters come in through `tx`.
    #[test]
    fn receive_errors_of_both_sides_are_added() {
        let errors = |udp_recv_error| Stats {
            udp_recv_error,
            ..Stats::default()
        };
        assert_eq!(errors(2).combined(&errors(3)).udp_recv_error, 5);
    }
    #[test]
    fn histogram_boundaries() {
        let mut bins = [0; 8];
        for n in [0, 1, 2, 4, 8, 16, 32, 64] {
            histogram(&mut bins, n);
        }
        assert_eq!(bins, [1; 8]);
    }
}
