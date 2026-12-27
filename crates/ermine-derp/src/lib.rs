//! DERP client: rings and commands shared between the engine and `er-derp`.
mod addr;
mod frame;
mod secure;
mod thread;
mod tls;

use ermine_core::poll::Wake;
use std::io;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU16, AtomicUsize};

pub use addr::{region_of, synthetic};
use ermine_control::{DerpMap, Identity};
use ermine_io::relay_queue::{Consumer, Producer};

pub const RX_SLOTS: usize = 64;
/// Two engine batches, so one sealed batch fits while the previous is written.
pub const TX_SLOTS: usize = 128;
pub const CTL_SLOTS: usize = 32;
const _: () = assert!(TX_SLOTS >= 2 * ermine_io::dataplane::BATCH);

/// Regions er-derp is connected to, for senders that would not wait on a dial.
#[derive(Clone, Debug, Default)]
pub struct Live(Arc<LiveRegions>);
#[derive(Debug, Default)]
struct LiveRegions {
    /// Connected home region, or 0.
    home: AtomicU16,
    regions: [AtomicU16; LIVE_REGIONS],
}
const LIVE_REGIONS: usize = 16;

impl Live {
    pub fn connected(&self, region: u16) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let region = if region == 0 {
            self.0.home.load(Relaxed)
        } else {
            region
        };
        region != 0 && self.0.regions.iter().any(|r| r.load(Relaxed) == region)
    }
    pub fn publish(&self, regions: impl IntoIterator<Item = u16>) {
        use std::sync::atomic::Ordering::Relaxed;
        let mut regions = regions.into_iter();
        for slot in &self.0.regions {
            slot.store(regions.next().unwrap_or(0), Relaxed);
        }
    }
}

/// A driver's ring to er-derp; slot tag is the destination region.
#[derive(Debug)]
pub enum Out {
    Data(Producer<TX_SLOTS>, Live),
    Control(Producer<CTL_SLOTS>, Live),
    /// One ring for the threads of several lanes.
    Shared(std::sync::Arc<std::sync::Mutex<Out>>, Live),
}

impl Out {
    /// An end that `another` can copy.
    #[must_use]
    pub fn shared(self) -> Self {
        let live = self.live().clone();
        Self::Shared(std::sync::Arc::new(std::sync::Mutex::new(self)), live)
    }
    /// A second end of a shared ring; none for the others, which have one producer.
    #[must_use]
    pub fn another(&self) -> Option<Self> {
        match self {
            Self::Shared(ring, live) => Some(Self::Shared(ring.clone(), live.clone())),
            _ => None,
        }
    }
    /// False means a packet for `region` waits for a dial, or is lost with it.
    pub fn connected(&self, region: u16) -> bool {
        self.live().connected(region)
    }
    pub fn live(&self) -> &Live {
        match self {
            Self::Data(_, live) | Self::Control(_, live) | Self::Shared(_, live) => live,
        }
    }
    /// Returns the ring pages to the kernel after a quiet spell.
    pub fn release_idle(&self) {
        match self {
            Self::Data(ring, _) => {
                ring.release_idle();
            }
            Self::Control(ring, _) => {
                ring.release_idle();
            }
            Self::Shared(ring, _) => ermine_core::small::lock(ring).release_idle(),
        }
    }
    /// False when full; the caller counts the drop.
    #[inline]
    pub fn push_tagged(
        &self,
        tag: u16,
        peer: &ermine_crypto::keys::NodePublicKey,
        bytes: &[u8],
    ) -> bool {
        match self {
            Self::Data(ring, _) => ring.push_tagged(tag, peer, bytes),
            Self::Control(ring, _) => ring.push_tagged(tag, peer, bytes),
            Self::Shared(ring, _) => ermine_core::small::lock(ring).push_tagged(tag, peer, bytes),
        }
    }
}

/// RX driver ends: delivered data and control packets (handshakes, disco) to relay.
#[derive(Debug)]
pub struct RxEnds {
    pub rx: Consumer<RX_SLOTS>,
    pub ctl: Out,
}

mod handle {
    #![allow(clippy::wildcard_imports)]
    use super::thread;
    use super::*;
    use ermine_io::relay_queue::channel;
    use std::sync::atomic::Ordering;
    use std::sync::{Mutex, mpsc};
    /// Latest map and home, coalesced independently of packet queues.
    #[derive(Debug, Default)]
    pub(super) struct Updates {
        pub map: Option<Arc<DerpMap>>,
        pub home: Option<u16>,
        pub online: Option<bool>,
    }

    #[derive(Default)]
    pub(super) struct Notify(OnceLock<ermine_core::poll::Hook>);
    impl Notify {
        pub(crate) fn call(&self) {
            if let Some(hook) = self.0.get() {
                hook();
            }
        }
    }
    impl std::fmt::Debug for Notify {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Notify")
        }
    }

    /// Engine side of the DERP thread, cloned into the RX and TX drivers.
    #[derive(Clone, Debug)]
    pub struct DerpHandle {
        pub shared: Arc<Shared>,
        control: mpsc::SyncSender<()>,
    }

    #[derive(Debug)]
    pub struct Shared {
        pub rx_drop: AtomicUsize,
        pub tx_drop: AtomicUsize,
        pub(super) live: Live,
        pub(super) held: AtomicU16,
        pub(super) recheck: AtomicBool,
        pub(super) notify: Notify,
        pub(super) updates: Mutex<Updates>,
        pub(super) stopped: AtomicBool,
        pub(super) wake: Arc<Wake>,
        start: Mutex<Start>,
    }

    // A failed spawn took the rings with it; later starts report it.
    #[derive(Debug)]
    enum Start {
        Pending(Pending),
        Started,
        Failed(io::ErrorKind),
    }

    #[derive(Debug)]
    struct Pending {
        commands: mpsc::Receiver<()>,
        rx: Producer<RX_SLOTS>,
        tx: Consumer<TX_SLOTS>,
        ctl: Consumer<CTL_SLOTS>,
    }

    impl DerpHandle {
        pub fn new() -> io::Result<(Self, RxEnds, Out)> {
            let (control, commands) = mpsc::sync_channel(1);
            let (rx_in, rx_out) = channel::<RX_SLOTS>()?;
            let (tx_in, tx_out) = channel::<TX_SLOTS>()?;
            let (ctl_in, ctl_out) = channel::<CTL_SLOTS>()?;
            let live = Live::default();
            let shared = Shared {
                rx_drop: AtomicUsize::new(0),
                tx_drop: AtomicUsize::new(0),
                live: live.clone(),
                held: AtomicU16::new(0),
                recheck: AtomicBool::new(false),
                notify: Notify::default(),
                updates: Mutex::default(),
                stopped: AtomicBool::new(false),
                wake: Arc::new(Wake::new()?),
                start: Mutex::new(Start::Pending(Pending {
                    commands,
                    rx: rx_in,
                    tx: tx_out,
                    ctl: ctl_out,
                })),
            };
            Ok((
                Self {
                    shared: Arc::new(shared),
                    control,
                },
                RxEnds {
                    rx: rx_out,
                    ctl: Out::Control(ctl_in, live.clone()),
                },
                Out::Data(tx_in, live),
            ))
        }
        pub fn start(
            &self,
            identity: Arc<Identity>,
            tls: ermine_control::DerpTls,
        ) -> io::Result<()> {
            let mut start = ermine_core::small::lock(&self.shared.start);
            let pending = match std::mem::replace(&mut *start, Start::Started) {
                Start::Pending(pending) => pending,
                Start::Started => return Ok(()),
                Start::Failed(kind) => {
                    *start = Start::Failed(kind);
                    return Err(io::Error::new(kind, "the DERP thread failed to start"));
                }
            };
            let (worker, commands) = self.worker(pending);
            std::thread::Builder::new()
                .name("er-derp".into())
                .stack_size(256 * 1024)
                .spawn(move || {
                    if let Err(error) = thread::run(&worker, &commands, &identity, &tls) {
                        tracing::warn!("DERP thread stopped: {error}");
                    }
                })
                .inspect_err(|e| *start = Start::Failed(e.kind()))?;
            Ok(())
        }
        fn worker(&self, p: Pending) -> (thread::Worker, mpsc::Receiver<()>) {
            let worker = thread::Worker {
                rx: p.rx,
                tx: p.tx,
                ctl: p.ctl,
                shared: Arc::clone(&self.shared),
            };
            (worker, p.commands)
        }
        #[cfg(test)]
        pub(crate) fn take_worker(&self) -> thread::Worker {
            let start = std::mem::replace(
                &mut *ermine_core::small::lock(&self.shared.start),
                Start::Started,
            );
            let Start::Pending(p) = start else {
                panic!("already started")
            };
            self.worker(p).0
        }
        pub fn started(&self) -> bool {
            !matches!(
                *ermine_core::small::lock(&self.shared.start),
                Start::Pending(_)
            )
        }
        /// A stopped worker can't restart: it owned the ring halves.
        pub fn failed(&self) -> bool {
            self.shared.stopped.load(Ordering::Acquire)
        }
        pub fn set_map(&self, map: Arc<DerpMap>) {
            self.update(|pending| pending.map = Some(map));
        }
        pub fn set_home(&self, region: u16) {
            self.update(|pending| pending.home = Some(region));
        }
        fn update(&self, apply: impl FnOnce(&mut Updates)) {
            let mut pending = ermine_core::small::lock(&self.shared.updates);
            apply(&mut pending);
            drop(pending);
            let _ = self.control.try_send(());
            self.shared.wake.wake();
        }
        pub fn home(&self) -> u16 {
            self.shared.live.0.home.load(Ordering::Relaxed)
        }
        /// Failed dials do not count against their region while no netcheck round answers.
        pub fn set_online(&self, online: bool) {
            self.update(|pending| pending.online = Some(online));
        }
        /// Home region during a redial, else 0. Netcheck keeps it.
        pub fn held(&self) -> u16 {
            self.shared.held.load(Ordering::Relaxed)
        }
        /// True once after the home connection died: run a netcheck round now.
        pub fn take_recheck(&self) -> bool {
            let recheck = &self.shared.recheck;
            recheck.load(Ordering::Relaxed) && recheck.swap(false, Ordering::AcqRel)
        }
        pub fn on_recheck(&self, hook: ermine_core::poll::Hook) {
            let _ = self.shared.notify.0.set(hook);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn latest_map_replaces_pending_map() -> io::Result<()> {
            let (handle, _rx, _tx) = DerpHandle::new()?;
            let first = Arc::new(DerpMap::default());
            handle.set_map(Arc::clone(&first));
            for region in 1..100 {
                handle.set_map(Arc::default());
                handle.set_home(region);
            }
            assert_eq!(Arc::strong_count(&first), 1);
            assert_eq!(handle.shared.updates.lock().unwrap().home, Some(99));
            Ok(())
        }
    }
}
pub use handle::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ends_of_a_shared_ring_reach_one_consumer() -> std::io::Result<()> {
        use ermine_crypto::keys::Export;
        let (tx, rx) = ermine_io::relay_queue::channel()?;
        let single = Out::Control(tx, Live::default());
        assert!(single.another().is_none());
        let shared = single.shared();
        let Some(other) = shared.another() else {
            return Err(std::io::ErrorKind::NotFound.into());
        };
        let key = Export::from_bytes([1; 32]).import();
        assert!(shared.push_tagged(1, &key, b"one") && other.push_tagged(2, &key, b"two"));
        let mut got = Vec::new();
        while rx.pop_tagged(|tag, _, bytes| got.push((tag, bytes.to_vec()))) {}
        assert_eq!(got, [(1, b"one".to_vec()), (2, b"two".to_vec())]);
        Ok(())
    }

    #[test]
    fn synthetic_addresses_round_trip() {
        assert_eq!(region_of(synthetic(901)), Some(901));
        // A real UDP source of ::ffff:127.3.3.40 is unmapped on receive, so never DERP.
        assert_eq!(
            region_of(ermine_core::underlay::normalize(synthetic(901))),
            None
        );
        assert_eq!(synthetic(7).to_string(), "[::ffff:127.3.3.40]:7");
        assert_eq!(
            region_of("127.3.3.40:7".parse().unwrap_or(synthetic(0))),
            None
        );
        assert_eq!(
            region_of("[2001:db8::1]:7".parse().unwrap_or(synthetic(0))),
            None
        );
    }
}
