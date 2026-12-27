//! Bounded asynchronous crypto; delivery and replay commits retain input order.
use crate::arena::Arena;
use crate::dataplane::{BATCH, SLOT};
use crate::packet::Packet;
use ermine_crypto::keys::NodePublicKey;
use ermine_wg::{Clock, Opened, Reserved, Sealed, Session, WireGuardError};
use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const DEPTH: usize = 8;
// Batches in flight without a send thread or TUN writer: deeper adds ping latency on MT7621.
const SHALLOW: usize = 4;
pub enum Job {
    Seal(Reserved),
    Open,
}
pub struct Work {
    pub len: usize,
    pub result: Option<usize>,
    pub error: Option<WireGuardError>,
    pub job: Option<Job>,
    pub session: Option<usize>,
    pub peer: Option<NodePublicKey>,
    pub peer_slot: usize,
    // TUN of this packet: 0 is the main device, N is exit slot N - 1. `clear` keeps it.
    pub device: u8,
    pub address: Option<std::net::SocketAddr>,
    pub packet: Option<Packet>,
    pub packet_head: Option<u8>,
    pub sealed: Option<Sealed>,
    opened: Option<Opened>,
}
impl Work {
    fn new() -> Self {
        Self {
            len: 0,
            result: None,
            error: None,
            job: None,
            session: None,
            peer: None,
            peer_slot: 0,
            device: 0,
            address: None,
            packet: None,
            packet_head: None,
            sealed: None,
            opened: None,
        }
    }
    fn run(&mut self, bytes: &mut [u8; SLOT], now: Clock, sessions: &[Arc<Session>]) {
        let session = self
            .session
            .and_then(|i| sessions.get(i))
            .ok_or(WireGuardError::NoCurrentSession);
        let result = match self.job.take() {
            Some(Job::Seal(ticket)) => session
                .and_then(|s| ticket.seal_receipt_at(s, now, bytes, self.len))
                .map(|sealed| {
                    let len = sealed.wire_len();
                    self.sealed = Some(sealed);
                    Some(len)
                }),
            Some(Job::Open) => session
                .and_then(|s| s.open_unowned_at(now, &mut bytes[..self.len]))
                .map(|ticket| {
                    self.opened = Some(ticket);
                    None
                }),
            None => Ok(None),
        };
        match result {
            Ok(len) => self.result = len,
            Err(error) => {
                self.result = None;
                self.error = Some(error);
            }
        }
    }
    #[inline]
    pub fn take_opened(&mut self) -> Option<Opened> {
        self.opened.take()
    }
    #[inline]
    pub fn classification<'a>(&'a self, previous: &'a [Self]) -> Option<&'a Packet> {
        self.packet.as_ref().or_else(|| {
            previous
                .get(usize::from(self.packet_head?))?
                .packet
                .as_ref()
        })
    }
    #[inline]
    pub fn classify(&mut self, previous: &[Self], packet: &[u8]) {
        if self.classification(previous).is_none() {
            let _ = Packet::parse_into(packet, &mut self.packet);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn commit(
        &mut self,
        bytes: &mut [u8; SLOT],
        tunnel: &mut ermine_wg::Tunn,
        now: Clock,
        sessions: &[Arc<Session>],
    ) {
        use ermine_wg::TunnResult;
        let Some(ticket) = self.opened.take() else {
            return;
        };
        let Some(session) = self.session.and_then(|i| sessions.get(i)) else {
            self.error = Some(WireGuardError::NoCurrentSession);
            return;
        };
        match tunnel.transport_received_unowned_at(now, session, ticket, &mut bytes[16..self.len]) {
            TunnResult::WriteToTunnel(bytes) => {
                self.result = Some(bytes.len());
            }
            TunnResult::Err(error) => {
                self.result = None;
                self.error = Some(error);
            }
            _ => self.result = None,
        }
    }
    pub fn clear(&mut self) {
        self.len = 0;
        self.result = None;
        self.error = None;
        self.job = None;
        self.session = None;
        self.peer = None;
        self.address = None;
        self.packet = None;
        self.packet_head = None;
        self.sealed = None;
        self.opened = None;
    }
}
pub struct Batch {
    pub slots: Vec<Work>,
    pub sessions: Vec<Arc<Session>>,
    pub count: usize,
    pub queued: Instant,
    pub observed: Option<Instant>,
    // RX metadata stays out of the slots walked by TX and crypto.
    pub path_epochs: [u64; BATCH],
    residence_ns: u64,
    pub crypto_ns: u64,
    pub out: Vec<crate::udp_batch::Queued>,
    pub deadline: Option<Instant>,
    pub generation: usize,
    sequence: usize,
    lane: usize,
    // Slot `i` holds the bytes of `slots[i]`.
    pub arena: Arena,
}
impl Batch {
    /// Reads what a commit needs, so the cache lines from a crypto thread arrive before the lock.
    pub fn fetch(&self) {
        let seen = self.slots[..self.count]
            .iter()
            .enumerate()
            .map(|(i, work)| {
                let bytes = self.arena.slot(i);
                let work = work.len
                    + usize::from(work.device)
                    + usize::from(work.packet_head.is_some())
                    + usize::from(work.opened.is_some());
                work + usize::from(bytes[16]) + usize::from(bytes[64])
            });
        std::hint::black_box(seen.sum::<usize>());
    }
    fn new() -> Self {
        Self {
            slots: (0..BATCH).map(|_| Work::new()).collect(),
            sessions: Vec::with_capacity(BATCH),
            count: 0,
            queued: Instant::now(),
            observed: None,
            path_epochs: [0; BATCH],
            residence_ns: 0,
            crypto_ns: 0,
            out: Vec::new(),
            deadline: None,
            generation: 0,
            sequence: 0,
            lane: 0,
            arena: Arena::new(),
        }
    }
    // Whether to encrypt here instead of handing off. A batch with room means the source ran dry,
    // so a thread with nothing in flight has the time. Measured only on x86_64.
    #[inline]
    fn light(&self, alone: bool) -> bool {
        self.count <= 4 || cfg!(target_arch = "x86_64") && alone && self.count < BATCH
    }
    fn run(&mut self, start: Instant) {
        let now = Clock::now();
        let slots = self.slots[..self.count].iter_mut();
        for (slot, bytes) in slots.zip(self.arena.slots_mut()) {
            slot.run(bytes, now, &self.sessions);
        }
        self.crypto_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    }
    // Index of `session` in `sessions`, one clone per distinct session per batch; capacity BATCH.
    #[inline]
    pub fn intern(sessions: &mut Vec<Arc<Session>>, session: &Arc<Session>) -> usize {
        if let Some(i) = sessions.iter().rposition(|s| Arc::ptr_eq(s, session)) {
            return i;
        }
        sessions.push(Arc::clone(session));
        sessions.len() - 1
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn bind(&mut self, i: usize, session: &Arc<Session>) {
        self.slots[i].session = Some(Self::intern(&mut self.sessions, session));
    }
}
#[repr(align(128))]
// Slots transfer ownership; they never share a batch. Only Batch: Send is needed.
struct Slot(
    AtomicPtr<Batch>,
    std::marker::PhantomData<std::sync::Mutex<Box<Batch>>>,
);
impl Slot {
    fn new() -> Self {
        Self(
            AtomicPtr::new(std::ptr::null_mut()),
            std::marker::PhantomData,
        )
    }
    #[allow(unsafe_code)]
    fn take(&self) -> Option<Box<Batch>> {
        if !self.occupied() {
            return None;
        }
        let pointer = self.0.swap(std::ptr::null_mut(), Ordering::SeqCst);
        if pointer.is_null() {
            None
        } else {
            // SAFETY: The exchange transfers the sole owning pointer from put.
            Some(unsafe { Box::from_raw(pointer) })
        }
    }
    fn put(&self, batch: Box<Batch>) {
        assert!(
            self.0
                .compare_exchange(
                    std::ptr::null_mut(),
                    Box::into_raw(batch),
                    // SeqCst pairs with the `sleeping` flags (store-buffering handshake).
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                )
                .is_ok()
        );
    }
    fn occupied(&self) -> bool {
        !self.0.load(Ordering::SeqCst).is_null()
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        drop(self.take());
    }
}
#[repr(align(128))]
struct Worker {
    sleeping: AtomicBool,
}
// Spin before parking or arming. On small hosts, spinning takes CPU from crypto.
fn spin_budget() -> Duration {
    let cpus = thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let spin = cfg!(target_pointer_width = "64") && cpus > 2;
    Duration::from_micros(if spin { 10 } else { 0 })
}
struct Lane {
    pending: [Slot; DEPTH],
    head: AtomicUsize,
    completed: [Slot; DEPTH],
    returned: [Slot; DEPTH],
    sleeping: AtomicBool,
    wake_pending: AtomicBool,
    wake: OwnedFd,
}
impl Lane {
    fn new() -> io::Result<Self> {
        Ok(Self {
            pending: std::array::from_fn(|_| Slot::new()),
            head: AtomicUsize::new(0),
            completed: std::array::from_fn(|_| Slot::new()),
            returned: std::array::from_fn(|_| Slot::new()),
            sleeping: AtomicBool::new(false),
            wake_pending: AtomicBool::new(false),
            wake: rustix::event::eventfd(
                0,
                rustix::event::EventfdFlags::CLOEXEC | rustix::event::EventfdFlags::NONBLOCK,
            )?,
        })
    }
    fn complete(&self, batch: Box<Batch>) {
        self.completed[batch.sequence % DEPTH].put(batch);
        self.wake_owner();
    }
    fn wake_owner(&self) {
        if self.sleeping.swap(false, Ordering::SeqCst) {
            while rustix::io::write(&self.wake, &1_u64.to_ne_bytes())
                == Err(rustix::io::Errno::INTR)
            {}
            self.wake_pending.store(true, Ordering::Release);
        }
    }
    fn claim(&self) -> Option<Box<Batch>> {
        let head = self.head.load(Ordering::Relaxed);
        (0..DEPTH).find_map(|offset| {
            let index = head.wrapping_add(offset);
            let batch = self.pending[index % DEPTH].take()?;
            self.head.store(index.wrapping_add(1), Ordering::Relaxed);
            Some(batch)
        })
    }
}
struct Shared {
    spin: Duration,
    lanes: Vec<Lane>,
    workers: Vec<Worker>,
    stop: AtomicBool,
}
impl Shared {
    fn claim(&self, turn: &mut usize) -> Option<Box<Batch>> {
        (0..self.lanes.len()).find_map(|offset| {
            let lane = (*turn + offset) % self.lanes.len();
            let batch = self.lanes[lane].claim()?;
            *turn = lane + 1;
            Some(batch)
        })
    }
    fn next(&self, worker: &Worker, turn: &mut usize) -> Option<Box<Batch>> {
        let mut spun = None;
        let probes = if self.spin.is_zero() { 1 } else { 64 };
        loop {
            for _ in 0..probes {
                if let Some(batch) = self.claim(turn) {
                    return Some(batch);
                }
                std::hint::spin_loop();
            }
            if !self.spin.is_zero() {
                let now = Instant::now();
                if now < *spun.get_or_insert(now + self.spin) {
                    continue;
                }
            }
            spun = None;
            worker.sleeping.store(true, Ordering::SeqCst);
            if let Some(batch) = self.claim(turn) {
                worker.sleeping.store(false, Ordering::Release);
                return Some(batch);
            }
            if self.stop.load(Ordering::Acquire) {
                return None;
            }
            // unpark retains a token if the producer wins the race to park.
            thread::park();
            worker.sleeping.store(false, Ordering::Release);
        }
    }
}
pub struct CryptoPool {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}
impl CryptoPool {
    pub fn new(workers: usize, name: &str, lanes: usize) -> io::Result<Arc<Self>> {
        let count = workers.min(DEPTH);
        let shared = Arc::new(Shared {
            spin: spin_budget(),
            lanes: (0..lanes).map(|_| Lane::new()).collect::<io::Result<_>>()?,
            workers: (0..count)
                .map(|_| Worker {
                    sleeping: AtomicBool::new(false),
                })
                .collect(),
            stop: AtomicBool::new(false),
        });
        let mut this = Self {
            shared,
            threads: Vec::with_capacity(count),
        };
        for n in 0..count {
            let shared = Arc::clone(&this.shared);
            let worker = thread::Builder::new()
                .name(format!("{name}{n}"))
                .stack_size(128 * 1024)
                .spawn(move || {
                    let worker = &shared.workers[n];
                    let mut turn = n;
                    #[cfg(any(test, feature = "test-support"))]
                    let mut warmed = false;
                    #[cfg(any(test, feature = "test-support"))]
                    ermine_core::profile_memory::count_allocations(true);
                    while let Some(mut batch) = shared.next(worker, &mut turn) {
                        batch.run(Instant::now());
                        shared.lanes[batch.lane].complete(batch);
                        #[cfg(any(test, feature = "test-support"))]
                        {
                            let allocations = ermine_core::profile_memory::count_allocations(false);
                            if warmed {
                                assert_eq!(allocations, 0, "crypto or handoff allocation");
                            }
                            warmed = true;
                            ermine_core::profile_memory::count_allocations(true);
                        }
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    ermine_core::profile_memory::count_allocations(false);
                })?;
            this.threads.push(worker);
        }
        Ok(Arc::new(this))
    }
    // Wakes one sleeper, lowest first, so light load stays on the first worker's CPU.
    fn wake_one(&self) {
        for (worker, thread) in self.shared.workers.iter().zip(&self.threads) {
            if worker.sleeping.load(Ordering::SeqCst)
                && worker.sleeping.swap(false, Ordering::SeqCst)
            {
                thread.thread().unpark();
                return;
            }
        }
    }
}
impl Drop for CryptoPool {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        for thread in &self.threads {
            thread.thread().unpark();
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
pub struct Pipeline {
    pool: Arc<CryptoPool>,
    lane: usize,
    free: VecDeque<Box<Batch>>,
    capacity: usize,
    submitted: usize,
    delivered: usize,
    reclaimed: usize,
    residence_ns: u64,
}
pub struct Returns(Arc<Shared>, usize);
impl Returns {
    #[inline]
    pub fn give(&self, index: usize, mut batch: Box<Batch>) {
        // Taken here: the owner may reclaim long after the send finished.
        batch.residence_ns = u64::try_from(batch.queued.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let lane = &self.0.lanes[self.1];
        lane.returned[index % DEPTH].put(batch);
        lane.wake_owner();
    }
}
pub struct SendStage {
    pending: [Slot; DEPTH],
    sleeping: AtomicBool,
    stop: AtomicBool,
    release: AtomicBool,
}
impl SendStage {
    pub fn new() -> Self {
        Self {
            pending: std::array::from_fn(|_| Slot::new()),
            sleeping: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            release: AtomicBool::new(false),
        }
    }
    pub fn release(&self, thread: &thread::Thread) {
        self.release.store(true, Ordering::Relaxed);
        thread.unpark();
    }
    pub fn take_release(&self) -> bool {
        self.release.load(Ordering::Relaxed) && self.release.swap(false, Ordering::Relaxed)
    }
    #[inline]
    pub fn put(&self, index: usize, batch: Box<Batch>, thread: &thread::Thread) {
        self.pending[index % DEPTH].put(batch);
        if self.sleeping.swap(false, Ordering::SeqCst) {
            thread.unpark();
        }
    }
    #[inline]
    pub fn shut(&self, thread: &thread::Thread) {
        self.stop.store(true, Ordering::Release);
        thread.unpark();
    }
    pub fn next(&self, index: usize, mut idle: impl FnMut()) -> Option<Box<Batch>> {
        loop {
            if let Some(batch) = self.pending[index % DEPTH].take() {
                return Some(batch);
            }
            idle();
            self.sleeping.store(true, Ordering::SeqCst);
            if let Some(batch) = self.pending[index % DEPTH].take() {
                self.sleeping.store(false, Ordering::Release);
                return Some(batch);
            }
            if self.stop.load(Ordering::Acquire) {
                return None;
            }
            // A retired socket unparks it too (`Routes::on_publish`), so `idle` lets go.
            thread::park();
            self.sleeping.store(false, Ordering::Release);
        }
    }
}
impl Pipeline {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(requested: usize, direction: &str) -> io::Result<Self> {
        Self::with_buffers(requested, direction, DEPTH)
    }
    pub fn sized(requested: usize, direction: &str, deep: bool) -> io::Result<Self> {
        // Inline crypto never has a second batch in flight: one stays hot in cache.
        let inline = requested == 0;
        let buffers = match (inline, deep) {
            (true, _) => 1,
            (false, true) => DEPTH,
            (false, false) => SHALLOW,
        };
        Self::with_buffers(requested, direction, buffers)
    }
    pub fn on_pool(pool: Arc<CryptoPool>, lane: usize, deep: bool) -> Self {
        Self::lane_of(pool, lane, if deep { DEPTH } else { SHALLOW })
    }
    fn with_buffers(requested: usize, direction: &str, buffers: usize) -> io::Result<Self> {
        let pool = CryptoPool::new(requested, &format!("er-{direction}-crypto"), 1)?;
        Ok(Self::lane_of(pool, 0, buffers))
    }
    fn lane_of(pool: Arc<CryptoPool>, lane: usize, buffers: usize) -> Self {
        Self {
            pool,
            lane,
            free: (0..buffers)
                .map(|_| {
                    let mut batch = Box::new(Batch::new());
                    batch.lane = lane;
                    batch
                })
                .collect(),
            capacity: buffers,
            submitted: 0,
            delivered: 0,
            reclaimed: 0,
            residence_ns: 0,
        }
    }
    fn lane(&self) -> &Lane {
        &self.pool.shared.lanes[self.lane]
    }
    #[inline]
    pub fn count(&self) -> usize {
        self.pool.threads.len()
    }
    #[inline]
    pub fn depth(&self) -> usize {
        self.submitted.wrapping_sub(self.delivered)
    }
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    #[inline]
    pub fn take(&mut self) -> Option<Box<Batch>> {
        self.free.pop_front()
    }
    pub fn returns(&self) -> Returns {
        Returns(Arc::clone(&self.pool.shared), self.lane)
    }
    pub fn submitted(&self) -> usize {
        self.submitted
    }
    pub fn reclaimed(&self) -> usize {
        self.reclaimed
    }
    pub fn residence_ns(&self) -> u64 {
        self.residence_ns
    }
    pub fn release_idle(&mut self) {
        for batch in &mut self.free {
            batch.arena.release();
        }
    }
    #[inline]
    pub fn has_free(&self) -> bool {
        !self.free.is_empty()
    }
    #[inline]
    pub fn reclaim(&mut self) {
        while let Some(batch) = self.lane().returned[self.reclaimed % DEPTH].take() {
            self.reclaimed = self.reclaimed.wrapping_add(1);
            self.residence_ns = batch.residence_ns;
            self.recycle(batch);
        }
    }
    pub fn recycle(&mut self, mut batch: Box<Batch>) {
        batch.out.clear();
        for slot in &mut batch.slots[..batch.count] {
            slot.clear();
        }
        batch.sessions.clear();
        batch.observed = None;
        batch.count = 0;
        assert!(self.free.len() < DEPTH);
        self.free.push_back(batch);
    }
    pub fn submit(&mut self, mut batch: Box<Batch>) {
        assert!(self.depth() < DEPTH);
        batch.sequence = self.submitted;
        batch.queued = Instant::now();
        let inline = self.count() == 0 || batch.light(self.depth() == 0);
        self.submitted = self.submitted.wrapping_add(1);
        let lane = self.lane();
        if inline {
            batch.run(batch.queued);
            lane.completed[batch.sequence % DEPTH].put(batch);
            return;
        }
        lane.pending[batch.sequence % DEPTH].put(batch);
        self.pool.wake_one();
    }
    #[inline]
    pub fn completed(&mut self) -> Option<Box<Batch>> {
        let batch = self.lane().completed[self.delivered % DEPTH].take()?;
        assert_eq!(batch.sequence, self.delivered);
        self.delivered = self.delivered.wrapping_add(1);
        Some(batch)
    }
    /// A worker exits only on stop or panic; release aborts on panic, so only unwinding counts.
    pub fn failed(&self) -> bool {
        self.pool.threads.iter().any(JoinHandle::is_finished)
    }
    #[inline]
    pub fn wake(&self) -> &OwnedFd {
        &self.lane().wake
    }
    pub fn spin_full(&self) {
        if self.depth() < self.capacity || self.count() == 0 || self.pool.shared.spin.is_zero() {
            return;
        }
        let deadline = Instant::now() + self.pool.shared.spin;
        while !self.lane().completed[self.delivered % DEPTH].occupied() {
            for _ in 0..64 {
                std::hint::spin_loop();
            }
            if Instant::now() >= deadline {
                return;
            }
        }
    }
    // Poll saw the eventfd readable: consume it now, or it stays readable (busy poll) when the
    // completion wrote it before setting `wake_pending`.
    #[inline]
    pub fn drain_wake(&self) {
        let lane = self.lane();
        lane.wake_pending.store(false, Ordering::Relaxed);
        while rustix::io::read(&lane.wake, &mut [0; 8]) == Err(rustix::io::Errno::INTR) {}
    }
    /// Sleeps until a batch is handed back or completes, or `limit` passes; recheck with `reclaim`.
    pub fn wait_returned(&self, limit: Duration) {
        let lane = self.lane();
        lane.sleeping.store(true, Ordering::SeqCst);
        if !lane.returned[self.reclaimed % DEPTH].occupied() {
            let mut fds = [rustix::event::PollFd::new(
                &lane.wake,
                rustix::event::PollFlags::IN,
            )];
            let timeout = ermine_core::poll::timespec(limit);
            // An error is a wakeup: the caller's own deadline bounds the retries.
            let _ = ermine_core::poll::poll(&mut fds, Some(&timeout));
        }
        lane.sleeping.store(false, Ordering::Release);
        self.drain_wake();
    }
    #[inline]
    pub fn disarm(&self) {
        self.lane().sleeping.store(false, Ordering::Relaxed);
    }
    pub fn arm(&self) -> bool {
        let lane = self.lane();
        if lane.wake_pending.swap(false, Ordering::Acquire) {
            while rustix::io::read(&lane.wake, &mut [0; 8]) == Err(rustix::io::Errno::INTR) {}
        }
        lane.sleeping.store(true, Ordering::SeqCst);
        if lane.completed[self.delivered % DEPTH].occupied()
            || lane.returned[self.reclaimed % DEPTH].occupied()
        {
            lane.sleeping.store(false, Ordering::Release);
            return false;
        }
        true
    }
}
#[cfg(any(test, feature = "test-support"))]
pub mod tests {
    #![cfg_attr(not(test), allow(dead_code, clippy::wildcard_imports))]
    use super::*;
    use ermine_crypto::x25519::{PublicKey, StaticSecret};
    use ermine_wg::{RateLimiter, Tunn, TunnResult};
    pub fn wait(pool: &mut Pipeline) -> io::Result<Box<Batch>> {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Some(batch) = pool.completed() {
                return Ok(batch);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("pipeline timeout"));
            }
            ready(pool)?;
        }
    }
    pub fn ready(pool: &Pipeline) -> io::Result<()> {
        if pool.arm() {
            let mut fds = [rustix::event::PollFd::new(
                pool.wake(),
                rustix::event::PollFlags::IN,
            )];
            ermine_core::poll::poll(
                &mut fds,
                Some(&rustix::event::Timespec {
                    tv_sec: 0,
                    tv_nsec: 10_000_000,
                }),
            )?;
        }
        Ok(())
    }
    pub fn limiter() -> RateLimiter {
        RateLimiter::new(&PublicKey::from(&StaticSecret::from([2; 32])), 100)
    }
    pub fn pair() -> Result<(Tunn, Tunn), Box<dyn std::error::Error>> {
        fn net(r: TunnResult<'_>) -> Result<&mut [u8], Box<dyn std::error::Error>> {
            match r {
                TunnResult::WriteToNetwork(bytes) => Ok(bytes),
                _ => Err("expected network packet".into()),
            }
        }
        let ka = StaticSecret::from([1; 32]);
        let kb = StaticSecret::from([2; 32]);
        let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
        let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
        let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
        let (mut la, mut lb) = (RateLimiter::new(&pa, 100), RateLimiter::new(&pb, 100));
        let now = Clock::now();
        let mut x = [0; 2048];
        let mut y = [0; 2048];
        let init = net(a.format_handshake_initiation(now, &mut x, false))?;
        let response = net(b.decapsulate(now, &mut lb, None, init, &mut y))?;
        let keepalive = net(a.decapsulate(now, &mut la, None, response, &mut x))?;
        assert!(matches!(
            b.decapsulate(now, &mut lb, None, keepalive, &mut y),
            TunnResult::Done
        ));
        Ok((a, b))
    }
    #[test]
    fn segments_borrow_validated_metadata_across_lengths_flags_and_resume()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::tun::offload::{Segments, tests::fixture};
        for v6 in [false, true] {
            for options in [false, true] {
                let (header, mut bytes) = fixture(v6, options, 2501);
                let ip = if v6 {
                    40
                } else if options {
                    24
                } else {
                    20
                };
                bytes[ip + 13] |= 0x80;
                let mut segments = Segments::new(header, &bytes, 1280).ok_or("segments")?;
                assert!(segments.shares_classification());
                let mut position = segments.position();
                for limit in [2, BATCH] {
                    let mut batch = Batch::new();
                    assert!(segments.resume(position));
                    for i in 0..limit {
                        let (previous, rest) = batch.slots.split_at_mut(i);
                        let work = &mut rest[0];
                        let Some(len) = segments.next(&mut batch.arena.slot_mut(i)[16..]) else {
                            break;
                        };
                        work.packet_head = (i > 0).then_some(0);
                        let expected = Packet::parse(&batch.arena.slot_mut(i)[16..16 + len]);
                        work.classify(previous, &batch.arena.slot(i)[16..16 + len]);
                        assert_eq!(work.classification(previous), expected.as_ref());
                        if i > 0 {
                            assert!(work.packet.is_none());
                            assert!(std::ptr::eq(
                                work.classification(previous).ok_or("metadata")?,
                                previous[0].packet.as_ref().ok_or("head")?,
                            ));
                        }
                        work.len = 0;
                        work.result = None;
                    }
                    position = segments.position();
                }
                assert!(segments.finished());
            }
        }
        Ok(())
    }

    #[test]
    fn segmentation_layout_does_not_bypass_conservative_classification()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::tun::offload::{Segments, tests::fixture};
        for source_route in [false, true] {
            let (header, mut bytes) = fixture(false, true, 2001);
            if source_route {
                bytes[20..24].copy_from_slice(&[131, 4, 4, 0]);
            } else {
                bytes[6] |= 0x80;
            }
            let mut segments = Segments::new(header, &bytes, 1280).ok_or("segments")?;
            let mut batch = Batch::new();
            for i in 0..3 {
                let (previous, rest) = batch.slots.split_at_mut(i);
                let work = &mut rest[0];
                let len = segments
                    .next(&mut batch.arena.slot_mut(i)[16..])
                    .ok_or("segment")?;
                work.packet_head = (i > 0).then_some(0);
                work.classify(previous, &batch.arena.slot(i)[16..16 + len]);
                assert!(work.classification(previous).is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn an_unclassified_head_falls_back_to_the_segment_parser() {
        let (_, bytes) = crate::tun::offload::tests::fixture(false, false, 100);
        let mut batch = Batch::new();
        let (previous, rest) = batch.slots.split_at_mut(1);
        let work = &mut rest[0];
        work.packet_head = Some(0);
        batch.arena.slot_mut(1)[16..16 + bytes.len()].copy_from_slice(&bytes);
        work.classify(previous, &batch.arena.slot(1)[16..16 + bytes.len()]);
        assert_eq!(work.packet, Packet::parse(&bytes));
        assert!(work.packet.is_some());
    }

    #[test]
    fn recycling_clears_success_error_and_rejected_slots_before_reuse()
    -> Result<(), Box<dyn std::error::Error>> {
        let (a, b) = pair()?;
        let session = a.transport_sender().ok_or("session")?;
        let mut pool = Pipeline::sized(0, "reuse", false)?;
        let mut batch = pool.take().ok_or("batch")?;
        let (_, packet) = crate::tun::offload::tests::fixture(false, false, 100);
        let parsed = Packet::parse(&packet).ok_or("packet")?;
        batch.count = BATCH;
        batch.bind(0, &session);
        let work = &mut batch.slots[0];
        batch.arena.slot_mut(0)[16..16 + packet.len()].copy_from_slice(&packet);
        work.len = packet.len();
        work.job = Some(Job::Seal(
            session
                .reserve_unowned_at(Clock::now(), 1280)
                .map_err(|e| format!("{e:?}"))?,
        ));
        batch.run(Instant::now());
        let work = &mut batch.slots[0];
        let len = work.result.ok_or("seal")?;
        assert!(work.sealed.is_some());
        let receiver = b
            .transport_receiver(u32::from_le_bytes(
                batch.arena.slot_mut(0)[4..8].try_into()?,
            ))
            .ok_or("receiver")?;
        work.opened = Some(
            receiver
                .open_unowned_at(Clock::now(), &mut batch.arena.slot_mut(0)[..len])
                .map_err(|e| format!("{e:?}"))?,
        );
        let peer = ermine_crypto::keys::Export::<NodePublicKey>::from_bytes([3; 32]).import();
        for count in [BATCH, 1, 0] {
            for work in &mut batch.slots[..count] {
                work.len = 0;
                work.result = Some(100);
                work.error = Some(WireGuardError::InvalidAeadTag);
                work.job = Some(Job::Open);
                work.session = Some(0);
                work.peer = Some(peer);
                work.peer_slot = 7;
                work.device = 2;
                work.address = Some("127.0.0.1:9".parse()?);
                work.packet = Some(parsed);
                work.packet_head = Some(0);
            }
            batch.count = count;
            pool.recycle(batch);
            batch = pool.take().ok_or("recycled batch")?;
            assert!(batch.sessions.is_empty());
            for work in &batch.slots {
                assert_eq!(work.len, 0);
                assert!(work.result.is_none() && work.error.is_none() && work.job.is_none());
                assert!(work.session.is_none() && work.peer.is_none() && work.address.is_none());
                assert!(work.packet.is_none() && work.packet_head.is_none());
                assert!(work.sealed.is_none() && work.opened.is_none());
                assert_eq!((work.peer_slot, work.device), (7, 2));
            }
        }
        Ok(())
    }
    #[test]
    fn in_place_interoperability_replay_and_auth_commit() -> Result<(), Box<dyn std::error::Error>>
    {
        let (mut a, mut b) = pair()?;
        let send = a.transport_sender().ok_or("sender")?;
        let (_, packet) = crate::tun::offload::tests::fixture(false, false, 100);
        let mut wire = [0; crate::dataplane::SLOT];
        wire[16..16 + packet.len()].copy_from_slice(&packet);
        let n = send
            .seal_test(1280, &mut wire, packet.len())
            .map_err(|e| format!("{e:?}"))?;
        let recv = b
            .transport_receiver(u32::from_le_bytes(wire[4..8].try_into()?))
            .ok_or("receiver")?;
        let mut bad = wire;
        bad[n - 1] ^= 1;
        assert!(recv.open_in_place(&mut bad[..n]).is_err());
        let mut out = [0; crate::dataplane::SLOT];
        let mut limiter = RateLimiter::new(&PublicKey::from([0; 32]), 100);
        assert!(
            matches!(b.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut out), TunnResult::WriteToTunnel(p) if p == packet)
        );
        assert!(matches!(
            b.decapsulate(Clock::now(), &mut limiter, None, &wire[..n], &mut out),
            TunnResult::Err(WireGuardError::DuplicateCounter)
        ));
        let TunnResult::WriteToNetwork(bytes) = a.encapsulate(Clock::now(), &packet, &mut wire)
        else {
            return Err("encapsulate".into());
        };
        let n = bytes.len();
        let plain = recv
            .open_in_place(&mut wire[..n])
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(&wire[16..16 + plain], packet);
        Ok(())
    }
    #[test]
    fn waiting_for_the_send_thread_sleeps_until_a_batch_returns() -> io::Result<()> {
        let mut pipeline = Pipeline::sized(0, "test", false)?;
        let batch = pipeline
            .take()
            .ok_or_else(|| io::Error::other("no batch"))?;
        let start = Instant::now();
        pipeline.wait_returned(Duration::from_millis(30));
        assert!(start.elapsed() >= Duration::from_millis(30));
        let cpu = thread_cpu();
        let returns = pipeline.returns();
        let giver = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            returns.give(0, batch);
        });
        let limit = Instant::now() + Duration::from_secs(60);
        while pipeline.reclaimed() == 0 && Instant::now() < limit {
            pipeline.wait_returned(Duration::from_secs(60));
            pipeline.reclaim();
        }
        assert_eq!(pipeline.reclaimed(), 1);
        assert!(thread_cpu().saturating_sub(cpu) < Duration::from_millis(100));
        giver.join().map_err(|_| io::Error::other("giver"))?;
        let batch = pipeline
            .take()
            .ok_or_else(|| io::Error::other("no batch"))?;
        pipeline.returns().give(1, batch);
        pipeline.wait_returned(Duration::from_secs(60));
        pipeline.reclaim();
        assert_eq!(pipeline.reclaimed(), 2);
        Ok(())
    }
    #[allow(unsafe_code)]
    fn thread_cpu() -> Duration {
        let mut spec = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `spec` is a live timespec for the call to fill.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut spec) };
        Duration::new(
            u64::try_from(spec.tv_sec).unwrap_or(0),
            u32::try_from(spec.tv_nsec).unwrap_or(0),
        )
    }

    #[test]
    fn shared_workers_keep_each_lane_in_order() -> io::Result<()> {
        let pool = CryptoPool::new(2, "er-test-crypto", 2)?;
        let mut lanes = [
            Pipeline::on_pool(Arc::clone(&pool), 0, true),
            Pipeline::on_pool(Arc::clone(&pool), 1, false),
        ];
        drop(pool);
        let mut sent = [0_usize; 2];
        let mut seen = [0_usize; 2];
        let count = if cfg!(miri) { 40 } else { 2000 };
        while seen != [count; 2] {
            for (n, lane) in lanes.iter_mut().enumerate() {
                while sent[n] < count {
                    let Some(mut batch) = lane.take() else { break };
                    batch.count = 8;
                    batch.generation = sent[n];
                    lane.submit(batch);
                    sent[n] += 1;
                }
                if let Some(batch) = lane.completed() {
                    assert_eq!(batch.generation, seen[n]);
                    seen[n] += 1;
                    lane.recycle(batch);
                } else if seen[n] < count {
                    assert!(!lane.failed());
                    std::hint::spin_loop();
                }
            }
        }
        Ok(())
    }
    #[test]
    fn workers_take_turns_between_lanes() -> io::Result<()> {
        let pool = CryptoPool::new(0, "test", 2)?;
        for (n, lane) in pool.shared.lanes.iter().enumerate() {
            for slot in &lane.pending[..2] {
                let mut batch = Box::new(Batch::new());
                batch.lane = n;
                slot.put(batch);
            }
        }
        let mut turn = 0;
        let order: Vec<_> = std::iter::from_fn(|| pool.shared.claim(&mut turn))
            .map(|batch| batch.lane)
            .collect();
        assert_eq!(order, [0, 1, 0, 1]);
        Ok(())
    }
    #[test]
    fn parallel_single_session_counters_and_order() -> Result<(), Box<dyn std::error::Error>> {
        let (a, b) = pair()?;
        for workers in [0, 1, 2, 3, 4] {
            let session = a.transport_sender().ok_or("session")?;
            let mut pool = Pipeline::new(workers, "test")?;
            let mut batch = pool.take().ok_or("batch")?;
            batch.count = BATCH;
            for i in 0..BATCH {
                batch.bind(i, &session);
                let slot = &mut batch.slots[i];
                slot.len = 100;
                batch.arena.slot_mut(i)[16..116].fill(u8::try_from(i)?);
                batch.arena.slot_mut(i)[116..128].fill(0xff);
                slot.job = Some(Job::Seal(
                    session
                        .reserve_unowned_at(Clock::now(), 1280)
                        .map_err(|e| format!("{e:?}"))?,
                ));
            }
            pool.submit(batch);
            let mut batch = wait(&mut pool)?;
            let mut previous = None;
            for (i, slot) in batch.slots.iter_mut().enumerate().take(BATCH) {
                let n = slot.result.ok_or("encrypt")?;
                let counter = u64::from_le_bytes(batch.arena.slot_mut(i)[8..16].try_into()?);
                if let Some(last) = previous {
                    assert_eq!(counter, last + 1);
                }
                previous = Some(counter);
                let recv = b
                    .transport_receiver(u32::from_le_bytes(
                        batch.arena.slot_mut(i)[4..8].try_into()?,
                    ))
                    .ok_or("receiver")?;
                let n = recv
                    .open_in_place(&mut batch.arena.slot_mut(i)[..n])
                    .map_err(|e| format!("{e:?}"))?;
                assert_eq!(batch.arena.slot_mut(i)[16..116], [u8::try_from(i)?; 100]);
                assert_eq!(batch.arena.slot_mut(i)[116..128], [0; 12]);
                assert_eq!(n, 112);
            }
        }
        Ok(())
    }
    #[test]
    fn alternating_peers_clone_once_per_session() -> Result<(), Box<dyn std::error::Error>> {
        let (a, _) = pair()?;
        let (b, _) = pair()?;
        let (sa, sb) = (
            a.transport_sender().ok_or("a")?,
            b.transport_sender().ok_or("b")?,
        );
        let (base_a, base_b) = (Arc::strong_count(&sa), Arc::strong_count(&sb));
        let mut batch = Batch::new();
        for i in 0..BATCH {
            let s = if i % 2 == 0 { &sa } else { &sb };
            let index = Batch::intern(&mut batch.sessions, s);
            assert_eq!(index, i % 2);
        }
        assert_eq!(batch.sessions.len(), 2);
        assert_eq!(Arc::strong_count(&sa), base_a + 1);
        assert_eq!(Arc::strong_count(&sb), base_b + 1);
        Ok(())
    }
    #[test]
    fn a_small_batch_behind_one_in_flight_wakes_no_worker() -> io::Result<()> {
        let mut pipeline = Pipeline::new(2, "test")?;
        for (n, count) in [BATCH, 2].into_iter().enumerate() {
            let mut batch = pipeline.take().ok_or_else(|| io::Error::other("batch"))?;
            (batch.count, batch.generation) = (count, n);
            pipeline.submit(batch);
        }
        let small = pipeline.lane().completed[1].take();
        assert_eq!(small.map(|batch| batch.count), Some(2));
        assert_eq!(wait(&mut pipeline)?.generation, 0);
        Ok(())
    }
    #[test]
    fn completion_order_and_capacity() -> io::Result<()> {
        let mut pipeline = Pipeline::new(2, "test")?;
        let mut first = pipeline.take().ok_or_else(|| io::Error::other("first"))?;
        let mut second = pipeline.take().ok_or_else(|| io::Error::other("second"))?;
        let rest: Vec<_> = std::iter::from_fn(|| pipeline.take()).collect();
        assert_eq!(rest.len(), DEPTH - 2);
        first.sequence = 0;
        second.sequence = 1;
        pipeline.submitted = 2;
        pipeline.lane().completed[1].put(second);
        assert!(pipeline.completed().is_none());
        pipeline.lane().completed[0].put(first);
        for expected in 0..2 {
            let batch = pipeline
                .completed()
                .ok_or_else(|| io::Error::other("completion"))?;
            assert_eq!(batch.sequence, expected);
            pipeline.recycle(batch);
        }
        for batch in rest {
            pipeline.recycle(batch);
        }
        assert_eq!(pipeline.depth(), 0);
        assert_eq!(pipeline.free.len(), DEPTH);
        Ok(())
    }
    #[test]
    fn inline_pipeline_owns_one_batch() -> io::Result<()> {
        let mut pipeline = Pipeline::sized(0, "test", false)?;
        let mut batch = pipeline.take().ok_or_else(|| io::Error::other("batch"))?;
        assert!(pipeline.take().is_none());
        batch.count = 1;
        pipeline.submit(batch);
        let batch = wait(&mut pipeline)?;
        pipeline.recycle(batch);
        assert!(pipeline.take().is_some() && pipeline.take().is_none());
        Ok(())
    }
    // For Miri, which reports leaks.
    #[test]
    fn a_dropped_pipeline_frees_its_batches() -> io::Result<()> {
        let mut pipeline = Pipeline::new(1, "test")?;
        for count in [1, BATCH] {
            let mut batch = pipeline.take().ok_or_else(|| io::Error::other("slab"))?;
            batch.count = count;
            pipeline.submit(batch);
        }
        Ok(())
    }
    #[test]
    fn wake_and_wrap_with_mixed_batches() -> io::Result<()> {
        for workers in [0, 1, 2, 3, 4] {
            let mut pipeline = Pipeline::new(workers, "test")?;
            pipeline.submitted = usize::MAX - 1;
            pipeline.delivered = pipeline.submitted;
            for round in 0..if cfg!(miri) { 3 } else { 64 } {
                for i in 0..DEPTH {
                    let mut batch = pipeline.take().ok_or_else(|| io::Error::other("slab"))?;
                    batch.count = if (round + i) % 2 == 0 { 1 } else { BATCH };
                    pipeline.submit(batch);
                }
                for _ in 0..DEPTH {
                    let batch = wait(&mut pipeline)?;
                    pipeline.recycle(batch);
                }
                assert_eq!(pipeline.depth(), 0);
            }
        }
        Ok(())
    }
    #[test]
    fn full_pipeline_drains_in_order() -> Result<(), Box<dyn std::error::Error>> {
        let (a, b) = pair()?;
        let session = a.transport_sender().ok_or("sender")?;
        let mut pipeline = Pipeline::new(4, "test")?;
        let mut previous = None;
        for _ in 0..4 {
            let clock = Clock::now();
            for _ in 0..DEPTH {
                let mut batch = pipeline.take().ok_or("batch")?;
                batch.count = BATCH;
                for i in 0..BATCH {
                    batch.bind(i, &session);
                    let slot = &mut batch.slots[i];
                    slot.len = 100;
                    slot.job = Some(Job::Seal(
                        session
                            .reserve_unowned_at(clock, 1280)
                            .map_err(|e| format!("{e:?}"))?,
                    ));
                }
                pipeline.submit(batch);
            }
            assert!(pipeline.take().is_none());
            for _ in 0..DEPTH {
                let mut batch = wait(&mut pipeline)?;
                for (i, slot) in batch.slots.iter_mut().enumerate() {
                    let n = slot.result.ok_or("seal")?;
                    let counter = u64::from_le_bytes(batch.arena.slot_mut(i)[8..16].try_into()?);
                    if let Some(last) = previous {
                        assert_eq!(counter, last + 1);
                    }
                    previous = Some(counter);
                    let receiver = b
                        .transport_receiver(u32::from_le_bytes(
                            batch.arena.slot_mut(i)[4..8].try_into()?,
                        ))
                        .ok_or("receiver")?;
                    assert!(
                        receiver
                            .open_in_place(&mut batch.arena.slot_mut(i)[..n])
                            .is_ok()
                    );
                }
                pipeline.recycle(batch);
            }
        }
        Ok(())
    }
}
