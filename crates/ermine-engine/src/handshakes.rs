//! Handshake crypto off the packet threads. The RX and TX loops queue jobs, `er-hs` does the X25519
//! work without the engine lock, and the RX loop commits the results under it.
use ermine_core::poll::Wake;
use ermine_core::small::lock;
use ermine_crypto::keys::{Export, NodePublicKey};
use ermine_crypto::x25519::{PublicKey, StaticSecret};
use ermine_wg::{
    InitiationJob, Packet, PreparedInitiation, PreparedReply, PreparedSession, ReplyJob,
    ResponseJob, WireGuardError, parse_handshake_anon, parse_incoming,
};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

pub(super) const QUEUE: usize = 64;
/// Received initiations that may wait. The rest is for responses and our own jobs during a flood.
pub(super) const INITIATIONS: usize = QUEUE - 16;
/// Slots only for responses: past them, our own initiations run on the calling thread.
pub(super) const RESPONSES: usize = 8;
fn admits(queued: usize, initiations: usize, received: bool, response: bool) -> bool {
    let cap = if response { QUEUE } else { QUEUE - RESPONSES };
    queued < cap && !(received && initiations >= INITIATIONS)
}
/// Received initiations waiting that make the limiter ask for cookies; our own jobs do not count.
pub(super) const LOAD: usize = QUEUE / 2;

pub(super) enum Message {
    Classical([u8; 148]),
    Hybrid(Box<[u8]>),
}

impl Message {
    pub(super) fn copy(bytes: &[u8]) -> Self {
        bytes
            .try_into()
            .map_or_else(|_| Self::Hybrid(bytes.into()), Self::Classical)
    }
}

impl std::ops::Deref for Message {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Classical(bytes) => bytes,
            Self::Hybrid(bytes) => bytes,
        }
    }
}

// Key material is boxed and used only through the box: a drop wipes the keys where they lie, and a
// queue slot holds a pointer.
pub(super) enum Job {
    /// MACs accepted by the limiter.
    Initiation { message: Message, from: SocketAddr },
    Response {
        key: NodePublicKey,
        job: Box<ResponseJob>,
        from: SocketAddr,
    },
    Initiate {
        key: NodePublicKey,
        job: InitiationJob,
    },
}

pub(super) enum Done {
    Reply {
        key: NodePublicKey,
        reply: Box<PreparedReply>,
        from: SocketAddr,
    },
    Session {
        key: NodePublicKey,
        keys: Box<PreparedSession>,
        from: SocketAddr,
    },
    Refused {
        key: NodePublicKey,
        error: WireGuardError,
    },
    Initiation {
        key: NodePublicKey,
        built: Box<PreparedInitiation>,
    },
}

struct Inner {
    jobs: VecDeque<Job>,
    initiations: usize,
    done: VecDeque<Done>,
    stop: bool,
}

pub(super) struct Handshakes {
    inner: Mutex<Inner>,
    work: Condvar,
    queued: AtomicUsize,
    initiations: AtomicUsize,
    ready: AtomicBool,
    dropped: AtomicUsize,
    failed: AtomicUsize,
    duplicates: AtomicUsize,
    wake: Wake,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Failed {
    Duplicate,
    Refused(NodePublicKey, WireGuardError),
    Other,
}

pub(super) enum Looked {
    Reply(ReplyJob),
    Keys(StaticSecret, PublicKey),
    Unknown,
}
/// Takes the node public key that the worker opened the initiation with and the peer it names.
/// Either is None when the worker has none.
pub(super) type Lookup<'a> = &'a dyn Fn(Option<&PublicKey>, Option<&NodePublicKey>) -> Looked;

/// The thread as production starts it; tests run on the same stack.
pub(super) fn builder() -> std::thread::Builder {
    std::thread::Builder::new()
        .name("er-hs".into())
        .stack_size(256 * 1024)
}

#[derive(Default)]
pub(super) struct Worker {
    keys: Option<(StaticSecret, PublicKey)>,
}

impl Worker {
    // One hold of the engine lock per initiation. A changed node key costs a
    // second pass with the new one.
    fn answer(
        &mut self,
        bytes: &[u8],
        lookup: Lookup<'_>,
    ) -> Result<(NodePublicKey, Box<PreparedReply>), Failed> {
        let Ok(Packet::HandshakeInit(packet)) = parse_incoming(bytes) else {
            return Err(Failed::Other);
        };
        for _ in 0..2 {
            let (have, half) = match &self.keys {
                Some((private, public)) => (
                    Some(*public),
                    parse_handshake_anon(private, public, &packet).ok(),
                ),
                None => (None, None),
            };
            let peer = half.as_ref().map(|half| {
                Export::<NodePublicKey>::from_bytes(half.peer_static_public()).import()
            });
            match lookup(have.as_ref(), peer.as_ref()) {
                Looked::Reply(job) => {
                    let (Some(peer), Some(half)) = (peer, half) else {
                        return Err(Failed::Other);
                    };
                    return match job.run(&packet, &half) {
                        Ok(reply) => Ok((peer, Box::new(reply))),
                        Err(WireGuardError::DuplicateInitiation) => Err(Failed::Duplicate),
                        Err(
                            e @ (WireGuardError::ClassicalRefused | WireGuardError::HybridRefused),
                        ) => Err(Failed::Refused(peer, e)),
                        Err(_) => Err(Failed::Other),
                    };
                }
                Looked::Keys(private, public) => self.keys = Some((private, public)),
                Looked::Unknown => return Err(Failed::Other),
            }
        }
        Err(Failed::Other)
    }

    pub(super) fn build(&mut self, job: Job, lookup: Lookup<'_>) -> Result<Done, Failed> {
        match job {
            Job::Initiation { message, from } => match self.answer(&message, lookup) {
                Ok((key, reply)) => Ok(Done::Reply { key, reply, from }),
                Err(Failed::Refused(key, error)) => Ok(Done::Refused { key, error }),
                Err(e) => Err(e),
            },
            Job::Response { key, job, from } => {
                let keys = Box::new(job.run().map_err(|_| Failed::Other)?);
                Ok(Done::Session { key, keys, from })
            }
            Job::Initiate { key, job } => {
                let built = Box::new(job.run().map_err(|_| Failed::Other)?);
                Ok(Done::Initiation { key, built })
            }
        }
    }
}

// Written only when there is something to take.
fn take(counter: &AtomicUsize) -> usize {
    if counter.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    counter.swap(0, Ordering::Relaxed)
}

impl Handshakes {
    pub(super) fn new() -> std::io::Result<Self> {
        Ok(Self {
            inner: Mutex::new(Inner {
                jobs: VecDeque::with_capacity(QUEUE),
                initiations: 0,
                done: VecDeque::with_capacity(QUEUE),
                stop: false,
            }),
            work: Condvar::new(),
            queued: AtomicUsize::new(0),
            initiations: AtomicUsize::new(0),
            ready: AtomicBool::new(false),
            dropped: AtomicUsize::new(0),
            failed: AtomicUsize::new(0),
            duplicates: AtomicUsize::new(0),
            wake: Wake::new()?,
        })
    }

    pub(super) fn wake(&self) -> &Wake {
        &self.wake
    }

    pub(super) fn queued(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    pub(super) fn initiations(&self) -> usize {
        self.initiations.load(Ordering::Relaxed)
    }

    pub(super) fn take_dropped(&self) -> usize {
        take(&self.dropped)
    }

    pub(super) fn take_failed(&self) -> usize {
        take(&self.failed)
    }

    pub(super) fn take_duplicates(&self) -> usize {
        take(&self.duplicates)
    }

    fn mirror(&self, inner: &Inner) {
        self.queued.store(inner.jobs.len(), Ordering::Relaxed);
        self.initiations.store(inner.initiations, Ordering::Relaxed);
    }

    /// Hands the job back when its part of the queue is full or the worker is gone.
    #[allow(clippy::result_large_err)] // Returned in place: nothing here allocates.
    pub(super) fn push(&self, job: Job) -> Result<(), Job> {
        let received = matches!(job, Job::Initiation { .. });
        let response = matches!(job, Job::Response { .. });
        let mut inner = lock(&self.inner);
        if inner.stop || !admits(inner.jobs.len(), inner.initiations, received, response) {
            return Err(job);
        }
        inner.jobs.push_back(job);
        inner.initiations += usize::from(received);
        self.mirror(&inner);
        drop(inner);
        self.work.notify_one();
        Ok(())
    }

    fn pop(&self, inner: &mut Inner) -> Option<Job> {
        let job = inner.jobs.pop_front()?;
        if matches!(job, Job::Initiation { .. }) {
            inner.initiations = inner.initiations.saturating_sub(1);
        }
        self.mirror(inner);
        Some(job)
    }

    pub(super) fn take_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed) && self.ready.swap(false, Ordering::AcqRel)
    }

    pub(super) fn pop_done(&self) -> Option<Done> {
        lock(&self.inner).done.pop_front()
    }

    fn post(&self, done: Result<Done, Failed>) {
        let done = match done {
            Ok(done) => done,
            Err(Failed::Duplicate) => {
                self.duplicates.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Err(Failed::Other | Failed::Refused(..)) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let mut inner = lock(&self.inner);
        if inner.done.len() >= QUEUE {
            drop(inner);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        inner.done.push_back(done);
        drop(inner);
        self.ready.store(true, Ordering::Release);
        self.wake.wake();
    }

    pub(super) fn stop(&self) {
        lock(&self.inner).stop = true;
        self.work.notify_all();
    }

    fn next(&self) -> Option<Job> {
        let mut inner = lock(&self.inner);
        while !inner.stop {
            if let Some(job) = self.pop(&mut inner) {
                return Some(job);
            }
            inner = self
                .work
                .wait(inner)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        None
    }

    pub(super) fn run(&self, lookup: Lookup<'_>) {
        let mut worker = Worker::default();
        while let Some(job) = self.next() {
            self.post(worker.build(job, lookup));
        }
    }

    #[cfg(test)]
    pub(super) fn serve_one(&self, worker: &mut Worker, lookup: Lookup<'_>) -> bool {
        let Some(job) = self.pop(&mut lock(&self.inner)) else {
            return false;
        };
        self.post(worker.build(job, lookup));
        true
    }
}

pub(super) struct Stop<'a>(pub(super) &'a Handshakes);
impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_wg::{Clock, RateLimiter, Tunn, TunnResult};
    use std::time::{Duration, Instant};

    const NO_ENGINE: Lookup<'static> = &|_, _| Looked::Unknown;

    fn secrets() -> (StaticSecret, PublicKey, StaticSecret, PublicKey) {
        let (local, remote) = (StaticSecret::from([1; 32]), StaticSecret::from([2; 32]));
        let (public, remote_public) = (PublicKey::from(&local), PublicKey::from(&remote));
        (local, public, remote, remote_public)
    }

    fn tunnel() -> Tunn {
        let (local, public, _, remote) = secrets();
        Tunn::new(&local, &public, &remote, None, None, 1)
    }

    fn peer_key() -> NodePublicKey {
        Export::<NodePublicKey>::from_bytes(*secrets().3.as_bytes()).import()
    }

    fn initiate(tunnel: &mut Tunn) -> Job {
        let job = tunnel.begin_initiation(Clock::now(), true).unwrap();
        Job::Initiate {
            key: peer_key(),
            job,
        }
    }

    #[test]
    fn responses_keep_the_last_slots() {
        let full = QUEUE - RESPONSES;
        assert!(admits(full - 1, 0, false, false));
        assert!(!admits(full, 0, false, false));
        assert!(!admits(full, 0, true, false));
        assert!(admits(full, 0, false, true));
        assert!(admits(QUEUE - 1, INITIATIONS, false, true));
        assert!(!admits(QUEUE, 0, false, true));
        assert!(!admits(0, INITIATIONS, true, false));
    }

    #[test]
    fn the_queue_keeps_room_for_our_own_handshakes() {
        let hs = Handshakes::new().unwrap();
        let from = SocketAddr::from(([127, 0, 0, 1], 1));
        let received = || Job::Initiation {
            message: Message::copy(&[0; 148]),
            from,
        };
        let mut tunnel = tunnel();
        for n in 1..=QUEUE - INITIATIONS {
            assert!(hs.push(initiate(&mut tunnel)).is_ok());
            assert_eq!((hs.queued(), hs.initiations()), (n, 0));
        }
        let shared = QUEUE - RESPONSES - (QUEUE - INITIATIONS);
        for n in 1..=shared {
            assert!(hs.push(received()).is_ok());
            assert_eq!(hs.initiations(), n);
        }
        assert_eq!(hs.queued(), QUEUE - RESPONSES);
        assert!(hs.push(received()).is_err());
        assert!(hs.push(initiate(&mut tunnel)).is_err());

        let mut worker = Worker::default();
        for _ in 0..QUEUE - INITIATIONS {
            assert!(hs.serve_one(&mut worker, NO_ENGINE));
        }
        for _ in shared..INITIATIONS {
            assert!(hs.push(received()).is_ok());
        }
        assert_eq!((hs.queued(), hs.initiations()), (INITIATIONS, INITIATIONS));
        assert!(hs.push(received()).is_err());
        assert!(hs.push(initiate(&mut tunnel)).is_ok());
        while hs.pop_done().is_some() {}
        assert!(hs.take_ready());
        let before = ermine_wg::scalar_mults();
        assert!(hs.serve_one(&mut worker, NO_ENGINE));
        assert_eq!(ermine_wg::scalar_mults(), before);
        assert!(!hs.take_ready());
        assert_eq!(hs.initiations(), INITIATIONS - 1);
        assert_eq!((hs.take_failed(), hs.take_failed()), (1, 0));
        hs.stop();
        assert!(hs.push(received()).is_err());
    }

    fn wait_done(hs: &Handshakes) -> Done {
        use ermine_core::poll::{PollFd, PollFlags, Timespec, poll};
        let mut fds = [PollFd::new(hs.wake().fd(), PollFlags::IN)];
        let limit = Timespec {
            tv_sec: 30,
            tv_nsec: 0,
        };
        let _ = poll(&mut fds, Some(&limit));
        hs.wake().drain();
        assert!(hs.take_ready());
        hs.pop_done().unwrap()
    }

    #[test]
    fn the_thread_serves_every_kind_of_job_and_stops() {
        serves_every_kind_of_job([148, 92], |_| {});
    }

    // ML-KEM needs the most stack.
    #[test]
    fn the_thread_serves_every_kind_of_hybrid_job() {
        serves_every_kind_of_job([1348, 1196], |tunnel| {
            tunnel.set_hybrid(ermine_wg::pq::Hybrid::Use, false);
        });
    }

    #[allow(clippy::too_many_lines)] // One thread through a handshake in each role.
    fn serves_every_kind_of_job([init_len, resp_len]: [usize; 2], prepare: fn(&mut Tunn)) {
        let (local, public, remote, remote_public) = secrets();
        let hs = Handshakes::new().unwrap();
        let mut ours = tunnel();
        let mut peer = Tunn::new(&remote, &remote_public, &public, None, None, 2);
        prepare(&mut ours);
        prepare(&mut peer);
        let ours = Mutex::new(ours);
        let mut limiter = RateLimiter::new(&remote_public, 100);
        let from = SocketAddr::from(([127, 0, 0, 1], 1));
        let (mut out, mut wire) = ([0; 2048], [0; 2048]);
        let holds = AtomicUsize::new(0);
        let lookup = |have: Option<&PublicKey>, key: Option<&NodePublicKey>| {
            holds.fetch_add(1, Ordering::Relaxed);
            if have != Some(&public) {
                return Looked::Keys(local.clone(), public);
            }
            match key {
                Some(key) if *key == peer_key() => {
                    Looked::Reply(ours.lock().unwrap().begin_reply())
                }
                _ => Looked::Unknown,
            }
        };
        std::thread::scope(|scope| {
            let stop = Stop(&hs);
            builder().spawn_scoped(scope, || hs.run(&lookup)).unwrap();
            let now = Clock::now();

            for round in 0..2 {
                let TunnResult::WriteToNetwork(init) =
                    peer.format_handshake_initiation(now, &mut wire, true)
                else {
                    panic!("initiation");
                };
                assert_eq!(init.len(), init_len);
                let message = Message::copy(init);
                assert!(hs.push(Job::Initiation { message, from }).is_ok());
                let Done::Reply { key, reply, .. } = wait_done(&hs) else {
                    panic!("no reply");
                };
                assert_eq!(key, peer_key());
                let sent = ours.lock().unwrap().finish_reply(now, &reply, &mut out);
                let TunnResult::WriteToNetwork(response) = sent else {
                    panic!("response");
                };
                assert_eq!(response.len(), resp_len);
                assert!(matches!(
                    peer.decapsulate(now, &mut limiter, None, response, &mut wire),
                    TunnResult::WriteToNetwork(keepalive) if keepalive.len() == 32
                ));
                assert_eq!(holds.swap(0, Ordering::Relaxed), 2 - round);
            }

            assert!(hs.push(initiate(&mut ours.lock().unwrap())).is_ok());
            let Done::Initiation { built, .. } = wait_done(&hs) else {
                panic!("no initiation");
            };
            let sent = ours
                .lock()
                .unwrap()
                .finish_initiation(now, &built, &mut out);
            let TunnResult::WriteToNetwork(init) = sent else {
                panic!("initiation");
            };
            assert_eq!(init.len(), init_len);
            let TunnResult::WriteToNetwork(response) =
                peer.decapsulate(now, &mut limiter, None, init, &mut wire)
            else {
                panic!("response");
            };
            let Ok(Packet::HandshakeResponse(parsed)) = parse_incoming(response) else {
                panic!("parse");
            };
            let job = Box::new(ours.lock().unwrap().begin_response(&parsed).unwrap());
            let key = peer_key();
            assert!(hs.push(Job::Response { key, job, from }).is_ok());
            let Done::Session { keys, .. } = wait_done(&hs) else {
                panic!("no session");
            };
            let sent = ours.lock().unwrap().finish_response(now, &keys, &mut out);
            assert!(matches!(sent, TunnResult::WriteToNetwork(b) if b.len() == 32));
            assert_eq!(holds.load(Ordering::Relaxed), 0);

            assert_eq!(
                ours.lock().unwrap().current_keyed(now),
                Some(if init_len == 148 {
                    ermine_wg::pq::Keyed::Classical
                } else {
                    ermine_wg::pq::Keyed::Hybrid
                })
            );

            let stranger = StaticSecret::from([3; 32]);
            let mut other = Tunn::new(
                &stranger,
                &PublicKey::from(&stranger),
                &public,
                None,
                None,
                3,
            );
            let TunnResult::WriteToNetwork(init) =
                other.format_handshake_initiation(now, &mut wire, true)
            else {
                panic!("initiation");
            };
            let message = Message::copy(init);
            assert!(hs.push(Job::Initiation { message, from }).is_ok());

            let limit = Instant::now() + Duration::from_secs(30);
            let mut failed = 0;
            while failed == 0 && Instant::now() < limit {
                failed += hs.take_failed();
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(failed, 1);
            assert!(!hs.take_ready());
            drop(stop);
        });
        assert!(hs.push(initiate(&mut ours.lock().unwrap())).is_err());
    }
}
