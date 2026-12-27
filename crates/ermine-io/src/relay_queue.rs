//! Bounded SPSC ring of packet slots with an eventfd wake, for DERP. [`channel`] returns one
//! [`Producer`] and one [`Consumer`]. Each is `Send`, but not `Sync` or `Clone`: SPSC by type. To
//! wait on a full ring, call [`Producer::wait_space`], then poll [`Producer::space_fd`].
use std::cell::{Cell, UnsafeCell};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::dataplane;
use ermine_crypto::keys::NodePublicKey;

#[derive(Debug)]
pub struct Slot {
    pub len: u16,
    pub tag: u16,
    pub peer: NodePublicKey,
    pub bytes: [u8; dataplane::SLOT],
}

#[derive(Debug)]
struct Ring<const N: usize> {
    slots: Box<[UnsafeCell<Slot>]>,
    head: AtomicUsize,
    tail: AtomicUsize,
    wake: OwnedFd,
    waiting: AtomicBool,
    space: OwnedFd,
}

// SAFETY: slots are handed over through head/tail with SeqCst and never aliased:
// the producer writes only slots outside [tail, head), the consumer reads only
// the slot at tail, each side is a single `!Sync` half, and N divides counter wrap.
// `waiting` and the eventfds carry no slot data; they only order wakes.
#[allow(unsafe_code)]
unsafe impl<const N: usize> Sync for Ring<N> {}

fn eventfd() -> io::Result<OwnedFd> {
    Ok(rustix::event::eventfd(
        0,
        rustix::event::EventfdFlags::CLOEXEC | rustix::event::EventfdFlags::NONBLOCK,
    )?)
}

impl<const N: usize> Ring<N> {
    const VALID: () = assert!(N.is_power_of_two());

    fn new() -> io::Result<Self> {
        let () = Self::VALID;
        let wake = eventfd()?;
        let space = eventfd()?;
        let slots = Box::<[UnsafeCell<Slot>]>::new_zeroed_slice(N);
        // SAFETY: every field of Slot is plain integers or bytes, so all-zero is valid.
        #[allow(unsafe_code)]
        let slots = unsafe { slots.assume_init() };
        Ok(Self {
            slots,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            wake,
            waiting: AtomicBool::new(false),
            space,
        })
    }
    fn push_quiet(&self, tag: u16, peer: &NodePublicKey, bytes: &[u8]) -> Option<bool> {
        if bytes.len() > dataplane::SLOT {
            return None;
        }
        let head = self.head.load(Ordering::Relaxed);
        if head.wrapping_sub(self.tail.load(Ordering::Acquire)) >= N {
            return None;
        }
        // SAFETY: only the producer writes slots outside [tail, head), and there
        // is one producer, which never re-enters this function.
        #[allow(unsafe_code)]
        let slot = unsafe { &mut *self.slots[head & (N - 1)].get() };
        slot.len = u16::try_from(bytes.len()).unwrap_or(0);
        slot.tag = tag;
        slot.peer = *peer;
        slot.bytes[..bytes.len()].copy_from_slice(bytes);
        self.head.store(head.wrapping_add(1), Ordering::SeqCst);
        Some(self.tail.load(Ordering::SeqCst) == head)
    }
    fn wake(&self) {
        let _ = rustix::io::write(&self.wake, &1u64.to_ne_bytes());
    }
    fn pop_tagged(&self, f: impl FnOnce(u16, &NodePublicKey, &mut [u8])) -> bool {
        let tail = self.tail.load(Ordering::Relaxed);
        if self.head.load(Ordering::SeqCst) == tail {
            return false;
        }
        // SAFETY: the producer published this slot and leaves it alone until tail
        // moves; the single consumer's `busy` guard keeps a second pop out.
        #[allow(unsafe_code)]
        let slot = unsafe { &mut *self.slots[tail & (N - 1)].get() };
        let len = usize::from(slot.len).min(dataplane::SLOT);
        f(slot.tag, &slot.peer, &mut slot.bytes[..len]);
        let tail = tail.wrapping_add(1);
        self.tail.store(tail, Ordering::SeqCst);
        // Store tail, then load waiting; `wait_space` does the reverse. All SeqCst (Dekker): either
        // the producer sees room or this pop sees it waiting; the swap lets one side clear it.
        if self.waiting.load(Ordering::SeqCst)
            && self.head.load(Ordering::SeqCst).wrapping_sub(tail) <= N / 2
            && self.waiting.swap(false, Ordering::SeqCst)
        {
            let _ = rustix::io::write(&self.space, &1u64.to_ne_bytes());
        }
        true
    }
    fn wait_space(&self) -> bool {
        self.waiting.store(true, Ordering::SeqCst);
        let len = self
            .head
            .load(Ordering::Relaxed)
            .wrapping_sub(self.tail.load(Ordering::SeqCst));
        if len <= N / 2 {
            self.waiting.swap(false, Ordering::SeqCst);
            return false;
        }
        true
    }
    #[cfg(test)]
    fn is_full(&self) -> bool {
        self.head
            .load(Ordering::Relaxed)
            .wrapping_sub(self.tail.load(Ordering::Acquire))
            >= N
    }
    fn is_empty(&self) -> bool {
        self.head.load(Ordering::SeqCst) == self.tail.load(Ordering::Relaxed)
    }
    fn release(&self) -> bool {
        if self.head.load(Ordering::Relaxed) != self.tail.load(Ordering::SeqCst) {
            return false;
        }
        // SAFETY: the consumer stores `tail` after its last use of a slot, so with
        // `tail == head` it holds none and takes none until `head` moves, which only
        // the calling producer does. An all-zero slot is valid.
        #[allow(unsafe_code)]
        unsafe {
            crate::pages::release_raw(
                self.slots.as_ptr().cast_mut().cast(),
                std::mem::size_of_val(&*self.slots),
            );
        }
        true
    }
}

/// A ring with `N` slots, as its two halves. `N` must be a nonzero power of two.
///
/// ```compile_fail
/// let _ = ermine_io::relay_queue::channel::<3>();
/// ```
/// ```compile_fail
/// let _ = ermine_io::relay_queue::channel::<0>();
/// ```
pub fn channel<const N: usize>() -> io::Result<(Producer<N>, Consumer<N>)> {
    let ring = Arc::new(Ring::<N>::new()?);
    Ok((
        Producer {
            ring: Arc::clone(&ring),
            owed: Cell::new(false),
            touched: Cell::new(false),
        },
        Consumer {
            ring,
            busy: Cell::new(false),
        },
    ))
}

#[derive(Debug)]
pub struct Producer<const N: usize> {
    ring: Arc<Ring<N>>,
    owed: Cell<bool>,
    touched: Cell<bool>,
}

impl<const N: usize> Producer<N> {
    /// Gives the slots' pages back if the consumer has taken everything; true if it did.
    pub fn release_idle(&self) -> bool {
        if !self.touched.get() || !self.ring.release() {
            return false;
        }
        self.touched.set(false);
        true
    }
    #[inline]
    pub fn pushed(&self) -> usize {
        self.ring.head.load(Ordering::Relaxed)
    }
    #[inline]
    pub fn push_tagged(&self, tag: u16, peer: &NodePublicKey, bytes: &[u8]) -> bool {
        self.touched.set(true);
        let wake = self.ring.push_quiet(tag, peer, bytes);
        if wake == Some(true) {
            self.ring.wake();
        }
        wake.is_some()
    }
    /// As `push_tagged`, but the consumer's wake waits for [`Self::flush`], so a burst costs one
    /// wake. Call `flush` before sleeping.
    #[inline]
    pub fn push_tagged_batched(&self, tag: u16, peer: &NodePublicKey, bytes: &[u8]) -> bool {
        self.touched.set(true);
        let wake = self.ring.push_quiet(tag, peer, bytes);
        if wake == Some(true) {
            self.owed.set(true);
        }
        wake.is_some()
    }
    #[inline]
    pub fn flush(&self) {
        if self.owed.replace(false) {
            self.ring.wake();
        }
    }
    /// After a refused push: true arms a wake on [`Self::space_fd`] for when the consumer has
    /// emptied half the ring; false means there is room now, push again.
    #[inline]
    pub fn wait_space(&self) -> bool {
        self.ring.wait_space()
    }
    #[inline]
    pub fn space_fd(&self) -> BorrowedFd<'_> {
        self.ring.space.as_fd()
    }
    #[inline]
    pub fn drain_space(&self) {
        let mut buf = [0; 8];
        let _ = rustix::io::read(&self.ring.space, &mut buf);
    }
}

#[derive(Debug)]
pub struct Consumer<const N: usize> {
    ring: Arc<Ring<N>>,
    busy: Cell<bool>,
}

struct Idle<'a>(&'a Cell<bool>);
impl Drop for Idle<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

impl<const N: usize> Consumer<N> {
    #[inline]
    pub fn pop_tagged(&self, f: impl FnOnce(u16, &NodePublicKey, &mut [u8])) -> bool {
        if self.busy.replace(true) {
            return false;
        }
        let _idle = Idle(&self.busy);
        self.ring.pop_tagged(f)
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }
    #[inline]
    pub fn wake(&self) -> BorrowedFd<'_> {
        self.ring.wake.as_fd()
    }
    #[inline]
    pub fn drain_wake(&self) {
        let mut buf = [0; 8];
        let _ = rustix::io::read(&self.ring.wake, &mut buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_crypto::keys::{Export, NodePublicKey};

    fn key(b: u8) -> NodePublicKey {
        Export::<NodePublicKey>::from_bytes([b; 32]).import()
    }

    #[test]
    fn fifo_across_counter_wrap() -> io::Result<()> {
        let (producer, consumer) = channel::<4>()?;
        producer.ring.head.store(usize::MAX, Ordering::SeqCst);
        producer.ring.tail.store(usize::MAX, Ordering::SeqCst);
        for i in 0..4 {
            assert!(producer.push_tagged(0, &key(i), &[i]));
        }
        assert!(!producer.push_tagged(0, &key(5), b"full"));
        for i in 0..4 {
            assert!(consumer.pop_tagged(|_, peer, bytes| {
                assert_eq!(*peer, key(i));
                assert_eq!(bytes, [i]);
            }));
        }
        assert!(consumer.is_empty());
        Ok(())
    }

    #[test]
    fn an_idle_ring_gives_its_pages_back_and_takes_packets_again() -> io::Result<()> {
        let (producer, consumer) = channel::<64>()?;
        assert!(!producer.release_idle());
        let fill = |round: u8| {
            for i in 0..64 {
                assert!(producer.push_tagged(u16::from(i), &key(i), &[round; dataplane::SLOT]));
            }
        };
        let drain = |round: u8| {
            for i in 0..64 {
                assert!(consumer.pop_tagged(|tag, peer, bytes| {
                    assert_eq!((tag, *peer), (u16::from(i), key(i)));
                    assert_eq!(bytes, [round; dataplane::SLOT]);
                }));
            }
        };
        fill(7);
        assert!(!producer.release_idle());
        drain(7);
        assert!(producer.release_idle());
        assert!(!producer.release_idle());
        // A slot in the middle lies in whole pages, which read as zeros now.
        if !cfg!(miri) {
            // SAFETY: the ring is empty and both halves are on this thread.
            #[allow(unsafe_code)]
            let slot = unsafe { &*producer.ring.slots[32].get() };
            assert!(slot.bytes.iter().all(|b| *b == 0));
        }
        fill(9);
        drain(9);
        assert!(producer.release_idle());
        assert_eq!(producer.pushed(), 128);
        Ok(())
    }

    #[test]
    fn fifo_full_and_oversize() -> io::Result<()> {
        let (producer, consumer) = channel::<2>()?;
        assert!(!consumer.pop_tagged(|_, _, _| ()));
        assert!(producer.push_tagged(7, &key(1), b"a"));
        assert!(producer.push_tagged(0, &key(2), b"bc"));
        assert!(!producer.push_tagged(0, &key(3), b"d"));
        let mut got = Vec::new();
        while consumer.pop_tagged(|tag, peer, bytes| got.push((tag, *peer, bytes.to_vec()))) {}
        assert_eq!(
            got,
            vec![(7, key(1), b"a".to_vec()), (0, key(2), b"bc".to_vec())]
        );
        assert!(!producer.push_tagged(0, &key(3), &[0; dataplane::SLOT + 1]));
        assert!(consumer.is_empty());
        Ok(())
    }

    #[test]
    fn a_pop_inside_a_callback_is_refused() -> io::Result<()> {
        let (producer, consumer) = channel::<2>()?;
        assert!(producer.push_tagged(0, &key(1), b"a"));
        assert!(producer.push_tagged(0, &key(2), b"b"));
        let mut inner = None;
        assert!(consumer.pop_tagged(|_, _, _| {
            inner = Some(consumer.pop_tagged(|_, _, _| ()));
        }));
        assert_eq!(inner, Some(false));
        assert!(consumer.pop_tagged(|_, peer, _| assert_eq!(*peer, key(2))));
        Ok(())
    }

    fn readable(fd: BorrowedFd<'_>, seconds: u64) -> io::Result<bool> {
        let mut fds = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        let timeout = ermine_core::poll::timespec(std::time::Duration::from_secs(seconds));
        Ok(ermine_core::poll::poll(&mut fds, Some(&timeout))? > 0)
    }

    #[test]
    fn a_waiting_producer_is_woken_at_half_and_not_when_room_exists() -> io::Result<()> {
        let (producer, consumer) = channel::<4>()?;
        for i in 0..4 {
            assert!(producer.push_tagged(0, &key(i), &[i]));
        }
        assert!(producer.ring.is_full());
        assert!(producer.wait_space());
        assert!(consumer.pop_tagged(|_, _, _| ()));
        assert!(!readable(producer.space_fd(), 0)?);
        assert!(consumer.pop_tagged(|_, _, _| ()));
        assert!(readable(producer.space_fd(), 0)?);
        producer.drain_space();
        assert!(!readable(producer.space_fd(), 0)?);
        assert!(!producer.wait_space());
        while consumer.pop_tagged(|_, _, _| ()) {}
        assert!(!readable(producer.space_fd(), 0)?);
        Ok(())
    }

    #[test]
    fn a_batched_burst_wakes_the_consumer_once_at_flush() -> io::Result<()> {
        let (producer, consumer) = channel::<4>()?;
        for i in 0..3 {
            assert!(producer.push_tagged_batched(0, &key(i), &[i]));
        }
        assert!(
            !readable(consumer.wake(), 0)?,
            "the wake waits for the flush"
        );
        producer.flush();
        assert!(readable(consumer.wake(), 0)?);
        let mut buf = [0; 8];
        assert_eq!(rustix::io::read(consumer.wake(), &mut buf)?, 8);
        assert_eq!(u64::from_ne_bytes(buf), 1, "one wake for the burst");
        producer.flush();
        assert!(producer.push_tagged_batched(0, &key(3), &[3]));
        producer.flush();
        assert!(!readable(consumer.wake(), 0)?);
        assert!(!producer.push_tagged_batched(0, &key(4), &[4]), "full");
        for i in 0..4 {
            assert!(consumer.pop_tagged(|_, peer, _| assert_eq!(*peer, key(i))));
        }
        Ok(())
    }

    const COUNT: u32 = if cfg!(miri) { 120 } else { 100_000 };

    // Numbers up to `COUNT` in order; after each sleep the ring must have some.
    fn consume(consumer: &Consumer<8>, pause: bool) -> io::Result<()> {
        let mut next = 0u32;
        while next < COUNT {
            if consumer.is_empty() {
                assert!(readable(consumer.wake(), 5)?, "lost wake at {next}");
            }
            consumer.drain_wake();
            while consumer.pop_tagged(|_, _, bytes| {
                assert_eq!(bytes, next.to_le_bytes());
                next += 1;
            }) {}
            if pause && next % 64 < 8 {
                std::thread::yield_now();
            }
        }
        Ok(())
    }
    fn wait_for_space(producer: &Producer<8>, at: u32) -> io::Result<()> {
        if producer.wait_space() {
            assert!(readable(producer.space_fd(), 5)?, "lost space wake at {at}");
            producer.drain_space();
        }
        Ok(())
    }
    fn joined(consumer: std::thread::JoinHandle<io::Result<()>>) -> io::Result<()> {
        let failed = |_| io::Error::other("consumer panicked");
        consumer.join().map_err(failed)?
    }

    #[test]
    fn spsc_stress_batched_bursts_never_lose_a_wake() -> io::Result<()> {
        let (producer, consumer) = channel::<8>()?;
        let consumer = std::thread::spawn(move || consume(&consumer, false));
        let mut i = 0u32;
        while i < COUNT {
            let end = COUNT.min(i + 1 + i % 5);
            while i < end && producer.push_tagged_batched(0, &key(0), &i.to_le_bytes()) {
                i += 1;
            }
            producer.flush();
            if i < end {
                wait_for_space(&producer, i)?;
            }
        }
        joined(consumer)
    }

    #[test]
    fn spsc_stress_full_ring_never_loses_a_space_wake() -> io::Result<()> {
        let (producer, consumer) = channel::<8>()?;
        let consumer = std::thread::spawn(move || consume(&consumer, true));
        let mut i = 0u32;
        while i < COUNT {
            if producer.push_tagged(0, &key(0), &i.to_le_bytes()) {
                i += 1;
            } else {
                wait_for_space(&producer, i)?;
            }
        }
        joined(consumer)
    }

    #[test]
    fn spsc_stress_preserves_order_without_lost_wakes() -> io::Result<()> {
        let (producer, consumer) = channel::<8>()?;
        let consumer = std::thread::spawn(move || consume(&consumer, false));
        let mut i = 0u32;
        while i < COUNT {
            if producer.push_tagged(0, &key(0), &i.to_le_bytes()) {
                i += 1;
            } else {
                std::thread::yield_now();
            }
        }
        joined(consumer)
    }
}
