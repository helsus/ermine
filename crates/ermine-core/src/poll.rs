//! poll(2) whose timeout survives 32-bit musl: rustix assumes a 64-bit `time_t`
//! there but calls the libc crate's 32-bit `ppoll`, so the kernel would get {0, 0}.
#![allow(unsafe_code)]

pub use rustix::event::{PollFd, PollFlags, Timespec};

const _: () = assert!(size_of::<PollFd<'_>>() == size_of::<libc::pollfd>());
const _: () = assert!(align_of::<PollFd<'_>>() == align_of::<libc::pollfd>());

#[cfg(not(any(target_pointer_width = "32", test, miri)))]
pub use rustix::event::poll;

/// Miri has epoll but no ppoll. Leaves `revents` alone.
#[cfg(all(miri, not(test)))]
pub fn poll(fds: &mut [PollFd<'_>], timeout: Option<&Timespec>) -> rustix::io::Result<usize> {
    use rustix::event::epoll;
    let set = epoll::create(epoll::CreateFlags::CLOEXEC)?;
    for fd in &*fds {
        epoll::add(
            &set,
            fd,
            epoll::EventData::new_u64(0),
            epoll::EventFlags::IN,
        )?;
    }
    let mut events = Vec::with_capacity(fds.len());
    epoll::wait(&set, rustix::buffer::spare_capacity(&mut events), timeout)
}

pub fn timespec(wait: std::time::Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: wait.subsec_nanos().cast_signed().into(),
    }
}
pub fn until(at: std::time::Instant) -> Timespec {
    timespec(at.saturating_duration_since(std::time::Instant::now()))
}
/// Moves the deadline in `slot` to `at` when that is earlier.
pub fn sooner(slot: &mut Option<std::time::Instant>, at: impl Into<Option<std::time::Instant>>) {
    if let Some(at) = at.into() {
        *slot = Some(slot.map_or(at, |s| s.min(at)));
    }
}

#[derive(Debug)]
pub struct Wake(std::os::fd::OwnedFd);
impl Wake {
    pub fn new() -> std::io::Result<Self> {
        let flags = rustix::event::EventfdFlags::CLOEXEC | rustix::event::EventfdFlags::NONBLOCK;
        Ok(Self(rustix::event::eventfd(0, flags)?))
    }
    pub fn wake(&self) {
        while rustix::io::write(&self.0, &1_u64.to_ne_bytes()) == Err(rustix::io::Errno::INTR) {}
    }
    pub fn drain(&self) {
        while rustix::io::read(&self.0, &mut [0; 8]) == Err(rustix::io::Errno::INTR) {}
    }
    pub fn fd(&self) -> &std::os::fd::OwnedFd {
        &self.0
    }
    pub fn hook(self: &std::sync::Arc<Self>) -> Hook {
        let wake = self.clone();
        std::sync::Arc::new(move || wake.wake())
    }
}

/// Asks a thread that polls `wake` to end.
#[derive(Debug)]
pub struct Stop {
    requested: std::sync::atomic::AtomicBool,
    pub wake: Wake,
}
impl Stop {
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            requested: false.into(),
            wake: Wake::new()?,
        })
    }
    pub fn request(&self) {
        self.requested
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.wake.wake();
    }
    pub fn requested(&self) -> bool {
        self.requested.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Readable fds behind one fd: waiting on it, and asking which members are ready, cost the
/// same however many there are. Level-triggered; a failed member counts as ready.
#[derive(Debug)]
pub struct ReadySet(std::os::fd::OwnedFd);
impl ReadySet {
    pub const MAX: u8 = 16;
    pub fn new() -> std::io::Result<Self> {
        use rustix::event::epoll;
        Ok(Self(epoll::create(epoll::CreateFlags::CLOEXEC)?))
    }
    pub fn add(&self, fd: impl std::os::fd::AsFd, token: u8) -> std::io::Result<()> {
        use rustix::event::epoll;
        if token >= Self::MAX {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let data = epoll::EventData::new_u64(u64::from(token));
        Ok(epoll::add(&self.0, fd, data, epoll::EventFlags::IN)?)
    }
    /// Stops watching `fd`: closing it does not while a duplicate stays open.
    pub fn remove(&self, fd: impl std::os::fd::AsFd) {
        let _ = rustix::event::epoll::delete(&self.0, fd);
    }
    pub fn fd(&self) -> &std::os::fd::OwnedFd {
        &self.0
    }
    pub fn ready(&self) -> std::io::Result<u16> {
        use rustix::event::epoll;
        let none = epoll::Event {
            flags: epoll::EventFlags::empty(),
            data: epoll::EventData::new_u64(0),
        };
        let mut events = [none; Self::MAX as usize];
        loop {
            match epoll::wait(&self.0, &mut events[..], Some(&Timespec::default())) {
                Ok(n) => {
                    return Ok(events[..n].iter().fold(0, |bits, event| {
                        bits | 1 << (event.data.u64() & u64::from(Self::MAX - 1))
                    }));
                }
                Err(rustix::io::Errno::INTR) => (),
                Err(error) => return Err(error.into()),
            }
        }
    }
}

pub type Hook = std::sync::Arc<dyn Fn() + Send + Sync>;

pub struct Hooks(std::sync::Mutex<Vec<std::sync::Weak<dyn Fn() + Send + Sync>>>);
impl Hooks {
    pub const fn new() -> Self {
        Self(std::sync::Mutex::new(Vec::new()))
    }
    pub fn add(&self, hook: &Hook) {
        let mut list = crate::small::lock(&self.0);
        list.retain(|w| w.strong_count() > 0);
        list.push(std::sync::Arc::downgrade(hook));
    }
    pub fn run(&self) {
        let live: Vec<Hook> = crate::small::lock(&self.0)
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .collect();
        for hook in live {
            hook();
        }
    }
}

/// Backs off a control loop that keeps waking for nothing, so a stuck deadline costs sleeps, not
/// a core. A wake that brought input is progress. Not for packet paths.
#[derive(Debug)]
pub struct Spin {
    thread: &'static str,
    quick: u32,
    delay: crate::backoff::Backoff,
    throttled: bool,
}

const SPIN_QUICK: std::time::Duration = std::time::Duration::from_millis(1);
// Empty wakes in a row before the backoff; an ndm turn chain stays well below.
const SPIN_LIMIT: u32 = 256;

impl Spin {
    pub const fn new(thread: &'static str) -> Self {
        Self {
            thread,
            quick: 0,
            delay: crate::backoff::Backoff::new(
                std::time::Duration::from_millis(10),
                std::time::Duration::from_secs(1),
            ),
            throttled: false,
        }
    }

    pub fn waited(&mut self, since: std::time::Instant, input: bool) {
        if let Some(delay) = self.next(since.elapsed(), input) {
            std::thread::sleep(delay);
        }
    }

    fn next(&mut self, waited: std::time::Duration, input: bool) -> Option<std::time::Duration> {
        if input || waited >= SPIN_QUICK {
            if self.throttled {
                tracing::info!("{}: blocks again", self.thread);
            }
            self.quick = 0;
            self.delay.reset();
            self.throttled = false;
            return None;
        }
        self.quick = self.quick.saturating_add(1);
        if self.quick < SPIN_LIMIT {
            return None;
        }
        if !self.throttled {
            self.throttled = true;
            crate::metrics::spin_throttled(self.thread);
            tracing::warn!(
                "{}: woke {SPIN_LIMIT} times for nothing; backing off (a bug)",
                self.thread
            );
        }
        Some(self.delay.step())
    }
}

#[cfg(any(target_pointer_width = "32", test))]
#[allow(clippy::useless_conversion)] // Identity on 64-bit test builds.
pub fn poll(fds: &mut [PollFd<'_>], timeout: Option<&Timespec>) -> rustix::io::Result<usize> {
    use rustix::io::Errno;
    let nfds = libc::nfds_t::try_from(fds.len()).map_err(|_| Errno::INVAL)?;
    let mut spec = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let spec_ptr = match timeout {
        None => std::ptr::null(),
        Some(t) => {
            spec.tv_sec = t.tv_sec.try_into().unwrap_or(i32::MAX.into());
            spec.tv_nsec = t.tv_nsec.try_into().map_err(|_| Errno::INVAL)?;
            &raw const spec
        }
    };
    // SAFETY: PollFd is layout-compatible with struct pollfd in both rustix
    // backends; the slice outlives the call and nfds is its length.
    let n = unsafe { libc::ppoll(fds.as_mut_ptr().cast(), nfds, spec_ptr, std::ptr::null()) };
    usize::try_from(n)
        .map_err(|_| Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn wake_is_level_triggered_until_drained() -> Result<(), Box<dyn std::error::Error>> {
        let wake = Wake::new()?;
        let now = Timespec::default();
        let mut fds = [PollFd::new(wake.fd(), PollFlags::IN)];
        assert_eq!(poll(&mut fds, Some(&now))?, 0);
        wake.wake();
        wake.wake();
        assert_eq!(poll(&mut fds, Some(&now))?, 1);
        assert_eq!(poll(&mut fds, Some(&now))?, 1);
        wake.drain();
        assert_eq!(poll(&mut fds, Some(&now))?, 0);
        wake.drain();
        Ok(())
    }
    #[test]
    fn a_ready_set_names_its_ready_members() -> Result<(), Box<dyn std::error::Error>> {
        let (a, a_write) = rustix::pipe::pipe()?;
        let (b, b_write) = rustix::pipe::pipe()?;
        let set = ReadySet::new()?;
        set.add(&a, 0)?;
        set.add(&b, 3)?;
        assert!(set.add(&b, ReadySet::MAX).is_err());
        let now = Timespec::default();
        let mut fds = [PollFd::new(set.fd(), PollFlags::IN)];
        assert_eq!((set.ready()?, poll(&mut fds, Some(&now))?), (0, 0));
        rustix::io::write(&b_write, &[1])?;
        for _ in 0..2 {
            assert_eq!((set.ready()?, poll(&mut fds, Some(&now))?), (0b1000, 1));
        }
        rustix::io::write(&a_write, &[1])?;
        assert_eq!(set.ready()?, 0b1001);
        rustix::io::read(&b, &mut [0; 8])?;
        assert_eq!(set.ready()?, 0b0001);
        drop(b_write);
        assert_eq!(set.ready()?, 0b1001);
        set.remove(&b);
        set.remove(&a);
        assert_eq!((set.ready()?, poll(&mut fds, Some(&now))?), (0, 0));
        Ok(())
    }
    // The idle loops rely on poll sleeping for its timeout when nothing is ready.
    #[test]
    fn timeout_blocks() -> Result<(), Box<dyn std::error::Error>> {
        let (read, write) = rustix::pipe::pipe()?;
        let mut fds = [PollFd::new(&read, PollFlags::IN)];
        let start = Instant::now();
        let ready = poll(
            &mut fds,
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 20_000_000,
            }),
        )?;
        assert_eq!(ready, 0);
        assert!(start.elapsed() >= Duration::from_millis(15));
        rustix::io::write(&write, &[1])?;
        assert_eq!(poll(&mut fds, None)?, 1);
        assert!(fds[0].revents().contains(PollFlags::IN));
        assert_eq!(poll(&mut fds, Some(&Timespec::default()))?, 1);
        Ok(())
    }

    #[test]
    fn a_loop_woken_for_nothing_backs_off_until_it_blocks() {
        let mut spin = Spin::new("er-test");
        let quick = Duration::ZERO;
        for _ in 1..SPIN_LIMIT {
            assert_eq!(spin.next(quick, false), None);
        }
        let delays: Vec<u128> = (0..9)
            .filter_map(|_| spin.next(quick, false))
            .map(|d| d.as_millis())
            .collect();
        assert_eq!(delays, [10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
        assert_eq!(spin.next(Duration::from_millis(5), false), None);
        assert_eq!(spin.next(quick, false), None);
        for _ in 0..2 * SPIN_LIMIT {
            assert_eq!(spin.next(quick, true), None);
        }
        assert!(
            crate::metrics::spin_throttles()
                .iter()
                .any(|(t, n)| *t == "er-test" && *n == 1)
        );
    }

    // Every other timed wait must block too: std timeouts (futex, nanosleep,
    // SO_RCVTIMEO) all cross the 32-bit time ABI; `wg::Clock` has its own test.
    #[cfg(target_pointer_width = "32")]
    #[test]
    fn other_timeouts_block() -> Result<(), Box<dyn std::error::Error>> {
        let wait = Duration::from_millis(30);
        let floor = Duration::from_millis(20);
        let start = Instant::now();
        std::thread::park_timeout(wait);
        assert!(start.elapsed() >= floor, "park_timeout");
        let pair = (std::sync::Mutex::new(()), std::sync::Condvar::new());
        let guard = pair.0.lock().map_err(|_| "lock")?;
        let start = Instant::now();
        let (guard, result) = pair.1.wait_timeout(guard, wait).map_err(|_| "wait")?;
        drop(guard);
        assert!(
            result.timed_out() && start.elapsed() >= floor,
            "wait_timeout"
        );
        let start = Instant::now();
        std::thread::sleep(wait);
        assert!(start.elapsed() >= floor, "sleep");
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_read_timeout(Some(wait))?;
        let start = Instant::now();
        let error = socket.recv_from(&mut [0; 1]).err().ok_or("no timeout")?;
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) && start.elapsed() >= floor,
            "SO_RCVTIMEO: {error}"
        );
        Ok(())
    }
}
