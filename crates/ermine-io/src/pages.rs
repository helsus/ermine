//! Returns the pages of idle buffers to the kernel.
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

// No mlock2 (before Linux 4.4): locked buffers keep their pages.
static NO_MLOCK2: AtomicBool = AtomicBool::new(false);

pub fn release(buf: &mut [u8]) {
    // SAFETY: `buf` is exclusively borrowed; zero pages are valid bytes.
    #[allow(unsafe_code)]
    unsafe {
        release_raw(buf.as_mut_ptr(), buf.len());
    }
}

pub fn release_spare(buf: &mut Vec<u8>) {
    let spare: &mut [MaybeUninit<u8>] = buf.spare_capacity_mut();
    // SAFETY: as in `release`; uninitialized bytes may become anything.
    #[allow(unsafe_code)]
    unsafe {
        release_raw(spare.as_mut_ptr().cast(), spare.len());
    }
}

/// With `mlockall` the range is unlocked, dropped and relocked on fault: DONTNEED refuses locked
/// pages.
///
/// # Safety
/// `ptr..ptr + len` is one live allocation that nothing else reads or writes until
/// this returns; its contents may become zero.
#[allow(unsafe_code)]
pub(crate) unsafe fn release_raw(ptr: *mut u8, len: usize) {
    use rustix::io::Errno;
    use rustix::mm::{Advice, MlockFlags, madvise, mlock_with, munlock};
    if cfg!(miri) || len == 0 {
        return;
    }
    let page = rustix::param::page_size();
    let head = (ptr as usize).next_multiple_of(page) - ptr as usize;
    let Some(len) = len.checked_sub(head).map(|rest| rest & !(page - 1)) else {
        return;
    };
    if len == 0 {
        return;
    }
    let addr: *mut c_void = ptr.wrapping_add(head).cast();
    // SAFETY: whole pages inside the caller's allocation, which it lets us zero.
    let advise = || unsafe { madvise(addr, len, Advice::LinuxDontNeed) };
    // SAFETY: as above.
    let lock = || unsafe { mlock_with(addr, len, MlockFlags::ONFAULT) };
    // SAFETY: as above.
    let unlock = || unsafe { munlock(addr, len) };
    match advise() {
        Err(Errno::INVAL) if !NO_MLOCK2.load(Ordering::Relaxed) => {}
        _ => return,
    }
    match lock() {
        Err(Errno::NOSYS | Errno::INVAL) => {
            NO_MLOCK2.store(true, Ordering::Relaxed);
            return;
        }
        Err(_) => return,
        Ok(()) => {}
    }
    if unlock().is_err() {
        return;
    }
    let _ = advise();
    if let Err(error) = lock() {
        tracing::debug!("relock of an idle buffer: {error}");
    }
}

const IDLE_RELEASE: Duration = Duration::from_secs(30);
// Up to this many batches, such as keepalives, count as quiet.
const TRICKLE: usize = 64;
/// Says when the buffers of a burst can go.
pub struct Quiet {
    seen: usize,
    since: Instant,
    released: bool,
}
impl Quiet {
    pub fn new(now: Instant) -> Self {
        Self {
            seen: 0,
            since: now,
            released: false,
        }
    }
    pub fn due(&mut self, seen: usize, now: Instant) -> bool {
        if seen.wrapping_sub(self.seen) > TRICKLE {
            (self.seen, self.since, self.released) = (seen, now, false);
            return false;
        }
        if self.released || now < self.since + IDLE_RELEASE {
            return false;
        }
        self.released = true;
        true
    }
    pub fn deadline(&self) -> Option<Instant> {
        (!self.released).then_some(self.since + IDLE_RELEASE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_release_comes_once_per_quiet_spell() {
        let t0 = Instant::now();
        let mut quiet = Quiet::new(t0);
        assert_eq!(quiet.deadline(), Some(t0 + IDLE_RELEASE));
        assert!(!quiet.due(0, t0 + IDLE_RELEASE / 2));
        assert!(quiet.due(0, t0 + IDLE_RELEASE));
        assert!(!quiet.due(0, t0 + 2 * IDLE_RELEASE));
        assert_eq!(quiet.deadline(), None);
        let t1 = t0 + 3 * IDLE_RELEASE;
        let burst = TRICKLE + 1;
        assert!(!quiet.due(burst, t1));
        assert_eq!(quiet.deadline(), Some(t1 + IDLE_RELEASE));
        assert!(!quiet.due(2 * burst, t1 + IDLE_RELEASE));
        // A keepalive does not hold the memory of the burst.
        assert!(!quiet.due(2 * burst + 1, t1 + IDLE_RELEASE * 3 / 2));
        assert!(quiet.due(2 * burst + 2, t1 + 2 * IDLE_RELEASE));
        assert!(!quiet.due(2 * burst + 3, t1 + 4 * IDLE_RELEASE));
    }

    fn resident(buf: &[u8]) -> usize {
        let page = rustix::param::page_size();
        let start = (buf.as_ptr() as usize).next_multiple_of(page);
        let end = (buf.as_ptr() as usize + buf.len()) & !(page - 1);
        let mut vec = vec![0u8; (end - start) / page];
        // SAFETY: a page-aligned range of a live allocation; vec has one byte per page.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::mincore(start as *mut c_void, end - start, vec.as_mut_ptr()) };
        assert_eq!(rc, 0);
        vec.iter().filter(|&&b| b & 1 != 0).count()
    }

    #[test]
    fn released_pages_read_zero_and_fault_back() {
        let mut buf = vec![0u8; 256 * 1024];
        buf.fill(7);
        assert!(resident(&buf) >= 63);
        release(&mut buf);
        assert_eq!(resident(&buf), 0);
        let page = rustix::param::page_size();
        let head = (buf.as_ptr() as usize).next_multiple_of(page) - buf.as_ptr() as usize;
        assert!(buf[..head].iter().all(|&b| b == 7));
        assert!(buf[head..head + page].iter().all(|&b| b == 0));
        buf[head] = 1;
        assert_eq!(buf[head], 1);
        assert_eq!(resident(&buf), 1);
    }

    #[test]
    fn locked_pages_are_released_and_stay_locked_on_fault() {
        let mut buf = vec![0u8; 64 * 1024];
        let page = rustix::param::page_size();
        let head = (buf.as_ptr() as usize).next_multiple_of(page) - buf.as_ptr() as usize;
        let addr: *mut c_void = buf.as_mut_ptr().wrapping_add(head).cast();
        let len = 8 * page;
        // SAFETY: whole pages inside `buf`.
        #[allow(unsafe_code)]
        if unsafe { rustix::mm::mlock_with(addr, len, rustix::mm::MlockFlags::ONFAULT) }.is_err() {
            return;
        }
        buf.fill(3);
        release(&mut buf[head..head + len]);
        assert_eq!(resident(&buf[head..head + len]), 0);
        buf[head..head + len].fill(5);
        assert_eq!(resident(&buf[head..head + len]), 8);
        // Locked again: an unlocked range would still be accepted here.
        // SAFETY: as above.
        #[allow(unsafe_code)]
        let advised = unsafe { rustix::mm::madvise(addr, len, rustix::mm::Advice::LinuxDontNeed) };
        assert_eq!(advised, Err(rustix::io::Errno::INVAL));
        // SAFETY: as above.
        #[allow(unsafe_code)]
        unsafe {
            rustix::mm::munlock(addr, len).unwrap();
        }
    }
}
