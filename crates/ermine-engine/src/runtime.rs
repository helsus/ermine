//! Coalescing control mailbox and pollable shutdown notification.
use rustix::pipe::{PipeFlags, pipe_with};
use signal_hook::{flag, low_level::pipe};
use std::io;
use std::os::fd::OwnedFd;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use ermine_control::Snapshot;
use ermine_core::small::lock;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

enum ControlState {
    Active { latest: Option<Arc<Snapshot>> },
    Finished(Result<(), BoxError>),
    Closed,
}

struct Shared {
    state: Mutex<ControlState>,
    pending: AtomicBool,
}

type Applied = Box<dyn FnMut(&Arc<Snapshot>) + Send>;

pub struct Mailbox {
    applied: Option<Applied>,
    paths: Option<Applied>,
    // The map in use: it says who may use this exit node's DNS.
    current: Arc<Mutex<Option<Arc<Snapshot>>>>,
    shared: Arc<Shared>,
    pub wake: OwnedFd,
    pub signal: OwnedFd,
    signal_ids: Vec<signal_hook::SigId>,
    shutdown: Arc<AtomicBool>,
}

pub struct Publisher {
    shared: Arc<Shared>,
    wake: OwnedFd,
}

impl Mailbox {
    pub fn new() -> io::Result<(Self, Publisher)> {
        let flags = PipeFlags::CLOEXEC | PipeFlags::NONBLOCK;
        let (wake, sender) = pipe_with(flags).map_err(io::Error::from)?;
        if ermine_core::helper::remote() {
            ermine_core::helper::failure_wake(sender.try_clone()?);
        }
        let (signal, signal_sender) = pipe_with(flags).map_err(io::Error::from)?;
        let shared = Arc::new(Shared {
            state: Mutex::new(ControlState::Active { latest: None }),
            pending: AtomicBool::new(false),
        });
        let current: Arc<Mutex<Option<Arc<Snapshot>>>> = Arc::default();
        let map = Arc::clone(&current);
        ermine_dns::set_peer_auth(move |src| {
            let map = lock(&map).clone();
            map.is_some_and(|map| map.may_proxy_dns(&ermine_control::directory(), src))
        });
        let mut mailbox = Self {
            applied: None,
            paths: None,
            current,
            shared: Arc::clone(&shared),
            shutdown: Arc::default(),
            wake,
            signal,
            signal_ids: Vec::new(),
        };
        // On an error, `Drop` unregisters what is in place.
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let ids = &mut mailbox.signal_ids;
            ids.push(pipe::register(signal, signal_sender.try_clone()?)?);
            ids.push(flag::register(signal, Arc::clone(&mailbox.shutdown))?);
        }
        Ok((
            mailbox,
            Publisher {
                shared,
                wake: sender,
            },
        ))
    }

    pub fn on_applied(&mut self, apply: impl FnMut(&Arc<Snapshot>) + Send + 'static) {
        self.applied = Some(Box::new(apply));
    }
    /// Consumers of a map that moved only peers' endpoints or DERP homes; without them
    /// such a map goes to `on_applied`.
    pub fn on_paths(&mut self, apply: impl FnMut(&Arc<Snapshot>) + Send + 'static) {
        self.paths = Some(Box::new(apply));
    }
    pub(super) fn publish_paths(&mut self, map: &Arc<Snapshot>) {
        *lock(&self.current) = Some(Arc::clone(map));
        match &mut self.paths {
            Some(apply) => apply(map),
            None => self.publish_applied(map),
        }
    }
    pub(super) fn publish_applied(&mut self, map: &Arc<Snapshot>) {
        *lock(&self.current) = Some(Arc::clone(map));
        if let Some(apply) = &mut self.applied {
            apply(map);
        }
    }

    pub fn take(&mut self) -> io::Result<Option<Arc<Snapshot>>> {
        // Drain first: a notify racing a previous take can leave a byte with pending clear.
        let mut bytes = [0; 256];
        loop {
            match rustix::io::read(&self.wake, &mut bytes[..]).map_err(io::Error::from) {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) => return Err(error),
            }
        }
        if !self.shared.pending.swap(false, Ordering::AcqRel) {
            return Ok(None);
        }
        let mut state = lock(&self.shared.state);
        if let ControlState::Active { latest } = &mut *state {
            return Ok(latest.take());
        }
        Err(match std::mem::replace(&mut *state, ControlState::Closed) {
            ControlState::Finished(Err(error)) => io::Error::other(error),
            _ => io::Error::other("control stream ended"),
        })
    }

    pub fn signaled(&self) -> bool {
        // Only hints: `take` and `shutdown_requested` read the state again.
        self.shared.pending.load(Ordering::Relaxed) || self.shutdown.load(Ordering::Relaxed)
    }

    pub fn shutdown_requested(&mut self) -> io::Result<bool> {
        if !self.shutdown.load(Ordering::Acquire) {
            return Ok(false);
        }
        match rustix::io::read(&self.signal, &mut [0; 64]) {
            Err(error) if !matches!(error, rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                Err(error.into())
            }
            _ => Ok(true),
        }
    }
}

impl Drop for Mailbox {
    fn drop(&mut self) {
        for id in self.signal_ids.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

impl Publisher {
    fn notify(&mut self) -> io::Result<()> {
        self.shared.pending.store(true, Ordering::Release);
        loop {
            match rustix::io::write(&self.wake, &[1]).map_err(io::Error::from) {
                Ok(1) => return Ok(()),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "control wake pipe closed",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) => return Err(error),
            }
        }
    }
    pub fn publish(&mut self, snapshot: Arc<Snapshot>) -> io::Result<()> {
        let old = {
            let mut state = lock(&self.shared.state);
            match &mut *state {
                ControlState::Active { latest } => latest.replace(snapshot),
                _ => return Err(io::Error::other("control stream already ended")),
            }
        };
        let needs_wake = old.is_none();
        drop(old);
        if needs_wake {
            self.notify()?;
        }
        Ok(())
    }
    pub fn finish(&mut self, result: Result<(), BoxError>) -> io::Result<()> {
        let old = {
            let mut state = lock(&self.shared.state);
            let ControlState::Active { latest } = &mut *state else {
                return Err(io::Error::other("control stream already ended"));
            };
            let old = latest.take();
            *state = ControlState::Finished(result);
            old
        };
        drop(old);
        self.notify()
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        let stopped = Err("control worker stopped unexpectedly".into());
        if self.finish(stopped).is_err() {
            // Already finished: every later `take` must fail too.
            let _ = self.notify();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_drains_wake_without_pending() -> Result<(), Box<dyn std::error::Error>> {
        let (mut mailbox, publisher) = Mailbox::new()?;
        rustix::io::write(&publisher.wake, &[1])?;
        assert!(!mailbox.signaled());
        assert!(mailbox.take()?.is_none());
        let mut fds = [rustix::event::PollFd::new(
            &mailbox.wake,
            rustix::event::PollFlags::IN,
        )];
        let timeout = rustix::event::Timespec::default();
        assert_eq!(ermine_core::poll::poll(&mut fds, Some(&timeout))?, 0);
        Ok(())
    }
}
