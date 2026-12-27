//! A thread that follows netlink changes until its guard goes.
use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ermine_core::poll::{PollFd, PollFlags, Stop, Wake, poll, until};

use crate::netlink::Monitor;

#[derive(Debug)]
pub struct Guard {
    stop: Arc<Stop>,
    worker: Option<JoinHandle<()>>,
}

impl Guard {
    pub(crate) fn spawn(
        name: &str,
        stop: Arc<Stop>,
        run: impl FnOnce(&Stop) + Send + 'static,
    ) -> io::Result<Self> {
        let thread_stop = Arc::clone(&stop);
        let worker = std::thread::Builder::new()
            .name(name.into())
            .stack_size(128 * 1024)
            .spawn(move || run(&thread_stop))?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.stop.request();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(crate) struct Ready {
    pub woken: bool,
    pub events: bool,
    /// The monitor is dead: open another.
    pub failed: bool,
}

pub(crate) fn wait(wake: &Wake, monitor: Option<&Monitor>, at: Option<Instant>) -> Ready {
    let mut fds = vec![PollFd::new(wake.fd(), PollFlags::IN)];
    fds.extend(monitor.map(|m| PollFd::new(m, PollFlags::IN)));
    if poll(&mut fds, at.map(until).as_ref()).is_err() {
        std::thread::sleep(Duration::from_millis(100));
    }
    let events = fds.get(1).map_or(PollFlags::empty(), PollFd::revents);
    Ready {
        woken: !fds[0].revents().is_empty(),
        events: !events.is_empty(),
        failed: events.intersects(PollFlags::ERR | PollFlags::HUP),
    }
}
