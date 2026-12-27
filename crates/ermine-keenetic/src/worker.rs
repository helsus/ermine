//! `er-ndm`: the one thread for ndm's background work, as ndm answers one command at a time. A job
//! runs when a trigger it wants settled, when poked, or at its own time.
use crate::events::{self, Trig};
use ermine_core::poll::sooner;
use std::io;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub(crate) trait Job: Send {
    fn wants(&self) -> Trig;
    fn turn(&mut self, why: Trig) -> Option<Instant>;
}

struct Slot {
    name: &'static str,
    job: Option<Box<dyn Job>>,
    wants: Trig,
    timer: Instant,
    event: Option<Instant>,
    first: Option<Instant>,
    why: Trig,
    urgent: bool,
    capped: bool,
    // Capped bursts in a row: each doubles the next cap.
    storm: u8,
}

impl Slot {
    fn due(&self) -> Instant {
        self.event.map_or(self.timer, |e| e.min(self.timer))
    }
}

#[derive(Default)]
struct Queue {
    slots: Vec<Slot>,
    started: bool,
}

impl Queue {
    // Waits for `settle` after a burst's last event, at most the storm cap after its first. A
    // prompt event is due at once.
    fn route(&mut self, bits: Trig, now: Instant) {
        for s in &mut self.slots {
            let mine = bits & s.wants;
            if mine == 0 {
                continue;
            }
            s.why |= mine;
            if mine & events::PROMPT != 0 {
                sooner(&mut s.event, now);
                s.urgent = true;
            }
            let rest = mine & !events::PROMPT;
            if s.urgent || rest == 0 {
                continue;
            }
            let settle = events::settle(rest);
            let cap = *s.first.get_or_insert(now) + events::storm_cap(s.storm);
            let at = s.event.map_or(now + settle, |e| e.max(now + settle));
            s.event = Some(at.min(cap));
            s.capped = at >= cap;
        }
    }

    fn poke(&mut self, name: &str, now: Instant) -> bool {
        let Some(s) = self.slots.iter_mut().find(|s| s.name == name) else {
            return false;
        };
        s.event = Some(now);
        s.why |= events::WAKE;
        s.urgent = true;
        true
    }

    fn next(&self) -> Option<Instant> {
        self.slots
            .iter()
            .filter(|s| s.job.is_some())
            .map(Slot::due)
            .min()
    }

    fn take(&mut self, now: Instant) -> Option<(&'static str, Box<dyn Job>, Trig)> {
        let s = self
            .slots
            .iter_mut()
            .filter(|s| s.job.is_some())
            .min_by_key(|s| s.due())
            .filter(|s| s.due() <= now)?;
        if s.event.is_some_and(|e| e <= now) && !s.urgent {
            s.storm = if s.capped {
                (s.storm + 1).min(events::STORM_MAX)
            } else {
                0
            };
        }
        s.event = None;
        s.first = None;
        s.urgent = false;
        s.capped = false;
        let why = std::mem::take(&mut s.why);
        Some((s.name, s.job.take()?, why))
    }

    fn put(&mut self, name: &str, job: Box<dyn Job>, next: Option<Instant>) -> bool {
        let Some(at) = self.slots.iter().position(|s| s.name == name) else {
            return false;
        };
        let Some(due) = next else {
            self.slots.remove(at);
            return false;
        };
        let s = &mut self.slots[at];
        s.timer = due;
        s.wants = job.wants();
        s.job = Some(job);
        true
    }

    fn push(&mut self, name: &'static str, job: Box<dyn Job>, now: Instant) {
        self.slots.push(Slot {
            name,
            wants: job.wants(),
            job: Some(job),
            timer: now,
            event: None,
            first: None,
            why: 0,
            urgent: false,
            capped: false,
            storm: 0,
        });
    }
}

static QUEUE: Mutex<Queue> = Mutex::new(Queue {
    slots: Vec::new(),
    started: false,
});
static GONE: Condvar = Condvar::new();

fn lock() -> MutexGuard<'static, Queue> {
    ermine_core::small::lock(&QUEUE)
}

fn wake() {
    if let Some(w) = events::waker() {
        w.wake();
    }
}

fn start(queue: &mut Queue) -> io::Result<()> {
    if queue.started {
        return Ok(());
    }
    events::waker().ok_or_else(|| io::Error::other("no eventfd"))?;
    std::thread::Builder::new()
        .name("er-ndm".into())
        .stack_size(128 * 1024)
        .spawn(run)?;
    queue.started = true;
    if crate::detect().is_some() {
        queue.push("kick", Box::new(Kick), Instant::now());
    }
    Ok(())
}

pub(crate) fn add(name: &'static str, job: Box<dyn Job>) -> io::Result<()> {
    let mut queue = lock();
    if queue.slots.iter().any(|s| s.name == name) {
        return Ok(());
    }
    start(&mut queue)?;
    queue.push(name, job, Instant::now());
    drop(queue);
    wake();
    Ok(())
}

pub(crate) fn ensure() -> io::Result<()> {
    start(&mut lock())
}

pub(crate) fn poke(name: &'static str) {
    if lock().poke(name, Instant::now()) {
        events::notify(events::WAKE);
    }
}

pub(crate) fn wait_gone(name: &'static str) {
    let queue = lock();
    drop(GONE.wait_while(queue, |q| q.slots.iter().any(|s| s.name == name)));
}

// Makes the underlay read ndm again, and ends dial backoffs once the clock is set.
struct Kick;
impl Job for Kick {
    fn wants(&self) -> Trig {
        events::WAN | events::TIME
    }
    fn turn(&mut self, why: Trig) -> Option<Instant> {
        if why & !events::TIME != 0 {
            ermine_net::underlay::kick();
        }
        if why & events::TIME != 0 {
            tracing::info!("ndm: the clock was set; retrying connections now");
            ermine_core::backoff::clock_set();
        }
        Some(Instant::now() + Duration::from_secs(3600))
    }
}

pub(crate) fn degraded() -> bool {
    DEGRADED.load(std::sync::atomic::Ordering::Acquire)
}
static DEGRADED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn run() {
    use ermine_core::poll::{PollFd, PollFlags, poll, timespec};
    let mut sources = crate::detect().map(|_| crate::watch::KWatch::start());
    let Some(waker) = events::waker() else { return };
    let mut spin = ermine_core::poll::Spin::new("er-ndm");
    loop {
        // The hook directory can go away at any time.
        DEGRADED.store(
            sources.as_ref().is_none_or(crate::watch::KWatch::degraded),
            std::sync::atomic::Ordering::Release,
        );
        let now = Instant::now();
        let mut until = lock().next();
        sooner(
            &mut until,
            sources.as_ref().and_then(crate::watch::KWatch::next),
        );
        let left = until.map(|u| u.saturating_duration_since(now));
        let mut input = false;
        if left != Some(Duration::ZERO) {
            let spec = left.map(timespec);
            let mut fds = vec![PollFd::new(waker.fd(), PollFlags::IN)];
            if let Some(s) = &sources {
                fds.extend(s.fds().map(|f| PollFd::from_borrowed_fd(f, PollFlags::IN)));
            }
            if poll(&mut fds, spec.as_ref()).is_err() {
                std::thread::sleep(Duration::from_millis(100));
            }
            input = fds[1..].iter().any(|f| !f.revents().is_empty());
        }
        spin.waited(now, input);
        waker.drain();
        let now = Instant::now();
        if let Some(s) = &mut sources {
            events::raise(s.drain(now) | s.timer(now));
        }
        let bits = events::take();
        let next = {
            let mut queue = lock();
            queue.route(bits, now);
            queue.take(now)
        };
        let Some((name, mut job, why)) = next else {
            continue;
        };
        crate::counters::job_turn(name);
        let next = job.turn(why);
        if !lock().put(name, job, next) {
            GONE.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct Count(Arc<AtomicU32>, u32, Trig);
    impl Job for Count {
        fn wants(&self) -> Trig {
            self.2
        }
        fn turn(&mut self, _: Trig) -> Option<Instant> {
            let n = self.0.fetch_add(1, Ordering::AcqRel) + 1;
            (n < self.1).then(|| Instant::now() + Duration::from_secs(3600))
        }
    }

    fn queue(wants: &[(&'static str, Trig)], t: Instant) -> Queue {
        let mut q = Queue::default();
        for (name, w) in wants {
            q.push(name, Box::new(Count(Arc::default(), u32::MAX, *w)), t);
        }
        while let Some((name, job, _)) = q.take(t) {
            q.put(name, job, Some(t + Duration::from_secs(300)));
        }
        q
    }

    fn turns(q: &mut Queue, now: Instant) -> Vec<(&'static str, Trig)> {
        let mut out = Vec::new();
        while let Some((name, job, why)) = q.take(now) {
            out.push((name, why));
            q.put(name, job, Some(now + Duration::from_secs(300)));
        }
        out
    }

    #[test]
    fn triggers_reach_only_the_jobs_that_want_them() {
        let t = Instant::now();
        let mut q = queue(
            &[
                ("dns", events::NDNPROXY | events::WAN),
                ("lan", events::LINK),
            ],
            t,
        );
        q.route(events::WAN | events::TIME, t);
        assert_eq!(turns(&mut q, t), [("dns", events::WAN)]);
        q.route(events::TIME, t);
        assert_eq!(turns(&mut q, t + Duration::from_secs(1)), []);
        q.route(events::LINK, t);
        assert_eq!(turns(&mut q, t), []);
        assert_eq!(
            turns(&mut q, t + Duration::from_millis(200)),
            [("lan", events::LINK)]
        );
    }

    #[test]
    fn a_burst_settles_and_a_storm_is_capped() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut q = queue(&[("lan", events::NETFILTER)], t);
        q.route(events::NETFILTER, t);
        q.route(events::NETFILTER, t + ms(100));
        assert_eq!(turns(&mut q, t + ms(300)), []);
        assert_eq!(turns(&mut q, t + ms(350)).len(), 1);
        // 140 hook runs 30 ms apart (4.2 s): at most 4 turns.
        let start = t + Duration::from_secs(10);
        let mut n = 0;
        for i in 0..140 {
            let now = start + ms(30 * i);
            q.route(events::NETFILTER, now);
            n += turns(&mut q, now).len();
        }
        n += turns(&mut q, start + Duration::from_secs(10)).len();
        assert!((2..=4).contains(&n), "{n} turns");
    }

    #[test]
    fn a_storm_backs_its_cap_off_and_a_quiet_burst_resets_it() {
        let t = Instant::now();
        let (ms, s) = (Duration::from_millis, Duration::from_secs);
        let mut q = queue(&[("lan", events::NETFILTER | events::WAN)], t);
        // An event every 100 ms for a minute: caps of 2, 4, 8, 16 and 32 s.
        let mut ran = Vec::new();
        for i in 0..600 {
            let now = t + ms(100 * i);
            q.route(events::NETFILTER, now);
            if !turns(&mut q, now).is_empty() {
                ran.push(i / 10);
            }
        }
        assert_eq!(ran, [2, 6, 14, 30]);
        q.route(events::WAN, t + s(60));
        assert_eq!(
            turns(&mut q, t + s(60)),
            [("lan", events::NETFILTER | events::WAN)]
        );
        q.route(events::NETFILTER, t + s(60));
        assert!(q.poke("lan", t + s(60)));
        q.route(events::NETFILTER, t + ms(60_100));
        assert_eq!(turns(&mut q, t + ms(60_100)).len(), 1);
        assert_eq!(q.slots[0].storm, events::STORM_MAX);
        q.route(events::NETFILTER, t + s(61));
        assert_eq!(turns(&mut q, t + ms(61_200)), []);
        assert_eq!(turns(&mut q, t + ms(61_250)).len(), 1);
        assert_eq!(q.slots[0].storm, 0);
        let start = t + s(70);
        let mut n = 0;
        for i in 0..21 {
            q.route(events::NETFILTER, start + ms(100 * i));
            n += turns(&mut q, start + ms(100 * i)).len();
        }
        assert_eq!(n, 1);
    }

    #[test]
    fn a_wan_event_taken_with_an_ndnproxy_one_is_due_at_once() {
        let t = Instant::now();
        for prompt in [events::WAN, events::STATUS, events::TIME] {
            let mut q = queue(&[("dns", events::NDNPROXY | prompt)], t);
            q.slots[0].storm = events::STORM_MAX;
            let mut ran = None;
            for i in 0..400 {
                let now = t + Duration::from_millis(100 * i);
                let bits = if i == 10 {
                    events::NDNPROXY | prompt
                } else {
                    events::NDNPROXY
                };
                q.route(bits, now);
                if let [(_, why)] = turns(&mut q, now)[..] {
                    ran = Some((i, why));
                    break;
                }
            }
            assert_eq!(ran, Some((10, events::NDNPROXY | prompt)));
        }
    }

    #[test]
    fn the_backstop_fires_without_events() {
        let t = Instant::now();
        let mut q = queue(&[("lan", events::LINK)], t);
        assert_eq!(q.next(), Some(t + Duration::from_secs(300)));
        assert_eq!(turns(&mut q, t + Duration::from_secs(299)), []);
        assert_eq!(turns(&mut q, t + Duration::from_secs(300)), [("lan", 0)]);
        assert!(q.poke("lan", t));
        assert_eq!(turns(&mut q, t), [("lan", events::WAKE)]);
        assert!(!q.poke("absent", t));
    }

    #[test]
    fn jobs_run_when_due_poked_or_triggered_and_leave_when_over() -> io::Result<()> {
        let turns = Arc::new(AtomicU32::new(0));
        add(
            "test-count",
            Box::new(Count(Arc::clone(&turns), 3, events::WAN)),
        )?;
        let wait = |n: u32| {
            let start = Instant::now();
            while turns.load(Ordering::Acquire) < n && start.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(5));
            }
            turns.load(Ordering::Acquire)
        };
        assert_eq!(wait(1), 1);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(turns.load(Ordering::Acquire), 1);
        events::notify(events::TIME);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(turns.load(Ordering::Acquire), 1);
        events::notify(events::WAN);
        assert_eq!(wait(2), 2);
        poke("test-count");
        wait_gone("test-count");
        assert_eq!(turns.load(Ordering::Acquire), 3);
        Ok(())
    }
}
