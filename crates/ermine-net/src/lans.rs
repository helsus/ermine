//! What an advertised default route delivers, as tailscaled's `shrinkDefaultRoute`: the
//! internet, not this host's own networks. An exit's clients reach its LANs only through
//! routes it advertises for them.
use std::cell::RefCell;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ermine_core::poll::{Stop, sooner};
use ipnet::IpNet;

pub use crate::follow::Guard;
use crate::netlink;

const DEBOUNCE: Duration = Duration::from_millis(500);
const RETRY: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(30);
// Link changes interrupted the dumps: retry soon, as change notices don't cut this wait.
const INTERRUPTED_MAX: Duration = Duration::from_secs(2);
const BLIND: Duration = Duration::from_secs(30);
const FAILING_WARN: Duration = Duration::from_secs(10);

struct Failures {
    retry: ermine_core::backoff::Backoff,
    interrupted: ermine_core::backoff::Backoff,
    since: Option<Instant>,
    warned: bool,
    interrupting: bool,
}
impl Failures {
    fn new() -> Self {
        Self {
            retry: ermine_core::backoff::Backoff::new(RETRY, RETRY_MAX),
            interrupted: ermine_core::backoff::Backoff::new(DEBOUNCE, INTERRUPTED_MAX),
            since: None,
            warned: false,
            interrupting: false,
        }
    }
    fn failed(&mut self, interrupted: bool, now: Instant) -> (Duration, bool) {
        let since = *self.since.get_or_insert(now);
        let warn = !self.warned && (!interrupted || now >= since + FAILING_WARN);
        self.warned |= warn;
        self.interrupting = interrupted;
        let wait = if interrupted {
            self.interrupted.step()
        } else {
            self.retry.step()
        };
        (wait, warn)
    }
    fn read(&mut self) -> bool {
        self.retry.reset();
        self.interrupted.reset();
        self.since = None;
        self.interrupting = false;
        std::mem::take(&mut self.warned)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Own {
    subnets: Vec<IpNet>,
    hosts: Vec<IpAddr>,
}

static CURRENT: Mutex<Option<Arc<Own>>> = Mutex::new(None);
static GENERATION: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static CACHED: RefCell<(usize, Arc<Own>)> = RefCell::new((0, Arc::default()));
}

fn never(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 0
                || a == 10
                || a == 127
                || (a == 172 && b & 0xf0 == 16)
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || a >= 224
                || (a == 100 && b & 0xc0 == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // Unique local, with the tailnet's range and clouds' metadata services.
            s[0] & 0xfe00 == 0xfc00
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6.is_loopback()
                || v6.is_unspecified()
        }
    }
}

pub fn own_of(addresses: &[(u32, IpNet)]) -> Own {
    let mut own = Own::default();
    for (_, net) in addresses {
        let host = net.addr();
        if crate::firewall::tailnet_ip(&host) || net.prefix_len() == net.max_prefix_len() {
            continue;
        }
        own.subnets.push(net.trunc());
        own.hosts.push(host);
    }
    Own {
        subnets: ermine_core::small::sorted_dedup(own.subnets),
        hosts: ermine_core::small::sorted_dedup(own.hosts),
    }
}

pub fn publish(own: Own) {
    let mut current = ermine_core::small::lock(&CURRENT);
    if current.as_deref() == Some(&own) {
        return;
    }
    *current = Some(Arc::new(own));
    GENERATION.fetch_add(1, Ordering::Release);
}

fn refresh() -> io::Result<()> {
    publish(own_of(&netlink::addresses()?));
    Ok(())
}

#[inline]
pub fn default_forwards(ip: &IpAddr) -> bool {
    // Relaxed: `publish` moves it inside the `CURRENT` lock, so a reader that sees the new
    // value locks after that publish and reads its set (or a newer one).
    let generation = GENERATION.load(Ordering::Relaxed);
    CACHED.with(|cached| {
        let mut cached = cached.borrow_mut();
        if cached.0 != generation {
            let current = ermine_core::small::lock(&CURRENT);
            *cached = (generation, current.clone().unwrap_or_default());
        }
        let own = &cached.1;
        !never(ip)
            && (own.hosts.binary_search(ip).is_ok()
                || !own.subnets.iter().any(|net| net.contains(ip)))
    })
}

pub fn spawn() -> io::Result<Guard> {
    refresh()?;
    Guard::spawn("er-lans", Arc::new(Stop::new()?), run)
}

// Whether to read now, and when to wake: on a clock without a monitor, on changes with one.
fn timing(
    watching: bool,
    now: Instant,
    last: Instant,
    due: Option<Instant>,
    reopen_at: Instant,
) -> (bool, Option<Instant>) {
    if watching {
        return (due.is_some_and(|d| now >= d), due);
    }
    let blind = (last + BLIND).min(reopen_at);
    let read = now >= last + BLIND || due.is_some_and(|d| now >= d);
    (read, Some(due.map_or(blind, |d| d.min(blind))))
}

#[cold]
fn run(stop: &Stop) {
    let mut monitor = None;
    let mut buf = vec![0; 16 * 1024];
    let mut seen = netlink::LinkSet::new();
    let mut due: Option<Instant> = None;
    let mut last = Instant::now();
    let mut spin = ermine_core::poll::Spin::new("er-lans");
    let mut failures = Failures::new();
    let mut reopen = ermine_core::backoff::Backoff::new(RETRY, RETRY_MAX);
    let mut reopen_at = Instant::now();
    while !stop.requested() {
        if monitor.is_none() && Instant::now() >= reopen_at {
            match netlink::link_monitor() {
                Ok(m) => {
                    monitor = Some(m);
                    seen = netlink::LinkSet::new();
                    due = Some(Instant::now());
                }
                Err(e) => {
                    tracing::warn!("exit node: no address notifications: {e}");
                    reopen_at = Instant::now() + reopen.step();
                }
            }
        }
        let now = Instant::now();
        if timing(monitor.is_some(), now, last, due, reopen_at).0 {
            last = now;
            due = match refresh() {
                Ok(()) => {
                    if failures.read() {
                        tracing::info!("exit node: interface addresses read again");
                    }
                    None
                }
                Err(e) => {
                    let interrupted = e.kind() == io::ErrorKind::Interrupted;
                    let (wait, warn) = failures.failed(interrupted, now);
                    if warn {
                        tracing::warn!("exit node: interface addresses: {e}");
                    } else {
                        tracing::debug!("exit node: interface addresses: {e}");
                    }
                    Some(now + wait)
                }
            };
        }
        let wake_at = timing(monitor.is_some(), Instant::now(), last, due, reopen_at).1;
        let waiting = Instant::now();
        let ready = crate::follow::wait(&stop.wake, monitor.as_ref(), wake_at);
        if ready.woken {
            stop.wake.drain();
        }
        let changed = match &monitor {
            Some(m) if ready.events => netlink::drain_news(m, |_| false, &mut buf, &mut seen).1,
            _ => false,
        };
        spin.waited(waiting, ready.events || ready.woken);
        if ready.failed {
            monitor = None;
            reopen_at = Instant::now() + reopen.step();
        } else if ready.events {
            reopen.reset();
        }
        // An interrupted read keeps its backoff: the changes that interrupt dumps also notify.
        if changed && !failures.interrupting {
            let soon = (Instant::now() + Duration::from_millis(50)).max(last + DEBOUNCE);
            sooner(&mut due, soon);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{ip, net};

    #[test]
    fn interrupted_reads_warn_only_when_they_last() {
        let t = Instant::now();
        let mut f = Failures::new();
        assert_eq!(f.failed(true, t), (DEBOUNCE, false));
        assert_eq!(
            f.failed(true, t + Duration::from_secs(1)),
            (DEBOUNCE * 2, false)
        );
        assert!(f.failed(true, t + FAILING_WARN).1);
        assert!(!f.failed(true, t + FAILING_WARN * 2).1);
        assert!(f.read() && !f.read());
        assert_eq!(f.failed(false, t), (RETRY, true));
        assert!(f.read());
        assert_eq!(f.failed(true, t), (DEBOUNCE, false));
        assert!(f.interrupting);
        assert!(!f.read() && !f.interrupting);
        f.failed(false, t);
        assert!(!f.interrupting);
    }

    #[test]
    fn a_blind_watcher_keeps_waking() {
        let t = Instant::now();
        let (read, wake) = timing(false, t, t, None, t + Duration::from_secs(4));
        assert!(!read);
        assert_eq!(wake, Some(t + Duration::from_secs(4)));
        let (read, wake) = timing(false, t + BLIND, t, None, t + BLIND * 2);
        assert!(read && wake == Some(t + BLIND));
        assert_eq!(timing(true, t, t, None, t).1, None);
        assert!(timing(true, t, t, Some(t), t).0);
    }

    #[test]
    fn a_default_route_leaves_out_own_networks_and_private_ranges() {
        let addresses = [
            (1, net("127.0.0.1/8")),
            (2, net("198.51.100.7/24")),
            (2, net("2001:db8:1::7/64")),
            (3, net("172.17.0.1/16")),
            (4, net("203.0.113.9/32")),
            (9, net("100.64.0.5/10")),
        ];
        let own = own_of(&addresses);
        assert_eq!(
            own.subnets,
            [
                net("127.0.0.0/8"),
                net("172.17.0.0/16"),
                net("198.51.100.0/24"),
                net("2001:db8:1::/64")
            ]
        );
        publish(own);
        for wanted in ["8.8.8.8", "198.51.100.7", "203.0.113.9", "2001:db8:2::1"] {
            assert!(default_forwards(&ip(wanted)), "{wanted}");
        }
        for refused in [
            "198.51.100.8",
            "2001:db8:1::8",
            "172.17.0.2",
            "172.17.0.1",
            "127.0.0.2",
            "10.1.2.3",
            "100.64.0.5",
            "fe80::1",
            "ff02::1",
            "fd00:ec2::254",
            "fc00::1",
            "127.0.0.1",
            "::1",
            "::",
            "0.0.0.0",
            "0.1.2.3",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!default_forwards(&ip(refused)), "{refused}");
        }
        publish(own_of(&[(2, net("192.0.2.1/24"))]));
        assert!(default_forwards(&ip("198.51.100.8")));
        assert!(!default_forwards(&ip("192.0.2.2")));
    }
}
