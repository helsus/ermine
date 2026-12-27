//! Event sources of `er-ndm`: inotify on the hook directory and ndnproxy's conf, rtnetlink.
use crate::events::{self, Trig};
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::inotify::{self, ReadFlags, WatchFlags};
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(crate) const DROP_DIR: &str = "/tmp/ermine-ndm";
/// Each rewrite by ndm gives it a new inode.
pub(crate) const PROXY_CONF: &str = "/var/ndnproxymain.conf";
pub(crate) const EVENT_HOOK: &str = "050-ermine-event.sh";
const HOOK_DIRS: [&str; 2] = ["/opt/etc/ndm/wan.d", "/opt/etc/ndm/time.d"];
// The conf may be gone for a moment between ndm's delete and create.
const READD_TRIES: u8 = 10;
const READD_EVERY: Duration = Duration::from_millis(100);
const CONF_RECHECK: Duration = Duration::from_secs(300);

/// The package ships the same file. It uses `true`, not `:`, whose failed redirection would end the
/// script.
pub(crate) const EVENT_SCRIPT: &str = include_str!("../../../deploy/hooks/050-ermine-event.sh");

pub(crate) fn install_hooks() {
    for dir in HOOK_DIRS {
        if Path::new(dir).is_dir()
            && let Err(e) = crate::rewrites::install(&Path::new(dir).join(EVENT_HOOK), EVENT_SCRIPT)
        {
            tracing::warn!("ndm hook {dir}: {e}");
        }
    }
}

static SOURCES: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
const RUNNING: u8 = 8;

pub(crate) fn sources() -> String {
    let bits = SOURCES.load(std::sync::atomic::Ordering::Relaxed);
    if bits & RUNNING == 0 {
        return "not started".to_owned();
    }
    let state =
        |bit: u8, name: &str| format!("{name} {}", if bits & bit != 0 { "ok" } else { "absent" });
    [
        state(1, "ndm hooks"),
        state(2, "ndnproxy conf"),
        state(4, "links"),
    ]
    .join(", ")
}

pub(crate) struct KWatch {
    fd: Option<OwnedFd>,
    dir: Option<i32>,
    conf: Option<i32>,
    conf_path: PathBuf,
    conf_hash: Option<u64>,
    readd: Option<(Instant, u8)>,
    recheck: Instant,
    links: Option<ermine_net::netlink::Monitor>,
    // Repeats, such as an IPv6 lifetime refresh, are no link change.
    links_seen: ermine_net::netlink::LinkSet,
    buf: Vec<u8>,
}

impl KWatch {
    pub(crate) fn start() -> Self {
        install_hooks();
        let links = ermine_net::netlink::link_monitor()
            .inspect_err(|e| tracing::warn!("ndm events: no link notifications: {e}"))
            .ok();
        Self::at(Path::new(DROP_DIR), Path::new(PROXY_CONF), links)
    }

    pub(crate) fn at(dir: &Path, conf: &Path, links: Option<ermine_net::netlink::Monitor>) -> Self {
        let fd = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)
            .inspect_err(|e| tracing::warn!("ndm events: no inotify: {e}"))
            .ok();
        let dir = fd.as_ref().and_then(|fd| {
            crate::rewrites::private_dir(dir)
                .inspect_err(|e| tracing::warn!("ndm events: {e}"))
                .ok()?;
            inotify::add_watch(fd, dir, WatchFlags::CLOSE_WRITE)
                .inspect_err(|e| tracing::warn!("ndm events: {}: {e}", dir.display()))
                .ok()
        });
        let mut out = Self {
            fd,
            dir,
            conf: None,
            conf_path: conf.to_owned(),
            conf_hash: None,
            readd: None,
            recheck: Instant::now() + CONF_RECHECK,
            links_seen: if links.is_some() {
                ermine_net::netlink::LinkSet::new()
            } else {
                ermine_net::netlink::LinkSet::default()
            },
            links,
            buf: vec![0; 8192],
        };
        out.conf_hash = out.hash();
        if !out.add_conf() {
            out.readd = Some((Instant::now() + READD_EVERY, READD_TRIES));
        }
        out.publish();
        out
    }

    fn add_conf(&mut self) -> bool {
        let Some(fd) = &self.fd else { return false };
        let flags = WatchFlags::CLOSE_WRITE
            | WatchFlags::MOVE_SELF
            | WatchFlags::DELETE_SELF
            | WatchFlags::ATTRIB;
        self.conf = inotify::add_watch(fd, &self.conf_path, flags).ok();
        self.publish();
        self.conf.is_some()
    }

    fn publish(&self) {
        let bits = u8::from(self.dir.is_some())
            | u8::from(self.conf.is_some()) << 1
            | u8::from(self.links.is_some()) << 2;
        SOURCES.store(bits | RUNNING, std::sync::atomic::Ordering::Relaxed);
    }

    fn hash(&self) -> Option<u64> {
        std::fs::read(&self.conf_path)
            .ok()
            .map(|b| ermine_core::small::fnv1a(&b))
    }

    // NDNPROXY only if the content changed: ndm also rewrites the same text.
    fn conf_moved(&mut self) -> Trig {
        let now = self.hash();
        if now == self.conf_hash {
            return 0;
        }
        self.conf_hash = now;
        events::NDNPROXY
    }

    pub(crate) fn degraded(&self) -> bool {
        self.dir.is_none() || self.links.is_none() || self.fd.is_none()
    }

    pub(crate) fn fds(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        self.fd
            .as_ref()
            .map(AsFd::as_fd)
            .into_iter()
            .chain(self.links.as_ref().map(AsFd::as_fd))
    }

    pub(crate) fn next(&self) -> Option<Instant> {
        match (self.readd, self.conf) {
            (Some((at, _)), _) => Some(at),
            (None, None) if self.fd.is_some() => Some(self.recheck),
            _ => None,
        }
    }

    pub(crate) fn timer(&mut self, now: Instant) -> Trig {
        if self.conf.is_some() && self.readd.is_none() {
            return 0;
        }
        let mut out = 0;
        if let Some((at, left)) = self.readd
            && now >= at
        {
            if self.add_conf() {
                self.readd = None;
                out |= self.conf_moved();
            } else if left > 1 {
                self.readd = Some((now + READD_EVERY, left - 1));
            } else {
                self.readd = None;
                self.recheck = now + CONF_RECHECK;
            }
        }
        if now >= self.recheck {
            self.recheck = now + CONF_RECHECK;
            if self.conf.is_none() && self.readd.is_none() {
                self.readd = Some((now, READD_TRIES));
            }
            out |= self.conf_moved();
        }
        out
    }

    pub(crate) fn drain(&mut self, now: Instant) -> Trig {
        let mut out = 0;
        let mut lost_conf = false;
        if let Some(fd) = &self.fd {
            let mut buf = [MaybeUninit::uninit(); 2048];
            let mut reader = inotify::Reader::new(fd, &mut buf);
            while let Ok(event) = reader.next() {
                let flags = event.events();
                if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
                    out |= events::HOOKS;
                    lost_conf = true;
                } else if Some(event.wd()) == self.dir && flags.contains(ReadFlags::IGNORED) {
                    // The directory is gone: polling takes over.
                    self.dir = None;
                    out |= events::HOOKS;
                } else if Some(event.wd()) == self.dir {
                    out |= event
                        .file_name()
                        .map_or(events::HOOKS, |n| events::of_hook(n.to_bytes()));
                } else if Some(event.wd()) == self.conf {
                    if flags.intersects(
                        ReadFlags::ATTRIB
                            | ReadFlags::MOVE_SELF
                            | ReadFlags::DELETE_SELF
                            | ReadFlags::IGNORED,
                    ) {
                        lost_conf = true;
                    }
                    out |= events::NDNPROXY;
                }
            }
        }
        self.publish();
        if lost_conf && !self.add_conf() {
            self.readd = Some((now + READD_EVERY, READD_TRIES));
        }
        if out & events::NDNPROXY != 0 || lost_conf {
            out = (out & !events::NDNPROXY) | self.conf_moved();
        }
        if let Some(m) = &self.links {
            let (seen, mut news) = (&mut self.links_seen, false);
            let open =
                ermine_net::netlink::drain_changes(m, &mut self.buf, &mut |c| news |= seen.news(c));
            if news {
                out |= events::LINK;
            }
            // At a stop the helper goes first. Kept, the monitor would raise LINK without end.
            if !open {
                self.links = None;
                self.publish();
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn wait(w: &mut KWatch, want: Trig) -> Trig {
        use ermine_core::poll::{PollFd, PollFlags, Timespec, poll};
        let start = Instant::now();
        let mut got = 0;
        while got & want != want && start.elapsed() < Duration::from_secs(5) {
            {
                let fds: Vec<BorrowedFd<'_>> = w.fds().collect();
                let mut p: Vec<PollFd<'_>> =
                    fds.iter().map(|f| PollFd::new(f, PollFlags::IN)).collect();
                let spec = Timespec {
                    tv_sec: 0,
                    tv_nsec: 100_000_000,
                };
                let _ = poll(&mut p, Some(&spec));
            }
            got |= w.drain(Instant::now());
            got |= w.timer(Instant::now());
        }
        got
    }

    fn quiet(w: &mut KWatch) -> Trig {
        // inotify queues an event before the call that caused it returns.
        w.drain(Instant::now())
    }

    fn replace(conf: &Path, text: &str) {
        let tmp = conf.with_extension("tmp");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, conf).unwrap();
    }

    #[test]
    fn conf_rewrites_are_followed_across_inode_replacement() {
        let dir = ermine_core::testing::TempDir::new("watch-conf").unwrap();
        let conf = dir.join("ndnproxymain.conf");
        std::fs::write(&conf, "dns_server = 1.1.1.1 .\n").unwrap();
        let mut w = KWatch::at(&dir.join("drop"), &conf, None);
        for i in 0..3 {
            let before = std::fs::metadata(&conf).unwrap().ino();
            replace(&conf, &format!("dns_server = 10.0.0.{i} .\n"));
            assert_ne!(std::fs::metadata(&conf).unwrap().ino(), before);
            assert_eq!(
                wait(&mut w, events::NDNPROXY) & events::NDNPROXY,
                events::NDNPROXY
            );
            assert_eq!(quiet(&mut w), 0, "round {i}");
        }
        std::fs::write(&conf, "dns_server = 9.9.9.9 .\n").unwrap();
        assert_eq!(wait(&mut w, events::NDNPROXY), events::NDNPROXY);
        replace(&conf, "dns_server = 9.9.9.9 .\n");
        assert_eq!(quiet(&mut w), 0);
        std::fs::write(dir.join("ndnproxymain.stat"), "x").unwrap();
        assert_eq!(quiet(&mut w), 0);
        std::fs::remove_file(&conf).unwrap();
        let _ = quiet(&mut w);
        std::fs::write(&conf, "dns_server = 8.8.8.8 .\n").unwrap();
        assert_ne!(wait(&mut w, events::NDNPROXY) & events::NDNPROXY, 0);
        replace(&conf, "dns_server = 8.8.4.4 .\n");
        assert_ne!(wait(&mut w, events::NDNPROXY) & events::NDNPROXY, 0);
    }

    #[test]
    fn a_removed_hook_directory_is_not_called_ok() {
        let dir = ermine_core::testing::TempDir::new("watch-gone").unwrap();
        let drop = dir.join("drop");
        let mut w = KWatch::at(&drop, &dir.join("conf"), None);
        assert!(w.dir.is_some());
        std::fs::remove_dir_all(&drop).unwrap();
        assert_eq!(wait(&mut w, events::HOOKS) & events::HOOKS, events::HOOKS);
        assert!(w.dir.is_none());
    }

    #[test]
    fn a_link_monitor_whose_helper_is_gone_tells_once() {
        let dir = ermine_core::testing::TempDir::new("watch-links").unwrap();
        let (tx, rx) = ermine_core::helper::seqpacket_pair().unwrap();
        let mut w = KWatch::at(&dir.join("drop"), &dir.join("conf"), Some(rx.into()));
        assert!(!w.degraded());
        assert_eq!((w.drain(Instant::now()), w.fds().count()), (0, 2));
        drop(tx);
        assert_eq!(wait(&mut w, events::LINK), events::LINK);
        assert_eq!((w.drain(Instant::now()), w.fds().count()), (0, 1));
        assert!(w.degraded());
    }

    #[test]
    fn hook_files_name_their_class() {
        let dir = ermine_core::testing::TempDir::new("watch-drop").unwrap();
        let drop = dir.join("drop");
        let mut w = KWatch::at(&drop, &dir.join("absent.conf"), None);
        assert!(w.degraded(), "no link monitor here");
        for (name, want) in [
            ("wan", events::WAN),
            ("time", events::TIME),
            ("iptables.nat", events::NETFILTER),
            ("other", events::HOOKS),
        ] {
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(drop.join(name))
                .unwrap();
            assert_eq!(wait(&mut w, want), want, "{name}");
        }
    }

    #[test]
    fn queue_overflow_is_every_hook_class() {
        let dir = ermine_core::testing::TempDir::new("watch-overflow").unwrap();
        let drop = dir.join("drop");
        let mut w = KWatch::at(&drop, &dir.join("absent.conf"), None);
        let max: usize = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(16_384);
        if max > 20_000 {
            return;
        }
        // Alternating names: inotify merges identical events in a row.
        for i in 0..=max {
            let name = if i % 2 == 0 { "wan" } else { "time" };
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(drop.join(name))
                .unwrap();
        }
        assert_eq!(w.drain(Instant::now()) & events::HOOKS, events::HOOKS);
    }

    fn sh(hook: &Path, arg: &str) -> std::process::Output {
        loop {
            match std::process::Command::new("sh").arg(hook).arg(arg).output() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => return other.unwrap(),
            }
        }
    }

    #[test]
    fn the_event_hook_writes_its_class_and_never_fails() {
        let base = ermine_core::testing::TempDir::new("watch-hook").unwrap();
        let drop = base.join("drop");
        let script = EVENT_SCRIPT.replace(DROP_DIR, drop.to_str().unwrap());
        for class in ["wan", "time"] {
            let dir = base.join(format!("{class}.d"));
            std::fs::create_dir_all(&dir).unwrap();
            let hook = dir.join(EVENT_HOOK);
            std::fs::write(&hook, &script).unwrap();
            let out = sh(&hook, "start");
            assert!(out.status.success());
            assert!(out.stdout.is_empty() && out.stderr.is_empty());
        }
        std::fs::create_dir_all(&drop).unwrap();
        let mut w = KWatch::at(&drop, &base.join("absent.conf"), None);
        for (class, want) in [("wan", events::WAN), ("time", events::TIME)] {
            let out = sh(&base.join(format!("{class}.d")).join(EVENT_HOOK), "stop");
            assert!(out.status.success());
            assert_eq!(wait(&mut w, want), want, "{class}");
            assert_eq!(std::fs::metadata(drop.join(class)).unwrap().len(), 0);
        }
    }
}
