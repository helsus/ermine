//! ndm runs `netfilter.d` hooks after each netfilter rewrite. Ours only touches a file named after
//! the table, which wakes the firewall loop.

use ermine_net::firewall::{Dirty, Family};
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::inotify;
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

const HOOK: &str = "/opt/etc/ndm/netfilter.d/050-ermine-rewrite.sh";
const DIR: &str = "/tmp/ermine-ndm";

// Anything but a known `type` and `table` is every table. The package ships the same file, so a
// start writes nothing.
// `true`, not `:`: a failed redirection of a special builtin ends the shell.
const SCRIPT: &str = include_str!("../../../deploy/hooks/050-ermine-rewrite.sh");

fn script(dir: &str) -> String {
    SCRIPT.replace(DIR, dir)
}

fn dirty(name: Option<&[u8]>) -> Dirty {
    let table = |family| match name {
        Some(b"iptables.filter" | b"ip6tables.filter") => Dirty::table(family, "filter"),
        Some(b"iptables.nat" | b"ip6tables.nat") => Dirty::table(family, "nat"),
        _ => Dirty::ALL,
    };
    match name {
        Some(n) if n.starts_with(b"iptables.") => table(Family::V4),
        Some(n) if n.starts_with(b"ip6tables.") => table(Family::V6),
        _ => Dirty::ALL,
    }
}

// ndm runs what sits in its hook directory: a dot name, without the script's suffix, is
// skipped while it is written.
fn staging(hook: &Path) -> std::path::PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(hook.file_stem().unwrap_or_default());
    name.push(".new");
    hook.with_file_name(name)
}

pub(crate) fn install(hook: &Path, script: &str) -> io::Result<()> {
    if fs::read_to_string(hook).is_ok_and(|now| now == script) {
        return Ok(());
    }
    let new = staging(hook);
    fs::write(&new, script)?;
    fs::set_permissions(&new, fs::Permissions::from_mode(0o755))?;
    fs::rename(&new, hook)
}

// Root's hook writes there, so refuse a directory of another user.
pub(crate) fn private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(io::Error::other(format!(
            "{} belongs to another user",
            dir.display()
        )));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
}

pub(crate) struct Rewrites(OwnedFd);

impl AsFd for Rewrites {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Rewrites {
    pub(crate) fn new() -> Option<Self> {
        Self::at(Path::new(HOOK), DIR)
            .inspect_err(|e| tracing::warn!("firewall: no ndm rewrite hook: {e}"))
            .ok()
    }

    fn at(hook: &Path, dir: &str) -> io::Result<Self> {
        private_dir(Path::new(dir))?;
        let fd = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)?;
        inotify::add_watch(&fd, dir, inotify::WatchFlags::CLOSE_WRITE)?;
        install(hook, &script(dir))?;
        Ok(Self(fd))
    }

    pub(crate) fn drain(&self) -> Dirty {
        let mut buf = [MaybeUninit::uninit(); 1024];
        let mut reader = inotify::Reader::new(&self.0, &mut buf);
        let mut out = Dirty::default();
        while let Ok(event) = reader.next() {
            out |= dirty(event.file_name().map(std::ffi::CStr::to_bytes));
        }
        out
    }
}

impl ermine_net::manager::Rewrites for Rewrites {
    fn drain(&self) -> Dirty {
        self.drain()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::process::Command;

    fn ready(r: &Rewrites) -> bool {
        let mut fds = [PollFd::new(r, PollFlags::IN)];
        let wait = Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        poll(&mut fds, Some(&wait)).is_ok_and(|n| n > 0)
    }

    // Another test's fork can hold the new script open for write until its exec.
    fn run(hook: &Path) -> std::process::Output {
        loop {
            match Command::new(hook).output() {
                Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                other => return other.unwrap(),
            }
        }
    }

    #[test]
    fn a_planted_link_is_not_taken_for_the_directory() -> io::Result<()> {
        let base = ermine_core::testing::TempDir::new("planted")?;
        let dir = base.join("dir");
        std::os::unix::fs::symlink(&base, &dir)?;
        assert!(private_dir(&dir).is_err());
        let hook = base.join("hook.sh");
        install(&hook, &script(dir.to_str().unwrap()))?;
        assert!(run(&hook).status.success());
        assert!(!base.join("rewrite").exists());
        fs::remove_file(&dir)?;
        private_dir(&dir)?;
        Ok(())
    }

    #[test]
    fn the_hook_wakes_the_watcher_and_drains() {
        let base = ermine_core::testing::TempDir::new("rewrites").unwrap();
        let dir = base.join("wake");
        let hook = base.join("hook.sh");
        let r = Rewrites::at(&hook, dir.to_str().unwrap()).unwrap();
        assert_ne!(fs::metadata(&hook).unwrap().permissions().mode() & 0o111, 0);
        for _ in 0..2 {
            assert!(run(&hook).status.success());
            assert!(ready(&r));
            assert_eq!(r.drain(), Dirty::ALL);
            let mut fds = [PollFd::new(&r, PollFlags::IN)];
            assert_eq!(poll(&mut fds, Some(&Timespec::default())).unwrap(), 0);
        }
        let with = |kind: &str, table: &str| {
            Command::new(&hook)
                .env("type", kind)
                .env("table", table)
                .status()
                .unwrap()
                .success()
        };
        assert!(with("iptables", "filter") && with("ip6tables", "nat"));
        assert!(ready(&r));
        let both = Dirty::table(Family::V4, "filter") | Dirty::table(Family::V6, "nat");
        assert_eq!(r.drain(), both);
        assert!(with("iptables", "mangle") && with("ip6tables", "raw"));
        let mut fds = [PollFd::new(&r, PollFlags::IN)];
        assert_eq!(poll(&mut fds, Some(&Timespec::default())).unwrap(), 0);
    }

    #[test]
    fn the_hook_is_staged_under_a_hidden_name() {
        let staged = staging(Path::new(HOOK));
        assert_eq!(
            staged,
            Path::new("/opt/etc/ndm/netfilter.d/.050-ermine-rewrite.new")
        );
        let base = ermine_core::testing::TempDir::new("rewrites3").unwrap();
        install(&base.join("050-hook.sh"), &script("/nonexistent")).unwrap();
        let names: Vec<_> = fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["050-hook.sh"]);
    }

    #[test]
    fn a_name_it_does_not_know_is_every_table() {
        assert_eq!(dirty(None), Dirty::ALL);
        assert_eq!(dirty(Some(b"rewrite")), Dirty::ALL);
        assert_eq!(dirty(Some(b"iptables.other")), Dirty::ALL);
        assert_eq!(
            dirty(Some(b"ip6tables.filter")),
            Dirty::table(Family::V6, "filter")
        );
    }

    #[test]
    fn the_hook_stays_harmless_when_the_directory_is_gone() {
        use std::os::unix::fs::MetadataExt;
        let base = ermine_core::testing::TempDir::new("rewrites2").unwrap();
        let hook = base.join("hook.sh");
        let script = script(base.join("missing").to_str().unwrap());
        install(&hook, &script).unwrap();
        let out = run(&hook);
        assert!(out.status.success());
        assert_eq!(out.stdout, b"");
        let before = fs::metadata(&hook).unwrap();
        install(&hook, &script).unwrap();
        let after = fs::metadata(&hook).unwrap();
        assert_eq!(
            (before.ino(), before.mtime_nsec()),
            (after.ino(), after.mtime_nsec())
        );
    }
}
