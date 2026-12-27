//! Volatile kernel-state files, scoped to an opened network namespace.
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(160);

#[derive(Debug)]
pub struct Namespace {
    _file: Option<File>,
    key: String,
}
impl Namespace {
    pub fn current() -> io::Result<Self> {
        Self::under(Path::new("/proc/self/ns"))
    }
    // A kernel without CONFIG_NET_NS, as on Keenetic, lists other namespaces but not net.
    // It has one network stack, so one fixed identity is exact.
    fn under(namespaces: &Path) -> io::Result<Self> {
        match File::open(namespaces.join("net")) {
            Ok(file) => {
                let meta = file.metadata()?;
                Ok(Self {
                    key: format!("{:x}-{:x}", meta.dev(), meta.ino()),
                    _file: Some(file),
                })
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && namespaces.is_dir() => {
                Ok(Self {
                    _file: None,
                    key: "single".to_owned(),
                })
            }
            Err(error) => Err(error),
        }
    }
    pub fn key(&self) -> &str {
        &self.key
    }
    /// Waits until no other process holds the interface.
    pub fn claim(
        &self,
        runtime: &Path,
        interface: &str,
        continuing: impl Fn() -> bool,
    ) -> io::Result<File> {
        if interface.is_empty() || interface.len() > 15 || interface.contains(['/', '\0', '\n']) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // A file, not an abstract socket: any local user can bind that name.
        let path = runtime.join(format!("{}-{interface}.claim", self.key));
        lock_while(&path, continuing)
    }
}

/// A file of this user: no symlink, FIFO or other user's file.
pub(crate) fn open_owned(path: &Path, create: bool) -> io::Result<File> {
    open_checked(path, create, |owner, me| owner == me)
}
/// Like `open_owned`, but root also reads the slot lock of a daemon with its own user.
/// `existing` and `directory` keep strangers' files out of the runtime directory.
pub(crate) fn open_lock(path: &Path) -> io::Result<File> {
    open_checked(path, false, may_read_lock)
}
fn may_read_lock(owner: u32, me: u32) -> bool {
    owner == me || me == 0
}
fn open_checked(path: &Path, create: bool, allowed: fn(u32, u32) -> bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || !allowed(meta.uid(), rustix::process::geteuid().as_raw()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}
pub fn memory_fs(path: &Path) -> io::Result<bool> {
    let fs = rustix::fs::statfs(path)?;
    let magic = fs.f_type.to_le_bytes();
    Ok(matches!(
        u32::from_le_bytes([magic[0], magic[1], magic[2], magic[3]]),
        0x0102_1994 | 0x8584_58f6
    ))
}
fn existing_parent(mut path: &Path) -> io::Result<&Path> {
    loop {
        if path.as_os_str().is_empty() {
            return Ok(Path::new("."));
        }
        match std::fs::metadata(path) {
            Ok(_) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => path = path.parent().ok_or(e)?,
            Err(e) => return Err(e),
        }
    }
}
/// A router whose storage is flash (Keenetic with Entware, OpenWrt): runtime files must be on tmpfs
/// or ramfs.
pub fn flash_router() -> bool {
    flash_router_under(Path::new("/"))
}
fn flash_router_under(root: &Path) -> bool {
    root.join("opt/etc/ndm").is_dir() || root.join("etc/openwrt_release").is_file()
}
pub fn validate(path: &Path, strict: bool, what: &str) -> io::Result<()> {
    static WARNED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    if memory_fs(existing_parent(path)?)? {
        return Ok(());
    }
    if strict {
        return Err(io::Error::other(format!("{what} requires tmpfs or ramfs")));
    }
    let mut warned = crate::small::lock(&WARNED);
    if !warned.iter().any(|w| w == what) {
        tracing::warn!("explicit {what} path is not on tmpfs or ramfs");
        warned.push(what.to_owned());
    }
    Ok(())
}
pub fn existing(runtime: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let path = location(runtime, || memory_fs(Path::new("/run")).unwrap_or(false));
    trusted(&path, rustix::process::geteuid().as_raw()).then_some(path)
}
// Any local user can create the directory first where its parent is open to all, as /tmp is.
fn trusted(path: &Path, me: u32) -> bool {
    let closed = |parent| std::fs::metadata(parent).is_ok_and(|m| m.mode() & 0o002 == 0);
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_dir() && (m.uid() == me || path.parent().is_some_and(closed)))
}
pub fn directory(runtime: Option<&std::ffi::OsStr>) -> io::Result<PathBuf> {
    let path = location(runtime, || memory_fs(Path::new("/run")).unwrap_or(false));
    validate(&path, true, "runtime directory")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&path)?;
    let metadata = std::fs::symlink_metadata(&path)?;
    // The group and others may enter it (0750, 0751) but not write; others may not list it.
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o026 != 0
    {
        return Err(io::Error::other(
            "runtime directory must be owned by this user and not writable by others (such as 0700, 0750 or 0751)",
        ));
    }
    Ok(path)
}
// Keenetic has no /run: there the socket is in the fallback runtime directory.
#[must_use]
pub fn default_socket() -> PathBuf {
    location(None, || memory_fs(Path::new("/run")).unwrap_or(false)).join("ermine.sock")
}
fn location(runtime: Option<&std::ffi::OsStr>, memory_run: impl FnOnce() -> bool) -> PathBuf {
    if let Some(runtime) = runtime {
        PathBuf::from(runtime)
    } else if memory_run() {
        PathBuf::from("/run/ermine")
    } else {
        PathBuf::from(format!(
            "/tmp/ermine-{}",
            rustix::process::geteuid().as_raw()
        ))
    }
}
/// `path` with the namespace as a suffix; the name need not be UTF-8.
pub fn namespaced(path: &Path, namespace: &Namespace) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut bytes = name.as_bytes().to_vec();
    bytes.extend_from_slice(format!(".{}", namespace.key).as_bytes());
    Ok(path.with_file_name(std::ffi::OsString::from_vec(bytes)))
}
pub fn lock_while(path: &Path, continuing: impl Fn() -> bool) -> io::Result<File> {
    let file = open_owned(path, true)?;
    let mut wait = std::time::Duration::from_millis(10);
    loop {
        if !continuing() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => break,
            Err(rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR) => {
                std::thread::sleep(wait);
                if wait < LOCK_WAIT {
                    wait *= 2;
                    if wait == LOCK_WAIT {
                        let path = path.display();
                        tracing::warn!("{path} is held by another process; waiting");
                    }
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claim_is_out_of_reach_of_other_users() -> io::Result<()> {
        use std::os::linux::net::SocketAddrExt as _;
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        let ns = Namespace::current()?;
        let dir = crate::testing::TempDir::new("claim")?;
        // Any user can take an abstract socket name, so a claim must not depend on one.
        let name = SocketAddr::from_abstract_name(format!("ermine-{}-claim0", ns.key()))?;
        // A parallel test run may hold the name already, which squats it as well.
        let _squatter = UnixDatagram::bind_addr(&name).ok();
        let left = std::cell::Cell::new(2);
        let continuing = || left.replace(left.get() - 1) > 0;
        let held = ns.claim(&dir, "claim0", continuing)?;
        left.set(2);
        let second = ns.claim(&dir, "claim0", continuing).unwrap_err();
        assert_eq!(second.kind(), io::ErrorKind::Interrupted);
        drop(held);
        left.set(2);
        ns.claim(&dir, "claim0", continuing)?;
        Ok(())
    }

    #[test]
    fn a_group_may_search_the_runtime_directory() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let base = Path::new("/dev/shm");
        if !memory_fs(base).unwrap_or(false) {
            return Ok(());
        }
        let dir = base.join(format!("ermine-rtdir-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let mut verdicts = Vec::new();
        for mode in [0o700, 0o750, 0o751, 0o770, 0o755] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))?;
            verdicts.push(directory(Some(dir.as_os_str())).is_ok());
        }
        std::fs::remove_dir(&dir)?;
        assert_eq!(verdicts, [true, true, true, false, false]);
        Ok(())
    }

    #[test]
    fn volatile_location_and_router_refusal() -> io::Result<()> {
        let runtime = std::ffi::OsStr::new("/dev/shm/custom-runtime");
        assert_eq!(
            location(Some(runtime), || panic!("runtime overrides /run")),
            PathBuf::from(runtime)
        );
        assert_eq!(location(None, || true), PathBuf::from("/run/ermine"));
        assert_eq!(
            location(None, || false),
            PathBuf::from(format!(
                "/tmp/ermine-{}",
                rustix::process::geteuid().as_raw()
            ))
        );
        assert!(memory_fs(Path::new("/dev/shm"))?);
        let dir = PathBuf::from(format!(
            "/dev/shm/ermine-runtime-test-{}",
            std::process::id()
        ));
        let selected = directory(Some(dir.as_os_str()))?;
        assert_eq!(selected, dir);
        assert_eq!(Namespace::current()?.key(), Namespace::current()?.key());
        // No CONFIG_NET_NS: one identity. No /proc at all stays an error.
        assert_eq!(Namespace::under(&dir)?.key(), "single");
        assert!(Namespace::under(&dir.join("absent")).is_err());
        if !memory_fs(Path::new("/"))? {
            let error = validate(Path::new("/ermine-absent-test/file"), true, "stats file")
                .err()
                .map(|e| e.to_string());
            assert_eq!(error.as_deref(), Some("stats file requires tmpfs or ramfs"));
            assert!(validate(Path::new("/ermine-absent-test/file"), false, "ledger").is_ok());
        }
        std::fs::remove_dir(dir)
    }

    #[test]
    fn looking_for_the_runtime_directory_creates_nothing() {
        let base = crate::testing::TempDir::new("existing").unwrap();
        let dir = base.join("run");
        assert_eq!(existing(Some(dir.as_os_str())), None);
        assert!(!dir.exists());
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(existing(Some(dir.as_os_str())), Some(dir.clone()));
    }

    #[test]
    fn a_directory_planted_in_tmp_is_not_trusted() -> io::Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = crate::testing::TempDir::new("planted")?;
        let dir = base.join("ermine-0");
        let link = base.join("link");
        std::fs::create_dir(&dir)?;
        symlink(&dir, &link)?;
        let owner = std::fs::metadata(&dir)?.uid();
        let other = owner.wrapping_add(1);
        assert!(trusted(&dir, owner) && trusted(&dir, other));
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o1777))?;
        assert!(trusted(&dir, owner));
        assert!(!trusted(&dir, other));
        assert!(!trusted(&link, owner));
        // Nor is it opened as a file of ours.
        assert!(open_owned(&dir, false).is_err() && open_owned(&link, false).is_err());
        Ok(())
    }

    #[test]
    fn root_reads_the_lock_of_another_user() -> io::Result<()> {
        assert!(may_read_lock(1000, 1000) && may_read_lock(1000, 0));
        assert!(!may_read_lock(1000, 1001) && !may_read_lock(0, 1000));
        // Only root can make the file of another user that the rest needs.
        if rustix::process::geteuid().is_root() {
            let dir = crate::testing::TempDir::new("foreign-lock")?;
            let path = dir.join("lock");
            std::fs::write(&path, "")?;
            if std::os::unix::fs::chown(&path, Some(1), None).is_ok() {
                assert!(open_lock(&path).is_ok());
                assert!(open_owned(&path, false).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn keenetic_and_openwrt_are_flash_routers() -> io::Result<()> {
        let root = crate::testing::TempDir::new("flash")?;
        std::fs::create_dir_all(root.join("etc"))?;
        assert!(!flash_router_under(&root));
        std::fs::create_dir_all(root.join("opt/etc/ndm"))?;
        assert!(flash_router_under(&root));
        std::fs::remove_dir_all(root.join("opt"))?;
        std::fs::write(root.join("etc/openwrt_release"), "")?;
        assert!(flash_router_under(&root));
        Ok(())
    }
}
