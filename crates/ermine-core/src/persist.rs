//! Writes durable files, on a router to flash: an unchanged file costs no write.
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

static RUNTIME: OnceLock<PathBuf> = OnceLock::new();
static WRITES: Mutex<Vec<Written>> = Mutex::new(Vec::new());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub file: String,
    pub count: u64,
    pub last: SystemTime,
}

pub fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn same(path: &Path, bytes: &[u8]) -> bool {
    crate::state::read_private(path, bytes.len()).is_ok_and(|now| *now == *bytes)
}

fn count(path: &Path) {
    let file = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let mut writes = crate::small::lock(&WRITES);
    let now = SystemTime::now();
    if let Some(w) = writes.iter_mut().find(|w| w.file == file) {
        w.count += 1;
        w.last = now;
    } else {
        writes.push(Written {
            file,
            count: 1,
            last: now,
        });
    }
}

fn replace(path: &Path, bytes: &[u8], sync: bool) -> io::Result<()> {
    let dir = parent(path);
    let mut temp = crate::state::create_temp(dir, bytes, sync)?;
    fs::rename(&temp.0, path)?;
    temp.1 = false;
    if sync {
        crate::state::sync_directory_chain(dir)?;
    }
    Ok(())
}

/// A `--state mem:` record sits in the runtime directory: no fsync and no flash write to count.
fn in_runtime(path: &Path) -> bool {
    RUNTIME
        .get()
        .is_some_and(|dir| path.parent() == Some(dir.as_path()))
        && path
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"mem:"))
}

pub fn write(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    if in_runtime(path) {
        return write_runtime(path, bytes);
    }
    if same(path, bytes) {
        return Ok(false);
    }
    replace(path, bytes, true)?;
    count(path);
    Ok(true)
}

pub fn remove(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    if in_runtime(path) {
        return Ok(true);
    }
    crate::state::sync_directory_chain(parent(path))?;
    count(path);
    Ok(true)
}

pub fn write_runtime(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    if same(path, bytes) {
        return Ok(false);
    }
    replace(path, bytes, false)?;
    Ok(true)
}

/// A cleanup ledger. On a full tmpfs the copy in memory still cleans up, unless the helper is
/// killed; refusing the change would end a working tunnel.
pub fn write_ledger(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static FULL: AtomicBool = AtomicBool::new(false);
    match write_runtime(path, bytes) {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
            ) =>
        {
            if !FULL.swap(true, Ordering::Relaxed) {
                tracing::warn!("cannot save {}: {e}; going on without it", path.display());
            }
            Ok(())
        }
        other => {
            FULL.fetch_and(other.is_err(), Ordering::Relaxed);
            other.map(drop)
        }
    }
}

pub fn set_runtime(dir: &Path) {
    let _ = RUNTIME.set(dir.to_owned());
}

pub fn runtime_file(state: &Path, suffix: &str) -> Option<PathBuf> {
    let dir = RUNTIME.get()?;
    let (_, hash) = crate::instance::state_key(state).ok()?;
    Some(dir.join(format!("state-{hash:016x}.{suffix}")))
}

pub fn writes() -> Vec<Written> {
    crate::small::lock(&WRITES).clone()
}

pub fn read_runtime(path: &Path, limit: usize) -> Option<Vec<u8>> {
    crate::state::read_private(path, limit)
        .ok()
        .map(|bytes| bytes.to_vec())
}

/// A runtime file this user wrote: no symlink, FIFO or other user's file.
pub fn read_owned(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = crate::runtime_dir::open_owned(path, false)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn explicit_ledger_basename_uses_its_current_directory() {
        assert_eq!(parent(Path::new("lo.ledger")), Path::new("."));
        assert_eq!(
            parent(Path::new("/dev/shm/lo.ledger")),
            Path::new("/dev/shm")
        );
    }

    fn stamp(path: &Path) -> (u64, i64, i64) {
        let m = fs::metadata(path).unwrap();
        (m.ino(), m.mtime(), m.mtime_nsec())
    }

    #[test]
    fn equal_content_writes_nothing() {
        let dir = crate::testing::TempDir::new("persist-equal").unwrap();
        let path = dir.join("state.json.x");
        assert!(write(&path, b"one\n").unwrap());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let before = stamp(&path);
        let counted = writes()
            .iter()
            .find(|w| w.file == "state.json.x")
            .unwrap()
            .count;
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(!write(&path, b"one\n").unwrap());
        assert_eq!(stamp(&path), before);
        // No temporary was made or left.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let after = writes()
            .iter()
            .find(|w| w.file == "state.json.x")
            .unwrap()
            .count;
        assert_eq!(after, counted);
        assert!(write(&path, b"two\n").unwrap());
        assert_ne!(stamp(&path).0, before.0);
        assert_eq!(fs::read(&path).unwrap(), b"two\n");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(write(&path, b"two\n").unwrap());
        assert!(remove(&path).unwrap());
        assert!(!remove(&path).unwrap());
    }

    #[test]
    fn runtime_files_compare_too() {
        let dir = crate::testing::TempDir::new("persist-runtime").unwrap();
        let path = dir.join("state-0.init");
        assert!(write_runtime(&path, b"a\n").unwrap());
        assert!(!write_runtime(&path, b"a\n").unwrap());
        assert_eq!(read_runtime(&path, 16).as_deref(), Some(&b"a\n"[..]));
        assert_eq!(read_runtime(&dir.join("missing"), 16), None);
        assert!(!writes().iter().any(|w| w.file == "state-0.init"));
    }

    #[test]
    fn records_under_the_runtime_directory_are_not_flash_writes() {
        let runtime = crate::testing::TempDir::new("persist-ram").unwrap();
        let other = crate::testing::TempDir::new("persist-flash").unwrap();
        set_runtime(&runtime);
        let ram = runtime.join("mem:a.dns");
        assert!(write(&ram, b"a\n").unwrap());
        assert!(remove(&ram).unwrap());
        assert!(!writes().iter().any(|w| w.file == "mem:a.dns"));
        // An ordinary node's state keeps fsync and its count wherever it lies.
        for (dir, name) in [(&other, "state.json.dns"), (&runtime, "kept.json")] {
            let flash = dir.join(name);
            assert!(write(&flash, b"a\n").unwrap());
            assert!(remove(&flash).unwrap());
            let counted = writes();
            let flash = counted.iter().find(|w| w.file == name);
            assert_eq!(flash.map(|w| w.count), Some(2), "{name}");
        }
    }
}
