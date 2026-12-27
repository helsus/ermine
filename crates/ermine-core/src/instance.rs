//! Instance slot: the numbers and names one ermine uses on a host shared with others.
//! Slot 0 uses tailscaled's numbers and, except for the TUN, the names without a number.
use crate::runtime_dir::{open_lock, open_owned};
use crate::state::sibling;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

pub const SLOTS: u8 = 16;
pub const BYPASS: u32 = 0x80000;
pub const BYPASS_MASK: u32 = 0x00ff_0000;
const SLOT_MASK: u32 = 0xff00;
pub const PREF_FROM: u32 = 5265;

static SLOT: AtomicU8 = AtomicU8::new(0);
static RUNTIME: Mutex<Option<PathBuf>> = Mutex::new(None);

const NFT: [&str; SLOTS as usize] = [
    "ermine", "ermine1", "ermine2", "ermine3", "ermine4", "ermine5", "ermine6", "ermine7",
    "ermine8", "ermine9", "ermine10", "ermine11", "ermine12", "ermine13", "ermine14", "ermine15",
];
const CHAINS: [&str; SLOTS as usize] = [
    "ERMINE", "ERMINE1", "ERMINE2", "ERMINE3", "ERMINE4", "ERMINE5", "ERMINE6", "ERMINE7",
    "ERMINE8", "ERMINE9", "ERMINE10", "ERMINE11", "ERMINE12", "ERMINE13", "ERMINE14", "ERMINE15",
];

pub fn set(slot: u8) {
    SLOT.store(slot.min(SLOTS - 1), Relaxed);
}
pub fn slot() -> u8 {
    SLOT.load(Relaxed)
}
pub fn set_runtime(dir: &Path) {
    *crate::small::lock(&RUNTIME) = Some(dir.to_owned());
}
fn runtime() -> Option<PathBuf> {
    crate::small::lock(&RUNTIME).clone()
}

pub const fn table_of(slot: u8) -> u32 {
    if slot == 0 { 52 } else { 5200 + slot as u32 }
}
pub fn table() -> u32 {
    table_of(slot())
}
pub const fn underlay_table_of(slot: u8) -> u32 {
    5280 + slot as u32
}
pub fn underlay_table() -> u32 {
    underlay_table_of(slot())
}
pub fn owns_table(table: u32) -> bool {
    (0..SLOTS).any(|n| table_of(n) == table || underlay_table_of(n) == table)
}
pub const fn pref_of(slot: u8, base: u32) -> u32 {
    base + 100 * slot as u32
}
pub fn pref(base: u32) -> u32 {
    pref_of(slot(), base)
}
/// Underlay rules (slot 0: 5200 to 5206) go ahead of every slot's bypass rules.
pub const fn underlay_pref_of(slot: u8, base: u32) -> u32 {
    if slot == 0 {
        base
    } else {
        base - 200 + 10 * slot as u32
    }
}
pub fn underlay_pref(base: u32) -> u32 {
    underlay_pref_of(slot(), base)
}
pub const fn mark_of(slot: u8) -> u32 {
    BYPASS | (slot as u32) << 8
}
pub fn mark() -> u32 {
    mark_of(slot())
}
pub const fn mark_mask_of(slot: u8) -> u32 {
    if slot == 0 {
        BYPASS_MASK
    } else {
        BYPASS_MASK | SLOT_MASK
    }
}
pub fn mark_mask() -> u32 {
    mark_mask_of(slot())
}
pub fn nft_table() -> &'static str {
    NFT[usize::from(slot())]
}
pub fn chain_prefix() -> &'static str {
    CHAINS[usize::from(slot())]
}
pub fn interface_of(slot: u8) -> String {
    format!("ermine{slot}")
}
pub const fn port_of(slot: u8) -> u16 {
    41641 + slot as u16
}
/// `MagicDNS` fallback port while port 53 is taken; on Keenetic it tells whose ndm lines are whose.
pub const fn dns_fallback_port_of(slot: u8) -> u16 {
    1053 + slot as u16
}
pub fn dns_fallback_port() -> u16 {
    dns_fallback_port_of(slot())
}
pub fn holds_service() -> bool {
    slot() == 0
}
pub fn socket_of(slot: u8, default: &Path) -> PathBuf {
    match (slot, default.parent(), default.file_name()) {
        (0, ..) | (_, None, _) | (_, _, None) => default.to_owned(),
        (n, Some(dir), Some(name)) => dir.join(n.to_string()).join(name),
    }
}

#[derive(Debug)]
pub struct Lease {
    slot: u8,
    file: File,
    state: Option<StateLease>,
}
impl Lease {
    pub fn slot(&self) -> u8 {
        self.slot
    }
    /// Both locks stay held through helper cleanup.
    pub fn claims(&self) -> impl Iterator<Item = &File> {
        std::iter::once(&self.file).chain(self.state.iter().map(|s| &s.file))
    }
    pub fn hold(&mut self, state: StateLease) {
        self.state = Some(state);
    }
    pub fn publish(&self, interface: &str) -> io::Result<()> {
        self.file.set_len(0)?;
        self.file
            .write_all_at(format!("{interface}\n").as_bytes(), 0)
    }
}

pub fn place(runtime: &Path, namespace: &str) -> PathBuf {
    runtime.join(format!("{namespace}-"))
}
fn lock_path(place: &Path, slot: u8) -> PathBuf {
    sibling(place, &format!("slot.{slot}"))
}
fn try_lock(dir: &Path, slot: u8, tries: u32) -> io::Result<Option<Lease>> {
    use rustix::fs::{FlockOperation, flock};
    let file = open_owned(&lock_path(dir, slot), true)?;
    for attempt in 0..tries {
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                return Ok(Some(Lease {
                    slot,
                    file,
                    state: None,
                }));
            }
            Err(rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR) => {
                if attempt + 1 < tries {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(None)
}

/// One daemon per node identity: `<runtime>/state-<hash>.lock`, taken before the slot.
#[derive(Debug)]
pub struct StateLease {
    file: File,
    // Never sent to the helper: distinguishes a daemon from recovery.
    _daemon: File,
}
impl StateLease {
    pub fn file(&self) -> &File {
        &self.file
    }
}
static RECOVERY: Mutex<Option<(File, u32)>> = Mutex::new(None);

pub fn track_recovery(file: File) -> io::Result<()> {
    let count = recovery_count(&file)?;
    *crate::small::lock(&RECOVERY) = Some((file, count));
    Ok(())
}
// Set once the daemon is gone: only then can a successor be waiting on the count.
static RECOVERING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn recovering() {
    RECOVERING.store(true, Relaxed);
}

pub fn recovery_progress() -> io::Result<()> {
    if !RECOVERING.load(Relaxed) {
        return Ok(());
    }
    let mut held = crate::small::lock(&RECOVERY);
    if let Some((file, count)) = held.as_mut() {
        *count = count.wrapping_add(1);
        file.write_all_at(&count.to_le_bytes(), 0)?;
    }
    Ok(())
}
fn recovery_count(file: &File) -> io::Result<u32> {
    let mut bytes = [0; 4];
    match file.read_exact_at(&mut bytes, 0) {
        Ok(()) => Ok(u32::from_le_bytes(bytes)),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
        Err(error) => Err(error),
    }
}
pub fn lock_state(runtime: &Path, state: &Path) -> io::Result<StateLease> {
    lock_state_for(runtime, state, std::time::Duration::from_secs(120))
}
fn lock_state_for(
    runtime: &Path,
    state: &Path,
    wait: std::time::Duration,
) -> io::Result<StateLease> {
    use rustix::fs::{FlockOperation, flock};
    std::fs::create_dir_all(crate::persist::parent(state))?;
    let (full, hash) = state_key(state)?;
    let busy = || {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("{} is in use by another ermine", full.display()),
        )
    };
    let daemon = open_owned(&runtime.join(format!("state-{hash:016x}.daemon")), true)?;
    match flock(&daemon, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => (),
        Err(rustix::io::Errno::WOULDBLOCK) => return Err(busy()),
        Err(error) => return Err(error.into()),
    }
    let file = open_owned(&runtime.join(format!("state-{hash:016x}.lock")), true)?;
    let mut count = recovery_count(&file)?;
    let mut deadline = std::time::Instant::now() + wait;
    let mut report = std::time::Instant::now();
    loop {
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                file.write_all_at(&0_u32.to_le_bytes(), 0)?;
                return Ok(StateLease {
                    file,
                    _daemon: daemon,
                });
            }
            Err(rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR) => (),
            Err(error) => return Err(error.into()),
        }
        let now = std::time::Instant::now();
        let progress = recovery_count(&file)?;
        if progress != count {
            count = progress;
            deadline = now + wait;
        }
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "{}: timed out waiting for network helper recovery",
                    full.display()
                ),
            ));
        }
        if now >= report {
            tracing::info!("{}: waiting for network helper recovery", full.display());
            report = now + std::time::Duration::from_secs(30);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

pub fn state_key(state: &Path) -> io::Result<(PathBuf, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let dir = match state.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => std::fs::canonicalize(dir)?,
        None => std::env::current_dir()?,
    };
    let full = dir.join(state.file_name().unwrap_or_default());
    let hash = crate::small::fnv1a(full.as_os_str().as_bytes());
    Ok((full, hash))
}

pub fn memory_path(state: &Path) -> PathBuf {
    sibling(state, ".slot")
}
pub fn remembered(memory: &Path) -> Option<u8> {
    let text = std::fs::read_to_string(memory).ok()?;
    text.trim().parse().ok().filter(|n| *n < SLOTS)
}
fn remember(memory: &Path, slot: u8) -> io::Result<()> {
    crate::persist::write(memory, format!("{slot}\n").as_bytes()).map(drop)
}

pub fn acquire(
    dir: &Path,
    memory: Option<&Path>,
    forced: Option<u8>,
    first: u8,
) -> io::Result<Lease> {
    let lease = if let Some(n) = forced {
        if n >= SLOTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("instance {n} is out of range 0..{}", SLOTS - 1),
            ));
        }
        try_lock(dir, n, 50)?
            .ok_or_else(|| io::Error::other(format!("instance {n} is held by another ermine")))?
    } else {
        let before = memory.and_then(remembered).filter(|n| *n >= first);
        let mut found = None;
        for n in before
            .into_iter()
            .chain((first..SLOTS).filter(|n| Some(*n) != before))
        {
            if let Some(lease) = try_lock(dir, n, 3)? {
                found = Some(lease);
                break;
            }
        }
        let lease = found.ok_or_else(|| io::Error::other("every instance slot is in use"))?;
        if let Some(was) = before.filter(|n| *n != lease.slot) {
            tracing::warn!(
                "instance: slot {was} of this state is held by another ermine; using {}",
                lease.slot
            );
        }
        lease
    };
    if let Some(memory) = memory
        && let Err(error) = remember(memory, lease.slot)
    {
        tracing::warn!(
            "instance: cannot remember slot in {}: {error}",
            memory.display()
        );
    }
    Ok(lease)
}

/// Held from choosing a TUN name to `Lease::publish`, so two instances never choose the same one.
pub fn choosing() -> io::Result<Option<File>> {
    runtime().map(|dir| choosing_in(&dir)).transpose()
}
fn choosing_in(dir: &Path) -> io::Result<File> {
    let file = open_owned(&sibling(dir, "choosing"), true)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
    Ok(file)
}

pub fn others() -> Vec<(u8, String)> {
    runtime().map_or_default(|dir| others_in(&dir, slot()))
}
fn others_in(dir: &Path, own: u8) -> Vec<(u8, String)> {
    (0..SLOTS)
        .filter(|n| *n != own)
        .filter_map(|n| Some((n, running(dir, n)?)))
        .collect()
}

/// Whether the rules into table 52 are from our own crashed run: this state held slot 0, and only
/// our TUNs have routes there. A tailscaled has its own TUN there.
pub fn left_by_us(remembered_zero: bool, devices_in_52: &[u32], own: &[u32]) -> bool {
    remembered_zero && devices_in_52.iter().all(|index| own.contains(index))
}

pub fn published(dir: &Path, slot: u8) -> Option<String> {
    let file = open_owned(&lock_path(dir, slot), false).ok()?;
    published_in(&file)
}

pub fn running(dir: &Path, slot: u8) -> Option<String> {
    use rustix::fs::{FlockOperation, flock};
    let file = open_lock(&lock_path(dir, slot)).ok()?;
    if flock(&file, FlockOperation::NonBlockingLockShared).is_ok() {
        return None;
    }
    published_in(&file)
}
fn published_in(file: &File) -> Option<String> {
    let mut text = String::new();
    file.take(64).read_to_string(&mut text).ok()?;
    let name = text.trim();
    (!name.is_empty() && name.len() < 16 && !name.contains(['/', '\0'])).then(|| name.to_owned())
}

pub fn tailscaled_present(tailscale0: bool, rule_into_52: bool, dir: &Path) -> bool {
    tailscale0 || (rule_into_52 && try_lock(dir, 0, 1).ok().flatten().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    // A child another test forks holds every open file until its exec, so a dropped lock can look
    // held.
    fn relock(runtime: &Path, state: &Path, wait: Duration) -> io::Result<StateLease> {
        let mut tries = 0;
        loop {
            match lock_state_for(runtime, state, wait) {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && tries < 100 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                other => return other,
            }
        }
    }

    #[test]
    fn a_dead_slot_still_names_its_tun() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("published")?;
        let place = place(&dir, "ns");
        assert_eq!(published(&place, 0), None);
        let lease = try_lock(&place, 0, 1)?.ok_or(io::ErrorKind::WouldBlock)?;
        lease.publish("opkgtun0")?;
        drop(lease);
        assert_eq!(published(&place, 0).as_deref(), Some("opkgtun0"));
        assert_eq!(running(&place, 0), None);
        let lease = try_lock(&place, 0, 1)?.ok_or(io::ErrorKind::WouldBlock)?;
        assert_eq!(running(&place, 0).as_deref(), Some("opkgtun0"));
        drop(lease);
        assert_eq!(running(&place, 1), None);
        Ok(())
    }

    #[test]
    fn slot_zero_uses_the_numbers_of_tailscaled() {
        assert_eq!(table_of(0), 52);
        assert_eq!(pref_of(0, 5270), 5270);
        assert_eq!(underlay_pref_of(0, 5205), 5205);
        assert_eq!((mark_of(0), mark_mask_of(0)), (0x80000, 0xff_0000));
        assert_eq!((NFT[0], CHAINS[0]), ("ermine", "ERMINE"));
        assert_eq!((interface_of(0), port_of(0)), ("ermine0".to_owned(), 41641));
        assert_eq!(dns_fallback_port_of(0), 1053);
        let default = Path::new("/run/ermine/ermine.sock");
        assert_eq!(socket_of(0, default), default);
    }

    #[test]
    fn other_slots_get_their_own_numbers() {
        assert_eq!(table_of(1), 5201);
        assert_eq!(table_of(15), 5215);
        assert_eq!(pref_of(3, 5210), 5510);
        for n in 1..SLOTS {
            assert!(underlay_pref_of(n, 5206) < underlay_pref_of(0, 5200));
            assert!(n == 1 || underlay_pref_of(n, 5200) > underlay_pref_of(n - 1, 5206));
            assert!(pref_of(n, 5270) > PREF_FROM && PREF_FROM > pref_of(0, 5260));
        }
        // Slot 0's mask ignores the slot bits, so its rules see every slot and come last.
        for n in 0..SLOTS {
            assert_eq!(mark_of(n) & BYPASS_MASK, BYPASS);
            for m in 0..SLOTS {
                let ours = mark_of(m) & mark_mask_of(n) == mark_of(n);
                assert_eq!(ours, m == n || n == 0, "{n} {m}");
            }
        }
        assert_eq!(mark_of(2), 0x80200);
        assert_eq!((NFT[12], CHAINS[12]), ("ermine12", "ERMINE12"));
        assert_eq!((interface_of(3), port_of(3)), ("ermine3".to_owned(), 41644));
        assert_eq!(
            socket_of(2, Path::new("/run/ermine/ermine.sock")),
            Path::new("/run/ermine/2/ermine.sock")
        );
    }

    #[test]
    fn one_daemon_per_state() -> io::Result<()> {
        let root = crate::testing::TempDir::new("state-lock")?;
        std::fs::create_dir_all(root.join("sub"))?;
        let held = lock_state(&root, &root.join("a.json"))?;
        let again = lock_state(&root, &root.join("sub/../a.json"));
        assert_eq!(
            again.map(drop).map_err(|e| e.kind()),
            Err(io::ErrorKind::AddrInUse)
        );
        let other = lock_state(&root, &root.join("b.json"))?;
        drop(held);
        let _held = relock(&root, &root.join("a.json"), Duration::from_secs(120))?;
        drop(other);
        Ok(())
    }

    #[test]
    fn the_first_start_creates_the_state_directory() -> io::Result<()> {
        let root = crate::testing::TempDir::new("state-first")?;
        let _held = lock_state(&root, &root.join("new/nested/state.json"))?;
        assert!(root.join("new/nested").is_dir());
        Ok(())
    }

    #[test]
    fn restart_waits_for_the_recovering_helper() -> io::Result<()> {
        let root = crate::testing::TempDir::new("state-recovery")?;
        let state = root.join("state.json");
        let dir = place(&root, "ns");
        let mut held = acquire(&dir, None, Some(3), 0)?;
        held.hold(lock_state(&root, &state)?);
        let helper = held
            .claims()
            .map(File::try_clone)
            .collect::<io::Result<Vec<_>>>()?;
        assert_eq!(helper.len(), 2);
        drop(held);
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(helper);
        });
        let restarted = relock(&root, &state, Duration::from_secs(120));
        release.join().unwrap();
        let mut held = acquire(&dir, None, Some(3), 0)?;
        held.hold(restarted?);
        Ok(())
    }

    #[test]
    fn recovery_wait_is_bounded_and_does_not_release_the_helper_claim() -> io::Result<()> {
        let root = crate::testing::TempDir::new("state-timeout")?;
        let state = root.join("state.json");
        let held = lock_state(&root, &state)?;
        let helper = held.file.try_clone()?;
        drop(held);
        let result = relock(&root, &state, Duration::from_millis(10));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let path = std::fs::read_dir(&root)?
            .map(|e| e.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()?
            .into_iter()
            .find(|p| p.extension().is_some_and(|e| e == "lock"))
            .unwrap();
        let probe = open_owned(&path, false)?;
        assert_eq!(
            rustix::fs::flock(&probe, rustix::fs::FlockOperation::NonBlockingLockExclusive),
            Err(rustix::io::Errno::WOULDBLOCK)
        );
        drop(helper);
        let _held = relock(&root, &state, Duration::from_secs(120))?;
        Ok(())
    }

    #[test]
    fn recovery_progress_renews_the_restart_wait() -> io::Result<()> {
        let root = crate::testing::TempDir::new("state-progress")?;
        let state = root.join("state.json");
        let held = lock_state(&root, &state)?;
        let helper = held.file.try_clone()?;
        drop(held);
        let recovery = std::thread::spawn(move || {
            for count in 1_u32..=7 {
                std::thread::sleep(std::time::Duration::from_millis(500));
                helper.write_all_at(&count.to_le_bytes(), 0)?;
            }
            Ok::<_, io::Error>(())
        });
        let wait = std::time::Duration::from_secs(3);
        let started = std::time::Instant::now();
        let restarted = relock(&root, &state, wait);
        recovery.join().unwrap()?;
        let held = restarted?;
        assert!(started.elapsed() > wait);
        assert_eq!(recovery_count(&held.file)?, 0);
        drop(held);
        Ok(())
    }

    #[test]
    fn stalled_recovery_times_out_after_its_last_progress() -> io::Result<()> {
        let root = crate::testing::TempDir::new("state-stalled")?;
        let state = root.join("state.json");
        let held = lock_state(&root, &state)?;
        let helper = held.file.try_clone()?;
        drop(held);
        let progress = helper.try_clone()?;
        let recovery = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            progress.write_all_at(&1_u32.to_le_bytes(), 0)
        });
        let wait = std::time::Duration::from_millis(250);
        let started = std::time::Instant::now();
        let result = relock(&root, &state, wait);
        recovery.join().unwrap()?;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= std::time::Duration::from_millis(350));
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        drop(helper);
        Ok(())
    }

    #[test]
    fn slots_lock_remember_and_list() -> io::Result<()> {
        let root = crate::testing::TempDir::new("slots")?;
        let dir = place(&root, "ns");
        assert_eq!(lock_path(&dir, 3), root.join("ns-slot.3"));
        let elsewhere = acquire(&place(&root, "other"), None, None, 0)?;
        assert_eq!(elsewhere.slot(), 0);
        let (state_a, state_b) = (root.join("a.json"), root.join("b.json"));
        let (mem_a, mem_b) = (memory_path(&state_a), memory_path(&state_b));
        let a = acquire(&dir, Some(&mem_a), None, 0)?;
        let b = acquire(&dir, Some(&mem_b), None, 0)?;
        assert_eq!((a.slot(), b.slot()), (0, 1));
        assert!(acquire(&dir, None, Some(SLOTS), 0).is_err());
        b.publish("ermine1")?;
        a.publish("opkgtun123")?;
        a.publish("opkgtun3")?;
        assert_eq!(others_in(&dir, 0), vec![(1, "ermine1".to_owned())]);
        assert_eq!(others_in(&dir, 1), vec![(0, "opkgtun3".to_owned())]);
        drop((a, b));
        assert_eq!(others_in(&dir, 5), Vec::new());
        let b = acquire(&dir, Some(&mem_b), None, 0)?;
        assert_eq!(b.slot(), 1);
        let c = acquire(&dir, Some(&root.join("c.json.slot")), None, 0)?;
        assert_eq!(c.slot(), 0);
        let a = acquire(&dir, Some(&mem_a), None, 0)?;
        assert_eq!(a.slot(), 2);
        assert_eq!(remembered(&mem_a), Some(2));
        drop((a, b, c));
        std::fs::write(&mem_a, "0\n")?;
        assert_eq!(acquire(&dir, Some(&mem_a), None, 1)?.slot(), 1);
        drop(elsewhere);
        Ok(())
    }

    #[test]
    fn a_remembered_slot_zero_does_not_claim_another_tuns_table() {
        assert!(left_by_us(true, &[], &[]));
        assert!(left_by_us(true, &[7, 7], &[7]));
        assert!(left_by_us(true, &[7, 9], &[9, 7]));
        assert!(!left_by_us(true, &[9], &[7]));
        assert!(!left_by_us(true, &[9], &[]));
        assert!(!left_by_us(false, &[], &[]));
    }

    #[test]
    fn a_held_duplicate_of_the_lease_keeps_the_slot() -> io::Result<()> {
        let root = crate::testing::TempDir::new("dup")?;
        let dir = place(&root, "ns");
        let lease = acquire(&dir, None, Some(3), 0)?;
        let helper = lease.file.try_clone()?;
        drop(lease);
        assert!(acquire(&dir, None, Some(3), 0).is_err());
        drop(helper);
        assert_eq!(acquire(&dir, None, Some(3), 0)?.slot(), 3);
        Ok(())
    }

    #[test]
    fn one_instance_at_a_time_chooses_its_tun() -> io::Result<()> {
        use rustix::fs::{FlockOperation, flock};
        let root = crate::testing::TempDir::new("choosing")?;
        let dir = place(&root, "ns");
        let held = choosing_in(&dir)?;
        let mut name = dir.as_os_str().to_owned();
        name.push("choosing");
        let probe = open_owned(Path::new(&name), false)?;
        assert!(flock(&probe, FlockOperation::NonBlockingLockExclusive).is_err());
        drop(held);
        assert!(flock(&probe, FlockOperation::NonBlockingLockExclusive).is_ok());
        drop(probe);
        Ok(())
    }
}
