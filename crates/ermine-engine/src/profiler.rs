//! Sampling profiler for hosts without `perf_events` (feature `profiling`): `SIGPROF` stores PC,
//! link register and first argument per thread; `SIGUSR2`/exit dump them to `ERMINE_PROFILE_OUT`.
//! Samples can hold key-derived words in `ra`: treat profiles of live identities as sensitive.
#![allow(unsafe_code)]

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

const THREADS: usize = 16;
const SLOTS: usize = 2048;

struct Table {
    tid: AtomicU32,
    key: [[AtomicUsize; 3]; SLOTS],
    count: [AtomicU32; SLOTS],
}

impl Table {
    #[allow(clippy::large_stack_arrays)] // Evaluated at compile time into a static.
    const fn new() -> Self {
        Self {
            tid: AtomicU32::new(0),
            key: [const { [const { AtomicUsize::new(0) }; 3] }; SLOTS],
            count: [const { AtomicU32::new(0) }; SLOTS],
        }
    }
}
static TABLES: [Table; THREADS] = [const { Table::new() }; THREADS];
static LOST: AtomicU32 = AtomicU32::new(0);

fn record(tid: u32, key: [usize; 3]) {
    for table in &TABLES {
        let owned = match table
            .tid
            .compare_exchange(0, tid, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => true,
            Err(owner) => owner == tid,
        };
        if !owned {
            continue;
        }
        let hash =
            (key[0] ^ key[1].rotate_left(7) ^ key[2].rotate_left(23)).wrapping_mul(0x9e37_79b1);
        let mut index = (hash >> 8) & (SLOTS - 1);
        for _ in 0..SLOTS {
            // Only the owning thread writes its table, and SIGPROF is blocked in the handler.
            let slot = &table.key[index];
            if slot[0].load(Ordering::Relaxed) == 0 {
                for (cell, value) in slot.iter().zip(key) {
                    cell.store(value, Ordering::Relaxed);
                }
            } else if slot
                .iter()
                .zip(key)
                .any(|(cell, value)| cell.load(Ordering::Relaxed) != value)
            {
                index = (index + 1) & (SLOTS - 1);
                continue;
            }
            table.count[index].fetch_add(1, Ordering::Relaxed);
            return;
        }
        break;
    }
    LOST.fetch_add(1, Ordering::Relaxed);
}

#[cfg(target_arch = "mips")]
/// # Safety
/// context must be the live, aligned kernel ucontext for this target.
unsafe fn context_regs(context: *mut libc::c_void) -> [usize; 3] {
    // o32 ucontext: flags, link, stack_t (12 bytes), pad to 8, then
    // sigcontext { regmask, status, u64 pc, u64 regs[32] }.
    let base = context.cast::<u8>().cast_const();
    // SAFETY: the kernel passes a ucontext at least this large to SA_SIGINFO handlers.
    let read = |offset| {
        // SAFETY: the caller supplies the o32 ucontext, with aligned registers at these offsets.
        unsafe { *base.wrapping_add(offset).cast::<usize>() }
    };
    // The low word of each u64.
    [read(32), read(40 + 31 * 8), read(40 + 4 * 8)]
}

#[cfg(target_arch = "x86_64")]
/// # Safety
/// context must be the live, aligned kernel ucontext for this target.
unsafe fn context_regs(context: *mut libc::c_void) -> [usize; 3] {
    // SAFETY: the kernel passes a valid ucontext_t to SA_SIGINFO handlers.
    let gregs = unsafe { &(*context.cast::<libc::ucontext_t>()).uc_mcontext.gregs };
    let get = |index: i32| {
        usize::try_from(index)
            .ok()
            .and_then(|i| gregs.get(i))
            .map_or(0, |&v| usize::try_from(v).unwrap_or(0))
    };
    [get(libc::REG_RIP), 0, get(libc::REG_RDI)]
}

#[cfg(target_arch = "aarch64")]
/// # Safety
/// context must be the live, aligned kernel ucontext for this target.
unsafe fn context_regs(context: *mut libc::c_void) -> [usize; 3] {
    // SAFETY: the kernel passes a valid ucontext_t to SA_SIGINFO handlers.
    let mcontext = unsafe { &(*context.cast::<libc::ucontext_t>()).uc_mcontext };
    let get = |value: u64| usize::try_from(value).unwrap_or(0);
    [
        get(mcontext.pc),
        get(mcontext.regs[30]),
        get(mcontext.regs[0]),
    ]
}

#[cfg(not(any(target_arch = "mips", target_arch = "x86_64", target_arch = "aarch64")))]
/// # Safety
/// context must be the live, aligned kernel ucontext for this target.
unsafe fn context_regs(_: *mut libc::c_void) -> [usize; 3] {
    [0; 3]
}

extern "C" fn on_prof(_: libc::c_int, _: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // SAFETY: SA_SIGINFO supplies a live kernel ucontext for this signal.
    let regs = unsafe { context_regs(context) };
    if regs[0] == 0 {
        return;
    }
    let tid = rustix::thread::gettid().as_raw_nonzero().get();
    record(u32::try_from(tid).unwrap_or(1), regs);
}

pub fn dump() {
    let Ok(path) = std::env::var("ERMINE_PROFILE_OUT") else {
        return;
    };
    let mut out = String::new();
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps")
        && let Some(line) = maps.lines().next()
    {
        let _ = writeln!(out, "# map {line}");
    }
    for table in &TABLES {
        let tid = table.tid.load(Ordering::Relaxed);
        if tid == 0 {
            continue;
        }
        let name =
            std::fs::read_to_string(format!("/proc/self/task/{tid}/comm")).unwrap_or_default();
        let _ = writeln!(out, "# thread {tid} {}", name.trim());
        for (slot, count) in table.key.iter().zip(&table.count) {
            let count = count.load(Ordering::Relaxed);
            if slot[0].load(Ordering::Relaxed) != 0 && count != 0 {
                let [pc, ra, arg] = [0, 1, 2].map(|i| slot[i].load(Ordering::Relaxed));
                let _ = writeln!(out, "{pc:x} {ra:x} {arg:x} {count} {tid}");
            }
        }
    }
    let _ = writeln!(out, "# lost {}", LOST.load(Ordering::Relaxed));
    let _ = std::fs::write(&path, out);
}

pub fn start() {
    let flag = Arc::new(AtomicBool::new(false));
    if signal_hook::flag::register(libc::SIGUSR2, Arc::clone(&flag)).is_ok() {
        let _ = std::thread::Builder::new()
            .name("ermine-prof".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    if flag.swap(false, Ordering::Relaxed) {
                        dump();
                    }
                }
            });
    }
    // SAFETY: zero is a valid sigaction; the handler reads its kernel context,
    // uses lock-free atomics and calls only gettid.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = on_prof as *const () as usize;
    action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
    // SAFETY: action owns a live writable signal mask.
    unsafe { libc::sigemptyset(&raw mut action.sa_mask) };
    // SAFETY: action is initialized and the handler obeys signal-safety requirements.
    unsafe { libc::sigaction(libc::SIGPROF, &raw const action, std::ptr::null_mut()) };
    let tick = libc::timeval {
        tv_sec: 0,
        tv_usec: 1000,
    };
    let timer = libc::itimerval {
        it_interval: tick,
        it_value: tick,
    };
    // SAFETY: timer is a live initialized itimerval.
    unsafe { libc::setitimer(libc::ITIMER_PROF, &raw const timer, std::ptr::null_mut()) };
}
