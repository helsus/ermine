//! Process memory snapshots and a counting allocator for profiling tests.

pub fn sample(stage: &str) -> std::io::Result<()> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    for line in status.lines().filter(|line| {
        line.starts_with("VmRSS:") || line.starts_with("VmHWM:") || line.starts_with("RssAnon:")
    }) {
        eprintln!("memory stage={stage} {line}");
    }
    Ok(())
}

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
thread_local! {
    static ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}
struct Counting;
#[global_allocator]
static ALLOCATOR: Counting = Counting;
// SAFETY: Every allocation and deallocation delegates to the system allocator
// with identical pointer/layout arguments. TLS accounting never allocates.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ENABLED.try_with(Cell::get).unwrap_or(false) {
            let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
        }
        // SAFETY: The caller supplies a valid allocation layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The caller supplies the original pointer and layout.
        unsafe {
            System.dealloc(ptr, layout);
        }
    }
}
pub fn count_allocations(enabled: bool) -> u64 {
    ENABLED.set(enabled);
    if enabled {
        ALLOCATIONS.set(0);
    }
    ALLOCATIONS.get()
}
