//! Offload switches that control pushes as node attributes, read by the I/O loops.
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};

pub const UDP_GRO_OFF: u8 = 1;
pub const UDP_GSO_OFF: u8 = 2;
pub const TUN_UDP_GRO_OFF: u8 = 4;
pub const TUN_TCP_GRO_OFF: u8 = 8;
pub const NEVER_GSO_EQUAL_TAIL: u8 = 16;

#[derive(Debug)]
pub struct Flags {
    bits: AtomicU8,
    generation: AtomicU32,
}
impl Flags {
    pub const fn new() -> Self {
        Self {
            bits: AtomicU8::new(0),
            generation: AtomicU32::new(0),
        }
    }
    pub fn set(&self, bits: u8) -> bool {
        let changed = self.bits.swap(bits, Ordering::Relaxed) != bits;
        if changed {
            self.generation.fetch_add(1, Ordering::Release);
        }
        changed
    }
    #[inline]
    pub fn get(&self) -> u8 {
        self.bits.load(Ordering::Relaxed)
    }
    pub fn generation(&self) -> u32 {
        self.generation.load(Ordering::Acquire)
    }
}
impl Default for Flags {
    fn default() -> Self {
        Self::new()
    }
}

pub static GLOBAL: Flags = Flags::new();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_counts_only_changes() {
        let flags = Flags::new();
        assert!(!flags.set(0));
        assert!(flags.set(UDP_GSO_OFF | TUN_TCP_GRO_OFF));
        assert!(!flags.set(UDP_GSO_OFF | TUN_TCP_GRO_OFF));
        assert_eq!((flags.get(), flags.generation()), (10, 1));
        assert!(flags.set(0));
        assert_eq!(flags.generation(), 2);
    }
}
