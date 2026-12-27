//! Packet buffers for one pipeline batch.
use crate::dataplane::{BATCH, SLOT};

// One zeroed allocation past the allocator's mmap threshold: no RAM until a packet is written.
pub struct Arena(Box<[u8; BATCH * SLOT]>);
impl Arena {
    #[allow(clippy::new_without_default, clippy::expect_used)]
    pub fn new() -> Self {
        let bytes = vec![0; BATCH * SLOT].into_boxed_slice();
        Self(bytes.try_into().expect("the array's length"))
    }
    #[inline]
    pub fn slot(&self, i: usize) -> &[u8; SLOT] {
        &self.0.as_chunks().0[i]
    }
    #[inline]
    pub fn slot_mut(&mut self, i: usize) -> &mut [u8; SLOT] {
        &mut self.0.as_chunks_mut().0[i]
    }
    #[inline]
    pub fn slots_mut(&mut self) -> &mut [[u8; SLOT]] {
        self.0.as_chunks_mut().0
    }
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.0[..]
    }
    pub fn release(&mut self) {
        crate::pages::release(&mut self.0[..]);
    }
}
