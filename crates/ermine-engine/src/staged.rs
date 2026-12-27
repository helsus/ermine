//! Packets waiting for a handshake, as in the staged queue of `wireguard-go`. Allocates only while
//! a handshake is pending.
use ermine_crypto::keys::{ExportableKey, NodePublicKey};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const PER_PEER: usize = 16;
const TOTAL: usize = 256;
// Outlives one lost initiation, which is retried after 5 s.
const TTL: Duration = Duration::from_secs(10);

pub(super) struct Entry {
    pub(super) key: NodePublicKey,
    pub(super) device: u8,
    pub(super) bytes: Box<[u8]>,
    at: Instant,
}

#[derive(Default)]
pub(super) struct Staged {
    queue: VecDeque<Entry>,
}

impl Staged {
    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
    pub(super) fn push(
        &mut self,
        key: NodePublicKey,
        device: u8,
        bytes: &[u8],
        now: Instant,
    ) -> usize {
        let mut dropped = 0;
        if self.queue.iter().filter(|e| e.key == key).count() >= PER_PEER
            && let Some(oldest) = self.queue.iter().position(|e| e.key == key)
        {
            self.queue.remove(oldest);
            dropped += 1;
        }
        if self.queue.len() >= TOTAL {
            self.queue.pop_front();
            dropped += 1;
        }
        self.queue.push_back(Entry {
            key,
            device,
            bytes: bytes.into(),
            at: now,
        });
        dropped
    }
    pub(super) fn take(&mut self, key: &NodePublicKey) -> Option<Entry> {
        let oldest = self.queue.iter().position(|e| e.key == *key)?;
        let entry = self.queue.remove(oldest);
        self.release();
        entry
    }
    pub(super) fn expire(&mut self, now: Instant) -> usize {
        let before = self.queue.len();
        self.queue.retain(|e| now.duration_since(e.at) < TTL);
        self.release();
        before - self.queue.len()
    }
    pub(super) fn keys(&self) -> Vec<NodePublicKey> {
        let mut keys: Vec<_> = self.queue.iter().map(|e| e.key).collect();
        keys.sort_unstable_by(|a, b| a.bytes().cmp(b.bytes()));
        keys.dedup();
        keys
    }
    fn release(&mut self) {
        if self.queue.is_empty() {
            self.queue = VecDeque::new();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_crypto::keys::NodePrivateKey;

    fn key() -> NodePublicKey {
        NodePrivateKey::random().public_key()
    }

    #[test]
    fn packets_leave_in_order_for_their_peer_only() {
        let (a, b) = (key(), key());
        let now = Instant::now();
        let mut staged = Staged::default();
        staged.push(a, 0, b"a1", now);
        staged.push(b, 1, b"b1", now);
        staged.push(a, 0, b"a2", now);
        assert_eq!(&*staged.take(&a).unwrap().bytes, b"a1");
        assert_eq!(&*staged.take(&a).unwrap().bytes, b"a2");
        assert!(staged.take(&a).is_none());
        assert_eq!(staged.take(&b).unwrap().device, 1);
        assert!(staged.is_empty());
    }

    #[test]
    fn a_full_peer_loses_its_oldest() {
        let a = key();
        let now = Instant::now();
        let mut staged = Staged::default();
        for i in 0..PER_PEER {
            assert_eq!(staged.push(a, 0, &[u8::try_from(i).unwrap()], now), 0);
        }
        assert_eq!(staged.push(a, 0, &[99], now), 1);
        assert_eq!(&*staged.take(&a).unwrap().bytes, &[1]);
    }

    #[test]
    fn one_busy_peer_cannot_evict_another() {
        let (a, b) = (key(), key());
        let now = Instant::now();
        let mut staged = Staged::default();
        staged.push(b, 0, b"b", now);
        for _ in 0..TOTAL {
            staged.push(a, 0, b"a", now);
        }
        assert_eq!(&*staged.take(&b).unwrap().bytes, b"b");
    }

    #[test]
    fn total_is_bounded_across_peers() {
        let now = Instant::now();
        let mut staged = Staged::default();
        let first = key();
        staged.push(first, 0, b"old", now);
        let dropped: usize = (0..TOTAL).map(|_| staged.push(key(), 0, b"x", now)).sum();
        assert_eq!(dropped, 1);
        assert_eq!(staged.queue.len(), TOTAL);
        assert!(staged.take(&first).is_none());
    }

    #[test]
    fn old_packets_expire_and_free_the_queue() {
        let a = key();
        let now = Instant::now();
        let mut staged = Staged::default();
        staged.push(a, 0, b"old", now);
        staged.push(a, 0, b"new", now + TTL / 2);
        assert_eq!(staged.expire(now + TTL), 1);
        assert_eq!(&*staged.take(&a).unwrap().bytes, b"new");
        assert_eq!(staged.queue.capacity(), 0);
    }
}
