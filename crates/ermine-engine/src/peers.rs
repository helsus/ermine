//! Dense peer values with compact hash buckets.
use super::{HashMap, NodePublicKey, Peer};
#[derive(Default)]
pub(super) struct Peers {
    index: HashMap<NodePublicKey, usize>,
    dense: Vec<(NodePublicKey, Peer)>,
    last: Option<(NodePublicKey, usize)>,
}
impl Peers {
    pub(super) fn slot(&mut self, key: &NodePublicKey) -> Option<usize> {
        if let Some((cached, i)) = &self.last
            && cached == key
        {
            return Some(*i);
        }
        self.slot_hashed(key)
    }
    // Out of line: the cached path above then needs no frame.
    #[inline(never)]
    fn slot_hashed(&mut self, key: &NodePublicKey) -> Option<usize> {
        let i = *self.index.get(key)?;
        self.last = Some((*key, i));
        Some(i)
    }
    #[inline]
    pub(super) fn holds(&self, slot: usize, key: &NodePublicKey) -> bool {
        self.dense.get(slot).is_some_and(|(k, _)| k == key)
    }
    pub(super) fn get_mut(&mut self, key: &NodePublicKey) -> Option<&mut Peer> {
        let i = self.slot(key)?;
        Some(&mut self.dense[i].1)
    }
    pub(super) fn at(&mut self, slot: usize) -> Option<&mut Peer> {
        self.dense.get_mut(slot).map(|(_, peer)| peer)
    }
    // Takes a slot hint from submission. A reused slot holds another key, so the key is compared,
    // and a stale hint rehashes. A re-added key has new sessions, which session-id checks reject.
    pub(super) fn get_at(&mut self, slot: usize, key: &NodePublicKey) -> Option<&mut Peer> {
        if self.holds(slot, key) {
            return self.at(slot);
        }
        self.get_mut(key)
    }
    pub(super) fn contains_key(&self, key: &NodePublicKey) -> bool {
        self.index.contains_key(key)
    }
    pub(super) fn reserve_total(&mut self, total: usize) {
        let more = total.saturating_sub(self.dense.len());
        self.dense.reserve_exact(more);
        self.index.reserve(more);
    }
    pub(super) fn insert(&mut self, key: NodePublicKey, peer: Peer) {
        if let Some(&i) = self.index.get(&key) {
            self.dense[i].1 = peer;
        } else {
            self.index.insert(key, self.dense.len());
            self.dense.push((key, peer));
        }
    }
    pub(super) fn retain(&mut self, mut keep: impl FnMut(&NodePublicKey, &mut Peer) -> bool) {
        self.last = None;
        let mut i = 0;
        while i < self.dense.len() {
            let (key, peer) = &mut self.dense[i];
            if keep(key, peer) {
                i += 1;
                continue;
            }
            self.index.remove(key);
            self.dense.swap_remove(i);
            if let Some((key, _)) = self.dense.get(i) {
                self.index.insert(*key, i);
            }
        }
    }
    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (&NodePublicKey, &mut Peer)> {
        self.dense.iter_mut().map(|(k, v)| (&*k, v))
    }
    pub(super) fn values(&self) -> impl Iterator<Item = &Peer> {
        self.dense.iter().map(|(_, v)| v)
    }
    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut Peer> {
        self.dense.iter_mut().map(|(_, v)| v)
    }
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.dense.is_empty()
    }
}
#[cfg(test)]
impl std::ops::Index<&NodePublicKey> for Peers {
    type Output = Peer;
    fn index(&self, key: &NodePublicKey) -> &Peer {
        &self.dense[self.index[key]].1
    }
}
