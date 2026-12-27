//! A small cache of recent lookups in front of a hash map.
use std::cell::Cell;
use std::collections::HashMap;
use std::hash::Hash;

pub(super) struct Cache<K: Copy, V: Copy> {
    map: HashMap<K, V>,
    entries: [Cell<Option<(K, V)>>; 8],
    next: Cell<usize>,
}
impl<K: Copy + Eq + Hash, V: Copy> Cache<K, V> {
    pub(super) fn new() -> Self {
        Self {
            map: HashMap::new(),
            entries: std::array::from_fn(|_| Cell::new(None)),
            next: Cell::new(0),
        }
    }
    #[inline]
    pub(super) fn lookup(&self, key: &K) -> Option<V> {
        self.recent(key).or_else(|| self.miss(key))
    }
    #[inline]
    pub(super) fn recent(&self, key: &K) -> Option<V> {
        for entry in &self.entries {
            if let Some((k, v)) = entry.get()
                && k == *key
            {
                return Some(v);
            }
        }
        None
    }
    #[cold]
    pub(super) fn miss(&self, key: &K) -> Option<V> {
        let value = *self.map.get(key)?;
        self.remember(*key, value);
        Some(value)
    }
    // Also for an answer from outside the map: a caller that changes its source clears it here.
    pub(super) fn remember(&self, key: K, value: V) {
        let next = self.next.get();
        self.entries[next].set(Some((key, value)));
        self.next.set((next + 1) % self.entries.len());
    }
}
impl<K: Copy, V: Copy> Cache<K, V> {
    pub(super) fn forget(&self) {
        for entry in &self.entries {
            entry.set(None);
        }
    }
}
impl<K: Copy, V: Copy> std::ops::Deref for Cache<K, V> {
    type Target = HashMap<K, V>;
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}
impl<K: Copy, V: Copy> std::ops::DerefMut for Cache<K, V> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.forget();
        &mut self.map
    }
}

#[cfg(test)]
impl<K: Copy + Eq + Hash, V: Copy, const N: usize> From<[(K, V); N]> for Cache<K, V> {
    fn from(entries: [(K, V); N]) -> Self {
        let mut cache = Self::new();
        cache.map.extend(entries);
        cache
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cached_hits_cannot_survive_mutation() {
        let mut cache = Cache::from([(1, 2)]);
        assert_eq!(cache.lookup(&1), Some(2));
        cache.insert(1, 3);
        assert_eq!(cache.lookup(&1), Some(3));
        cache.retain(|_, _| false);
        assert_eq!(cache.lookup(&1), None);
    }
}
