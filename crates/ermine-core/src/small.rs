//! Small stand-ins for std code that is large on routers, such as one index sort for all types.
use std::cmp::Ordering;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

/// Takes the lock also after a panic of another holder.
pub fn lock<T>(value: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

/// FNV-1a 64: stable across builds, so every version agrees on names made from it.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// `text` as a terminal may show it: a remote name must not carry escape sequences.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

pub fn invalid(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

/// Set once by a thread that ends; others wait for it with a timeout. No channel code.
#[derive(Clone, Default)]
pub struct Done(Arc<(Mutex<bool>, Condvar)>);

pub struct SetOnDrop(Done);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        let (set, changed) = &*(self.0).0;
        *lock(set) = true;
        changed.notify_all();
    }
}

impl Done {
    pub fn on_drop(self) -> SetOnDrop {
        SetOnDrop(self)
    }
    pub fn wait(&self, limit: Duration) -> bool {
        let (set, changed) = &*self.0;
        *changed
            .wait_timeout_while(lock(set), limit, |set| !*set)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }
}

pub fn sort<T: Ord>(v: &mut [T]) {
    sort_by(v, T::cmp);
}

pub fn sorted_dedup<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    sort(&mut v);
    v.dedup();
    v
}

pub fn sort_by_key<T, K: Ord>(v: &mut [T], mut key: impl FnMut(&T) -> K) {
    sort_by(v, |a, b| key(a).cmp(&key(b)));
}

fn sort_by<T>(v: &mut [T], mut compare: impl FnMut(&T, &T) -> Ordering) {
    let mut order = sorted_indices(v.len(), &mut |a, b| compare(&v[a], &v[b]));
    for start in 0..order.len() {
        let mut at = start;
        while order[at] != start {
            let from = order[at];
            v.swap(at, from);
            order[at] = at;
            at = from;
        }
        order[at] = at;
    }
}

/// a0, b0, a1, b1, ..., then the rest of the longer one.
pub(crate) fn interleave<T>(a: Vec<T>, b: Vec<T>) -> Vec<T> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut a, mut b) = (a.into_iter(), b.into_iter());
    loop {
        let (x, y) = (a.next(), b.next());
        if x.is_none() && y.is_none() {
            return out;
        }
        out.extend(x);
        out.extend(y);
    }
}

#[inline(never)]
fn sorted_indices(len: usize, compare: &mut dyn FnMut(usize, usize) -> Ordering) -> Vec<usize> {
    let mut order: Vec<usize> = (0..len).collect();
    order.sort_by(|&a, &b| compare(a, b));
    order
}

#[cfg(test)]
mod tests {
    #[test]
    fn large_advertised_lists_have_bounded_sort_work() {
        let mut values: Vec<_> = (0..1024).rev().collect();
        let mut calls = 0;
        super::sort_by_key(&mut values, |value| {
            calls += 1;
            *value
        });
        assert!(values.is_sorted());
        assert!(calls < 65_536, "{calls} key evaluations");
    }

    #[test]
    fn matches_std_stable_sort_on_every_shape() {
        let mut state = 0x9e37_79b9_u32;
        for len in (0..64).chain([255, 1024]) {
            for modulus in [1, 2, 7, 1000] {
                let mut input = Vec::with_capacity(len);
                for payload in 0..len {
                    state = state.wrapping_mul(0x0100_0193) ^ 0x5bd1_e995;
                    input.push((state % modulus, payload));
                }
                let mut expected = input.clone();
                expected.sort_by_key(|x| x.0);
                let mut sorted = input.clone();
                super::sort_by_key(&mut sorted, |x| x.0);
                assert_eq!(sorted, expected);
                let mut whole = input;
                super::sort(&mut whole);
                expected.sort_unstable();
                assert_eq!(whole, expected);
            }
        }
    }
}
