//! JSON strings, lists and maps with a memory limit, and diagnostics without untrusted values.
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Deserialize;

pub fn quote(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn diagnostic(error: &serde_json::Error) -> String {
    format!(
        "invalid JSON ({:?} at line {}, column {})",
        error.classify(),
        error.line(),
        error.column()
    )
}

thread_local! {
    /// Bytes the lists and maps being read may still take: a few bytes of JSON make a large item.
    /// No limit until a reader sets one for its message.
    pub static LIST_LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

fn charge<E: serde::de::Error>(bytes: usize) -> Result<(), E> {
    let left = LIST_LEFT.get().checked_sub(bytes);
    LIST_LEFT.set(left.ok_or_else(|| E::custom("lists and maps over the storage limit"))?);
    Ok(())
}

pub fn list<'de, D, T>(d: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Capped<T>>::deserialize(d)?.map(|l| l.items))
}

/// Go encodes a nil list as `null`.
pub fn null_empty<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(list(d)?.unwrap_or_default())
}

pub fn map<'de, D, K, V>(d: D) -> Result<Option<BTreeMap<K, V>>, D::Error>
where
    D: serde::Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    Ok(Option::<Charged<K, V>>::deserialize(d)?.map(|m| m.0))
}

/// Go encodes a nil map as `null`.
pub fn null_empty_map<'de, D, K, V>(d: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    Ok(map(d)?.unwrap_or_default())
}

struct Charged<K, V>(BTreeMap<K, V>);

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for Charged<K, V> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Entries<K, V>(std::marker::PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> serde::de::Visitor<'de>
            for Entries<K, V>
        {
            type Value = Charged<K, V>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut entries: A,
            ) -> Result<Self::Value, A::Error> {
                // One entry allocates a tree node with room for 11.
                const NODE: usize = 11;
                let mut out = BTreeMap::new();
                while let Some((key, value)) = entries.next_entry()? {
                    if out.len().is_multiple_of(NODE) {
                        charge(NODE * size_of::<(K, V)>())?;
                    }
                    out.insert(key, value);
                }
                Ok(Charged(out))
            }
        }
        d.deserialize_map(Entries(std::marker::PhantomData))
    }
}

/// A list of at most `N` items; the rest is only counted.
pub struct Capped<T, const N: usize = { usize::MAX }> {
    pub items: Vec<T>,
    pub skipped: usize,
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Capped<T, N> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Seq<T, const N: usize>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const N: usize> serde::de::Visitor<'de> for Seq<T, N> {
            type Value = Capped<T, N>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while items.len() < N {
                    match seq.next_element()? {
                        Some(item) => {
                            charge(size_of::<T>())?;
                            items.push(item);
                        }
                        None => return Ok(Capped { items, skipped: 0 }),
                    }
                }
                let mut skipped = 0usize;
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    skipped = skipped.saturating_add(1);
                }
                Ok(Capped { items, skipped })
            }
        }
        d.deserialize_seq(Seq(std::marker::PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use ermine_crypto::keys::{DiscoPublicKey, ExportableKey, MachinePublicKey, NodePublicKey};
    use std::fmt::Write as _;

    #[test]
    fn public_key_json_and_display_need_no_temporary_allocations()
    -> Result<(), Box<dyn std::error::Error>> {
        let keys = (
            NodePublicKey::from_bytes([1; 32]),
            DiscoPublicKey::from_bytes([2; 32]),
            MachinePublicKey::from_bytes([3; 32]),
        );
        let json = serde_json::to_string(&keys)?;
        let mut text = String::with_capacity(256);
        let mut bytes = Vec::with_capacity(256);
        crate::profile_memory::count_allocations(true);
        let parsed =
            serde_json::from_str::<(NodePublicKey, DiscoPublicKey, MachinePublicKey)>(&json);
        let displayed = write!(&mut text, "{}{}{}", keys.0, keys.1, keys.2);
        let serialized = serde_json::to_writer(&mut bytes, &keys);
        let allocations = crate::profile_memory::count_allocations(false);
        assert_eq!(parsed?, keys);
        displayed?;
        serialized?;
        assert_eq!(bytes, json.as_bytes());
        assert_eq!(text, format!("{}{}{}", keys.0, keys.1, keys.2));
        assert_eq!(allocations, 0);
        Ok(())
    }
}
