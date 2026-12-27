//! Purpose-specific identity secrets with explicit export.
use crate::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::{fmt, str::FromStr};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn hex_bytes(text: &str, prefix: &str) -> Result<[u8; 32], &'static str> {
    let text = text
        .strip_prefix(prefix)
        .and_then(|s| s.strip_prefix(':'))
        .ok_or("invalid key prefix")?;
    if text.len() != 64 {
        return Err("invalid key length");
    }
    let mut result = [0; 32];
    hex::decode_to_slice(text, &mut result).map_err(|_| "invalid key hex")?;
    Ok(result)
}
fn write_key(bytes: &[u8; 32], prefix: &str) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(prefix.len() + 65);
    result.push_str(prefix);
    result.push(':');
    for b in bytes {
        let _ = write!(result, "{b:02x}");
    }
    result
}

fn fmt_public_key(bytes: &[u8; 32], prefix: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = [0u8; 64];
    for (pair, &byte) in hex.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        *pair = [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]];
    }
    let hex = std::str::from_utf8(&hex).map_err(|_| fmt::Error)?;
    f.write_str(prefix)?;
    f.write_str(":")?;
    f.write_str(hex)
}

pub trait ExportableKey: Clone {
    const PREFIX: &'static str;
    fn bytes(&self) -> &[u8; 32];
    fn from_bytes(bytes: [u8; 32]) -> Self;
    fn export_ref(&self) -> ExportRef<'_, Self>
    where
        Self: Sized,
    {
        ExportRef(self)
    }
    fn export(&self) -> Export<Self>
    where
        Self: Sized,
    {
        Export { key: self.clone() }
    }
}

pub struct ExportRef<'a, T: ExportableKey>(&'a T);
impl<T: ExportableKey> Serialize for ExportRef<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&zeroize::Zeroizing::new(write_key(
            self.0.bytes(),
            T::PREFIX,
        )))
    }
}

#[derive(Clone)]
pub struct Export<T: ExportableKey> {
    key: T,
}
impl<T: ExportableKey> Export<T> {
    pub fn import(&self) -> T {
        self.key.clone()
    }
    pub fn into_key(self) -> T {
        self.key
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            key: T::from_bytes(bytes),
        }
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.key.bytes()
    }
}
impl<T: ExportableKey> Serialize for Export<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.key.export_ref().serialize(serializer)
    }
}
impl<'de, T: ExportableKey> Deserialize<'de> for Export<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = zeroize::Zeroizing::new(String::deserialize(deserializer)?);
        Ok(Self::from_bytes(
            hex_bytes(&s, T::PREFIX).map_err(D::Error::custom)?,
        ))
    }
}
impl<T: ExportableKey> fmt::Debug for Export<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

macro_rules! private_key {
    ($private:ident, $prefix:literal) => {
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $private([u8; 32]);
        impl fmt::Debug for $private {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[redacted]")
            }
        }
        impl ExportableKey for $private {
            const PREFIX: &'static str = $prefix;
            fn bytes(&self) -> &[u8; 32] {
                &self.0
            }
            fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
        }
        impl $private {
            pub fn try_random() -> std::io::Result<Self> {
                let mut key = Self([0; 32]);
                crate::random::fill(&mut key.0)?;
                Ok(key)
            }
            #[cfg(any(test, feature = "test-support"))]
            pub fn random() -> Self {
                Self::try_random().expect("system randomness unavailable")
            }
        }
    };
}

macro_rules! key_types {
    ($public:ident, $private:ident, $pair:ident, $public_prefix:literal) => {
        // Word aligned: otherwise MIPS copies and compares it by bytes or unaligned pairs.
        #[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialOrd, Hash)]
        #[repr(align(4))]
        #[allow(clippy::derived_hash_with_manual_eq)] // Equal bytes hash equally.
        pub struct $public([u8; 32]);
        impl PartialEq for $public {
            // No early exit: LLVM would merge the comparisons back into `bcmp`.
            #[inline]
            #[cfg(not(target_pointer_width = "64"))]
            fn eq(&self, other: &Self) -> bool {
                let word = |k: &[u8; 32], i: usize| {
                    u32::from_ne_bytes([k[i], k[i + 1], k[i + 2], k[i + 3]])
                };
                let diff = |i: usize| word(&self.0, i) ^ word(&other.0, i);
                (diff(0) | diff(4) | diff(8) | diff(12) | diff(16) | diff(20) | diff(24) | diff(28))
                    == 0
            }
            #[inline]
            #[cfg(target_pointer_width = "64")]
            fn eq(&self, other: &Self) -> bool {
                let (a, _) = self.0.as_chunks::<8>();
                let (b, _) = other.0.as_chunks::<8>();
                let diff = |i: usize| u64::from_ne_bytes(a[i]) ^ u64::from_ne_bytes(b[i]);
                (diff(0) | diff(1) | diff(2) | diff(3)) == 0
            }
        }
        impl ExportableKey for $public {
            const PREFIX: &'static str = $public_prefix;
            fn bytes(&self) -> &[u8; 32] {
                &self.0
            }
            fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
        }
        impl fmt::Display for $public {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt_public_key(&self.0, $public_prefix, f)
            }
        }
        impl FromStr for $public {
            type Err = &'static str;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self(hex_bytes(s, $public_prefix)?))
            }
        }
        impl Serialize for $public {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $public {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct KeyVisitor;
                impl serde::de::Visitor<'_> for KeyVisitor {
                    type Value = $public;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(concat!("a ", $public_prefix, " key"))
                    }
                    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<$public, E> {
                        s.parse().map_err(E::custom)
                    }
                }
                deserializer.deserialize_str(KeyVisitor)
            }
        }
        impl $public {
            #[cfg(any(test, feature = "test-support"))]
            pub fn random() -> Self {
                $private::random().public_key()
            }
        }
        private_key!($private, "privkey");
        impl $private {
            pub fn public_key(&self) -> $public {
                let secret = StaticSecret::from(self.0);
                $public(*PublicKey::from(&secret).as_bytes())
            }
        }
        #[doc = concat!("A private key and its derived public key.\n\n```compile_fail\nuse ermine_crypto::keys::{ExportableKey, ", stringify!($pair), "};\nlet pair = ", stringify!($pair), "::from_bytes([1; 32]);\nlet _ = pair.private;\n```\n\n```compile_fail\nuse ermine_crypto::keys::{ExportableKey, ", stringify!($pair), "};\nlet mut pair = ", stringify!($pair), "::from_bytes([1; 32]);\npair.public = pair.public;\n```")]
        #[derive(Clone, Debug)]
        pub struct $pair {
            private: $private,
            public: $public,
        }
        impl ExportableKey for $pair {
            const PREFIX: &'static str = "privkey";
            fn bytes(&self) -> &[u8; 32] {
                &self.private.0
            }
            fn from_bytes(bytes: [u8; 32]) -> Self {
                let private = $private(bytes);
                let public = private.public_key();
                Self { private, public }
            }
        }
        impl $pair {
            pub fn private(&self) -> &$private { &self.private }
            pub fn public(&self) -> $public { self.public }

            pub fn try_random() -> std::io::Result<Self> {
                let private = $private::try_random()?;
                let public = private.public_key();
                Ok(Self { private, public })
            }
            #[cfg(any(test, feature = "test-support"))]
            pub fn random() -> Self {
                Self::try_random().expect("system randomness unavailable")
            }
        }
    };
}
key_types!(NodePublicKey, NodePrivateKey, NodeKeyPair, "nodekey");
key_types!(DiscoPublicKey, DiscoPrivateKey, DiscoKeyPair, "discokey");
key_types!(MachinePublicKey, MachinePrivateKey, MachineKeyPair, "mkey");
private_key!(NetworkLockSeed, "nlpriv");

#[derive(Clone, Debug)]
pub struct NodeState {
    pub machine_keys: MachineKeyPair,
    pub network_lock_seed: NetworkLockSeed,
    pub node_keys: NodeKeyPair,
    pub disco_keys: DiscoKeyPair,
}
impl NodeState {
    pub fn generate() -> std::io::Result<Self> {
        Ok(Self {
            machine_keys: MachineKeyPair::try_random()?,
            network_lock_seed: NetworkLockSeed::try_random()?,
            node_keys: NodeKeyPair::try_random()?,
            disco_keys: DiscoKeyPair::try_random()?,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(clippy::struct_field_names)] // stable on-disk format
pub struct PersistState {
    pub machine_key: Export<MachineKeyPair>,
    pub network_lock_key: Export<NetworkLockSeed>,
    pub node_key: Export<NodeKeyPair>,
}
#[cfg(test)]
mod tests {
    use super::*;

    fn check_public_encoding<K>(prefix: &str) -> Result<(), Box<dyn std::error::Error>>
    where
        K: ExportableKey + fmt::Display + Serialize + serde::de::DeserializeOwned,
    {
        let key = K::from_bytes([0xab; 32]);
        let text = format!("{prefix}:{}", "ab".repeat(32));
        let json = format!("\"{text}\"");
        assert_eq!(key.to_string(), text);
        assert_eq!(serde_json::to_string(&key)?, json);
        for input in [
            json.clone(),
            json.replacen(':', r"\u003a", 1),
            format!("\"{prefix}:{}\"", "AB".repeat(32)),
        ] {
            let decoded: K = serde_json::from_str(&input)?;
            assert_eq!(decoded.bytes(), key.bytes());
        }
        for input in [
            "null".to_owned(),
            "0".to_owned(),
            "[]".to_owned(),
            "{}".to_owned(),
            format!("\"privkey:{}\"", "ab".repeat(32)),
            format!("\"{prefix}:{}\"", "ab".repeat(31)),
            format!("\"{prefix}:{}\"", "ab".repeat(33)),
            format!("\"{prefix}:{}zz\"", "ab".repeat(31)),
        ] {
            assert!(serde_json::from_str::<K>(&input).is_err(), "{input}");
        }
        Ok(())
    }

    #[test]
    fn public_keys_differ_by_any_single_byte() {
        let key = NodePublicKey::from_bytes([0xab; 32]);
        assert_eq!(key, NodePublicKey::from_bytes([0xab; 32]));
        for i in 0..32 {
            for bit in [1, 0x80] {
                let mut bytes = [0xab; 32];
                bytes[i] ^= bit;
                assert_ne!(key, NodePublicKey::from_bytes(bytes), "byte {i}");
            }
        }
    }

    #[test]
    fn public_encodings_preserve_prefixes_hex_and_json_strings()
    -> Result<(), Box<dyn std::error::Error>> {
        check_public_encoding::<NodePublicKey>("nodekey")?;
        check_public_encoding::<DiscoPublicKey>("discokey")?;
        check_public_encoding::<MachinePublicKey>("mkey")?;
        let key = NodePublicKey::from_bytes([0xab; 32]);
        let map = std::collections::BTreeMap::from([(key, true)]);
        let json = serde_json::to_string(&map)?;
        assert_eq!(json, format!("{{\"{key}\":true}}"));
        assert_eq!(
            serde_json::from_str::<std::collections::BTreeMap<NodePublicKey, bool>>(&json)?,
            map
        );
        Ok(())
    }

    #[test]
    fn network_lock_seed_roundtrips_without_deriving_a_public_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let seed = Export::<NetworkLockSeed>::from_bytes([23; 32]);
        let json = serde_json::to_string(&seed)?;
        assert_eq!(json, format!("\"nlpriv:{}\"", "17".repeat(32)));
        let restored: Export<NetworkLockSeed> = serde_json::from_str(&json)?;
        assert_eq!(restored.as_bytes(), &[23; 32]);
        assert_eq!(format!("{:?}", restored.into_key()), "[redacted]");
        Ok(())
    }

    #[test]
    fn keys_roundtrip_without_debug_secrets() -> Result<(), Box<dyn std::error::Error>> {
        let key = Export::<NodeKeyPair>::from_bytes([42; 32]);
        let json = serde_json::to_string(&key)?;
        assert_eq!(json, format!("\"privkey:{}\"", "2a".repeat(32)));
        let decoded: Export<NodeKeyPair> = serde_json::from_str(&json)?;
        assert_eq!(decoded.as_bytes(), &[42; 32]);
        assert_eq!(format!("{decoded:?}"), "[redacted]");
        assert_eq!(decoded.import().public, key.import().public);
        assert!("discokey:bad".parse::<DiscoPublicKey>().is_err());
        Ok(())
    }
}
