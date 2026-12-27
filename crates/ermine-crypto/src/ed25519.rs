//! Ed25519 (TKA, control key derivation) over ring.
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

#[cfg(any(test, feature = "test-support"))]
pub use ring::signature::{Ed25519KeyPair as TestKeyPair, KeyPair as TestKeyPairExt};

pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, public)
        .verify(message, signature)
        .is_ok()
}

pub fn public_from_seed(seed: &[u8]) -> Option<[u8; 32]> {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).ok()?;
    pair.public_key().as_ref().try_into().ok()
}

pub fn seed_matches(seed: &[u8], public: &[u8]) -> bool {
    Ed25519KeyPair::from_seed_and_public_key(seed, public).is_ok()
}

pub fn sign(seed: &[u8], public: &[u8], message: &[u8]) -> Option<[u8; 64]> {
    let pair = Ed25519KeyPair::from_seed_and_public_key(seed, public).ok()?;
    pair.sign(message).as_ref().try_into().ok()
}
