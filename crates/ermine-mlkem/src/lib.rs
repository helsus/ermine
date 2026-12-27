//! libcrux's ML-KEM-768, in its own crate to compile it for size.
use libcrux_ml_kem::mlkem768;
pub use libcrux_ml_kem::mlkem768::{
    MlKem768Ciphertext, MlKem768KeyPair, MlKem768PrivateKey, MlKem768PublicKey,
};

#[inline(never)]
pub fn generate_key_pair(seed: [u8; 64]) -> MlKem768KeyPair {
    mlkem768::generate_key_pair(seed)
}

#[inline(never)]
pub fn validate_public_key(ek: &MlKem768PublicKey) -> bool {
    mlkem768::validate_public_key(ek)
}

#[inline(never)]
pub fn encapsulate(ek: &MlKem768PublicKey, seed: [u8; 32]) -> (MlKem768Ciphertext, [u8; 32]) {
    mlkem768::encapsulate(ek, seed)
}

#[inline(never)]
pub fn decapsulate(dk: &MlKem768PrivateKey, ct: &MlKem768Ciphertext) -> [u8; 32] {
    mlkem768::decapsulate(dk, ct)
}
