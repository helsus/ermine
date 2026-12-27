//! BLAKE2s (RFC 7693) and the WireGuard/Noise HKDF over it.
use blake2::digest::consts::{U16, U32};
use blake2::digest::typenum::{IsLessOrEqual, True};
use blake2::digest::{Digest, KeyInit, Mac, array::ArraySize};
use blake2::{Blake2s256, Blake2sMac};
use hkdf::SimpleHkdf;

pub fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

fn keyed<N, const K: usize>(key: &[u8; K], parts: &[&[u8]]) -> Blake2sMac<N>
where
    N: ArraySize + IsLessOrEqual<U32, Output = True>,
{
    const {
        assert!(0 < K && K <= 32);
    }
    let Ok(mut h) = Blake2sMac::new_from_slice(key) else {
        // The assertion rules a bad length out.
        std::process::abort();
    };
    for p in parts {
        Mac::update(&mut h, p);
    }
    h
}

pub fn mac16<const K: usize>(key: &[u8; K], parts: &[&[u8]]) -> [u8; 16] {
    keyed::<U16, K>(key, parts).finalize().into_bytes().into()
}

pub fn mac32<const K: usize>(key: &[u8; K], parts: &[&[u8]]) -> [u8; 32] {
    keyed::<U32, K>(key, parts).finalize().into_bytes().into()
}

pub fn kdf<const N: usize>(key: &[u8; 32], input: &[u8]) -> [[u8; 32]; N] {
    let mut out = [[0u8; 32]; N];
    kdf_into(key, input, &mut out);
    out
}

pub fn kdf_into<const N: usize>(key: &[u8; 32], input: &[u8], out: &mut [[u8; 32]; N]) {
    const {
        assert!(N <= 255);
    }
    expand(key, input, out.as_flattened_mut());
}

// Not generic, so the output counts share one copy.
#[inline(never)]
fn expand(key: &[u8; 32], input: &[u8], out: &mut [u8]) {
    if SimpleHkdf::<Blake2s256>::new(Some(key), input)
        .expand(&[], out)
        .is_err()
    {
        // More than 255 blocks: ruled out by the caller's assertion.
        std::process::abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::hex;

    #[test]
    fn rfc7693_abc() {
        assert_eq!(
            hash(&[b"abc"]).to_vec(),
            hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
        );
    }

    #[test]
    fn empty_and_multiblock() {
        assert_eq!(
            hash(&[b""]).to_vec(),
            hex("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
        );
        let data: Vec<u8> = (0..=255).collect();
        let chunks: Vec<&[u8]> = data.chunks(7).collect();
        assert_eq!(hash(&chunks), hash(&[&data]));
    }

    #[test]
    fn keyed_kat() {
        let key: [u8; 32] = std::array::from_fn(|i| i.to_le_bytes()[0]);
        assert_eq!(
            mac32(&key, &[]).to_vec(),
            hex("48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49")
        );
        assert_eq!(
            mac32(&key, &[&[0]]).to_vec(),
            hex("40d15fee7c328830166ac3f918650f807e7e01e177258cdc0a39b11f598066f1")
        );
    }

    #[test]
    fn kdf_mac16() {
        let key: [u8; 32] = std::array::from_fn(|i| i.to_le_bytes()[0]);
        let [a, b, c] = kdf::<3>(&key, b"hello");
        assert_eq!(kdf::<0>(&key, b"hello"), [] as [[u8; 32]; 0]);
        assert_eq!(kdf::<1>(&key, b"hello"), [a]);
        assert_eq!(kdf::<2>(&key, b"hello"), [a, b]);
        assert_eq!(
            a.to_vec(),
            hex("0ce1e8e88bc61a7d2e1ea4e73fbe496686adf8073228a74cdb9676e62fc6ad2b")
        );
        assert_eq!(
            b.to_vec(),
            hex("cc5a6bea52f8d4c7425bbc06d713fc648928e873d0718d95718f9df74c9ed199")
        );
        assert_eq!(
            c.to_vec(),
            hex("613df7c55d617a02a4d5550d18c63f383a9607c32504723d8ea6f9b07d013a55")
        );
        assert_eq!(
            mac16(&[b'k'; 16], &[b"abcabc", &b"abc".repeat(48)]).to_vec(),
            hex("c81efd7d6eb489b1082890d55163dd4b")
        );
    }
}
