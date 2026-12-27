//! ChaCha20-Poly1305 (RFC 8439): ring, or the in-tree assembly on MIPS and little-endian `AArch64`.
//! ring does not wipe its expanded keys on drop; the assembly's key does.
pub const TAG: usize = 16;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    pub static FAIL_INIT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    pub static FAIL_SEAL: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

#[inline]
pub(crate) fn injected(seal: bool) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        if seal {
            FAIL_SEAL.get()
        } else {
            FAIL_INIT.get()
        }
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        let _ = seal;
        false
    }
}
pub type Nonce = [u8; 12];

pub fn nonce_le(counter: u64) -> Nonce {
    let mut n = [0; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

pub fn nonce_be(counter: u64) -> Nonce {
    let mut n = [0; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

#[cfg(any(ermine_mips_asm, ermine_arm64_asm))]
pub(crate) fn words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut out = [0; N];
    for (o, w) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *o = u32::from_le_bytes(*w);
    }
    out
}

#[cfg(ermine_arm64_asm)]
use crate::arm64_aead as imp;
// MIPS32r2: the in-tree assembly beats ring's generic C fallback.
#[cfg(ermine_mips_asm)]
use crate::mips_aead as imp;

#[cfg(not(any(ermine_mips_asm, ermine_arm64_asm)))]
mod imp {
    use super::{Nonce, TAG};
    use crate::AeadError;
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce as RingNonce, UnboundKey};

    pub struct AeadKey(LessSafeKey);

    impl AeadKey {
        /// Fails if ring cannot set up the key; callers must never substitute another key.
        pub fn new(key: &[u8; 32]) -> Result<Self, AeadError> {
            if super::injected(false) {
                return Err(AeadError);
            }
            UnboundKey::new(&CHACHA20_POLY1305, key)
                .map(|k| Self(LessSafeKey::new(k)))
                .map_err(|_| AeadError)
        }

        pub fn seal_in_place(
            &self,
            nonce: &Nonce,
            aad: &[u8],
            buf: &mut [u8],
            len: usize,
        ) -> Result<usize, AeadError> {
            if super::injected(true) {
                return Err(AeadError);
            }
            let dst = buf
                .get_mut(..len.checked_add(TAG).ok_or(AeadError)?)
                .ok_or(AeadError)?;
            let (data, tag) = dst.split_at_mut(len);
            let t = self
                .0
                .seal_in_place_separate_tag(
                    RingNonce::assume_unique_for_key(*nonce),
                    Aad::from(aad),
                    data,
                )
                .map_err(|_| AeadError)?;
            tag.copy_from_slice(t.as_ref());
            Ok(len + TAG)
        }

        pub fn seal(
            &self,
            nonce: &Nonce,
            aad: &[u8],
            src: &[u8],
            dst: &mut [u8],
        ) -> Result<usize, AeadError> {
            let out = dst.get_mut(..src.len() + TAG).ok_or(AeadError)?;
            out[..src.len()].copy_from_slice(src);
            self.seal_in_place(nonce, aad, out, src.len())
        }

        pub fn open_in_place<'a>(
            &self,
            nonce: &Nonce,
            aad: &[u8],
            buf: &'a mut [u8],
        ) -> Result<&'a mut [u8], AeadError> {
            self.0
                .open_in_place(
                    RingNonce::assume_unique_for_key(*nonce),
                    Aad::from(aad),
                    buf,
                )
                .map_err(|_| AeadError)
        }
    }
}

pub use imp::AeadKey;

impl core::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AeadKey(..)")
    }
}

#[cfg(test)]
pub(crate) fn reference(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    chacha20poly1305::ChaCha20Poly1305::new(&(*key).into())
        .encrypt(&(*nonce).into(), Payload { msg, aad })
        .unwrap()
}

#[cfg(test)]
mod bounds_tests {
    use super::*;
    #[test]
    fn overflowing_plaintext_length_is_rejected_without_writing() {
        let key = AeadKey::new(&[7; 32]).unwrap();
        let mut out = [9; TAG];
        assert!(
            key.seal_in_place(&[0; 12], &[], &mut out, usize::MAX)
                .is_err()
        );
        assert_eq!(out, [9; TAG]);
    }
}

#[cfg(test)]
mod tests {
    use super::{AeadKey, reference};
    use crate::tests::hex;

    #[test]
    fn rfc8439_aead() {
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + u8::try_from(i).unwrap_or(0));
        let nonce: [u8; 12] = [7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let want = hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
             3ff4def08e4b7a9de576d26586cec64b6116
             1ae10b594f09e26a7e902ecbd0600691",
        );
        assert_eq!(reference(&key, &nonce, &aad, plain), want);
        let ours = AeadKey::new(&key).expect("key");
        let mut buf = plain.to_vec();
        buf.resize(plain.len() + 16, 0);
        assert_eq!(
            ours.seal_in_place(&nonce, &aad, &mut buf, plain.len()),
            Ok(want.len())
        );
        assert_eq!(buf, want);
        assert_eq!(
            ours.open_in_place(&nonce, &aad, &mut buf)
                .map(|p| p.to_vec()),
            Ok(plain.to_vec())
        );
    }

    #[test]
    fn matches_the_reference_at_boundary_lengths_and_offsets() {
        let mut seed = 0x9e37_79b9_u32;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed.to_le_bytes()[0]
        };
        let key: [u8; 32] = std::array::from_fn(|_| next());
        let nonce: [u8; 12] = std::array::from_fn(|_| next());
        let ours = AeadKey::new(&key).expect("key");
        let backing: Vec<u8> = (0..16_500).map(|_| next()).collect();
        let lens = (0..=200).chain([255, 256, 257, 1279, 1280, 1281, 1420, 16384]);
        for (i, len) in lens.enumerate() {
            let aad_len = [0, 1, 8, 12, 15, 16, 17, 33][i % 8];
            let off = i % 4;
            let aad = &backing[off..off + aad_len];
            let plain = &backing[100 + off..100 + off + len];
            let want = reference(&key, &nonce, aad, plain);
            let mut buf = vec![0u8; len + 16 + off];
            let buf = &mut buf[off..];
            assert_eq!(ours.seal(&nonce, aad, plain, buf), Ok(len + 16));
            assert_eq!(buf, &want[..], "seal len={len} aad={aad_len} off={off}");
            buf.fill(0);
            buf[..len].copy_from_slice(plain);
            assert_eq!(ours.seal_in_place(&nonce, aad, buf, len), Ok(len + 16));
            assert_eq!(buf, &want[..], "seal_in_place len={len} aad={aad_len}");
            assert_eq!(
                ours.open_in_place(&nonce, aad, buf).map(|p| p.to_vec()),
                Ok(plain.to_vec()),
                "open len={len} aad={aad_len}"
            );
            let mut bad = want.clone();
            bad[(len + 15) % (len + 16)] ^= 1;
            assert!(ours.open_in_place(&nonce, aad, &mut bad).is_err());
        }
    }
}
