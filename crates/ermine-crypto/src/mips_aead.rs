//! ChaCha20-Poly1305 over the assembly kernels.
use crate::aead::{Nonce, TAG, words};
use crate::mips::Cipher;
use crate::{AeadError, ct_eq, mips_poly};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AeadKey([u32; 8]);

impl AeadKey {
    pub fn new(key: &[u8; 32]) -> Result<Self, AeadError> {
        if crate::aead::injected(false) {
            return Err(AeadError);
        }
        Ok(Self(words(key)))
    }

    pub fn seal_in_place(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buf: &mut [u8],
        len: usize,
    ) -> Result<usize, AeadError> {
        if crate::aead::injected(true) {
            return Err(AeadError);
        }
        let dst = buf
            .get_mut(..len.checked_add(TAG).ok_or(AeadError)?)
            .ok_or(AeadError)?;
        let (data, tag) = dst.split_at_mut(len);
        let tag = tag.try_into().map_err(|_| AeadError)?;
        Cipher::new(&self.0, 0, &words(nonce)).with_block(|cipher, otk| {
            cipher.xor_in_place(data);
            mips_poly::aead_tag(otk, aad, data, tag);
        });
        Ok(len + TAG)
    }

    pub fn seal(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, AeadError> {
        let len = src.len();
        let dst = dst
            .get_mut(..len.checked_add(TAG).ok_or(AeadError)?)
            .ok_or(AeadError)?;
        let (data, tag) = dst.split_at_mut(len);
        let tag = tag.try_into().map_err(|_| AeadError)?;
        Cipher::new(&self.0, 0, &words(nonce)).with_block(|cipher, otk| {
            cipher.xor_to(src, data);
            mips_poly::aead_tag(otk, aad, data, tag);
        });
        Ok(len + TAG)
    }

    pub fn open_in_place<'a>(
        &self,
        nonce: &Nonce,
        aad: &[u8],
        buf: &'a mut [u8],
    ) -> Result<&'a mut [u8], AeadError> {
        let len = buf.len().checked_sub(TAG).ok_or(AeadError)?;
        let (data, tag) = buf.split_at_mut(len);
        let mut cipher = Cipher::new(&self.0, 0, &words(nonce));
        let ok = cipher.with_block(|cipher, otk| {
            let mut want = [0u8; 16];
            mips_poly::aead_tag(otk, aad, data, &mut want);
            let ok = ct_eq(&want, tag);
            if ok {
                cipher.xor_in_place(data);
            }
            ok
        });
        if !ok {
            return Err(AeadError);
        }
        Ok(data)
    }
}
