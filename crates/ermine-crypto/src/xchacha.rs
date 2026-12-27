//! XChaCha20-Poly1305 over the AEAD facade (`WireGuard` cookie replies).
use super::AeadError;
use super::aead::AeadKey;
use chacha20::{R20, hchacha};
use zeroize::Zeroize;

fn derive(key: &[u8; 32], nonce: &[u8; 24]) -> Result<(AeadKey, [u8; 12]), AeadError> {
    let (input, rest) = nonce.split_first_chunk::<16>().ok_or(AeadError)?;
    let mut sub: [u8; 32] = hchacha::<R20>(key.into(), input.into()).into();
    let k = AeadKey::new(&sub);
    sub.zeroize();
    let k = k?;
    let mut n = [0; 12];
    n[4..].copy_from_slice(rest);
    Ok((k, n))
}

pub fn seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    buf: &mut [u8],
    len: usize,
) -> Result<usize, AeadError> {
    let (k, n) = derive(key, nonce)?;
    k.seal_in_place(&n, aad, buf, len)
}

pub fn open_in_place<'a>(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    buf: &'a mut [u8],
) -> Result<&'a mut [u8], AeadError> {
    let (k, n) = derive(key, nonce)?;
    k.open_in_place(&n, aad, buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::TAG;
    use crate::tests::hex;

    #[test]
    fn xchacha_draft03_a31() {
        let key: [u8; 32] = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .try_into()
            .unwrap();
        let nonce: [u8; 24] = hex("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .unwrap();
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = plain.to_vec();
        buf.resize(plain.len() + TAG, 0);
        let n = seal_in_place(&key, &nonce, &aad, &mut buf, plain.len()).unwrap();
        assert_eq!(n, plain.len() + TAG);
        assert_eq!(
            buf,
            hex(
                "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
                 731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
                 2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
                 21f9664c97637da9768812f615c68b13b52e\
                 c0875924c1c7987947deafd8780acf49"
            )
        );
        let out = open_in_place(&key, &nonce, &aad, &mut buf).unwrap();
        assert_eq!(out, plain);
        assert_eq!(
            open_in_place(&key, &nonce, &aad, &mut [0; TAG - 1]),
            Err(AeadError)
        );
    }
}
