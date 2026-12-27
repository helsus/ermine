//! XSalsa20-Poly1305 (`NaCl` secretbox / box) with detached tags.
use super::x25519::{PublicKey, StaticSecret};
use super::{AeadError, ct_eq};
use poly1305::Poly1305;
use salsa20::cipher::{KeyInit, KeyIvInit, StreamCipher, consts::U10};
use salsa20::{XSalsa20, hsalsa};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBox([u8; 32]);

impl core::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretBox(..)")
    }
}

impl SecretBox {
    pub fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    pub fn from_dh(secret: &StaticSecret, public: &PublicKey) -> Option<Self> {
        let shared = secret.diffie_hellman(public);
        shared
            .was_contributory()
            .then(|| Self(hsalsa::<U10>(shared.as_bytes().into(), &[0; 16].into()).into()))
    }

    // The first 32 keystream bytes key the MAC.
    fn setup(&self, nonce: &[u8; 24]) -> (XSalsa20, Poly1305) {
        let mut stream = XSalsa20::new(&self.0.into(), &(*nonce).into());
        let mut key = [0u8; 32];
        stream.apply_keystream(&mut key);
        let mac = Poly1305::new(&key.into());
        key.zeroize();
        (stream, mac)
    }

    pub fn seal_detached(&self, nonce: &[u8; 24], data: &mut [u8]) -> [u8; 16] {
        let (mut stream, mac) = self.setup(nonce);
        stream.apply_keystream(data);
        mac.compute_unpadded(data).into()
    }

    pub fn open_detached(
        &self,
        nonce: &[u8; 24],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        let (mut stream, mac) = self.setup(nonce);
        if !ct_eq(&mac.compute_unpadded(data), tag) {
            return Err(AeadError);
        }
        stream.apply_keystream(data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::hex;

    #[test]
    fn nacl_box_vector() {
        let ask = StaticSecret::from(
            <[u8; 32]>::try_from(hex(
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            ))
            .unwrap(),
        );
        let bpk = PublicKey::from(
            <[u8; 32]>::try_from(hex(
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            ))
            .unwrap(),
        );
        let nonce: [u8; 24] = hex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")
            .try_into()
            .unwrap();
        let b = SecretBox::from_dh(&ask, &bpk).unwrap();
        let mut msg = hex(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc\
             e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31\
             0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde\
             048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864\
             5e0705",
        );
        let tag = b.seal_detached(&nonce, &mut msg);
        let mut all = tag.to_vec();
        all.extend_from_slice(&msg);
        assert_eq!(
            all,
            hex(
                "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce\
                 48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972\
                 71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae\
                 90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b3\
                 7973f622a43d14a6599b1f654cb45a74e355a5"
            )
        );
        b.open_detached(&nonce, &mut msg, &tag).unwrap();
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(b.open_detached(&nonce, &mut msg, &bad).is_err());
    }
}
