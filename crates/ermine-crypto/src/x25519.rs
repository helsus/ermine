//! X25519 (RFC 7748) with static keys: curve25519-dalek, or the in-tree assembly on MIPS.
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(ermine_mips_asm)]
use crate::mips_x25519::ladder;

#[cfg(not(ermine_mips_asm))]
fn ladder(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*scalar, *u)
}

const BASEPOINT: [u8; 32] = {
    let mut b = [0; 32];
    b[0] = 9;
    b
};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StaticSecret([u8; 32]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; 32]);

impl core::fmt::Debug for StaticSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("StaticSecret(..)")
    }
}
impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PublicKey(..)")
    }
}
impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}

impl From<[u8; 32]> for StaticSecret {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
impl From<[u8; 32]> for PublicKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
impl From<&StaticSecret> for PublicKey {
    fn from(secret: &StaticSecret) -> Self {
        Self(ladder(&secret.0, &BASEPOINT))
    }
}

impl PublicKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl SharedSecret {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn was_contributory(&self) -> bool {
        self.0.iter().fold(0, |a, b| a | b) != 0
    }
}

impl StaticSecret {
    pub fn random() -> std::io::Result<Self> {
        let mut secret = Self([0; 32]);
        crate::random::fill(&mut secret.0)?;
        Ok(secret)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn diffie_hellman(&self, public: &PublicKey) -> SharedSecret {
        SharedSecret(ladder(&self.0, &public.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::hex;

    fn h32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    #[test]
    fn rfc7748_5_2() {
        let out = ladder(
            &h32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            &h32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        );
        assert_eq!(
            out,
            h32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        );
        let out = ladder(
            &h32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
            &h32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
        );
        assert_eq!(
            out,
            h32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
        );
    }

    #[test]
    fn rfc7748_6_1() {
        let a = StaticSecret::from(h32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let b = StaticSecret::from(h32(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        let (pa, pb) = (PublicKey::from(&a), PublicKey::from(&b));
        assert_eq!(
            pa.0,
            h32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            pb.0,
            h32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let k = h32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(a.diffie_hellman(&pb).0, k);
        assert_eq!(b.diffie_hellman(&pa).0, k);
    }

    #[test]
    fn rfc7748_iterated() {
        let mut k = BASEPOINT;
        let mut u = BASEPOINT;
        for i in 1..=1000 {
            let next = ladder(&k, &u);
            u = k;
            k = next;
            if i == 1 {
                assert_eq!(
                    k,
                    h32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
                );
            }
        }
        assert_eq!(
            k,
            h32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    #[test]
    #[cfg(ermine_mips_asm)]
    fn the_assembly_agrees_with_dalek_on_edge_and_random_inputs() {
        let mut seed = 42u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as u8
        };
        let mut inputs: Vec<[u8; 32]> = vec![[0; 32], [0xff; 32]];
        for first in [1u8, 0xec, 0xed, 0xee, 0xff] {
            let mut u = [0xff; 32];
            u[0] = first;
            u[31] = 0x7f;
            inputs.push(u);
        }
        let mut one = [0; 32];
        one[0] = 1;
        inputs.push(one);
        inputs.push(h32(
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        ));
        inputs.push(h32(
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        ));
        for _ in 0..200 {
            inputs.push(std::array::from_fn(|_| next()));
        }
        for u in &inputs {
            for _ in 0..3 {
                let k: [u8; 32] = std::array::from_fn(|_| next());
                assert_eq!(ladder(&k, u), x25519_dalek::x25519(k, *u));
            }
        }
    }

    #[test]
    fn the_high_bit_of_u_is_ignored() {
        let k = [9u8; 32];
        let mut u = [5u8; 32];
        let low = ladder(&k, &u);
        u[31] |= 0x80;
        assert_eq!(ladder(&k, &u), low);
    }

    #[test]
    fn low_order_point_not_contributory() {
        let s = StaticSecret::from([7; 32]);
        for p in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            assert!(
                !s.diffie_hellman(&PublicKey::from(h32(p)))
                    .was_contributory(),
                "{p}"
            );
        }
    }
}
