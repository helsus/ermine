//! ML-KEM-768 (FIPS 203) with the caller's randomness; keys are single-use.
use ermine_mlkem::{self as mlkem768, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use zeroize::{Zeroize, Zeroizing};

pub const EK: usize = 1184;
pub const CT: usize = 1088;

pub type Shared = Zeroizing<[u8; 32]>;
pub type Encapsulated = (Box<[u8; CT]>, Shared);

pub struct KeyPair {
    dk: Box<MlKem768PrivateKey>,
    ek: Box<[u8; EK]>,
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyPair(..)")
    }
}

impl KeyPair {
    pub fn generate() -> std::io::Result<Self> {
        let mut seed = Zeroizing::new([0; 64]);
        crate::random::fill(&mut *seed)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let (mut sk, pk) = mlkem768::generate_key_pair(*seed).into_parts();
        let mut dk = Box::<MlKem768PrivateKey>::default();
        core::mem::swap(&mut *dk, &mut sk);
        wipe(&mut sk);
        Self {
            dk,
            ek: Box::new(pk.into()),
        }
    }

    pub fn ek(&self) -> &[u8; EK] {
        &self.ek
    }

    /// A malformed ciphertext gives an unrelated secret, never an error (implicit rejection).
    pub fn decapsulate(&self, ct: &[u8; CT]) -> Shared {
        let mut shared = mlkem768::decapsulate(&self.dk, &MlKem768Ciphertext::from(ct));
        let out = Zeroizing::new(shared);
        shared.zeroize();
        out
    }
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        wipe(&mut self.dk);
    }
}

// The library's keys do not wipe themselves.
fn wipe(sk: &mut MlKem768PrivateKey) {
    *sk = MlKem768PrivateKey::default();
    core::hint::black_box(sk);
}

pub fn encapsulate(ek: &[u8; EK]) -> std::io::Result<Option<Encapsulated>> {
    let mut seed = Zeroizing::new([0; 32]);
    crate::random::fill(&mut *seed)?;
    Ok(encapsulate_from(ek, &seed))
}

fn encapsulate_from(ek: &[u8; EK], seed: &[u8; 32]) -> Option<Encapsulated> {
    let ek = MlKem768PublicKey::from(ek);
    if !mlkem768::validate_public_key(&ek) {
        return None;
    }
    let (ct, mut shared) = mlkem768::encapsulate(&ek, *seed);
    let out = Zeroizing::new(shared);
    shared.zeroize();
    Some((Box::new(ct.into()), out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get<const N: usize>(v: &serde_json::Value, name: &str) -> [u8; N] {
        let text = v[name].as_str().expect("field");
        hex::decode(text).expect("hex").try_into().expect("length")
    }

    #[test]
    fn both_sides_agree() {
        // Also bounds the stack.
        std::thread::Builder::new()
            .stack_size(64 << 10)
            .spawn(|| {
                let pair = KeyPair::generate().expect("random");
                let (ct, a) = encapsulate(pair.ek()).expect("random").expect("key");
                assert_eq!(*a, *pair.decapsulate(&ct));
                let mut bad = *ct;
                bad[7] ^= 1;
                assert_ne!(*a, *pair.decapsulate(&bad));
            })
            .expect("thread")
            .join()
            .expect("join");
    }

    #[test]
    #[ignore = "explicit ML-KEM performance harness"]
    fn profile_mlkem() {
        use std::hint::black_box;
        use std::time::Instant;
        let rounds = 50_u32;
        let pair = KeyPair::from_seed(&[7; 64]);
        let (ct, _) = encapsulate_from(pair.ek(), &[9; 32]).expect("key");
        let per = |start: Instant| (start.elapsed() / rounds).as_micros();
        let start = Instant::now();
        for _ in 0..rounds {
            black_box(KeyPair::from_seed(black_box(&[7; 64])));
        }
        println!("mlkem768_keygen_us={}", per(start));
        let start = Instant::now();
        for _ in 0..rounds {
            black_box(encapsulate_from(black_box(pair.ek()), &[9; 32]));
        }
        println!("mlkem768_encapsulate_us={}", per(start));
        let start = Instant::now();
        for _ in 0..rounds {
            black_box(pair.decapsulate(black_box(&ct)));
        }
        println!("mlkem768_decapsulate_us={}", per(start));
    }

    // NIST ACVP-Server, ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203.
    #[test]
    fn acvp_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/mlkem768-acvp.json")).expect("json");
        let all = |name: &str| v[name].as_array().expect("list").clone();
        for t in all("keygen") {
            let seed: [u8; 64] = [get::<32>(&t, "d"), get::<32>(&t, "z")]
                .concat()
                .try_into()
                .expect("seed");
            let pair = KeyPair::from_seed(&seed);
            assert_eq!(*pair.ek(), get::<EK>(&t, "ek"));
            assert_eq!(*pair.dk.as_slice(), get::<2400>(&t, "dk"));
        }
        for t in all("encap") {
            let (ct, k) = encapsulate_from(&get(&t, "ek"), &get(&t, "m")).expect("key");
            assert_eq!(*ct, get::<CT>(&t, "c"));
            assert_eq!(*k, get::<32>(&t, "k"));
        }
        for t in all("decap") {
            let pair = KeyPair {
                dk: Box::new(MlKem768PrivateKey::from(get::<2400>(&t, "dk"))),
                ek: Box::new([0; EK]),
            };
            assert_eq!(*pair.decapsulate(&get(&t, "c")), get::<32>(&t, "k"));
        }
        for t in all("ek_check") {
            let ok = encapsulate_from(&get(&t, "ek"), &[1; 32]).is_some();
            assert_eq!(Some(ok), t["ok"].as_bool());
        }
    }
}
