//! Crypto facade over ring, `RustCrypto`, curve25519-dalek and libcrux. On little-endian
//! `MIPS32r2`, in-tree assembly (`mips/*.S`, `build/fe10.rs`) replaces ChaCha20-Poly1305, X25519,
//! checksums and copies. On little-endian `AArch64`, NEON kernels replace ChaCha20-Poly1305 and
//! checksums.
#![cfg_attr(ermine_mips_asm, feature(asm_experimental_arch))]

pub use ring::digest;

pub mod aead;
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub mod arm64;
#[cfg(ermine_arm64_asm)]
mod arm64_aead;
pub mod blake2s;
pub mod ed25519;
pub mod fast;
pub mod keys;
#[cfg(ermine_mips_asm)]
pub mod mips;
#[cfg(ermine_mips_asm)]
mod mips_aead;
#[cfg(ermine_mips_asm)]
mod mips_poly;
#[cfg(ermine_mips_asm)]
mod mips_x25519;
pub mod mlkem;
pub mod random;
pub mod release;
pub mod salsa20;
pub mod sshsig;
pub mod tls;
pub mod x25519;
pub mod xchacha;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadError;

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("authentication failed")
    }
}
impl std::error::Error for AeadError {}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let (aw, ar) = a.as_chunks::<4>();
    let (bw, br) = b.as_chunks::<4>();
    let mut diff = 0u32;
    for (x, y) in aw.iter().zip(bw) {
        diff |= u32::from_ne_bytes(*x) ^ u32::from_ne_bytes(*y);
    }
    for (x, y) in ar.iter().zip(br) {
        diff |= u32::from(x ^ y);
    }
    // Opaque to the optimizer, so the fold cannot become an early-exit compare.
    core::hint::black_box(diff) == 0
}

#[cfg(any(test, feature = "test-support"))]
pub mod tests {
    #[test]
    fn ct_eq_sees_every_byte_and_the_length() {
        let a = [0x5au8; 23];
        assert!(super::ct_eq(&a, &a));
        assert!(super::ct_eq(&[], &[]));
        assert!(!super::ct_eq(&a, &a[..22]));
        for i in 0..a.len() {
            for bit in [1, 0x80] {
                let mut b = a;
                b[i] ^= bit;
                assert!(!super::ct_eq(&a, &b), "byte {i} bit {bit}");
            }
        }
    }

    pub const TEST_CERT: &str = concat!(
        "308201953082013ba00302010202140f5a8ece81a6a80999344bbda4cc33fd5d5d305b300a06082a",
        "8648ce3d04030230143112301006035504030c09646572702e746573743020170d32363131303130",
        "30303635365a180f32313236313030383030303635365a30143112301006035504030c0964657270",
        "2e746573743059301306072a8648ce3d020106082a8648ce3d0301070342000480651af134e095c3",
        "00b14d34a53bfdcabf1061930c05d519b257a30b022e856b2a6da2c0488b8cd9312e33d8d8dd8bf6",
        "da5bd810aabb3e5bf5a68277c2d92ebfa3693067301d0603551d0e041604143a2c75af9aeba60aef",
        "0fb3e5355218c8a50eb637301f0603551d230418301680143a2c75af9aeba60aef0fb3e5355218c8",
        "a50eb637300f0603551d130101ff040530030101ff30140603551d11040d300b8209646572702e74",
        "657374300a06082a8648ce3d040302034800304502204e89c9cb0d0bd693a7934bf40f08926261e6",
        "6d5a1f6e6abe008fcb88f6482427022100daed5fbd5c8acc66d3c6cfb2c6b2a54c89fb66a71c4233",
        "a5c61d13b5368c8527",
    );
    pub const TEST_KEY: &str = concat!(
        "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b020101042017afbbd0",
        "f57f1cc8986c57740af2687bc171840c6781a7599e8ad8ccb600321da1440342000480651af134e0",
        "95c300b14d34a53bfdcabf1061930c05d519b257a30b022e856b2a6da2c0488b8cd9312e33d8d8dd",
        "8bf6da5bd810aabb3e5bf5a68277c2d92ebf",
    );

    #[allow(clippy::expect_used)]
    pub fn hex(s: &str) -> Vec<u8> {
        hex::decode(s.split_whitespace().collect::<String>()).expect("hex")
    }
}

#[cfg(test)]
mod profile {
    #![allow(clippy::cast_precision_loss, clippy::too_many_lines)] // bench output only
    use super::aead;
    use std::hint::black_box;
    use std::time::Instant;

    const SIZES: [usize; 5] = [64, 512, 1280, 1420, 16384];

    fn run(label: &str, seal: &mut dyn FnMut(usize), open: &mut dyn FnMut(usize)) {
        for len in SIZES {
            let iters = (400_000_000 / (len * 40 + 4000)).max(8);
            seal(len);
            let t = Instant::now();
            for _ in 0..iters {
                seal(len);
            }
            let s = t.elapsed().as_nanos() as f64 / (iters * len) as f64;
            open(len);
            let t = Instant::now();
            for _ in 0..iters {
                open(len);
            }
            let o = t.elapsed().as_nanos() as f64 / (iters * len) as f64;
            println!(
                "{label} len={len} seal_ns_per_byte={s:.3} open_ns_per_byte={o:.3} seal_MB_s={:.1} open_MB_s={:.1}",
                1000.0 / s,
                1000.0 / o
            );
        }
    }

    #[test]
    #[ignore = "explicit crypto performance harness"]
    fn profile_crypto() {
        let key = [7u8; 32];
        let nonce = aead::nonce_le(1);
        let plain = vec![0x5au8; 16400];
        let mut sealed = vec![0u8; 16400];
        let mut work = vec![0u8; 16400];

        let Ok(selected) = aead::AeadKey::new(&key) else {
            return;
        };
        let ciphertexts: Vec<Vec<u8>> = SIZES
            .iter()
            .map(|&len| {
                let mut out = vec![0u8; len + 16];
                selected.seal(&nonce, &[], &plain[..len], &mut out).ok();
                out
            })
            .collect();
        let idx = |len: usize| SIZES.iter().position(|&l| l == len).unwrap_or(0);
        run(
            "selected",
            &mut |len| {
                black_box(selected.seal(&nonce, &[], black_box(&plain[..len]), &mut sealed)).ok();
            },
            &mut |len| {
                let ct = &ciphertexts[idx(len)];
                work[..ct.len()].copy_from_slice(ct);
                black_box(selected.open_in_place(&nonce, &[], black_box(&mut work[..ct.len()])))
                    .ok();
            },
        );
        {
            use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
            let Ok(unbound) = UnboundKey::new(&CHACHA20_POLY1305, &key) else {
                return;
            };
            let ring_key = LessSafeKey::new(unbound);
            let mut work2 = vec![0u8; 16400];
            let mut rings: Vec<Vec<u8>> = Vec::new();
            for &len in &SIZES {
                let mut buf = plain[..len].to_vec();
                if ring_key
                    .seal_in_place_append_tag(
                        Nonce::assume_unique_for_key([0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
                        Aad::empty(),
                        &mut buf,
                    )
                    .is_err()
                {
                    return;
                }
                rings.push(buf);
            }
            let n = || Nonce::assume_unique_for_key([0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
            run(
                "ring",
                &mut |len| {
                    work2[..len].copy_from_slice(&plain[..len]);
                    black_box(ring_key.seal_in_place_separate_tag(
                        n(),
                        Aad::empty(),
                        black_box(&mut work2[..len]),
                    ))
                    .ok();
                },
                &mut |len| {
                    let ct = &rings[idx(len)];
                    work[..ct.len()].copy_from_slice(ct);
                    black_box(ring_key.open_in_place(
                        n(),
                        Aad::empty(),
                        black_box(&mut work[..ct.len()]),
                    ))
                    .ok();
                },
            );
        }
        #[cfg(ermine_mips_asm)]
        {
            let (otk, mut tag, data) = ([5u32; 16], [0u8; 16], [0u8; 1408]);
            let t = Instant::now();
            for _ in 0..40_000 {
                super::mips_poly::aead_tag(&otk, &[], black_box(&data), &mut tag);
                black_box(&mut tag);
            }
            println!(
                "poly1305_selected ns_per_byte={:.3}",
                t.elapsed().as_nanos() as f64 / (40_000 * data.len()) as f64
            );
        }
        let mut dst = vec![0u8; 1420];
        let t = Instant::now();
        for _ in 0..200_000 {
            dst.copy_from_slice(black_box(&plain[..1420]));
            black_box(&mut dst);
        }
        println!(
            "memcpy_1420 ns_per_byte={:.3}",
            t.elapsed().as_nanos() as f64 / (200_000.0 * 1420.0)
        );
        let secret = super::x25519::StaticSecret::from([9; 32]);
        let public = super::x25519::PublicKey::from(&secret);
        let t = Instant::now();
        for _ in 0..20_000 {
            black_box(super::blake2s::mac16(&key, &[black_box(&plain[..148])]));
        }
        println!(
            "blake2s_mac148_ns_per_op={}",
            t.elapsed().as_nanos() / 20_000
        );
        let t = Instant::now();
        for _ in 0..200 {
            black_box(secret.diffie_hellman(black_box(&public)));
        }
        println!(
            "x25519_us_per_op={:.1}",
            t.elapsed().as_nanos() as f64 / 200_000.0
        );
    }
}
