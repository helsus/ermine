//! MIPS Poly1305 using the 32-bit-limb MIT-licensed `WireGuard` zinc kernel.
#![allow(unsafe_code)]
use core::arch::global_asm;
use zeroize::Zeroize;
global_asm!(include_str!("mips/poly1305_32.S"), options(raw));
unsafe extern "C" {
    fn ermine_poly32_init(state: *mut u32, key: *const u8);
    fn ermine_poly32_blocks(state: *mut u32, input: *const u8, bytes: usize, hibit: u32);
    fn ermine_poly32_emit(state: *const u32, out: *mut u8, pad: *const u8);
}
/// RFC 8439 AEAD tag into `out`; `otk` is `ChaCha20` block 0, its first 32 bytes give r and s.
#[allow(clippy::inline_always)] // Keep assembly state in the caller.
#[inline(always)]
pub(crate) fn aead_tag(otk: &[u32; 16], aad: &[u8], data: &[u8], out: &mut [u8; 16]) {
    let mut state = core::mem::MaybeUninit::<[u32; 10]>::uninit();
    // SAFETY: the kernel writes all ten words; `otk` has 32 readable bytes.
    unsafe { ermine_poly32_init(state.as_mut_ptr().cast(), otk.as_ptr().cast()) };
    // SAFETY: init wrote all ten words.
    let state = unsafe { state.assume_init_mut() };
    if !aad.is_empty() {
        let whole = aad.len() & !15;
        blocks(state, &aad[..whole]);
        if whole < aad.len() {
            words(state, &padded(&aad[whole..]));
        }
    }
    let whole = data.len() & !15;
    blocks(state, &data[..whole]);
    let [a0, a1] = len_words(aad.len());
    let [d0, d1] = len_words(data.len());
    if whole == data.len() {
        words(state, &[a0, a1, d0, d1]);
    } else {
        let [t0, t1, t2, t3] = padded(&data[whole..]);
        words(state, &[t0, t1, t2, t3, a0, a1, d0, d1]);
    }
    // SAFETY: `state` as above; `out` has 16 writable bytes, `otk[4..]` 16 readable.
    unsafe { ermine_poly32_emit(state.as_ptr(), out.as_mut_ptr(), otk[4..].as_ptr().cast()) };
    state.zeroize();
}

#[inline]
fn padded(tail: &[u8]) -> [u32; 4] {
    let mut w = [0u32; 4];
    for (i, b) in tail.iter().take(16).enumerate() {
        w[i / 4] |= u32::from(*b) << (8 * (i % 4));
    }
    w
}

#[allow(clippy::cast_possible_truncation)] // splits a u64 into its halves
fn len_words(n: usize) -> [u32; 2] {
    let n = n as u64;
    [n as u32, (n >> 32) as u32]
}

fn words(state: &mut [u32; 10], w: &[u32]) {
    super::mips::note();
    // SAFETY: `w` holds `4 * w.len()` bytes, read as whole blocks.
    unsafe { ermine_poly32_blocks(state.as_mut_ptr(), w.as_ptr().cast(), 4 * w.len(), 1) };
}

fn blocks(state: &mut [u32; 10], data: &[u8]) {
    super::mips::note();
    // SAFETY: the kernel rounds down to whole blocks and permits unaligned input.
    unsafe { ermine_poly32_blocks(state.as_mut_ptr(), data.as_ptr(), data.len(), 1) };
}

#[cfg(test)]
mod tests {
    use crate::tests::hex;
    use poly1305::{Poly1305, universal_hash::KeyInit};

    fn init(key: &[u8; 32]) -> [u32; 10] {
        let mut state = [0; 10];
        // SAFETY: fixed-size live buffers.
        unsafe { super::ermine_poly32_init(state.as_mut_ptr(), key.as_ptr()) };
        state
    }

    fn emit(state: &[u32; 10], key: &[u8; 32]) -> [u8; 16] {
        let mut out = [0; 16];
        // SAFETY: fixed-size live buffers; the pad is the second half of `key`.
        unsafe { super::ermine_poly32_emit(state.as_ptr(), out.as_mut_ptr(), key[16..].as_ptr()) };
        out
    }

    fn mac(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
        let mut state = init(key);
        super::blocks(&mut state, data);
        emit(&state, key)
    }

    #[test]
    fn rfc8439_a3_boundary_vectors() {
        assert_eq!(mac(&[0; 32], &[0; 64]), [0; 16]);
        let mut key = [0; 32];
        key[0] = 2;
        assert_eq!(
            mac(&key, &[0xff; 16]).to_vec(),
            hex("03000000000000000000000000000000")
        );
        let mut key = [0; 32];
        key[0] = 2;
        key[16..].fill(0xff);
        let mut msg = [0; 16];
        msg[0] = 2;
        assert_eq!(
            mac(&key, &msg).to_vec(),
            hex("03000000000000000000000000000000")
        );
        let r = |b: &[u8]| {
            let mut key = [0; 32];
            key[..b.len()].copy_from_slice(b);
            key
        };
        let r10 = r(&[1, 0, 0, 0, 0, 0, 0, 0, 4]);
        for (key, text, tag) in [
            (
                r(&[1]),
                "ffffffffffffffffffffffffffffffff f0ffffffffffffffffffffffffffffff
                 11000000000000000000000000000000",
                "05000000000000000000000000000000",
            ),
            (
                r(&[1]),
                "ffffffffffffffffffffffffffffffff fbfefefefefefefefefefefefefefefe
                 01010101010101010101010101010101",
                "00000000000000000000000000000000",
            ),
            (
                r(&[2]),
                "fdffffffffffffffffffffffffffffff",
                "faffffffffffffffffffffffffffffff",
            ),
            (
                r10,
                "e33594d7505e43b90000000000000000 3394d7505e4379cd0100000000000000
                 00000000000000000000000000000000 01000000000000000000000000000000",
                "14000000000000005500000000000000",
            ),
            (
                r10,
                "e33594d7505e43b90000000000000000 3394d7505e4379cd0100000000000000
                 00000000000000000000000000000000",
                "13000000000000000000000000000000",
            ),
        ] {
            assert_eq!(mac(&key, &hex(text)).to_vec(), hex(tag), "{tag}");
        }
    }

    #[test]
    fn carries_between_words_match_the_reference() {
        const DELTAS: [u32; 8] = [0, 1, 2, u32::MAX, 0, 1, 3, 1 << 31];
        let mut seed = 0x2545_f491u32;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for round in 0..6000u32 {
            let mut key: [u8; 32] = std::array::from_fn(|_| next() as u8);
            if round % 5 == 0 {
                key[..16].fill(0xff);
            }
            let blocks = 1 + (round % 4) as usize;
            let mut data: Vec<u8> = (0..(blocks + 3) * 16).map(|_| next() as u8).collect();
            for extra in 0..2 {
                let at = (blocks + extra) * 16;
                let mut state = init(&key);
                super::blocks(&mut state, &data[..at]);
                for word in 0..4 {
                    let delta = DELTAS[(round >> (3 * word + extra)) as usize & 7];
                    let mut m = (!state[5 + word]).wrapping_add(delta);
                    if word == 0 && round % 7 == 3 {
                        m = m.wrapping_sub(state[4]);
                    }
                    data[at + 4 * word..][..4].copy_from_slice(&m.to_le_bytes());
                }
            }
            let want: [u8; 16] = Poly1305::new(&key.into()).compute_unpadded(&data).into();
            for split in [0, blocks * 16, (blocks + 1) * 16] {
                let mut state = init(&key);
                super::blocks(&mut state, &data[..split]);
                super::blocks(&mut state, &data[split..]);
                assert_eq!(emit(&state, &key), want, "round={round} split={split}");
            }
        }
    }
}
