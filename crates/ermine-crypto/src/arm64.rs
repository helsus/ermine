//! Internet checksum for the packet path on little-endian `AArch64`: NEON pairwise adds.
#![allow(
    unsafe_code, // raw vector loads and stores
    clippy::cast_possible_truncation,
    clippy::inline_always,
    clippy::many_single_char_names,
    unsafe_op_in_unsafe_fn
)]

const SUM_MIN: usize = 32;
// Sixteen-bit pairs of this many bytes cannot overflow the 32-bit lanes.
const SUM_MAX: usize = 1 << 18;

/// Sums `chunks` 16-byte chunks at `src`, copying to `dst` when `COPY`; at most `SUM_MAX / 16`.
#[inline(always)]
unsafe fn sum_chunks<const COPY: bool>(dst: *mut u8, src: *const u8, chunks: usize) -> u32 {
    use core::arch::aarch64::{
        vaddlvq_u32, vaddq_u32, vdupq_n_u32, vld1q_u8, vpadalq_u16, vreinterpretq_u16_u8, vst1q_u8,
    };
    let (mut a, mut b) = (vdupq_n_u32(0), vdupq_n_u32(0));
    let mut i = 0;
    while i + 2 <= chunks {
        let (x, y) = (vld1q_u8(src.add(16 * i)), vld1q_u8(src.add(16 * i + 16)));
        if COPY {
            vst1q_u8(dst.add(16 * i), x);
            vst1q_u8(dst.add(16 * i + 16), y);
        }
        a = vpadalq_u16(a, vreinterpretq_u16_u8(x));
        b = vpadalq_u16(b, vreinterpretq_u16_u8(y));
        i += 2;
    }
    if i < chunks {
        let x = vld1q_u8(src.add(16 * i));
        if COPY {
            vst1q_u8(dst.add(16 * i), x);
        }
        a = vpadalq_u16(a, vreinterpretq_u16_u8(x));
    }
    let wide = vaddlvq_u32(vaddq_u32(a, b));
    ((wide & 0xffff) + ((wide >> 16) & 0xffff) + (wide >> 32)) as u32
}

#[inline]
pub fn checksum_words(bytes: &[u8]) -> Option<(u32, &[u8])> {
    if bytes.len() < SUM_MIN || bytes.len() > SUM_MAX {
        return None;
    }
    let (body, rest) = bytes.split_at(bytes.len() & !15);
    // SAFETY: `body` is `body.len() / 16` chunks; nothing is written without `COPY`.
    let sum = unsafe { sum_chunks::<false>(core::ptr::null_mut(), body.as_ptr(), body.len() / 16) };
    Some((sum, rest))
}

#[inline]
pub fn copy_checksum_words<'a>(dst: &mut [u8], src: &'a [u8]) -> Option<(u32, &'a [u8])> {
    if dst.len() != src.len() || src.len() < SUM_MIN || src.len() > SUM_MAX {
        return None;
    }
    let len = src.len();
    let whole = len & !15;
    // SAFETY: both hold `whole` bytes; `&mut` rules out overlap.
    let sum = unsafe { sum_chunks::<true>(dst.as_mut_ptr(), src.as_ptr(), whole / 16) };
    // The tail goes as the last 16 bytes, over the end of the body: no call for 0..15 bytes.
    if let (Some((_, from)), Some((_, to))) = (
        src.split_last_chunk::<16>(),
        dst.split_last_chunk_mut::<16>(),
    ) {
        *to = *from;
    }
    Some((sum, &src[whole..]))
}

#[cfg(test)]
mod tests {
    fn oracle(b: &[u8]) -> u32 {
        let mut sum = 0u64;
        for pair in b.chunks(2) {
            sum += u64::from(u16::from_ne_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u32
    }

    fn finish((mut sum, rest): (u32, &[u8])) -> u32 {
        sum += oracle(rest);
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum
    }

    #[test]
    fn checksum_bodies_match_the_word_sum() {
        let data: Vec<u8> = (0..70_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        let lens = (32..200).chain([1400, 1448, 4095, 4096, 65_535, 65_536, 69_990]);
        for (i, len) in lens.enumerate() {
            let from = i % 5;
            let src = &data[from..from + len];
            let want = oracle(src);
            assert_eq!(
                finish(super::checksum_words(src).unwrap()),
                want,
                "len {len}"
            );
            let mut dst = vec![0xa5u8; len + 2];
            let got = super::copy_checksum_words(&mut dst[1..=len], src).unwrap();
            assert_eq!(finish(got), want, "copy len {len}");
            assert_eq!(&dst[1..=len], src, "copied len {len}");
            assert_eq!((dst[0], dst[len + 1]), (0xa5, 0xa5), "bounds len {len}");
        }
        let ones = vec![0xffu8; super::SUM_MAX + 1];
        assert_eq!(finish(super::checksum_words(&ones[1..]).unwrap()), 0xffff);
        assert!(super::checksum_words(&ones[..31]).is_none());
        assert!(super::checksum_words(&ones).is_none());
        assert!(super::copy_checksum_words(&mut [0u8; 40], &ones[..41]).is_none());
    }
}
