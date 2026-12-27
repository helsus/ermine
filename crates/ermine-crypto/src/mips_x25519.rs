//! X25519 (RFC 7748) ladder in ten signed 25.5-bit limbs; assembly multiplies and squares.
#![allow(
    clippy::cast_possible_truncation, // limb arithmetic
    clippy::many_single_char_names, // names follow ref10
    clippy::similar_names,
    clippy::inline_always // the carry chain must inline
)]
use zeroize::Zeroize;

type Fe = [i32; 10];
const WIDTH: [u32; 10] = [26, 25, 26, 25, 26, 25, 26, 25, 26, 25];
const OFFSET: [usize; 10] = [0, 26, 51, 77, 102, 128, 153, 179, 204, 230];

fn load(bytes: &[u8; 32]) -> Fe {
    let mut padded = [0u8; 40];
    padded[..32].copy_from_slice(bytes);
    padded[31] &= 127;
    let mut f = [0; 10];
    for i in 0..10 {
        let o = OFFSET[i];
        let mut word = [0u8; 8];
        word.copy_from_slice(&padded[o / 8..o / 8 + 8]);
        let v = u64::from_le_bytes(word) >> (o % 8);
        f[i] = (v & ((1 << WIDTH[i]) - 1)) as i32;
    }
    f
}

#[inline(always)]
fn carry(h: [i64; 10]) -> Fe {
    let [
        mut h0,
        mut h1,
        mut h2,
        mut h3,
        mut h4,
        mut h5,
        mut h6,
        mut h7,
        mut h8,
        mut h9,
    ] = h;
    macro_rules! step {
        ($lo:ident, $hi:ident, $w:expr) => {
            let c = ($lo + (1 << ($w - 1))) >> $w;
            $hi += c;
            $lo -= c << $w;
        };
    }
    step!(h0, h1, 26);
    step!(h4, h5, 26);
    step!(h1, h2, 25);
    step!(h5, h6, 25);
    step!(h2, h3, 26);
    step!(h6, h7, 26);
    step!(h3, h4, 25);
    step!(h7, h8, 25);
    step!(h4, h5, 26);
    step!(h8, h9, 26);
    let c = (h9 + (1 << 24)) >> 25;
    h0 += c * 19;
    h9 -= c << 25;
    step!(h0, h1, 26);
    [
        h0 as i32, h1 as i32, h2 as i32, h3 as i32, h4 as i32, h5 as i32, h6 as i32, h7 as i32,
        h8 as i32, h9 as i32,
    ]
}

fn mul(f: &Fe, g: &Fe) -> Fe {
    let mut h = [0i32; 10];
    crate::mips::fe10_mul(&mut h, f, g);
    h
}

fn sq(f: &Fe) -> Fe {
    let mut h = [0i32; 10];
    crate::mips::fe10_sq(&mut h, f);
    h
}

fn add(f: &Fe, g: &Fe) -> Fe {
    std::array::from_fn(|i| f[i] + g[i])
}

fn sub(f: &Fe, g: &Fe) -> Fe {
    std::array::from_fn(|i| f[i] - g[i])
}

fn mul_a24(f: &Fe) -> Fe {
    carry(std::array::from_fn(|i| i64::from(f[i]) * 121_665))
}

fn sq_n(f: &Fe, n: u32) -> Fe {
    let mut r = *f;
    for _ in 0..n {
        r = sq(&r);
    }
    r
}

fn invert(z: &Fe) -> Fe {
    let z2 = sq(z);
    let z9 = mul(&sq_n(&z2, 2), z);
    let z11 = mul(&z9, &z2);
    let z2_5_0 = mul(&sq(&z11), &z9);
    let z2_10_0 = mul(&sq_n(&z2_5_0, 5), &z2_5_0);
    let z2_20_0 = mul(&sq_n(&z2_10_0, 10), &z2_10_0);
    let z2_40_0 = mul(&sq_n(&z2_20_0, 20), &z2_20_0);
    let z2_50_0 = mul(&sq_n(&z2_40_0, 10), &z2_10_0);
    let z2_100_0 = mul(&sq_n(&z2_50_0, 50), &z2_50_0);
    let z2_200_0 = mul(&sq_n(&z2_100_0, 100), &z2_100_0);
    let z2_250_0 = mul(&sq_n(&z2_200_0, 50), &z2_50_0);
    mul(&sq_n(&z2_250_0, 5), &z11)
}

fn cswap(a: &mut Fe, b: &mut Fe, bit: i32) {
    let mask = -bit;
    for i in 0..10 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

fn to_bytes(f: &Fe) -> [u8; 32] {
    let mut h = f.map(i64::from);
    let mut q = (19 * h[9] + (1 << 24)) >> 25;
    for i in 0..10 {
        q = (h[i] + q) >> WIDTH[i];
    }
    h[0] += 19 * q;
    for i in 0..9 {
        let c = h[i] >> WIDTH[i];
        h[i + 1] += c;
        h[i] -= c << WIDTH[i];
    }
    h[9] &= (1 << 25) - 1;
    let mut out = [0u8; 32];
    let (mut acc, mut bits, mut pos) = (0u64, 0u32, 0);
    for i in 0..10 {
        acc |= h[i].cast_unsigned() << bits;
        bits += WIDTH[i];
        while bits >= 8 && pos < 32 {
            out[pos] = acc as u8;
            acc >>= 8;
            bits -= 8;
            pos += 1;
        }
    }
    if pos < 32 {
        out[pos] = acc as u8;
    }
    out
}

pub(crate) fn ladder(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 0xf8;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = load(u);
    let mut x2: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut z2: Fe = [0; 10];
    let mut x3 = x1;
    let mut z3: Fe = x2;
    let mut swap = 0;
    for t in (0..255).rev() {
        let bit = i32::from((k[t / 8] >> (t % 8)) & 1);
        swap ^= bit;
        cswap(&mut x2, &mut x3, swap);
        cswap(&mut z2, &mut z3, swap);
        swap = bit;
        let a = add(&x2, &z2);
        let aa = sq(&a);
        let b = sub(&x2, &z2);
        let bb = sq(&b);
        let e = sub(&aa, &bb);
        let c = add(&x3, &z3);
        let d = sub(&x3, &z3);
        let da = mul(&d, &a);
        let cb = mul(&c, &b);
        x3 = sq(&add(&da, &cb));
        z3 = mul(&x1, &sq(&sub(&da, &cb)));
        x2 = mul(&aa, &bb);
        z2 = mul(&e, &add(&aa, &mul_a24(&e)));
    }
    cswap(&mut x2, &mut x3, swap);
    cswap(&mut z2, &mut z3, swap);
    let out = to_bytes(&mul(&x2, &invert(&z2)));
    k.zeroize();
    out
}
