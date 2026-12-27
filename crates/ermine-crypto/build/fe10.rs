//! Ten-limb X25519 field multiply `ermine_fe10_mul(h, f, g)` and square `ermine_fe10_sq(h, f)`
//! for little-endian `MIPS32r2` (o32). Arguments are `i32[10]` in a0..a2, limbs up to twice the
//! balanced range; `h` is carried and balanced. Constant time.
use std::fmt::Write;

const F: [&str; 10] = [
    "$t0", "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7", "$t8", "$t9",
];
/// `2 * f[i]` for odd `i`, at `i / 2`.
const F2: [&str; 5] = ["$s0", "$s1", "$s2", "$s3", "$s4"];
// s5/s6 hold the carry (lo/hi), s7 the constant 19.
const SAVED: [&str; 9] = [
    "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$fp",
];

#[derive(Clone, Copy)]
enum Operand {
    Reg(&'static str),
    Mem(&'static str, usize),
}
use Operand::{Mem, Reg};

type Plan = [Vec<[Operand; 2]>; 10];

fn odd(i: usize) -> bool {
    i % 2 == 1
}

fn mul_plan() -> Plan {
    let mut plan = Plan::default();
    for i in 0..10 {
        for j in 0..10 {
            let left = if odd(i) && odd(j) { F2[i / 2] } else { F[i] };
            // The stack holds 19 * g.
            let base = if i + j < 10 { "$a2" } else { "$sp" };
            plan[(i + j) % 10].push([Reg(left), Mem(base, 4 * j)]);
        }
    }
    plan
}

/// Stack layout: 2f at 0, 19f at 40, and 38f at 80 for odd limbs.
fn multiples(i: usize) -> Vec<(u32, Operand)> {
    let twice = if odd(i) {
        Reg(F2[i / 2])
    } else {
        Mem("$sp", 4 * i)
    };
    let mut all = vec![(1, Reg(F[i])), (2, twice), (19, Mem("$sp", 40 + 4 * i))];
    if odd(i) {
        all.push((38, Mem("$sp", 80 + 4 * i)));
    }
    all
}

fn cheapest(i: usize, j: usize, factor: u32) -> Option<[Operand; 2]> {
    let mut pairs = Vec::new();
    for (x, y) in [(i, j), (j, i)] {
        for (mx, ox) in multiples(x) {
            for (my, oy) in multiples(y) {
                if mx * my == factor {
                    pairs.push([ox, oy]);
                }
            }
        }
    }
    let loads = |pair: &[Operand; 2]| pair.iter().filter(|o| matches!(o, Mem(..))).count();
    pairs.into_iter().min_by_key(loads)
}

fn sq_plan() -> Plan {
    let mut plan = Plan::default();
    for i in 0..10 {
        for j in i..10 {
            let factor = if i == j { 1 } else { 2 }
                * if odd(i) && odd(j) { 2 } else { 1 }
                * if i + j >= 10 { 19 } else { 1 };
            plan[(i + j) % 10].extend(cheapest(i, j, factor));
        }
    }
    plan
}

struct Asm(String);

impl Asm {
    fn line(&mut self, text: &str) {
        self.0.push_str(text);
        self.0.push('\n');
    }

    fn op(&mut self, mnemonic: &str, operands: &str) {
        let _ = writeln!(self.0, "        {mnemonic:<7} {operands}");
    }

    fn function(
        &mut self,
        name: &str,
        frame: usize,
        plan: &Plan,
        scratch: &[[&'static str; 2]],
        tables: impl FnOnce(&mut Self),
    ) {
        self.line(&format!(
            ".align 2\n.globl {name}\n.type {name},@function\n{name}:"
        ));
        self.op("addiu", &format!("$sp, $sp, -{frame}"));
        for (n, r) in SAVED.iter().enumerate() {
            self.op("sw", &format!("{r}, {}($sp)", frame - 36 + 4 * n));
        }
        self.op("li", "$s7, 19");
        for (i, r) in F.iter().enumerate() {
            self.op("lw", &format!("{r}, {}($a1)", 4 * i));
        }
        for (i, r) in F2.iter().enumerate() {
            self.op("sll", &format!("{r}, {}, 1", F[2 * i + 1]));
        }
        tables(self);
        for (k, terms) in plan.iter().enumerate() {
            self.limb(k, terms, scratch);
        }
        self.wrap();
        for (n, r) in SAVED.iter().enumerate() {
            self.op("lw", &format!("{r}, {}($sp)", frame - 36 + 4 * n));
        }
        self.op("jr", "$ra");
        self.op("addiu", &format!("$sp, $sp, {frame}"));
        self.line(&format!(".size {name}, .-{name}"));
    }

    fn limb(&mut self, k: usize, terms: &[[Operand; 2]], scratch: &[[&'static str; 2]]) {
        let mut loads = vec![Vec::new(); terms.len()];
        let mut regs = Vec::new();
        for (n, pair) in terms.iter().enumerate() {
            let mut free = scratch[n % scratch.len()].into_iter();
            regs.push(pair.map(|o| match o {
                Reg(r) => r,
                Mem(base, offset) => {
                    let r = free.next().unwrap_or_default();
                    loads[n].push(format!("{r}, {offset}({base})"));
                    r
                }
            }));
        }
        if k > 0 {
            self.op("mtlo", "$s5");
            self.op("mthi", "$s6");
        }
        for load in loads.iter().take(2).flatten() {
            self.op("lw", load);
        }
        for (n, [a, b]) in regs.iter().enumerate() {
            for load in loads.get(n + 2).into_iter().flatten() {
                self.op("lw", load);
            }
            let mnemonic = if k == 0 && n == 0 { "mult" } else { "madd" };
            self.op(mnemonic, &format!("{a}, {b}"));
        }
        let (width, half) = if odd(k) { (25, "0x100") } else { (26, "0x200") };
        self.op("mflo", "$v0");
        self.op("mfhi", "$v1");
        self.round(width, half);
        self.op("sw", &format!("$a3, {}($a0)", 4 * k));
        self.op("srl", &format!("$s5, $v0, {width}"));
        self.op("ins", &format!("$s5, $v1, {}, {width}", 32 - width));
        self.op("sra", &format!("$s6, $v1, {width}"));
    }

    /// v1:v0 += half; a3 = the balanced low `width` bits.
    fn round(&mut self, width: usize, half: &str) {
        self.op("lui", &format!("$at, {half}"));
        self.op("addu", "$v0, $v0, $at");
        self.op("sltu", "$a3, $v0, $at");
        self.op("addu", "$v1, $v1, $a3");
        self.op("ext", &format!("$a3, $v0, 0, {width}"));
        self.op("subu", "$a3, $a3, $at");
    }

    fn wrap(&mut self) {
        for (mnemonic, operands) in [
            ("lw", "$v0, 0($a0)"),
            ("sra", "$v1, $v0, 31"),
            ("mtlo", "$v0"),
            ("mthi", "$v1"),
            ("maddu", "$s5, $s7"),
            ("mflo", "$v0"),
            ("mfhi", "$v1"),
            ("mul", "$a3, $s6, $s7"),
            ("addu", "$v1, $v1, $a3"),
        ] {
            self.op(mnemonic, operands);
        }
        self.round(26, "0x200");
        for (mnemonic, operands) in [
            ("sw", "$a3, 0($a0)"),
            ("srl", "$a1, $v0, 26"),
            ("ins", "$a1, $v1, 6, 26"),
            ("lw", "$v0, 4($a0)"),
            ("addu", "$v0, $v0, $a1"),
            ("sw", "$v0, 4($a0)"),
        ] {
            self.op(mnemonic, operands);
        }
    }
}

pub(crate) fn source() -> String {
    let mut asm = Asm(String::new());
    for directive in ["push", "mips32r2", "noreorder", "noat", "nomacro"] {
        asm.line(&format!(".set {directive}"));
    }
    asm.line(".section .text.ermine_fe10,\"ax\",@progbits");
    let scratch = [["$a1", ""], ["$a3", ""], ["$fp", ""]];
    asm.function("ermine_fe10_mul", 80, &mul_plan(), &scratch, |asm| {
        for j in 0..10 {
            asm.op("lw", &format!("$a3, {}($a2)", 4 * j));
            asm.op("mul", "$a3, $a3, $s7");
            asm.op("sw", &format!("$a3, {}($sp)", 4 * j));
        }
    });
    let scratch = [["$a1", "$a2"], ["$a3", "$fp"], ["$v0", "$v1"]];
    asm.function("ermine_fe10_sq", 160, &sq_plan(), &scratch, |asm| {
        for (i, f) in F.iter().enumerate() {
            asm.op("sll", &format!("$a3, {f}, 1"));
            asm.op("sw", &format!("$a3, {}($sp)", 4 * i));
            asm.op("mul", &format!("$a2, {f}, $s7"));
            asm.op("sw", &format!("$a2, {}($sp)", 40 + 4 * i));
            if odd(i) {
                asm.op("sll", "$a2, $a2, 1");
                asm.op("sw", &format!("$a2, {}($sp)", 80 + 4 * i));
            }
        }
    });
    asm.line(".set pop");
    asm.0
}
