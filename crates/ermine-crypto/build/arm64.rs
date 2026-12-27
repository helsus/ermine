//! Generates the `AArch64` ChaCha20-Poly1305 kernels.
//!
//! The kernels run four `ChaCha20` blocks with one state word per register, add blocks with one row
//! per register, and put scalar Poly1305 (radix 2^64) between the NEON instructions. A list
//! scheduler orders each body with the timings of a CPU. To tune for another, add its `Timings`.
//!
//! - `ermine_chachaBh(state, key, -, ctr, src, dst)`: block `ctr` gives 32 bytes to `key`, the
//!   next B - 1 blocks XOR `src` into `dst`.
//! - `ermine_chachaBm(state, poly, mac, ctr, src, dst, n)`: B blocks XOR `src` into `dst`, and
//!   Poly1305 absorbs `n` <= 24 blocks at `mac`. All 24 slots run: past `n` they keep h and read
//!   the last block again, so `mac` must be readable for 16 bytes even when `n` is 0.
//! - `ermine_chacha6_M`: the same with exactly M blocks at `mac`.
//!
//! `mac` may overlap `src` and `dst`: it is read first.
use std::collections::HashMap;

type Reg = &'static str;

#[derive(Clone, Copy, PartialEq)]
enum Unit {
    Neon,
    Shift,
    Alu,
    Mul,
    Umulh,
    Load,
    Store,
}

struct Timing {
    /// Cycles until the result is ready.
    latency: usize,
    /// The pipes that run it, below `PIPES`.
    pipes: &'static [usize],
    /// The cycles it holds one.
    hold: usize,
}

const fn timing(latency: usize, pipes: &'static [usize], hold: usize) -> Timing {
    Timing {
        latency,
        pipes,
        hold,
    }
}

const PIPES: usize = 8;

/// What the scheduler of the `AArch64` kernels knows about a CPU.
struct Timings {
    neon: Timing,
    shift: Timing,
    alu: Timing,
    mul: Timing,
    umulh: Timing,
    load: Timing,
    store: Timing,
    /// Latency of a `usra` result, except into another shift.
    accumulate: usize,
    /// Instructions a cycle.
    issue: u8,
    /// The NEON instructions a cycle that measured best, for each of `KERNELS`.
    rates: [f64; 10],
}

/// Measured on a KN-1812.
const CORTEX_A73: Timings = Timings {
    neon: timing(3, &[0, 1], 1),
    shift: timing(3, &[1], 1),
    alu: timing(1, &[2, 3], 1),
    mul: timing(5, &[4], 2),
    umulh: timing(6, &[4], 4),
    load: timing(4, &[5], 1),
    store: timing(1, &[6], 1),
    accumulate: 4,
    issue: 2,
    rates: [2.0, 1.4, 2.0, 1.4, 1.2, 1.0, 1.0, 1.4, 1.4, 1.6],
};

impl Unit {
    fn timing(self, cpu: &Timings) -> &Timing {
        match self {
            Unit::Neon => &cpu.neon,
            Unit::Shift => &cpu.shift,
            Unit::Alu => &cpu.alu,
            Unit::Mul => &cpu.mul,
            Unit::Umulh => &cpu.umulh,
            Unit::Load => &cpu.load,
            Unit::Store => &cpu.store,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mem {
    /// Only registers, the state, or the key.
    Private,
    Mac,
    Src,
    Dst,
}

struct Op {
    asm: String,
    dst: Vec<Reg>,
    src: Vec<Reg>,
    unit: Unit,
    mem: Mem,
}

fn op(unit: Unit, asm: String, dst: &[Reg], src: &[Reg]) -> Op {
    let (dst, src) = (dst.to_vec(), src.to_vec());
    Op {
        asm,
        dst,
        src,
        unit,
        mem: Mem::Private,
    }
}

fn mem(mem: Mem, asm: String, dst: &[Reg], src: &[Reg]) -> Op {
    let unit = if mem == Mem::Dst {
        Unit::Store
    } else {
        Unit::Load
    };
    Op {
        mem,
        ..op(unit, asm, dst, src)
    }
}

const V: [Reg; 32] = [
    "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14",
    "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27",
    "v28", "v29", "v30", "v31",
];
const STATE: Reg = "x0";
const POLY: Reg = "x1";
const MAC: Reg = "x2";
const SRC: Reg = "x4";
const DST: Reg = "x5";
const N: Reg = "x6";
const H0: Reg = "x7";
const H1: Reg = "x8";
const H2: Reg = "x9";
const R0: Reg = "x10";
const R1: Reg = "x11";
const S1: Reg = "x12";
const U0: Reg = "x13";
const U1: Reg = "x14";
const U2: Reg = "x15";
const D0: Reg = "x16";
const D1: Reg = "x17";
const D2: Reg = "x19";
const T0: Reg = "x20";
const T1: Reg = "x21";
const ONE: Reg = "x22";
const FLAGS: Reg = "nzcv";

fn num(r: Reg) -> &'static str {
    &r[1..]
}

/// An add or subtract; `carry` is whether it reads and writes the flags.
fn add(name: &str, d: Reg, x: Reg, y: Reg, carry: (bool, bool)) -> Op {
    let mut src = vec![x];
    if y != "xzr" && !y.starts_with('#') {
        src.push(y);
    }
    if carry.0 {
        src.push(FLAGS);
    }
    let dst: &[Reg] = if carry.1 { &[d, FLAGS] } else { &[d] };
    op(Unit::Alu, format!("{name} {d}, {x}, {y}"), dst, &src)
}

/// h = (h + block + 2^128) * r, partly reduced. A counted block takes the new h while N lasts, and
/// advances MAC while more blocks follow.
fn poly_block(counted: bool) -> Vec<Op> {
    const OUT: (bool, bool) = (false, true);
    const IN: (bool, bool) = (true, false);
    const BOTH: (bool, bool) = (true, true);
    let mul = |d, x, y| op(Unit::Mul, format!("mul {d}, {x}, {y}"), &[d], &[x, y]);
    let umulh = |d, x, y| op(Unit::Umulh, format!("umulh {d}, {x}, {y}"), &[d], &[x, y]);
    let alu = |asm, d, src: &[Reg]| op(Unit::Alu, asm, &[d], src);
    let (u, e) = if counted {
        ([U0, U1, U2], [D0, D1, D2])
    } else {
        ([H0, H1, H2], [H0, H1, H2])
    };
    let load = if counted {
        mem(
            Mem::Mac,
            format!("ldp {T0}, {T1}, [{MAC}]"),
            &[T0, T1],
            &[MAC],
        )
    } else {
        let asm = format!("ldp {T0}, {T1}, [{MAC}], #16");
        mem(Mem::Mac, asm, &[T0, T1, MAC], &[MAC])
    };
    let mut ops = vec![
        load,
        add("adds", u[0], H0, T0, OUT),
        add("adcs", u[1], H1, T1, BOTH),
        add("adc", u[2], H2, ONE, IN),
        mul(D0, u[0], R0),
        umulh(D1, u[0], R0),
        mul(T0, u[1], S1),
        umulh(T1, u[1], S1),
        add("adds", D0, D0, T0, OUT),
        add("adc", D1, D1, T1, IN),
        mul(T0, u[0], R1),
        umulh(D2, u[0], R1),
        add("adds", D1, D1, T0, OUT),
        add("adc", D2, D2, "xzr", IN),
        mul(T0, u[1], R0),
        umulh(T1, u[1], R0),
        add("adds", D1, D1, T0, OUT),
        add("adc", D2, D2, T1, IN),
        mul(T0, u[2], S1),
        mul(T1, u[2], R0),
        add("adds", D1, D1, T0, OUT),
        add("adc", D2, D2, T1, IN),
        // Bits from 2^130 up come back times 5.
        alu(format!("and {T0}, {D2}, #-4"), T0, &[D2]),
        alu(format!("add {T0}, {T0}, {D2}, lsr #2"), T0, &[T0, D2]),
        alu(format!("and {}, {D2}, #3", e[2]), e[2], &[D2]),
        add("adds", e[0], D0, T0, OUT),
        add("adcs", e[1], D1, "xzr", BOTH),
        add("adc", e[2], e[2], "xzr", IN),
    ];
    if counted {
        let select = |d, x, y, cc| {
            let asm = format!("csel {d}, {x}, {y}, {cc}");
            alu(asm, d, &[x, y, FLAGS])
        };
        ops.extend([
            add("subs", N, N, "#1", OUT),
            select(H0, D0, H0, "ge"),
            select(H1, D1, H1, "ge"),
            select(H2, D2, H2, "ge"),
            alu(format!("add {T0}, {MAC}, #16"), T0, &[MAC]),
            select(MAC, T0, MAC, "gt"),
        ]);
    }
    ops
}

/// The register of each state word (vertical blocks) and row (horizontal blocks). A rotate lands in
/// the next free register and renames its slot.
struct Slots {
    reg: Vec<Reg>,
    free: Vec<Reg>,
    /// Also rename for `rev32` and `ext`: the kernels of rows alone have registers to spare.
    rename_moves: bool,
}

impl Slots {
    fn new(vertical: usize, horizontal: usize) -> Self {
        let (reg, free) = V.split_at(4 * vertical + 4 * horizontal);
        Self {
            reg: reg.to_vec(),
            free: free.to_vec(),
            rename_moves: vertical == 0,
        }
    }

    /// Moves slot `x` to a free register: the new and the old one.
    fn fresh(&mut self, x: usize) -> (Reg, Reg) {
        let old = self.reg[x];
        self.reg[x] = std::mem::replace(&mut self.free[0], old);
        self.free.rotate_left(1);
        (self.reg[x], old)
    }

    fn moved(&mut self, x: usize) -> (Reg, Reg) {
        if self.rename_moves {
            self.fresh(x)
        } else {
            (self.reg[x], self.reg[x])
        }
    }

    fn rotate(&mut self, x: usize, n: usize) -> Vec<Op> {
        if n == 16 {
            let (t, r) = self.moved(x);
            let asm = format!("rev32 {t}.8h, {r}.8h");
            return vec![op(Unit::Neon, asm, &[t], &[r])];
        }
        let (t, r) = self.fresh(x);
        let shl = format!("shl {t}.4s, {r}.4s, #{n}");
        let usra = format!("usra {t}.4s, {r}.4s, #{}", 32 - n);
        vec![
            op(Unit::Shift, shl, &[t], &[r]),
            op(Unit::Shift, usra, &[t], &[t, r]),
        ]
    }

    fn ext(&mut self, x: usize, bytes: usize) -> Op {
        let (t, r) = self.moved(x);
        let asm = format!("ext {t}.16b, {r}.16b, {r}.16b, #{bytes}");
        op(Unit::Neon, asm, &[t], &[r])
    }

    /// The quarter rounds of `q`, step by step: a += b; d ^= a; d <<<= n.
    fn quarters(&mut self, q: &[[usize; 4]], body: &mut Vec<Op>) {
        for (a, b, d, n) in [(0, 1, 3, 16), (2, 3, 1, 12), (0, 1, 3, 8), (2, 3, 1, 7)] {
            for slots in q {
                let (x, y, z) = (self.reg[slots[a]], self.reg[slots[b]], self.reg[slots[d]]);
                body.push(add4(x, y));
                body.push(eor(z, x));
                body.extend(self.rotate(slots[d], n));
            }
        }
    }

    fn spare(&self) -> Vec<Reg> {
        V.into_iter().filter(|r| !self.reg.contains(r)).collect()
    }
}

fn add4(x: Reg, y: Reg) -> Op {
    op(
        Unit::Neon,
        format!("add {x}.4s, {x}.4s, {y}.4s"),
        &[x],
        &[x, y],
    )
}

fn eor(x: Reg, y: Reg) -> Op {
    op(
        Unit::Neon,
        format!("eor {x}.16b, {x}.16b, {y}.16b"),
        &[x],
        &[x, y],
    )
}

/// Dependencies as (operation, latency), for each operation.
fn dependencies(ops: &[Op], cpu: &Timings) -> Vec<Vec<(usize, usize)>> {
    let mut preds = vec![Vec::new(); ops.len()];
    let mut writer: HashMap<Reg, usize> = HashMap::new();
    let mut readers: HashMap<Reg, Vec<usize>> = HashMap::new();
    let (mut last_mac, mut src_loads) = (None, Vec::new());
    for (i, o) in ops.iter().enumerate() {
        for r in &o.src {
            if let Some(&w) = writer.get(r) {
                let p = &ops[w];
                let usra = p.unit == Unit::Shift && p.src.len() == 2;
                let latency = if *r == FLAGS {
                    1
                } else if usra && o.unit != Unit::Shift {
                    cpu.accumulate
                } else {
                    p.unit.timing(cpu).latency
                };
                preds[i].push((w, latency));
            }
            readers.entry(r).or_default().push(i);
        }
        for r in &o.dst {
            let read = readers.remove(r).unwrap_or_default();
            preds[i].extend(read.into_iter().filter(|&p| p != i).map(|p| (p, 0)));
            if let Some(w) = writer.insert(r, i) {
                preds[i].push((w, 1));
            }
        }
        match o.mem {
            Mem::Private => {}
            Mem::Mac => last_mac = Some(i),
            Mem::Src => src_loads.push(i),
            Mem::Dst => preds[i].extend(last_mac.iter().chain(&src_loads).map(|&p| (p, 1))),
        }
    }
    preds
}

/// List scheduling: `cpu.issue` instructions a cycle, `rate` of them NEON on average.
fn schedule<'a>(ops: &'a [Op], cpu: &Timings, rate: f64) -> Vec<&'a Op> {
    let preds = dependencies(ops, cpu);
    let mut succs = vec![Vec::new(); ops.len()];
    for (i, p) in preds.iter().enumerate() {
        for &(p, latency) in p {
            succs[p].push((i, latency));
        }
    }
    let mut priority = vec![0; ops.len()];
    for i in (0..ops.len()).rev() {
        let after = succs[i].iter().map(|&(s, latency)| latency + priority[s]);
        priority[i] = after
            .max()
            .unwrap_or(0)
            .max(ops[i].unit.timing(cpu).latency);
    }
    let mut left: Vec<usize> = preds.iter().map(Vec::len).collect();
    let mut ready = vec![0; ops.len()];
    let mut available: Vec<usize> = (0..ops.len()).filter(|&i| left[i] == 0).collect();
    let (mut busy, mut tokens, mut out) = ([0; PIPES], 0.0f64, Vec::with_capacity(ops.len()));
    let mut cycle = 0;
    while out.len() < ops.len() {
        let mut issued = 0;
        tokens = (tokens + rate).min(f64::from(cpu.issue));
        available.sort_by_key(|&i| (std::cmp::Reverse(priority[i]), i));
        for i in available.clone() {
            if issued == cpu.issue {
                break;
            }
            let unit = ops[i].unit;
            let neon = matches!(unit, Unit::Neon | Unit::Shift);
            let Timing { pipes, hold, .. } = unit.timing(cpu);
            let Some(&pipe) = pipes.iter().find(|&&p| busy[p] <= cycle) else {
                continue;
            };
            if ready[i] > cycle || (neon && tokens < 1.0) {
                continue;
            }
            if neon {
                tokens -= 1.0;
            }
            busy[pipe] = cycle + hold;
            issued += 1;
            out.push(&ops[i]);
            available.retain(|&j| j != i);
            for &(s, latency) in &succs[i] {
                ready[s] = ready[s].max(cycle + latency);
                left[s] -= 1;
                if left[s] == 0 {
                    available.push(s);
                }
            }
        }
        cycle += 1;
    }
    out
}

#[derive(Clone, Copy)]
enum Kind {
    Head,
    Counted(usize),
    Exact(usize),
}

struct Kernel {
    /// Blocks with a state word per register, 0 or 4, and then blocks with a row per register.
    vertical: usize,
    horizontal: usize,
    kind: Kind,
    slots: Slots,
}

impl Kernel {
    fn mac(&self) -> usize {
        match self.kind {
            Kind::Head => 0,
            Kind::Counted(n) | Kind::Exact(n) => n,
        }
    }

    fn head(&self) -> bool {
        matches!(self.kind, Kind::Head)
    }

    /// The first slot of horizontal block `j`.
    fn row(&self, j: usize) -> usize {
        4 * self.vertical + 4 * j
    }

    /// A scratch register, and its 32-bit name.
    fn scratch(&self) -> (Reg, &'static str) {
        if self.head() {
            ("x9", "w9")
        } else {
            (T0, "w20")
        }
    }

    fn rounds(&mut self) -> Vec<Op> {
        const COLUMNS: [[usize; 4]; 4] =
            [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15]];
        const DIAGONALS: [[usize; 4]; 4] =
            [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]];
        let counted = matches!(self.kind, Kind::Counted(_));
        let mut body = Vec::new();
        let mut left = self.mac();
        for half in 0..20 {
            let diagonal = half % 2 == 1;
            let words = if diagonal { DIAGONALS } else { COLUMNS };
            let mut q = words[..self.vertical].to_vec();
            q.extend((0..self.horizontal).map(|j| [0, 1, 2, 3].map(|r| self.row(j) + r)));
            self.slots.quarters(&q, &mut body);
            // Row b stays: its last write feeds the next half round at once.
            let (a, c) = if diagonal { (4, 12) } else { (12, 4) };
            for j in 0..self.horizontal {
                for (r, bytes) in [(0, a), (2, c), (3, 8)] {
                    body.push(self.slots.ext(self.row(j) + r, bytes));
                }
            }
            let here = left.div_ceil(20 - half);
            for _ in 0..here {
                body.extend(poly_block(counted));
            }
            left -= here;
        }
        body
    }

    /// XORs 16 bytes of `src` into `w` and stores them, or stores a key row unmixed.
    fn output(&self, block: usize, row: usize, w: Reg, tmp: Reg, body: &mut Vec<Op>) {
        let q = num(w);
        if self.head() && block == 0 {
            let asm = format!("str q{q}, [{POLY}, #{}]", 16 * row);
            body.push(op(Unit::Store, asm, &[], &[w]));
            return;
        }
        let at = 64 * (block - usize::from(self.head())) + 16 * row;
        let load = format!("ldr q{}, [{SRC}, #{at}]", num(tmp));
        body.push(mem(Mem::Src, load, &[tmp], &[]));
        body.push(eor(w, tmp));
        let store = format!("str q{q}, [{DST}, #{at}]");
        body.push(mem(Mem::Dst, store, &[], &[w]));
    }

    /// Adds the input to the vertical blocks, transposing them into rows.
    fn finish_vertical(&self, body: &mut Vec<Op>) {
        let sp = self.slots.spare();
        let wide = sp.len() >= 16;
        for g in 0..self.vertical {
            let w = &self.slots.reg[4 * g..4 * g + 4];
            let free = if g % 2 == 1 && wide {
                &sp[8..]
            } else {
                &sp[..]
            };
            let (ins, t) = (&free[..4], &free[4..8]);
            let mut neon = |asm, dst: Reg, src: &[Reg]| body.push(op(Unit::Neon, asm, &[dst], src));
            if g == 3 {
                // Counters, before the transpose: word 12 of the state is 0.
                let (a, b) = (ins[0], ins[1]);
                neon(format!("dup {b}.4s, w3"), b, &[]);
                let load = format!("ldr q{}, [{STATE}, #64]", num(a));
                body.insert(body.len() - 1, op(Unit::Load, load, &[a], &[]));
                body.push(add4(a, b));
                body.push(add4(w[0], a));
            }
            let row = match (wide, g % 2) {
                (true, 1) => sp[0],
                (true, _) => sp[8],
                (false, _) => ins[3],
            };
            let load = format!("ldr q{}, [{STATE}, #{}]", num(row), 16 * g);
            body.push(op(Unit::Load, load, &[row], &[]));
            let mut trn = |n: usize, size: &str, d: Reg, a: Reg, b: Reg| {
                let asm = format!("trn{n} {d}.{size}, {a}.{size}, {b}.{size}");
                body.push(op(Unit::Neon, asm, &[d], &[a, b]));
            };
            trn(1, "4s", t[0], w[0], w[1]);
            trn(2, "4s", t[1], w[0], w[1]);
            trn(1, "4s", t[2], w[2], w[3]);
            trn(2, "4s", t[3], w[2], w[3]);
            trn(1, "2d", w[0], t[0], t[2]);
            trn(1, "2d", w[1], t[1], t[3]);
            trn(2, "2d", w[2], t[0], t[2]);
            trn(2, "2d", w[3], t[1], t[3]);
            // Only the first 32 bytes of the key block leave.
            let first = usize::from(self.head() && g >= 2);
            for &w in &w[first..] {
                body.push(add4(w, row));
            }
            for j in first..4 {
                self.output(j, g, w[j], ins[j], body);
            }
        }
    }

    fn finish_horizontal(&self, body: &mut Vec<Op>) {
        let sp = self.slots.spare();
        let (scratch, scratch32) = self.scratch();
        for j in 0..self.horizontal {
            let ins = &sp[4 * (j % 2)..][..4];
            let block = self.vertical + j;
            let key = self.head() && block == 0;
            let rows = if key { 2 } else { 4 };
            for (r, t) in ins[..rows].iter().enumerate() {
                let load = format!("ldr q{}, [{STATE}, #{}]", num(t), 16 * r);
                body.push(op(Unit::Load, load, &[t], &[]));
            }
            if !key {
                let (t, counter) = (ins[3], format!("add {scratch32}, w3, #{block}"));
                body.push(op(Unit::Alu, counter, &[scratch], &[]));
                let insert = format!("mov {t}.s[0], {scratch32}");
                body.push(op(Unit::Neon, insert, &[t], &[t, scratch]));
            }
            for (r, &t) in ins[..rows].iter().enumerate() {
                let w = self.slots.reg[self.row(j) + r];
                body.push(add4(w, t));
                self.output(block, r, w, t, body);
            }
        }
    }

    /// Loads the state: rows into the first horizontal block or spare registers, then the rest.
    fn load(&self) -> Vec<String> {
        let (slots, v) = (&self.slots, 4 * self.vertical);
        let rows = if self.horizontal > 0 {
            &slots.reg[v..v + 4]
        } else {
            &slots.free[..4]
        };
        let mut out = vec![format!("ld1 {{{}.4s-{}.4s}}, [{STATE}]", rows[0], rows[3])];
        for i in (0..v).filter(|&i| i != 12) {
            out.push(format!("dup v{i}.4s, {}.s[{}]", rows[i / 4], i % 4));
        }
        if v > 0 {
            let t = slots.free[4];
            out.push(format!("ldr q12, [{STATE}, #64]"));
            out.push(format!("dup {t}.4s, w3"));
            out.push(format!("add v12.4s, v12.4s, {t}.4s"));
        }
        let scratch = self.scratch().1;
        for j in 0..self.horizontal {
            let h = &slots.reg[self.row(j)..][..4];
            if j > 0 {
                out.extend((0..4).map(|r| format!("mov {}.16b, {}.16b", h[r], rows[r])));
            }
            out.push(format!("add {scratch}, w3, #{}", self.vertical + j));
            out.push(format!("mov {}.s[0], {scratch}", h[3]));
        }
        if !self.head() {
            out.push(format!("ldp {H0}, {H1}, [{POLY}]"));
            out.push(format!("ldp {H2}, {R0}, [{POLY}, #16]"));
            out.push(format!("ldp {R1}, {S1}, [{POLY}, #32]"));
            out.push(format!("mov {ONE}, #1"));
        }
        out
    }
}

fn kernel(
    (name, vertical, horizontal, kind): (&str, usize, usize, Kind),
    cpu: &Timings,
    rate: f64,
) -> String {
    let mut k = Kernel {
        vertical,
        horizontal,
        kind,
        slots: Slots::new(vertical, horizontal),
    };
    let frame = if k.head() { 64 } else { 96 };
    let mut lines = vec![format!("stp d8, d9, [sp, #-{frame}]!")];
    let saved = |name: &str| {
        let mut out = vec![
            format!("{name} d10, d11, [sp, #16]"),
            format!("{name} d12, d13, [sp, #32]"),
            format!("{name} d14, d15, [sp, #48]"),
        ];
        if frame == 96 {
            out.push(format!("{name} x19, x20, [sp, #64]"));
            out.push(format!("{name} x21, x22, [sp, #80]"));
        }
        out
    };
    lines.extend(saved("stp"));
    lines.extend(k.load());
    let mut body = k.rounds();
    k.finish_vertical(&mut body);
    k.finish_horizontal(&mut body);
    lines.extend(
        schedule(&body, cpu, rate)
            .into_iter()
            .map(|o| o.asm.clone()),
    );
    if !k.head() {
        lines.push(format!("stp {H0}, {H1}, [{POLY}]"));
        lines.push(format!("str {H2}, [{POLY}, #16]"));
    }
    lines.extend(saved("ldp"));
    lines.push(format!("ldp d8, d9, [sp], #{frame}"));
    lines.push("ret".to_owned());
    format!(
        "\n.p2align 6\n.globl {name}\n.type {name}, %function\n{name}:\n\t{}\n.size {name}, .-{name}\n",
        lines.join("\n\t")
    )
}

/// Name, vertical and horizontal blocks, and kind.
const KERNELS: [(&str, usize, usize, Kind); 10] = [
    ("ermine_chacha2h", 0, 2, Kind::Head),
    ("ermine_chacha3h", 0, 3, Kind::Head),
    ("ermine_chacha4h", 4, 0, Kind::Head),
    ("ermine_chacha6h", 4, 2, Kind::Head),
    ("ermine_chacha2m", 0, 2, Kind::Counted(24)),
    ("ermine_chacha3m", 0, 3, Kind::Counted(24)),
    ("ermine_chacha4m", 4, 0, Kind::Counted(24)),
    ("ermine_chacha6m", 4, 2, Kind::Counted(24)),
    ("ermine_chacha6_36", 4, 2, Kind::Exact(36)),
    ("ermine_chacha6_44", 4, 2, Kind::Exact(44)),
];

pub(crate) fn kernels() -> String {
    let cpu = &CORTEX_A73;
    let mut out = "\n.text\n".to_owned();
    for (shape, rate) in KERNELS.into_iter().zip(cpu.rates) {
        out += &kernel(shape, cpu, rate);
    }
    out
}
