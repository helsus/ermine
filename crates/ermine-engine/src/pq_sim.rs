//! Two real tunnels with hybrid handshakes over a network that loses, delays, reorders,
//! repeats and drops by kind, on a clock of its own. The map reaches each end late.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::expect_used,
    clippy::match_wild_err_arm,
    clippy::panic
)]
use ermine_crypto::x25519::{PublicKey, StaticSecret};
use ermine_wg::pq::{Hybrid, Keyed};
use ermine_wg::{
    Clock, InitiationJob, Packet, RateLimiter, Tunn, TunnResult, is_retry, parse_handshake_anon,
    parse_incoming,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

const STEP: u64 = 20;

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n.max(1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u64) as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Route {
    Direct,
    Derp,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
enum Kind {
    Initiation,
    Response,
    Data,
}

#[derive(Clone)]
struct Datagram {
    to: usize,
    route: Route,
    bytes: Vec<u8>,
}

impl Datagram {
    fn kind(&self) -> Kind {
        match self.bytes[0] {
            1 => Kind::Initiation,
            2 => Kind::Response,
            _ => Kind::Data,
        }
    }
}

#[derive(Clone, Debug)]
struct Link {
    direct: u64,
    derp: u64,
    delay: (u64, u64),
    has_derp: bool,
    mtu: usize,
    twice: u64,
    drop: HashMap<Kind, u64>,
    reorder: u64,
}

impl Link {
    fn good() -> Self {
        Self {
            direct: 0,
            derp: 0,
            delay: (5, 30),
            has_derp: true,
            mtu: 1500,
            twice: 0,
            drop: HashMap::new(),
            reorder: 0,
        }
    }
}

struct Net {
    queue: BTreeMap<(u64, u64), Datagram>,
    n: u64,
    link: Link,
    log: Vec<Datagram>,
    sent: HashMap<Kind, u64>,
    last: HashMap<(usize, bool), u64>,
}

impl Net {
    fn send(&mut self, rng: &mut Rng, now: u64, d: &Datagram) {
        *self.sent.entry(d.kind()).or_default() += 1;
        let keep = self.log.len() < 400;
        if keep {
            self.log.push(d.clone());
        }
        let loss = match d.route {
            Route::Direct => self.link.direct,
            Route::Derp => self.link.derp,
        };
        let dropped = self.link.drop.get(&d.kind()).copied().unwrap_or(0);
        if rng.chance(loss)
            || rng.chance(dropped)
            || (d.route == Route::Derp && !self.link.has_derp)
            || (d.route == Route::Direct && d.bytes.len() > self.link.mtu - 28)
        {
            return;
        }
        for _ in 0..=u64::from(rng.chance(self.link.twice)) {
            let (lo, hi) = self.link.delay;
            let mut at = now + lo + rng.below(hi - lo + 1);
            if !rng.chance(self.link.reorder) {
                let last = self.last.entry((d.to, d.route == Route::Derp)).or_default();
                at = at.max(*last);
                *last = at;
            }
            self.n += 1;
            self.queue.insert((at, self.n), d.clone());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    // Stock before 1.105: drops hybrid initiations.
    Off,
    Auto,
    Require,
    // Stock 1.106: starts and accepts only what its map says.
    Stock,
}
use Mode::{Auto, Off, Require, Stock};

impl Mode {
    fn capable(self) -> bool {
        self != Off
    }
    fn hybrid(self, peer: bool) -> Hybrid {
        match (self, peer) {
            (Off, _) => Hybrid::Answer,
            (Require, _) => Hybrid::Require,
            (_, true) => Hybrid::Use,
            (_, false) => Hybrid::Answer,
        }
    }
}

struct Node {
    mode: Mode,
    tun: Tunn,
    sees: bool,
    limiter: RateLimiter,
    private: StaticSecret,
    public: PublicKey,
    staged: Vec<(u64, u32)>,
    got: HashSet<u32>,
    initiations: Vec<u64>,
}

impl Node {
    fn takes(&self, keyed: Keyed) -> bool {
        match self.mode {
            Off => keyed == Keyed::Classical,
            Stock => self.sees == (keyed == Keyed::Hybrid),
            Auto | Require => true,
        }
    }
}

fn secret(id: usize) -> (StaticSecret, PublicKey) {
    let private = StaticSecret::from([id as u8 + 1; 32]);
    let public = PublicKey::from(&private);
    (private, public)
}

struct Sim {
    rng: Rng,
    net: Net,
    nodes: Vec<Node>,
    clock: Clock,
    now: u64,
    seq: u32,
    maps: Vec<(u64, usize, bool)>,
    map_lag: u64,
}

impl Sim {
    fn new(seed: u64, modes: [Mode; 2]) -> Self {
        let clock = Clock::now();
        let mut sim = Self {
            rng: Rng::new(seed),
            net: Net {
                queue: BTreeMap::new(),
                n: 0,
                link: Link::good(),
                log: Vec::new(),
                sent: HashMap::new(),
                last: HashMap::new(),
            },
            nodes: (0..2).map(|id| node(id, modes[id], clock)).collect(),
            clock,
            now: 0,
            seq: 0,
            maps: Vec::new(),
            map_lag: 0,
        };
        for id in 0..2 {
            sim.map(id, modes[1 - id].capable());
        }
        sim
    }

    fn clock(&self) -> Clock {
        self.clock.plus(Duration::from_millis(self.now))
    }

    fn map(&mut self, id: usize, capable: bool) {
        let n = &mut self.nodes[id];
        n.sees = capable;
        let (old, new) = (n.tun.hybrid(), n.mode.hybrid(capable));
        if old != new {
            n.tun.set_hybrid(new, new.initiates() && !old.initiates());
        }
    }

    fn restart(&mut self, id: usize, mode: Mode) {
        let clock = self.clock();
        self.nodes[id] = node(id, mode, clock);
        self.map(id, self.nodes[1 - id].mode.capable());
        self.maps.retain(|m| m.1 != id);
        let lag = self.rng.below(self.map_lag + 1);
        let after = self.maps.iter().map(|m| m.0).max().unwrap_or(0);
        let at = after.max(self.now + lag);
        self.maps.push((at, 1 - id, mode.capable()));
    }

    fn transmit(&mut self, from: usize, route: Route, bytes: &[u8]) {
        let mut routes = vec![route];
        if is_retry(bytes) && route == Route::Direct {
            routes.push(Route::Derp);
        }
        for route in routes {
            let d = Datagram {
                to: 1 - from,
                route,
                bytes: bytes.to_vec(),
            };
            self.net.send(&mut self.rng, self.now, &d);
        }
    }

    fn initiate(&mut self, id: usize) {
        let clock = self.clock();
        if let Some(job) = self.nodes[id].tun.begin_initiation(clock, false) {
            self.run(id, &job);
        }
    }

    fn run(&mut self, id: usize, job: &InitiationJob) {
        let (clock, now) = (self.clock(), self.now);
        let n = &mut self.nodes[id];
        n.initiations.push(now);
        let built = job.run().expect("build");
        let mut out = [0; 1500];
        if let TunnResult::WriteToNetwork(b) = n.tun.finish_initiation(clock, &built, &mut out) {
            let b = b.to_vec();
            assert_eq!(b.len() == 1348, n.tun.hybrid().initiates(), "type");
            assert!(!is_retry(&b) || b.len() == 1348);
            self.transmit(id, Route::Direct, &b);
        }
    }

    fn deliver(&mut self, d: Datagram) {
        let mut bytes = d.bytes;
        match parse_incoming(&bytes) {
            Ok(Packet::HandshakeInit(_)) => self.on_initiation(d.to, d.route, &bytes),
            Ok(Packet::HandshakeResponse(_)) => self.on_response(d.to, &bytes),
            Ok(_) => self.on_data(d.to, &mut bytes),
            Err(_) => panic!("malformed"),
        }
    }

    fn on_initiation(&mut self, id: usize, route: Route, bytes: &[u8]) {
        let clock = self.clock();
        let Ok(Packet::HandshakeInit(p)) = parse_incoming(bytes) else {
            return;
        };
        let n = &mut self.nodes[id];
        if !n.takes(p.keyed()) {
            return;
        }
        let half = parse_handshake_anon(&n.private, &n.public, &p).expect("half");
        let Ok(reply) = n.tun.begin_reply().run(&p, &half) else {
            return;
        };
        let mut out = [0; 1500];
        let built = match n.tun.finish_reply(clock, &reply, &mut out) {
            TunnResult::WriteToNetwork(b) => b.to_vec(),
            TunnResult::Err(_) => return,
            other => panic!("{other:?}"),
        };
        assert_eq!(built.len() == 1196, bytes.len() == 1348, "answers in kind");
        assert_eq!(is_retry(&built), is_retry(bytes), "echoes the retry bit");
        self.transmit(id, route, &built);
        self.flush(id);
    }

    fn on_response(&mut self, id: usize, bytes: &[u8]) {
        let clock = self.clock();
        let Ok(Packet::HandshakeResponse(p)) = parse_incoming(bytes) else {
            return;
        };
        let keyed = if bytes.len() == 1196 {
            Keyed::Hybrid
        } else {
            Keyed::Classical
        };
        let n = &mut self.nodes[id];
        if !n.takes(keyed) {
            return;
        }
        let Ok(job) = n.tun.begin_response(&p) else {
            return;
        };
        let Ok(keys) = job.run() else { return };
        let mut out = [0; 256];
        if let TunnResult::WriteToNetwork(b) = n.tun.finish_response(clock, &keys, &mut out) {
            let b = b.to_vec();
            self.transmit(id, Route::Direct, &b);
            self.flush(id);
        }
    }

    fn on_data(&mut self, id: usize, bytes: &mut [u8]) {
        let clock = self.clock();
        let n = &mut self.nodes[id];
        let mut out = [0; 2048];
        if let TunnResult::WriteToTunnel(p) =
            n.tun
                .decapsulate(clock, &mut n.limiter, None, bytes, &mut out)
        {
            let seq = u32::from_be_bytes(p[20..24].try_into().expect("seq"));
            assert!(n.got.insert(seq), "delivered twice");
        }
        self.flush(id);
    }

    fn app(&mut self, id: usize) {
        self.seq += 1;
        let (now, seq) = (self.now, self.seq);
        self.nodes[id].staged.push((now, seq));
        self.flush(id);
        if !self.nodes[id].staged.is_empty() {
            self.initiate(id);
        }
    }

    fn flush(&mut self, id: usize) {
        let (clock, now) = (self.clock(), self.now);
        let n = &mut self.nodes[id];
        n.staged.retain(|s| now - s.0 < 10_000);
        while n.staged.len() > 16 {
            n.staged.remove(0);
        }
        if n.tun.transport_sender_ref_at(clock).is_none() {
            return;
        }
        let staged = std::mem::take(&mut n.staged);
        for (_, seq) in staged {
            let mut packet = [0; 24];
            (packet[0], packet[3]) = (0x45, 24);
            packet[20..].copy_from_slice(&seq.to_be_bytes());
            let mut out = [0; 256];
            let n = &mut self.nodes[id];
            let TunnResult::WriteToNetwork(b) = n.tun.encapsulate(clock, &packet, &mut out) else {
                panic!("a live session seals");
            };
            let b = b.to_vec();
            self.transmit(id, Route::Direct, &b);
        }
    }

    fn tick(&mut self, id: usize) {
        let clock = self.clock();
        let n = &mut self.nodes[id];
        let mut out = [0; 256];
        let mut job = None;
        if let TunnResult::WriteToNetwork(b) =
            n.tun.update_timers_deferred(clock, &mut out, &mut job)
        {
            let b = b.to_vec();
            self.transmit(id, Route::Direct, &b);
        }
        if let Some(job) = job {
            self.run(id, &job);
        }
    }

    fn check(&mut self) {
        let keyed = self.keyed();
        for (n, k) in self.nodes.iter().zip(&keyed) {
            match n.mode {
                Require => assert_ne!(*k, Some(Keyed::Classical), "require at {}", self.now),
                Off => assert_ne!(*k, Some(Keyed::Hybrid)),
                _ => {}
            }
            // Classical ends reach 11 when both start at once on a bad link.
            let recent = n
                .initiations
                .iter()
                .rev()
                .take_while(|t| self.now - **t < 10_000)
                .count();
            assert!(recent <= 13, "{recent} initiations in 10 s");
        }
    }

    fn until(&mut self, end: u64, gap: u64, both: bool) {
        while self.now < end {
            self.now += STEP;
            let now = self.now;
            for (_, id, capable) in self.maps.extract_if(.., |m| m.0 <= now).collect::<Vec<_>>() {
                self.map(id, capable);
            }
            while let Some(first) = self.net.queue.first_entry() {
                if first.key().0 > self.now {
                    break;
                }
                let d = first.remove();
                self.deliver(d);
                self.check();
            }
            for id in 0..2 {
                self.tick(id);
            }
            if self.now.is_multiple_of(gap) {
                let id = usize::from(both && self.seq % 2 == 1);
                self.app(id);
            }
            self.check();
        }
    }

    fn replay(&mut self, n: u64) {
        for _ in 0..n {
            if self.net.log.is_empty() {
                return;
            }
            let i = self.rng.below(self.net.log.len() as u64) as usize;
            let d = self.net.log[i].clone();
            self.net.n += 1;
            let key = (self.now + 1, self.net.n);
            self.net.queue.insert(key, d);
        }
    }

    fn keyed(&self) -> [Option<Keyed>; 2] {
        [0, 1].map(|i| self.nodes[i].tun.current_keyed(self.clock()))
    }

    fn expect(&self, want: Want) {
        let keyed = self.keyed();
        match want {
            Want::None => assert_eq!(keyed, [None, None]),
            Want::Is(k) => assert_eq!(keyed, [Some(k); 2]),
        }
    }

    fn got(&self) -> usize {
        self.nodes.iter().map(|n| n.got.len()).sum()
    }

    fn sent(&self, kind: Kind) -> u64 {
        self.net.sent.get(&kind).copied().unwrap_or(0)
    }
}

#[derive(Clone, Copy, Debug)]
enum Want {
    None,
    Is(Keyed),
}
const HYBRID: Want = Want::Is(Keyed::Hybrid);
const CLASSICAL: Want = Want::Is(Keyed::Classical);

fn want(modes: [Mode; 2]) -> Want {
    if modes.map(Mode::capable) == [true; 2] {
        HYBRID
    } else if modes.contains(&Require) {
        Want::None
    } else {
        CLASSICAL
    }
}

fn node(id: usize, mode: Mode, clock: Clock) -> Node {
    let (private, public) = secret(id);
    let peer = secret(1 - id).1;
    let mut tun = Tunn::new(&private, &public, &peer, None, None, id as u32 + 1);
    tun.start_at(clock);
    Node {
        mode,
        tun,
        sees: false,
        limiter: RateLimiter::new(&public, 100_000),
        private,
        public,
        staged: Vec::new(),
        got: HashSet::new(),
        initiations: Vec::new(),
    }
}

const MODES: [Mode; 4] = [Off, Auto, Require, Stock];
const SEEDS: u64 = 3;

fn each(modes: [Mode; 2], run: impl Fn(&mut Sim)) {
    for seed in 0..SEEDS {
        run(&mut Sim::new(seed, modes));
    }
}

#[test]
fn every_pair_of_modes_ends_where_it_should() {
    for a in MODES {
        for b in MODES {
            for both in [false, true] {
                let mut sim = Sim::new(7, [a, b]);
                sim.until(130_000, 500, both);
                sim.expect(want([a, b]));
                if matches!(want([a, b]), Want::Is(_)) {
                    assert!(sim.got() as u32 >= sim.seq - 2, "{a:?} {b:?}");
                }
            }
        }
    }
}

#[test]
fn the_first_session_is_hybrid_in_one_round_trip() {
    for modes in [[Auto, Auto], [Auto, Stock], [Stock, Auto]] {
        each(modes, |sim| {
            sim.net.link.delay = (40, 40);
            sim.until(200, 20, false);
            assert_eq!(sim.sent(Kind::Initiation), 1);
            assert_eq!(sim.sent(Kind::Response), 1);
            sim.expect(HYBRID);
        });
    }
}

#[test]
fn rekeys_stay_hybrid_and_lose_nothing() {
    each([Auto, Auto], |sim| {
        for minute in 1..=12 {
            sim.until(minute * 60_000, 100, true);
            sim.expect(HYBRID);
        }
        assert!(sim.sent(Kind::Response) >= 5);
        assert!(sim.got() as u32 >= sim.seq - 1);
    });
}

#[test]
fn a_small_path_needs_one_retry_over_derp() {
    for modes in [
        [Auto, Auto],
        [Auto, Stock],
        [Stock, Auto],
        [Require, Require],
    ] {
        each(modes, |sim| {
            sim.net.link.mtu = 1360;
            sim.until(5000, 500, false);
            sim.expect(Want::None);
            sim.until(7000, 500, false);
            sim.expect(HYBRID);
            let lost = sim.seq as usize - sim.got();
            sim.until(400_000, 500, false);
            sim.expect(HYBRID);
            assert!(sim.seq as usize - sim.got() <= lost + 1);
        });
    }
}

#[test]
fn silence_never_makes_it_classical() {
    for modes in [[Auto, Auto], [Auto, Stock], [Require, Auto]] {
        let mut sim = Sim::new(5, modes);
        sim.net.link.drop.insert(Kind::Initiation, 100);
        sim.until(300_000, 500, true);
        sim.expect(Want::None);
        sim.net.link.drop.clear();
        sim.until(400_000, 500, true);
        sim.expect(HYBRID);
    }
}

#[test]
fn a_restarted_peer_is_back() {
    for who in [0, 1] {
        each([Auto, Auto], |sim| {
            sim.until(60_000, 500, false);
            sim.restart(who, Auto);
            sim.until(100_000, 500, false);
            sim.expect(HYBRID);
        });
    }
}

#[test]
fn the_type_follows_the_map() {
    for (before, after) in [
        ([Auto, Off], [Auto, Stock]),
        ([Auto, Off], [Auto, Auto]),
        ([Stock, Off], [Stock, Auto]),
        ([Auto, Auto], [Auto, Off]),
        ([Auto, Stock], [Auto, Off]),
        ([Stock, Auto], [Stock, Off]),
        ([Require, Auto], [Require, Off]),
    ] {
        each(before, |sim| {
            sim.map_lag = 10_000;
            for initiator in [false, true] {
                sim.until(60_000 + sim.now, 500, initiator);
                sim.restart(1, after[1]);
                sim.until(sim.now + 260_000, 500, initiator);
                sim.expect(want(after));
                sim.restart(1, before[1]);
                sim.until(sim.now + 260_000, 500, initiator);
                sim.expect(want(before));
            }
        });
    }
}

#[test]
fn an_upgrade_is_early_and_loses_nothing() {
    each([Auto, Auto], |sim| {
        sim.map(0, false);
        sim.map(1, false);
        sim.until(10_000, 100, true);
        sim.expect(CLASSICAL);
        sim.map(0, true);
        sim.until(16_000, 100, true);
        sim.expect(HYBRID);
        assert!(sim.got() as u32 >= sim.seq - 1);
    });
}

#[test]
fn a_one_sided_map_is_answered_in_kind() {
    each([Auto, Auto], |sim| {
        sim.until(10_000, 500, false);
        sim.map(0, false);
        sim.until(20_000, 500, false);
        sim.expect(HYBRID);
        sim.until(400_000, 500, false);
        sim.expect(CLASSICAL);
        assert!(sim.got() as u32 >= sim.seq - 1);
    });
}

#[test]
fn replays_change_nothing() {
    each([Auto, Auto], |sim| {
        for i in 1..60 {
            sim.until(i * 5000, 500, true);
            sim.replay(20);
            if i == 25 {
                sim.restart(1, Auto);
            }
        }
        sim.until(400_000, 500, true);
        sim.expect(HYBRID);
    });
}

fn random_link(rng: &mut Rng) -> Link {
    let mut link = Link {
        direct: rng.pick(&[0, 0, 5, 30, 70, 100]),
        derp: rng.pick(&[0, 0, 10, 50, 100]),
        delay: rng.pick(&[(5, 30), (10, 400), (50, 2000), (100, 11_000)]),
        has_derp: rng.chance(70),
        mtu: rng.pick(&[1500, 1500, 1360]),
        twice: rng.pick(&[0, 0, 20, 100]),
        drop: HashMap::new(),
        reorder: rng.pick(&[0, 10, 100]),
    };
    for kind in [Kind::Initiation, Kind::Response, Kind::Data] {
        if rng.chance(20) {
            link.drop.insert(kind, rng.pick(&[50, 100]));
        }
    }
    link
}

fn random(seed: u64) {
    let mut rng = Rng::new(seed ^ 0x5eed);
    let all = [Auto, Auto, Stock, Stock, Require, Off];
    let mut modes = [rng.pick(&all), rng.pick(&all)];
    let mut sim = Sim::new(seed, modes);
    sim.map_lag = rng.pick(&[0, 2000, 60_000]);
    let both = rng.chance(50);
    let heal = 60_000 + rng.below(400_000);
    while sim.now < heal {
        match rng.below(10) {
            0..6 => sim.net.link = random_link(&mut rng),
            6 | 7 => {
                let id = rng.below(2) as usize;
                if rng.chance(40) {
                    modes[id] = rng.pick(&all);
                }
                sim.restart(id, modes[id]);
            }
            8 => sim.replay(1 + rng.below(40)),
            _ => {}
        }
        let step = 200 + rng.below(12_000);
        let end = (sim.now + step).next_multiple_of(STEP);
        sim.until(end, 500, both);
    }
    let has_derp = rng.chance(80);
    sim.net.link = Link {
        has_derp,
        mtu: if has_derp {
            rng.pick(&[1500, 1360])
        } else {
            1500
        },
        ..Link::good()
    };
    let end = (sim.now + 400_000).next_multiple_of(STEP);
    sim.until(end, 500, both);
    sim.expect(want(modes));
}

#[test]
fn random_schedules() {
    let seeds: u64 = std::env::var("PQ_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let first: u64 = std::env::var("PQ_SIM_FIRST")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    for seed in first..first + seeds {
        if let Err(panic) = std::panic::catch_unwind(|| random(seed)) {
            eprintln!("seed {seed}");
            std::panic::resume_unwind(panic);
        }
    }
}

#[test]
fn delivery_matches_classical_under_loss() {
    for (loss, delay) in [(0, (5, 30)), (10, (5, 30)), (20, (10, 400))] {
        let run = |modes| {
            let (mut got, mut sent) = (0, 0);
            for seed in 0..8 {
                let mut sim = Sim::new(seed, modes);
                (sim.net.link.direct, sim.net.link.derp) = (loss, loss);
                sim.net.link.delay = delay;
                sim.until(250_000, 100, true);
                got += sim.got();
                sent += sim.seq as usize;
            }
            got as f64 / sent as f64
        };
        let classical = run([Off, Off]);
        for modes in [[Auto, Auto], [Require, Require]] {
            let hybrid = run(modes);
            assert!(hybrid > classical - 0.01, "{modes:?} at {loss}%");
        }
    }
}
