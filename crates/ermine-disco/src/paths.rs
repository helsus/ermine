//! Per-peer path state: direct candidates, DERP fallback, upgrade timers. Trust follows magicsock:
//! a direct address is used only while pongs arrive; data alone never extends it.
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const TRUST: Duration = Duration::from_secs(15);
// Between rounds that CallMeMaybes start.
const CALL_GAP: Duration = Duration::from_secs(1);
const PING_DERP: Duration = Duration::from_secs(5);
/// Heartbeat while traffic flows; the peer learns a new NAT mapping from it.
const PING_ACTIVE: Duration = Duration::from_secs(3);
/// Heartbeat of a kept-alive peer (an exit), on a grid shared by all such peers: one wake per beat.
const PING_KEPT: Duration = Duration::from_secs(8);
const KEPT_LEAD: Duration = Duration::from_secs(4);
/// Rounds of a kept-alive peer on DERP. Traffic or a ping from the peer starts one at once.
const PING_KEPT_DERP: Duration = Duration::from_secs(30);
const PING_INTERVAL: Duration = Duration::from_secs(5);
const FULL_ROUND: Duration = Duration::from_secs(60);
pub const ENDPOINTS_FRESH: Duration = Duration::from_secs(35);
const GOOD_ENOUGH: Duration = Duration::from_millis(5);
pub const SLOW_DIRECT: Duration = Duration::from_millis(60);
const RIVAL_EVERY: Duration = Duration::from_secs(20);
/// Two full rounds, so an address not in use does not lapse between probes.
const ANSWERED: Duration = Duration::from_secs(120);
const LEARNED: Duration = Duration::from_secs(60);
const SILENT: Duration = Duration::from_secs(1);
const SILENT_PROBE: Duration = Duration::from_millis(500);
const SILENT_LIMIT: Duration = Duration::from_secs(2);
pub const MAX_CANDIDATES: usize = 16;
/// Reserved so control endpoints of a multihomed peer cannot crowd out a NAT mapping.
const RELAY_START: usize = MAX_CANDIDATES + 4;
/// Relay paths sit after the endpoints, one per address the relay client binds.
pub const SLOTS: usize = RELAY_START + 4;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nested {
    pub exact: Vec<(IpAddr, bool)>,
    pub prefixes: Vec<IpNet>,
    /// Sorted: every address of this host at our port. A peer listing one of these (two
    /// hosts with the same Docker bridge) would get our own packets.
    pub own: Vec<SocketAddr>,
    /// Topology not read yet: everything ranks as nested, yet nothing is refused for it.
    pub unknown: bool,
    pub unroutable: Vec<IpAddr>,
}

impl Nested {
    pub fn tunnelled(&self, ip: IpAddr) -> bool {
        !self.unknown && self.contains(ip)
    }
    pub fn is_own(&self, addr: SocketAddr) -> bool {
        let addr = canonical(addr);
        self.own.binary_search(&addr).is_ok()
    }
    pub fn unroutable(&self, ip: IpAddr) -> bool {
        !self.unroutable.is_empty() && self.unroutable.binary_search(&ip.to_canonical()).is_ok()
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match self.exact.binary_search_by_key(&ip, |e| e.0) {
            Ok(i) => self.exact[i].1,
            Err(_) => self.prefixes.iter().any(|net| net.contains(&ip)),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Path {
    Direct(SocketAddr),
    Derp(u16),
    Relay(SocketAddr),
    #[default]
    None,
}

/// An `Option<Instant>` in 8 bytes: signed nanoseconds from the first instant seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp(i64);

impl Default for Stamp {
    fn default() -> Self {
        Self::NONE
    }
}

impl From<Option<Instant>> for Stamp {
    fn from(t: Option<Instant>) -> Self {
        t.map_or(Self::NONE, Self::at)
    }
}

impl Stamp {
    pub const NONE: Self = Self(i64::MIN);
    fn base() -> Instant {
        static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *BASE.get_or_init(Instant::now)
    }
    pub fn at(t: Instant) -> Self {
        let nanos = |d: Duration| {
            i64::try_from(d.as_secs())
                .ok()
                .and_then(|s| s.checked_mul(1_000_000_000))
                .and_then(|n| n.checked_add(i64::from(d.subsec_nanos())))
                .unwrap_or(i64::MAX)
        };
        let base = Self::base();
        Self(match t.checked_duration_since(base) {
            Some(after) => nanos(after),
            None => -nanos(base.saturating_duration_since(t)),
        })
    }
    pub fn get(self) -> Option<Instant> {
        if self == Self::NONE {
            return None;
        }
        let offset = Duration::from_nanos(self.0.unsigned_abs());
        if self.0 >= 0 {
            Self::base().checked_add(offset)
        } else {
            Self::base().checked_sub(offset)
        }
    }
    pub fn is_some(self) -> bool {
        self != Self::NONE
    }
    pub fn is_none(self) -> bool {
        self == Self::NONE
    }
    pub fn is_some_and(self, f: impl FnOnce(Instant) -> bool) -> bool {
        self.get().is_some_and(f)
    }
    pub fn is_none_or(self, f: impl FnOnce(Instant) -> bool) -> bool {
        self.get().is_none_or(f)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Candidate {
    pub addr: Option<SocketAddr>,
    pub rtt: Option<Duration>,
    /// None: from control, kept until the next map.
    pub expires: Stamp,
    pub pong: Stamp,
    pub ping: Stamp,
    /// The last pong, kept past the trust window.
    pub answered: Stamp,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Want {
    None,
    Spare,
    Chosen,
    Required,
}

#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // Independent facts, not states.
pub struct PeerPaths {
    candidates: [Candidate; SLOTS],
    best: Path,
    generation: u64,
    last_pong: Option<Instant>,
    last_rx: Option<Instant>,
    silence: Option<(Instant, Instant)>,
    chosen: bool,
    // A direct path demoted for quiet, not found dead: data also goes there until a pong
    // or until a probe to it goes unanswered, as magicsock keeps an untrusted bestAddr.
    lapsed: Option<SocketAddr>,
    lapsed_probe: Option<Instant>,
    wake: Wake,
    asked: bool,
    // When a CallMeMaybe last started a round.
    called: Stamp,
    listed: bool,
    derp_home: u16,
    // Control advertised `derp_home`; reverse routes never replace it.
    advertised: bool,
    upgrade_due: Instant,
    full_due: Instant,
    nested: Arc<Nested>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wake {
    Idle,
    Traffic,
    Kept,
}

fn kept_due(now: Instant) -> Instant {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(|| now);
    let Some(since) = (now + KEPT_LEAD).checked_duration_since(base) else {
        return now + PING_KEPT;
    };
    let step = PING_KEPT.as_millis();
    let at = since.as_millis().div_ceil(step) * step;
    base + Duration::from_millis(u64::try_from(at).unwrap_or(u64::MAX))
}

impl PeerPaths {
    pub fn new(now: Instant) -> Self {
        Self {
            candidates: [Candidate::default(); SLOTS],
            best: Path::None,
            generation: 0,
            last_pong: None,
            last_rx: None,
            silence: None,
            chosen: false,
            lapsed: None,
            lapsed_probe: None,
            wake: Wake::Idle,
            asked: false,
            called: Stamp::NONE,
            listed: false,
            derp_home: 0,
            advertised: false,
            upgrade_due: now,
            full_due: now,
            nested: Arc::default(),
        }
    }
    pub fn set_nested(&mut self, nested: Arc<Nested>) {
        self.nested = nested;
        if !self.nested.own.is_empty() {
            let nested = Arc::clone(&self.nested);
            self.retain(Instant::now(), |c| c.addr.is_none_or(|a| !nested.is_own(a)));
        }
    }
    // 0 direct, 1 inside another VPN on this host, 2 peer relay. Decides before RTT, which
    // cannot see the queue a nested path builds under load.
    fn class(&self, addr: SocketAddr) -> u8 {
        class_of(&self.nested, addr)
    }
    // Never probed, so it can neither answer nor time out.
    fn barred(&self, addr: SocketAddr) -> bool {
        !crate::relay::geneve::is_relay(addr)
            && (self.nested.tunnelled(addr.ip()) || self.nested.unroutable(addr.ip()))
    }
    pub fn native(&self) -> bool {
        matches!(self.best, Path::Direct(addr) if self.class(addr) == 0)
    }
    pub fn slow(&self) -> bool {
        self.native() && self.best_rtt().is_some_and(|rtt| rtt >= SLOW_DIRECT)
    }
    fn best_rtt(&self) -> Option<Duration> {
        let Path::Direct(addr) = self.best else {
            return None;
        };
        self.candidate(addr)?.rtt
    }
    fn candidate(&self, addr: SocketAddr) -> Option<&Candidate> {
        self.candidates.iter().find(|c| c.addr == Some(addr))
    }
    fn relay_by_choice(&self, now: Instant) -> bool {
        self.chosen
            && matches!(self.best, Path::Direct(a) if crate::relay::geneve::is_relay(a))
            && self.candidates.iter().any(|c| {
                c.addr.is_some_and(|a| self.class(a) == 0)
                    && c.answered
                        .is_some_and(|t| now.saturating_duration_since(t) <= ANSWERED)
            })
    }
    pub fn relay_want(&self, now: Instant) -> Want {
        match self.best {
            Path::Direct(addr) if self.class(addr) == 2 => {
                if self.relay_by_choice(now) {
                    Want::Chosen
                } else {
                    Want::Required
                }
            }
            Path::Direct(_) if self.slow() => Want::Spare,
            Path::Direct(_) => Want::None,
            _ => Want::Required,
        }
    }
    pub fn settled(&self, now: Instant) -> bool {
        self.native() || self.relay_by_choice(now)
    }
    fn rival_class(&self, now: Instant) -> Option<u8> {
        if self.slow() {
            Some(2)
        } else if self.relay_by_choice(now) {
            Some(0)
        } else {
            None
        }
    }
    pub fn addresses(&self, now: Instant) -> impl Iterator<Item = (IpAddr, Instant)> + Clone {
        self.candidates
            .iter()
            .filter_map(|c| Some((c.addr?, c.answered.get()?)))
            .filter(move |&(addr, t)| {
                now.saturating_duration_since(t) <= ANSWERED
                    && !crate::relay::geneve::is_relay(addr)
            })
            .map(|(addr, t)| (addr.ip(), t))
    }
    fn pick(&self, endpoints: &[SocketAddr]) -> [Option<SocketAddr>; MAX_CANDIDATES] {
        let rank = |addr: SocketAddr| {
            let order = if self
                .candidates
                .iter()
                .any(|c| c.addr == Some(addr) && (c.pong.is_some() || c.answered.is_some()))
            {
                0
            } else if is_local(addr.ip()) {
                2
            } else {
                1
            };
            order + 3 * u8::from(self.class(addr) == 1)
        };
        let mut out = [None; MAX_CANDIDATES];
        let mut len = 0;
        if let Path::Direct(addr) = self.best
            && endpoints.iter().any(|&e| canonical(e) == addr)
        {
            out[len] = Some(addr);
            len += 1;
        }
        // Four slots stay for local addresses, two for untried VPN ones. An answering VPN address
        // comes first.
        let passes = [
            (0, MAX_CANDIDATES),
            (3, MAX_CANDIDATES - 6),
            (1, MAX_CANDIDATES - 6),
            (2, MAX_CANDIDATES - 2),
            (1, MAX_CANDIDATES - 2),
            (4, MAX_CANDIDATES),
            (5, MAX_CANDIDATES),
            (1, MAX_CANDIDATES),
            (2, MAX_CANDIDATES),
            (3, MAX_CANDIDATES),
        ];
        let ranked: Vec<_> = endpoints
            .iter()
            .map(|&addr| (rank(canonical(addr)), canonical(addr)))
            .collect();
        for (wanted, limit) in passes {
            for &(rank, addr) in &ranked {
                if rank == wanted && len < limit && !out.contains(&Some(addr)) {
                    out[len] = Some(addr);
                    len += 1;
                }
            }
        }
        out
    }
    /// O(1); called per TX batch per peer.
    pub fn best(&self) -> Path {
        self.best
    }
    pub fn lapsed(&self) -> Option<SocketAddr> {
        match self.best {
            Path::Derp(_) => self.lapsed,
            _ => None,
        }
    }
    #[cfg(test)]
    fn set_derp_home(&mut self, region: u16) {
        self.map_home(Some(region));
    }
    pub fn map_home(&mut self, region: Option<u16>) {
        if let Some(region) = region {
            self.derp_home = region;
        } else if self.advertised {
            self.derp_home = 0;
        }
        self.advertised = region.is_some();
        if matches!(self.best, Path::Derp(_)) {
            self.best = Path::Derp(self.derp_home);
        }
    }
    pub fn derp_home(&self) -> u16 {
        self.derp_home
    }
    pub fn set_endpoints(&mut self, endpoints: &[SocketAddr]) {
        let picked = self.pick(endpoints);
        for c in &mut self.candidates {
            if c.expires.is_none() && c.addr.is_some_and(|a| !picked.contains(&Some(a))) {
                *c = Candidate::default();
            }
        }
        for addr in picked.into_iter().flatten() {
            self.add(addr, None);
        }
        self.replace_gone(Instant::now());
    }
    pub(crate) fn retain(&mut self, now: Instant, mut keep: impl FnMut(&Candidate) -> bool) {
        for c in &mut self.candidates {
            if c.addr.is_some() && !keep(c) {
                *c = Candidate::default();
            }
        }
        self.replace_gone(now);
    }
    // The best address is no candidate any more: the next answering one, else DERP.
    fn replace_gone(&mut self, now: Instant) {
        if matches!(self.best, Path::Direct(addr) if !self.candidates().any(|a| a == addr)) {
            self.best = Path::Derp(self.derp_home);
            self.last_rx = None;
            self.last_pong = None;
            for c in &mut self.candidates {
                c.ping = Stamp::NONE;
            }
            self.choose(now);
            self.upgrade_due = now;
        }
    }
    pub fn add(&mut self, addr: SocketAddr, expires: Option<Instant>) -> bool {
        let addr = canonical(addr);
        if self.nested.is_own(addr) {
            return false;
        }
        // `--underlay-family ipv4|ipv6`: nothing is sent to the other family; a relay
        // path is judged by its server's.
        if !ermine_core::settings::underlay_family()
            .allows(ermine_core::underlay::normalize(addr).is_ipv6())
        {
            return false;
        }
        if let Some(i) = self.candidates.iter().position(|c| c.addr == Some(addr)) {
            let c = &mut self.candidates[i];
            c.expires = match (c.expires.get(), expires) {
                (None, _) | (_, None) => Stamp::NONE,
                (Some(a), Some(b)) => Stamp::at(a.max(b)),
            };
            if c.expires.is_none()
                && (MAX_CANDIDATES..RELAY_START).contains(&i)
                && let Some(j) = self.open_slot(0..MAX_CANDIDATES, 0..0)
            {
                self.candidates.swap(i, j);
            }
            return false;
        }
        let slot = if crate::relay::geneve::is_relay(addr) {
            self.open_slot(RELAY_START..SLOTS, 0..0)
        } else if expires.is_none() {
            self.open_slot(0..MAX_CANDIDATES, 0..0)
        } else {
            self.open_slot(MAX_CANDIDATES..RELAY_START, 0..MAX_CANDIDATES)
        };
        let Some(slot) = slot else {
            return false;
        };
        let Some(generation) = self.generation.checked_add(1) else {
            return false;
        };
        let expires = Stamp::from(expires);
        if expires.is_none()
            || self.candidates[slot].addr.is_none()
            || self.candidates[slot].expires < expires
        {
            self.candidates[slot] = Candidate {
                addr: Some(addr),
                expires,
                generation,
                ..Candidate::default()
            };
            self.generation = generation;
            return true;
        }
        false
    }
    pub(crate) fn generation(&self, addr: SocketAddr) -> Option<u64> {
        self.candidate(canonical(addr)).map(|c| c.generation)
    }
    fn open_slot(&self, first: Range<usize>, then: Range<usize>) -> Option<usize> {
        let slots = first.chain(then);
        slots
            .clone()
            .find(|&i| self.candidates[i].addr.is_none())
            .or_else(|| {
                slots
                    .filter(|&i| self.candidates[i].expires.is_some())
                    .filter(|&i| {
                        !self.candidates[i]
                            .addr
                            .is_some_and(|addr| self.best == Path::Direct(addr))
                    })
                    .min_by_key(|&i| {
                        let c = &self.candidates[i];
                        let real = c.addr.is_some_and(|addr| self.class(addr) == 0);
                        (c.pong.is_some(), c.pong.is_some() && real, c.expires)
                    })
            })
    }
    pub fn candidates(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.candidates.iter().filter_map(|c| c.addr)
    }
    /// `to` is where the ping went; Tailscale trusts the ping destination.
    pub fn note_pong(&mut self, to: SocketAddr, rtt: Duration, now: Instant) {
        let to = canonical(to);
        // Inside another VPN: never a path; listing that VPN as the underlay opts in.
        if !crate::relay::geneve::is_relay(to) && self.nested.tunnelled(to.ip()) {
            return;
        }
        let Some(c) = self.candidates.iter_mut().find(|c| c.addr == Some(to)) else {
            return;
        };
        c.rtt = Some(rtt);
        c.pong = Stamp::at(now);
        c.answered = Stamp::at(now);
        if c.expires.is_some() {
            c.expires = c.expires.max(Stamp::at(now + LEARNED));
        }
        let this = Quality {
            addr: to,
            rtt,
            class: self.class(to),
        };
        let replace = match self.best {
            Path::Direct(best) if best == to => {
                self.last_pong = Some(now);
                false
            }
            Path::Direct(best)
                if self
                    .last_pong
                    .is_some_and(|t| now.saturating_duration_since(t) <= TRUST) =>
            {
                self.quality(best).is_none_or(|best| {
                    better(
                        this,
                        best,
                        ermine_core::settings::underlay_family().preferred_v6(),
                    )
                })
            }
            _ => true,
        };
        if replace {
            self.select(to, now);
        } else if this.class == 0 {
            self.chosen = true;
        }
    }
    fn quality(&self, addr: SocketAddr) -> Option<Quality> {
        let c = self.candidate(addr)?;
        Some(Quality {
            addr,
            rtt: c.rtt.unwrap_or(Duration::MAX),
            class: self.class(addr),
        })
    }
    fn select(&mut self, addr: SocketAddr, pong: Instant) {
        if self.best != Path::Direct(addr) {
            self.last_rx = None;
            self.silence = None;
        }
        self.best = Path::Direct(addr);
        self.chosen = self.candidates.iter().any(|c| {
            c.addr.is_some_and(|a| self.class(a) == 0)
                && c.pong
                    .is_some_and(|t| pong.saturating_duration_since(t) <= TRUST)
        });
        self.last_pong = Some(pong);
        // A round on DERP may have set this past the trust window.
        self.upgrade_due = self.upgrade_due.min(pong + PING_DERP);
        (self.lapsed, self.lapsed_probe) = (None, None);
    }
    pub fn note_call_me_maybe(&mut self, endpoints: &[SocketAddr], now: Instant) {
        for addr in self.pick(endpoints).into_iter().flatten() {
            self.add(addr, Some(now + LEARNED));
        }
        self.asked = true;
        // The peer chose the addresses: it may not make us flood them.
        if let Some(called) = self.called.get()
            && now < called + CALL_GAP
        {
            self.upgrade_due = self.upgrade_due.min(called + CALL_GAP);
            self.full_due = self.full_due.min(called + CALL_GAP);
            return;
        }
        self.called = Stamp::at(now);
        for c in &mut self.candidates {
            c.ping = Stamp::NONE;
        }
        self.upgrade_due = now;
        self.full_due = now;
    }
    /// An authenticated direct ping starts a round: an idle node would otherwise answer pings on
    /// the direct path, yet send its own packets over DERP.
    pub fn note_ping_from(&mut self, from: SocketAddr, now: Instant) {
        let new = self.add(from, Some(now + LEARNED));
        if new || (!self.settled(now) && self.candidates().any(|c| c == canonical(from))) {
            self.upgrade_due = now;
            self.full_due = now;
            self.asked = true;
        }
    }
    pub fn note_derp_rx(&mut self, region: u16) {
        if region != 0 && !self.advertised {
            self.derp_home = region;
        }
        if self.best == Path::None || matches!(self.best, Path::Derp(_)) {
            self.best = Path::Derp(self.derp_home);
        }
    }
    pub fn forget(&mut self) {
        for c in &mut self.candidates {
            c.pong = Stamp::NONE;
            c.answered = Stamp::NONE;
        }
        self.best = Path::None;
        self.last_pong = None;
        self.last_rx = None;
        self.silence = None;
        (self.lapsed, self.lapsed_probe) = (None, None);
    }
    pub fn note_direct_rx(&mut self, now: Instant) {
        self.last_rx = self.last_rx.max(Some(now));
    }
    pub fn stale(&mut self, now: Instant) -> bool {
        for c in &mut self.candidates {
            if c.expires.is_some_and(|t| now >= t) {
                *c = Candidate::default();
            } else if c
                .pong
                .is_some_and(|t| now.saturating_duration_since(t) > TRUST)
            {
                c.pong = Stamp::NONE;
            }
        }
        if let (Some(addr), Some(probe)) = (self.lapsed, self.lapsed_probe) {
            let answered = self
                .candidate(addr)
                .is_some_and(|c| c.pong.is_some_and(|t| t >= probe));
            if answered || now.saturating_duration_since(probe) >= SILENT_LIMIT {
                (self.lapsed, self.lapsed_probe) = (None, None);
            }
        }
        if self
            .lapsed
            .is_some_and(|a| self.barred(a) || self.candidate(a).is_none())
        {
            (self.lapsed, self.lapsed_probe) = (None, None);
        }
        let Path::Direct(addr) = self.best else {
            return false;
        };
        let trusted =
            |t: Option<Instant>, d| t.is_some_and(|t| now.saturating_duration_since(t) <= d);
        let present = self.candidate(addr).is_some();
        if present && trusted(self.last_pong, TRUST) {
            return false;
        }
        self.best = Path::Derp(self.derp_home);
        (self.lapsed, self.lapsed_probe) = (Some(addr).filter(|&a| !self.barred(a)), None);
        if let Some(c) = self.candidates.iter_mut().find(|c| c.addr == Some(addr)) {
            c.ping = Stamp::NONE;
        }
        self.choose(now);
        self.upgrade_due = now;
        true
    }
    pub fn next_due(&self, now: Instant) -> Option<Instant> {
        // Trust windows end strictly after their bound.
        const SLACK: Duration = Duration::from_millis(1);
        let mut due: Option<Instant> = None;
        let mut at = |t: Instant| due = Some(due.map_or(t, |d| d.min(t)));
        if self.wake != Wake::Idle || self.asked {
            at(self.upgrade_due);
        }
        if let Some((began, probed)) = self.silence {
            at(probed + SILENT_PROBE);
            at(began + SILENT_LIMIT);
        }
        for c in &self.candidates {
            if let Some(t) = c.expires.get() {
                at(t);
            }
            if let Some(t) = c.pong.get() {
                at(t + TRUST + SLACK);
            }
        }
        if let (Some(_), Some(probe)) = (self.lapsed, self.lapsed_probe) {
            at(probe + SILENT_LIMIT);
        }
        if let Path::Direct(_) = self.best {
            at(self.last_pong.map_or(now, |t| t + TRUST + SLACK));
        }
        due
    }
    pub(crate) fn resting(&self) -> bool {
        self.wake == Wake::Idle && !self.asked
    }
    pub fn ask(&mut self, now: Instant) {
        self.asked = true;
        self.upgrade_due = self.upgrade_due.min(now);
    }
    /// Waking starts a round at once: an idle peer's path may have lapsed to DERP.
    pub fn set_active(&mut self, active: bool, now: Instant) {
        match (active, self.wake) {
            (false, _) => self.wake = Wake::Idle,
            (true, Wake::Idle) => {
                self.upgrade_due = self.upgrade_due.min(now);
                self.wake = Wake::Traffic;
            }
            (true, _) => {}
        }
    }
    pub fn set_kept(&mut self, kept: bool, now: Instant) {
        match (kept, self.wake) {
            (false, Wake::Kept) => {
                self.upgrade_due = self.upgrade_due.min(now);
                self.wake = Wake::Traffic;
            }
            (true, Wake::Traffic) => self.wake = Wake::Kept,
            _ => {}
        }
    }
    fn heard(&self, addr: SocketAddr) -> Option<Instant> {
        let pong = self.candidate(addr).and_then(|c| c.pong.get());
        pong.max(self.last_rx)
    }
    /// When `silent` should look at a path in use again. The slack keeps this behind the next
    /// answer of a flow with a packet each second.
    pub(crate) fn silence_due(&self, tx_at: Option<Instant>, now: Instant) -> Option<Instant> {
        const SLACK: Duration = Duration::from_millis(250);
        let Path::Direct(addr) = self.best else {
            return None;
        };
        let sending = tx_at.is_some_and(|t| now.saturating_duration_since(t) < SILENT);
        (sending && self.silence.is_none())
            .then(|| self.heard(addr).map_or(now, |t| t + SILENT + SLACK))
    }
    /// Returns the address to probe now; `tx_at` keeps idle peers silent.
    pub fn silent(&mut self, tx_at: Option<Instant>, now: Instant) -> Option<SocketAddr> {
        let Path::Direct(addr) = self.best else {
            self.silence = None;
            return None;
        };
        let since = |t: Instant| now.saturating_duration_since(t);
        let heard = self.heard(addr);
        let Some((began, probed)) = self.silence else {
            let sending = tx_at.is_some_and(|t| since(t) < SILENT);
            if sending && heard.is_none_or(|t| since(t) >= SILENT) {
                self.silence = Some((now, now));
                return Some(addr);
            }
            return None;
        };
        if heard.is_some_and(|t| t >= began) {
            self.silence = None;
            return None;
        }
        if since(began) >= SILENT_LIMIT {
            self.silence = None;
            self.abandon(addr, now);
            return None;
        }
        if since(probed) < SILENT_PROBE {
            return None;
        }
        self.silence = Some((began, now));
        Some(addr)
    }
    fn abandon(&mut self, addr: SocketAddr, now: Instant) {
        if let Some(c) = self.candidates.iter_mut().find(|c| c.addr == Some(addr)) {
            c.pong = Stamp::NONE;
        }
        self.last_rx = None;
        (self.lapsed, self.lapsed_probe) = (None, None);
        self.last_pong = self.candidates.iter().filter_map(|c| c.pong.get()).max();
        self.best = Path::Derp(self.derp_home);
        self.choose(now);
        self.upgrade_due = now;
    }
    pub fn set_listed(&mut self, listed: bool) {
        self.listed = listed;
    }
    fn good(&self, preferred_v6: Option<bool>) -> bool {
        let Path::Direct(addr) = self.best else {
            return false;
        };
        if let Some(want) = preferred_v6
            && addr.is_ipv6() != want
            && self
                .candidates()
                .any(|c| c.is_ipv6() == want && !crate::relay::geneve::is_relay(c))
        {
            return false;
        }
        !self.listed && self.best_rtt().is_some_and(|rtt| rtt <= GOOD_ENOUGH)
    }
    pub fn ping_round(&mut self, now: Instant) -> Option<PingTargets> {
        self.ping_round_with(now, ermine_core::settings::underlay_family().preferred_v6())
    }
    fn ping_round_with(&mut self, now: Instant, preferred_v6: Option<bool>) -> Option<PingTargets> {
        if now < self.upgrade_due || !(self.wake != Wake::Idle || self.asked) {
            return None;
        }
        let direct = self.settled(now);
        let rival = self.rival_class(now);
        self.upgrade_due = match (direct, self.wake == Wake::Kept && !self.asked) {
            (true, true) => kept_due(now),
            (true, false) => now + PING_ACTIVE,
            // Not for a peer relay: it is unsettled too, but lives on these pings.
            (false, true) if matches!(self.best, Path::Derp(_)) => now + PING_KEPT_DERP,
            (false, _) => now + PING_DERP,
        };
        let mut targets = PingTargets::default();
        let full = !direct || (now >= self.full_due && (!self.good(preferred_v6) || self.asked));
        let heartbeat = match self.best {
            Path::Direct(addr) if !full => Some(addr),
            _ => {
                self.full_due = now + FULL_ROUND;
                None
            }
        };
        let nested = &*self.nested;
        let mut held = false;
        for c in &mut self.candidates {
            let Some(addr) = c.addr else {
                continue;
            };
            if !crate::relay::geneve::is_relay(addr)
                && (nested.tunnelled(addr.ip()) || nested.unroutable(addr.ip()))
            {
                continue;
            }
            // The heartbeat is not rate limited: pongs are the only trust.
            let recent = heartbeat != Some(addr)
                && c.ping
                    .is_some_and(|t| now.saturating_duration_since(t) < PING_INTERVAL);
            let since_ping = c.ping.get().map(|t| now.saturating_duration_since(t));
            let rival_due = rival == Some(class_of(nested, addr))
                && since_ping.is_none_or(|d| d >= RIVAL_EVERY)
                && (rival == Some(2)
                    || c.answered
                        .is_some_and(|t| now.saturating_duration_since(t) <= ANSWERED));
            if (heartbeat.is_some_and(|h| h != addr) && !rival_due) || recent {
                held = true;
                continue;
            }
            c.ping = Stamp::at(now);
            if self.lapsed == Some(addr) && self.lapsed_probe.is_none() {
                self.lapsed_probe = Some(now);
            }
            targets.push(addr);
        }
        self.asked = false;
        // With nothing to ping, ask for the peer's pings, which show its endpoints.
        targets.call_me_maybe = !direct && (targets.addrs[0].is_some() || !held);
        Some(targets)
    }
    fn choose(&mut self, now: Instant) {
        self.choose_with(now, ermine_core::settings::underlay_family().preferred_v6());
    }
    fn choose_with(&mut self, now: Instant, preferred_v6: Option<bool>) {
        let mut champion: Option<(Quality, Option<Instant>)> = None;
        for c in &self.candidates {
            let Some(addr) = c.addr else { continue };
            if c.pong
                .is_none_or(|t| now.saturating_duration_since(t) > TRUST)
            {
                continue;
            }
            let Some(q) = self.quality(addr) else {
                continue;
            };
            if champion.is_none_or(|(best, _)| better(q, best, preferred_v6)) {
                champion = Some((q, c.pong.get()));
            }
        }
        if let Some((q, Some(pong))) = champion {
            self.select(q.addr, pong);
        } else if matches!(self.best, Path::Direct(_)) || self.best == Path::None {
            self.best = Path::Derp(self.derp_home);
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Quality {
    addr: SocketAddr,
    rtt: Duration,
    class: u8,
}

fn address_points(addr: SocketAddr) -> u128 {
    let class = match addr.ip().to_canonical() {
        IpAddr::V4(v4) if v4.is_loopback() => 50,
        IpAddr::V4(v4) if v4.is_link_local() => 30,
        IpAddr::V4(v4) if v4.is_private() => 20,
        IpAddr::V6(v6) if v6.is_loopback() => 50,
        IpAddr::V6(v6) if v6.is_unicast_link_local() => 30,
        IpAddr::V6(v6) if v6.is_unique_local() => 20,
        _ => 0,
    };
    class + 10 * u128::from(addr.is_ipv6())
}

fn class_of(nested: &Nested, addr: SocketAddr) -> u8 {
    if crate::relay::geneve::is_relay(addr) {
        2
    } else {
        u8::from(nested.contains(addr.ip()))
    }
}

fn relay_wins(relay: Duration, direct: Duration, keep: bool) -> bool {
    let (percent, ms) = if keep { (85, 15) } else { (70, 30) };
    relay.as_nanos() * 100 <= direct.as_nanos() * percent
        && direct.saturating_sub(relay) >= Duration::from_millis(ms)
}

// By class (but a much faster relay beats a native direct path), then the preferred family, then
// magicsock's points.
fn better(a: Quality, b: Quality, preferred_v6: Option<bool>) -> bool {
    match (a.class, b.class) {
        (2, 0) => return relay_wins(a.rtt, b.rtt, false),
        (0, 2) => return !relay_wins(b.rtt, a.rtt, true),
        (x, y) if x != y => return x < y,
        _ => {}
    }
    if let Some(want) = preferred_v6
        && a.addr.is_ipv6() != b.addr.is_ipv6()
    {
        return a.addr.is_ipv6() == want;
    }
    let (mut a_pts, mut b_pts) = (address_points(a.addr), address_points(b.addr));
    let (a_ns, b_ns) = (a.rtt.as_nanos(), b.rtt.as_nanos());
    if a_ns < b_ns {
        a_pts += 100 - a_ns * 100 / b_ns;
    } else if b_ns < a_ns {
        b_pts += 100 - b_ns * 100 / a_ns;
    }
    if a_pts <= 1 && b_pts == 0 {
        return false;
    }
    a_pts > b_pts
}

#[derive(Debug, Default)]
pub struct PingTargets {
    pub addrs: [Option<SocketAddr>; SLOTS],
    pub call_me_maybe: bool,
}
impl PingTargets {
    fn push(&mut self, addr: SocketAddr) {
        if let Some(slot) = self.addrs.iter_mut().find(|a| a.is_none()) {
            *slot = Some(addr);
        }
    }
}

fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local() || v6.is_loopback(),
    }
}

pub fn canonical(addr: SocketAddr) -> SocketAddr {
    if crate::relay::geneve::is_relay(addr) {
        return addr;
    }
    // A link-local address means nothing without its interface.
    if let SocketAddr::V6(v6) = addr
        && v6.scope_id() != 0
    {
        return addr;
    }
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
    }
    fn busy(now: Instant) -> PeerPaths {
        let mut p = PeerPaths::new(now);
        p.set_active(true, now);
        p
    }
    fn prefixes(net: &str) -> Arc<Nested> {
        Arc::new(Nested {
            prefixes: vec![net.parse().unwrap_or_default()],
            ..Nested::default()
        })
    }
    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn learned_home_follows_new_disco_and_control_withdrawals() {
        let now = Instant::now();
        let mut paths = PeerPaths::new(now);
        paths.note_derp_rx(901);
        paths.note_derp_rx(902);
        assert_eq!(paths.best(), Path::Derp(902));
        paths.map_home(Some(903));
        paths.note_derp_rx(904);
        assert_eq!(paths.best(), Path::Derp(903));
        paths.map_home(None);
        assert_eq!(paths.best(), Path::Derp(0));
        paths.note_derp_rx(904);
        assert_eq!(paths.best(), Path::Derp(904));
    }

    #[test]
    fn relay_path_gets_a_slot_when_endpoints_fill_the_table() {
        use crate::relay::geneve::relay_addr;
        let now = Instant::now();
        let mut p = busy(now);
        let endpoints: Vec<SocketAddr> = (1..=MAX_CANDIDATES)
            .map(|i| a(&format!("192.0.2.{i}:41641")))
            .collect();
        p.set_endpoints(&endpoints);
        let mapped = a("192.0.2.99:41641");
        assert!(p.add(mapped, Some(now + LEARNED)));
        let server = a("198.51.100.1:40000");
        let relay = relay_addr(server, 3, false);
        assert!(p.add(relay, Some(now + LEARNED)));
        p.note_pong(relay, ms(1), now);
        assert_eq!(p.best(), Path::Direct(relay));
        let round = p.ping_round(now).unwrap_or_default();
        assert!(round.addrs.contains(&Some(relay)));
        let silent = relay_addr(server, 4, false);
        assert!(p.add(silent, Some(now + ms(1))));
        for vni in 5..=7 {
            let expires = now + LEARNED + ms(u64::from(vni));
            assert!(p.add(relay_addr(server, vni, false), Some(expires)));
        }
        let candidate = |addr| p.candidates().any(|c| c == addr);
        assert!(candidate(relay) && !candidate(silent));
        assert_eq!(p.candidates().count(), MAX_CANDIDATES + 1 + 4);
        for e in &endpoints {
            assert!(p.candidates().any(|c| c == *e));
        }
        p.note_pong(mapped, ms(5), now);
        assert_eq!(p.best(), Path::Direct(mapped));
    }

    #[test]
    fn promotion_prefers_low_rtt_then_ipv6() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        p.set_endpoints(&[a("192.0.2.1:41641"), a("[2001:db8::1]:41641")]);
        assert_eq!(p.best(), Path::None);
        p.note_derp_rx(901);
        assert_eq!(p.best(), Path::Derp(901));
        p.note_pong(a("192.0.2.1:41641"), ms(20), now);
        assert_eq!(p.best(), Path::Direct(a("192.0.2.1:41641")));
        p.note_pong(a("[2001:db8::1]:41641"), ms(21), now);
        assert_eq!(p.best(), Path::Direct(a("[2001:db8::1]:41641")));
        p.note_pong(a("192.0.2.1:41641"), ms(5), now);
        assert_eq!(p.best(), Path::Direct(a("192.0.2.1:41641")));
        p.note_pong(a("192.0.2.9:1"), ms(1), now);
        p.note_pong(a("[::ffff:192.0.2.1]:41641"), ms(4), now);
        assert_eq!(p.best(), Path::Direct(a("192.0.2.1:41641")));
    }

    #[test]
    fn a_preferred_family_comes_before_rtt() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let (v4, v6) = (a("192.0.2.1:41641"), a("[2001:db8::1]:41641"));
        p.set_endpoints(&[v4, v6]);
        p.note_pong(v4, ms(1), now);
        p.note_pong(v6, ms(2), now);
        assert_eq!(p.best(), Path::Direct(v4));
        p.choose_with(now, Some(true));
        assert_eq!(p.best(), Path::Direct(v6));
        p.choose_with(now, Some(false));
        assert_eq!(p.best(), Path::Direct(v4));
        let relay = crate::relay::geneve::relay_addr(a("[2001:db8::9]:40000"), 3, false);
        p.add(relay, Some(now + LEARNED));
        p.note_pong(relay, ms(1), now);
        p.choose_with(now, Some(true));
        assert_eq!(p.best(), Path::Direct(v6));
    }

    #[test]
    fn a_stale_faster_measurement_does_not_displace_the_fresh_best() {
        let now = Instant::now();
        let (one, two) = (a("192.0.2.1:1"), a("198.51.100.2:1"));
        let mut p = PeerPaths::new(now);
        p.set_endpoints(&[one, two]);
        p.note_pong(one, ms(20), now);
        p.note_pong(two, ms(22), now);
        assert_eq!(p.best(), Path::Direct(one));
        p.note_pong(one, ms(30), now + ms(3_000));
        assert_eq!(p.best(), Path::Direct(one));
        p.note_pong(two, ms(22), now + ms(3_100));
        assert_eq!(p.best(), Path::Direct(two));
    }

    #[test]
    fn a_marginally_faster_path_does_not_displace() {
        let now = Instant::now();
        let (one, two) = (a("198.51.100.1:1"), a("198.51.100.2:1"));
        let mut p = PeerPaths::new(now);
        p.set_endpoints(&[one, two]);
        p.note_pong(one, ms(20), now);
        p.note_pong(two, Duration::from_micros(19_900), now);
        assert_eq!(p.best(), Path::Direct(one));
        p.note_pong(two, ms(15), now + ms(10));
        assert_eq!(p.best(), Path::Direct(two));
    }

    #[test]
    fn private_beats_public_at_similar_latency() {
        let now = Instant::now();
        let (public, private) = (a("198.51.100.1:1"), a("192.168.1.2:1"));
        let mut p = PeerPaths::new(now);
        p.set_endpoints(&[public, private]);
        p.note_pong(public, ms(10), now);
        p.note_pong(private, ms(11), now);
        assert_eq!(p.best(), Path::Direct(private));
        let mut q = PeerPaths::new(now);
        q.set_endpoints(&[public, private]);
        q.note_pong(public, ms(10), now);
        q.note_pong(private, ms(60), now);
        assert_eq!(q.best(), Path::Direct(public));
    }

    #[test]
    fn better_orders_class_family_then_points() {
        let q = |addr: &str, rtt: u64, class: u8| Quality {
            addr: a(addr),
            rtt: ms(rtt),
            class,
        };
        let (v4, v6) = ("198.51.100.1:1", "[2001:db8::1]:1");
        assert!(better(q(v4, 90, 0), q(v4, 1, 1), None));
        assert!(!better(q(v4, 1, 1), q(v6, 90, 0), None));
        assert!(better(q(v4, 70, 2), q(v4, 190, 0), None));
        assert!(!better(q(v4, 80, 2), q(v4, 100, 0), None));
        assert!(!better(q(v4, 75, 2), q(v4, 100, 0), None));
        assert!(!better(q(v4, 100, 0), q(v4, 75, 2), None));
        assert!(better(q(v4, 90, 0), q(v4, 80, 2), None));
        assert!(better(q(v4, 90, 1), q(v4, 10, 2), None));
        assert!(better(q(v4, 90, 0), q(v6, 1, 0), Some(false)));
        assert!(better(q(v6, 90, 0), q(v4, 1, 0), Some(true)));
        assert!(better(q(v6, 21, 0), q(v4, 20, 0), None));
        assert!(!better(q(v6, 40, 0), q(v4, 20, 0), None));
        assert!(better(
            q("127.0.0.1:1", 12, 0),
            q("10.0.0.1:1", 10, 0),
            None
        ));
        assert!(better(
            q("[fe80::1]:1", 12, 0),
            q("10.0.0.1:1", 10, 0),
            None
        ));
        assert!(better(q("[fd00::1]:1", 11, 0), q(v4, 10, 0), None));
        assert!(!better(q(v4, 10, 0), q(v4, 10, 0), None));
    }

    #[test]
    fn data_alone_does_not_keep_a_path_trusted() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        p.set_endpoints(&[a("192.0.2.1:1")]);
        p.set_derp_home(900);
        p.note_pong(a("192.0.2.1:1"), ms(5), now);
        assert!(!p.stale(now + TRUST));
        p.note_direct_rx(now + ms(14_000));
        assert!(!p.stale(now + ms(15_000)));
        assert!(p.stale(now + TRUST + ms(1)));
        assert_eq!(p.best(), Path::Derp(900));
        assert!(!p.stale(now + ms(30_000)));
        p.note_pong(a("192.0.2.1:1"), ms(5), now + ms(40_000));
        p.note_direct_rx(now + ms(50_000));
        assert_eq!(
            p.next_due(now + ms(50_000)),
            Some(now + ms(40_000) + TRUST + ms(1))
        );
    }

    #[test]
    fn a_quiet_path_stays_a_send_target_until_a_probe_fails() {
        let now = Instant::now();
        let direct = a("192.0.2.1:1");
        let mut p = PeerPaths::new(now);
        p.set_endpoints(&[direct]);
        p.set_derp_home(900);
        p.note_pong(direct, ms(5), now);
        assert_eq!(p.lapsed(), None);
        let idle = now + ms(30_000);
        assert!(p.stale(idle));
        assert_eq!((p.best(), p.lapsed()), (Path::Derp(900), Some(direct)));
        p.set_active(true, idle);
        assert!(
            p.ping_round(idle)
                .is_some_and(|t| t.addrs.contains(&Some(direct)))
        );
        p.note_pong(direct, ms(5), idle + ms(10));
        assert_eq!((p.best(), p.lapsed()), (Path::Direct(direct), None));
        let later = idle + ms(60_000);
        assert!(p.stale(later));
        assert_eq!(p.lapsed(), Some(direct));
        assert!(p.ping_round(later).is_some());
        assert!(!p.stale(later + ms(1_999)));
        assert_eq!(p.lapsed(), Some(direct));
        p.stale(later + SILENT_LIMIT);
        assert_eq!((p.best(), p.lapsed()), (Path::Derp(900), None));
    }

    #[test]
    fn a_lapsed_path_that_answers_again_leaves_no_deadline_behind() {
        let now = Instant::now();
        let direct = a("192.0.2.1:1");
        let mut p = busy(now);
        p.set_endpoints(&[direct]);
        p.set_derp_home(900);
        p.note_pong(direct, ms(20), now);
        p.set_active(false, now);
        let idle = now + ms(16_000);
        assert!(p.stale(idle));
        assert_eq!(p.lapsed(), Some(direct));
        p.set_active(true, idle);
        assert!(
            p.ping_round(idle)
                .is_some_and(|t| t.addrs.contains(&Some(direct)))
        );
        let mut at = idle + ms(20);
        p.note_pong(direct, ms(20), at);
        assert_eq!((p.best(), p.lapsed()), (Path::Direct(direct), None));
        for step in 0..10 {
            let due = p.next_due(at).expect("an active peer has a deadline");
            assert!(due > at, "step {step}: a deadline in the past");
            at = due;
            p.stale(at);
            if p.ping_round(at).is_some() {
                at += ms(20);
                p.note_pong(direct, ms(20), at);
            }
        }
        assert_eq!(p.best(), Path::Direct(direct));
        assert!(at.duration_since(idle) >= 10 * PING_ACTIVE);
        assert!(p.stale(at + ms(60_000)));
        assert!(p.ping_round(at + ms(60_000)).is_some());
        p.forget();
        assert_eq!(
            p.next_due(at + ms(120_000)),
            Some(at + ms(60_000) + PING_DERP)
        );
    }

    #[test]
    fn a_stamp_is_an_instant_in_eight_bytes() {
        assert_eq!(size_of::<Stamp>(), 8);
        assert!(size_of::<Candidate>() <= 88);
        let now = Instant::now();
        let earlier = now.checked_sub(ms(1_500)).unwrap_or(now);
        for t in [
            now,
            now + Duration::from_nanos(1),
            now + ms(86_400_000),
            earlier,
        ] {
            assert_eq!(Stamp::at(t).get(), Some(t));
            assert_eq!(Stamp::from(Some(t)), Stamp::at(t));
        }
        assert!(Stamp::at(earlier) <= Stamp::at(now) && Stamp::at(now) < Stamp::at(now + ms(1)));
        assert_eq!(Stamp::from(None), Stamp::NONE);
        assert_eq!(Stamp::default().get(), None);
        assert!(Stamp::NONE < Stamp::at(earlier) && Stamp::NONE.is_none());
        assert!(Stamp::NONE.is_none_or(|_| false) && !Stamp::NONE.is_some_and(|_| true));
        assert!(Stamp::at(now).is_some_and(|t| t == now));
    }

    #[test]
    fn kept_peers_beat_together_within_trust() {
        let now = Instant::now();
        let (one, two) = (a("192.0.2.1:1"), a("192.0.2.2:1"));
        let mut p = PeerPaths::new(now);
        let mut q = PeerPaths::new(now);
        for (p, addr, at) in [(&mut p, one, now), (&mut q, two, now + ms(3_100))] {
            p.set_endpoints(&[addr]);
            p.note_pong(addr, ms(5), at);
            p.set_active(true, at);
            p.set_kept(true, at);
            assert!(p.ping_round(at).is_some());
        }
        let (dp, dq) = (p.next_due(now).unwrap(), q.next_due(now).unwrap());
        assert_eq!(dp, dq, "one wake for both");
        assert!(dp - now >= KEPT_LEAD && dp - now < TRUST);
        assert!(p.ping_round(dp).is_some() && q.ping_round(dq).is_some());
        p.note_pong(one, ms(5), dp);
        assert_eq!(p.next_due(dp), Some(dp + PING_KEPT));
        let t = dp + ms(1_000);
        p.set_kept(false, t);
        assert!(p.ping_round(t).is_some());
        assert_eq!(p.next_due(t), Some(t + PING_ACTIVE));
    }

    #[test]
    fn a_kept_peer_on_derp_is_pinged_rarely_until_it_answers_or_is_used() {
        let now = Instant::now();
        let addr = a("192.0.2.1:1");
        let mut p = busy(now);
        p.set_endpoints(&[addr]);
        p.note_derp_rx(901);
        p.set_kept(true, now);
        let rounds = (0..60)
            .filter(|&s| p.ping_round(now + ms(s * 1_000)).is_some())
            .count();
        assert!((2..=3).contains(&rounds), "{rounds}");
        let t = now + ms(61_000);
        p.set_kept(false, t);
        assert!(p.ping_round(t).is_some(), "traffic starts a round");
        p.set_kept(true, t);
        let t = t + ms(60_000);
        assert!(p.ping_round(t).is_some());
        p.note_pong(addr, ms(5), t);
        for s in 1..=60 {
            let t = t + ms(s * 1_000);
            assert!(!p.stale(t), "lapsed after {s} s");
            if p.ping_round(t).is_some() {
                p.note_pong(addr, ms(5), t);
            }
        }
    }

    #[test]
    fn a_kept_peer_relay_path_does_not_lapse() {
        let now = Instant::now();
        let relay = crate::relay::geneve::relay_addr(a("198.51.100.1:40000"), 3, false);
        let mut p = busy(now);
        p.note_derp_rx(901);
        p.set_kept(true, now);
        p.add(relay, Some(now + LEARNED));
        p.note_pong(relay, ms(5), now);
        for s in 1..=600 {
            let t = now + ms(s * 1_000);
            assert!(!p.stale(t), "lapsed after {s} s");
            if p.ping_round(t).is_some() {
                p.note_pong(relay, ms(5), t);
            }
        }
        assert_eq!(p.best(), Path::Direct(relay));
    }

    #[test]
    fn a_learned_address_that_answers_outlives_its_expiry() {
        let now = Instant::now();
        let learned = a("192.0.2.1:1");
        let mut p = PeerPaths::new(now);
        p.add(learned, Some(now + LEARNED));
        p.note_pong(learned, ms(5), now + ms(50_000));
        p.stale(now + ms(70_000));
        assert!(p.candidates().any(|c| c == learned));
        p.stale(now + ms(110_000));
        assert_eq!(p.candidates().count(), 0);
    }

    #[test]
    fn idle_peers_ping_only_on_traffic_or_when_asked() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let addr = a("192.0.2.1:1");
        p.set_endpoints(&[addr]);
        p.note_pong(addr, ms(5), now);
        assert!(p.ping_round(now).is_none());
        assert!(p.ping_round(now + ms(60_000)).is_none());
        let t = now + ms(60_000);
        p.set_active(true, t);
        assert!(p.ping_round(t).is_some());
        assert!(p.ping_round(t + ms(2_999)).is_none());
        assert!(p.ping_round(t + ms(3_000)).is_some());
        p.set_active(false, t + ms(4_000));
        assert!(p.ping_round(t + ms(30_000)).is_none());
        p.note_call_me_maybe(&[addr], t + ms(31_000));
        assert!(p.ping_round(t + ms(31_000)).is_some());
        assert!(p.ping_round(t + ms(60_000)).is_none());
        p.note_ping_from(a("192.0.2.9:1"), t + ms(61_000));
        assert!(p.ping_round(t + ms(61_000)).is_some());
        assert!(p.ping_round(t + ms(90_000)).is_none());
    }

    #[test]
    fn idle_peers_have_deadlines_only_for_trust_and_rounds() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let addr = a("192.0.2.1:1");
        p.set_endpoints(&[addr]);
        assert_eq!(p.next_due(now), None);
        p.note_pong(addr, ms(5), now);
        assert_eq!(p.best(), Path::Direct(addr));
        let lapse = p.next_due(now).expect("trust deadline");
        assert_eq!(lapse, now + TRUST + ms(1));
        assert!(!p.stale(now + TRUST));
        assert!(p.stale(lapse));
        assert!(!matches!(p.best(), Path::Direct(_)));
        assert_eq!(p.next_due(lapse), None, "idle and demoted: no wake");
        p.set_active(true, lapse);
        assert_eq!(p.next_due(lapse), Some(lapse));
        assert!(p.ping_round(lapse).is_some());
        let due = p.next_due(lapse).expect("next round");
        assert!(due > lapse && due <= lapse + PING_DERP);
    }

    #[test]
    fn silent_path_is_probed_then_abandoned() {
        let now = Instant::now();
        let mut p = busy(now);
        let dead = a("192.0.2.1:1");
        p.set_endpoints(&[dead]);
        p.set_derp_home(900);
        p.note_pong(dead, ms(5), now);
        assert_eq!(p.silent(Some(now), now), None);
        assert_eq!(p.silent(None, now + ms(9_000)), None);
        assert_eq!(p.silent(Some(now), now + ms(9_000)), None);
        let t = now + ms(9_000);
        assert_eq!(p.silent(Some(t), t), Some(dead));
        assert_eq!(p.silent(Some(t), t + ms(250)), None);
        assert_eq!(p.silent(Some(t), t + ms(500)), Some(dead));
        assert_eq!(p.best(), Path::Direct(dead));
        assert_eq!(p.silent(Some(t), t + ms(2_000)), None);
        assert_eq!(p.best(), Path::Derp(900));
        let round = p.ping_round(t + ms(2_000)).unwrap_or_default();
        assert!(round.call_me_maybe && round.addrs[0] == Some(dead));
        p.note_pong(dead, ms(5), t + ms(2_100));
        assert_eq!(p.best(), Path::Direct(dead));
    }

    #[test]
    fn one_lost_pong_or_returning_data_keeps_the_path() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let addr = a("192.0.2.1:1");
        p.set_endpoints(&[addr]);
        p.note_pong(addr, ms(5), now);
        let t = now + ms(5_000);
        assert_eq!(p.silent(Some(t), t), Some(addr));
        p.note_pong(addr, ms(5), t + ms(600));
        assert_eq!(p.silent(Some(t + ms(700)), t + ms(700)), None);
        assert_eq!(p.best(), Path::Direct(addr));
        let t = t + ms(5_000);
        assert_eq!(p.silent(Some(t), t), Some(addr));
        p.note_direct_rx(t + ms(100));
        assert_eq!(p.silent(Some(t), t + ms(3_000)), None);
        assert_eq!(p.best(), Path::Direct(addr));
    }

    #[test]
    fn abandoning_a_path_moves_to_another_that_answers() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let (dead, live) = (a("192.0.2.1:1"), a("192.0.2.2:1"));
        p.set_endpoints(&[dead, live]);
        p.note_pong(live, ms(9), now);
        p.note_pong(dead, ms(1), now + ms(100));
        assert_eq!(p.best(), Path::Direct(dead));
        p.note_pong(live, ms(9), now + ms(2_500));
        assert_eq!(p.best(), Path::Direct(dead));
        let t = now + ms(3_000);
        assert_eq!(p.silent(Some(t), t), Some(dead));
        assert_eq!(p.silent(Some(t), t + ms(2_000)), None);
        assert_eq!(p.best(), Path::Direct(live));
        assert!(!p.stale(t + ms(2_250)));
        assert_eq!(p.best(), Path::Direct(live));
    }

    fn full_round(p: &mut PeerPaths, at: Instant) -> bool {
        p.ping_round(at).is_some_and(|r| r.addrs[1].is_some())
    }

    #[test]
    fn a_fast_direct_path_skips_full_rounds() {
        let now = Instant::now();
        let (fast, other) = (a("192.0.2.1:1"), a("192.0.2.2:1"));
        let mut p = busy(now);
        p.set_endpoints(&[fast, other]);
        p.note_pong(fast, ms(2), now);
        let mut t = now;
        for _ in 0..50 {
            t += PING_ACTIVE;
            p.note_pong(fast, ms(2), t);
            assert!(!full_round(&mut p, t), "heartbeat only at {t:?}");
        }
        assert!(t - now > FULL_ROUND * 2);
    }

    #[test]
    fn a_slower_or_listed_direct_path_keeps_full_rounds() {
        let now = Instant::now();
        let (one, two) = (a("192.0.2.1:1"), a("192.0.2.2:1"));
        let mut p = busy(now);
        p.set_endpoints(&[one, two]);
        p.note_pong(one, ms(20), now);
        assert!(full_round(&mut p, now));
        let t = now + FULL_ROUND;
        p.note_pong(one, ms(20), t);
        assert!(full_round(&mut p, t));
        let mut q = busy(now);
        q.set_endpoints(&[one, two]);
        q.note_pong(one, ms(2), now);
        q.set_listed(true);
        let t = now + FULL_ROUND;
        q.note_pong(one, ms(2), t);
        assert!(full_round(&mut q, t));
        q.set_listed(false);
        let t = t + FULL_ROUND;
        q.note_pong(one, ms(2), t);
        assert!(!full_round(&mut q, t));
    }

    #[test]
    fn lost_heartbeat_pongs_do_not_demote_before_the_path_is_probed_each_beat() {
        let now = Instant::now();
        let (one, two) = (a("192.0.2.1:1"), a("192.0.2.2:1"));
        let mut p = busy(now);
        p.set_derp_home(900);
        p.set_endpoints(&[one, two]);
        p.note_pong(one, ms(20), now);
        assert!(p.ping_round(now).is_some());
        for beat in 1..=5 {
            let at = now + PING_ACTIVE * beat;
            let round = p.ping_round(at).unwrap_or_default();
            assert_eq!(round.addrs[0], Some(one), "beat {beat}");
            assert_eq!(round.addrs[1], None, "beat {beat}");
        }
        let at = now + TRUST + ms(1);
        assert!(p.stale(at));
        assert_eq!(p.best(), Path::Derp(900));
        let round = p.ping_round(at).unwrap_or_default();
        assert!(round.addrs.contains(&Some(one)));
    }

    #[test]
    fn a_fast_path_of_the_other_family_does_not_skip_rounds_when_one_is_preferred() {
        let now = Instant::now();
        let (v4, v6) = (a("192.0.2.1:1"), a("[2001:db8::1]:1"));
        let mut p = busy(now);
        p.set_endpoints(&[v4, v6]);
        p.note_pong(v4, ms(2), now);
        let full = |p: &mut PeerPaths, at, family| {
            p.ping_round_with(at, family)
                .is_some_and(|r| r.addrs[1].is_some())
        };
        let t = now + FULL_ROUND;
        p.note_pong(v4, ms(2), t);
        assert!(!full(&mut p, t, None));
        let t = t + FULL_ROUND;
        p.note_pong(v4, ms(2), t);
        assert!(!full(&mut p, t, Some(false)));
        let t = t + FULL_ROUND;
        p.note_pong(v4, ms(2), t);
        assert!(full(&mut p, t, Some(true)));
    }

    #[test]
    fn a_call_me_maybe_gets_a_full_round_from_a_fast_path() {
        let now = Instant::now();
        let (one, two) = (a("192.0.2.1:1"), a("192.0.2.2:1"));
        let mut p = busy(now);
        p.set_endpoints(&[one, two]);
        p.note_pong(one, ms(2), now);
        let t = now + FULL_ROUND + ms(1);
        p.note_pong(one, ms(2), t);
        p.note_call_me_maybe(&[two], t);
        assert!(full_round(&mut p, t));
    }

    #[test]
    fn repeated_call_me_maybes_get_one_round_a_second() {
        let now = Instant::now();
        let mut p = busy(now);
        let mut rounds = 0;
        for n in 0..200_u16 {
            let t = now + ms(u64::from(n) * 10);
            p.note_call_me_maybe(&[SocketAddr::from(([192, 0, 2, 1], 1000 + n))], t);
            rounds += u32::from(p.ping_round(t).is_some());
        }
        assert_eq!(rounds, 2);
    }

    #[test]
    fn ping_cadence_and_call_me_maybe() {
        let now = Instant::now();
        let mut p = busy(now);
        p.set_endpoints(&[a("192.0.2.1:1"), a("192.0.2.2:1")]);
        let round = p.ping_round(now);
        assert!(
            round
                .as_ref()
                .is_some_and(|r| r.call_me_maybe && r.addrs[1].is_some())
        );
        assert!(p.ping_round(now + ms(4_999)).is_none());
        assert!(p.ping_round(now + PING_DERP).is_some());
        p.note_call_me_maybe(&[a("198.51.100.7:9")], now + ms(5_001));
        let round = p.ping_round(now + ms(5_001));
        assert!(round.is_some_and(|r| r.addrs.contains(&Some(a("198.51.100.7:9")))));
        let t = now + ms(6_000);
        p.note_pong(a("198.51.100.7:9"), ms(3), t);
        let round = p.ping_round(t + PING_DERP);
        assert!(round.is_some_and(|r| !r.call_me_maybe
            && r.addrs[0] == Some(a("198.51.100.7:9"))
            && r.addrs[1].is_none()));
        assert!(p.stale(t + LEARNED + TRUST + ms(1)));
        assert!(!p.candidates().any(|c| c == a("198.51.100.7:9")));
    }

    #[test]
    fn a_direct_ping_wakes_an_idle_peer_on_derp() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let known = a("192.0.2.1:41641");
        p.set_endpoints(&[known]);
        p.note_derp_rx(4);
        assert!(p.ping_round(now).is_none());
        p.note_ping_from(known, now);
        let round = p.ping_round(now);
        assert!(round.is_some_and(|r| r.addrs.contains(&Some(known))));
        p.note_pong(known, ms(30), now);
        p.note_ping_from(known, now + ms(10));
        assert!(p.ping_round(now + ms(10)).is_none());
    }

    #[test]
    fn candidates_without_a_route_are_not_pinged() {
        let now = Instant::now();
        let mut p = busy(now);
        let (v4, v6) = (a("192.0.2.1:41641"), a("[2001:db8::1]:41641"));
        p.set_endpoints(&[v4, v6]);
        p.set_nested(Arc::new(Nested {
            unroutable: vec![v6.ip()],
            ..Nested::default()
        }));
        let round = p.ping_round(now).unwrap_or_default();
        assert!(round.addrs.contains(&Some(v4)) && !round.addrs.contains(&Some(v6)));
        p.set_nested(Arc::default());
        let round = p.ping_round(now + PING_DERP).unwrap_or_default();
        assert!(round.addrs.contains(&Some(v6)));
    }

    #[test]
    fn our_own_addresses_are_never_candidates() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let (bridge, public) = (a("172.18.0.1:41641"), a("192.0.2.1:41641"));
        p.set_endpoints(&[bridge, public]);
        assert_eq!(p.candidates().count(), 2);
        p.set_nested(Arc::new(Nested {
            own: vec![bridge],
            ..Nested::default()
        }));
        assert_eq!(p.candidates().collect::<Vec<_>>(), [public]);
        p.set_endpoints(&[bridge, public]);
        assert_eq!(p.candidates().collect::<Vec<_>>(), [public]);
        assert!(p.add(a("172.18.0.1:41642"), None));
    }

    #[test]
    fn candidate_table_is_bounded_and_keeps_control_entries() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let control: Vec<_> = (1..=6).map(|i| a(&format!("192.0.2.{i}:1"))).collect();
        p.set_endpoints(&control);
        for i in 0..20u64 {
            p.note_ping_from(a(&format!("198.51.100.{i}:1")), now + ms(i));
        }
        assert_eq!(p.candidates().count(), RELAY_START);
        assert!(control.iter().all(|c| p.candidates().any(|x| x == *c)));
        assert!(p.candidates().any(|x| x == a("198.51.100.19:1")));
        p.set_endpoints(&control[..1]);
        assert_eq!(p.candidates().count(), RELAY_START - control.len() + 1);
    }

    #[test]
    fn long_endpoint_lists_keep_routable_addresses() {
        let now = Instant::now();
        let mut lan: Vec<_> = (1..=30).map(|i| a(&format!("10.0.0.{i}:1"))).collect();
        lan.push(a("192.0.2.1:1"));
        lan.push(a("[2001:db8::1]:1"));
        let kept = |p: &PeerPaths| {
            (
                p.candidates().filter(|c| c.ip().is_ipv4()).count(),
                p.candidates().any(|c| c == a("192.0.2.1:1")),
                p.candidates().any(|c| c == a("[2001:db8::1]:1")),
            )
        };
        let mut control = PeerPaths::new(now);
        control.set_endpoints(&lan);
        assert_eq!(kept(&control), (MAX_CANDIDATES - 1, true, true));
        assert_eq!(control.candidates().count(), MAX_CANDIDATES);
        let mut told = PeerPaths::new(now);
        told.note_call_me_maybe(&lan, now);
        assert_eq!(kept(&told), (MAX_CANDIDATES - 1, true, true));
        lan.reverse();
        control.set_endpoints(&lan);
        assert_eq!(control.candidates().count(), MAX_CANDIDATES);
        assert!(
            lan[..2]
                .iter()
                .all(|e| control.candidates().any(|c| c == *e))
        );
    }

    #[test]
    fn a_working_endpoint_survives_a_long_list() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let lan = a("10.0.0.5:1");
        p.set_endpoints(&[lan]);
        p.note_pong(lan, ms(1), now);
        let mut list: Vec<_> = (1..=MAX_CANDIDATES + 4)
            .map(|i| a(&format!("192.0.2.{i}:1")))
            .collect();
        list.push(lan);
        p.set_endpoints(&list);
        assert_eq!(p.best(), Path::Direct(lan));
        assert_eq!(p.candidates().count(), MAX_CANDIDATES);
    }

    #[test]
    fn a_full_table_of_control_addresses_keeps_the_learned_path_in_use() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let learned: Vec<SocketAddr> = (1..=5).map(|i| a(&format!("192.0.2.{i}:1"))).collect();
        for &addr in &learned {
            p.add(addr, Some(now + LEARNED));
        }
        let used = learned[4];
        p.note_pong(used, ms(1), now);
        assert_eq!(p.best(), Path::Direct(used));
        let control: Vec<SocketAddr> = (1..=16).map(|i| a(&format!("198.51.100.{i}:1"))).collect();
        p.set_endpoints(&control);
        assert_eq!(p.best(), Path::Direct(used));
        assert!(p.candidates().any(|addr| addr == used));
    }

    #[test]
    fn a_fallback_that_answered_stays_after_its_pong_lapses() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let fallback = a("192.168.1.5:1");
        p.add(fallback, None);
        p.note_pong(fallback, ms(1), now);
        p.candidates[0].pong = Stamp::NONE;
        let mut list: Vec<SocketAddr> = (1..=16).map(|i| a(&format!("198.51.100.{i}:1"))).collect();
        list.extend((1..=5).map(|i| a(&format!("192.168.1.{i}:1"))));
        assert!(p.pick(&list).contains(&Some(fallback)));
    }

    #[test]
    fn addresses_are_those_that_answered() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let (answered, claimed) = (a("192.168.1.5:1"), a("192.168.1.20:1"));
        for addr in [answered, claimed] {
            p.add(addr, Some(now + LEARNED));
        }
        p.note_pong(answered, ms(1), now);
        assert!(p.addresses(now).eq([(answered.ip(), now)]));
    }

    #[test]
    fn an_unused_address_stays_listed_between_probes() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let (v4, v6) = (a("192.168.1.5:1"), a("[fd00::5]:1"));
        p.add(v4, None);
        p.add(v6, None);
        p.note_pong(v6, ms(9), now);
        p.note_pong(v4, ms(1), now);
        let later = now + TRUST + ms(1);
        p.note_pong(v4, ms(1), later);
        p.stale(later);
        assert!(p.addresses(later).eq([(v4.ip(), later), (v6.ip(), now)]));
        assert!(p.addresses(now + ANSWERED + ms(1)).eq([(v4.ip(), later)]));
    }

    #[test]
    fn link_local_keeps_its_interface() {
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::2".parse().unwrap_or(std::net::Ipv6Addr::LOCALHOST),
            41641,
            0,
            3,
        ));
        assert_eq!(canonical(scoped), scoped);
        assert_eq!(canonical(a("[::ffff:192.0.2.1]:1")), a("192.0.2.1:1"));
    }

    #[test]
    fn local_addresses_keep_places_behind_a_long_public_list() {
        let now = Instant::now();
        let p = PeerPaths::new(now);
        let ula = a("[fd00::1]:1");
        let mut list = vec![ula];
        list.extend((1..=MAX_CANDIDATES).map(|i| a(&format!("192.0.2.{i}:1"))));
        let picked = p.pick(&list);
        assert_eq!(picked.len(), MAX_CANDIDATES);
        assert!(picked.contains(&Some(ula)));
    }

    #[test]
    fn the_path_in_use_survives_a_long_list() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let local = |i| a(&format!("10.8.0.{i}:1"));
        let mut list: Vec<_> = (1..=MAX_CANDIDATES).map(local).collect();
        for (i, &addr) in list.iter().enumerate() {
            p.add(addr, None);
            p.note_pong(addr, ms(u64::try_from(100 - i).unwrap_or(1)), now);
        }
        let Path::Direct(best) = p.best() else {
            panic!("no direct path");
        };
        list.extend((1..=8).map(|i| a(&format!("192.0.2.{i}:1"))));
        p.set_endpoints(&list);
        assert_eq!(p.best(), Path::Direct(best));
    }

    #[test]
    fn an_answering_nested_address_survives_a_long_dead_list() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        p.set_nested(prefixes("10.8.0.0/16"));
        let working = a("10.8.0.1:1");
        p.add(working, None);
        p.note_pong(working, ms(1), now);
        let mut list: Vec<_> = (1..=MAX_CANDIDATES)
            .map(|i| a(&format!("192.0.2.{i}:1")))
            .collect();
        list.push(working);
        p.set_endpoints(&list);
        assert!(p.candidates().any(|addr| addr == working));
    }

    #[test]
    fn nested_addresses_do_not_crowd_out_real_ones() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        p.set_nested(prefixes("10.8.0.0/16"));
        let nested = |i| a(&format!("10.8.0.{i}:1"));
        let real = a("192.0.2.1:1");
        let mut list: Vec<_> = (1..=MAX_CANDIDATES).map(nested).collect();
        for &addr in &list {
            p.add(addr, None);
            p.note_pong(addr, ms(1), now);
        }
        list.push(real);
        assert!(p.pick(&list).contains(&Some(real)));
        let mut p = PeerPaths::new(now);
        p.set_nested(prefixes("10.8.0.0/16"));
        let learned = now + LEARNED;
        p.add(real, Some(learned));
        p.note_pong(real, ms(5), now);
        for i in 0..SLOTS {
            p.add(nested(i + 1), Some(learned));
            p.note_pong(nested(i + 1), ms(1), now);
        }
        assert_eq!(p.best(), Path::Direct(real));
        p.add(a("192.0.2.2:1"), Some(learned));
        assert!(p.candidates().any(|addr| addr == real));
    }

    #[test]
    fn the_kernel_lookup_overrides_prefixes() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap_or(IpAddr::from([0; 4]));
        let nested = Nested {
            exact: vec![(ip("10.8.0.1"), false), (ip("192.168.1.9"), true)],
            prefixes: vec!["10.8.0.0/16".parse().unwrap_or_default()],
            ..Nested::default()
        };
        assert!(!nested.contains(ip("10.8.0.1")));
        assert!(nested.contains(ip("192.168.1.9")));
        assert!(nested.contains(ip("::ffff:192.168.1.9")));
        assert!(nested.contains(ip("10.8.0.2")));
        assert!(!nested.contains(ip("192.168.1.10")));
    }

    #[test]
    fn a_lapsed_path_behind_another_vpn_is_not_kept() {
        let now = Instant::now();
        let direct = a("192.0.2.1:1");
        let unroutable = Arc::new(Nested {
            unroutable: vec![direct.ip()],
            ..Nested::default()
        });
        for nested in [prefixes("192.0.2.0/24"), unroutable] {
            for before in [true, false] {
                let mut p = busy(now);
                p.set_endpoints(&[direct]);
                p.set_derp_home(900);
                p.note_pong(direct, ms(20), now);
                let late = now + ms(16_000);
                if before {
                    p.set_nested(Arc::clone(&nested));
                }
                assert!(p.stale(late));
                p.set_nested(Arc::clone(&nested));
                p.stale(late);
                assert_eq!((p.best(), p.lapsed()), (Path::Derp(900), None));
            }
        }
    }

    #[test]
    fn a_map_without_the_best_address_moves_to_the_next_at_once() {
        let now = Instant::now();
        let (first, second) = (a("192.0.2.1:1"), a("192.0.2.2:1"));
        let mut p = busy(now);
        p.set_endpoints(&[first, second]);
        p.set_derp_home(900);
        p.note_pong(second, ms(30), now);
        p.note_pong(first, ms(5), now);
        assert_eq!(p.best(), Path::Direct(first));
        p.set_endpoints(&[second]);
        p.stale(now);
        assert_eq!(p.best(), Path::Direct(second));
    }

    #[test]
    fn nested_paths_are_never_taken_or_probed() {
        use crate::relay::geneve::relay_addr;
        let now = Instant::now();
        let mut p = busy(now);
        p.set_nested(prefixes("10.8.0.0/24"));
        let (nested, real) = (a("10.8.0.2:1"), a("192.0.2.1:1"));
        let relay = relay_addr(a("198.51.100.1:40000"), 3, false);
        p.note_derp_rx(901);
        for addr in [nested, real, relay] {
            p.add(addr, Some(now + LEARNED));
        }
        p.note_pong(relay, ms(1), now);
        p.note_pong(nested, ms(30), now);
        assert_eq!(p.best(), Path::Direct(relay));
        assert!(!p.native());
        let round = p.ping_round(now).unwrap_or_default();
        assert!(round.call_me_maybe && round.addrs.contains(&Some(real)));
        assert!(!round.addrs.contains(&Some(nested)));
        p.note_pong(real, ms(10), now);
        assert_eq!(p.best(), Path::Direct(real));
        assert!(p.native());
    }

    #[test]
    fn listed_learned_address_leaves_the_reserved_slots() {
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        let mapped = a("192.0.2.99:1");
        p.add(mapped, Some(now + LEARNED));
        p.note_pong(mapped, ms(5), now);
        let mut control: Vec<_> = (1..MAX_CANDIDATES)
            .map(|i| a(&format!("198.51.100.{i}:1")))
            .collect();
        control.push(mapped);
        p.set_endpoints(&control);
        assert_eq!(p.best(), Path::Direct(mapped));
        assert!(
            p.candidates[..MAX_CANDIDATES]
                .iter()
                .all(|c| c.expires.is_none())
        );
        for i in 0..4 {
            assert!(p.add(a(&format!("203.0.113.{i}:1")), Some(now + LEARNED)));
        }
        assert_eq!(p.candidates().count(), RELAY_START);
        assert_eq!(p.best(), Path::Direct(mapped));
    }

    #[test]
    fn relay_paths_keep_identity_and_yield_to_a_direct_path_as_fast() {
        use crate::relay::geneve::relay_addr;
        let server = a("192.0.2.50:4000");
        let (r1, r2) = (relay_addr(server, 1, false), relay_addr(server, 2, false));
        assert_ne!(canonical(r1), canonical(r2));
        let now = Instant::now();
        let mut p = PeerPaths::new(now);
        p.set_endpoints(&[a("192.0.2.1:41641")]);
        p.note_derp_rx(901);
        p.add(r1, Some(now + Duration::from_secs(60)));
        p.add(r2, Some(now + Duration::from_secs(60)));
        p.note_pong(r2, ms(5), now);
        assert_eq!(p.best(), Path::Direct(r2));
        p.note_pong(a("192.0.2.1:41641"), ms(50), now);
        assert_eq!(p.best(), Path::Direct(r2));
        p.note_pong(a("192.0.2.1:41641"), ms(6), now);
        assert_eq!(p.best(), Path::Direct(a("192.0.2.1:41641")));
    }

    #[test]
    fn a_faster_relay_replaces_a_slow_direct_path_and_both_stay_measured() {
        use crate::relay::geneve::relay_addr;
        let t0 = Instant::now();
        let mut p = busy(t0);
        let direct = a("192.0.2.1:41641");
        let relay = relay_addr(a("192.0.2.50:4000"), 3, false);
        p.set_endpoints(&[direct]);
        p.note_pong(direct, ms(190), t0);
        assert!(p.slow() && p.native());
        p.add(relay, Some(t0 + LEARNED));
        let round = p.ping_round(t0).expect("full round");
        assert!(round.addrs.contains(&Some(relay)));
        let t1 = t0 + RIVAL_EVERY + Duration::from_secs(1);
        p.note_pong(direct, ms(190), t1);
        let round = p.ping_round(t1).expect("heartbeat");
        assert!(round.addrs.contains(&Some(direct)) && round.addrs.contains(&Some(relay)));
        assert!(!round.call_me_maybe);
        p.note_pong(relay, ms(70), t1);
        assert_eq!(p.best(), Path::Direct(relay));
        assert!(!p.native() && p.settled(t1));
        let t2 = t1 + PING_ACTIVE;
        p.note_ping_from(direct, t2);
        assert!(!p.asked);
        let round = p.ping_round(t2).expect("heartbeat");
        assert!(!round.call_me_maybe && round.addrs.contains(&Some(relay)));
        assert!(!round.addrs.contains(&Some(direct)));
        let t3 = t1 + RIVAL_EVERY + Duration::from_secs(1);
        p.note_pong(relay, ms(70), t3);
        let round = p.ping_round(t3).expect("heartbeat");
        assert!(round.addrs.contains(&Some(direct)));
        p.note_pong(direct, ms(150), t3);
        assert_eq!(p.best(), Path::Direct(relay));
        p.note_pong(direct, ms(75), t3);
        assert_eq!(p.best(), Path::Direct(direct));
        assert!(p.native());
    }

    #[test]
    fn a_relay_after_a_dead_direct_path_is_no_choice() {
        use crate::relay::geneve::relay_addr;
        let now = Instant::now();
        let mut p = busy(now);
        let direct = a("192.0.2.1:41641");
        let relay = relay_addr(a("192.0.2.50:4000"), 3, false);
        p.set_endpoints(&[direct]);
        p.note_pong(direct, ms(20), now);
        let t = now + ms(3_000);
        assert_eq!(p.silent(Some(t), t), Some(direct));
        assert_eq!(p.silent(Some(t + SILENT_LIMIT), t + SILENT_LIMIT), None);
        assert!(matches!(p.best(), Path::Derp(_)));
        let t = t + SILENT_LIMIT * 2;
        p.add(relay, Some(t + LEARNED));
        p.note_pong(relay, ms(50), t);
        assert!(!p.settled(t) && p.relay_want(t) == Want::Required);
        for i in 0..4 {
            let round = p.ping_round(t + PING_DERP * i).expect("round");
            assert!(round.call_me_maybe, "{i}");
            p.note_pong(relay, ms(50), t + PING_DERP * i);
        }
        let t = t + PING_DERP * 4;
        p.note_pong(direct, ms(190), t);
        assert_eq!(p.best(), Path::Direct(relay));
        assert!(p.settled(t) && p.relay_want(t) == Want::Chosen);
    }

    #[test]
    fn a_withdrawn_relay_leaves_for_the_direct_path_at_once() {
        use crate::relay::geneve::relay_addr;
        let now = Instant::now();
        let direct = a("192.0.2.1:41641");
        let relay = relay_addr(a("192.0.2.50:4000"), 3, false);
        for (later, fresh) in [(ms(1_000), true), (ms(17_000), false)] {
            let mut p = busy(now);
            p.set_endpoints(&[direct]);
            p.add(relay, Some(now + LEARNED));
            p.note_pong(direct, ms(190), now);
            assert!(p.ping_round(now).is_some());
            p.note_pong(relay, ms(70), now);
            assert_eq!(p.best(), Path::Direct(relay));
            let t = now + later;
            p.note_pong(relay, ms(70), t);
            p.stale(t);
            p.retain(t, |c| c.addr != Some(relay));
            assert_eq!(p.best() == Path::Direct(direct), fresh);
            let round = p.ping_round(t).expect("a round at once");
            assert!(round.addrs.contains(&Some(direct)));
        }
    }

    #[test]
    fn relayed_peers_keep_full_rounds_and_call_me_maybe() {
        use crate::relay::geneve::relay_addr;
        let now = Instant::now();
        let mut p = busy(now);
        let relay = relay_addr(a("192.0.2.50:4000"), 3, false);
        p.set_endpoints(&[a("192.0.2.1:41641")]);
        p.note_derp_rx(901);
        p.add(relay, Some(now + Duration::from_secs(60)));
        p.note_pong(relay, ms(5), now);
        assert_eq!(p.best(), Path::Direct(relay));
        let round = p.ping_round(now).expect("round");
        assert!(
            round.call_me_maybe,
            "a relayed peer still asks for hole punching"
        );
        assert!(
            round
                .addrs
                .iter()
                .flatten()
                .any(|x| *x == a("192.0.2.1:41641"))
        );
        p.note_pong(a("192.0.2.1:41641"), ms(9), now);
        let later = now + PING_DERP;
        let round = p.ping_round(later).expect("round");
        assert!(!round.call_me_maybe);
    }
}
