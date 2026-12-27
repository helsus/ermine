//! Subnet router and exit node: forwarding sysctls, table 52 policy routing,
//! socket mark, and the `er-routing` thread that keeps routing and firewall in place.
#[cfg(test)]
use crate::testing::replace_table;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ermine_core::backoff::Backoff;
use ermine_core::poll::{PollFd, PollFlags, poll};
use ipnet::IpNet;

mod classify;
mod policy;

pub use ermine_core::settings::{marked_lookups, pinned_tables, set_policy, tunnel_table};
pub use ermine_core::underlay::{mark, mark_connections};
use policy::{Routing, probe_policy};
mod remote;
pub use policy::{
    TABLE_UNDERLAY, add_exit_tunnel, exit_hosts_of, note_exit_path, note_exit_ready,
    retain_exit_paths, tunnels as exit_tunnels,
};
pub use remote::{DOMAIN as HELPER_DOMAIN, serve as helper_session};

use crate::firewall::tables::Tables;
use crate::firewall::{self, Backend, Desired, Dirty};
use crate::manager::{self, Rewrites};
use crate::netlink::{self, AF_INET, AF_INET6};

/// `SO_MARK` on the underlay socket; rules match it under `FWMASK`.
pub const FWMARK: u32 = 0x80000;
pub const FWMASK: u32 = 0x00ff_0000;
const FIREWALL_INTERVAL: Duration = Duration::from_secs(60);
const FIREWALL_RETRY: Duration = Duration::from_millis(500);
const FIREWALL_RETRY_MAX: Duration = Duration::from_secs(8);
const TABLES_EVERY: Duration = Duration::from_millis(100);
// Keeps ndm rewrite storms from taking a core.
const FIREWALL_REPAIR_GAP: Duration = Duration::from_millis(250);
const FIREWALL_FAILED_GAP: Duration = Duration::from_secs(1);
// Applies in a row lost to a rewrite; more means rules that never hold.
const RACED_MAX: u32 = 3;
// Pauses before the startup guard's further commits, outlasting one ndm rewrite.
const GUARD_PAUSES: [Duration; 3] = [
    Duration::from_millis(150),
    Duration::from_millis(500),
    Duration::from_millis(1500),
];
// The first check after each write, only of the tables written. The gap doubles while the rules
// hold, up to FIREWALL_SLOW with a hook or size watch.
const FIREWALL_CHECK: Duration = Duration::from_secs(2);
const FIREWALL_SLOW: Duration = Duration::from_secs(300);
// ndm's start-time rewrites count as explained for this long.
const START_RACES: Duration = Duration::from_secs(60);
const QUIET_SETTLE: Duration = Duration::from_secs(1);
const QUIET_CAP: Duration = Duration::from_secs(5);
const QUIET_HOLD: Duration = Duration::from_secs(20);
// After our own ndm write the table sizes are read for the rewrite it brings; ndm's hook
// comes only seconds later.
const OWN_WATCH: Duration = Duration::from_secs(5);
const OWN_STEP: Duration = Duration::from_millis(50);
const OWN_STEP_MAX: Duration = Duration::from_millis(100);
const OWN_BUSY: Duration = Duration::from_secs(1);
const OWN_HELD_MAX: Duration = Duration::from_millis(300);
const OWN_EXTEND: Duration = Duration::from_secs(2);
const OWN_CAP: Duration = Duration::from_secs(15);
const OWN_REPAIR_FLOOR: Duration = Duration::from_millis(100);

// `repair_after` is the last pass's end plus the gap.
fn own_repair_at(now: Instant, repair_after: Instant) -> Instant {
    repair_after
        .checked_sub(FIREWALL_REPAIR_GAP.saturating_sub(OWN_REPAIR_FLOOR))
        .map_or(now, |at| now.max(at))
}
// How often siblings and routes are looked at without a netlink monitor.
const SIBLINGS_EVERY: Duration = Duration::from_secs(2);
const ROUTE_INTERVAL: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_hours(30 * 24);
const ROUTE_DEBOUNCE: Duration = Duration::from_millis(50);
const ROUTE_MIN_GAP: Duration = Duration::from_millis(200);
const NETLINK_TIMEOUT: Duration = Duration::from_secs(5);
static READY: AtomicBool = AtomicBool::new(false);
static GUARDED: AtomicBool = AtomicBool::new(false);
static STARTUP_WAKER: Mutex<Option<std::task::Waker>> = Mutex::new(None);

pub fn wake_startup_lookup(waker: std::task::Waker) {
    *ermine_core::small::lock(&STARTUP_WAKER) = Some(waker);
}

fn startup_wanted() {
    if let Some(waker) = &*ermine_core::small::lock(&STARTUP_WAKER) {
        waker.wake_by_ref();
    }
}

fn set_guarded(on: bool) {
    if !GUARDED.swap(on, Ordering::AcqRel) && on {
        startup_wanted();
    }
}
static ROUTES_ASKED: AtomicBool = AtomicBool::new(false);
static MANAGER_WRITES: AtomicU32 = AtomicU32::new(0);

pub fn expect_rewrite() {
    MANAGER_WRITES.fetch_add(1, Ordering::Relaxed);
    if let Some(kick) = KICK.get() {
        kick.wake();
    }
}
pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}
static CGNAT_DROP_OFF: AtomicBool = AtomicBool::new(false);
// Our tailnet addresses as host prefixes.
static OWN: Mutex<Option<Vec<IpNet>>> = Mutex::new(None);
// Devices of ndm's private segments.
static LAN_IFACES: Mutex<Option<Vec<String>>> = Mutex::new(None);
// ndm's private and protected segments: an exit keeps them off table 52.
static LAN_SEGMENTS: Mutex<Option<Vec<String>>> = Mutex::new(None);
static STARTUP_CONTROL: Mutex<Vec<std::net::SocketAddr>> = Mutex::new(Vec::new());
static STARTUP_HOST: Mutex<Option<(String, u16)>> = Mutex::new(None);
// Between lookups of the control host: after a failure, after a success.
pub const STARTUP_REFRESH: (Duration, Duration) = (Duration::from_secs(5), Duration::from_secs(80));

fn set_startup_host(host: Option<(String, u16)>) {
    let wanted = host.is_some();
    *ermine_core::small::lock(&STARTUP_HOST) = host;
    if wanted {
        startup_wanted();
    }
}

pub fn startup_lookup() -> Option<(String, u16)> {
    let host = ermine_core::small::lock(&STARTUP_HOST).clone()?;
    (GUARDED.load(Ordering::Acquire) || held(&STARTUP_CONTROL).is_empty()).then_some(host)
}

pub fn startup_found(host: &(String, u16), found: Vec<std::net::SocketAddr>) {
    let current = ermine_core::small::lock(&STARTUP_HOST).as_ref() == Some(host);
    if current {
        set_startup_control(found);
    }
}

fn held<T: Clone>(m: &Mutex<T>) -> T {
    ermine_core::small::lock(m).clone()
}

// Stores `v`. True when it differs from the old value.
fn replace<T: PartialEq>(held: &mut T, v: T) -> bool {
    let changed = *held != v;
    if changed {
        *held = v;
    }
    changed
}

fn set_startup_control(addresses: Vec<std::net::SocketAddr>) {
    if replace(&mut *ermine_core::small::lock(&STARTUP_CONTROL), addresses) {
        kick();
    }
}

// Control's `disable-linux-cgnat-drop-rule`; a change wakes the firewall thread.
pub fn set_cgnat_drop_disabled(off: bool) {
    if CGNAT_DROP_OFF.swap(off, Ordering::Relaxed) != off {
        kick();
    }
}

// For the leak guard. A change wakes the firewall thread.
pub fn set_own_addresses(addresses: &[IpNet]) {
    set_own(Some(host_prefixes(addresses)));
}

fn host_prefixes(addresses: &[IpNet]) -> Vec<IpNet> {
    ermine_core::small::sorted_dedup(
        addresses
            .iter()
            .map(|net| IpNet::from(net.addr()))
            .collect(),
    )
}

fn set_own(own: Option<Vec<IpNet>>) {
    if replace(&mut *ermine_core::small::lock(&OWN), own) {
        kick();
    }
}

fn adopt_own(desired: &mut firewall::Desired, own: Option<Vec<IpNet>>) -> bool {
    own.is_some_and(|own| replace(&mut desired.own, own))
}

pub fn set_lan_ifaces(devices: Vec<String>, segments: Vec<String>) {
    set_lan_lists(Some(devices), Some(segments));
}

fn set_lan_lists(devices: Option<Vec<String>>, segments: Option<Vec<String>>) {
    let mut changed = false;
    for (held, want) in [(&LAN_IFACES, devices), (&LAN_SEGMENTS, segments)] {
        if want.is_some() {
            changed |= replace(&mut *ermine_core::small::lock(held), want);
        }
    }
    if changed {
        kick();
    }
}

static PEER_ROUTES: Mutex<Vec<(u32, Vec<IpNet>)>> = Mutex::new(Vec::new());

// Locked while the engine changes routes so the routing thread never restores a deleted one.
pub struct PeerRoutes(MutexGuard<'static, Vec<(u32, Vec<IpNet>)>>);
impl PeerRoutes {
    pub fn set(&mut self, ifindex: u32, routes: impl IntoIterator<Item = IpNet>) {
        let routes: Vec<IpNet> = routes.into_iter().map(|p| p.trunc()).collect();
        if self.of(ifindex) != routes {
            kick();
        }
        self.0.retain(|(index, _)| *index != ifindex);
        if !routes.is_empty() {
            self.0.push((ifindex, routes));
        }
    }
    pub fn routes(&self, ifindex: u32) -> Vec<IpNet> {
        self.of(ifindex).to_vec()
    }
    pub(crate) fn of(&self, ifindex: u32) -> &[IpNet] {
        self.0
            .iter()
            .find(|(index, _)| *index == ifindex)
            .map_or(&[], |(_, routes)| routes)
    }
}
fn accepted_subnets(routes: &[IpNet]) -> Vec<IpNet> {
    let subnets: Vec<IpNet> = routes
        .iter()
        .filter(|n| n.prefix_len() > 0 && !firewall::tailnet_net(n))
        .copied()
        .collect();
    IpNet::aggregate(&subnets)
}

pub fn peer_routes() -> PeerRoutes {
    PeerRoutes(ermine_core::small::lock(&PEER_ROUTES))
}

static FIREWALL_REAPPLIED: AtomicU32 = AtomicU32::new(0);
static KICK: OnceLock<ermine_core::poll::Wake> = OnceLock::new();

pub fn kick() {
    ROUTES_ASKED.store(true, Ordering::Release);
    if let Some(kick) = KICK.get() {
        kick.wake();
    }
}
/// Whether a route pass was asked for since the last call.
pub fn take_asked() -> bool {
    ROUTES_ASKED.swap(false, Ordering::AcqRel)
}
// Also wakes on every selection revision, which the helper must hear of.
fn init_kick() {
    if KICK.get().is_none()
        && let Ok(kick) = ermine_core::poll::Wake::new()
    {
        let _ = KICK.set(kick);
    }
    ermine_core::selection::on_move(kick);
}

fn adopt_policy(v4: bool, v6: bool, exit: bool) {
    set_policy(v4, v6, exit);
    let ipv6 = std::path::Path::new("/proc/net/if_inet6").exists();
    ermine_core::selection::set_bind(!(v4 && (v6 || !ipv6)));
    if v4 || v6 {
        mark_connections();
    }
    init_kick();
}

pub fn firewall_reapplied() -> u32 {
    FIREWALL_REAPPLIED.load(Ordering::Relaxed)
}

// ndm rewrites netfilter many times a minute: log one reapply and one repair line per period;
// a failure only once it repeats.
const REAPPLY_LOG_EVERY: Duration = Duration::from_secs(600);
#[derive(Default)]
struct Every {
    unlogged: u32,
    last: Option<Instant>,
}
impl Every {
    fn line(&mut self, now: Instant, text: &str) -> Option<String> {
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < REAPPLY_LOG_EVERY)
        {
            self.unlogged += 1;
            return None;
        }
        self.last = Some(now);
        Some(match std::mem::take(&mut self.unlogged) {
            0 => text.to_owned(),
            more => format!("{text}, and {more} more times since the last report"),
        })
    }
}
#[derive(Default)]
struct FirewallLog {
    failed: bool,
    raced: u32,
    raced_repairs: u32,
    logged: bool,
    reapplied: Every,
    repaired: Every,
    found: Every,
    own: Every,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    Rewrite,
    Own,
    // A check before one first found the rules intact: ndm's own start-time rewrites (new
    // OpkgTun interfaces, `ip nat`) race ermine's first commits.
    Start,
    Check,
}
impl FirewallLog {
    fn reapplied(&mut self, now: Instant) -> Option<String> {
        self.reapplied.line(
            now,
            "firewall: rules were missing or changed; reapplied in full",
        )
    }
    fn repaired(&mut self, now: Instant, tables: Dirty, found: Found) -> Option<String> {
        let (by, every) = self.by(found);
        every.line(
            now,
            &format!("firewall: {tables} rules were missing after {by}; repaired"),
        )
    }
    fn reapplied_after(&mut self, now: Instant, found: Found) -> Option<String> {
        let (by, every) = self.by(found);
        every.line(
            now,
            &format!("firewall: rules were missing after {by}; reapplied in full"),
        )
    }
    fn by(&mut self, found: Found) -> (String, &mut Every) {
        let name = crate::manager::name();
        match found {
            Found::Rewrite => (format!("{name}'s rewrite"), &mut self.repaired),
            Found::Own => (
                format!("{name}'s rewrite following our change"),
                &mut self.own,
            ),
            Found::Start => (format!("{name}'s rewrites at start"), &mut self.repaired),
            Found::Check => ("the periodic check".to_owned(), &mut self.found),
        }
    }
    fn failed(&mut self) -> bool {
        let log = self.failed;
        self.failed = true;
        self.logged |= log;
        log
    }
    fn raced(&mut self) -> bool {
        self.raced += 1;
        self.raced > RACED_MAX
    }
    fn repair_raced(&mut self) -> bool {
        self.raced_repairs += 1;
        self.raced_repairs > RACED_MAX
    }
    fn recovered(&mut self) -> bool {
        self.failed = false;
        std::mem::take(&mut self.logged)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pass {
    Failed,
    Intact,
    Wrote(Dirty),
    Raced,
}

// Installs the rules when they are missing or differ, or when forced.
#[cold]
fn ensure_firewall(
    fw: &mut Box<dyn Backend + Send>,
    desired: &Desired,
    cancel: &OwnedFd,
    (first, force): (bool, bool),
    found: Option<Found>,
    log: &mut FirewallLog,
) -> Pass {
    if !force && fw.present(desired).unwrap_or(false) {
        log.recovered();
        log.raced = 0;
        return Pass::Intact;
    }
    match firewall::apply(fw, desired, cancel) {
        Ok(()) => {
            log.raced = 0;
            if log.recovered() {
                tracing::info!("firewall: applied after an earlier failure");
            } else if let Some(found) = found.filter(|f| *f != Found::Check) {
                // A repair that took a full apply: what led to it says why.
                FIREWALL_REAPPLIED.fetch_add(1, Ordering::Relaxed);
                if let Some(line) = log.reapplied_after(Instant::now(), found) {
                    tracing::info!("{line}");
                }
            } else if !first && !force {
                FIREWALL_REAPPLIED.fetch_add(1, Ordering::Relaxed);
                if let Some(line) = log.reapplied(Instant::now()) {
                    tracing::warn!("{line}");
                }
            }
            Pass::Wrote(Dirty::ALL)
        }
        Err(e) if firewall::is_raced(&e) && !log.raced() => {
            tracing::debug!("firewall: {e}");
            Pass::Raced
        }
        Err(e) => failed_pass(log, &e),
    }
}

fn failed_pass(log: &mut FirewallLog, e: &io::Error) -> Pass {
    if e.kind() != io::ErrorKind::Interrupted {
        if log.failed() {
            tracing::warn!("firewall: {e}");
        } else {
            tracing::debug!("firewall: {e}; trying again");
        }
    }
    Pass::Failed
}

fn found_by((checking, quiet_only): (bool, bool), settled: bool, own: bool) -> Found {
    match (checking, settled) {
        _ if own => Found::Own,
        (false, _) => Found::Rewrite,
        (true, false) => Found::Start,
        (true, true) if quiet_only => Found::Rewrite,
        (true, true) => Found::Check,
    }
}

// Repairs where that may do, else applies in full. True when the repair did.
fn firewall_pass(
    fw: &mut Box<dyn Backend + Send>,
    desired: &Desired,
    cancel: &OwnedFd,
    (repair, first, force): (Option<(Dirty, Found)>, bool, bool),
    log: &mut FirewallLog,
) -> (bool, Pass) {
    let repaired = repair.and_then(|scope| repair_firewall(fw, desired, scope, cancel, log));
    let found = repair.map(|(_, found)| found);
    let pass = repaired
        .unwrap_or_else(|| ensure_firewall(fw, desired, cancel, (first, force), found, log));
    (repaired.is_some(), pass)
}

#[cold]
fn repair_firewall(
    fw: &mut Box<dyn Backend + Send>,
    desired: &Desired,
    (dirty, found): (Dirty, Found),
    cancel: &OwnedFd,
    log: &mut FirewallLog,
) -> Option<Pass> {
    match fw.repair(desired, dirty, cancel) {
        Ok(Some(wrote)) => {
            log.raced_repairs = 0;
            if log.recovered() {
                tracing::info!("firewall: applied after an earlier failure");
            } else if !wrote.is_empty()
                && let Some(line) = log.repaired(Instant::now(), wrote, found)
            {
                // Only a check finding them gone means rules were missing unnoticed.
                if found == Found::Check {
                    tracing::warn!("{line}");
                } else {
                    tracing::info!("{line}");
                }
            }
            Some(if wrote.is_empty() {
                Pass::Intact
            } else {
                Pass::Wrote(wrote)
            })
        }
        Ok(None) => None,
        // In a hurry, doesn't wait out a rewrite under way: the next read comes again.
        Err(e) if firewall::is_raced(&e) && !log.repair_raced() => {
            tracing::debug!("firewall: {e}");
            Some(Pass::Raced)
        }
        Err(e) => Some(failed_pass(log, &e)),
    }
}

// Table sizes read after our own ndm write, see `OWN_WATCH`.
#[derive(Debug, Default)]
struct OwnWrites {
    seen: u32,
    wrote: Option<Instant>,
    until: Option<Instant>,
    next: Option<Instant>,
    busy: Option<Instant>,
    // Moved, or written by a pass that ndm may have raced, since `held`.
    pending: Dirty,
    held: Option<Instant>,
}
impl OwnWrites {
    fn note(&mut self, now: Instant, writes: u32) -> bool {
        if writes == self.seen {
            return false;
        }
        self.seen = writes;
        self.wrote = Some(now);
        self.busy = Some(now);
        self.until = Some(now + OWN_WATCH);
        self.next = Some(now);
        true
    }
    fn wait(&mut self, now: Instant, tables: Dirty) {
        self.pending |= tables;
        self.held.get_or_insert(now);
        self.busy = Some(now);
        if let (Some(wrote), Some(until)) = (self.wrote, self.until) {
            self.until = Some(until.max(now + OWN_EXTEND).min(wrote + OWN_CAP));
        }
    }
    // Holds the tables to look at after a pass while the reads run, until they are still.
    fn hold(&mut self, now: Instant, tables: Dirty) -> bool {
        if self.next.is_none() || tables.is_empty() {
            return false;
        }
        self.wait(now, tables);
        self.next = Some(now + OWN_STEP);
        true
    }
    fn release(&mut self) -> Dirty {
        self.held = None;
        std::mem::take(&mut self.pending)
    }
    fn polled(&mut self, now: Instant, moved: Dirty) -> Dirty {
        if !moved.is_empty() {
            self.wait(now, moved);
        }
        let step = if self.busy.is_some_and(|at| now < at + OWN_BUSY) {
            OWN_STEP
        } else {
            OWN_STEP_MAX
        };
        self.next = self
            .until
            .filter(|until| now + step <= *until)
            .map(|_| now + step);
        let overdue = self.held.is_some_and(|at| now >= at + OWN_HELD_MAX);
        if moved.is_empty() || overdue || self.next.is_none() {
            self.release()
        } else {
            Dirty::default()
        }
    }
}

// Checks after hooks that moved no size: ndm brings them many times a second.
#[derive(Debug, Default)]
struct QuietHooks {
    burst: Option<(Instant, Instant)>,
    tables: Dirty,
    intact: Option<Instant>,
}
impl QuietHooks {
    fn hook(&mut self, now: Instant, touched: Dirty) {
        let held = self
            .intact
            .is_some_and(|t| now.saturating_duration_since(t) < QUIET_HOLD);
        match &mut self.burst {
            Some((_, last)) => *last = now,
            None if held => return,
            None => self.burst = Some((now, now)),
        }
        self.tables |= touched;
    }
    fn due(&self) -> Option<Instant> {
        self.burst
            .map(|(first, last)| (last + QUIET_SETTLE).min(first + QUIET_CAP))
    }
    // A pass over `scope` held; `intact` when it wrote nothing.
    fn passed(&mut self, now: Instant, scope: Dirty, intact: bool) {
        // With no burst pending only a look at every table says the rules held.
        let covered = if self.tables.is_empty() {
            scope == Dirty::ALL
        } else {
            self.tables.without(scope).is_empty()
        };
        self.tables = self.tables.without(scope);
        if self.tables.is_empty() {
            self.burst = None;
        }
        if intact && covered {
            self.intact = Some(now);
        }
    }
    fn clear(&mut self) {
        self.burst = None;
        self.tables = Dirty::default();
    }
}

// What a scheduled check covers: tables written since the last good one, else every table.
fn check_scope(at_risk: Dirty) -> Dirty {
    if at_risk.is_empty() {
        Dirty::ALL
    } else {
        at_risk
    }
}

// Whether table sizes show rewrites: only legacy iptables moves them.
fn sizes_tell(managed: bool, legacy: bool, nft_variant: impl FnOnce() -> bool) -> bool {
    managed || (legacy && !nft_variant())
}

fn after_pass(check: Duration, wrote: bool, watched: bool) -> (Duration, Duration) {
    let wait = if wrote { FIREWALL_CHECK } else { check };
    let slowest = if watched {
        FIREWALL_SLOW
    } else {
        FIREWALL_INTERVAL
    };
    (wait, (wait * 2).min(slowest))
}

// What a hook wake leaves to repair: the tables it named and every table whose size moved;
// `moved` is `None` without a size watch.
fn hook_dirty(touched: Dirty, moved: Option<Dirty>, rewritten: bool) -> Dirty {
    match moved {
        _ if touched.is_empty() => Dirty::default(),
        None => touched,
        Some(moved) if moved.is_empty() && !rewritten => Dirty::default(),
        Some(moved) => touched | moved,
    }
}

#[allow(clippy::struct_excessive_bools)]
struct Keeper {
    due: Instant,
    first: bool,
    force: bool,
    retry: Duration,
    check: Duration,
    quiet: QuietHooks,
    own: OwnWrites,
    at_risk: Dirty,
    // A scheduled check found the rules intact since start, or a minute went by.
    settled: bool,
    started: Instant,
    rewritten: bool,
    // Tables to look at for our own ndm write: a repair, or a check before any full apply.
    looking: bool,
    resume: Option<Instant>,
    own_found: bool,
    dirty: Dirty,
    repair_after: Instant,
    log: FirewallLog,
    error: bool,
}
impl Keeper {
    fn new(now: Instant) -> Self {
        Self {
            due: now,
            first: true,
            force: false,
            retry: FIREWALL_RETRY,
            check: FIREWALL_CHECK,
            quiet: QuietHooks::default(),
            own: OwnWrites::default(),
            at_risk: Dirty::ALL,
            settled: false,
            started: now,
            rewritten: false,
            looking: false,
            resume: None,
            own_found: false,
            dirty: Dirty::default(),
            repair_after: now,
            log: FirewallLog::default(),
            error: false,
        }
    }
    fn changed(&mut self, now: Instant) {
        self.due = now;
        self.force = true;
    }
    // Only the accepts changed: repair where possible, without a full apply. Before the first
    // apply, only a full one writes the ledger.
    fn accepts_changed(&mut self, now: Instant) {
        self.due = now;
        self.force |= self.first;
        self.rewritten |= !self.first;
        self.dirty = Dirty::ALL;
    }
    // When to repair a rewrite seen now: after the gap. While passes fail, no sooner than the
    // backoff or a second, so a storm of hooks doesn't undo the backoff.
    fn soonest(&self, now: Instant) -> Instant {
        let at = now.max(self.repair_after);
        if self.error {
            at.max(now + self.retry.min(FIREWALL_FAILED_GAP))
        } else {
            at
        }
    }
    fn rewrote(&mut self, now: Instant) {
        self.due = if self.error {
            self.due.min(self.soonest(now))
        } else {
            now.max(self.repair_after)
        };
        self.rewritten = true;
        self.dirty = Dirty::ALL;
    }
    fn look(&mut self, at: Instant, tables: Dirty) {
        self.dirty |= tables;
        self.looking = true;
        self.resume.get_or_insert(self.due);
        self.due = self.due.min(at);
    }
    fn read(&mut self, now: Instant, writes: u32, sizes: &mut dyn FnMut() -> Dirty) {
        if self.own.note(now, writes) {
            tracing::debug!("firewall: own write to the manager; reading table sizes");
        }
        if self.own.next.is_some_and(|due| now >= due) {
            let moved = sizes();
            if !moved.is_empty() {
                tracing::debug!("firewall: own write to the manager: {moved} moved");
            }
            let ready = self.own.polled(now, moved);
            if !ready.is_empty() {
                tracing::debug!("firewall: own write to the manager: looking at {ready}");
                self.own_found = true;
                // Not the repair gap, which the reads bound.
                self.look(own_repair_at(now, self.repair_after), ready);
            }
        }
    }
    fn hook(&mut self, now: Instant, touched: Dirty, moved: Option<Dirty>) {
        let more = hook_dirty(touched, moved, self.rewritten);
        let ready = self.own.release();
        if !ready.is_empty() {
            self.own_found = true;
            self.look(now.max(self.repair_after), ready);
        }
        if !more.is_empty() {
            self.dirty |= more;
            self.due = self.due.min(self.soonest(now));
            self.rewritten = true;
        } else if !touched.is_empty() {
            self.quiet.hook(now, touched);
        }
    }
    fn next(&self) -> Instant {
        let next = self.quiet.due().map_or(self.due, |due| due.min(self.due));
        self.own.next.map_or(next, |due| next.min(due))
    }
    // Without a backend, only the next look for one counts.
    fn wake_at(&self, backend: bool) -> Instant {
        if backend { self.next() } else { self.due }
    }
    // One pass when due. `watched`: a hook or size poll reports rewrites. `sizes`: what moved since
    // last asked. `clock`: the time after the commands.
    fn pass(
        &mut self,
        now: Instant,
        (fw, desired, cancel): (&mut Box<dyn Backend + Send>, &Desired, &OwnedFd),
        watched: bool,
        sizes: &mut dyn FnMut() -> Dirty,
        clock: &dyn Fn() -> Instant,
    ) -> Option<Pass> {
        let scheduled = now >= self.due;
        if !(scheduled || self.quiet.due().is_some_and(|due| now >= due)) {
            return None;
        }
        // Due with nothing seen: a check, which a repair does as cheaply. A scheduled one
        // looks at every table, one after quiet hooks at the tables they named.
        let checking = !(self.rewritten || self.force || self.looking);
        let quiet_due = self.quiet.due().is_some_and(|due| now >= due);
        let scope = match (checking, scheduled) {
            // A due quiet burst joins this pass. Otherwise it stays due and skips the repair gap.
            (false, _) if quiet_due => self.dirty | self.quiet.tables,
            (false, _) => self.dirty,
            (true, true) => check_scope(self.at_risk),
            (true, false) => self.quiet.tables,
        };
        let quiet_only = checking && !scheduled;
        let looked = self.looking && !(self.rewritten || self.force);
        self.settled |= now.saturating_duration_since(self.started) >= START_RACES;
        let found = found_by((checking, quiet_only), self.settled, self.own_found);
        // Repeated failures may mean the repair itself cannot work. Before the first
        // apply only a full one writes the ledger.
        let repair = (!self.first && !self.force && self.retry < FIREWALL_RETRY_MAX)
            .then_some((scope, found));
        fw.hurry(self.own.next.is_some());
        let resume = self.resume.take();
        let (repaired, pass) = firewall_pass(
            fw,
            desired,
            cancel,
            (repair, self.first, self.force || self.rewritten),
            &mut self.log,
        );
        self.error = pass == Pass::Failed;
        // A race tells nothing about rules that keep going missing.
        if pass != Pass::Raced {
            firewall::note_rules_missing(self.error && self.log.logged);
        }
        if self.error {
            self.force |= !repaired;
            self.quiet.clear();
            self.due = now + self.retry;
            self.retry = (self.retry * 2).min(FIREWALL_RETRY_MAX);
        } else {
            (self.force, self.rewritten, self.retry) = (false, false, FIREWALL_RETRY);
            (self.looking, self.own_found) = (false, false);
            self.dirty = Dirty::default();
            let wrote = match pass {
                Pass::Wrote(tables) => tables,
                Pass::Raced => Dirty::ALL,
                _ => Dirty::default(),
            };
            if looked && pass == Pass::Intact {
                // The scheduled check keeps its time, but comes within 2 s: what a repair wrote
                // before this look still gets its first check.
                let soon = now + FIREWALL_CHECK;
                self.due = resume.map_or(soon, |due| due.min(soon));
            } else if !(quiet_only && pass == Pass::Intact) {
                // A quiet check that found everything leaves the schedule alone; hooks or size
                // polls tell of rewrites, and a check now and then backs them up.
                let wait;
                (wait, self.check) = after_pass(self.check, !wrote.is_empty(), watched);
                self.due = now + wait;
            }
            if checking && scheduled && pass == Pass::Intact {
                self.at_risk = Dirty::default();
                self.settled = true;
            }
            self.at_risk |= wrote;
            let covered = if repaired { scope } else { Dirty::ALL };
            self.quiet.passed(now, covered, pass == Pass::Intact);
            // Our own write moved the sizes of its tables. Another moved table was rewritten
            // meanwhile, and its hook may already be drained.
            let moved = sizes();
            let foreign = if pass == Pass::Raced {
                Dirty::ALL
            } else {
                moved.without(wrote)
            };
            // After our own ndm write, the reads decide when. They also cover what we just wrote:
            // ndm may have rewritten it before its new size was read.
            if !self.own.hold(clock(), foreign | wrote) && !foreign.is_empty() {
                self.dirty |= foreign;
                self.rewritten = true;
                self.due = self.due.min(now + FIREWALL_REPAIR_GAP);
            }
        }
        self.first = false;
        let end = clock();
        tracing::debug!(
            "firewall: pass {pass:?} took {} ms",
            end.saturating_duration_since(now).as_millis()
        );
        // A raced pass put nothing back: the look for our own write follows with no floor.
        self.repair_after = end
            + if pass == Pass::Raced {
                FIREWALL_REPAIR_GAP.saturating_sub(OWN_REPAIR_FLOOR)
            } else {
                FIREWALL_REPAIR_GAP
            };
        Some(pass)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct Options {
    pub advertise_routes: Vec<IpNet>,
    pub advertise_exit_node: bool,
    pub exit_node: Option<String>,
    pub exit_node_allow_lan: bool,
    // Masquerade LAN clients into the tunnel from these sources; empty is any.
    pub snat_lan: Option<Vec<IpNet>>,
    // The scope could not be read: no NAT of LAN sources.
    pub lan_nat_closed: bool,
    // Sources an exit client masquerades without --snat-lan; `None` follows the connected
    // prefixes (`policy::exit_sources`).
    pub exit_lan: Option<Vec<IpNet>>,
    // ndm's private segments by kernel device: what they forward into the tunnel is
    // masqueraded, in both families, whatever its source. Followed at runtime.
    pub lan_ifaces: Option<Vec<String>>,
    // ndm's private and protected segments by kernel device: an exit keeps their prefixes off
    // table 52. Followed at runtime with `lan_ifaces`.
    pub lan_segments: Option<Vec<String>>,
    // `--snat-subnet-routes=false`: tunnel traffic reaches the advertised routes from its
    // tailnet address.
    pub no_snat_subnet_routes: bool,
    pub firewall: bool,
    pub firewall_own: bool,
    /// `--sysctls external`: check forwarding and `rp_filter`, never write them.
    pub sysctls_external: bool,
    pub underlay_interface: Vec<String>,
    pub underlay_exclude: Vec<String>,
    pub underlay_family: ermine_core::settings::UnderlayFamily,
    /// The TUN is an ndm interface: ndm's chains judge its traffic after ours.
    pub managed: bool,
    /// The devices of exits, as `prefix+`.
    pub exit_ifaces: Option<String>,
    /// Configured control origin; only forwarded TCP to it may bypass the startup guard.
    pub startup_control: Option<(String, u16)>,
}
impl Options {
    pub fn routable_ips(&self) -> Vec<IpNet> {
        let mut routes = self.advertise_routes.clone();
        if self.advertise_exit_node {
            routes.push(IpNet::V4(ipnet::Ipv4Net::default()));
            routes.push(IpNet::V6(ipnet::Ipv6Net::default()));
        }
        routes
    }

    fn forwarding(&self) -> (bool, bool) {
        let any = |v4: bool| {
            self.advertise_exit_node
                // ndm forwards its segments' IPv6 itself.
                || self.snat_lan.as_ref().is_some_and(|nets| {
                    nets.is_empty() && (v4 || self.lan_ifaces.is_none())
                        || nets.iter().any(|n| n.addr().is_ipv4() == v4)
                })
                || self
                    .advertise_routes
                    .iter()
                    .any(|r| r.addr().is_ipv4() == v4)
        };
        (any(true), any(false))
    }

    pub fn uses_exit_node(&self) -> bool {
        self.exit_node.is_some()
    }
}

// Restore changed sysctls only while they still have the value we set.
#[derive(Debug, Default)]
struct Sysctls {
    saved: Vec<(String, String, u8)>,
    error: String,
    seen: String,
    gro: Vec<String>,
    // The kernel cannot segment UDP for the TUN: the check never applies.
    gro_never: bool,
}

static SYSCTLS_UNFIT: AtomicBool = AtomicBool::new(false);
pub(crate) fn sysctls_unfit() -> bool {
    SYSCTLS_UNFIT.load(Ordering::Relaxed)
}
/// The health warning lives in the main process; the helper's copy travels with its status.
pub(crate) fn note_sysctls_unfit(on: bool) {
    SYSCTLS_UNFIT.store(on, Ordering::Relaxed);
    ermine_core::health::set(ermine_core::health::Warnable::Sysctls, on);
}

// Effective rp_filter is max(all, interface); strict is 1.
fn strict_rp_filter(base: &str, name: &str) -> bool {
    let level = |path: String| read_sysctl(&path).and_then(|v| v.parse::<u8>().ok());
    level(format!("{base}/all/rp_filter"))
        .unwrap_or(0)
        .max(level(format!("{base}/{name}/rp_filter")).unwrap_or(0))
        == 1
}

// Misfits and notes. IPv6 forwarding that is off is a misfit only with IPv6 routes to advertise.
fn unfit(conf: &str, options: &Options, iface: &str, loose: bool) -> (Vec<String>, Vec<String>) {
    let (mut misfits, mut notes) = (Vec::new(), Vec::new());
    let (v4, v6) = options.forwarding();
    let v4_conf = format!("{conf}/ipv4/conf");
    if v4 {
        if read_sysctl(&format!("{conf}/ipv4/ip_forward")).as_deref() != Some("1") {
            misfits.push("net.ipv4.ip_forward is not 1".to_owned());
        }
        if strict_rp_filter(&v4_conf, iface) {
            misfits.push(format!("rp_filter is strict (1) on {iface}; use 0 or 2"));
        }
    }
    if v6 && read_sysctl(&format!("{conf}/ipv6/conf/all/forwarding")).as_deref() != Some("1") {
        if options.advertise_routes.iter().any(|r| r.addr().is_ipv6()) {
            misfits.push("net.ipv6.conf.all.forwarding is not 1".to_owned());
        } else {
            notes.push("IPv6 forwarding is off: only IPv4 is forwarded".to_owned());
        }
    }
    if loose && let Ok(entries) = std::fs::read_dir(&v4_conf) {
        let mut strict: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| !matches!(n.as_str(), "all" | "default" | "lo") && n != iface)
            .filter(|n| strict_rp_filter(&v4_conf, n))
            .collect();
        strict.sort();
        if !strict.is_empty() {
            misfits.push(format!(
                "rp_filter is strict (1) on {}, which fails exit-node replies; use 2",
                strict.join(", ")
            ));
        }
    }
    (misfits, notes)
}

#[derive(Debug, PartialEq, Eq)]
enum UdpGro {
    // The kernel has no UDP segmentation, as Linux 4.9: nothing to check.
    Never,
    // A read failed: keep what the last pass found.
    Unknown,
    // Uplinks of the main table's IPv4 default routes that would coalesce forwarded
    // UDP for a TUN with UDP segmentation, but do not.
    Off(Vec<String>),
}

fn udp_gro_off(iface: &str) -> UdpGro {
    use ermine_io::tun::features;
    match features(iface, &["tx-udp-segmentation"]).as_deref() {
        Ok([Some(true)]) => {}
        Ok([None]) => return UdpGro::Never,
        Ok(_) => return UdpGro::Off(Vec::new()),
        Err(_) => return UdpGro::Unknown,
    }
    let Ok(routes) = netlink::default_gateways(AF_INET) else {
        return UdpGro::Unknown;
    };
    let oifs: Vec<u32> = ermine_core::small::sorted_dedup(
        routes
            .iter()
            .filter(|(route, _)| route.table == u32::from(libc::RT_TABLE_MAIN) && route.oif != 0)
            .map(|(route, _)| route.oif)
            .collect(),
    );
    let mut off = Vec::new();
    for oif in oifs {
        let Some(name) = netlink::interface_name(oif).ok().flatten() else {
            return UdpGro::Unknown;
        };
        let name = format!("{name:?}");
        match features(&name, &["rx-udp-gro-forwarding", "rx-gro-list"]).as_deref() {
            Ok([Some(false), _] | [Some(true), Some(true)]) => off.push(name),
            Ok(_) => {}
            Err(_) => return UdpGro::Unknown,
        }
    }
    UdpGro::Off(off)
}

fn read_sysctl(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|v| v.trim().to_owned())
}

impl Sysctls {
    fn set(&mut self, path: &str, value: u8) -> io::Result<bool> {
        let old = std::fs::read_to_string(path)
            .map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?;
        let old = old.trim();
        let bytes = [value];
        if old.as_bytes() == bytes {
            return Ok(false);
        }
        crate::cleanup::sysctl(path, old, value)?;
        std::fs::write(path, bytes)
            .map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?;
        if let Some(entry) = self.saved.iter_mut().find(|entry| entry.0 == path) {
            entry.2 = value;
        } else {
            self.saved.push((path.to_owned(), old.to_owned(), value));
        }
        Ok(true)
    }

    // Stays after a stop: Docker or another instance may rely on forwarding by then.
    fn turn_on(path: &str, value: u8) -> io::Result<()> {
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{path}: {e}"));
        let old = std::fs::read_to_string(path).map_err(named)?;
        if old.trim().as_bytes() != [value] {
            std::fs::write(path, [value]).map_err(named)?;
            tracing::info!("set {path} to {}; it stays after a stop", char::from(value));
        }
        Ok(())
    }

    #[cold]
    fn apply(&mut self, options: &Options, iface: &str, loose: bool) -> bool {
        if options.advertise_exit_node || !options.advertise_routes.is_empty() {
            self.check_udp_gro(iface);
        } else {
            self.gro.clear();
        }
        if options.sysctls_external {
            self.check(options, iface, loose);
            return true;
        }
        let result = (|| {
            let (v4, v6) = options.forwarding();
            if v4 {
                Self::turn_on("/proc/sys/net/ipv4/ip_forward", b'1')?;
                self.set(&format!("/proc/sys/net/ipv4/conf/{iface}/rp_filter"), b'2')?;
            }
            if v6 {
                Self::forward_v6("/proc/sys/net/ipv6/conf", iface)?;
            }
            if loose {
                self.loosen_rp_filter(iface)?;
            }
            Ok::<_, io::Error>(())
        })();
        let error = result.err().map_or_default(|e| e.to_string());
        if !error.is_empty() && error != self.error {
            tracing::warn!("forwarding: {error}");
        }
        self.error = error;
        self.error.is_empty()
    }

    // Warns, and leaves the uplinks' settings to the administrator.
    fn check_udp_gro(&mut self, iface: &str) {
        if self.gro_never {
            return;
        }
        let gro = match udp_gro_off(iface) {
            UdpGro::Never => {
                self.gro_never = true;
                Vec::new()
            }
            UdpGro::Unknown => return,
            UdpGro::Off(gro) => gro,
        };
        for name in gro.iter().filter(|name| !self.gro.contains(name)) {
            tracing::warn!(
                "UDP GRO forwarding does not work on {name}, so forwarded UDP reaches the tunnel \
                 one datagram at a time; `ethtool -K {name} rx-udp-gro-forwarding on \
                 rx-gro-list off` raises UDP throughput"
            );
        }
        // Warned names stay until routes are no longer advertised: a flap does not repeat it.
        crate::adopt(&mut self.gro, gro);
    }

    // `--sysctls external`: read only; a misfit is a health warning, not a failure.
    #[cold]
    fn check(&mut self, options: &Options, iface: &str, loose: bool) {
        let (misfits, notes) = unfit("/proc/sys/net", options, iface, loose);
        let seen = format!("{misfits:?}{notes:?}");
        if seen != self.seen {
            for note in &notes {
                tracing::info!("sysctls: {note}");
            }
            if !misfits.is_empty() {
                tracing::error!("sysctls (external): {}", misfits.join("; "));
            }
            self.seen = seen;
        }
        note_sysctls_unfit(!misfits.is_empty());
    }

    // Forwarding makes accept_ra=1 ignore router advertisements: links that take them get
    // accept_ra=2 first, others stay.
    fn forward_v6(base: &str, iface: &str) -> io::Result<()> {
        let Ok(entries) = std::fs::read_dir(base) else {
            return Ok(());
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(&*name, "all" | "lo") || name == iface {
                continue;
            }
            let path = format!("{base}/{name}/accept_ra");
            let forwards = read_sysctl(&format!("{base}/{name}/forwarding"));
            if read_sysctl(&path).as_deref() == Some("1") && forwards.as_deref() != Some("1") {
                Self::turn_on(&path, b'2')?;
            }
        }
        Self::turn_on(&format!("{base}/all/forwarding"), b'1')
    }

    // Strict (1) checks of underlay replies would resolve through table 52's default.
    fn loosen_rp_filter(&mut self, iface: &str) -> io::Result<()> {
        let base = "/proc/sys/net/ipv4/conf";
        let level = |path: &str| read_sysctl(path).and_then(|v| v.parse::<u8>().ok());
        let all = level(&format!("{base}/all/rp_filter")).unwrap_or(0);
        for entry in std::fs::read_dir(base)?.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(&*name, "all" | "lo") || name == iface {
                continue;
            }
            let path = format!("{base}/{name}/rp_filter");
            if level(&path).is_some_and(|v| v.max(all) == 1) {
                self.set(&path, b'2')?;
            }
        }
        Ok(())
    }

    // Leave a later administrator's change alone.
    #[cold]
    fn restore(&mut self) {
        for (path, old, new) in self.saved.drain(..) {
            let live = read_sysctl(&path);
            if live.as_ref().is_some_and(|value| value.as_bytes() == [new])
                && std::fs::write(&path, &old).is_err()
            {
                continue;
            }
            if live.is_some() {
                let _ = crate::cleanup::sysctl_restored(&path);
            }
        }
    }
}

fn cancelled(cancel: &OwnedFd, timeout: Duration) -> bool {
    let until = Instant::now() + timeout;
    loop {
        // A kick does not cut the pause short.
        match wait(cancel, None, None, until) {
            Wake::Kick => {}
            woke => return woke == Wake::Cancel,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Wake {
    Cancel,
    Event,
    Kick,
    Rewrite,
    Timeout,
}

// Only a manager rewrites the tables all the time.
fn tables_every() -> Duration {
    if manager::get().is_some() {
        TABLES_EVERY
    } else {
        FIREWALL_CHECK
    }
}

fn wait(
    cancel: &OwnedFd,
    monitor: Option<&netlink::Monitor>,
    rewrites: Option<&dyn Rewrites>,
    until: Instant,
) -> Wake {
    let spec = ermine_core::poll::until(until);
    let mut fds = [
        PollFd::new(cancel, PollFlags::IN),
        PollFd::new(cancel, PollFlags::IN),
        PollFd::new(cancel, PollFlags::IN),
        PollFd::new(cancel, PollFlags::IN),
    ];
    let mut used = 1;
    if let Some(monitor) = monitor {
        fds[used] = PollFd::new(monitor, PollFlags::IN);
        used += 1;
    }
    let hook = rewrites.map(|rewrites| {
        fds[used] = PollFd::from_borrowed_fd(rewrites.as_fd(), PollFlags::IN);
        used += 1;
        used - 1
    });
    let kick = KICK.get().map(|kick| {
        fds[used] = PollFd::new(kick.fd(), PollFlags::IN);
        used += 1;
        (kick, used - 1)
    });
    match poll(&mut fds[..used], Some(&spec)) {
        Ok(0) | Err(rustix::io::Errno::INTR) => Wake::Timeout,
        Ok(_) if !fds[0].revents().is_empty() => Wake::Cancel,
        Ok(_) if kick.is_some_and(|(_, i)| !fds[i].revents().is_empty()) => {
            if let Some((kick, _)) = kick {
                kick.drain();
            }
            Wake::Kick
        }
        Ok(_) if hook.is_some_and(|i| !fds[i].revents().is_empty()) => Wake::Rewrite,
        Ok(_) => Wake::Event,
        Err(_) => Wake::Cancel,
    }
}

#[derive(Debug)]
pub struct Guard {
    cancel: Option<OwnedFd>,
    worker: Option<JoinHandle<()>>,
    channel: Option<std::os::unix::net::UnixStream>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        READY.store(false, Ordering::Release);
        set_startup_host(None);
        drop(self.cancel.take());
        if let Some(channel) = self.channel.take() {
            let _ = channel.shutdown(std::net::Shutdown::Both);
        }
        // Kernel cleanup stays in the helper after the main-side bridge stops.
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        ermine_core::selection::policy_lost();
    }
}

pub fn siblings(own: &str) -> Vec<String> {
    let mut out: Vec<String> = ermine_core::instance::others()
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    if own != "tailscale0" && netlink::ifindex("tailscale0").is_ok() {
        out.push("tailscale0".to_owned());
    }
    out.retain(|name| name != own);
    ermine_core::small::sorted_dedup(out)
}

fn startup_lan(sources: &[IpNet], allow: bool, segments: &[String]) -> Vec<IpNet> {
    let lan = if allow {
        sources.to_vec()
    } else {
        policy::startup_segments(segments).unwrap_or_default()
    };
    let mut lan = policy::exit_throws(lan);
    lan.push(IpNet::new_assert(
        std::net::IpAddr::from([0xff02_u16, 0, 0, 0, 0, 0, 0, 0]),
        16,
    ));
    lan
}

fn startup_tunnels() -> Vec<String> {
    exit_tunnels()
        .into_iter()
        .filter_map(|index| netlink::interface_name(index).ok().flatten())
        .map(|name| format!("{name:?}"))
        .collect()
}

pub fn spawn(options: Options, iface: String, listen: u16) -> io::Result<Guard> {
    if ermine_core::helper::remote() {
        return remote::spawn(&options, &iface, listen);
    }
    if options.uses_exit_node() && !options.firewall {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "exit startup protection requires the managed firewall; remove --no-firewall",
        ));
    }
    let (v4, v6) = probe_policy();
    adopt_policy(v4, v6, options.uses_exit_node());
    if !v4 {
        if options.uses_exit_node() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "exit node needs IPv4 policy routing (CONFIG_IP_MULTIPLE_TABLES)",
            ));
        }
        tracing::warn!("routing: no IPv4 policy routing; tunnel routes go in the main table");
    }
    if !v6 && std::path::Path::new("/proc/net/if_inet6").exists() {
        tracing::warn!(
            "routing: no IPv6 policy routing; tunnel routes go in the main table{}",
            if options.uses_exit_node() {
                " and IPv6 internet traffic is blocked: the exit node cannot carry it"
            } else {
                ""
            }
        );
    }
    let families = [(v4, AF_INET), (v6, AF_INET6)]
        .into_iter()
        .filter_map(|(on, family)| on.then_some(family))
        .collect();
    let (cancel, cancelled_fd) = firewall::cancel_pair()?;
    let startup = if options.uses_exit_node() {
        note_exit_ready(false);
        let mut desired = Desired::new(&iface, listen, &options);
        desired.guard_only = true;
        desired.others = siblings(&iface);
        let sources = policy::lan_prefixes(0)?;
        desired.startup = Some(firewall::Startup {
            lan: startup_lan(
                &sources,
                options.exit_node_allow_lan,
                options.lan_segments.as_deref().unwrap_or_default(),
            ),
            control_sources: policy::control_sources(0)?,
            control: Vec::new(),
            installed: [false; 2],
            tunnels: startup_tunnels(),
            bypasses: policy::startup_bypasses(),
        });
        let mut backend = firewall::backend(&desired)?;
        // Install before DNS, control, or waiting for the TUN to exist.
        install_guard(&mut backend, &desired, &cancelled_fd)?;
        set_guarded(true);
        if let Some((host, port)) = &options.startup_control {
            let addresses = ermine_core::resolve::resolve(host, *port)?;
            if host.parse::<std::net::IpAddr>().is_err() {
                set_startup_host(Some((host.clone(), *port)));
            }
            if let Some(guard) = &mut desired.startup {
                guard.control = addresses.collect();
                set_startup_control(guard.control.clone());
            }
            install_guard(&mut backend, &desired, &cancelled_fd)?;
        }
        Some((backend, desired))
    } else {
        None
    };
    let worker = std::thread::Builder::new()
        .name("er-routing".into())
        .stack_size(128 * 1024)
        .spawn(move || run(&options, &iface, listen, families, &cancelled_fd, startup))?;
    Ok(Guard {
        cancel: Some(cancel),
        worker: Some(worker),
        channel: None,
    })
}

type InitialFirewall = (Box<dyn Backend + Send>, Desired);

// Backs off to 2 s at most: an ndm rewrite must not leave exit clients unguarded for long.
fn guard_gap(gap: Duration, taken: bool) -> Duration {
    if taken {
        Duration::from_secs(1)
    } else {
        (gap * 2).min(Duration::from_secs(2))
    }
}

fn install_guard(
    backend: &mut Box<dyn Backend + Send>,
    desired: &Desired,
    cancel: &OwnedFd,
) -> io::Result<()> {
    install_guard_with(backend, desired, cancel, &GUARD_PAUSES)
}

fn install_guard_with(
    backend: &mut Box<dyn Backend + Send>,
    desired: &Desired,
    cancel: &OwnedFd,
    pauses: &[Duration],
) -> io::Result<()> {
    let mut result = firewall::apply(backend, desired, cancel);
    // A rewrite took it at once: in again, as nothing else would until the TUN is up.
    for &pause in pauses {
        match &result {
            Err(e) if firewall::is_raced(e) => {
                tracing::debug!("firewall: startup guard: {e}");
                if cancelled(cancel, pause) {
                    break;
                }
                result = firewall::apply(backend, desired, cancel);
            }
            _ => break,
        }
    }
    result
}

// The next expiry of an exit's address since the pass at `last`.
fn path_due(last: Instant) -> Option<Instant> {
    policy::next_path_expiry(last).map(|at| at + ROUTE_DEBOUNCE)
}

fn moved(sizes: &mut [Tables]) -> Dirty {
    sizes
        .iter_mut()
        .fold(Dirty::default(), |d, t| d | t.moved())
}

#[cold]
#[allow(clippy::too_many_lines)] // The thread's one loop.
fn run(
    options: &Options,
    iface: &str,
    listen: u16,
    families: Vec<u8>,
    cancel: &OwnedFd,
    mut startup: Option<InitialFirewall>,
) {
    // The startup guard stands alone until the first pass: put back what ndm takes.
    let mut gap = Duration::from_secs(1);
    let mut look_at = Instant::now() + gap;
    let ifindex = loop {
        if let Ok(index) = netlink::ifindex(iface) {
            break index;
        }
        if Instant::now() >= look_at
            && let Some((backend, desired)) = &mut startup
        {
            let taken = backend.present(desired).is_ok_and(|held| !held);
            if taken && let Err(e) = install_guard(backend, desired, cancel) {
                tracing::warn!("firewall: startup guard: {e}");
            }
            gap = guard_gap(gap, taken);
            look_at = Instant::now() + gap;
        }
        if cancelled(cancel, Duration::from_millis(100)) {
            return;
        }
    };
    let loose = options.uses_exit_node() && families.contains(&AF_INET);
    let mut routing = Routing::new(
        ifindex,
        families,
        options.uses_exit_node(),
        options.exit_node_allow_lan,
    );
    routing.segments = options.lan_segments.clone().unwrap_or_default();
    let monitor = netlink::routing_monitor()
        .inspect_err(|e| tracing::warn!("routing: no change notifications: {e}"))
        .ok();
    let mut events = vec![0; 16 * 1024];
    // IPv6 lifetime refreshes and repeated link flags are not changes.
    let mut seen = netlink::LinkSet::new();
    let (mut backend, mut desired) = match startup {
        Some((backend, mut desired)) => {
            desired.guard_only = false;
            (Some(backend), desired)
        }
        None => (None, Desired::new(iface, listen, options)),
    };
    desired.others = siblings(iface);
    if backend.is_none() && options.firewall {
        backend = firewall::backend(&desired)
            .inspect_err(|e| tracing::warn!("firewall: unavailable, running without: {e}"))
            .ok();
    } else if !options.firewall {
        tracing::info!("firewall: disabled");
    }
    let mut sysctls = Sysctls::default();
    let now = Instant::now();
    let (mut route_due, mut last_route) = (now, now);
    let mut keeper = Keeper::new(now);
    let (siblings_every, route_every) = if monitor.is_some() {
        (IDLE, IDLE)
    } else {
        (SIBLINGS_EVERY, ROUTE_INTERVAL)
    };
    let mut siblings_due = now + siblings_every;
    let (mut route_error, mut sysctl_error) = (false, false);
    let mut route_retry = Backoff::new(Duration::from_secs(1), Duration::from_mins(1));
    let mut tables: Vec<Tables> = Vec::new();
    let tables_every = tables_every();
    let mut rewrites: Option<Box<dyn Rewrites>> = None;
    // With the hook: a rewrite that moved no table size kept our rules, and needs no fork.
    let mut sizes: Vec<Tables> = Vec::new();
    loop {
        let now = Instant::now();
        if let Some(guard) = &mut desired.startup
            && replace(&mut guard.control, held(&STARTUP_CONTROL))
        {
            keeper.changed(now);
        }
        if replace(
            &mut desired.cgnat_drop,
            !CGNAT_DROP_OFF.load(Ordering::Relaxed),
        ) {
            keeper.changed(now);
        }
        let own = held(&OWN).or_else(|| {
            (now >= route_due)
                .then(|| policy::tunnel_own(ifindex).ok())
                .flatten()
        });
        if adopt_own(&mut desired, own) {
            keeper.changed(now);
        }
        if options.uses_exit_node()
            && let Some(segments) = held(&LAN_SEGMENTS)
            && segments != routing.segments
        {
            tracing::warn!("exit node: kept off the exit: {segments:?}");
            routing.segments = segments;
            route_due = now;
        }
        if desired.lan_ifaces.is_some()
            && let Some(devices) = held(&LAN_IFACES)
            && desired.lan_ifaces.as_ref() != Some(&devices)
        {
            tracing::warn!("firewall: LAN NAT from {devices:?}");
            desired.lan_ifaces = Some(devices);
            keeper.accepts_changed(now);
        }
        if !sizes.is_empty() {
            keeper.read(now, MANAGER_WRITES.load(Ordering::Relaxed), &mut || {
                moved(&mut sizes)
            });
        }
        // Not `any`: every table has to take in its new size.
        if tables.iter_mut().fold(false, |c, t| t.changed() | c) {
            keeper.rewrote(now);
        }
        if now >= siblings_due {
            siblings_due = now + siblings_every;
            if let Some(guard) = &mut desired.startup {
                let tunnels = startup_tunnels();
                let mut bypasses = policy::startup_bypasses();
                bypasses.extend(routing.own_startup_bypasses());
                if replace(&mut guard.tunnels, tunnels) | replace(&mut guard.bypasses, bypasses) {
                    keeper.changed(now);
                }
            }
            let others = siblings(iface);
            if others != desired.others {
                tracing::warn!("instances: other tunnels on this host: {others:?}");
                desired.others = others;
                route_due = now;
                keeper.changed(now);
            }
        }
        // Read each turn: an exit that keeps answering moves it without a pass.
        if path_due(last_route).is_some_and(|due| now >= due) {
            route_due = now;
        }
        if now >= route_due {
            last_route = now;
            route_due = now + route_every;
            if let Some(guard) = &mut desired.startup {
                let sources = policy::lan_prefixes(ifindex).unwrap_or_default();
                let lan = startup_lan(&sources, options.exit_node_allow_lan, &routing.segments);
                let control = policy::control_sources(ifindex).unwrap_or(sources);
                if replace(&mut guard.control_sources, control) | replace(&mut guard.lan, lan) {
                    keeper.changed(now);
                }
            }
            if desired.lan_sources.is_none() && (desired.exit_client || desired.lan_drops) {
                let accepted = accepted_subnets(peer_routes().of(ifindex));
                if replace(&mut desired.accepted, accepted) {
                    keeper.changed(now);
                }
            }
            if desired.lan_for_exit_only()
                && desired.lan_ifaces.is_none()
                && options.exit_lan.is_none()
            {
                match policy::exit_sources(ifindex, &routing.wans) {
                    Ok(sources) => {
                        if replace(&mut desired.exit_sources, sources) {
                            keeper.changed(now);
                        }
                    }
                    // Until it is read, the LAN has no NAT into the exit.
                    Err(_) => route_due = route_due.min(now + ROUTE_INTERVAL),
                }
            }
            if desired.any_lan() {
                match policy::uplinks(ifindex) {
                    Ok(up) => {
                        // A WAN that lost its default route is still no LAN.
                        if crate::adopt(&mut desired.uplinks, up) {
                            keeper.changed(now);
                        }
                    }
                    // Until it is read, a WAN passes for a LAN.
                    Err(_) => route_due = route_due.min(now + ROUTE_INTERVAL),
                }
            }
            sysctl_error = !sysctls.apply(options, iface, loose);
            match routing.reconcile(cancel) {
                // Lost peer routes are retried, but are not ready.
                Ok(()) => {
                    route_error = routing.peers_lost;
                    route_retry.reset();
                    if route_error {
                        route_due = route_due.min(now + ROUTE_INTERVAL);
                    }
                }
                Err(netlink::Error::Cancelled) => break,
                Err(e) => {
                    if !route_error {
                        tracing::warn!("routing: {e}; retrying");
                    }
                    route_error = true;
                    route_due = now + route_retry.step();
                }
            }
            if let Some(guard) = &mut desired.startup
                && replace(&mut guard.installed, routing.installed_defaults())
            {
                keeper.changed(now);
            }
        }
        if backend.is_none() && options.firewall && now >= keeper.due {
            // Discovery failed earlier: tools or modules may have appeared since.
            backend = firewall::backend(&desired).ok();
            keeper.error = backend.is_none();
            firewall::note_rules_missing(keeper.error);
            if keeper.error {
                keeper.due = now + FIREWALL_INTERVAL;
            }
        }
        if let Some(fw) = backend.as_mut()
            && let Some(pass) = keeper.pass(
                now,
                (&mut *fw, &desired, cancel),
                rewrites.is_some() || !tables.is_empty(),
                &mut || moved(&mut sizes),
                &Instant::now,
            )
        {
            if pass != Pass::Failed {
                set_guarded(desired.startup.is_some() && !routing.exit_installed());
            }
            // After the first apply: that can still move from nft to iptables.
            if tables.is_empty() && rewrites.is_none() && fw.name() == "iptables" {
                rewrites = manager::get()
                    .filter(|_| desired.managed)
                    .and_then(|m| (m.rewrites)());
                let both = || {
                    Tables::new(false, &["filter", "nat"])
                        .into_iter()
                        .chain(Tables::new(true, &["filter", "nat"]))
                };
                if rewrites.is_some() {
                    keeper.look(keeper.repair_after, Dirty::ALL);
                    sizes.extend(both());
                } else if sizes_tell(
                    desired.managed,
                    firewall::legacy_in_use(),
                    firewall::nft_variant,
                ) {
                    tables.extend(both());
                }
            }
        }
        READY.store(
            !(route_error || keeper.error || sysctl_error),
            Ordering::Release,
        );
        remote::publish();
        let next = if options.firewall {
            keeper.wake_at(backend.is_some()).min(route_due)
        } else {
            route_due
        }
        .min(siblings_due);
        let next = path_due(last_route).map_or(next, |due| next.min(due));
        let next = if tables.is_empty() {
            next
        } else {
            next.min(now + tables_every)
        };
        match wait(cancel, monitor.as_ref(), rewrites.as_deref(), next) {
            Wake::Cancel => break,
            Wake::Timeout => (),
            Wake::Kick => {
                if take_asked() {
                    route_due = Instant::now();
                }
            }
            Wake::Rewrite => {
                let touched = rewrites.as_ref().map_or(Dirty::ALL, |r| r.drain());
                let moved = (!sizes.is_empty()).then(|| moved(&mut sizes));
                keeper.hook(Instant::now(), touched, moved);
            }
            Wake::Event => {
                if let Some(m) = monitor.as_ref()
                    && netlink::drain_news(
                        m,
                        |r| policy::wakes(r) || r.oif == ifindex || routing.segment_moved(r),
                        &mut events,
                        &mut seen,
                    )
                    .0
                {
                    let soon = (Instant::now() + ROUTE_DEBOUNCE).max(last_route + ROUTE_MIN_GAP);
                    route_due = route_due.min(soon);
                    siblings_due = siblings_due.min(soon);
                }
            }
        }
    }
    READY.store(false, Ordering::Release);
    firewall::note_rules_missing(false);
    if let Some(fw) = backend.as_mut()
        && let Err(e) = fw.remove(&desired)
    {
        tracing::warn!("firewall: remove: {e}");
    }
    // A fallback may leave the other backend's rules behind.
    for (name, rules) in crate::cleanup::firewalls() {
        if backend.as_ref().is_none_or(|fw| fw.name() != name)
            && let Err(e) = firewall::cleanup(&name, &rules)
                .and_then(|()| crate::cleanup::firewall_removed(&name, &rules))
        {
            tracing::warn!("firewall: remove {name}: {e}");
        }
    }
    if let Ok((_keep, never)) = firewall::cancel_pair() {
        let _ = netlink::apply(&routing.teardown_ops(), never.as_fd(), NETLINK_TIMEOUT);
    }
    sysctls.restore();
}

#[cfg(test)]
mod tests {
    use super::policy::*;
    use super::*;
    use crate::testing::FakeBackend;
    use ermine_core::settings::TABLE;

    fn xt0() -> std::io::Result<(Desired, OwnedFd, OwnedFd)> {
        let (keep, cancel) = firewall::cancel_pair()?;
        Ok((
            Desired::new("xt0", 41641, &Options::default()),
            keep,
            cancel,
        ))
    }

    #[test]
    fn exit_startup_never_overwrites_an_unmanaged_firewall() {
        let options = super::Options {
            exit_node: Some("exit".into()),
            firewall: false,
            ..super::Options::default()
        };
        let error = super::spawn(options, "ermine0".into(), 41641)
            .expect_err("startup must reject unmanaged exit routing");
        assert!(error.to_string().contains("managed firewall"));
    }

    #[test]
    fn one_failure_after_a_recovery_raises_no_warning() -> std::io::Result<()> {
        use std::sync::Arc;
        let failing = Arc::new(AtomicBool::new(true));
        let busy = Arc::clone(&failing);
        let mut fw: Box<dyn Backend + Send> = Box::new(FakeBackend {
            name: "fake",
            apply: move || {
                if busy.load(Ordering::Relaxed) {
                    Err(std::io::Error::other("busy"))
                } else {
                    Ok(())
                }
            },
            present: || Ok(false),
            repair: |_| Ok(None),
        });
        let (d, _keep, cancel) = xt0()?;
        let log = &mut FirewallLog::default();
        let mut pass = |log: &mut FirewallLog| {
            ensure_firewall(&mut fw, &d, &cancel, (false, false), None, log)
        };
        assert_eq!(pass(log), Pass::Failed);
        failing.store(false, Ordering::Relaxed);
        assert_eq!(pass(log), Pass::Wrote(crate::firewall::Dirty::ALL));
        failing.store(true, Ordering::Relaxed);
        assert_eq!(pass(log), Pass::Failed);
        assert!(!log.logged);
        assert_eq!(pass(log), Pass::Failed);
        assert!(log.logged);
        Ok(())
    }

    #[test]
    fn an_apply_a_rewrite_raced_is_repaired_not_failed() -> std::io::Result<()> {
        use std::sync::atomic::{AtomicU32, Ordering};
        let races = std::sync::Arc::new(AtomicU32::new(u32::MAX));
        let mut fw = raced_for(&races);
        let (d, _keep, cancel) = xt0()?;
        let log = &mut FirewallLog::default();
        let mut pass =
            |log: &mut FirewallLog| ensure_firewall(&mut fw, &d, &cancel, (false, true), None, log);
        for _ in 0..RACED_MAX {
            assert_eq!(pass(log), Pass::Raced);
        }
        assert!(!log.logged);
        assert_eq!(pass(log), Pass::Failed);
        assert!(!log.logged);
        assert_eq!(pass(log), Pass::Failed);
        assert!(log.logged);
        races.store(0, Ordering::Relaxed);
        assert_eq!(pass(log), Pass::Wrote(crate::firewall::Dirty::ALL));
        races.store(u32::MAX, Ordering::Relaxed);
        for _ in 0..RACED_MAX {
            assert_eq!(pass(log), Pass::Raced);
        }
        let scope = (crate::firewall::Dirty::ALL, super::Found::Rewrite);
        assert_eq!(
            super::repair_firewall(&mut fw, &d, scope, &cancel, log),
            Some(Pass::Intact)
        );
        assert_eq!(
            ensure_firewall(&mut fw, &d, &cancel, (false, true), None, log),
            Pass::Failed
        );
        Ok(())
    }

    // A full apply after a quiet check must not warn of unexplained missing rules; one after an own
    // write must log.
    #[test]
    fn a_full_apply_after_a_rewrite_logs_what_found_it() -> std::io::Result<()> {
        assert_eq!(found_by((true, true), true, false), Found::Rewrite);
        assert_eq!(found_by((true, true), false, false), Found::Start);
        assert_eq!(found_by((true, false), true, false), Found::Check);
        assert_eq!(found_by((false, false), true, true), Found::Own);
        assert_eq!(found_by((true, false), true, true), Found::Own);
        assert_eq!(found_by((false, false), true, false), Found::Rewrite);
        let mut fw: Box<dyn crate::firewall::Backend + Send> = Box::new(FakeBackend {
            name: "fake",
            apply: || Ok(()),
            present: || Ok(false),
            repair: |_| Ok(None),
        });
        let (d, _keep, cancel) = xt0()?;
        let now = Instant::now();
        let counted = super::firewall_reapplied();
        for (found, force) in [
            (Found::Own, true),
            (Found::Rewrite, false),
            (Found::Start, false),
        ] {
            let log = &mut FirewallLog::default();
            let pass = firewall_pass(
                &mut fw,
                &d,
                &cancel,
                (Some((Dirty::ALL, found)), false, force),
                log,
            );
            assert_eq!(pass, (false, Pass::Wrote(Dirty::ALL)));
            assert!(log.reapplied_after(now, found).is_none(), "{found:?}");
            assert!(log.repaired(now, Dirty::ALL, found).is_none(), "{found:?}");
            assert!(log.reapplied(now).is_some(), "{found:?}");
        }
        assert_eq!(super::firewall_reapplied(), counted + 3);
        let log = &mut FirewallLog::default();
        let check = Some((Dirty::ALL, Found::Check));
        let pass = firewall_pass(&mut fw, &d, &cancel, (check, false, false), log);
        assert_eq!(pass, (false, Pass::Wrote(Dirty::ALL)));
        assert!(log.reapplied(now).is_none());
        assert_eq!(super::firewall_reapplied(), counted + 4);
        Ok(())
    }

    // A table that only our own commit moved must not cause a second apply.
    #[test]
    fn a_look_that_cannot_be_a_repair_checks_before_it_applies() -> std::io::Result<()> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        let (present, applies) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicU32::new(0)));
        let (shown_present, counted) = (Arc::clone(&present), Arc::clone(&applies));
        let mut fw: Box<dyn Backend + Send> = Box::new(FakeBackend {
            name: "fake",
            apply: move || {
                counted.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
            present: move || Ok(shown_present.load(Ordering::Relaxed)),
            repair: |_| Ok(None),
        });
        let (d, _keep, cancel) = xt0()?;
        let log = &mut FirewallLog::default();
        let look = (Some((Dirty::ALL, Found::Own)), false, false);
        let pass = firewall_pass(&mut fw, &d, &cancel, look, log);
        assert_eq!(pass, (false, Pass::Intact));
        assert_eq!(applies.load(Ordering::Relaxed), 0);
        present.store(false, Ordering::Relaxed);
        let pass = firewall_pass(&mut fw, &d, &cancel, look, log);
        assert_eq!(pass, (false, Pass::Wrote(Dirty::ALL)));
        assert_eq!(applies.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn the_loop_repairs_what_our_own_ndm_write_brings() -> std::io::Result<()> {
        use crate::firewall::Family;
        use std::cell::Cell;
        use std::sync::Arc;
        #[derive(Default)]
        struct State {
            calls: Vec<(&'static str, Dirty, bool)>,
            gone: Dirty,
            hurry: bool,
            narrow: bool,
        }
        struct Fake(Arc<Mutex<State>>);
        impl Backend for Fake {
            fn name(&self) -> &'static str {
                "fake"
            }
            fn apply(&mut self, _: &Desired, _: &std::os::fd::OwnedFd) -> std::io::Result<()> {
                let mut s = self.0.lock().unwrap();
                let hurry = s.hurry;
                s.calls.push(("apply", Dirty::ALL, hurry));
                s.gone = Dirty::default();
                Ok(())
            }
            fn present(&mut self, _: &Desired) -> std::io::Result<bool> {
                let mut s = self.0.lock().unwrap();
                let hurry = s.hurry;
                s.calls.push(("present", Dirty::ALL, hurry));
                Ok(s.gone.is_empty())
            }
            fn repair(
                &mut self,
                _: &Desired,
                dirty: Dirty,
                _: &std::os::fd::OwnedFd,
            ) -> std::io::Result<Option<Dirty>> {
                let mut s = self.0.lock().unwrap();
                if !s.narrow {
                    return Ok(None);
                }
                let hurry = s.hurry;
                s.calls.push(("repair", dirty, hurry));
                let wrote = s.gone.without(Dirty::ALL.without(dirty));
                s.gone = s.gone.without(dirty);
                Ok(Some(wrote))
            }
            fn hurry(&mut self, on: bool) {
                self.0.lock().unwrap().hurry = on;
            }
            fn remove(&mut self, _: &Desired) -> std::io::Result<()> {
                Ok(())
            }
        }
        let state = Arc::new(Mutex::new(State {
            narrow: true,
            gone: Dirty::ALL,
            ..State::default()
        }));
        let calls = || std::mem::take(&mut state.lock().unwrap().calls);
        let mut fw: Box<dyn Backend + Send> = Box::new(Fake(Arc::clone(&state)));
        let (d, _keep, cancel) = xt0()?;
        let filter = Dirty::table(Family::V4, "filter");
        let nat = Dirty::table(Family::V4, "nat");
        let none = Dirty::default();
        let start = Instant::now();
        let clock = Cell::new(start);
        let took = Duration::from_millis(80);
        let moved = Cell::new(none);
        let mut keeper = Keeper::new(start);
        macro_rules! pass {
            ($now:expr) => {{
                clock.set($now + took);
                keeper.pass(
                    $now,
                    (&mut fw, &d, &cancel),
                    true,
                    &mut || moved.take(),
                    &|| clock.get(),
                )
            }};
        }
        macro_rules! read {
            ($now:expr, $writes:expr) => {
                keeper.read($now, $writes, &mut || moved.take())
            };
        }
        assert_eq!(pass!(start), Some(Pass::Wrote(Dirty::ALL)));
        assert_eq!(
            calls(),
            [("present", Dirty::ALL, false), ("apply", Dirty::ALL, false)]
        );
        let check = start + FIREWALL_CHECK;
        assert_eq!(keeper.next(), check);
        assert_eq!(pass!(start + took), None);
        let t = start + Duration::from_millis(500);
        read!(t, 1);
        assert_eq!(keeper.next(), t + OWN_STEP);
        assert_eq!(pass!(t), None);
        // ndm's commit takes filter and nat: seen at the next read, looked at one read on.
        state.lock().unwrap().gone = filter | nat;
        moved.set(filter | nat);
        let t = t + OWN_STEP;
        read!(t, 1);
        assert_eq!(pass!(t), None, "not still yet");
        let t = t + OWN_STEP;
        read!(t, 1);
        assert_eq!(keeper.next(), t, "the last pass is long past its floor");
        moved.set(filter | nat);
        assert_eq!(pass!(t), Some(Pass::Wrote(filter | nat)));
        assert_eq!(calls(), [("repair", filter | nat, true)]);
        let repaired = t;
        let again = t + took + OWN_STEP;
        assert_eq!(keeper.next(), again);
        assert_eq!(pass!(t + took), None);
        read!(again, 1);
        assert_eq!(
            keeper.next(),
            again + OWN_REPAIR_FLOOR.saturating_sub(OWN_STEP)
        );
        let t = keeper.next();
        assert_eq!(pass!(t), Some(Pass::Intact));
        assert_eq!(calls(), [("repair", filter | nat, true)]);
        let check = repaired + FIREWALL_CHECK;
        assert!(keeper.next() <= t + OWN_STEP, "the reads go on");
        assert_eq!(keeper.due, check);
        assert_eq!(pass!(check), Some(Pass::Intact), "the scheduled check");
        let _ = calls();
        let t = clock.get();
        assert!(keeper.own.hold(t, nat));
        state.lock().unwrap().gone = nat;
        keeper.hook(t, filter, Some(none));
        assert!(keeper.looking && !keeper.rewritten);
        let t = keeper.due.max(t);
        assert_eq!(pass!(t), Some(Pass::Wrote(nat)));
        assert_eq!(calls(), [("repair", nat, true)]);
        // A backend that cannot repair, as an old iptables: a look checks, and applies in
        // full only when the rules are gone.
        state.lock().unwrap().narrow = false;
        let t = clock.get();
        assert!(keeper.own.hold(t, nat));
        read!(t + OWN_STEP, 4);
        assert!(keeper.looking);
        let t = keeper.due.max(t + OWN_STEP);
        assert_eq!(pass!(t), Some(Pass::Intact));
        assert_eq!(calls(), [("present", Dirty::ALL, true)]);
        state.lock().unwrap().gone = filter;
        moved.set(filter);
        let t = clock.get() + OWN_STEP;
        read!(t, 4);
        read!(t + OWN_STEP, 4);
        let t = keeper.due.max(t + OWN_STEP);
        assert_eq!(pass!(t), Some(Pass::Wrote(Dirty::ALL)));
        assert_eq!(
            calls(),
            [("present", Dirty::ALL, true), ("apply", Dirty::ALL, true)]
        );
        let t = clock.get() + Duration::from_secs(30);
        read!(t, 4);
        moved.take();
        assert!(keeper.own.next.is_none());
        assert!(pass!(t).is_some());
        assert!(calls().iter().all(|c| !c.2));
        Ok(())
    }

    #[test]
    fn a_rewrite_after_a_failed_pass_keeps_the_backoff() {
        let start = std::time::Instant::now();
        let failed = |retry: Duration| {
            let mut keeper = Keeper::new(start);
            keeper.first = false;
            keeper.error = true;
            keeper.retry = retry;
            keeper.due = start + Duration::from_secs(4);
            keeper
        };
        let now = start + Duration::from_millis(10);
        let mut keeper = failed(Duration::from_secs(8));
        keeper.hook(now, Dirty::ALL, None);
        assert_eq!(keeper.due, now + FIREWALL_FAILED_GAP);
        let mut keeper = failed(Duration::from_secs(8));
        keeper.rewrote(now);
        assert_eq!(keeper.due, now + FIREWALL_FAILED_GAP);
        let mut keeper = failed(FIREWALL_RETRY);
        keeper.hook(now, Dirty::ALL, None);
        assert_eq!(keeper.due, now + FIREWALL_RETRY);
        keeper.due = now + Duration::from_millis(100);
        keeper.rewrote(now);
        assert_eq!(keeper.due, now + Duration::from_millis(100));
        let mut keeper = failed(FIREWALL_RETRY);
        keeper.error = false;
        keeper.hook(now, Dirty::ALL, None);
        assert_eq!(keeper.due, now);
    }

    // Raced repairs do not count with raced applies.
    #[test]
    fn repair_races_apart_are_races_and_four_in_a_row_a_failure() -> std::io::Result<()> {
        use std::sync::Arc;
        let racing = Arc::new(AtomicBool::new(false));
        let raced = Arc::clone(&racing);
        let mut fw: Box<dyn Backend + Send> = Box::new(FakeBackend {
            name: "fake",
            apply: || Ok(()),
            present: || Ok(false),
            repair: move |dirty| {
                if raced.load(Ordering::Relaxed) {
                    Err(crate::firewall::raced_error())
                } else {
                    Ok(Some(dirty))
                }
            },
        });
        let (d, _keep, cancel) = xt0()?;
        let start = std::time::Instant::now();
        let mut keeper = Keeper::new(start);
        let t = std::cell::Cell::new(start);
        let writes = std::cell::Cell::new(0);
        let mut look = |keeper: &mut Keeper, racing_now: bool| {
            racing.store(racing_now, Ordering::Relaxed);
            writes.set(writes.get() + 1);
            let read = t.get() + OWN_STEP * 4;
            keeper.read(read, writes.get(), &mut || Dirty::ALL);
            keeper.read(read + OWN_STEP, writes.get(), &mut Dirty::default);
            assert!(keeper.looking);
            let at = keeper.due.max(read + OWN_STEP);
            t.set(at);
            keeper
                .pass(
                    at,
                    (&mut fw, &d, &cancel),
                    true,
                    &mut Dirty::default,
                    &|| at,
                )
                .expect("due")
        };
        assert_eq!(
            look(&mut keeper, false),
            Pass::Wrote(Dirty::ALL),
            "first apply"
        );
        for _ in 0..=RACED_MAX {
            assert_eq!(look(&mut keeper, true), Pass::Raced);
            assert!(!keeper.error);
            assert_eq!(look(&mut keeper, false), Pass::Wrote(Dirty::ALL));
        }
        // The rules are gone after a raced pass: the next one comes with the first still read, not
        // after the 100 ms floor.
        assert_eq!(look(&mut keeper, true), Pass::Raced);
        let end = t.get();
        keeper.read(end + OWN_STEP, writes.get(), &mut Dirty::default);
        assert!(keeper.looking);
        assert_eq!(keeper.due, end + OWN_STEP);
        for _ in 1..RACED_MAX {
            assert_eq!(look(&mut keeper, true), Pass::Raced);
        }
        assert_eq!(look(&mut keeper, true), Pass::Failed);
        assert!(keeper.error && keeper.retry > FIREWALL_RETRY);
        Ok(())
    }

    // Each apply races while `races` counts down.
    fn raced_for(
        races: &std::sync::Arc<std::sync::atomic::AtomicU32>,
    ) -> Box<dyn crate::firewall::Backend + Send> {
        use std::sync::atomic::Ordering::Relaxed;
        let races = std::sync::Arc::clone(races);
        Box::new(FakeBackend {
            name: "fake",
            apply: move || match races.try_update(Relaxed, Relaxed, |n| n.checked_sub(1)) {
                Ok(_) => Err(crate::firewall::raced_error()),
                Err(_) => Ok(()),
            },
            present: || Ok(false),
            repair: |_| Ok(Some(crate::firewall::Dirty::default())),
        })
    }

    #[test]
    fn the_startup_guard_passes_the_lan_only_with_lan_access() {
        let lan: IpNet = "192.168.1.0/24".parse().expect("net");
        assert!(startup_lan(&[lan], true, &[]).contains(&lan));
        assert!(!startup_lan(&[lan], false, &[]).contains(&lan));
    }

    // A guard that never holds fails the start.
    #[test]
    fn a_raced_startup_guard_is_put_back_before_the_start_goes_on() -> std::io::Result<()> {
        use crate::firewall::{Startup, is_raced};
        use std::sync::atomic::{AtomicU32, Ordering};
        let options = super::Options {
            exit_node: Some("exit".into()),
            ..super::Options::default()
        };
        let mut guard = Desired::new("xt0", 41641, &options);
        guard.guard_only = true;
        guard.startup = Some(Startup::default());
        let (_keep, cancel) = crate::firewall::cancel_pair()?;
        // The tries must outlast one ndm rewrite.
        assert!(GUARD_PAUSES.iter().sum::<std::time::Duration>().as_millis() >= 2000);
        let pauses = [std::time::Duration::from_millis(1); GUARD_PAUSES.len()];
        let tries = u32::try_from(pauses.len() + 1).unwrap_or(u32::MAX);
        let races = std::sync::Arc::new(AtomicU32::new(tries - 1));
        let mut fw = raced_for(&races);
        install_guard_with(&mut fw, &guard, &cancel, &pauses)?;
        assert_eq!(races.load(Ordering::Relaxed), 0, "every race went in again");
        races.store(tries, Ordering::Relaxed);
        let error = install_guard_with(&mut fw, &guard, &cancel, &pauses)
            .expect_err("a guard that never holds");
        assert!(is_raced(&error));
        Ok(())
    }

    #[test]
    fn a_pass_answers_only_the_quiet_tables_it_looked_at() {
        use crate::firewall::Family;
        let filter = Dirty::table(Family::V4, "filter");
        let nat = Dirty::table(Family::V4, "nat");
        let t = Instant::now();
        let mut quiet = QuietHooks::default();
        quiet.hook(t, filter);
        quiet.passed(t, nat, true);
        assert_eq!(quiet.tables, filter);
        assert!(quiet.due().is_some() && quiet.intact.is_none());
        quiet.passed(t, filter | nat, true);
        assert!(quiet.due().is_none() && quiet.intact == Some(t));
        let mut idle = QuietHooks::default();
        idle.passed(t, nat, true);
        assert!(idle.intact.is_none());
        quiet.hook(t + Duration::from_secs(1), filter);
        assert!(quiet.due().is_none());
    }

    // Our own ndm write needs only the size reads; a route pass costs netlink dumps.
    #[test]
    fn an_own_ndm_write_wakes_no_route_pass() {
        expect_rewrite();
        assert!(!take_asked());
        kick();
        expect_rewrite();
        assert!(take_asked());
        assert!(!take_asked());
    }

    // ndm's rewrite can take the v4 chains well before its hook runs.
    #[test]
    fn our_own_ndm_write_has_the_sizes_read_until_its_rewrite_lands() {
        use crate::firewall::Family;
        let v4 = Dirty::table(Family::V4, "filter");
        let start = Instant::now();
        let mut own = OwnWrites::default();
        own.note(start, 0);
        assert_eq!(own.next, None, "no write, no reads");
        own.note(start, 1);
        assert_eq!(own.next, Some(start));
        let mut now = start;
        let mut reads = 0;
        let lands = start + Duration::from_millis(500);
        let mut released = None;
        while let Some(due) = own.next {
            let step = due.duration_since(now);
            let busy = now < start + OWN_BUSY || now < lands + OWN_BUSY;
            assert!(step <= if busy { OWN_STEP } else { OWN_STEP_MAX });
            now = due;
            reads += 1;
            let moved = if now == lands { v4 } else { Dirty::default() };
            let look = own.polled(now, moved);
            if !look.is_empty() {
                assert_eq!((released, look), (None, v4));
                released = Some(now);
            }
        }
        assert_eq!(released, Some(lands + OWN_STEP), "one still read later");
        assert!(now.duration_since(start) + OWN_STEP_MAX > OWN_WATCH + OWN_STEP);
        assert!(now.duration_since(start) <= lands.duration_since(start) + OWN_WATCH);
        assert!((45..=120).contains(&reads), "{reads}");
        own.note(now, 1);
        assert_eq!(own.next, None);
        own.note(now, 2);
        assert_eq!(own.next, Some(now));
    }

    // ndm commits whole tables, so one still read is enough; a table that never holds still is
    // looked at too.
    #[test]
    fn a_moved_table_is_looked_at_after_one_still_read() {
        use crate::firewall::Family;
        let filter = Dirty::table(Family::V4, "filter");
        let nat = Dirty::table(Family::V4, "nat");
        let none = Dirty::default();
        let start = Instant::now();
        let mut own = OwnWrites::default();
        own.note(start, 1);
        assert_eq!(own.polled(start, filter), none);
        let t = start + OWN_STEP;
        assert_eq!(own.next, Some(t));
        assert_eq!(own.polled(t, nat), none, "another table still moving");
        let t = t + OWN_STEP;
        assert_eq!(own.polled(t, none), filter | nat, "both in one pass");
        assert_eq!(own.polled(t + OWN_STEP, none), none, "once");
        let mut t = t + OWN_STEP;
        let mut looks = 0;
        for read in 0..16 {
            t += OWN_STEP;
            let moved = if read % 4 == 0 { filter } else { none };
            looks += u32::from(own.polled(t, moved) == filter);
        }
        assert_eq!(looks, 4);
        let from = t;
        let mut looks = Vec::new();
        while t < from + Duration::from_secs(2) {
            t += OWN_STEP;
            if own.polled(t, filter) == filter {
                looks.push(t);
            }
        }
        assert!(looks.len() >= 4, "{looks:?}");
        assert!(
            looks
                .windows(2)
                .all(|w| w[1] - w[0] <= OWN_HELD_MAX + OWN_STEP)
        );
        assert!(own.next.is_some_and(|due| due <= t + OWN_EXTEND));
        let mut last = none;
        while let Some(due) = own.next {
            t = due;
            last = own.polled(t, filter);
        }
        assert_eq!(last, filter, "what waits goes when the reads end");
        assert!(t.duration_since(start) <= OWN_CAP);
        assert!(t.duration_since(start) + OWN_STEP > OWN_CAP);
        own.note(t, 2);
        let mut end = t;
        while let Some(due) = own.next {
            end = due;
            let _ = own.polled(end, none);
        }
        assert!(end.duration_since(t) <= OWN_WATCH);
        assert!(end.duration_since(t) + super::OWN_STEP_MAX > OWN_WATCH);
    }

    // A read right after a raced apply can call all tables still, so what moved and what we wrote
    // wait one read.
    #[test]
    fn tables_a_pass_wrote_after_our_ndm_write_are_looked_at_again() {
        use crate::firewall::Family;
        let filter = Dirty::table(Family::V4, "filter");
        let none = Dirty::default();
        let start = Instant::now();
        let mut own = OwnWrites::default();
        assert!(!own.hold(start, Dirty::ALL));
        own.note(start, 1);
        assert_eq!(own.polled(start, none), none);
        let end = start + Duration::from_millis(400);
        assert!(own.hold(end, Dirty::ALL));
        assert_eq!(own.next, Some(end + OWN_STEP));
        assert_eq!(own.polled(end + OWN_STEP, none), Dirty::ALL);
        assert!(!own.hold(end + OWN_STEP, none));
        assert!(own.hold(end + OWN_STEP, filter));
        assert_eq!(own.release(), filter);
        assert_eq!(own.release(), none);
        assert!(own.next.is_some());
    }

    #[test]
    fn own_write_repairs_keep_a_floor_between_passes() {
        let now = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            own_repair_at(now, now + FIREWALL_REPAIR_GAP),
            now + OWN_REPAIR_FLOOR
        );
        let ago = Duration::from_millis(30);
        assert_eq!(
            own_repair_at(now, now + FIREWALL_REPAIR_GAP.saturating_sub(ago)),
            now + OWN_REPAIR_FLOOR.saturating_sub(ago)
        );
        assert_eq!(own_repair_at(now, now), now);
    }

    // ndm churn: a hook that moves no size, every 100 ms for a minute.
    #[test]
    fn quiet_hook_bursts_get_few_checks_of_the_named_tables() {
        use crate::firewall::Family;
        let v4 = Dirty::table(Family::V4, "filter");
        let start = Instant::now();
        let mut quiet = QuietHooks::default();
        let mut checks = Vec::new();
        for tick in 0..600 {
            let now = start + Duration::from_millis(100 * tick);
            if quiet.due().is_some_and(|due| now >= due) {
                checks.push((now.duration_since(start), quiet.tables));
                quiet.passed(now, Dirty::ALL, true);
            }
            quiet.hook(now, v4);
        }
        assert_eq!(checks.len(), 3, "{checks:?}");
        assert_eq!(checks[0], (QUIET_CAP, v4));
        assert!(
            checks
                .windows(2)
                .all(|w| w[1].0.saturating_sub(w[0].0) >= Duration::from_secs(20))
        );
        let mut quiet = QuietHooks::default();
        quiet.hook(start, v4);
        quiet.hook(start + Duration::from_millis(300), v4);
        assert_eq!(
            quiet.due(),
            Some(start + Duration::from_millis(300) + QUIET_SETTLE)
        );
        // A write doesn't prove that the rules held: the next burst is checked.
        quiet.passed(start, Dirty::ALL, false);
        quiet.hook(start + Duration::from_secs(2), v4);
        assert!(quiet.due().is_some());
    }

    // ndm 5.2 deletes both families in one rewrite; the v4 hook takes in the v6 size too.
    #[test]
    fn a_hook_repairs_every_table_whose_size_moved() {
        use crate::firewall::Family;
        let v4 = Dirty::table(Family::V4, "filter");
        let v6 = Dirty::table(Family::V6, "filter");
        assert_eq!(super::hook_dirty(v4, Some(v4 | v6), false), v4 | v6);
        assert_eq!(
            super::hook_dirty(v6, Some(Dirty::default()), false),
            Dirty::default()
        );
        assert_eq!(super::hook_dirty(v6, Some(Dirty::default()), true), v6);
        assert_eq!(super::hook_dirty(v4, None, false), v4);
        assert_eq!(
            super::hook_dirty(Dirty::default(), Some(v6), false),
            Dirty::default()
        );
    }

    #[test]
    fn checks_look_at_the_tables_written() {
        use crate::firewall::Family;
        let v4 = Dirty::table(Family::V4, "nat");
        let v6 = Dirty::table(Family::V6, "filter");
        assert_eq!(check_scope(v4 | v6), v4 | v6);
        assert_eq!(check_scope(Dirty::default()), Dirty::ALL);
        assert_eq!((v4 | v6).without(v4), v6);
        assert_eq!(Dirty::ALL.without(Dirty::ALL), Dirty::default());
    }

    // The ndm hook alone would bring back rules that ndm took unseen only at its next rewrite.
    #[test]
    fn checks_follow_every_write_and_back_off_to_a_slow_period() {
        let mut check = FIREWALL_SLOW;
        let mut waits = Vec::new();
        for wrote in [
            true, false, false, false, false, false, false, false, false, false, false,
        ] {
            let wait;
            (wait, check) = after_pass(check, wrote, true);
            waits.push(wait.as_secs());
        }
        assert_eq!(waits, [2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300]);
        assert_eq!(after_pass(FIREWALL_CHECK, false, false).0, FIREWALL_CHECK);
        assert_eq!(
            after_pass(FIREWALL_INTERVAL, false, false).1,
            FIREWALL_INTERVAL
        );
        assert_eq!(
            after_pass(FIREWALL_SLOW, true, true),
            (FIREWALL_CHECK, FIREWALL_CHECK * 2)
        );
    }

    // The ip_tables module answers with sizes that iptables-nft rules never move.
    #[test]
    fn iptables_nft_rules_are_checked_every_minute() {
        let slowest = |managed, legacy, nft_variant| {
            let watched = sizes_tell(managed, legacy, || nft_variant);
            after_pass(FIREWALL_SLOW, false, watched).1
        };
        assert_eq!(slowest(false, false, false), FIREWALL_INTERVAL);
        assert_eq!(slowest(false, true, true), FIREWALL_INTERVAL);
        assert_eq!(slowest(false, true, false), FIREWALL_SLOW);
        assert_eq!(slowest(true, false, false), FIREWALL_SLOW);
    }

    #[test]
    fn instance_rules_exist_without_the_exit_node_feature() {
        for family in [AF_INET, AF_INET6] {
            let rules = base_rules(family);
            assert!(rules.iter().any(|r| r.fwmark == 0 && r.table == table()));
            assert!(
                rules
                    .iter()
                    .any(|r| r.fwmark == FWMARK && r.table == TABLE_MAIN)
            );
        }
    }

    #[test]
    fn the_startup_guard_is_looked_at_every_one_to_two_seconds() {
        let s = std::time::Duration::from_secs;
        assert_eq!(guard_gap(s(1), false), s(2));
        assert_eq!(guard_gap(s(2), false), s(2));
        assert_eq!(guard_gap(s(2), true), s(1));
    }

    // A quiet burst due on one table while another is rewritten every 100 ms.
    #[test]
    fn a_due_quiet_burst_keeps_repairs_to_their_gap() -> std::io::Result<()> {
        use crate::firewall::Family;
        use std::cell::Cell;
        use std::sync::Arc;
        let state = Arc::new(Mutex::new((Dirty::ALL, 0)));
        let (applied, shown, repaired) =
            (Arc::clone(&state), Arc::clone(&state), Arc::clone(&state));
        let mut fw: Box<dyn Backend + Send> = Box::new(FakeBackend {
            name: "fake",
            apply: move || {
                applied.lock().unwrap().0 = Dirty::default();
                Ok(())
            },
            present: move || Ok(shown.lock().unwrap().0.is_empty()),
            repair: move |dirty| {
                let mut s = repaired.lock().unwrap();
                s.1 += 1;
                let wrote = s.0.without(Dirty::ALL.without(dirty));
                s.0 = s.0.without(dirty);
                Ok(Some(wrote))
            },
        });
        let (d, _keep, cancel) = xt0()?;
        let v4 = Dirty::table(Family::V4, "filter");
        let v6 = Dirty::table(Family::V6, "filter");
        let none = Dirty::default();
        let start = Instant::now();
        let clock = Cell::new(start);
        let took = Duration::from_millis(80);
        let mut keeper = Keeper::new(start);
        macro_rules! pass {
            ($now:expr) => {{
                clock.set($now + took);
                keeper.pass($now, (&mut fw, &d, &cancel), true, &mut || none, &|| {
                    clock.get()
                })
            }};
        }
        assert_eq!(pass!(start), Some(Pass::Wrote(Dirty::ALL)));
        let now = loop {
            let due = keeper.next();
            assert_eq!(pass!(due), Some(Pass::Intact));
            if keeper.next().duration_since(due) > Duration::from_secs(25) {
                break due;
            }
        };
        let t = now + Duration::from_secs(21);
        keeper.hook(t, v6, Some(none));
        let quiet_due = keeper.next();
        assert_eq!(quiet_due, t + super::QUIET_SETTLE);
        let mut at = quiet_due;
        let mut passes = Vec::new();
        for _ in 0..10 {
            state.lock().unwrap().0 = v4;
            keeper.hook(at, v4, Some(v4));
            if keeper.next() <= at {
                let pass = pass!(at);
                passes.push((at.duration_since(quiet_due).as_millis(), pass));
            }
            at += Duration::from_millis(100);
        }
        assert!(passes.len() <= 4, "{passes:?}");
        Ok(())
    }

    #[test]
    fn an_uplink_without_its_default_route_stays_an_uplink() {
        let mut known = Vec::<String>::new();
        assert!(crate::adopt(&mut known, vec!["wan0".into()]));
        assert!(!crate::adopt(&mut known, Vec::new()));
        assert!(!crate::adopt(&mut known, vec!["wan0".into()]));
        assert!(crate::adopt(&mut known, vec!["wwan0".into()]));
        assert_eq!(known, ["wan0", "wwan0"]);
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN in a network namespace of its own"]
    fn udp_gro_check_names_the_uplink() -> io::Result<()> {
        let sh = |command: &str| {
            std::process::Command::new("sh")
                .args(["-ec", command])
                .status()
                .map(|s| assert!(s.success(), "{command}"))
        };
        let tun = ermine_io::tun::create("gro0", 1280, true)?;
        ermine_io::tun::set_offload(&tun, true, true)?;
        sh(
            "ip link add up0 type dummy; ip link set up0 up; ip link set gro0 up
            ip addr add 192.0.2.1/24 dev up0; ip route add default via 192.0.2.2
            ethtool -K up0 rx-udp-gro-forwarding off",
        )?;
        assert_eq!(udp_gro_off("gro0"), UdpGro::Off(vec!["up0".to_owned()]));
        sh("ethtool -K up0 rx-udp-gro-forwarding on")?;
        assert_eq!(udp_gro_off("gro0"), UdpGro::Off(Vec::new()));
        ermine_io::tun::set_offload(&tun, true, false)?;
        sh("ethtool -K up0 rx-udp-gro-forwarding off")?;
        assert_eq!(udp_gro_off("gro0"), UdpGro::Off(Vec::new()));
        Ok(())
    }

    // Wanted while the guard holds or no address is known; a stale answer is dropped; the
    // guard coming back wakes the lookup.
    #[test]
    fn startup_lookup_follows_the_guard_and_routing() {
        struct Count(AtomicU32);
        impl std::task::Wake for Count {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }
        let woken = std::sync::Arc::new(Count(AtomicU32::new(0)));
        wake_startup_lookup(std::task::Waker::from(std::sync::Arc::clone(&woken)));
        let host = ("control.example".to_owned(), 443);
        let addr: std::net::SocketAddr = "192.0.2.1:443".parse().unwrap();
        set_startup_control(Vec::new());
        set_startup_host(Some(host.clone()));
        assert_eq!(woken.0.load(Ordering::Acquire), 1);
        assert_eq!(startup_lookup(), Some(host.clone()));
        startup_found(&("old.example".to_owned(), 443), vec![addr]);
        assert_eq!(held(&STARTUP_CONTROL), Vec::<std::net::SocketAddr>::new());
        startup_found(&host, vec![addr]);
        assert_eq!(held(&STARTUP_CONTROL), [addr]);
        set_guarded(true);
        assert_eq!(startup_lookup(), Some(host.clone()));
        assert_eq!(woken.0.load(Ordering::Acquire), 2);
        set_guarded(true);
        set_guarded(false);
        assert_eq!(startup_lookup(), None);
        assert_eq!(woken.0.load(Ordering::Acquire), 2);
        set_guarded(true);
        assert_eq!(woken.0.load(Ordering::Acquire), 3);
        assert_eq!(startup_lookup(), Some(host.clone()));
        set_guarded(false);
        set_startup_host(None);
        startup_found(&host, Vec::new());
        assert_eq!(held(&STARTUP_CONTROL), [addr]);
        set_startup_control(Vec::new());
    }

    #[test]
    fn firewall_log_holds_back_rewrites_and_one_off_failures() {
        crate::testing::manage();
        let mut log = FirewallLog::default();
        let t = Instant::now();
        assert!(log.reapplied(t).is_some());
        assert!(log.reapplied(t + Duration::from_secs(1)).is_none());
        assert!(log.reapplied(t + Duration::from_secs(2)).is_none());
        let line = log.reapplied(t + REAPPLY_LOG_EVERY).unwrap();
        assert!(
            line.ends_with("reapplied in full, and 2 more times since the last report"),
            "{line}"
        );
        let v6 = Dirty::table(firewall::Family::V6, "filter");
        let line = log.repaired(
            t,
            v6 | Dirty::table(firewall::Family::V4, "nat"),
            Found::Check,
        );
        assert_eq!(
            line.as_deref(),
            Some(
                "firewall: IPv4 nat, IPv6 filter rules were missing after the periodic check; repaired"
            )
        );
        assert!(log.repaired(t, v6, Found::Check).is_none());
        let line = log.repaired(t, v6, Found::Start);
        assert_eq!(
            line.as_deref(),
            Some(
                "firewall: IPv6 filter rules were missing after ndm's rewrites at start; repaired"
            )
        );
        assert!(log.repaired(t, v6, Found::Rewrite).is_none());
        let line = log.repaired(t, v6, Found::Own);
        assert_eq!(
            line.as_deref(),
            Some(
                "firewall: IPv6 filter rules were missing after ndm's rewrite following our change; repaired"
            )
        );
        assert!(log.repaired(t, v6, Found::Own).is_none());
        assert!(!log.failed());
        assert!(!log.recovered());
        assert!(!log.failed() && log.failed());
        assert!(log.recovered());
    }
    use crate::netlink::{Op, RouteEntry, RouteKind, Rule, Special};
    use crate::testing::encoded;
    use std::process::{Child, Command, Stdio};
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[cfg(target_endian = "little")]
    #[test]
    fn rules_and_routes_encode_to_golden_bytes() -> Result<()> {
        let ops = rule_ops(&[], &base_rules(AF_INET));
        // ip rule add pref 5210 fwmark 0x80000/0xff0000 lookup main
        #[rustfmt::skip]
        let golden: &[u8] = &[
            52, 0, 0, 0, 32, 0, 0x05, 0x06, 1, 0, 0, 0, 0, 0, 0, 0,
            2, 0, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0,
            8, 0, 6, 0, 0x5a, 0x14, 0, 0,
            8, 0, 10, 0, 0, 0, 8, 0,
            8, 0, 16, 0, 0, 0, 0xff, 0,
        ];
        assert_eq!(encoded(ops[0], 1), golden);
        // ip -6 rule del pref 5250 fwmark 0x80000/0xff0000 unreachable
        #[rustfmt::skip]
        let golden: &[u8] = &[
            52, 0, 0, 0, 33, 0, 0x05, 0, 1, 0, 0, 0, 0, 0, 0, 0,
            10, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0,
            8, 0, 6, 0, 0x82, 0x14, 0, 0,
            8, 0, 10, 0, 0, 0, 8, 0,
            8, 0, 16, 0, 0, 0, 0xff, 0,
        ];
        assert_eq!(encoded(Op::RuleDel(base_rules(AF_INET6)[2]), 1), golden);
        // ip route replace default dev #7 table 52
        #[rustfmt::skip]
        let golden: &[u8] = &[
            36, 0, 0, 0, 24, 0, 0x05, 0x05, 1, 0, 0, 0, 0, 0, 0, 0,
            2, 0, 0, 0, 52, 3, 253, 1, 0, 0, 0, 0,
            8, 0, 4, 0, 7, 0, 0, 0,
        ];
        let default = replace_table(default_route(AF_INET), 7, TABLE);
        assert_eq!(encoded(default, 1), golden);
        // ip route replace throw 192.168.1.0/24 table 52
        #[rustfmt::skip]
        let golden: &[u8] = &[
            44, 0, 0, 0, 24, 0, 0x05, 0x05, 1, 0, 0, 0, 0, 0, 0, 0,
            2, 24, 0, 0, 52, 3, 0, 9, 0, 0, 0, 0,
            8, 0, 1, 0, 192, 168, 1, 0,
            8, 0, 6, 0, 0, 0, 0, 0,
        ];
        let throw = Op::SpecialAdd(Special {
            prefix: "192.168.1.0/24".parse()?,
            table: TABLE,
            kind: RouteKind::Throw,
        });
        assert_eq!(encoded(throw, 1), golden);
        // ip route del unreachable default table 52 metric 4294967294
        #[rustfmt::skip]
        let golden: &[u8] = &[
            36, 0, 0, 0, 25, 0, 0x05, 0, 1, 0, 0, 0, 0, 0, 0, 0,
            2, 0, 0, 0, 52, 3, 0, 7, 0, 0, 0, 0,
            8, 0, 6, 0, 0xfe, 0xff, 0xff, 0xff,
        ];
        let block = Op::SpecialDelete(Special {
            prefix: default_route(AF_INET),
            table: TABLE,
            kind: RouteKind::Unreachable,
        });
        assert_eq!(encoded(block, 1), golden);
        Ok(())
    }

    #[test]
    fn rule_ops_keep_one_copy() {
        let want = base_rules(AF_INET);
        assert_eq!(rule_ops(&want, &want), []);
        assert_eq!(rule_ops(&[], &want).len(), 4);
        let mut have = want.to_vec();
        have.push(want[3]);
        have.push(Rule {
            pref: PREF_TABLE,
            table: 53,
            ..want[3]
        });
        assert_eq!(
            rule_ops(&have, &want),
            [
                Op::RuleDel(want[3]),
                Op::RuleDel(want[3]),
                Op::RuleAdd(want[3])
            ]
        );
    }

    #[test]
    fn underlay_avoids_our_tunnel() {
        const TUN: u32 = 7;
        const WAN: u32 = 2;
        let route = |table, oif, metric| crate::testing::entry("0.0.0.0/0", table, oif, metric);
        assert_eq!(underlay(&[], &[TUN]), Underlay::Main);
        let isp_on_top = [route(TABLE_MAIN, WAN, 1000), route(TABLE_MAIN, TUN, 9000)];
        assert_eq!(underlay(&isp_on_top, &[TUN]), Underlay::Main);
        // On top, as ndm leaves it: the WAN's table, never the tunnel's own or table 52.
        let ndm = [
            route(TABLE_MAIN, TUN, 9000),
            route(TABLE, TUN, 0),
            route(16393, TUN, 1000),
            route(16386, WAN, 1000),
            route(16390, 3, 1000),
        ];
        assert_eq!(underlay(&ndm, &[TUN]), Underlay::Table(16386));
        let exit = [
            route(TABLE_MAIN, 9, 9000),
            route(16395, 9, 1000),
            route(16386, WAN, 1000),
        ];
        assert_eq!(underlay(&exit, &[TUN, 9]), Underlay::Table(16386));
        assert_eq!(underlay(&exit, &[TUN]), Underlay::Main);
        let plain = [route(TABLE_MAIN, TUN, 50), route(TABLE_MAIN, WAN, 100)];
        assert_eq!(underlay(&plain, &[TUN]), Underlay::Blocked);
        let led = [
            route(TABLE_MAIN, TUN, 0),
            route(16386, TUN, 50),
            route(16386, WAN, 100),
        ];
        assert_eq!(underlay(&led, &[TUN]), Underlay::Blocked);
        let unreachable = RouteEntry {
            rtn: 7,
            ..route(16386, 0, 1000)
        };
        assert_eq!(
            underlay(&[route(TABLE_MAIN, TUN, 0), unreachable], &[TUN]),
            Underlay::Blocked
        );
    }

    #[test]
    fn underlay_rules_keep_connected_routes_first() {
        assert_eq!(underlay_rules(AF_INET, Underlay::Main, false), []);
        let rules = underlay_rules(AF_INET6, Underlay::Table(16386), false);
        assert_eq!(rules[0].pref, PREF_UNDERLAY_LOCAL);
        assert!(rules[0].no_default && rules[0].table == TABLE_MAIN);
        assert_eq!(rules[1].pref, PREF_UNDERLAY);
        assert!(!rules[1].no_default && rules[1].table == 16386);
        assert!(
            rules
                .iter()
                .all(|r| r.family == AF_INET6 && r.pref < PREF_MARK_MAIN)
        );
        let blocked = underlay_rules(AF_INET, Underlay::Blocked, false);
        assert_eq!(blocked[1].action, crate::netlink::RuleAction::Unreachable);
        // A table that loses its default never falls through to main's tunnel route.
        let pinned = underlay_rules(AF_INET, Underlay::Table(16386), false);
        assert_eq!(pinned[2].pref, PREF_UNDERLAY_END);
        assert_eq!(pinned[2].action, crate::netlink::RuleAction::Unreachable);
        assert!(pinned[2].pref < PREF_MARK_MAIN);
        assert_eq!(
            stale_underlay_ops(&pinned, &underlay_rules(AF_INET, Underlay::Main, false)).len(),
            3
        );
        let want = underlay_rules(AF_INET, Underlay::Table(16386), false);
        assert_eq!(
            stale_underlay_ops(&blocked, &want),
            [Op::RuleDel(blocked[1])]
        );
        let foreign = Rule {
            fwmark: 1,
            ..blocked[1]
        };
        assert_eq!(stale_underlay_ops(&[foreign], &[]), []);
        // An admin's rule with our mark and a scope.
        let net = Some(crate::testing::net("192.0.2.0/24"));
        let from = Rule {
            src: net,
            ..blocked[1]
        };
        let to = Rule {
            dst: net,
            ..blocked[1]
        };
        assert_eq!(stale_underlay_ops(&[from, to], &[]), []);
    }

    #[test]
    fn exit_routes_fail_closed() -> Result<()> {
        let default = default_route(AF_INET);
        let lan: IpNet = "192.168.1.0/24".parse()?;
        let old: IpNet = "10.1.0.0/16".parse()?;
        let entry = |prefix, rtn, oif| RouteEntry {
            source: None,
            prefix,
            table: TABLE,
            rtn,
            oif,
            metric: 0,
        };
        let special = |prefix, kind| Special {
            prefix,
            table: TABLE,
            kind,
        };
        let (ops, missing) = exit_route_ops(&[], 7, AF_INET, &[lan]);
        assert_eq!(ops, [Op::SpecialAdd(special(lan, RouteKind::Throw))]);
        assert!(missing);
        let (_, missing) = exit_route_ops(&[entry(default, 1, 8)], 7, AF_INET, &[]);
        assert!(missing);
        let have = [
            entry(default, 1, 7),
            entry(default, 7, 0),
            entry(lan, 9, 0),
            entry(old, 9, 0),
        ];
        let (ops, missing) = exit_route_ops(&have, 7, AF_INET, &[lan]);
        assert!(!missing);
        assert_eq!(ops, [Op::SpecialDelete(special(old, RouteKind::Throw)),]);
        let (ops, _) = exit_route_ops(&have[..1], 7, AF_INET, &[]);
        let block = special(default, RouteKind::Unreachable);
        assert_eq!(ops, [Op::SpecialAdd(block)], "the link may go down");
        Ok(())
    }

    #[test]
    fn accepted_subnets_leave_out_the_tailnet_and_defaults() -> Result<()> {
        let nets =
            |list: &[&str]| -> Result<Vec<IpNet>> { list.iter().map(|n| Ok(n.parse()?)).collect() };
        let routes = nets(&[
            "0.0.0.0/0",
            "::/0",
            "100.64.0.5/32",
            "fd7a:115c:a1e0::5/128",
            "10.5.0.0/25",
            "10.5.0.128/25",
            "100.0.0.0/8",
            "fd00:5::/64",
        ])?;
        assert_eq!(
            accepted_subnets(&routes),
            nets(&["10.5.0.0/24", "100.0.0.0/8", "fd00:5::/64"])?
        );
        Ok(())
    }

    #[test]
    fn forwarding_only_for_needed_families() -> Result<()> {
        let mut options = Options {
            advertise_routes: vec!["192.168.1.0/24".parse()?],
            ..Options::default()
        };
        assert_eq!(options.forwarding(), (true, false));
        options.advertise_routes = vec!["2001:db8::/64".parse()?];
        assert_eq!(options.forwarding(), (false, true));
        options.advertise_routes.clear();
        options.snat_lan = Some(Vec::new());
        assert_eq!(options.forwarding(), (true, true));
        options.lan_ifaces = Some(vec!["br0".to_owned()]);
        assert_eq!(options.forwarding(), (true, false));
        options.lan_ifaces = None;
        options.snat_lan = Some(vec!["192.168.1.0/24".parse()?]);
        assert_eq!(options.forwarding(), (true, false));
        options.snat_lan = None;
        assert_eq!(options.forwarding(), (false, false));
        options.advertise_exit_node = true;
        assert_eq!(options.forwarding(), (true, true));
        Ok(())
    }

    #[test]
    fn external_sysctls_report_misfits_and_ipv4_only_exits() -> std::io::Result<()> {
        let conf = ermine_core::testing::TempDir::new("sysctl")?;
        let put = |path: &str, value: &str| -> std::io::Result<()> {
            let path = conf.join(path);
            std::fs::create_dir_all(path.parent().unwrap_or(&conf))?;
            std::fs::write(path, value)
        };
        put("ipv4/ip_forward", "1")?;
        put("ipv4/conf/all/rp_filter", "0")?;
        put("ipv4/conf/tun0/rp_filter", "2")?;
        put("ipv4/conf/eth0/rp_filter", "1")?;
        put("ipv6/conf/all/forwarding", "0")?;
        let root = conf.to_string_lossy().into_owned();
        let exit = Options {
            advertise_exit_node: true,
            ..Options::default()
        };
        let (misfits, notes) = unfit(&root, &exit, "tun0", false);
        assert_eq!((misfits.len(), notes.len()), (0, 1));
        let (misfits, _) = unfit(&root, &Options::default(), "tun0", true);
        assert_eq!(misfits.len(), 1);
        assert!(misfits[0].contains("eth0"));
        // IPv6 subnet routes need IPv6 forwarding; strict "all" over 0 makes the tunnel strict.
        put("ipv4/conf/all/rp_filter", "1")?;
        put("ipv4/conf/tun0/rp_filter", "0")?;
        let v6 = Options {
            advertise_routes: vec!["fd00:1::/64".parse().map_err(std::io::Error::other)?],
            ..exit
        };
        let (misfits, notes) = unfit(&root, &v6, "tun0", false);
        assert_eq!(misfits.len(), 2, "{misfits:?}");
        assert_eq!(notes.len(), 0);
        put("ipv4/ip_forward", "0")?;
        assert_eq!(unfit(&root, &v6, "tun0", false).0.len(), 3);
        Ok(())
    }

    #[test]
    fn only_managed_hosts_poll_the_tables_fast() {
        assert_eq!(tables_every(), FIREWALL_CHECK);
        crate::testing::manage();
        assert_eq!(tables_every(), TABLES_EVERY);
    }

    #[test]
    fn ipv6_forwarding_keeps_router_advertisements_only_where_they_worked() -> std::io::Result<()> {
        let conf = ermine_core::testing::TempDir::new("accept-ra")?;
        let root = conf.to_string_lossy().into_owned();
        // `default` counts too: later links inherit from it.
        for (before, after) in [("0", "2"), ("1", "1")] {
            for link in ["all", "default", "eth0", "tun0"] {
                std::fs::create_dir_all(conf.join(link))?;
                std::fs::write(conf.join(link).join("forwarding"), before)?;
                std::fs::write(conf.join(link).join("accept_ra"), "1\n")?;
            }
            Sysctls::forward_v6(&root, "tun0")?;
            let read = |path: &str| read_sysctl(&format!("{root}/{path}"));
            assert_eq!(read("eth0/accept_ra").as_deref(), Some(after));
            assert_eq!(read("default/accept_ra").as_deref(), Some(after));
            assert_eq!(read("tun0/accept_ra").as_deref(), Some("1"));
            assert_eq!(read("all/forwarding").as_deref(), Some("1"));
        }
        Ok(())
    }

    #[test]
    fn sysctls_restore_original_values_and_preserve_later_changes() -> Result<()> {
        let dir = ermine_core::testing::TempDir::new("sysctl-file")?;
        let path = dir.join("value");
        let name = path.to_str().ok_or("temporary path")?;
        std::fs::write(&path, "0\n")?;
        let mut saved = Sysctls::default();
        saved.set(name, b'1')?;
        saved.set(name, b'2')?;
        saved.restore();
        assert_eq!(read_sysctl(name).as_deref(), Some("0"));
        saved.set(name, b'1')?;
        std::fs::write(&path, "3\n")?;
        saved.restore();
        assert_eq!(read_sysctl(name).as_deref(), Some("3"));
        Ok(())
    }

    // A test of its own namespace; false inside it.
    fn outside(test: &str, marker: &str) -> Result<bool> {
        if std::env::var_os(marker).is_some() {
            return Ok(false);
        }
        if Command::new("ip").arg("-V").output().is_err() {
            eprintln!("skipping {test}: no ip");
        } else {
            let name = format!("routing::tests::{test}");
            ermine_core::testing::in_user_namespace(&name, marker, "1", test)?;
        }
        Ok(true)
    }

    // A VPN's covering routes, as OpenVPN adds them, beat the WAN's default in main.
    #[test]
    fn a_chosen_underlay_wins_over_a_vpns_covering_routes() -> Result<()> {
        use crate::underlay::{Config, spawn};
        if outside(
            "a_chosen_underlay_wins_over_a_vpns_covering_routes",
            "ERMINE_COVERING_TEST",
        )? {
            return Ok(());
        }
        for line in [
            "link add tun0 type dummy",
            "link add wan0 type dummy",
            "link add vpn0 type dummy",
            "link set tun0 up",
            "link set wan0 up",
            "link set vpn0 up",
            "address add 192.0.2.2/24 dev wan0",
            "address add 2001:db8:1::2/64 dev wan0 nodad",
            "address add 10.8.0.2/24 dev vpn0",
            "address add fd08::2/64 dev vpn0 nodad",
            "route add default via 192.0.2.1 dev wan0",
            "route add default via 2001:db8:1::1 dev wan0",
            "route add 0.0.0.0/1 via 10.8.0.1 dev vpn0",
            "route add 128.0.0.0/1 via 10.8.0.1 dev vpn0",
            "route add ::/3 dev vpn0",
            "route add 2000::/4 dev vpn0",
            "route add 3000::/4 dev vpn0",
            "route add fc00::/7 dev vpn0",
        ] {
            ip(line)?;
        }
        let (_keep, cancel) = firewall::cancel_pair()?;
        let mut routing = Routing::new(
            netlink::ifindex("tun0")?,
            vec![AF_INET, AF_INET6],
            false,
            false,
        );
        let marked = |to| sh("ip", &["route", "get", to, "mark", "0x80000"]);
        routing.reconcile(&cancel)?;
        assert!(!ip("-4 rule")?.contains("5200:"));
        for config in [
            Config {
                interfaces: vec!["wan0".into()],
                ..Config::default()
            },
            Config {
                exclude: vec!["vpn0".into()],
                ..Config::default()
            },
        ] {
            let _guard = spawn(config)?;
            routing.reconcile(&cancel)?;
            for to in ["8.8.8.8", "192.168.9.9", "2606:4700::1", "3fff::1"] {
                let route = marked(to)?;
                assert!(route.contains("dev wan0"), "{route}");
            }
            for to in ["10.8.0.9", "fd08::9"] {
                assert!(marked(to)?.contains("dev vpn0"));
            }
            assert!(ip("route get 8.8.8.8")?.contains("dev vpn0"));
            let before = (ip("-4 rule")?, ip("-6 rule")?);
            for rules in [&before.0, &before.1] {
                assert_eq!(rules.matches("suppress_prefixlength 7").count(), 1);
            }
            let monitor = netlink::monitor()?;
            routing.reconcile(&cancel)?;
            let (mut buf, mut seen) = (vec![0; 16 * 1024], netlink::LinkSet::new());
            let news = netlink::drain_news(&monitor, |_| true, &mut buf, &mut seen);
            assert_eq!(news, (false, false), "a settled pass changed something");
        }
        // The WAN's IPv4 next hop is an IPv6 address.
        let _guard = spawn(Config {
            interfaces: vec!["wan0".into()],
            ..Config::default()
        })?;
        if ip("-4 route replace default via inet6 fe80::1 dev wan0").is_ok() {
            routing.reconcile(&cancel)?;
            let copied = ip("route show table 5280")?;
            assert!(copied.contains("via inet6 fe80::1 dev wan0"), "{copied}");
        }
        netlink::apply(&routing.teardown_ops(), &cancel, NETLINK_TIMEOUT)?;
        assert!(!ip("-4 rule")?.contains("fwmark") && !ip("-6 rule")?.contains("fwmark"));
        Ok(())
    }

    #[test]
    fn a_changed_sysctl_is_seen_without_a_network_change() -> Result<()> {
        const FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
        const FORWARD_V6: &str = "/proc/sys/net/ipv6/conf/all/forwarding";
        if outside(
            "a_changed_sysctl_is_seen_without_a_network_change",
            "ERMINE_SYSCTL_TEST",
        )? {
            return Ok(());
        }
        let soon =
            |done: &dyn Fn() -> bool| ermine_core::testing::within(Duration::from_secs(20), done);
        if std::fs::write(FORWARD, "0").is_err() {
            eprintln!("skipping: /proc/sys is read-only");
            return Ok(());
        }
        let v6 = std::path::Path::new(FORWARD_V6).exists();
        // Past the passes that the start causes.
        let settle = || std::thread::sleep(Duration::from_millis(400));
        ip("link add tun0 type veth peer name tun1")?;
        let mut options = Options {
            advertise_exit_node: true,
            ..Options::default()
        };

        // Our own writes cause one more pass, which writes nothing and causes none.
        let (all, others) = (netlink::routing_monitor()?, netlink::monitor()?);
        let (mut buf, mut seen) = (vec![0; 16 * 1024], netlink::LinkSet::new());
        let mut news = |m: &netlink::Monitor| netlink::drain_news(m, |_| true, &mut buf, &mut seen);
        news(&all);
        news(&others);
        let mut sysctls = Sysctls::default();
        assert!(sysctls.apply(&options, "tun0", true));
        assert_eq!(news(&all), (true, false));
        assert!(sysctls.apply(&options, "tun0", true));
        assert_eq!(news(&all), (false, false));
        for path in [FORWARD, "/proc/sys/net/ipv4/conf/tun0/rp_filter"] {
            std::fs::write(path, "0")?;
            assert_eq!(news(&all), (true, false), "{path}");
        }
        assert_eq!(news(&others), (false, false));

        ip("link set tun0 up")?;
        let guard = super::spawn(options.clone(), "tun0".into(), 41641)?;
        let on = |path| read_sysctl(path).as_deref() == Some("1");
        assert!(soon(&|| on(FORWARD) && (!v6 || on(FORWARD_V6))));
        settle();
        for path in [Some(FORWARD), v6.then_some(FORWARD_V6)]
            .into_iter()
            .flatten()
        {
            std::fs::write(path, "0")?;
            assert!(soon(&|| on(path)), "{path} stayed off");
        }
        drop(guard);

        options.sysctls_external = true;
        std::fs::write(FORWARD, "0")?;
        let guard = super::spawn(options, "tun0".into(), 41641)?;
        assert!(soon(&sysctls_unfit));
        settle();
        std::fs::write(FORWARD, "1")?;
        assert!(soon(&|| !sysctls_unfit()), "the warning stayed");
        assert!(on(FORWARD));
        drop(guard);
        Ok(())
    }

    #[test]
    fn an_exit_that_keeps_answering_starts_no_pass() -> Result<()> {
        if outside(
            "an_exit_that_keeps_answering_starts_no_pass",
            "ERMINE_PATH_EXPIRY_TEST",
        )? {
            return Ok(());
        }
        ip("link add tun0 type dummy")?;
        // No link-local address: its events would cause passes.
        ip("link set tun0 addrgenmode none up")?;
        ip("addr add 192.0.2.2/24 dev tun0")?;
        // Each pass offers the sources it finds.
        let forget = || super::remote::offer(ermine_core::source::Table::default());
        let passed = || super::remote::offered() != Some(ermine_core::source::Table::default());
        let key = ermine_crypto::keys::NodePublicKey::random();
        let answered = |ago| {
            let at = Instant::now().checked_sub(Duration::from_secs(ago));
            let at = at.ok_or("clock")?;
            note_exit_path(key, vec![("192.0.2.1".parse()?, at)]);
            Result::Ok(())
        };
        forget();
        answered(117)?;
        let _guard = super::spawn(Options::default(), "tun0".into(), 41641)?;
        let soon = Duration::from_secs(30);
        assert!(ermine_core::testing::within(soon, passed));
        // Past the passes that the start causes, then past the first expiry.
        std::thread::sleep(Duration::from_secs(1));
        answered(114)?;
        forget();
        std::thread::sleep(Duration::from_millis(2500));
        assert!(!passed(), "a pass although the exit answered");
        assert!(ermine_core::testing::within(soon, passed), "never expired");
        Ok(())
    }

    #[test]
    fn a_wan_without_its_default_gives_the_exit_no_neighbours() -> Result<()> {
        if outside(
            "a_wan_without_its_default_gives_the_exit_no_neighbours",
            "ERMINE_LOST_WAN_TEST",
        )? {
            return Ok(());
        }
        ip("link add tun0 type veth peer name wan0")?;
        ip("addr add 203.0.113.5/24 dev wan0")?;
        ip("link set wan0 up")?;
        ip("link set tun0 up")?;
        ip("route add default via 203.0.113.1")?;
        let (_keep, cancel) = firewall::cancel_pair()?;
        let tun = netlink::ifindex("tun0")?;
        let wan = netlink::ifindex("wan0")?;
        let neighbour = "203.0.113.77".parse()?;
        let mut routing = Routing::new(tun, vec![AF_INET], false, false);
        for lose in [false, true] {
            if lose {
                ip("route del default")?;
            }
            routing.reconcile(&cancel)?;
            let sources = exit_sources(tun, &routing.wans)?;
            assert_eq!(sources, ["203.0.113.5/32".parse::<IpNet>()?]);
            let table = super::remote::offered().ok_or("no source table")?;
            assert!(!table.admit(neighbour, Some(wan)), "lost: {lose}");
        }
        Ok(())
    }

    const ROLE: &str = "ERMINE_EXIT_TEST_ROLE";
    // Either test plays every role.
    const TEST: &str = "routing::tests::exit_node_e2e_nft";

    struct Netns(Child);
    impl Drop for Netns {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    impl Netns {
        fn new() -> Result<Self> {
            let child = Self(
                Command::new("unshare")
                    .args(["-n", "sleep", "120"])
                    .spawn()?,
            );
            let ours = std::fs::read_link("/proc/self/ns/net")?;
            let path = format!("/proc/{}/ns/net", child.0.id());
            for _ in 0..200 {
                if std::fs::read_link(&path).is_ok_and(|ns| ns != ours) {
                    return Ok(child);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err("child namespace did not appear".into())
        }
        fn pid(&self) -> String {
            self.0.id().to_string()
        }
        fn command(&self, program: &str) -> Command {
            let mut command = Command::new("nsenter");
            command.args(["-t", &self.pid(), "-n", program]);
            command
        }
        fn run(&self, program: &str, args: &[&str]) -> Result<String> {
            sh(
                "nsenter",
                &[&["-t", &self.pid(), "-n", program][..], args].concat(),
            )
        }
        fn ip(&self, script: &str) -> Result<String> {
            self.run("ip", &script.split_whitespace().collect::<Vec<_>>())
        }
        fn role(&self, role: &str, backend: &str) -> Result<()> {
            let status = Command::new("nsenter")
                .args(["-t", &self.pid(), "-n"])
                .arg(std::env::current_exe()?)
                .args(["--exact", TEST, "--test-threads=1", "--quiet"])
                .env(ROLE, role)
                .env("ERMINE_FIREWALL", backend)
                .output()?;
            if status.status.success() {
                Ok(())
            } else {
                let text = String::from_utf8_lossy(&status.stdout);
                Err(format!("role {role} failed: {text}").into())
            }
        }
    }

    fn sh(program: &str, args: &[&str]) -> Result<String> {
        let out = Command::new(program).args(args).output()?;
        if !out.status.success() {
            return Err(format!(
                "{program} {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(String::from_utf8(out.stdout)?)
    }

    fn ip(script: &str) -> Result<String> {
        sh("ip", &script.split_whitespace().collect::<Vec<_>>())
    }

    fn ping(ns: Option<&Netns>, wait: &str, target: &str) -> Command {
        let mut command = match ns {
            Some(ns) => ns.command("ping"),
            None => Command::new("ping"),
        };
        command.args(["-c1", "-W", wait, target]);
        command
    }

    fn reach(ns: Option<&Netns>, target: &str) -> Result<bool> {
        Ok(ping(ns, "10", target).output()?.status.success())
    }

    // All at once and for a short time: the wait always runs out.
    fn kept_from(ns: Option<&Netns>, targets: &[&str]) -> Result<bool> {
        let pings = targets
            .iter()
            .map(|to| ping(ns, "0.3", to).stdout(Stdio::null()).spawn())
            .collect::<io::Result<Vec<_>>>()?;
        let mut kept = true;
        for (to, mut ping) in targets.iter().zip(pings) {
            // 1 is no reply, 2 a ping that could not run.
            if ping.wait()?.code() != Some(1) {
                eprintln!("{to} was not kept away");
                kept = false;
            }
        }
        Ok(kept)
    }

    fn exit_desired() -> Desired {
        let options = Options {
            advertise_exit_node: true,
            firewall: true,
            ..Options::default()
        };
        Desired::new("xt0", 41641, &options)
    }

    const OWNED: [&str; 4] = ["-m", "mark", "--mark", "0x0/0x0"];

    fn repair_only_named(
        backend: &mut Box<dyn Backend + Send>,
        zone: &Desired,
        cancel: &OwnedFd,
    ) -> Result<()> {
        let deleted = Command::new("ip6tables")
            .args(["-w", "-D", "FORWARD", "-i", "xt0", "-m", "mark"])
            .args(["--mark", "0x40000/0xff0000"])
            .args(OWNED)
            .args(["-j", "ACCEPT"])
            .status()
            .is_ok_and(|s| s.success());
        assert!(deleted);
        let v4_filter = firewall::Dirty::table(firewall::Family::V4, "filter");
        assert_eq!(
            backend.repair(zone, v4_filter, cancel)?,
            Some(Dirty::default())
        );
        assert!(!backend.present(zone)?);
        let v6_filter = firewall::Dirty::table(firewall::Family::V6, "filter");
        assert_eq!(backend.repair(zone, v6_filter, cancel)?, Some(v6_filter));
        assert!(backend.present(zone)?);
        Ok(())
    }

    fn without_save(
        zone: &Desired,
        cancel: &OwnedFd,
        tool: &dyn Fn(&str, &[&str]) -> bool,
    ) -> Result<()> {
        let mut listed = firewall::iptables_without_save()?;
        assert!(listed.present(zone)?);
        let stale = ["-I", "ERMINE-FORWARD", "1", "-i", "xt0", "-j", "ACCEPT"];
        assert!(tool("iptables", &stale));
        assert!(!listed.present(zone)?, "a stale rule went unseen");
        assert!(tool("iptables", &["-D", "ERMINE-FORWARD", "1"]));
        assert!(listed.present(zone)?);
        let rules = sh("ip6tables", &["-w", "-S", "ERMINE-INPUT"])?;
        assert!(tool("ip6tables", &["-D", "ERMINE-INPUT", "1"]));
        assert!(!listed.present(zone)?, "a lost rule went unseen");
        listed.apply(zone, cancel)?;
        assert_eq!(sh("ip6tables", &["-w", "-S", "ERMINE-INPUT"])?, rules);
        assert!(listed.present(zone)?);
        Ok(())
    }

    fn repair_role(backend: &mut Box<dyn Backend + Send>, cancel: &OwnedFd) -> Result<()> {
        if backend.name() != "iptables" {
            return Ok(());
        }
        let mut zone = exit_desired();
        zone.managed = true;
        zone.advertised = vec!["192.0.2.0/24".parse()?];
        let tool = |program: &str, args: &[&str]| {
            Command::new(program)
                .arg("-w")
                .args(args)
                .status()
                .is_ok_and(|s| s.success())
        };
        let jumps = |program: &str, chain: &str| -> Result<usize> {
            let out = sh(program, &["-w", "-S", chain])?;
            Ok(out.matches("-j ERMINE-").count())
        };
        let tail = ["-i", "xt0", "-m", "mark", "--mark", "0x40000/0xff0000"];
        let tail4 = [
            "-i",
            "xt0",
            "-d",
            "192.0.2.0/24",
            "-m",
            "mark",
            "--mark",
            "0x40000/0xff0000",
        ];
        firewall::apply(backend, &zone, cancel)?;
        for program in ["iptables", "ip6tables"] {
            assert!(tool(program, &["-D", "INPUT", "-j", "ERMINE-INPUT"]));
            assert!(tool(program, &["-D", "FORWARD", "-j", "ERMINE-FORWARD"]));
            let nat = ["-t", "nat", "-D", "POSTROUTING", "-j", "ERMINE-POSTROUTING"];
            assert!(tool(program, &nat));
        }
        for (program, args) in [("iptables", &tail4[..]), ("ip6tables", &tail[..])] {
            let mut delete = vec!["-D", "FORWARD"];
            delete.extend(args);
            delete.extend(OWNED);
            delete.extend(["-j", "ACCEPT"]);
            assert!(tool(program, &delete), "{program}");
        }
        let mut stale = vec!["-A", "FORWARD", "-o", "xt0", "-s", "198.51.100.0/24"];
        stale.extend(OWNED);
        stale.extend(["-j", "ACCEPT"]);
        assert!(tool("iptables", &stale));
        let mut twice = vec!["-A", "FORWARD"];
        twice.extend(tail);
        twice.extend(OWNED);
        twice.extend(["-j", "ACCEPT"]);
        assert!(tool("ip6tables", &twice) && tool("ip6tables", &twice));
        assert!(!backend.present(&zone)?);
        assert!(
            backend
                .repair(&zone, Dirty::ALL, cancel)?
                .is_some_and(|d| !d.is_empty())
        );
        assert!(backend.present(&zone)?);
        without_save(&zone, cancel, &tool)?;
        assert_eq!(
            backend.repair(&zone, Dirty::ALL, cancel)?,
            Some(Dirty::default())
        );
        for program in ["iptables", "ip6tables"] {
            assert_eq!(jumps(program, "INPUT")?, 1, "{program}");
            assert_eq!(jumps(program, "FORWARD")?, 1, "{program}");
            let forward = sh(program, &["-w", "-S", "FORWARD"])?;
            assert_eq!(forward.matches("-i xt0 -m mark").count(), 1, "{program}");
            assert!(!forward.contains("198.51.100.0/24"), "{program}: {forward}");
            assert!(
                forward.lines().last().is_some_and(|l| l.contains("-i xt0")),
                "{program}: {forward}"
            );
        }
        repair_only_named(backend, &zone, cancel)?;
        // ndm's IPv4 filter rewrite takes our chains as well.
        for builtin in ["INPUT", "FORWARD", "OUTPUT"] {
            let chain = format!("ERMINE-{builtin}");
            tool("iptables", &["-D", builtin, "-j", &chain]);
            tool("iptables", &["-F", &chain]);
            tool("iptables", &["-X", &chain]);
        }
        assert!(!backend.present(&zone)?);
        let v4_filter = firewall::Dirty::table(firewall::Family::V4, "filter");
        assert_eq!(backend.repair(&zone, Dirty::ALL, cancel)?, Some(v4_filter));
        assert!(backend.present(&zone)?);
        assert!(tool("iptables", &["-F", "ERMINE-FORWARD"]));
        assert!(backend.repair(&zone, Dirty::ALL, cancel)?.is_none());
        backend.remove(&zone)?;
        Ok(())
    }

    fn managed_forward(backend: &mut Box<dyn Backend + Send>, cancel: &OwnedFd) -> Result<()> {
        let mut zone = exit_desired();
        zone.managed = true;
        zone.advertised = vec!["192.0.2.0/24".parse()?];
        let tail = |program: &str, op: &str| {
            let route: &[&str] = match program {
                "iptables" => &["-d", "192.0.2.0/24"],
                _ => &[],
            };
            Command::new(program)
                .args(["-w", "-t", "filter", op, "FORWARD", "-i", "xt0"])
                .args(route)
                .args(["-m", "mark", "--mark", "0x40000/0xff0000"])
                .args(OWNED)
                .args(["-j", "ACCEPT"])
                .status()
                .is_ok_and(|s| s.success())
        };
        for program in ["iptables", "ip6tables"] {
            sh(program, &["-w", "-N", "_NDM_SL_FORWARD"])?;
            sh(program, &["-w", "-A", "FORWARD", "-j", "_NDM_SL_FORWARD"])?;
        }
        firewall::apply(backend, &zone, cancel)?;
        assert!(backend.present(&zone)?);
        for program in ["iptables", "ip6tables"] {
            let last = sh(program, &["-w", "-S", "FORWARD"])?;
            assert!(
                last.lines()
                    .last()
                    .is_some_and(|l| l.ends_with("-j ACCEPT") && l.contains("-i xt0")),
                "{program}: {last}"
            );
            assert!(tail(program, "-D"), "{program}");
            assert!(!backend.present(&zone)?, "{program}");
            firewall::apply(backend, &zone, cancel)?;
            assert!(tail(program, "-C"), "{program}");
            firewall::apply(backend, &zone, cancel)?;
            let forward = sh(program, &["-w", "-S", "FORWARD"])?;
            assert_eq!(
                forward.matches("0x0/0x0").count(),
                1,
                "{program}: {forward}"
            );
        }
        lan_forward(backend, &mut zone, cancel)?;
        let mut ledger = exit_desired();
        ledger.advertised.clone_from(&zone.advertised);
        backend.remove(&ledger)?;
        for program in ["iptables", "ip6tables"] {
            let forward = sh(program, &["-w", "-S", "FORWARD"])?;
            assert!(!forward.contains("0x0/0x0"), "{program}: {forward}");
        }
        assert!(into_tunnel(&[], false, "-D"));
        assert!(into_tunnel(&["-s", "198.51.100.0/24"], false, "-D"));
        Ok(())
    }

    fn into_tunnel(source: &[&str], tagged: bool, op: &str) -> bool {
        Command::new("iptables")
            .args(["-w", "-t", "filter", op, "FORWARD", "-o", "xt0"])
            .args(source)
            .args(if tagged { &OWNED[..] } else { &[] })
            .args(["-j", "ACCEPT"])
            .status()
            .is_ok_and(|s| s.success())
    }

    // Under isolate-private the LAN's segments need an accept into the tunnel: an old accept by
    // source goes, a segment that goes takes its accept, and the user's own accepts stay.
    fn lan_forward(
        backend: &mut Box<dyn Backend + Send>,
        zone: &mut Desired,
        cancel: &OwnedFd,
    ) -> Result<()> {
        let user = ["-s", "198.51.100.0/24"];
        assert!(into_tunnel(&[], false, "-A"));
        assert!(into_tunnel(&user, false, "-A"));
        assert!(into_tunnel(&user, true, "-A"));
        zone.masquerade_v4 = true;
        zone.exit_client = true;
        zone.lan_ifaces = Some(vec!["lan1".to_owned(), "lan2".to_owned()]);
        firewall::apply(backend, zone, cancel)?;
        assert!(backend.present(zone)?);
        assert!(!into_tunnel(&user, true, "-C"), "the wide accept stayed");
        assert!(into_tunnel(&["-i", "lan1"], true, "-C"));
        assert!(into_tunnel(&["-i", "lan2"], true, "-C"));
        zone.lan_ifaces = Some(vec!["lan2".to_owned()]);
        firewall::apply(backend, zone, cancel)?;
        assert!(backend.present(zone)?);
        assert!(!into_tunnel(&["-i", "lan1"], true, "-C"));
        assert!(into_tunnel(&["-i", "lan2"], true, "-C"));
        assert!(into_tunnel(&user, false, "-C"));
        Ok(())
    }

    fn exit_role(role: &str) -> Result<()> {
        let d = exit_desired();
        let mut backend = firewall::backend(&d)?;
        let (_keep, cancel) = firewall::cancel_pair()?;
        match role {
            "forward" => {
                let options = Options {
                    advertise_exit_node: true,
                    ..Options::default()
                };
                let mut sysctls = Sysctls::default();
                sysctls.apply(&options, "xt0", false);
                sysctls.restore();
                for path in ["ipv4/ip_forward", "ipv6/conf/all/forwarding"] {
                    let live = read_sysctl(&format!("/proc/sys/net/{path}"));
                    assert!(live.is_none_or(|v| v == "1"), "{path} went back");
                }
            }
            "firewall" => {
                firewall::apply(&mut backend, &d, &cancel)?;
                assert!(backend.present(&d)?);
                firewall::apply(&mut backend, &d, &cancel)?; // idempotent
                assert!(backend.present(&d)?);
                let mut other = exit_desired();
                other.listen_port += 1;
                assert!(!backend.present(&other)?);
            }
            "reapply" => {
                assert!(!backend.present(&d)?);
                let log = &mut FirewallLog::default();
                let pass = ensure_firewall(&mut backend, &d, &cancel, (false, false), None, log);
                assert_eq!(pass, Pass::Wrote(Dirty::ALL));
                assert!(backend.present(&d)?);
                let pass = ensure_firewall(&mut backend, &d, &cancel, (false, false), None, log);
                assert_eq!(pass, Pass::Intact);
                assert_eq!(firewall_reapplied(), 1);
            }
            "remove" => {
                backend.remove(&d)?;
                assert!(!backend.present(&d)?);
            }
            // An ndm zone's forward accepts: installed last, checked, put back, removed.
            "managed_forward" if backend.name() == "iptables" => {
                managed_forward(&mut backend, &cancel)?;
            }
            "managed_forward" => (),
            "repair" => repair_role(&mut backend, &cancel)?,
            "snat_leak" => snat_leak(&mut backend, &cancel)?,
            "lan_nat" | "lan_nat_closed" | "lan_nat_snat" | "lan_nat_off"
                if backend.name() != "iptables" => {}
            "lan_nat" => lan_nat_role(&mut backend, &cancel, false, false)?,
            "lan_nat_closed" => lan_nat_role(&mut backend, &cancel, true, false)?,
            "lan_nat_snat" => lan_nat_role(&mut backend, &cancel, true, true)?,
            "lan_exit" => lan_exit_role()?,
            "lan_nat_off" => {
                backend.remove(&exit_desired())?;
                for program in ["iptables", "ip6tables"] {
                    let forward = sh(program, &["-w", "-S", "FORWARD"])?;
                    assert!(!forward.contains("0x0/0x0"), "{program}: {forward}");
                    assert!(forward.contains("-A FORWARD -i lanp -o xt0 -j ACCEPT"));
                    sh(
                        program,
                        &[
                            "-w", "-D", "FORWARD", "-i", "lanp", "-o", "xt0", "-j", "ACCEPT",
                        ],
                    )?;
                }
            }
            "source_guard" => source_guard(&cancel)?,
            // A crash moved this run to another slot: the chains are still the old slot's.
            "moved_slot" => {
                let dir = ermine_core::testing::TempDir::new("slot")?;
                crate::cleanup::open(&dir.join("xt0.ledger"), "xt0")?;
                firewall::apply(&mut backend, &d, &cancel)?;
                assert!(backend.present(&d)?);
                // Another instance holds the old slot now: its chains stay.
                let place = ermine_core::instance::place(&dir, "ns");
                ermine_core::instance::set_runtime(&place);
                let other = ermine_core::instance::acquire(&place, None, Some(0), 0)?;
                other.publish("xt0")?;
                ermine_core::instance::set(1);
                crate::cleanup::recover(false)?;
                ermine_core::instance::set(0);
                assert!(backend.present(&d)?, "a running instance lost its chains");
                drop(other);
                // The first recovery retired the intent.
                crate::cleanup::firewall(backend.name(), &d)?;
                ermine_core::instance::set(1);
                crate::cleanup::recover(false)?;
                ermine_core::instance::set(0);
                assert!(!backend.present(&d)?, "the old slot's chains stayed");
            }
            _ => return Err("unknown role".into()),
        }
        Ok(())
    }

    // ndm's zone with a LAN segment, `lanp`, and a guest one, `gstp`: what the LAN forwards into
    // the tunnel is accepted and masqueraded in both families, an old accept by source goes.
    fn lan_nat_role(
        backend: &mut Box<dyn Backend + Send>,
        cancel: &OwnedFd,
        closed: bool,
        snat_lan: bool,
    ) -> Result<()> {
        let options = Options {
            exit_node: (!snat_lan).then(|| "exit".to_owned()),
            snat_lan: snat_lan.then(Vec::new),
            lan_ifaces: Some(vec!["lanp".to_owned()]),
            managed: true,
            firewall: true,
            ..Options::default()
        };
        let mut zone = Desired::new("xt0", 41641, &options);
        if closed {
            zone.accepted = vec!["203.0.113.0/24".parse()?, "2001:db8:99::/64".parse()?];
            firewall::apply(backend, &zone, cancel)?;
            assert!(backend.present(&zone)?);
            return Ok(());
        }
        let old = ["-s", "10.77.0.0/24", "-o", "xt0"];
        sh(
            "iptables",
            &[
                &["-w", "-A", "FORWARD"],
                &old[..],
                &OWNED,
                &["-j", "ACCEPT"],
            ]
            .concat(),
        )?;
        firewall::apply(backend, &zone, cancel)?;
        assert!(backend.present(&zone)?);
        for program in ["iptables", "ip6tables"] {
            let forward = sh(program, &["-w", "-S", "FORWARD"])?;
            let tails: Vec<&str> = forward.lines().filter(|l| l.contains("0x0/0x0")).collect();
            assert_eq!(
                tails,
                ["-A FORWARD -i lanp -o xt0 -m mark --mark 0x0/0x0 -j ACCEPT"],
                "{program}"
            );
        }
        Ok(())
    }

    // X as an exit client without --exit-node-allow-lan: ndm's segments are thrown out of
    // table 52, so replies to what they forward come back; the uplink stays behind the exit.
    fn lan_exit_role() -> Result<()> {
        note_exit_ready(true);
        let (_keep, cancel) = firewall::cancel_pair()?;
        let mut routing = Routing::new(
            netlink::ifindex("xt0")?,
            vec![AF_INET, AF_INET6],
            true,
            false,
        );
        for script in [
            "route add 10.77.9.0/24 via 10.77.0.2 dev lanp",
            "link add seg0 type dummy",
            "addr add 10.79.0.1/24 dev seg0",
            "link set seg0 up",
        ] {
            ip(script)?;
        }
        routing.segments = ["lanp", "gstp", "seg0"].map(str::to_owned).to_vec();
        routing.reconcile(&cancel)?;
        assert!(ip("route show table 52")?.contains("throw 10.79.0.0/24"));
        ip("link set seg0 down")?;
        routing.reconcile(&cancel)?;
        let v4 = ip("route show table 52")?;
        assert!(
            !v4.contains("10.79.0.0/24"),
            "a down segment stayed thrown\n{v4}"
        );
        ip("link del seg0")?;
        routing.reconcile(&cancel)?;
        let v4 = ip("route show table 52")?;
        let v6 = ip("-6 route show table 52")?;
        for (table, want) in [
            (&v4, "default dev xt0"),
            (&v4, "throw 10.77.0.0/24"),
            (&v4, "throw 10.78.0.0/24"),
            (&v4, "throw 10.77.9.0/24"),
            (&v6, "default dev xt0"),
            (&v6, "throw fd00:77::/64"),
            (&v6, "throw fd00:78::/64"),
        ] {
            assert!(table.contains(want), "{want}\n{table}");
        }
        assert!(
            !v4.contains("10.9.0.0/24"),
            "the uplink's prefix was thrown\n{v4}"
        );
        Ok(())
    }

    fn left_into_tunnel(x: &Netns, program: &str, source: &str) -> Result<u64> {
        let text = x.run(
            program,
            &["-w", "-t", "mangle", "-L", "POSTROUTING", "-v", "-x", "-n"],
        )?;
        let line = text
            .lines()
            .find(|l| l.contains(source))
            .ok_or("no counter")?;
        Ok(line
            .split_whitespace()
            .next()
            .ok_or("no packets")?
            .parse()?)
    }

    // An ndm router X: its tunnel xt0, a LAN and a guest segment behind its FORWARD policy drop.
    // The far end, this namespace, answers only the tunnel's own addresses.
    #[allow(clippy::too_many_lines)] // Three namespaces and both families.
    fn lan_nat(x: &Netns) -> Result<()> {
        let (lan, guest) = (Netns::new()?, Netns::new()?);
        for (ns, dev, net) in [(&lan, "lanp", "77"), (&guest, "gstp", "78")] {
            x.ip(&format!(
                "link add {dev} type veth peer name l0 netns {}",
                ns.pid()
            ))?;
            for script in [
                format!("addr add 10.{net}.0.1/24 dev {dev}"),
                format!("addr add fd00:{net}::1/64 dev {dev} nodad"),
                format!("link set {dev} up"),
            ] {
                x.ip(&script)?;
            }
            for script in [
                format!("addr add 10.{net}.0.2/24 dev l0"),
                format!("addr add fd00:{net}::2/64 dev l0 nodad"),
                "link set l0 up".to_owned(),
                format!("route add default via 10.{net}.0.1"),
                format!("route add default via fd00:{net}::1"),
            ] {
                ns.ip(&script)?;
            }
        }
        for script in [
            "addr add 203.0.113.1/32 dev tun0",
            "addr add 2001:db8:99::1/128 dev tun0 nodad",
            "route add fd7a:115c:a1e0::1/128 dev tun0",
        ] {
            ip(script)?;
        }
        x.ip("addr add fd7a:115c:a1e0::1/128 dev xt0 nodad")?;
        x.role("lan_exit", "iptables")?;
        x.run(
            "sh",
            &["-c", "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding"],
        )?;
        for (program, lan_net, guest_net) in [
            ("iptables", "10.77.0.0/24", "10.78.0.0/24"),
            ("ip6tables", "fd00:77::/64", "fd00:78::/64"),
        ] {
            x.run(program, &["-w", "-F", "FORWARD"])?;
            x.run(program, &["-w", "-P", "FORWARD", "DROP"])?;
            let established = [
                "-m",
                "conntrack",
                "--ctstate",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ];
            for chain in ["FORWARD", "INPUT"] {
                x.run(program, &[&["-w", "-A", chain], &established[..]].concat())?;
            }
            for net in [lan_net, guest_net] {
                x.run(
                    program,
                    &[
                        "-w",
                        "-t",
                        "mangle",
                        "-A",
                        "POSTROUTING",
                        "-o",
                        "xt0",
                        "-s",
                        net,
                    ],
                )?;
            }
        }
        let far = ["203.0.113.1", "2001:db8:99::1"];
        assert!(kept_from(Some(&lan), &far)?, "reached before the rules");
        x.role("lan_nat", "iptables")?;
        for target in ["10.77.0.2", "fd00:77::2", "10.78.0.2"] {
            assert!(reach(Some(x), target)?, "X did not reach {target}");
        }
        for target in far {
            assert!(reach(Some(&lan), target)?, "the LAN did not reach {target}");
        }
        assert!(kept_from(Some(&guest), &far)?, "the guest left");
        for (program, lan_net, guest_net) in [
            ("iptables", "10.77.0.0/24", "10.78.0.0/24"),
            ("ip6tables", "fd00:77::/64", "fd00:78::/64"),
        ] {
            assert!(left_into_tunnel(x, program, lan_net)? > 0, "{program}");
            assert_eq!(
                left_into_tunnel(x, program, guest_net)?,
                0,
                "{program}: the guest left"
            );
            x.run(
                program,
                &[
                    "-w",
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-s",
                    lan_net,
                    "!",
                    "-o",
                    "lanp",
                    "-j",
                    "MASQUERADE",
                ],
            )?;
            x.run(program, &["-w", "-t", "mangle", "-F", "POSTROUTING"])?;
            x.run(
                program,
                &[
                    "-w", "-A", "FORWARD", "-i", "lanp", "-o", "xt0", "-j", "ACCEPT",
                ],
            )?;
        }
        // What peers offer, or the tailnet, is not the exit's internet: ndm's NAT or not.
        let all = [far[0], far[1], "100.64.0.9", "fd7a:115c:a1e0::9"];
        ip("addr add 100.64.0.9/32 dev tun0")?;
        ip("addr add fd7a:115c:a1e0::9/128 dev tun0 nodad")?;
        x.ip("route replace 100.64.0.9/32 dev xt0")?;
        x.ip("route replace fd7a:115c:a1e0::9/128 dev xt0")?;
        x.role("lan_nat_closed", "iptables")?;
        assert!(kept_from(Some(&lan), &all)?, "the LAN left");
        x.role("lan_nat_snat", "iptables")?;
        for target in all {
            assert!(
                reach(Some(&lan), target)?,
                "--snat-lan did not reach {target}"
            );
        }
        assert!(kept_from(Some(&guest), &all)?, "the guest left");
        x.role("lan_nat_off", "iptables")?;
        assert!(kept_from(Some(&lan), &far)?, "reached after removal");
        for script in [
            "addr del 203.0.113.1/32 dev tun0",
            "addr del 2001:db8:99::1/128 dev tun0",
        ] {
            ip(script)?;
        }
        Ok(())
    }

    fn tx_packets(dev: &str) -> Result<u64> {
        let text = ip(&format!("-s link show {dev}"))?;
        let mut lines = text.lines().skip_while(|l| !l.contains("TX:"));
        let line = lines.nth(1).ok_or("no TX counters")?;
        Ok(line
            .split_whitespace()
            .nth(1)
            .ok_or("no packets")?
            .parse()?)
    }

    // Sends one SYN from the exit's local address. The caller counts a blocked send.
    fn syn(port: u16, mark: u32) -> Result<()> {
        use rustix::net::{self, AddressFamily, SocketFlags, SocketType};
        let socket = net::socket_with(
            AddressFamily::INET,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        ermine_core::underlay::set_int(
            std::os::fd::AsFd::as_fd(&socket),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            i32::from_ne_bytes(mark.to_ne_bytes()),
        )?;
        let from: std::net::SocketAddr = format!("192.0.2.9:{port}").parse()?;
        let to: std::net::SocketAddr = "198.51.100.1:443".parse()?;
        net::bind(&socket, &from)?;
        let _ = net::connect(&socket, &to);
        Ok(())
    }

    // A packet of a flow NATed into a tunnel that routes to the WAN instead: what the RST of
    // a closed exit socket does. The WAN device is the capture point.
    fn plain_syn(from: &str, to: &str) -> Result<bool> {
        let (from, to): (std::net::SocketAddr, std::net::SocketAddr) = (from.parse()?, to.parse()?);
        let socket = stream_for(&from)?;
        rustix::net::bind(&socket, &from)?;
        match rustix::net::connect(&socket, &to) {
            Ok(()) | Err(rustix::io::Errno::INPROGRESS) => Ok(true),
            Err(rustix::io::Errno::NETUNREACH) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn stream_for(addr: &std::net::SocketAddr) -> Result<OwnedFd> {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};
        let family = if addr.is_ipv4() {
            AddressFamily::INET
        } else {
            AddressFamily::INET6
        };
        Ok(socket_with(
            family,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?)
    }

    // No firewall here: the rules alone keep the tailnet source off the default route.
    fn source_guard(cancel: &OwnedFd) -> Result<()> {
        use crate::netlink::{Op, Rule, RuleAction};
        for line in [
            "link add sg0 type dummy",
            "link add sg1 type dummy",
            "link set sg0 up",
            "link set sg1 up",
            "address add 100.64.0.2/32 dev lo",
            "-6 address add fd7a:115c:a1e0::2/128 dev lo",
            "address add 10.77.0.1/24 dev sg0",
            "-6 address add fd77::1/64 dev sg0",
            "route replace default dev sg0",
            "-6 route replace default dev sg0",
        ] {
            ip(line)?;
        }
        let tunnel = netlink::ifindex("sg1")?;
        for (family, source, local, wan, lan) in [
            (
                AF_INET,
                "100.64.0.2",
                "100.64.0.2:40100",
                "198.51.100.1:443",
                "10.77.0.2:80",
            ),
            (
                AF_INET6,
                "fd7a:115c:a1e0::2",
                "[fd7a:115c:a1e0::2]:40100",
                "[2001:db8::1]:443",
                "[fd77::2]:80",
            ),
        ] {
            let source: std::net::IpAddr = source.parse()?;
            let v6 = family == AF_INET6;
            let flag = if v6 { "-6" } else { "-4" };
            let before = tx_packets("sg0")?;
            assert!(plain_syn(local, wan)?, "no default route in the control");
            assert_eq!(tx_packets("sg0")?, before + 1, "control not sent");
            let prefix: IpNet = if v6 { "::/0" } else { "0.0.0.0/0" }.parse()?;
            let lookup = Rule {
                pref: 32000,
                fwmark: 0,
                mask: 0,
                table: 254,
                action: RuleAction::Lookup,
                family,
                dst: None,
                no_default: true,
                src: Some(IpNet::from(source)),
                iif: None,
            };
            let end = Rule {
                pref: 32001,
                table: 0,
                action: RuleAction::Unreachable,
                no_default: false,
                ..lookup
            };
            let ops = [
                Op::RouteReplaceFrom {
                    prefix,
                    ifindex: tunnel,
                    table: 77,
                    source,
                },
                Op::RuleAdd(lookup),
                Op::RuleAdd(end),
            ];
            netlink::apply(&ops, cancel, NETLINK_TIMEOUT)?;
            let routes = netlink::routes(family)?;
            assert!(
                routes
                    .iter()
                    .any(|r| r.table == 77 && r.source == Some(source)),
                "the source did not come back in the dump"
            );
            let rules = netlink::rules(family)?;
            assert!(rules.contains(&lookup) && rules.contains(&end), "{rules:?}");
            let shown = ip(&format!("{flag} route show table 77"))?;
            assert!(shown.contains(&format!("src {source}")), "{shown}");

            let before = tx_packets("sg0")?;
            assert!(!plain_syn(local, wan)?, "the default route was taken");
            assert_eq!(tx_packets("sg0")?, before, "the tailnet source left");
            assert!(plain_syn(local, lan)?, "connected route refused");
            netlink::apply(
                &[Op::RuleDel(lookup), Op::RuleDel(end)],
                cancel,
                NETLINK_TIMEOUT,
            )?;
        }
        ip("link del sg0")?;
        ip("link del sg1")?;
        ip("address del 100.64.0.2/32 dev lo")?;
        ip("-6 address del fd7a:115c:a1e0::2/128 dev lo")?;
        Ok(())
    }

    fn snat_leak(backend: &mut Box<dyn firewall::Backend + Send>, cancel: &OwnedFd) -> Result<()> {
        for line in [
            "link add lk0 type dummy",
            "link add lk1 type dummy",
            "link set lk0 addrgenmode none",
            "link set lk1 addrgenmode none",
            "link set lk0 up",
            "link set lk1 up",
            "address add 192.0.2.9/32 dev lk1",
            "route add 198.51.100.0/24 dev lk0",
            "route add 198.51.100.0/24 dev lk1 table 77",
            "rule add fwmark 0x7 lookup 77",
        ] {
            ip(line)?;
        }
        if backend.name() == "iptables" {
            sh(
                "iptables",
                &[
                    "-w",
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-o",
                    "lk1",
                    "-j",
                    "SNAT",
                    "--to-source",
                    "100.64.0.2",
                ],
            )?;
        } else {
            sh(
                "nft",
                &[
                    "add table ip lk; add chain ip lk post { type nat hook postrouting priority 100; }; add rule ip lk post oifname lk1 snat to 100.64.0.2",
                ],
            )?;
        }
        syn(40_000, 7)?;
        let before = tx_packets("lk0")?;
        syn(40_000, 0)?;
        assert_eq!(
            tx_packets("lk0")?,
            before + 1,
            "the control packet did not leave"
        );
        let mut zone = exit_desired();
        zone.managed = true;
        zone.own = vec!["100.64.0.2/32".parse().map_err(io::Error::other)?];
        firewall::apply(backend, &zone, cancel)?;
        assert!(backend.present(&zone)?);
        let tunnel = tx_packets("lk1")?;
        syn(40_001, 7)?;
        assert_eq!(tx_packets("lk1")?, tunnel + 1, "the tunnel was blocked");
        let before = tx_packets("lk0")?;
        syn(40_001, 0)?;
        assert_eq!(tx_packets("lk0")?, before, "the NATed flow reached the WAN");
        backend.remove(&zone)?;
        if backend.name() == "iptables" {
            sh(
                "iptables",
                &[
                    "-w",
                    "-t",
                    "nat",
                    "-D",
                    "POSTROUTING",
                    "-o",
                    "lk1",
                    "-j",
                    "SNAT",
                    "--to-source",
                    "100.64.0.2",
                ],
            )?;
        } else {
            sh("nft", &["delete table ip lk"])?;
        }
        ip("rule del fwmark 0x7 lookup 77")?;
        ip("link del lk0")?;
        ip("link del lk1")?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // One namespace, every rule it should end up with.
    fn client_routing() -> Result<Routing> {
        note_exit_ready(true);
        let tun = netlink::ifindex("tun0")?;
        let (_keep, cancel) = firewall::cancel_pair()?;
        let monitor = netlink::monitor()?;
        let mut routing = Routing::new(tun, vec![AF_INET, AF_INET6], true, true);
        routing.reconcile(&cancel)?;
        routing.reconcile(&cancel)?;
        let mut buf = vec![0; 16 * 1024];
        let mut seen = netlink::LinkSet::new();
        assert!(
            netlink::drain_news(&monitor, |r| r.table == TABLE, &mut buf, &mut seen).0,
            "no change notifications"
        );
        let v4 = ip("-4 rule")?;
        for want in [
            "5210:\tfrom all fwmark 0x80000/0xff0000 lookup main",
            "5230:\tfrom all fwmark 0x80000/0xff0000 lookup default",
            "5250:\tfrom all fwmark 0x80000/0xff0000 unreachable",
            "5270:\tfrom all lookup 52",
        ] {
            assert_eq!(v4.matches(want).count(), 1, "{want}\n{v4}");
        }
        assert!(ip("-6 rule")?.contains("5270:\tfrom all lookup 52"));
        let table = ip("route show table 52")?;
        assert!(table.contains("default dev tun0"), "{table}");
        assert!(table.contains("throw 192.168.77.0/24"), "{table}");
        assert!(ip("-6 route show table 52")?.contains("default dev tun0"));
        assert!(ip("route get 10.9.0.2")?.contains("dev tun0"));
        assert!(ip("route get 192.168.77.9")?.contains("dev lan0"));
        // Marked traffic skips table 52; nothing in main reaches I, so it is unreachable.
        assert!(ip("route get 10.9.0.2 mark 0x80000").is_err());
        super::peer_routes().set(tun, ["100.64.0.5/32".parse()?]);
        routing.reconcile(&cancel)?;
        assert!(ip("route get 100.64.0.5")?.contains("dev tun0"));
        // A reading from before the engine added it.
        routing.restore_peer_routes(&[], &cancel)?;
        assert!(!routing.peers_lost);
        ip("route del 100.64.0.5/32 dev tun0")?;
        ip("route flush table 52")?;
        ip("rule del pref 5270")?;
        assert!(netlink::drain_news(&monitor, |r| r.table == TABLE, &mut buf, &mut seen).0);
        routing.reconcile(&cancel)?;
        assert!(ip("route get 10.9.0.2")?.contains("dev tun0"));
        assert!(ip("route get 100.64.0.5")?.contains("dev tun0"));
        // A down TUN cannot take them back: the rest still applies, and they return with it.
        ip("link set tun0 down")?;
        routing.reconcile(&cancel)?;
        assert!(routing.peers_lost);
        ip("link set tun0 up")?;
        routing.reconcile(&cancel)?;
        assert!(ip("route get 100.64.0.5")?.contains("dev tun0"));
        super::peer_routes().set(tun, []);
        ip("link set tun0 down")?;
        assert!(ip("route get 10.9.0.2").is_err(), "no way out meanwhile");
        routing.reconcile(&cancel)?;
        assert_eq!(routing.default[0], TunnelDefault::Blocked);
        // A pass that changes nothing must not cause the next one.
        netlink::drain_news(&monitor, |_| true, &mut buf, &mut seen);
        routing.reconcile(&cancel)?;
        assert!(!netlink::drain_news(&monitor, |_| true, &mut buf, &mut seen).0);
        let table = ip("route show table 52")?;
        assert!(table.contains("unreachable default"), "{table}");
        assert!(ip("route get 10.9.0.2").is_err());
        ip("link set tun0 up")?;
        ip("route add 100.64.0.1/32 dev tun0")?;
        routing.reconcile(&cancel)?;
        assert_eq!(routing.default, [TunnelDefault::Installed; 2]);
        let table = ip("route show table 52")?;
        assert!(
            table.contains("unreachable") && table.contains("default dev tun0"),
            "{table}"
        );
        let marked = |to| sh("ip", &["route", "get", to, "mark", "0x80000"]);
        ip("route add default dev tun0 metric 1")?;
        ip("route add default dev lan0 table 16386")?;
        routing.reconcile(&cancel)?;
        assert_eq!(routing.underlay[0], Underlay::Table(16386));
        assert!(marked_lookups());
        assert!(marked("10.9.0.2")?.contains("dev lan0"));
        assert!(marked("192.168.77.9")?.contains("dev lan0"));
        assert!(ip("route get 8.8.8.8")?.contains("dev tun0"));
        ip("route del default table 16386")?;
        routing.reconcile(&cancel)?;
        assert_eq!(routing.underlay[0], Underlay::Blocked);
        assert!(marked("10.9.0.2").is_err());
        assert!(marked("192.168.77.9")?.contains("dev lan0"));
        ip("route del default dev tun0 metric 1")?;
        routing.reconcile(&cancel)?;
        assert_eq!(routing.underlay[0], Underlay::Main);
        let v4 = ip("-4 rule")?;
        assert!(!v4.contains("5200:") && !v4.contains("5205:"), "{v4}");
        let conf = "/proc/sys/net/ipv4/conf";
        for (name, value) in [("all", "1"), ("lan0", "0"), ("tun0", "0")] {
            std::fs::write(format!("{conf}/{name}/rp_filter"), value)?;
        }
        let mut sysctls = Sysctls::default();
        sysctls.apply(&Options::default(), "tun0", true);
        assert_eq!(
            read_sysctl(&format!("{conf}/lan0/rp_filter")).as_deref(),
            Some("2")
        );
        assert_eq!(
            read_sysctl(&format!("{conf}/tun0/rp_filter")).as_deref(),
            Some("0")
        );
        sysctls.restore();
        assert_eq!(
            read_sysctl(&format!("{conf}/lan0/rp_filter")).as_deref(),
            Some("0")
        );
        std::fs::write(format!("{conf}/all/rp_filter"), "0")?;
        Ok(routing)
    }

    // A router firewall that drops by default, (re)loaded as firewall
    // managers do: built-in chains flushed, foreign tables rebuilt.
    fn drop_policy(x: &Netns, backend: &str) -> Result<()> {
        if backend == "iptables" {
            for chain in ["INPUT", "FORWARD"] {
                x.run("iptables", &["-F", chain])?;
                x.run("iptables", &["-P", chain, "DROP"])?;
            }
            return Ok(());
        }
        let _ = x.run("nft", &["delete table inet fw"]);
        x.run(
            "nft",
            &["add table inet fw; \
                 add chain inet fw input { type filter hook input priority 0; policy drop; }; \
                 add chain inet fw forward { type filter hook forward priority 0; policy drop; }"],
        )?;
        Ok(())
    }

    // Client netns C (this process) -> tunnel veth -> exit netns X -> wan veth -> internet netns I.
    fn client(backend: &str) -> Result<()> {
        ip("link set lo up")?;
        let x = Netns::new()?;
        let i = Netns::new()?;
        ip(&format!(
            "link add tun0 type veth peer name xt0 netns {}",
            x.pid()
        ))?;
        x.ip(&format!(
            "link add wan0 type veth peer name i0 netns {}",
            i.pid()
        ))?;
        ip("addr add 100.64.0.2/32 dev tun0")?;
        ip("link set tun0 up")?;
        ip("route add 100.64.0.1/32 dev tun0")?;
        ip("link add lan0 type dummy")?;
        ip("addr add 192.168.77.1/24 dev lan0")?;
        ip("link set lan0 up")?;
        for script in [
            "link set lo up",
            "addr add 100.64.0.1/32 dev xt0",
            "link set xt0 up",
            "route add 100.64.0.2/32 dev xt0",
            "addr add 10.9.0.1/24 dev wan0",
            "link set wan0 up",
        ] {
            x.ip(script)?;
        }
        x.run(
            "sh",
            &["-c", "echo 1 > /proc/sys/net/ipv4/conf/xt0/proxy_arp"],
        )?;
        i.ip("addr add 10.9.0.2/24 dev i0")?;
        i.ip("link set i0 up")?;

        let routing = client_routing()?;

        // Behind a drop-by-default firewall: without forwarding, without our rules, then with both.
        drop_policy(&x, backend)?;
        assert!(kept_from(None, &["10.9.0.2"])?);
        x.role("forward", backend)?;
        assert!(
            kept_from(None, &["10.9.0.2"])?,
            "forwarded through a drop policy"
        );
        x.role("firewall", backend)?;
        assert!(reach(None, "10.9.0.2")?, "exit traffic not forwarded");
        x.run("nft", &["flush", "ruleset"])?;
        assert!(kept_from(None, &["10.9.0.2"])?);
        x.role("reapply", backend)?;
        assert!(
            reach(None, "10.9.0.2")?,
            "reapply did not restore forwarding"
        );
        drop_policy(&x, backend)?;
        assert!(kept_from(None, &["10.9.0.2"])?);
        x.role("reapply", backend)?;
        assert!(
            reach(None, "10.9.0.2")?,
            "hooks into the router firewall not restored"
        );
        x.role("remove", backend)?;
        assert!(kept_from(None, &["10.9.0.2"])?);
        x.role("managed_forward", backend)?;
        x.role("repair", backend)?;
        x.role("snat_leak", backend)?;
        x.role("source_guard", backend)?;
        x.role("moved_slot", backend)?;
        let left = x.run("nft", &["list", "ruleset"])?;
        assert!(
            !left.contains("ermine") && !left.contains("ERMINE"),
            "{left}"
        );

        let (_keep, cancel) = firewall::cancel_pair()?;
        netlink::apply(&routing.teardown_ops(), &cancel, NETLINK_TIMEOUT)?;
        let v4 = ip("-4 rule")?;
        assert!(!v4.contains("lookup 52") && !v4.contains("fwmark"), "{v4}");
        assert_eq!(ip("route show table 52")?, "");
        // Without table 52, a reply to an untranslated LAN source has no way back.
        if backend == "iptables" {
            lan_nat(&x)?;
        }
        Ok(())
    }

    fn outer(backend: &str) -> Result<()> {
        for tool in ["ip", "nsenter", "ping", "nft"] {
            if Command::new(tool).arg("-V").output().is_err() {
                eprintln!("skipping exit e2e: no {tool}");
                return Ok(());
            }
        }
        if backend == "iptables" && Command::new("iptables-restore").arg("-V").output().is_err() {
            eprintln!("skipping exit e2e: no iptables-restore");
            return Ok(());
        }
        Ok(ermine_core::testing::in_user_namespace(
            TEST,
            ROLE,
            &format!("client-{backend}"),
            "exit e2e",
        )?)
    }

    #[test]
    fn a_subnet_route_removed_from_main_comes_back() -> Result<()> {
        if outside(
            "a_subnet_route_removed_from_main_comes_back",
            "ERMINE_MAIN_ROUTE_TEST",
        )? {
            return Ok(());
        }
        ermine_core::settings::install(ermine_core::settings::Startup {
            routes_in_main: true,
            ..Default::default()
        });
        ip("link set lo up")?;
        ip("link add tun0 type dummy")?;
        ip("link set tun0 up")?;
        ip("address add 100.64.0.2/32 dev tun0")?;
        let within =
            |done: &dyn Fn() -> bool| ermine_core::testing::within(Duration::from_secs(20), done);
        let tun = netlink::ifindex("tun0")?;
        let _guard = super::spawn(Options::default(), "tun0".into(), 41641)?;
        assert!(within(&|| ip("-4 rule").is_ok_and(|r| r.contains("5270:"))));
        let subnet = "10.9.0.0/24";
        ip(&format!("route add {subnet} dev tun0"))?;
        super::peer_routes().set(tun, [subnet.parse()?]);
        // Past the pass that the new route starts.
        std::thread::sleep(ROUTE_MIN_GAP + ROUTE_DEBOUNCE + Duration::from_secs(1));
        ip(&format!("route del {subnet} dev tun0"))?;
        assert!(within(
            &|| ip("route show").is_ok_and(|r| r.contains(subnet))
        ));
        Ok(())
    }

    #[test]
    fn exit_node_e2e_nft() -> Result<()> {
        exit_node_e2e("nft")
    }

    #[test]
    fn exit_node_e2e_iptables() -> Result<()> {
        exit_node_e2e("iptables")
    }

    fn exit_node_e2e(backend: &str) -> Result<()> {
        match std::env::var(ROLE).ok().as_deref() {
            None => outer(backend),
            Some("client-nft") => client("nft"),
            Some("client-iptables") => client("iptables"),
            Some(role) => exit_role(role),
        }
    }
}
