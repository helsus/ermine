//! WireGuard timers (paper section 6), counted from tunnel creation. Callers pass one cached clock
//! reading.
use super::pq::{Keyed, Upgrade};
use super::session::REJECT_AFTER_TIME;
use super::{Clock, Deferred, InitiationJob, N_SESSIONS, Tunn, TunnResult, WireGuardError};
use std::ops::{Index, IndexMut};
use std::time::Duration;

pub(super) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub(super) const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
// REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
const REKEY_ON_RECEIVE: Duration = Duration::from_secs(165);
// The timers don't see the send counter move. `park_timers` checks one in use this often.
const COUNTER_CHECK: Duration = Duration::from_secs(10);
const PARK_UNIT: Duration = Duration::from_millis(100);
const NEVER: u32 = u32::MAX;

#[derive(Debug, Clone, Copy)]
pub(super) enum TimerName {
    SessionEstablished,
    LastHandshakeStarted,
    LastPacketReceived,
    LastPacketSent,
    LastDataPacketReceived,
    LastDataPacketSent,
    PersistentKeepalive,
    Top,
}
use TimerName::{
    LastDataPacketReceived, LastDataPacketSent, LastHandshakeStarted, LastPacketReceived,
    LastPacketSent, PersistentKeepalive, SessionEstablished,
};

#[derive(Debug)]
pub(super) struct Timers {
    // Role per session slot: the slot in use decides age rekeys, not the newest one.
    initiator: [bool; N_SESSIONS],
    pub(super) started: Clock,
    timers: [Duration; TimerName::Top as usize],
    pub(super) session_timers: [Duration; N_SESSIONS],
    // First data send since the last authenticated receive.
    unanswered: Option<Duration>,
    owed: Option<Duration>,
    persistent_keepalive: u16,
    // Last packet from the peer, or `note_alive`. Apart from the timers: `clear` would make a dead
    // peer look alive.
    contact: Duration,
    probe: Duration,
    // Last transport packet each way, data or keepalive. They keep the key fresh.
    sent: Duration,
    received: Duration,
    wake: bool,
    pub(super) dirty: bool,
    // `park_timers` deadline in `PARK_UNIT`s, rounded down; `NEVER` for none.
    parked: u32,
    pub(super) upgrade: Upgrade,
}

impl Timers {
    pub(super) fn new(persistent_keepalive: Option<u16>, now: Clock) -> Self {
        Self {
            initiator: [false; N_SESSIONS],
            started: now,
            timers: [Duration::ZERO; TimerName::Top as usize],
            session_timers: [Duration::ZERO; N_SESSIONS],
            unanswered: None,
            owed: None,
            persistent_keepalive: persistent_keepalive.unwrap_or(0),
            contact: Duration::ZERO,
            probe: Duration::ZERO,
            sent: Duration::ZERO,
            received: Duration::ZERO,
            wake: false,
            dirty: true,
            parked: NEVER,
            upgrade: Upgrade::default(),
        }
    }

    // Sets the timers to now, which keeps the reference frame.
    pub(super) fn clear(&mut self, now: Clock) {
        let rel = now.duration_since(self.started);
        self.timers.fill(rel);
        self.unanswered = None;
        self.owed = None;
        (self.sent, self.received) = (rel, rel);
        self.dirty = true;
    }
}

impl Timers {
    fn persistent(&self) -> Option<Duration> {
        (self.persistent_keepalive > 0)
            .then(|| Duration::from_secs(u64::from(self.persistent_keepalive)))
    }
}

fn aged(established: Duration, used: Duration, age: Duration) -> bool {
    used.checked_sub(established).is_some_and(|d| d >= age)
}

impl Index<TimerName> for Timers {
    type Output = Duration;
    fn index(&self, index: TimerName) -> &Duration {
        &self.timers[index as usize]
    }
}

impl IndexMut<TimerName> for Timers {
    fn index_mut(&mut self, index: TimerName) -> &mut Duration {
        &mut self.timers[index as usize]
    }
}

impl Tunn {
    pub(super) fn timer_tick(&mut self, now: Clock, name: TimerName) {
        let stamp = now.duration_since(self.timers.started);
        match name {
            LastPacketReceived => {
                self.timers.unanswered = None;
                self.timers.contact = stamp;
            }
            LastPacketSent => self.timers.owed = None,
            // Only the first of a run arms a deadline.
            LastDataPacketSent => {
                if self.timers.unanswered.is_none() {
                    self.timers.unanswered = Some(stamp);
                    self.timers.dirty = true;
                }
            }
            LastDataPacketReceived => {
                if self.timers.owed.is_none() {
                    self.timers.owed = Some(stamp);
                    self.timers.dirty = true;
                }
            }
            _ => self.timers.dirty = true,
        }
        self.timers[name] = stamp;
    }

    // The first packet on an aged session asks for the timers at once.
    pub(super) fn transport_tick(&mut self, now: Clock, sent: bool) {
        let rel = now.duration_since(self.timers.started);
        let current = self.current % N_SESSIONS;
        let established = self.timers.session_timers[current];
        let (last, age) = if sent {
            (&mut self.timers.sent, REKEY_AFTER_TIME)
        } else {
            (&mut self.timers.received, REKEY_ON_RECEIVE)
        };
        let before = aged(established, *last, age);
        *last = rel;
        if self.timers.initiator[current] && !before && aged(established, rel, age) {
            self.timers.wake = true;
            self.timers.dirty = true;
        }
    }

    /// True once after a packet used a session old enough to rekey: `update_timers` has
    /// work now, whatever `next_timer` said before.
    pub fn take_timer_wake(&mut self) -> bool {
        std::mem::take(&mut self.timers.wake)
    }

    pub(super) fn timer_tick_session_established(
        &mut self,
        now: Clock,
        is_initiator: bool,
        session_idx: usize,
    ) {
        self.timer_tick(now, SessionEstablished);
        let keyed = self.slots.keyed(session_idx % N_SESSIONS);
        self.timers.upgrade.established(keyed);
        self.timers.session_timers[session_idx % N_SESSIONS] = self.timers[SessionEstablished];
        self.timers.initiator[session_idx % N_SESSIONS] = is_initiator;
    }

    fn clear_all(&mut self, now: Clock) {
        self.sessions.fill(None);
        self.replay.fill_with(|| None);
        self.timers.upgrade.end();
        self.timers.clear(now);
    }

    fn update_session_timers(&mut self, rel: Duration) {
        for (i, t) in self.timers.session_timers.iter_mut().enumerate() {
            if rel.saturating_sub(*t) > REJECT_AFTER_TIME {
                self.sessions[i] = None;
                self.replay[i] = None;
                *t = rel;
            }
        }
    }

    fn persistent_due(&self, rel: Duration) -> bool {
        self.timers
            .persistent()
            .is_some_and(|every| rel.saturating_sub(self.timers[PersistentKeepalive]) >= every)
    }

    fn live_session(&self, now: Clock) -> bool {
        self.sessions[self.current % N_SESSIONS]
            .as_ref()
            .is_some_and(|s| s.is_live_at(now))
    }

    fn upgrade_waits(&self, now: Clock) -> bool {
        self.timers.upgrade.wanted()
            && !self.handshake.is_in_progress()
            && self.current_keyed(now) == Some(Keyed::Classical)
    }

    fn upgrade_due(&self, now: Clock, rel: Duration) -> bool {
        self.upgrade_waits(now)
            && rel.saturating_sub(self.timers[LastHandshakeStarted]) >= REKEY_TIMEOUT
    }

    pub fn update_timers<'a>(&mut self, now: Clock, dst: &'a mut [u8]) -> TunnResult<'a> {
        self.run_timers(now, dst, None)
    }

    /// Like `update_timers`, but a due initiation is left in `job`, to be built off this thread.
    pub fn update_timers_deferred<'a>(
        &mut self,
        now: Clock,
        dst: &'a mut [u8],
        job: &mut Option<InitiationJob>,
    ) -> TunnResult<'a> {
        self.run_timers(now, dst, Some(job))
    }

    fn run_timers<'a>(
        &mut self,
        now: Clock,
        dst: &'a mut [u8],
        mut deferred: Deferred<'_>,
    ) -> TunnResult<'a> {
        self.timers.dirty = true;
        let mut handshake_initiation_required = false;
        let mut keepalive_required = false;
        let mut persistent = false;
        let mut keepalives = true;

        let rel = now.duration_since(self.timers.started);

        self.update_session_timers(rel);
        if self.sessions[self.current % N_SESSIONS]
            .as_ref()
            .is_some_and(|s| s.needs_rekey())
            && !self.handshake.is_in_progress()
        {
            return self.initiate(now, dst, false, deferred);
        }

        // An idle peer sends nothing: without `note_alive`, only a handshake shows it is there.
        let probe = self.timers.probe;
        if probe > Duration::ZERO
            && !self.handshake.is_in_progress()
            && rel.saturating_sub(self.timers.contact) >= probe
            && rel.saturating_sub(self.timers[LastHandshakeStarted]) >= probe
        {
            return self.initiate(now, dst, false, deferred);
        }

        if self.upgrade_due(now, rel) {
            self.timers.upgrade.begin(rel);
            return self.initiate(now, dst, false, deferred);
        }

        let session_established = self.timers[SessionEstablished];
        let handshake_started = self.timers[LastHandshakeStarted];

        if self.handshake.is_expired() {
            // As kernel WireGuard: a gave-up peer's keepalive starts the next handshake.
            if self.persistent_due(rel) {
                return self.initiate(now, dst, false, deferred);
            }
            return TunnResult::Err(WireGuardError::ConnectionExpired);
        }
        // After a suspend, the first packet's handshake may start before this check.
        if !self.handshake.is_in_progress()
            && rel.saturating_sub(session_established) >= REJECT_AFTER_TIME * 3
        {
            self.handshake.set_expired();
            self.clear_all(now);
            return TunnResult::Err(WireGuardError::ConnectionExpired);
        }
        if self.timers.upgrade.until().is_some_and(|at| rel >= at) {
            // The peer had its chance; the session in use goes on until its own rekey.
            if self.live_session(now) {
                self.handshake.abandon();
            }
            self.timers.upgrade.end();
        }
        if let Some((sent, jitter)) = self.handshake.timer() {
            if rel.saturating_sub(handshake_started) >= REKEY_ATTEMPT_TIME {
                self.handshake.set_expired();
                self.clear_all(now);
                return TunnResult::Err(WireGuardError::ConnectionExpired);
            }
            if now.duration_since(sent) >= REKEY_TIMEOUT + jitter {
                handshake_initiation_required = true;
            }
            keepalives = self.live_session(now);
        } else {
            let current = self.current % N_SESSIONS;
            let established = self.timers.session_timers[current];
            if self.timers.initiator[current] {
                // Only the original initiator rekeys on age, and only for packets that used the
                // aged session: what follows the handshake asks for no rekey.
                if aged(established, self.timers.sent, REKEY_AFTER_TIME)
                    || aged(established, self.timers.received, REKEY_ON_RECEIVE)
                {
                    handshake_initiation_required = true;
                }
            }
            // Clear only on a successful send or receive, so a failed build retries.
            if self
                .timers
                .unanswered
                .is_some_and(|t| rel.saturating_sub(t) >= KEEPALIVE_TIMEOUT + REKEY_TIMEOUT)
            {
                handshake_initiation_required = true;
            }
        }
        if keepalives && !handshake_initiation_required {
            if self
                .timers
                .owed
                .is_some_and(|t| rel.saturating_sub(t) >= KEEPALIVE_TIMEOUT)
            {
                keepalive_required = true;
            }
            if self.persistent_due(rel) {
                persistent = true;
                keepalive_required = true;
            }
        }

        if handshake_initiation_required {
            return self.initiate(now, dst, true, deferred);
        }
        if keepalive_required {
            let result = self.encapsulate_with(now, &[], dst, deferred.take());
            // `next_timer` has the rekey that this keepalive asks for: no wake needed.
            self.timers.wake = false;
            if persistent && matches!(result, TunnResult::WriteToNetwork(_)) {
                self.timer_tick(now, PersistentKeepalive);
            }
            return result;
        }
        TunnResult::Done
    }

    /// Time until `update_timers` may act. Mirrors its conditions; recheck after activity.
    pub fn next_timer(&self, now: Clock) -> Option<Duration> {
        let t = &self.timers;
        let rel = now.duration_since(t.started);
        let mut due: Option<Duration> = None;
        let mut at = |d: Duration| due = Some(due.map_or(d, |x| x.min(d)));
        for (i, set) in t.session_timers.iter().enumerate() {
            if self.sessions[i].is_some() {
                at(*set + REJECT_AFTER_TIME + Duration::from_millis(1));
            }
        }
        let in_progress = self.handshake.is_in_progress();
        if !in_progress
            && self.sessions[self.current % N_SESSIONS]
                .as_ref()
                .is_some_and(|s| s.needs_rekey())
        {
            return Some(Duration::ZERO);
        }
        if t.probe > Duration::ZERO && !in_progress {
            at(t.contact.max(t[LastHandshakeStarted]) + t.probe);
        }
        if self.upgrade_waits(now) {
            at(t[LastHandshakeStarted] + REKEY_TIMEOUT);
        }
        if let Some(until) = t.upgrade.until() {
            at(until);
        }
        if self.handshake.is_expired() {
            if let Some(interval) = t.persistent() {
                at(t[PersistentKeepalive] + interval);
            }
            return due.map(|d| d.saturating_sub(rel));
        }
        if !in_progress {
            at(t[SessionEstablished] + REJECT_AFTER_TIME * 3);
        }
        if let Some((sent, jitter)) = self.handshake.timer() {
            at(t[LastHandshakeStarted] + REKEY_ATTEMPT_TIME);
            at(sent.duration_since(t.started) + REKEY_TIMEOUT + jitter);
        } else {
            let current = self.current % N_SESSIONS;
            let established = t.session_timers[current];
            if t.initiator[current]
                && (aged(established, t.sent, REKEY_AFTER_TIME)
                    || aged(established, t.received, REKEY_ON_RECEIVE))
            {
                at(rel);
            }
            if let Some(u) = t.unanswered {
                at(u + KEEPALIVE_TIMEOUT + REKEY_TIMEOUT);
            }
        }
        if self.handshake.timer().is_none() || self.live_session(now) {
            if let Some(o) = t.owed {
                at(o + KEEPALIVE_TIMEOUT);
            }
            if let Some(interval) = t.persistent() {
                at(t[PersistentKeepalive] + interval);
            }
        }
        due.map(|d| d.saturating_sub(rel))
    }

    /// False while nothing changed the timers since `park_timers` and its deadline is ahead.
    #[inline]
    pub fn timers_due(&self, now: Clock) -> bool {
        self.timers.dirty || self.parked_timer(now) == Some(Duration::ZERO)
    }

    /// Caches `next_timer`; call after `update_timers` and the rest of the pass.
    pub fn park_timers(&mut self, now: Clock) -> Option<Duration> {
        let mut next = self.next_timer(now);
        if self.sessions[self.current % N_SESSIONS].is_some() {
            next = Some(next.map_or(COUNTER_CHECK, |d| d.min(COUNTER_CHECK)));
        }
        self.timers.parked = next.map_or(NEVER, |d| {
            let at = now.duration_since(self.timers.started) + d;
            u32::try_from(at.as_millis() / PARK_UNIT.as_millis())
                .map_or(NEVER - 1, |n| n.min(NEVER - 1))
        });
        self.timers.dirty = false;
        next
    }

    /// Time to the `park_timers` deadline, up to `PARK_UNIT` early; valid until timers change.
    #[inline]
    pub fn parked_timer(&self, now: Clock) -> Option<Duration> {
        (self.timers.parked != NEVER).then(|| {
            (PARK_UNIT * self.timers.parked).saturating_sub(now.duration_since(self.timers.started))
        })
    }

    pub fn time_since_contact(&self, now: Clock) -> Duration {
        now.duration_since(self.timers.started)
            .saturating_sub(self.timers.contact)
    }

    /// The peer answered a disco ping `age` ago. That is contact for an idle tunnel only: a peer
    /// that owes an answer or let a handshake expire has to answer WireGuard.
    pub fn note_alive(&mut self, now: Clock, age: Duration) {
        let at = now.duration_since(self.timers.started).saturating_sub(age);
        if self.timers.unanswered.is_none()
            && !self.handshake.is_in_progress()
            && !self.handshake.is_expired()
            // `age` is from another clock: a smaller step is the same answer.
            && at > self.timers.contact + PARK_UNIT
        {
            self.timers.contact = at;
            self.timers.dirty = true;
        }
    }

    /// Asks for a handshake after this long without contact; zero never does.
    pub fn set_probe(&mut self, after: Duration) {
        self.timers.dirty = true;
        self.timers.probe = after;
    }

    pub fn time_since_last_handshake(&self, now: Clock) -> Option<Duration> {
        self.sessions[self.current % N_SESSIONS].as_ref()?;
        Some(
            now.duration_since(self.timers.started)
                .saturating_sub(self.timers.session_timers[self.current % N_SESSIONS]),
        )
    }
}
