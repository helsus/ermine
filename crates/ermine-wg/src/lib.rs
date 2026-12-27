//! In-tree WireGuard: handshake, sessions, timers, cookies; adapted from BoringTun 0.7.1.
//! The replay window lives in `Tunn`, under the engine's lock; workers hold `Arc<Session>`.
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::manual_is_multiple_of,
    clippy::struct_field_names,
    clippy::unnecessary_cast,
    clippy::useless_conversion
)]

mod cookie;
mod handshake;
pub mod pq;
mod session;
mod timers;
mod wire;

#[cfg(test)]
mod tests;

pub use cookie::{Origin, RateLimiter};
#[cfg(any(test, feature = "test-support"))]
pub use handshake::scalar_mults;
pub use handshake::{
    HalfHandshake, HandshakeMemory, InitiationJob, PreparedInitiation, PreparedReply,
    PreparedSession, ReplyJob, ResponseJob, parse_handshake_anon,
};
pub use session::{Opened, Reserved, Sealed, Session};
pub use wire::{HandshakeResponse, Packet, is_retry, parse_incoming};

use ermine_crypto::x25519::{PublicKey, StaticSecret};
use handshake::Handshake;
use pq::{Hybrid, Keyed};
use session::ReplayWindow;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::time::Duration;
use timers::{TimerName, Timers};
use wire::{HandshakeInit, PacketCookieReply, PacketData};

/// Sessions kept per tunnel; a power of two.
const N_SESSIONS: usize = 8;

const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV6_MIN_HEADER_SIZE: usize = 40;

/// Monotonic clock including suspend (`CLOCK_BOOTTIME`), in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Clock(u64);

static CLOCK_ID: AtomicI32 = AtomicI32::new(0);

// CLOCK_BOOTTIME, or CLOCK_MONOTONIC on a MIPS host without suspend: on 4.9 that is a vDSO read
// and BOOTTIME a syscall. Other targets don't check, as a mount namespace can hide /sys/power.
#[inline]
fn clock_id() -> libc::clockid_t {
    let id = CLOCK_ID.load(Ordering::Relaxed);
    if id != 0 {
        return id - 1;
    }
    probe_clock()
}

#[cold]
#[inline(never)]
fn probe_clock() -> libc::clockid_t {
    let id = if !cfg!(target_arch = "mips")
        || may_sleep(
            std::fs::read_to_string("/sys/power/state"),
            std::path::Path::new("/sys/kernel").exists(),
        ) {
        libc::CLOCK_BOOTTIME
    } else {
        libc::CLOCK_MONOTONIC
    };
    CLOCK_ID.store(id + 1, Ordering::Relaxed);
    id
}

// /sys/power/state lists the suspend and hibernate states; /sys/power is
// absent without CONFIG_PM. Unknown means it may sleep.
fn may_sleep(state: std::io::Result<String>, sysfs: bool) -> bool {
    match state {
        Ok(states) => !states.trim().is_empty(),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound || !sysfs,
    }
}

impl Clock {
    pub fn now() -> Self {
        // Through libc: musl picks time64 or legacy syscall for the kernel on 32-bit.
        let read = |id| {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid timespec for the call to fill in.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::clock_gettime(id, &raw mut ts) };
            (rc == 0).then_some(ts)
        };
        let ts = read(clock_id())
            .or_else(|| read(libc::CLOCK_MONOTONIC))
            .unwrap_or(libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            });
        let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
        // `backdate` can't go below 0, and a CI machine has just booted.
        #[cfg(any(test, feature = "test-support"))]
        let secs = secs + 86_400;
        let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
        Self(secs.saturating_mul(1_000_000_000).saturating_add(nanos))
    }

    pub fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0).map(Duration::from_nanos)
    }

    pub fn duration_since(self, earlier: Self) -> Duration {
        self.checked_duration_since(earlier).unwrap_or_default()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn plus(self, d: Duration) -> Self {
        Self(self.0 + u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireGuardError {
    DestinationBufferTooSmall,
    IncorrectPacketLength,
    UnexpectedPacket,
    WrongIndex,
    WrongKey,
    WrongTai64nTimestamp,
    DuplicateInitiation,
    InvalidMac,
    InvalidAeadTag,
    InvalidCounter,
    DuplicateCounter,
    InvalidPacket,
    NoCurrentSession,
    ClassicalRefused,
    HybridRefused,
    ConnectionExpired,
    UnderLoad,
    Random,
}

#[derive(Debug)]
pub enum TunnResult<'a> {
    Done,
    Err(WireGuardError),
    WriteToNetwork(&'a mut [u8]),
    WriteToTunnel(&'a mut [u8]),
}

impl From<WireGuardError> for TunnResult<'_> {
    fn from(err: WireGuardError) -> Self {
        TunnResult::Err(err)
    }
}

pub(crate) type Deferred<'a> = Option<&'a mut Option<InitiationJob>>;

pub struct Tunn {
    handshake: Handshake,
    sessions: [Option<Arc<Session>>; N_SESSIONS],
    replay: [Option<Box<ReplayWindow>>; N_SESSIONS],
    current: usize,
    slots: pq::Slots,
    timers: Timers,
    tx_bytes: usize,
    rx_bytes: usize,
}

impl core::fmt::Debug for Tunn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Tunn(..)")
    }
}

impl Tunn {
    /// Cheap: the static-static DH waits for the first handshake.
    pub fn new(
        static_private: &StaticSecret,
        static_public: &PublicKey,
        peer_static_public: &PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
    ) -> Self {
        let now = Clock::now();
        Self {
            handshake: Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                index << 8,
                preshared_key,
            ),
            sessions: Default::default(),
            replay: Default::default(),
            current: 0,
            slots: pq::Slots::default(),
            timers: Timers::new(persistent_keepalive, now),
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }

    pub fn memory(&self) -> HandshakeMemory {
        self.handshake.memory()
    }

    pub fn restore(&mut self, memory: HandshakeMemory) {
        self.timers.dirty = true;
        self.handshake.restore(memory);
    }

    /// For tests: moves all timer events so far back by `by`. Sessions keep their own lifetime.
    #[cfg(any(test, feature = "test-support"))]
    pub fn backdate(&mut self, by: Duration) {
        let by = u64::try_from(by.as_nanos()).unwrap_or(u64::MAX);
        self.timers.dirty = true;
        self.timers.started = Clock(self.timers.started.0.saturating_sub(by));
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn start_at(&mut self, now: Clock) {
        self.timers.dirty = true;
        self.timers.started = now;
    }

    pub fn has_older_initiation(&self) -> bool {
        self.handshake.has_previous_initiation()
    }

    fn slot(&self, index: usize) -> Option<&Arc<Session>> {
        self.sessions[index % N_SESSIONS].as_ref()
    }

    fn store_session(&mut self, session: Session, keyed: Keyed) -> usize {
        let index = session.local_index();
        self.slots.store(index % N_SESSIONS, keyed);
        self.replay[index % N_SESSIONS] = Some(Box::default());
        self.sessions[index % N_SESSIONS] = Some(Arc::new(session));
        index
    }

    /// Process-unique, so a ticket cannot match a session of another tunnel.
    fn take_id() -> u32 {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    pub fn transport_sender_ref_at(&self, now: Clock) -> Option<&Arc<Session>> {
        // The slot may hold a newer, unconfirmed session: only the current index counts.
        self.slot(self.current)
            .filter(|s| s.receiving_index as usize == self.current && s.is_live_at(now))
    }

    pub fn transport_receiver_ref_at(&self, now: Clock, receiver: u32) -> Option<&Arc<Session>> {
        self.slot(receiver as usize)
            .filter(|s| s.receiving_index == receiver && s.is_live_at(now))
    }

    pub fn transport_sent_at(&mut self, now: Clock, sealed: &Sealed, len: usize) -> bool {
        let current = self
            .slot(sealed.index as usize)
            .is_some_and(|s| s.id() == sealed.id && s.is_live_at(now));
        if !current {
            return false;
        }
        self.note_sent(now, len);
        true
    }

    #[inline]
    fn note_sent(&mut self, now: Clock, len: usize) {
        self.timer_tick(now, TimerName::LastPacketSent);
        self.transport_tick(now, true);
        if len != 0 {
            self.timer_tick(now, TimerName::LastDataPacketSent);
        }
        self.tx_bytes = self.tx_bytes.wrapping_add(len);
    }

    fn transport_current_at(&self, now: Clock, session: &Arc<Session>) -> bool {
        session.is_live_at(now)
            && self
                .slot(session.local_index())
                .is_some_and(|s| Arc::ptr_eq(s, session))
    }

    fn replay_commit(&mut self, slot: usize, counter: u64) -> Result<(), WireGuardError> {
        self.replay[slot % N_SESSIONS]
            .as_mut()
            .ok_or(WireGuardError::NoCurrentSession)?
            .mark_did_receive(counter)
    }

    /// Commits an authenticated packet's replay counter, then accepts it.
    #[allow(clippy::needless_pass_by_value)] // A ticket commits once.
    pub fn transport_received_unowned_at<'a>(
        &mut self,
        now: Clock,
        session: &Arc<Session>,
        opened: Opened,
        payload: &'a mut [u8],
    ) -> TunnResult<'a> {
        if opened.id != session.id() || !self.transport_current_at(now, session) {
            // Authenticated all the same: a later copy must not be accepted.
            self.discard_received(session, opened);
            return TunnResult::Err(WireGuardError::NoCurrentSession);
        }
        if let Err(e) = self.replay_commit(session.local_index(), opened.counter) {
            return TunnResult::Err(e);
        }
        let Some(packet) = payload.get_mut(..opened.len) else {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        };
        self.set_current_session(session.local_index());
        self.timer_tick(now, TimerName::LastPacketReceived);
        self.transport_tick(now, false);
        self.validate_decapsulated_packet(now, packet)
    }

    /// Consumes the replay counter of an authenticated packet that won't be delivered.
    #[allow(clippy::needless_pass_by_value)] // A ticket is used once.
    pub fn discard_received(&mut self, session: &Arc<Session>, opened: Opened) {
        if opened.id == session.id()
            && self
                .slot(session.local_index())
                .is_some_and(|s| Arc::ptr_eq(s, session))
        {
            let _ = self.replay_commit(session.local_index(), opened.counter);
        }
    }

    /// Seals one packet from the tunnel interface; with no usable session, starts a handshake.
    pub fn encapsulate<'a>(&mut self, now: Clock, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        self.encapsulate_with(now, src, dst, None)
    }

    pub(crate) fn encapsulate_with<'a>(
        &mut self,
        now: Clock,
        src: &[u8],
        dst: &'a mut [u8],
        deferred: Deferred<'_>,
    ) -> TunnResult<'a> {
        let usable = self
            .slot(self.current)
            .is_some_and(|s| s.is_live_at(now) && !s.counter_exhausted());
        let Some(session) = self.slot(self.current).filter(|_| usable) else {
            return self.initiate(now, dst, false, deferred);
        };
        let packet = match session.format_packet_data(now, src, dst) {
            Ok(packet) => packet,
            Err(error) => return TunnResult::Err(error),
        };
        self.note_sent(now, src.len());
        TunnResult::WriteToNetwork(packet)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn decapsulate<'a>(
        &mut self,
        now: Clock,
        limiter: &mut RateLimiter,
        src_addr: Option<std::net::IpAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        let mut cookie = [0u8; wire::COOKIE_REPLY_SZ];
        let origin = src_addr.map(Origin::Addr);
        let packet = match limiter.verify_from(now, origin, || false, datagram, &mut cookie) {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                let Some(out) = dst.get_mut(..cookie.len()) else {
                    return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
                };
                out.copy_from_slice(cookie);
                return TunnResult::WriteToNetwork(out);
            }
            Err(TunnResult::Err(e)) => return TunnResult::Err(e),
            Err(_) => return TunnResult::Err(WireGuardError::InvalidPacket),
        };
        self.handle_verified_packet(now, packet, dst)
    }

    pub fn handle_verified_packet<'a>(
        &mut self,
        now: Clock,
        packet: Packet<'_>,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if !matches!(packet, Packet::PacketData(_)) {
            self.timers.dirty = true;
        }
        match packet {
            Packet::HandshakeInit(p) => self.handle_handshake_init(now, &p, dst),
            Packet::HandshakeResponse(p) => self.handle_handshake_response(now, &p, dst),
            Packet::PacketCookieReply(p) => self.handle_cookie_reply(now, &p),
            Packet::PacketData(p) => self.handle_data(now, &p, dst),
        }
        .unwrap_or_else(TunnResult::from)
    }

    pub fn handle_handshake_init_with<'a>(
        &mut self,
        now: Clock,
        p: &HandshakeInit<'_>,
        half: &HalfHandshake,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        self.timers.dirty = true;
        let id = Self::take_id();
        self.handshake
            .receive_initiation_with(now, p, half, dst, id, self.current % N_SESSIONS)
            .map_or_else(TunnResult::from, |(packet, session)| {
                self.init_answered(packet, session, p.keyed(), now)
            })
    }

    fn handle_handshake_init<'a>(
        &mut self,
        now: Clock,
        p: &HandshakeInit<'_>,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let half = self.handshake.open(p)?;
        Ok(self.handle_handshake_init_with(now, p, &half, dst))
    }

    fn init_answered<'a>(
        &mut self,
        packet: &'a mut [u8],
        session: Session,
        keyed: Keyed,
        now: Clock,
    ) -> TunnResult<'a> {
        let index = self.store_session(session, keyed);
        self.timer_tick(now, TimerName::LastPacketReceived);
        self.timer_tick(now, TimerName::LastPacketSent);
        self.timer_tick_session_established(now, false, index);
        TunnResult::WriteToNetwork(packet)
    }

    pub fn begin_reply(&self) -> ReplyJob {
        self.handshake.begin_reply()
    }

    /// Commits a built response: `UnexpectedPacket` for another tunnel's,
    /// `WrongTai64nTimestamp` when a newer initiation was accepted meanwhile,
    /// `DuplicateInitiation` when this one was.
    pub fn finish_reply<'a>(
        &mut self,
        now: Clock,
        prepared: &PreparedReply,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        self.timers.dirty = true;
        let id = Self::take_id();
        self.handshake
            .finish_reply(now, prepared, dst, id, self.current % N_SESSIONS)
            .map_or_else(TunnResult::from, |(packet, session)| {
                self.init_answered(packet, session, prepared.keyed(), now)
            })
    }

    /// Returns a response to open off this thread. Fails with `UnexpectedPacket` if no initiation
    /// of ours waits for it, and `ClassicalRefused` or `HybridRefused` if ours was of the other
    /// type.
    pub fn begin_response(&self, p: &HandshakeResponse<'_>) -> Result<ResponseJob, WireGuardError> {
        self.handshake.begin_response(p)
    }

    pub fn finish_response<'a>(
        &mut self,
        now: Clock,
        prepared: &PreparedSession,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        self.timers.dirty = true;
        if !self.handshake.awaits(prepared) {
            return TunnResult::Err(WireGuardError::UnexpectedPacket);
        }
        if let Err(e) = self.handshake.accepts(prepared.keyed()) {
            return TunnResult::Err(e);
        }
        prepared
            .session(now, Self::take_id())
            .and_then(|session| self.response_accepted(now, session, prepared, dst))
            .unwrap_or_else(TunnResult::from)
    }

    fn handle_handshake_response<'a>(
        &mut self,
        now: Clock,
        p: &HandshakeResponse<'_>,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let prepared = self.handshake.begin_response(p)?.run()?;
        let session = prepared.session(now, Self::take_id())?;
        self.response_accepted(now, session, &prepared, dst)
    }

    fn response_accepted<'a>(
        &mut self,
        now: Clock,
        session: Session,
        prepared: &PreparedSession,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        // The initiation stays retryable until the keepalive is built.
        let keepalive = session.format_packet_data(now, &[], dst)?;
        self.handshake.responded(prepared.local_index());
        let index = session.local_index();
        self.store_session(session, prepared.keyed());
        self.timer_tick(now, TimerName::LastPacketReceived);
        self.timer_tick(now, TimerName::LastPacketSent);
        self.timer_tick_session_established(now, true, index);
        self.set_current_session(index);
        Ok(TunnResult::WriteToNetwork(keepalive))
    }

    fn handle_cookie_reply<'a>(
        &mut self,
        now: Clock,
        p: &PacketCookieReply<'_>,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        // Not authenticated contact: anyone who saw the initiation can forge one.
        self.handshake.receive_cookie_reply(now, p)?;
        Ok(TunnResult::Done)
    }

    fn set_current_session(&mut self, new: usize) {
        let cur = self.current;
        if cur == new {
            return;
        }
        if self.sessions[cur % N_SESSIONS].is_none()
            || self.timers.session_timers[new % N_SESSIONS]
                >= self.timers.session_timers[cur % N_SESSIONS]
        {
            self.current = new;
            self.timers.dirty = true;
        }
    }

    /// Sets which handshakes to make and accept. A session in use stays, but with `upgrade`, a
    /// hybrid one replaces a classical one early if the peer agrees.
    pub fn set_hybrid(&mut self, hybrid: Hybrid, upgrade: bool) {
        self.timers.dirty = true;
        self.handshake.set_hybrid(hybrid);
        let classical = self.slot(self.current).is_some()
            && self.slots.keyed(self.current % N_SESSIONS) == Keyed::Classical;
        self.timers
            .upgrade
            .ask(upgrade && classical && hybrid.initiates());
    }

    pub fn hybrid(&self) -> Hybrid {
        self.handshake.hybrid()
    }

    pub fn current_keyed(&self, now: Clock) -> Option<Keyed> {
        self.transport_sender_ref_at(now)
            .map(|s| self.slots.keyed(s.local_index() % N_SESSIONS))
    }

    fn handle_data<'a>(
        &mut self,
        now: Clock,
        packet: &PacketData<'_>,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let session = self
            .slot(packet.receiver_idx as usize)
            .cloned()
            .ok_or(WireGuardError::NoCurrentSession)?;
        let ct = packet.encrypted_encapsulated_packet;
        let total = ct.len() + 16;
        let buf = dst
            .get_mut(..total)
            .ok_or(WireGuardError::DestinationBufferTooSmall)?;
        buf[..4].copy_from_slice(&wire::DATA.to_le_bytes());
        buf[4..8].copy_from_slice(&packet.receiver_idx.to_le_bytes());
        buf[8..16].copy_from_slice(&packet.counter.to_le_bytes());
        buf[16..].copy_from_slice(ct);
        let opened = session.open_unowned_at(now, buf)?;
        self.replay_commit(session.local_index(), opened.counter)?;
        self.set_current_session(session.local_index());
        self.timer_tick(now, TimerName::LastPacketReceived);
        self.transport_tick(now, false);
        Ok(self.validate_decapsulated_packet(now, &mut buf[16..16 + opened.len]))
    }

    /// `force_resend` restarts one in progress.
    pub fn format_handshake_initiation<'a>(
        &mut self,
        now: Clock,
        dst: &'a mut [u8],
        force_resend: bool,
    ) -> TunnResult<'a> {
        self.initiate(now, dst, force_resend, None)
    }

    pub(crate) fn initiate<'a>(
        &mut self,
        now: Clock,
        dst: &'a mut [u8],
        force_resend: bool,
        deferred: Deferred<'_>,
    ) -> TunnResult<'a> {
        self.timers.dirty = true;
        if let Some(slot) = deferred {
            *slot = self.begin_initiation(now, force_resend);
            return TunnResult::Done;
        }
        if self.handshake.is_in_progress() && !force_resend {
            return TunnResult::Done;
        }
        if self.handshake.is_expired() {
            self.timers.clear(now);
        }
        let starting_new = !self.handshake.is_in_progress();
        match self
            .handshake
            .format_initiation_with(now, dst, self.current % N_SESSIONS)
        {
            Ok(packet) => {
                if starting_new {
                    self.timer_tick(now, TimerName::LastHandshakeStarted);
                }
                self.timer_tick(now, TimerName::LastPacketSent);
                TunnResult::WriteToNetwork(packet)
            }
            Err(e) => {
                // A refusal that leaves no handshake going counts as a start, so the probe waits
                // its interval; one under way keeps its start, or the 90 s give-up never comes.
                if !self.handshake.is_in_progress() {
                    self.timer_tick(now, TimerName::LastHandshakeStarted);
                }
                TunnResult::Err(e)
            }
        }
    }

    /// Starts an initiation to build off this thread; None when one runs (unless `force_resend`) or
    /// cannot start. In progress until `finish_initiation`; the retransmit timer covers a lost job.
    pub fn begin_initiation(&mut self, now: Clock, force_resend: bool) -> Option<InitiationJob> {
        self.timers.dirty = true;
        if self.handshake.is_in_progress() && !force_resend {
            return None;
        }
        if self.handshake.is_expired() {
            self.timers.clear(now);
        }
        let starting_new = !self.handshake.is_in_progress();
        let job = self.handshake.begin_initiation(now);
        if starting_new || (job.is_err() && !self.handshake.is_in_progress()) {
            self.timer_tick(now, TimerName::LastHandshakeStarted);
        }
        job.ok()
    }

    pub fn finish_initiation<'a>(
        &mut self,
        now: Clock,
        prepared: &PreparedInitiation,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        self.timers.dirty = true;
        match self
            .handshake
            .finish_initiation(now, prepared, dst, self.current % N_SESSIONS)
        {
            Ok(packet) => {
                self.timer_tick(now, TimerName::LastPacketSent);
                TunnResult::WriteToNetwork(packet)
            }
            Err(e) => TunnResult::Err(e),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn transport_sender(&self) -> Option<Arc<Session>> {
        self.transport_sender_ref_at(Clock::now()).map(Arc::clone)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn transport_receiver(&self, receiver: u32) -> Option<Arc<Session>> {
        self.transport_receiver_ref_at(Clock::now(), receiver)
            .map(Arc::clone)
    }

    fn validate_decapsulated_packet<'a>(
        &mut self,
        now: Clock,
        packet: &'a mut [u8],
    ) -> TunnResult<'a> {
        // Any authenticated payload owes a keepalive, valid IP or not.
        if !packet.is_empty() {
            self.timer_tick(now, TimerName::LastDataPacketReceived);
        }
        let len = match packet.first().map(|b| b >> 4) {
            None => return TunnResult::Done,
            Some(4) if packet.len() >= IPV4_MIN_HEADER_SIZE => {
                usize::from(u16::from_be_bytes([packet[2], packet[3]]))
            }
            Some(6) if packet.len() >= IPV6_MIN_HEADER_SIZE => {
                usize::from(u16::from_be_bytes([packet[4], packet[5]])) + IPV6_MIN_HEADER_SIZE
            }
            _ => return TunnResult::Err(WireGuardError::InvalidPacket),
        };
        if len > packet.len() {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        }
        self.rx_bytes = self.rx_bytes.wrapping_add(len);
        TunnResult::WriteToTunnel(&mut packet[..len])
    }

    /// Time since the last handshake, data bytes sent, data bytes received.
    pub fn stats(&self, now: Clock) -> (Option<Duration>, usize, usize) {
        (
            self.time_since_last_handshake(now),
            self.tx_bytes,
            self.rx_bytes,
        )
    }
}
