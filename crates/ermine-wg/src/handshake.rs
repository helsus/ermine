//! Noise IKpsk2 handshake (WireGuard paper, section 5.4). Adapted from
//! BoringTun 0.7.1 (BSD-3-Clause, Cloudflare); see THIRD_PARTY_NOTICES.md.
use super::pq::{self, Hybrid, Keyed};
use super::session::Session;
use super::wire::{
    HANDSHAKE_INIT, HANDSHAKE_INIT_SZ, HANDSHAKE_RESP, HANDSHAKE_RESP_SZ, HYBRID_INIT_SZ,
    HYBRID_RESP_SZ, HandshakeInit, HandshakeResponse, INIT_KEM, PacketCookieReply, RESP_KEM, RETRY,
};
use super::{Clock, WireGuardError};
use ermine_crypto::aead::{AeadKey, nonce_le};
use ermine_crypto::blake2s;
use ermine_crypto::x25519::{PublicKey, SharedSecret, StaticSecret};
use ermine_crypto::{ct_eq, random, xchacha};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";
const TIMESTAMP_LEN: usize = 12;

// HASH("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
const INITIAL_CHAIN_KEY: [u8; 32] = [
    96, 226, 109, 174, 243, 39, 239, 192, 46, 195, 53, 226, 160, 37, 210, 208, 22, 235, 66, 6, 248,
    114, 119, 245, 45, 56, 209, 152, 139, 120, 205, 54,
];
const INITIAL_CHAIN_HASH: [u8; 32] = [
    34, 17, 179, 97, 8, 26, 197, 102, 105, 18, 67, 219, 69, 138, 213, 50, 45, 156, 108, 102, 34,
    147, 232, 183, 14, 225, 156, 101, 186, 7, 158, 243,
];
// HASH("Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s")
const HYBRID_CHAIN_KEY: [u8; 32] = [
    150, 84, 2, 201, 242, 176, 217, 72, 117, 19, 230, 1, 223, 134, 140, 93, 12, 163, 84, 68, 49,
    83, 253, 8, 91, 182, 121, 239, 152, 48, 25, 216,
];
const HYBRID_CHAIN_HASH: [u8; 32] = [
    113, 48, 21, 164, 56, 136, 88, 36, 232, 183, 240, 126, 136, 188, 230, 251, 85, 233, 188, 145,
    245, 75, 1, 253, 87, 132, 213, 166, 146, 141, 157, 20,
];

fn initial(hybrid: bool) -> (&'static [u8; 32], &'static [u8; 32]) {
    if hybrid {
        (&HYBRID_CHAIN_KEY, &HYBRID_CHAIN_HASH)
    } else {
        (&INITIAL_CHAIN_KEY, &INITIAL_CHAIN_HASH)
    }
}

fn type_word(kind: u32, retry: bool) -> [u8; 4] {
    (if retry { kind | RETRY } else { kind }).to_le_bytes()
}

fn splice<'a>(
    dst: &'a mut [u8],
    message: &[u8],
    at: usize,
    field: Option<&pq::Field>,
) -> Result<&'a mut [u8], WireGuardError> {
    let field = field.map_or(&[][..], pq::Field::bytes);
    let dst = dst
        .get_mut(..message.len() + field.len())
        .ok_or(WireGuardError::DestinationBufferTooSmall)?;
    let (head, tail) = message.split_at(at);
    dst[..at].copy_from_slice(head);
    dst[at..at + field.len()].copy_from_slice(field);
    dst[at + field.len()..].copy_from_slice(tail);
    Ok(dst)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SCALAR_MULTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn scalar_mults() -> usize {
    SCALAR_MULTS.with(std::cell::Cell::get)
}

fn count_mult() {
    #[cfg(any(test, feature = "test-support"))]
    SCALAR_MULTS.with(|c| c.set(c.get() + 1));
}

fn public_of(secret: &StaticSecret) -> PublicKey {
    count_mult();
    PublicKey::from(secret)
}

/// X25519 that rejects low-order points (all-zero output).
fn dh(secret: &StaticSecret, public: &PublicKey) -> Result<SharedSecret, WireGuardError> {
    count_mult();
    let shared = secret.diffie_hellman(public);
    if shared.was_contributory() {
        Ok(shared)
    } else {
        Err(WireGuardError::WrongKey)
    }
}

fn kdf<const N: usize>(key: &[u8; 32], input: &[u8]) -> Zeroizing<[[u8; 32]; N]> {
    let mut out = Zeroizing::new([[0; 32]; N]);
    blake2s::kdf_into(key, input, &mut out);
    out
}

fn hash(a: &[u8], b: &[u8]) -> [u8; 32] {
    blake2s::hash(&[a, b])
}

pub(super) fn mac1_key(public: &PublicKey) -> [u8; 32] {
    hash(LABEL_MAC1, public.as_bytes())
}

pub(super) fn cookie_key(public: &PublicKey) -> [u8; 32] {
    hash(LABEL_COOKIE, public.as_bytes())
}

fn seal(
    dst: &mut [u8],
    key: &[u8; 32],
    nonce: u64,
    data: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    dst[..data.len()].copy_from_slice(data);
    seal_in_place(dst, key, nonce, aad)
}

fn seal_in_place(
    dst: &mut [u8],
    key: &[u8; 32],
    nonce: u64,
    aad: &[u8],
) -> Result<(), WireGuardError> {
    let len = dst.len() - 16;
    AeadKey::new(key)
        .map_err(|_| WireGuardError::InvalidAeadTag)?
        .seal_in_place(&nonce_le(nonce), aad, dst, len)
        .map(|_| ())
        .map_err(|_| WireGuardError::InvalidAeadTag)
}

fn open<const N: usize>(
    key: &[u8; 32],
    nonce: u64,
    src: &[u8],
    aad: &[u8],
) -> Result<[u8; N], WireGuardError> {
    let mut buf = [0u8; 64];
    let buf = buf
        .get_mut(..src.len())
        .ok_or(WireGuardError::InvalidPacket)?;
    buf.copy_from_slice(src);
    let plain = open_in_place(key, nonce, buf, aad)?;
    (&*plain)
        .try_into()
        .map_err(|_| WireGuardError::InvalidPacket)
}

fn open_in_place<'a>(
    key: &[u8; 32],
    nonce: u64,
    buf: &'a mut [u8],
    aad: &[u8],
) -> Result<&'a mut [u8], WireGuardError> {
    AeadKey::new(key)
        .map_err(|_| WireGuardError::InvalidAeadTag)?
        .open_in_place(&nonce_le(nonce), aad, buf)
        .map_err(|_| WireGuardError::InvalidAeadTag)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Tai64N {
    secs: u64,
    nano: u32,
}

impl Tai64N {
    fn parse(buf: &[u8; TIMESTAMP_LEN]) -> Self {
        let mut s = [0; 8];
        s.copy_from_slice(&buf[..8]);
        let mut n = [0; 4];
        n.copy_from_slice(&buf[8..]);
        Self {
            secs: u64::from_be_bytes(s),
            nano: u32::from_be_bytes(n),
        }
    }

    // The replay check: an equal stamp is the accepted initiation again.
    fn newer(&self, last: &Self) -> Result<(), WireGuardError> {
        match self.cmp(last) {
            core::cmp::Ordering::Greater => Ok(()),
            core::cmp::Ordering::Equal => Err(WireGuardError::DuplicateInitiation),
            core::cmp::Ordering::Less => Err(WireGuardError::WrongTai64nTimestamp),
        }
    }
}

/// `max(wall clock, last + 1ns)` on every stamp: strictly increasing, and a
/// clock that was wrong at start (no RTC before NTP) is picked up once fixed.
#[derive(Debug, Clone, Copy)]
pub(super) struct Stamper {
    pub(super) last: Duration,
}

impl Stamper {
    fn stamp(&mut self) -> [u8; TIMESTAMP_LEN] {
        let wall = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        self.stamp_at(wall)
    }

    pub(super) fn stamp_at(&mut self, wall: Duration) -> [u8; TIMESTAMP_LEN] {
        const TAI64_BASE: u64 = (1u64 << 62) + 37;
        let t = wall.max(self.last + Duration::from_nanos(1));
        self.last = t;
        let mut out = [0u8; TIMESTAMP_LEN];
        out[..8].copy_from_slice(&(t.as_secs() + TAI64_BASE).to_be_bytes());
        out[8..].copy_from_slice(&t.subsec_nanos().to_be_bytes());
        out
    }
}

/// Survives a tunnel replacement: newest accepted initiation timestamp (replay) and last sent.
#[derive(Debug, Clone, Copy)]
pub struct HandshakeMemory {
    received: Tai64N,
    stamper: Stamper,
    hybrid: Hybrid,
}

struct NoiseParams {
    static_public: PublicKey,
    static_private: StaticSecret,
    peer_static_public: PublicKey,
    // Computed at the first handshake, on the thread that builds it. None for a low-order peer key:
    // no handshake with it can succeed.
    static_shared: OnceLock<Option<SharedSecret>>,
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    preshared_key: Zeroizing<[u8; 32]>,
}

impl NoiseParams {
    fn shared(&self) -> Result<&SharedSecret, WireGuardError> {
        self.static_shared
            .get_or_init(|| dh(&self.static_private, &self.peer_static_public).ok())
            .as_ref()
            .ok_or(WireGuardError::WrongKey)
    }
}

struct InitSent {
    local_index: u32,
    hash: Zeroizing<[u8; 32]>,
    chaining_key: Zeroizing<[u8; 32]>,
    ephemeral_private: StaticSecret,
    seed: Option<pq::Seed>,
    time_sent: Clock,
    jitter: Duration,
}

enum State {
    None,
    InitSent(InitSent),
    Expired,
}

struct Preparing {
    token: u32,
    since: Clock,
    jitter: Duration,
}

struct Ephemeral {
    secret: StaticSecret,
    public: PublicKey,
}

impl Ephemeral {
    fn generate() -> Result<Self, WireGuardError> {
        let secret = StaticSecret::random().map_err(|_| WireGuardError::Random)?;
        let public = public_of(&secret);
        Ok(Self { secret, public })
    }

    #[cfg(test)]
    fn fixed(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }
}

// Told apart at commit: a job must not land in a tunnel built after it began.
fn next_identity() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub struct InitiationJob {
    params: Arc<NoiseParams>,
    stamp: [u8; TIMESTAMP_LEN],
    token: u32,
    tunnel: u32,
    hybrid: bool,
    retry: bool,
    #[cfg(test)]
    broken: bool,
}

pub struct PreparedInitiation {
    token: u32,
    tunnel: u32,
    message: [u8; HANDSHAKE_INIT_SZ],
    kem: Option<pq::Field>,
    seed: Option<pq::Seed>,
    hash: Zeroizing<[u8; 32]>,
    chaining_key: Zeroizing<[u8; 32]>,
    ephemeral_private: StaticSecret,
}

impl InitiationJob {
    #[cfg(test)]
    pub(super) fn break_key(&mut self, broken: bool) {
        self.broken = broken;
    }

    pub fn run(&self) -> Result<PreparedInitiation, WireGuardError> {
        let seed = self.hybrid.then(pq::Seed::generate).transpose()?;
        self.run_with(Ephemeral::generate()?, seed)
    }

    fn run_with(
        &self,
        Ephemeral { secret, public }: Ephemeral,
        seed: Option<pq::Seed>,
    ) -> Result<PreparedInitiation, WireGuardError> {
        let params = &*self.params;
        let peer = params.peer_static_public;
        let shared = params.shared()?;
        let mut message = [0u8; HANDSHAKE_INIT_SZ];
        let (ck, hash_) = initial(seed.is_some());
        let mut hash_ = hash(hash_, peer.as_bytes());
        message[..4].copy_from_slice(&type_word(HANDSHAKE_INIT, self.retry && seed.is_some()));
        message[8..40].copy_from_slice(public.as_bytes());
        hash_ = hash(&hash_, public.as_bytes());
        let [ck] = &*kdf::<1>(ck, public.as_bytes());
        let [ck, key] = &*kdf::<2>(ck, dh(&secret, &peer)?.as_bytes());
        let mut nonce = 0;
        let mut kem = None;
        if let Some(seed) = &seed {
            let mut field = seed.ek();
            #[cfg(test)]
            if self.broken {
                field.bytes_mut()[..2].fill(0xff);
            }
            seal_in_place(field.bytes_mut(), key, nonce, &hash_)?;
            nonce += 1;
            hash_ = hash(&hash_, field.bytes());
            kem = Some(field);
        }
        seal(
            &mut message[40..88],
            key,
            nonce,
            params.static_public.as_bytes(),
            &hash_,
        )?;
        hash_ = hash(&hash_, &message[40..88]);
        let [ck, key] = &*kdf::<2>(ck, shared.as_bytes());
        seal(&mut message[88..116], key, 0, &self.stamp, &hash_)?;
        hash_ = hash(&hash_, &message[88..116]);
        Ok(PreparedInitiation {
            token: self.token,
            tunnel: self.tunnel,
            message,
            kem,
            seed,
            hash: Zeroizing::new(hash_),
            chaining_key: Zeroizing::new(*ck),
            ephemeral_private: secret,
        })
    }
}

pub struct ReplyJob {
    params: Arc<NoiseParams>,
    tunnel: u32,
    last: Tai64N,
    hybrid: Hybrid,
}

pub struct PreparedReply {
    tunnel: u32,
    timestamp: Tai64N,
    peer_index: u32,
    message: [u8; HANDSHAKE_RESP_SZ],
    kem: Option<pq::Field>,
    receiving: Zeroizing<[u8; 32]>,
    sending: Zeroizing<[u8; 32]>,
}

impl PreparedReply {
    pub fn keyed(&self) -> Keyed {
        Keyed::of(self.kem.is_some())
    }
}

impl ReplyJob {
    /// `half` must come from `packet`.
    pub fn run(
        &self,
        packet: &HandshakeInit<'_>,
        half: &HalfHandshake,
    ) -> Result<PreparedReply, WireGuardError> {
        self.run_with(packet, half, Ephemeral::generate)
    }

    // Calls `ephemeral` only for a valid initiation.
    fn run_with(
        &self,
        packet: &HandshakeInit<'_>,
        half: &HalfHandshake,
        ephemeral: impl FnOnce() -> Result<Ephemeral, WireGuardError>,
    ) -> Result<PreparedReply, WireGuardError> {
        let params = &*self.params;
        if !ct_eq(params.peer_static_public.as_bytes(), &half.peer_static) {
            return Err(WireGuardError::WrongKey);
        }
        let shared = params.shared()?;
        let mut hash_ = hash(&half.hash, packet.encrypted_static);
        let [ck, key] = &*kdf::<2>(&half.chaining_key, shared.as_bytes());
        let timestamp = open::<TIMESTAMP_LEN>(key, 0, packet.encrypted_timestamp, &hash_)?;
        let timestamp = Tai64N::parse(&timestamp);
        timestamp.newer(&self.last)?;
        hash_ = hash(&hash_, packet.encrypted_timestamp);
        // This peer must be allowed to use the type. Nothing is consumed yet.
        if !self.hybrid.accepts(Keyed::of(packet.kem.is_some())) {
            return Err(refused(packet.kem.is_some()));
        }
        let ek = match (packet.kem, &half.later) {
            (Some(sealed), Some(later)) => {
                let mut ek = pq::Field::copy(sealed);
                open_in_place(&later.key, 0, ek.bytes_mut(), &later.hash)?;
                Some(ek)
            }
            (None, None) => None,
            _ => return Err(WireGuardError::InvalidPacket),
        };
        let answer = ek
            .map(|ek| pq::answer(&ek.bytes()[..pq::EK_FIELD - 16]))
            .transpose()?;

        let Ephemeral { secret, public } = ephemeral()?;
        let peer_ephemeral = PublicKey::from(*packet.unencrypted_ephemeral);
        let mut message = [0u8; HANDSHAKE_RESP_SZ];
        message[..4].copy_from_slice(&type_word(HANDSHAKE_RESP, packet.retry && answer.is_some()));
        message[8..12].copy_from_slice(&packet.sender_idx.to_le_bytes());
        message[12..44].copy_from_slice(public.as_bytes());
        hash_ = hash(&hash_, public.as_bytes());
        let [ck] = &*kdf::<1>(ck, public.as_bytes());
        let mut ck = Zeroizing::new(*ck);
        let mut kem = None;
        let ee = dh(&secret, &peer_ephemeral)?;
        if let Some((shared, mut field)) = answer {
            let [next, key] = &*kdf::<2>(&ck, ee.as_bytes());
            seal_in_place(field.bytes_mut(), key, 0, &hash_)?;
            hash_ = hash(&hash_, field.bytes());
            *ck = kdf::<1>(next, &*shared)[0];
            kem = Some(field);
        } else {
            *ck = kdf::<1>(&ck, ee.as_bytes())[0];
        }
        let [ck] = &*kdf::<1>(&ck, dh(&secret, &params.peer_static_public)?.as_bytes());
        let [ck, temp2, key] = &*kdf::<3>(ck, &*params.preshared_key);
        hash_ = hash(&hash_, temp2);
        seal(&mut message[44..60], key, 0, &[], &hash_)?;
        let [temp2, temp3] = &*kdf::<2>(ck, &[]);
        Ok(PreparedReply {
            tunnel: self.tunnel,
            timestamp,
            peer_index: packet.sender_idx,
            message,
            kem,
            receiving: Zeroizing::new(*temp2),
            sending: Zeroizing::new(*temp3),
        })
    }
}

pub struct ResponseJob {
    params: Arc<NoiseParams>,
    tunnel: u32,
    local_index: u32,
    peer_index: u32,
    hash: Zeroizing<[u8; 32]>,
    chaining_key: Zeroizing<[u8; 32]>,
    ephemeral_private: StaticSecret,
    peer_ephemeral: [u8; 32],
    encrypted_nothing: [u8; 16],
    kem: Option<(pq::Seed, pq::Field)>,
}

fn refused(hybrid: bool) -> WireGuardError {
    if hybrid {
        WireGuardError::HybridRefused
    } else {
        WireGuardError::ClassicalRefused
    }
}

pub struct PreparedSession {
    tunnel: u32,
    local_index: u32,
    peer_index: u32,
    receiving: Zeroizing<[u8; 32]>,
    sending: Zeroizing<[u8; 32]>,
    keyed: Keyed,
}

impl ResponseJob {
    pub fn run(&self) -> Result<PreparedSession, WireGuardError> {
        let params = &*self.params;
        let eph = PublicKey::from(self.peer_ephemeral);
        let mut hash_ = hash(&*self.hash, eph.as_bytes());
        let [ck] = &*kdf::<1>(&self.chaining_key, eph.as_bytes());
        let mut ck = Zeroizing::new(*ck);
        let ee = dh(&self.ephemeral_private, &eph)?;
        if let Some((seed, sealed)) = &self.kem {
            let [next, key] = &*kdf::<2>(&ck, ee.as_bytes());
            let mut ct = pq::Field::copy(sealed.bytes());
            open_in_place(key, 0, ct.bytes_mut(), &hash_)?;
            hash_ = hash(&hash_, sealed.bytes());
            let shared = seed.open(&ct.bytes()[..pq::CT_FIELD - 16])?;
            *ck = kdf::<1>(next, &*shared)[0];
        } else {
            *ck = kdf::<1>(&ck, ee.as_bytes())[0];
        }
        let [ck] = &*kdf::<1>(&ck, dh(&params.static_private, &eph)?.as_bytes());
        let [ck, temp2, key] = &*kdf::<3>(ck, &*params.preshared_key);
        hash_ = hash(&hash_, temp2);
        open::<0>(key, 0, &self.encrypted_nothing, &hash_)?;
        let [temp2, temp3] = &*kdf::<2>(ck, &[]);
        Ok(PreparedSession {
            tunnel: self.tunnel,
            local_index: self.local_index,
            peer_index: self.peer_index,
            receiving: Zeroizing::new(*temp3),
            sending: Zeroizing::new(*temp2),
            keyed: Keyed::of(self.kem.is_some()),
        })
    }
}

impl PreparedSession {
    pub fn keyed(&self) -> Keyed {
        self.keyed
    }

    pub(super) fn local_index(&self) -> u32 {
        self.local_index
    }

    pub(super) fn session(&self, now: Clock, id: u32) -> Result<Session, WireGuardError> {
        Session::new(
            self.local_index,
            self.peer_index,
            &self.receiving,
            &self.sending,
            now,
            id,
        )
    }
}

macro_rules! opaque_debug {
    ($($name:ident),*) => {$(
        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )*};
}
opaque_debug!(
    Ephemeral,
    InitiationJob,
    PreparedInitiation,
    ReplyJob,
    PreparedReply,
    ResponseJob,
    PreparedSession,
    Handshake,
    HalfHandshake
);

#[derive(Default)]
struct Cookies {
    last_mac1: Option<[u8; 16]>,
    index: u32,
    write_cookie: Option<([u8; 16], Clock)>,
}

const COOKIE_EXPIRATION_TIME: Duration = Duration::from_secs(120);

pub(super) struct Handshake {
    params: Arc<NoiseParams>,
    identity: u32,
    next_index: u32,
    // A delayed response to the previous initiation is still accepted.
    previous: State,
    state: State,
    preparing: Option<Preparing>,
    token: u32,
    cookies: Cookies,
    last_handshake_timestamp: Tai64N,
    stamper: Stamper,
    hybrid: Hybrid,
}

#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct HalfHandshake {
    hash: [u8; 32],
    chaining_key: [u8; 32],
    peer_static: [u8; 32],
    later: Option<pq::Later>,
}

impl HalfHandshake {
    pub fn peer_static_public(&self) -> [u8; 32] {
        self.peer_static
    }
}

pub fn parse_handshake_anon(
    static_private: &StaticSecret,
    static_public: &PublicKey,
    packet: &HandshakeInit<'_>,
) -> Result<HalfHandshake, WireGuardError> {
    let (ck, hash_) = initial(packet.kem.is_some());
    let mut hash_ = hash(hash_, static_public.as_bytes());
    hash_ = hash(&hash_, packet.unencrypted_ephemeral);
    let [ck] = &*kdf::<1>(ck, packet.unencrypted_ephemeral);
    let shared = dh(
        static_private,
        &PublicKey::from(*packet.unencrypted_ephemeral),
    )?;
    let [ck, key] = &*kdf::<2>(ck, shared.as_bytes());
    let mut later = None;
    if let Some(kem) = packet.kem {
        later = Some(pq::Later {
            key: *key,
            hash: hash_,
        });
        hash_ = hash(&hash_, kem);
    }
    let nonce = u64::from(later.is_some());
    let peer_static = open::<32>(key, nonce, packet.encrypted_static, &hash_)?;
    Ok(HalfHandshake {
        hash: hash_,
        chaining_key: *ck,
        peer_static,
        later,
    })
}

impl Handshake {
    pub(super) fn new(
        static_private: &StaticSecret,
        static_public: &PublicKey,
        peer_static_public: &PublicKey,
        index: u32,
        preshared_key: Option<[u8; 32]>,
    ) -> Self {
        Self {
            params: Arc::new(NoiseParams {
                static_public: *static_public,
                static_private: static_private.clone(),
                peer_static_public: *peer_static_public,
                static_shared: OnceLock::new(),
                mac1_key: mac1_key(peer_static_public),
                cookie_key: cookie_key(peer_static_public),
                preshared_key: Zeroizing::new(preshared_key.unwrap_or([0; 32])),
            }),
            identity: next_identity(),
            next_index: index,
            previous: State::None,
            state: State::None,
            preparing: None,
            token: 0,
            cookies: Cookies::default(),
            last_handshake_timestamp: Tai64N { secs: 0, nano: 0 },
            stamper: Stamper {
                last: Duration::ZERO,
            },
            hybrid: Hybrid::default(),
        }
    }

    pub(super) fn is_in_progress(&self) -> bool {
        self.preparing.is_some() || !matches!(self.state, State::None | State::Expired)
    }

    /// When the pending initiation was sent, or its build began, and the retry jitter.
    pub(super) fn timer(&self) -> Option<(Clock, Duration)> {
        if let Some(p) = &self.preparing {
            return Some((p.since, p.jitter));
        }
        match self.state {
            State::InitSent(InitSent {
                time_sent, jitter, ..
            }) => Some((time_sent, jitter)),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(super) fn inc_index_for_test(&mut self) -> u32 {
        self.inc_index(None)
    }

    pub(super) fn set_expired(&mut self) {
        self.previous = State::Expired;
        self.state = State::Expired;
        self.preparing = None;
    }

    pub(super) fn is_expired(&self) -> bool {
        matches!(self.state, State::Expired)
    }

    pub(super) fn has_previous_initiation(&self) -> bool {
        matches!(self.previous, State::InitSent(_))
    }

    pub(super) fn memory(&self) -> HandshakeMemory {
        HandshakeMemory {
            received: self.last_handshake_timestamp,
            stamper: self.stamper,
            hybrid: self.hybrid,
        }
    }

    pub(super) fn restore(&mut self, memory: HandshakeMemory) {
        if memory.received > self.last_handshake_timestamp {
            self.last_handshake_timestamp = memory.received;
        }
        self.stamper.last = self.stamper.last.max(memory.stamper.last);
        if memory.hybrid.requires() {
            self.hybrid = memory.hybrid;
        }
    }

    #[cfg(test)]
    pub(super) fn static_public(&self) -> PublicKey {
        self.params.static_public
    }

    pub(super) fn set_hybrid(&mut self, hybrid: Hybrid) {
        self.hybrid = hybrid;
    }

    pub(super) fn hybrid(&self) -> Hybrid {
        self.hybrid
    }

    /// Ends an attempt; a late response to it still counts.
    pub(super) fn abandon(&mut self) {
        self.preparing = None;
        if matches!(self.state, State::InitSent(_)) {
            self.previous = std::mem::replace(&mut self.state, State::None);
        }
    }

    // 24 bits of peer index, 8 bits of cyclic session index. `avoid` is a
    // session slot (index modulo 8) that must not be handed out.
    fn inc_index(&mut self, avoid: Option<usize>) -> u32 {
        loop {
            let index = self.next_index;
            self.next_index = (index & !0xff) | u32::from((index as u8).wrapping_add(1));
            let slot = self.next_index as usize % super::N_SESSIONS;
            if avoid != Some(slot) {
                return self.next_index;
            }
        }
    }

    pub(super) fn open(&self, packet: &HandshakeInit<'_>) -> Result<HalfHandshake, WireGuardError> {
        parse_handshake_anon(
            &self.params.static_private,
            &self.params.static_public,
            packet,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn receive_initiation_with<'a>(
        &mut self,
        now: Clock,
        packet: &HandshakeInit<'_>,
        half: &HalfHandshake,
        dst: &'a mut [u8],
        id: u32,
        avoid: usize,
    ) -> Result<(&'a mut [u8], Session), WireGuardError> {
        let len = if packet.kem.is_some() {
            HYBRID_RESP_SZ
        } else {
            HANDSHAKE_RESP_SZ
        };
        if dst.len() < len {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        let prepared = self.begin_reply().run(packet, half)?;
        self.finish_reply(now, &prepared, dst, id, avoid)
    }

    pub(super) fn begin_reply(&self) -> ReplyJob {
        ReplyJob {
            params: Arc::clone(&self.params),
            tunnel: self.identity,
            last: self.last_handshake_timestamp,
            hybrid: self.hybrid,
        }
    }

    /// Commits a built response. Repeats the replay check here, where it is atomic with accepting
    /// the timestamp.
    pub(super) fn finish_reply<'a>(
        &mut self,
        now: Clock,
        prepared: &PreparedReply,
        dst: &'a mut [u8],
        id: u32,
        avoid: usize,
    ) -> Result<(&'a mut [u8], Session), WireGuardError> {
        if prepared.tunnel != self.identity {
            return Err(WireGuardError::UnexpectedPacket);
        }
        prepared.timestamp.newer(&self.last_handshake_timestamp)?;
        self.accepts(prepared.keyed())?;
        let dst = splice(dst, &prepared.message, RESP_KEM, prepared.kem.as_ref())?;
        let local_index = self.inc_index(Some(avoid));
        // An index is spent either way; nothing else changes unless the session is built.
        let session = Session::new(
            local_index,
            prepared.peer_index,
            &prepared.receiving,
            &prepared.sending,
            now,
            id,
        )?;
        dst[4..8].copy_from_slice(&local_index.to_le_bytes());
        self.last_handshake_timestamp = prepared.timestamp;
        self.previous = std::mem::replace(&mut self.state, State::None);
        // The peer's handshake wins over one of ours not sent yet.
        self.preparing = None;
        Ok((self.append_mac1_and_mac2(now, local_index, dst), session))
    }

    pub(super) fn accepts(&self, keyed: Keyed) -> Result<(), WireGuardError> {
        if self.hybrid.accepts(keyed) {
            Ok(())
        } else {
            Err(refused(keyed == Keyed::Hybrid))
        }
    }

    fn awaited(&self, local_index: u32) -> Option<&InitSent> {
        match (&self.state, &self.previous) {
            (State::InitSent(s), _) | (_, State::InitSent(s)) if s.local_index == local_index => {
                Some(s)
            }
            _ => None,
        }
    }

    pub(super) fn begin_response(
        &self,
        packet: &HandshakeResponse<'_>,
    ) -> Result<ResponseJob, WireGuardError> {
        let state = self
            .awaited(packet.receiver_idx)
            .ok_or(WireGuardError::UnexpectedPacket)?;
        let kem = match (&state.seed, packet.kem) {
            (Some(seed), Some(field)) => Some((seed.clone(), pq::Field::copy(field))),
            (None, None) => None,
            _ => return Err(refused(packet.kem.is_some())),
        };
        self.accepts(Keyed::of(kem.is_some()))?;
        Ok(ResponseJob {
            params: Arc::clone(&self.params),
            tunnel: self.identity,
            local_index: state.local_index,
            peer_index: packet.sender_idx,
            hash: state.hash.clone(),
            chaining_key: state.chaining_key.clone(),
            ephemeral_private: state.ephemeral_private.clone(),
            peer_ephemeral: *packet.unencrypted_ephemeral,
            encrypted_nothing: packet
                .encrypted_nothing
                .try_into()
                .map_err(|_| WireGuardError::InvalidPacket)?,
            kem,
        })
    }

    pub(super) fn awaits(&self, prepared: &PreparedSession) -> bool {
        prepared.tunnel == self.identity && self.awaited(prepared.local_index).is_some()
    }

    pub(super) fn responded(&mut self, local_index: u32) {
        if matches!(&self.state, State::InitSent(s) if s.local_index == local_index) {
            self.state = State::None;
        }
        self.previous = State::None;
        self.preparing = None;
    }

    pub(super) fn receive_cookie_reply(
        &mut self,
        now: Clock,
        packet: &PacketCookieReply<'_>,
    ) -> Result<(), WireGuardError> {
        let mac1 = self
            .cookies
            .last_mac1
            .ok_or(WireGuardError::UnexpectedPacket)?;
        if packet.receiver_idx != self.cookies.index {
            return Err(WireGuardError::WrongIndex);
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(packet.encrypted_cookie);
        let plain = xchacha::open_in_place(&self.params.cookie_key, packet.nonce, &mac1, &mut buf)
            .map_err(|_| WireGuardError::InvalidAeadTag)?;
        let cookie = plain
            .try_into()
            .map_err(|_| WireGuardError::InvalidPacket)?;
        self.cookies.write_cookie = Some((cookie, now));
        Ok(())
    }

    fn append_mac1_and_mac2<'a>(
        &mut self,
        now: Clock,
        local_index: u32,
        dst: &'a mut [u8],
    ) -> &'a mut [u8] {
        let mac1_off = dst.len() - 32;
        let mac2_off = dst.len() - 16;
        let mac1 = blake2s::mac16(&self.params.mac1_key, &[&dst[..mac1_off]]);
        dst[mac1_off..mac2_off].copy_from_slice(&mac1);
        let mac2 = match self.cookies.write_cookie {
            Some((cookie, at)) if now.duration_since(at) < COOKIE_EXPIRATION_TIME => {
                blake2s::mac16(&cookie, &[&dst[..mac2_off]])
            }
            _ => [0; 16],
        };
        dst[mac2_off..].copy_from_slice(&mac2);
        self.cookies.index = local_index;
        self.cookies.last_mac1 = Some(mac1);
        dst
    }

    pub(super) fn format_initiation_with<'a>(
        &mut self,
        now: Clock,
        dst: &'a mut [u8],
        avoid: usize,
    ) -> Result<&'a mut [u8], WireGuardError> {
        let len = if self.hybrid.initiates() {
            HYBRID_INIT_SZ
        } else {
            HANDSHAKE_INIT_SZ
        };
        if dst.len() < len {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        let expired = self.is_expired();
        let built = self.begin_initiation(now).and_then(|job| job.run());
        match built {
            Ok(prepared) => self.finish_initiation(now, &prepared, dst, avoid),
            Err(e) => {
                self.preparing = None;
                if expired {
                    self.state = State::Expired;
                }
                Err(e)
            }
        }
    }

    pub(super) fn begin_initiation(&mut self, now: Clock) -> Result<InitiationJob, WireGuardError> {
        // The job derives `static_shared`; None is a low-order key. A failure here also ends an
        // earlier build.
        if matches!(self.params.static_shared.get(), Some(None)) {
            self.preparing = None;
            return Err(WireGuardError::WrongKey);
        }
        let mut j = [0u8; 2];
        if random::fill(&mut j).is_err() {
            self.preparing = None;
            return Err(WireGuardError::Random);
        }
        let jitter = Duration::from_millis(u64::from(u16::from_le_bytes(j) % 334));
        self.token = self.token.wrapping_add(1);
        self.preparing = Some(Preparing {
            token: self.token,
            since: now,
            jitter,
        });
        // The retry timer must run for a build that never comes back.
        if self.is_expired() {
            self.state = State::None;
        }
        Ok(InitiationJob {
            params: Arc::clone(&self.params),
            stamp: self.stamper.stamp(),
            token: self.token,
            tunnel: self.identity,
            hybrid: self.hybrid.initiates(),
            retry: matches!(self.state, State::InitSent(_)),
            #[cfg(test)]
            broken: false,
        })
    }

    /// Commits a built initiation unless a newer one, a response or a peer initiation replaced it.
    pub(super) fn finish_initiation<'a>(
        &mut self,
        now: Clock,
        prepared: &PreparedInitiation,
        dst: &'a mut [u8],
        avoid: usize,
    ) -> Result<&'a mut [u8], WireGuardError> {
        let jitter = match &self.preparing {
            Some(p) if p.token == prepared.token && prepared.tunnel == self.identity => p.jitter,
            _ => return Err(WireGuardError::UnexpectedPacket),
        };
        let dst = splice(dst, &prepared.message, INIT_KEM, prepared.kem.as_ref())?;
        self.preparing = None;
        let local_index = self.inc_index(Some(avoid));
        dst[4..8].copy_from_slice(&local_index.to_le_bytes());
        self.previous = std::mem::replace(
            &mut self.state,
            State::InitSent(InitSent {
                local_index,
                chaining_key: prepared.chaining_key.clone(),
                hash: prepared.hash.clone(),
                ephemeral_private: prepared.ephemeral_private.clone(),
                seed: prepared.seed.clone(),
                time_sent: now,
                jitter,
            }),
        );
        Ok(self.append_mac1_and_mac2(now, local_index, dst))
    }
}

#[cfg(test)]
mod kat;
