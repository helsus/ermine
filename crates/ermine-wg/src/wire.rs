//! WireGuard message layouts and parsing.
use super::WireGuardError;
use super::pq::{CT_FIELD, EK_FIELD, Keyed};

pub(super) const HANDSHAKE_INIT: u32 = 1;
pub(super) const HANDSHAKE_RESP: u32 = 2;
pub(super) const COOKIE_REPLY: u32 = 3;
pub(super) const DATA: u32 = 4;

pub(super) const HANDSHAKE_INIT_SZ: usize = 148;
pub(super) const HANDSHAKE_RESP_SZ: usize = 92;
pub(super) const HYBRID_INIT_SZ: usize = HANDSHAKE_INIT_SZ + EK_FIELD;
pub(super) const HYBRID_RESP_SZ: usize = HANDSHAKE_RESP_SZ + CT_FIELD;
pub(super) const INIT_KEM: usize = 40;
pub(super) const RESP_KEM: usize = 44;
// In the type word of hybrid handshake messages: a retransmission, or the answer to one.
pub(super) const RETRY: u32 = 1 << 31;
pub(super) const COOKIE_REPLY_SZ: usize = 64;
pub(super) const DATA_OVERHEAD_SZ: usize = 32;

#[derive(Debug)]
pub struct HandshakeInit<'a> {
    pub(super) sender_idx: u32,
    pub(super) unencrypted_ephemeral: &'a [u8; 32],
    pub(super) encrypted_static: &'a [u8],
    pub(super) encrypted_timestamp: &'a [u8],
    pub(super) kem: Option<&'a [u8; EK_FIELD]>,
    pub(super) retry: bool,
}

impl HandshakeInit<'_> {
    pub fn keyed(&self) -> Keyed {
        Keyed::of(self.kem.is_some())
    }
}

#[derive(Debug)]
pub struct HandshakeResponse<'a> {
    pub(super) sender_idx: u32,
    pub receiver_idx: u32,
    pub(super) unencrypted_ephemeral: &'a [u8; 32],
    pub(super) encrypted_nothing: &'a [u8],
    pub(super) kem: Option<&'a [u8; CT_FIELD]>,
}

#[derive(Debug)]
pub struct PacketCookieReply<'a> {
    pub receiver_idx: u32,
    pub(super) nonce: &'a [u8; 24],
    pub(super) encrypted_cookie: &'a [u8],
}

#[derive(Debug)]
pub struct PacketData<'a> {
    pub receiver_idx: u32,
    pub(super) counter: u64,
    pub(super) encrypted_encapsulated_packet: &'a [u8],
}

#[derive(Debug)]
pub enum Packet<'a> {
    HandshakeInit(HandshakeInit<'a>),
    HandshakeResponse(HandshakeResponse<'a>),
    PacketCookieReply(PacketCookieReply<'a>),
    PacketData(PacketData<'a>),
}

fn le32(b: &[u8], at: usize) -> Result<u32, WireGuardError> {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(WireGuardError::InvalidPacket)
}

fn array<const N: usize>(b: &[u8], at: usize) -> Result<&[u8; N], WireGuardError> {
    b.get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(WireGuardError::InvalidPacket)
}

/// Retry marker; a hint only, nothing authenticates it.
pub fn is_retry(datagram: &[u8]) -> bool {
    le32(datagram, 0).is_ok_and(|kind| {
        kind & RETRY != 0 && matches!(kind & !RETRY, HANDSHAKE_INIT | HANDSHAKE_RESP)
    })
}

fn init(src: &[u8], retry: bool, field: usize) -> Result<HandshakeInit<'_>, WireGuardError> {
    let rest = INIT_KEM + field;
    Ok(HandshakeInit {
        sender_idx: le32(src, 4)?,
        unencrypted_ephemeral: array(src, 8)?,
        encrypted_static: &src[rest..rest + 48],
        encrypted_timestamp: &src[rest + 48..rest + 76],
        kem: src.get(INIT_KEM..rest).and_then(|f| f.try_into().ok()),
        retry,
    })
}

fn response(src: &[u8], field: usize) -> Result<HandshakeResponse<'_>, WireGuardError> {
    let rest = RESP_KEM + field;
    Ok(HandshakeResponse {
        sender_idx: le32(src, 4)?,
        receiver_idx: le32(src, 8)?,
        unencrypted_ephemeral: array(src, 12)?,
        encrypted_nothing: &src[rest..rest + 16],
        kem: src.get(RESP_KEM..rest).and_then(|f| f.try_into().ok()),
    })
}

pub fn parse_incoming(src: &[u8]) -> Result<Packet<'_>, WireGuardError> {
    let word = le32(src, 0)?;
    let retry = is_retry(src);
    let kind = if retry { word & !RETRY } else { word };
    Ok(match (kind, src.len()) {
        (HANDSHAKE_INIT, HANDSHAKE_INIT_SZ) => Packet::HandshakeInit(init(src, retry, 0)?),
        (HANDSHAKE_INIT, HYBRID_INIT_SZ) => Packet::HandshakeInit(init(src, retry, EK_FIELD)?),
        (HANDSHAKE_RESP, HANDSHAKE_RESP_SZ) => Packet::HandshakeResponse(response(src, 0)?),
        (HANDSHAKE_RESP, HYBRID_RESP_SZ) => Packet::HandshakeResponse(response(src, CT_FIELD)?),
        (COOKIE_REPLY, COOKIE_REPLY_SZ) => Packet::PacketCookieReply(PacketCookieReply {
            receiver_idx: le32(src, 4)?,
            nonce: array(src, 8)?,
            encrypted_cookie: &src[32..64],
        }),
        (DATA, DATA_OVERHEAD_SZ..) => Packet::PacketData(PacketData {
            receiver_idx: le32(src, 4)?,
            counter: u64::from_le_bytes(*array(src, 8)?),
            encrypted_encapsulated_packet: &src[16..],
        }),
        _ => return Err(WireGuardError::InvalidPacket),
    })
}
