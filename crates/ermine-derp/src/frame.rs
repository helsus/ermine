//! DERP v2 frame codec: `type u8 | len u32 BE | payload` (tailscale derp/derp.go).
use ermine_crypto::keys::{ExportableKey, NodePrivateKey};
use ermine_crypto::salsa20::SecretBox;
use ermine_crypto::x25519::{PublicKey, StaticSecret};

pub(super) const SERVER_KEY: u8 = 0x01;
pub(super) const CLIENT_INFO: u8 = 0x02;
pub(super) const SERVER_INFO: u8 = 0x03;
pub(super) const SEND_PACKET: u8 = 0x04;
pub(super) const RECV_PACKET: u8 = 0x05;
#[cfg(test)] // Ignored on receipt.
pub(super) const KEEP_ALIVE: u8 = 0x06;
pub(super) const NOTE_PREFERRED: u8 = 0x07;
pub(super) const PEER_GONE: u8 = 0x08;
pub(super) const PING: u8 = 0x12;
pub(super) const PONG: u8 = 0x13;
pub(super) const HEALTH: u8 = 0x14;
pub(super) const RESTARTING: u8 = 0x15;
pub(super) const MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
pub(super) const MAX_FRAME: usize = 64 * 1024 + 32;
pub(super) const HEADER: usize = 5;
const NONCE: usize = 24;
const TAG: usize = 16;
// Go marshals ClientInfo{Version: 2, CanAckPings: true}; CanAckPings has no JSON tag.
const CLIENT_JSON: &[u8] = br#"{"version":2,"CanAckPings":true}"#;

pub(super) fn parse(bytes: &[u8]) -> Option<(u8, &[u8], usize)> {
    let len = declared_len(bytes)?;
    if len > MAX_FRAME {
        return None;
    }
    let payload = bytes.get(HEADER..HEADER + len)?;
    Some((bytes[0], payload, HEADER + len))
}

pub(super) fn declared_len(bytes: &[u8]) -> Option<usize> {
    let h = bytes.get(..HEADER)?;
    usize::try_from(u32::from_be_bytes([h[1], h[2], h[3], h[4]])).ok()
}

pub(super) fn header(kind: u8, len: usize) -> [u8; HEADER] {
    let len = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
    [kind, len[0], len[1], len[2], len[3]]
}

pub(super) fn push(out: &mut Vec<u8>, kind: u8, parts: &[&[u8]]) {
    let len = parts.iter().map(|p| p.len()).sum();
    out.extend_from_slice(&header(kind, len));
    for part in parts {
        out.extend_from_slice(part);
    }
}

pub(super) fn server_key(payload: &[u8]) -> Option<[u8; 32]> {
    if payload.len() < 40 || &payload[..8] != MAGIC {
        return None;
    }
    payload[8..40].try_into().ok()
}

fn cipher(private: &NodePrivateKey, server: &[u8; 32]) -> Option<SecretBox> {
    SecretBox::from_dh(
        &StaticSecret::from(*private.bytes()),
        &PublicKey::from(*server),
    )
}

pub(super) fn client_info(
    private: &NodePrivateKey,
    server: &[u8; 32],
    nonce: [u8; NONCE],
) -> Option<Vec<u8>> {
    let mut sealed = CLIENT_JSON.to_vec();
    let tag = cipher(private, server)?.seal_detached(&nonce, &mut sealed);
    let mut out = Vec::with_capacity(HEADER + 32 + NONCE + TAG + sealed.len());
    push(
        &mut out,
        CLIENT_INFO,
        &[private.public_key().bytes(), &nonce, &tag, &sealed],
    );
    Some(out)
}

pub(super) fn server_info(
    private: &NodePrivateKey,
    server: &[u8; 32],
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() < NONCE + TAG {
        return None;
    }
    let (nonce, rest) = payload.split_at(NONCE);
    let (tag, body) = rest.split_at(TAG);
    let mut plain = body.to_vec();
    cipher(private, server)?
        .open_detached(nonce.try_into().ok()?, &mut plain, tag.try_into().ok()?)
        .ok()?;
    Some(plain)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use ermine_crypto::keys::Export;

    pub(crate) use ermine_crypto::tests::hex;

    pub(crate) fn private(b: u8) -> NodePrivateKey {
        Export::<NodePrivateKey>::from_bytes([b; 32]).import()
    }

    // Vectors from libsodium (PyNaCl Box.encrypt); layout per derp_client.go sendClientKey.
    const CLIENT_INFO_VECTOR: &str = "0200000068a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209030303030303030303030303030303030303030303030303e7b00139777df0c828b9b7fc70d6759a9809096a596553c14a221c455688839aa41bc3de387d64832579893200101f4e";
    const SERVER_INFO_VECTOR: &str = "040404040404040404040404040404040404040404040404311240fe8e4dcb463940b69e7fa72e9f5e7d8d056324f186e7165c1bf5";
    const SERVER_PUBLIC: &str = "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59";

    #[test]
    fn client_info_matches_libsodium() {
        let server: [u8; 32] = hex(SERVER_PUBLIC).try_into().unwrap_or([0; 32]);
        assert_eq!(*private(2).public_key().bytes(), server);
        let frame = client_info(&private(1), &server, [3; 24]);
        assert_eq!(frame, Some(hex(CLIENT_INFO_VECTOR)));
    }

    #[test]
    fn server_info_opens_libsodium_box() {
        let server: [u8; 32] = hex(SERVER_PUBLIC).try_into().unwrap_or([0; 32]);
        let payload = hex(SERVER_INFO_VECTOR);
        assert_eq!(
            server_info(&private(1), &server, &payload).as_deref(),
            Some(&br#"{"version":2}"#[..])
        );
        let mut bad = payload.clone();
        bad[30] ^= 1;
        assert!(server_info(&private(1), &server, &bad).is_none());
        assert!(server_info(&private(1), &server, &payload[..39]).is_none());
    }

    #[test]
    fn codec_round_trip_and_partial() {
        let mut out = Vec::new();
        push(&mut out, SEND_PACKET, &[&[9; 32], b"hello"]);
        assert_eq!(&out[..5], &[4, 0, 0, 0, 37]);
        push(&mut out, KEEP_ALIVE, &[]);
        let (kind, payload, used) = parse(&out).unwrap_or((0, &[], 0));
        assert_eq!((kind, payload.len(), used), (SEND_PACKET, 37, 42));
        assert_eq!(parse(&out[used..]), Some((KEEP_ALIVE, &[][..], 5)));
        assert_eq!(parse(&out[..41]), None);
        assert_eq!(parse(&out[..4]), None);
        assert_eq!(declared_len(&[0x15, 0, 1, 0, 0]), Some(65536));
        let mut key = MAGIC.to_vec();
        key.extend_from_slice(&[7; 32]);
        assert_eq!(server_key(&key), Some([7; 32]));
        key[0] = b'X';
        assert_eq!(server_key(&key), None);
    }

    #[test]
    fn codec_rejects_oversize_and_unrepresentable_frames() {
        let mut largest = header(RECV_PACKET, MAX_FRAME).to_vec();
        largest.resize(HEADER + MAX_FRAME, 0);
        assert_eq!(
            parse(&largest).map(|(_, p, n)| (p.len(), n)),
            Some((MAX_FRAME, largest.len()))
        );
        for len in [
            MAX_FRAME + 1,
            usize::try_from(u32::MAX).unwrap_or(usize::MAX),
        ] {
            let mut bytes = header(RECV_PACKET, len).to_vec();
            assert!(parse(&bytes).is_none());
            if len == MAX_FRAME + 1 {
                bytes.resize(HEADER + len, 0);
                assert!(parse(&bytes).is_none());
            }
        }
    }
}
