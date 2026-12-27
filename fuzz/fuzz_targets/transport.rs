#![no_main]
#![forbid(unsafe_code)]
use ermine_crypto::x25519::{PublicKey, StaticSecret};
use ermine_wg::{Clock, RateLimiter, Session, Tunn, TunnResult, WireGuardError};
use std::sync::{Arc, Mutex, OnceLock};

// The responder derives its keys first, so near REJECT_AFTER_TIME a seal can outlive the peer's
// open. A clock frozen at setup keeps both sessions live.
type State = (Arc<Session>, Arc<Session>, Clock, Mutex<Tunn>);
fn sessions() -> &'static State {
    static PAIR: OnceLock<State> = OnceLock::new();
    PAIR.get_or_init(|| {
        let ka = StaticSecret::from([1; 32]);
        let kb = StaticSecret::from([2; 32]);
        let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
        let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
        let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
        let (mut la, mut lb) = (RateLimiter::new(&pa, 100), RateLimiter::new(&pb, 100));
        let now = Clock::now();
        let mut x = [0; 2048];
        let mut y = [0; 2048];
        let TunnResult::WriteToNetwork(init) = a.format_handshake_initiation(now, &mut x, false)
        else {
            panic!("init")
        };
        let TunnResult::WriteToNetwork(response) = b.decapsulate(now, &mut lb, None, init, &mut y)
        else {
            panic!("response")
        };
        let TunnResult::WriteToNetwork(keepalive) =
            a.decapsulate(now, &mut la, None, response, &mut x)
        else {
            panic!("keepalive")
        };
        assert!(matches!(
            b.decapsulate(now, &mut lb, None, keepalive, &mut y),
            TunnResult::Done
        ));
        let sender = a.transport_sender_ref_at(now).unwrap().clone();
        let receiver = b
            .transport_receiver_ref_at(now, 512)
            .or_else(|| b.transport_receiver_ref_at(now, 513))
            .unwrap()
            .clone();
        (sender, receiver, now, Mutex::new(b))
    })
}
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.len() > 2000 {
        return;
    }
    let (a, b, clock, tunnel) = sessions();
    let clock = *clock;
    let mut wire = [0; 2048];
    wire[..data.len()].copy_from_slice(data);
    let _ = b.open_unowned_at(clock, &mut wire[..data.len()]);
    wire[16..16 + data.len()].copy_from_slice(data);
    let Ok(ticket) = a.reserve_unowned_at(clock, 1280) else {
        return;
    };
    let Ok(sealed) = ticket.seal_receipt_at(a, clock, &mut wire, data.len()) else {
        return;
    };
    let len = sealed.wire_len();
    let mut bad = wire;
    bad[len - 1] ^= 1;
    assert!(b.open_unowned_at(clock, &mut bad[..len]).is_err());
    let mut replay = wire;
    let mut tunnel = tunnel.lock().unwrap();
    let opened = b.open_unowned_at(clock, &mut wire[..len]).unwrap();
    // The payload may not be an IP packet; only the replay commit matters.
    let first = tunnel.transport_received_unowned_at(clock, b, opened, &mut wire[16..len]);
    assert!(!matches!(
        first,
        TunnResult::Err(WireGuardError::DuplicateCounter | WireGuardError::InvalidCounter)
    ));
    let opened = b.open_unowned_at(clock, &mut replay[..len]).unwrap();
    assert!(matches!(
        tunnel.transport_received_unowned_at(clock, b, opened, &mut replay[16..len]),
        TunnResult::Err(WireGuardError::DuplicateCounter)
    ));
});
