#![no_main]
#![forbid(unsafe_code)]
use ermine_crypto::x25519::{PublicKey, StaticSecret};
use ermine_wg::{Clock, Packet, RateLimiter, Tunn, TunnResult, is_retry, parse_incoming};

fn tunnel(own: u8, peer: u8) -> (Tunn, RateLimiter) {
    let private = StaticSecret::from([own; 32]);
    let public = PublicKey::from(&private);
    let peer = PublicKey::from(&StaticSecret::from([peer; 32]));
    let tunnel = Tunn::new(&private, &public, &peer, None, None, u32::from(own));
    (tunnel, RateLimiter::new(&public, 1000))
}

// Byte 0 picks the case, the next three an edit; the rest is a datagram as it is.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [case, at_hi, at_lo, xor, rest @ ..] = data else {
        return;
    };
    // The lengths of a classical and of a hybrid message.
    match parse_incoming(rest) {
        Ok(Packet::HandshakeInit(_)) => assert!(matches!(rest.len(), 148 | 1348)),
        Ok(Packet::HandshakeResponse(_)) => assert!(matches!(rest.len(), 92 | 1196)),
        _ => {}
    }
    let _ = is_retry(rest);
    let (mut a, mut la) = tunnel(1, 2);
    let (mut b, mut lb) = tunnel(2, 1);
    let now = Clock::now();
    let (mut x, mut y) = ([0; 2048], [0; 2048]);
    if rest.len() <= 2000 {
        let _ = b.decapsulate(now, &mut lb, None, rest, &mut y);
    }
    let TunnResult::WriteToNetwork(init) = a.format_handshake_initiation(now, &mut x, true) else {
        panic!("initiation");
    };
    assert_eq!(init.len(), 148);
    // One edited byte in either message: no session, and no panic.
    let at = usize::from(u16::from_be_bytes([*at_hi, *at_lo]));
    let edit = |bytes: &mut [u8]| {
        // MAC2 is not checked without load.
        let at = at % (bytes.len() - 16);
        bytes[at] ^= xor;
    };
    if case & 16 != 0 {
        edit(init);
    }
    let TunnResult::WriteToNetwork(response) = b.decapsulate(now, &mut lb, None, init, &mut y)
    else {
        return;
    };
    let untouched = case & 16 == 0 || *xor == 0;
    if case & 32 != 0 {
        edit(response);
    }
    let reply = a.decapsulate(now, &mut la, None, response, &mut x);
    if matches!(reply, TunnResult::WriteToNetwork(_)) {
        assert!(untouched && (case & 32 == 0 || *xor == 0));
    }
});
