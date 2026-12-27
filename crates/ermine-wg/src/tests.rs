#![allow(clippy::many_single_char_names, clippy::similar_names)]
use super::handshake::Stamper;
use super::session::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME, ReplayWindow};
use super::timers::REKEY_TIMEOUT;
use super::*;
use std::time::Duration;

const SECOND: Duration = Duration::from_secs(1);

fn keys(a: u8, b: u8) -> (StaticSecret, PublicKey, StaticSecret, PublicKey) {
    let (ka, kb) = (StaticSecret::from([a; 32]), StaticSecret::from([b; 32]));
    let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
    (ka, pa, kb, pb)
}

fn ip_packet(len: usize) -> Vec<u8> {
    let mut p = vec![0; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(len).unwrap_or(0).to_be_bytes());
    p[12..16].copy_from_slice(&[100, 64, 0, 1]);
    p[16..20].copy_from_slice(&[100, 64, 0, 2]);
    p
}

struct Side {
    tun: Tunn,
    limiter: RateLimiter,
}

fn pair_with(keepalive: Option<u16>) -> (Side, Side) {
    pair_at(keepalive, Clock::now())
}

// Handshaken at `now`, so timer tests measure from the handshake itself.
fn pair_at(keepalive: Option<u16>, now: Clock) -> (Side, Side) {
    let (mut a, mut b) = sides(keepalive, 1);
    handshake_at(&mut a, &mut b, now);
    (a, b)
}

// Keys 1 and 2, session indexes `index` and `index + 1`.
fn sides(keepalive: Option<u16>, index: u32) -> (Side, Side) {
    let (ka, pa, kb, pb) = keys(1, 2);
    let a = Side {
        tun: Tunn::new(&ka, &pa, &pb, None, keepalive, index),
        limiter: RateLimiter::new(&pa, 100),
    };
    let b = Side {
        tun: Tunn::new(&kb, &pb, &pa, None, None, index + 1),
        limiter: RateLimiter::new(&pb, 100),
    };
    (a, b)
}

fn handshake(a: &mut Side, b: &mut Side) {
    handshake_at(a, b, Clock::now());
}

fn handshake_at(a: &mut Side, b: &mut Side, now: Clock) {
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let init = network(a.tun.format_handshake_initiation(now, &mut x, true));
    let resp = network(b.tun.decapsulate(now, &mut b.limiter, None, init, &mut y));
    let ka = network(a.tun.decapsulate(now, &mut a.limiter, None, resp, &mut x));
    assert!(matches!(
        b.tun.decapsulate(now, &mut b.limiter, None, ka, &mut y),
        TunnResult::Done
    ));
}

fn send(from: &mut Side, to: &mut Side, now: Clock, packet: &[u8]) -> Vec<u8> {
    let mut wire = [0; 2048];
    let bytes = network(from.tun.encapsulate(now, packet, &mut wire)).to_vec();
    let mut out = [0; 2048];
    match to
        .tun
        .decapsulate(now, &mut to.limiter, None, &bytes, &mut out)
    {
        TunnResult::WriteToTunnel(p) => assert_eq!(p, packet),
        TunnResult::Done => assert_eq!(packet.len(), 0),
        other => panic!("decapsulate: {other:?}"),
    }
    bytes
}

#[test]
fn replay_window_edges() {
    const N_BITS: u64 = 8192;
    let mut c = ReplayWindow::default();
    assert!(c.mark_did_receive(0).is_ok());
    assert!(c.mark_did_receive(0).is_err());
    assert!(c.mark_did_receive(1).is_ok());
    assert!(c.mark_did_receive(63).is_ok());
    assert!(c.mark_did_receive(63).is_err());
    assert!(c.mark_did_receive(15).is_ok());
    assert!(c.mark_did_receive(15).is_err());
    for i in 64..N_BITS + 128 {
        assert!(c.mark_did_receive(i).is_ok());
        assert!(c.mark_did_receive(i).is_err());
    }
    assert!(c.mark_did_receive(N_BITS * 3).is_ok());
    for i in 0..=N_BITS * 2 {
        assert_eq!(c.will_accept(i), Err(WireGuardError::InvalidCounter));
    }
    for i in N_BITS * 2 + 1..N_BITS * 3 {
        assert!(c.will_accept(i).is_ok());
    }
    assert_eq!(
        c.will_accept(N_BITS * 3),
        Err(WireGuardError::DuplicateCounter)
    );
    for i in (N_BITS * 2 + 1..N_BITS * 3).rev() {
        assert!(c.mark_did_receive(i).is_ok());
        assert!(c.mark_did_receive(i).is_err());
    }
    for k in [70, 71, 72, 72 + 125, 63] {
        assert!(c.mark_did_receive(N_BITS * 3 + k).is_ok());
    }
    for k in [70, 71, 72] {
        assert!(c.mark_did_receive(N_BITS * 3 + k).is_err());
    }
}

#[test]
fn reject_limit_does_not_wrap() {
    let mut c = ReplayWindow::default();
    assert!(c.mark_did_receive(REJECT_AFTER_MESSAGES - 1).is_ok());
    assert!(c.will_accept(REJECT_AFTER_MESSAGES).is_err());
    assert!(c.will_accept(u64::MAX).is_err());
    let (a, _) = pair_with(None);
    let session = a.tun.transport_sender().expect("session");
    let now = Clock::now();
    session.set_sending_counter(REJECT_AFTER_MESSAGES - 1);
    // 64-bit atomics only: the 32-bit build caps the limit at u32::MAX.
    if cfg!(target_has_atomic = "64") {
        assert!(session.reserve_unowned_at(now, 1280).is_ok());
        for _ in 0..3 {
            assert!(session.reserve_unowned_at(now, 1280).is_err());
        }
    }
}

#[test]
fn padding_is_capped_at_the_mtu() {
    let (a, _) = pair_with(None);
    let s = a.tun.transport_sender().expect("session");
    let mut p = [0; 2048];
    assert_eq!(s.seal_test(1280, &mut p, 1279), Ok(32 + 1280));
    assert_eq!(s.seal_test(1279, &mut p, 1279), Ok(32 + 1279));
    assert_eq!(s.seal_test(1000, &mut p, 1279), Ok(32 + 1279));
    assert_eq!(s.seal_test(1280, &mut p, 5), Ok(32 + 16));
}

#[test]
fn tickets_bind_to_their_session() {
    let (a, mut b) = pair_with(None);
    let sa = a.tun.transport_sender().expect("a");
    let sb_ref = b
        .tun
        .transport_receiver(sa.local_index_for_peer())
        .expect("b");
    let now = Clock::now();
    let mut packet = [0; 128];
    let ticket = sa.reserve_unowned_at(now, 1280).expect("ticket");
    let other = b.tun.transport_sender().expect("other");
    assert!(ticket.seal_receipt_at(&other, now, &mut packet, 5).is_err());
    let plaintext = ip_packet(20);
    packet[16..36].copy_from_slice(&plaintext);
    let sealed = sa
        .reserve_unowned_at(now, 1280)
        .and_then(|t| t.seal_receipt_at(&sa, now, &mut packet, plaintext.len()))
        .expect("sealed");
    let n = sealed.wire_len();
    let mut dup = packet;
    let mut forged = packet;
    forged[n - 1] ^= 1;
    assert_eq!(
        sb_ref.open_unowned_at(now, &mut forged[..n]).unwrap_err(),
        WireGuardError::InvalidAeadTag
    );
    let opened = sb_ref.open_unowned_at(now, &mut packet[..n]).expect("open");
    let opened_dup = sb_ref
        .open_unowned_at(now, &mut dup[..n])
        .expect("open twice");
    let mut payload = packet;
    assert!(matches!(
        b.tun
            .transport_received_unowned_at(now, &sb_ref, opened, &mut payload[16..n]),
        TunnResult::WriteToTunnel(p)
            if p == plaintext && p[12..16] == [100, 64, 0, 1]
    ));
    assert_eq!(
        match b
            .tun
            .transport_received_unowned_at(now, &sb_ref, opened_dup, &mut dup[16..n])
        {
            TunnResult::Err(e) => Some(e),
            _ => None,
        },
        Some(WireGuardError::DuplicateCounter)
    );
}

#[test]
fn data_flows_both_ways_and_replays_are_dropped() {
    let (mut a, mut b) = pair_with(None);
    let now = Clock::now();
    let p = ip_packet(100);
    let wire = send(&mut a, &mut b, now, &p);
    let mut out = [0; 2048];
    assert!(matches!(
        b.tun
            .decapsulate(now, &mut b.limiter, None, &wire, &mut out),
        TunnResult::Err(WireGuardError::DuplicateCounter)
    ));
    let mut q = ip_packet(100);
    q[12..16].copy_from_slice(&[100, 64, 0, 2]);
    send(&mut b, &mut a, now, &q);
}

#[test]
fn byte_counters_wrap_without_stopping_traffic() {
    let (mut a, mut b) = pair_with(None);
    a.tun.tx_bytes = usize::MAX - 19;
    b.tun.rx_bytes = usize::MAX - 19;
    let sa = a.tun.transport_sender().expect("sender");
    let sb = b
        .tun
        .transport_receiver(sa.local_index_for_peer())
        .expect("receiver");
    let now = Clock::now();
    let plaintext = ip_packet(60);
    let mut packet = [0; 128];
    packet[16..76].copy_from_slice(&plaintext);
    let sealed = sa
        .reserve_unowned_at(now, 1280)
        .and_then(|ticket| ticket.seal_receipt_at(&sa, now, &mut packet, plaintext.len()))
        .expect("seal");
    assert!(a.tun.transport_sent_at(now, &sealed, plaintext.len()));
    let n = sealed.wire_len();
    let opened = sb.open_unowned_at(now, &mut packet[..n]).expect("open");
    assert!(matches!(
        b.tun.transport_received_unowned_at(now, &sb, opened, &mut packet[16..n]),
        TunnResult::WriteToTunnel(p) if p == plaintext
    ));
    assert_eq!(a.tun.stats(now).1, 40);
    assert_eq!(b.tun.stats(now).2, 40);
    a.tun.tx_bytes = usize::MAX - 19;
    b.tun.rx_bytes = usize::MAX - 19;
    send(&mut a, &mut b, now, &plaintext);
    assert_eq!(a.tun.stats(now).1, 40);
    assert_eq!(b.tun.stats(now).2, 40);
}

#[test]
fn mac1_and_cookie_round_trip() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    // Limit 0: every handshake message is under load.
    let mut lb = RateLimiter::new(&pb, 0);
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let init = network(a.format_handshake_initiation(now, &mut x, true)).to_vec();
    let mut bad = init.clone();
    bad[120] ^= 1;
    assert!(matches!(
        b.decapsulate(
            now,
            &mut lb,
            Some("192.0.2.1".parse().unwrap()),
            &bad,
            &mut y
        ),
        TunnResult::Err(WireGuardError::InvalidMac)
    ));
    assert!(matches!(
        b.decapsulate(now, &mut lb, None, &init, &mut y),
        TunnResult::Err(WireGuardError::UnderLoad)
    ));
    let addr = Some("192.0.2.1".parse().unwrap());
    let reply = network(b.decapsulate(now, &mut lb, addr, &init, &mut y));
    assert_eq!(reply.len(), 64);
    let reply = reply.to_vec();
    let mut la = RateLimiter::new(&pa, 100);
    assert!(matches!(
        a.decapsulate(now, &mut la, None, &reply, &mut x),
        TunnResult::Done
    ));
    let init2 = network(a.format_handshake_initiation(now.plus(SECOND), &mut x, true)).to_vec();
    assert!(matches!(
        b.decapsulate(now, &mut lb, addr, &init2, &mut y),
        TunnResult::WriteToNetwork(r) if r.len() == 92
    ));
    // The cookie is bound to the source address.
    let mut lb2 = RateLimiter::new(&pb, 0);
    lb2.reset_count(now.plus(SECOND * 2));
    let other = Some("192.0.2.2".parse().unwrap());
    assert!(matches!(
        Tunn::new(&kb, &pb, &pa, None, None, 3).decapsulate(now, &mut lb2, other, &init2, &mut y),
        TunnResult::WriteToNetwork(r) if r.len() == 64
    ));
}

#[test]
fn keepalive_rekey_and_expiry_timers() {
    let (mut a, mut b) = pair_with(Some(25));
    let base = Clock::now();
    let mut buf = [0; 256];
    assert!(matches!(
        a.tun.update_timers(base.plus(SECOND), &mut buf),
        TunnResult::Done
    ));
    assert!(matches!(
        a.tun.update_timers(base.plus(SECOND * 26), &mut buf),
        TunnResult::WriteToNetwork(m) if m.len() == 32
    ));
    assert!(matches!(
        b.tun.update_timers(base.plus(SECOND * 30), &mut buf),
        TunnResult::Done
    ));
    send(&mut a, &mut b, base.plus(SECOND * 30), &ip_packet(60));
    let at = base.plus(SECOND * 40);
    let keepalive = network(b.tun.update_timers(at, &mut buf)).to_vec();
    assert_eq!(keepalive.len(), 32);
    let mut out = [0; 256];
    done(
        &a.tun
            .decapsulate(at, &mut a.limiter, None, &keepalive, &mut out),
    );
    assert!(matches!(
        b.tun.update_timers(base.plus(SECOND * 41), &mut buf),
        TunnResult::Done
    ));
    let _ = a.tun.update_timers(base.plus(SECOND * 100), &mut buf);
    send(&mut a, &mut b, base.plus(SECOND * 100), &ip_packet(60));
    send(&mut b, &mut a, base.plus(SECOND * 100), &ip_packet(60));
    assert!(matches!(
        a.tun.update_timers(base.plus(SECOND * 111), &mut buf),
        TunnResult::WriteToNetwork(m) if m.len() == 32
    ));
    assert!(matches!(
        a.tun.update_timers(base.plus(SECOND * 121), &mut buf),
        TunnResult::Done
    ));
    send(&mut a, &mut b, base.plus(SECOND * 122), &ip_packet(60));
    assert!(matches!(
        a.tun.update_timers(base.plus(SECOND * 123), &mut buf),
        TunnResult::WriteToNetwork(m) if m.len() == 148
    ));
    let mut r = TunnResult::Done;
    for s in (126..=600).step_by(5) {
        r = a.tun.update_timers(base.plus(SECOND * s), &mut buf);
        if matches!(r, TunnResult::Err(_)) {
            break;
        }
    }
    assert!(matches!(
        r,
        TunnResult::Err(WireGuardError::ConnectionExpired)
    ));
    assert!(
        a.tun
            .transport_sender_ref_at(base.plus(SECOND * 600))
            .is_none()
    );
}

#[test]
fn rekey_after_messages_starts_a_handshake() {
    let (mut a, _b) = pair_with(None);
    let s = a.tun.transport_sender().expect("session");
    s.set_sending_counter(session::REKEY_AFTER_MESSAGES);
    let mut buf = [0; 256];
    let r = a.tun.update_timers(Clock::now(), &mut buf);
    if cfg!(target_has_atomic = "64") {
        assert!(matches!(r, TunnResult::WriteToNetwork(m) if m.len() == 148));
    }
}

#[test]
fn stale_open_ticket_cannot_commit_into_a_replacement_tunnel() {
    let (a, b) = pair_with(None);
    let sa = a.tun.transport_sender().expect("a");
    let old = b
        .tun
        .transport_receiver(sa.local_index_for_peer())
        .expect("old");
    let now = Clock::now();
    let mut packet = [0; 128];
    sa.reserve_unowned_at(now, 1280)
        .and_then(|t| t.seal_receipt_at(&sa, now, &mut packet, 20))
        .expect("seal");
    let n = 64;
    let opened = old.open_unowned_at(now, &mut packet[..n]).expect("open");
    // The peer's tunnel is rebuilt (same index, same key) while the batch is in flight.
    let (_, _, kb, pb) = keys(1, 2);
    let (_, pa, _, _) = keys(1, 2);
    let mut fresh = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let mut payload = packet;
    assert!(matches!(
        fresh.transport_received_unowned_at(now, &old, opened, &mut payload[16..n]),
        TunnResult::Err(WireGuardError::NoCurrentSession)
    ));
}

#[test]
fn rekey_replaces_session_and_in_flight_ticket_is_rejected() {
    let (mut a, mut b) = pair_with(None);
    let now = Clock::now();
    let sa = a.tun.transport_sender().expect("a");
    let old = b
        .tun
        .transport_receiver(sa.local_index_for_peer())
        .expect("old");
    let mut packet = [0; 128];
    sa.reserve_unowned_at(now, 1280)
        .and_then(|t| t.seal_receipt_at(&sa, now, &mut packet, 20))
        .expect("seal");
    let opened = old.open_unowned_at(now, &mut packet[..64]).expect("open");
    for _ in 0..N_SESSIONS {
        handshake(&mut a, &mut b);
    }
    let mut payload = packet;
    assert!(matches!(
        b.tun
            .transport_received_unowned_at(now, &old, opened, &mut payload[16..64]),
        TunnResult::Err(WireGuardError::NoCurrentSession)
    ));
    let t = Clock::now();
    send(&mut a, &mut b, t, &ip_packet(64));
}

#[test]
fn a_duplicated_response_is_taken_once() {
    let (mut a, mut b) = pair_with(None);
    let t = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let init = network(a.tun.format_handshake_initiation(t, &mut x, true));
    let resp = network(b.tun.decapsulate(t, &mut b.limiter, None, init, &mut y)).to_vec();
    assert!(matches!(
        a.tun.decapsulate(t, &mut a.limiter, None, &resp, &mut x),
        TunnResult::WriteToNetwork(_)
    ));
    let current = a.tun.current;
    assert!(matches!(
        a.tun.decapsulate(t, &mut a.limiter, None, &resp, &mut x),
        TunnResult::Err(WireGuardError::UnexpectedPacket)
    ));
    assert_eq!(a.tun.current, current);
    send(&mut a, &mut b, t, &ip_packet(64));
    send(&mut b, &mut a, t, &ip_packet(64));
}

#[test]
fn lost_and_late_responses_and_simultaneous_initiations() {
    let (mut a, mut b) = sides(None, 1);
    let t0 = Clock::now();
    let (mut x, mut y, mut z) = ([0; 256], [0; 256], [0; 256]);
    let init1 = network(a.tun.format_handshake_initiation(t0, &mut x, true)).to_vec();
    let resp1 = network(b.tun.decapsulate(t0, &mut b.limiter, None, &init1, &mut y)).to_vec();
    let t1 = t0.plus(SECOND * 6);
    let init2 = network(a.tun.format_handshake_initiation(t1, &mut x, true)).to_vec();
    assert!(matches!(
        b.tun.decapsulate(t1, &mut b.limiter, None, &init1, &mut z),
        TunnResult::Err(WireGuardError::DuplicateInitiation)
    ));
    let resp2 = network(b.tun.decapsulate(t1, &mut b.limiter, None, &init2, &mut y));
    assert!(matches!(
        b.tun.decapsulate(t1, &mut b.limiter, None, &init1, &mut z),
        TunnResult::Err(WireGuardError::WrongTai64nTimestamp)
    ));
    let resp2 = resp2.to_vec();
    assert!(matches!(
        a.tun.decapsulate(t1, &mut a.limiter, None, &resp1, &mut z),
        TunnResult::WriteToNetwork(_)
    ));
    assert!(matches!(
        a.tun.decapsulate(t1, &mut a.limiter, None, &resp2, &mut z),
        TunnResult::WriteToNetwork(_)
    ));
    assert!(matches!(
        a.tun.decapsulate(t1, &mut a.limiter, None, &resp2, &mut z),
        TunnResult::Err(WireGuardError::UnexpectedPacket)
    ));
    let t2 = Clock::now();
    let mut buf = [0; 2048];
    let data = network(a.tun.encapsulate(t2, &ip_packet(40), &mut buf)).to_vec();
    assert!(matches!(
        b.tun.decapsulate(t2, &mut b.limiter, None, &data, &mut z),
        TunnResult::WriteToTunnel(..)
    ));
    send(&mut b, &mut a, t2, &{
        let mut q = ip_packet(40);
        q[12..16].copy_from_slice(&[100, 64, 0, 2]);
        q
    });

    let (mut c, mut d) = sides(None, 3);
    let now = Clock::now();
    let (mut p, mut q) = ([0; 256], [0; 256]);
    let ic = network(c.tun.format_handshake_initiation(now, &mut p, true)).to_vec();
    let id = network(d.tun.format_handshake_initiation(now, &mut q, true)).to_vec();
    let rd = network(d.tun.decapsulate(now, &mut d.limiter, None, &ic, &mut y)).to_vec();
    let rc = network(c.tun.decapsulate(now, &mut c.limiter, None, &id, &mut z)).to_vec();
    let _ = c.tun.decapsulate(now, &mut c.limiter, None, &rd, &mut p);
    let _ = d.tun.decapsulate(now, &mut d.limiter, None, &rc, &mut q);
    let t3 = Clock::now();
    let mut ok = 0;
    {
        let (from, to) = (&mut c, &mut d);
        let mut wire = [0; 2048];
        if let TunnResult::WriteToNetwork(bytes) =
            from.tun.encapsulate(t3, &ip_packet(30), &mut wire)
        {
            let bytes = bytes.to_vec();
            let mut out = [0; 2048];
            if matches!(
                to.tun
                    .decapsulate(t3, &mut to.limiter, None, &bytes, &mut out),
                TunnResult::WriteToTunnel(..)
            ) {
                ok += 1;
            }
        }
    }
    assert_eq!(ok, 1, "data flows after simultaneous initiation");
}

#[test]
fn low_order_peer_key_is_rejected() {
    let ka = StaticSecret::from([1; 32]);
    let pa = PublicKey::from(&ka);
    let mut a = Tunn::new(&ka, &pa, &PublicKey::from([0; 32]), None, None, 1);
    let mut buf = [0; 256];
    assert!(matches!(
        a.format_handshake_initiation(Clock::now(), &mut buf, false),
        TunnResult::Err(WireGuardError::WrongKey)
    ));
}

#[test]
fn per_source_limit_applies_even_with_a_valid_cookie() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut lb = RateLimiter::new(&pb, 0);
    let now = Clock::now();
    let addr = Some("192.0.2.1".parse().unwrap());
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let init = network(a.format_handshake_initiation(now, &mut x, true));
    let reply = network(
        Tunn::new(&kb, &pb, &pa, None, None, 2).decapsulate(now, &mut lb, addr, init, &mut y),
    )
    .to_vec();
    let mut la = RateLimiter::new(&pa, 100);
    assert!(matches!(
        a.decapsulate(now, &mut la, None, &reply, &mut x),
        TunnResult::Done
    ));
    let mut saw_limit = false;
    for i in 0..20 {
        let t = now.plus(Duration::from_millis(i));
        let init = network(a.format_handshake_initiation(t, &mut x, true)).to_vec();
        let mut responder = Tunn::new(&kb, &pb, &pa, None, None, 2);
        if matches!(
            responder.decapsulate(t, &mut lb, addr, &init, &mut y),
            TunnResult::Err(WireGuardError::UnderLoad)
        ) {
            saw_limit = true;
        }
    }
    assert!(saw_limit);
    let t = now.plus(Duration::from_millis(30));
    let other = Some("192.0.2.9".parse().unwrap());
    let i1 = network(a.format_handshake_initiation(t, &mut x, true)).to_vec();
    let mut r = Tunn::new(&kb, &pb, &pa, None, None, 2);
    // The cookie was issued for 192.0.2.1, so a new address gets a cookie reply first.
    assert!(matches!(
        r.decapsulate(t, &mut lb, other, &i1, &mut y),
        TunnResult::WriteToNetwork(m) if m.len() == 64
    ));
}

// What io.rs does for a datagram: verifies against an explicit origin, then dispatches.
fn decap_from<'a>(
    tun: &mut Tunn,
    limiter: &mut RateLimiter,
    now: Clock,
    origin: Option<Origin>,
    datagram: &[u8],
    dst: &'a mut [u8],
) -> TunnResult<'a> {
    let mut cookie = [0u8; 64];
    match limiter.verify_from(now, origin, || false, datagram, &mut cookie) {
        Ok(packet) => tun.handle_verified_packet(now, packet, dst),
        Err(TunnResult::WriteToNetwork(c)) => {
            let out = &mut dst[..c.len()];
            out.copy_from_slice(c);
            TunnResult::WriteToNetwork(out)
        }
        Err(TunnResult::Err(e)) => TunnResult::Err(e),
        Err(_) => TunnResult::Err(WireGuardError::InvalidPacket),
    }
}

#[test]
fn an_unconfirmed_responder_session_keeps_the_current_one() {
    let (mut a, mut b) = pair_with(None);
    let now = Clock::now();
    let packet = ip_packet(60);
    send(&mut b, &mut a, now, &packet);
    let (mut x, mut y) = ([0; 256], [0; 256]);
    for i in 1..=8u64 {
        let t = now.plus(Duration::from_millis(i));
        let init = network(a.tun.format_handshake_initiation(t, &mut x, true)).to_vec();
        assert!(matches!(
            b.tun.decapsulate(t, &mut b.limiter, None, &init, &mut y),
            TunnResult::WriteToNetwork(_)
        ));
    }
    let mut wire = [0; 2048];
    let bytes = network(b.tun.encapsulate(now, &packet, &mut wire)).to_vec();
    let mut out = [0; 2048];
    let r = a
        .tun
        .decapsulate(now, &mut a.limiter, None, &bytes, &mut out);
    assert!(
        matches!(r, TunnResult::WriteToTunnel(..)),
        "b must keep sealing on the confirmed session: {r:?}"
    );
}

#[test]
fn derp_region_shares_one_bucket() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let kc = StaticSecret::from([3; 32]);
    let pc = PublicKey::from(&kc);
    let mut lb = RateLimiter::new(&pb, 0);
    let now = Clock::now();
    // DERP traffic shares one address, so the limiter keys on the relay-authenticated node key.
    let from_a = Some(Origin::Node([0xaa; 32]));
    let from_c = Some(Origin::Node([0xcc; 32]));
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let init = network(a.format_handshake_initiation(now, &mut x, true));
    let reply = network(decap_from(
        &mut Tunn::new(&kb, &pb, &pa, None, None, 2),
        &mut lb,
        now,
        from_a,
        init,
        &mut y,
    ))
    .to_vec();
    let mut la = RateLimiter::new(&pa, 100);
    assert!(matches!(
        a.decapsulate(now, &mut la, None, &reply, &mut x),
        TunnResult::Done
    ));
    for i in 0..10u64 {
        let t = now.plus(Duration::from_millis(i));
        let init = network(a.format_handshake_initiation(t, &mut x, true)).to_vec();
        let _ = decap_from(
            &mut Tunn::new(&kb, &pb, &pa, None, None, 2),
            &mut lb,
            t,
            from_a,
            &init,
            &mut y,
        );
    }
    let t = now.plus(Duration::from_millis(20));
    let mut c = Tunn::new(&kc, &pc, &pb, None, None, 5);
    let init = network(c.format_handshake_initiation(t, &mut x, true)).to_vec();
    let reply = network(decap_from(
        &mut Tunn::new(&kb, &pb, &pc, None, None, 6),
        &mut lb,
        t,
        from_c,
        &init,
        &mut y,
    ))
    .to_vec();
    let mut lc = RateLimiter::new(&pc, 100);
    assert!(matches!(
        c.decapsulate(t, &mut lc, None, &reply, &mut x),
        TunnResult::Done
    ));
    let t2 = t.plus(Duration::from_millis(1));
    let init = network(c.format_handshake_initiation(t2, &mut x, true)).to_vec();
    assert!(matches!(
        decap_from(
            &mut Tunn::new(&kb, &pb, &pc, None, None, 6),
            &mut lb,
            t2,
            from_c,
            &init,
            &mut y
        ),
        TunnResult::WriteToNetwork(m) if m.len() == 92
    ));
}

#[test]
fn source_table_eviction_resets_bucket() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut la = RateLimiter::new(&pa, 100);
    let mut lb = RateLimiter::new(&pb, 10); // work_limit 40
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let mut us = 0u64;
    let mut tick = || {
        us += 1;
        now.plus(Duration::from_micros(us))
    };
    for _ in 0..11 {
        let t = tick();
        let init = network(a.format_handshake_initiation(t, &mut x, true)).to_vec();
        let _ =
            Tunn::new(&kb, &pb, &pa, None, None, 2).decapsulate(t, &mut lb, None, &init, &mut y);
    }
    // Sends one initiation with a valid cookie from `addr`. True unless UnderLoad.
    let mut try_from = |addr: std::net::IpAddr, fresh: bool| -> bool {
        let addr = Some(addr);
        if fresh {
            let t = tick();
            let init = network(a.format_handshake_initiation(t, &mut x, true)).to_vec();
            let reply = network(
                Tunn::new(&kb, &pb, &pa, None, None, 2)
                    .decapsulate(t, &mut lb, addr, &init, &mut y),
            )
            .to_vec();
            assert!(matches!(
                a.decapsulate(t, &mut la, None, &reply, &mut x),
                TunnResult::Done
            ));
        }
        let t = tick();
        let init = network(a.format_handshake_initiation(t, &mut x, true)).to_vec();
        !matches!(
            Tunn::new(&kb, &pb, &pa, None, None, 2).decapsulate(t, &mut lb, addr, &init, &mut y),
            TunnResult::Err(WireGuardError::UnderLoad)
        )
    };
    let victim: std::net::IpAddr = "2001:db8:ffff::1".parse().unwrap();
    assert!(try_from(victim, true));
    for _ in 0..4 {
        assert!(try_from(victim, false));
    }
    assert!(!try_from(victim, false), "bucket should be empty");
    for i in 0..32u16 {
        let other: std::net::IpAddr = format!("2001:db8:{i:x}::1").parse().unwrap();
        // Newcomers that evict recently used entries start without credit.
        let _ = try_from(other, true);
    }
    assert!(
        !try_from(victim, true),
        "exhausted source must not be admitted after eviction"
    );
}

#[test]
fn single_source_exhausts_global_work_budget() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let kc = StaticSecret::from([3; 32]);
    let pc = PublicKey::from(&kc);
    let mut lb = RateLimiter::new(&pb, 10); // work_limit 40
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let mut us = 0u64;
    let mut tick = || {
        us += 1;
        now.plus(Duration::from_micros(us))
    };
    let mut cookie_for = |tun: &mut Tunn, peer: &PublicKey, addr, t: Clock| {
        let (mut x, mut y) = ([0; 256], [0; 256]);
        let init = network(tun.format_handshake_initiation(t, &mut x, true)).to_vec();
        let r =
            Tunn::new(&kb, &pb, peer, None, None, 2).decapsulate(t, &mut lb, addr, &init, &mut y);
        let TunnResult::WriteToNetwork(reply) = r else {
            return false;
        };
        if reply.len() != 64 {
            return true;
        }
        let reply = reply.to_vec();
        let mut l = RateLimiter::new(peer, 100);
        assert!(matches!(
            tun.decapsulate(t, &mut l, None, &reply, &mut x),
            TunnResult::Done
        ));
        true
    };
    let attacker = Some("198.51.100.7".parse().unwrap());
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    for _ in 0..11 {
        cookie_for(&mut a, &pa, None, tick());
    }
    assert!(cookie_for(&mut a, &pa, attacker, tick()));
    for _ in 0..40 {
        let t = tick();
        let init = network(a.format_handshake_initiation(t, &mut x, true)).to_vec();
        let _ = Tunn::new(&kb, &pb, &pa, None, None, 2)
            .decapsulate(t, &mut lb, attacker, &init, &mut y);
    }
    let honest = Some("203.0.113.9".parse().unwrap());
    let mut c = Tunn::new(&kc, &pc, &pb, None, None, 5);
    let t = tick();
    let init = network(c.format_handshake_initiation(t, &mut x, true)).to_vec();
    let reply = network(
        Tunn::new(&kb, &pb, &pc, None, None, 6).decapsulate(t, &mut lb, honest, &init, &mut y),
    )
    .to_vec();
    let mut lc = RateLimiter::new(&pc, 100);
    assert!(matches!(
        c.decapsulate(t, &mut lc, None, &reply, &mut x),
        TunnResult::Done
    ));
    let t = tick();
    let init = network(c.format_handshake_initiation(t, &mut x, true)).to_vec();
    assert!(matches!(
        Tunn::new(&kb, &pb, &pc, None, None, 6).decapsulate(t, &mut lb, honest, &init, &mut y),
        TunnResult::WriteToNetwork(m) if m.len() == 92
    ));
}

#[test]
fn stamps_follow_a_corrected_clock_and_never_repeat() {
    let mut stamper = Stamper {
        last: Duration::ZERO,
    };
    // The clock starts wrong (early), then NTP moves it forward and back.
    let a = stamper.stamp_at(Duration::from_secs(100));
    let b = stamper.stamp_at(Duration::from_secs(5_000_000));
    let c = stamper.stamp_at(Duration::from_secs(100));
    let d = stamper.stamp_at(Duration::from_secs(100));
    assert!(a < b && b < c && c < d, "{a:?} {b:?} {c:?} {d:?}");
    let mut fresh = Stamper {
        last: Duration::ZERO,
    };
    let e = fresh.stamp_at(Duration::new(7_000_000, 5));
    assert_eq!(&e[8..], &5u32.to_be_bytes());
}

#[test]
fn rebuilt_tunnel_rejects_a_captured_initiation() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let mut lb = RateLimiter::new(&pb, 100);
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let init = network(a.format_handshake_initiation(now, &mut x, true)).to_vec();
    assert!(matches!(
        b.decapsulate(now, &mut lb, None, &init, &mut y),
        TunnResult::WriteToNetwork(_)
    ));
    let mut rebuilt = Tunn::new(&kb, &pb, &pa, None, None, 3);
    assert!(
        matches!(
            rebuilt.decapsulate(now, &mut lb, None, &init, &mut y),
            TunnResult::WriteToNetwork(_)
        ),
        "without memory the captured initiation is accepted again"
    );
    let mut rebuilt = Tunn::new(&kb, &pb, &pa, None, None, 3);
    rebuilt.restore(b.memory());
    assert!(matches!(
        rebuilt.decapsulate(now, &mut lb, None, &init, &mut y),
        TunnResult::Err(WireGuardError::DuplicateInitiation)
    ));
    let mut a2 = Tunn::new(&ka, &pa, &pb, None, None, 4);
    a2.restore(a.memory());
    let init2 = network(a2.format_handshake_initiation(now, &mut x, true)).to_vec();
    assert!(matches!(
        rebuilt.decapsulate(now, &mut lb, None, &init2, &mut y),
        TunnResult::WriteToNetwork(_)
    ));
}

#[test]
fn established_handshake_erases_the_older_initiation() {
    let (mut a, mut b) = sides(None, 1);
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    for i in 0..2u64 {
        let t = now.plus(Duration::from_millis(i));
        let init = network(a.tun.format_handshake_initiation(t, &mut x, true)).to_vec();
        let resp = network(b.tun.decapsulate(t, &mut b.limiter, None, &init, &mut y));
        if i == 1 {
            let resp = resp.to_vec();
            assert!(a.tun.has_older_initiation());
            assert!(matches!(
                a.tun.decapsulate(t, &mut a.limiter, None, &resp, &mut x),
                TunnResult::WriteToNetwork(_)
            ));
            assert!(!a.tun.has_older_initiation());
        }
    }
}

#[test]
fn key_setup_failure_is_propagated_never_replaced() {
    use ermine_crypto::aead::{AeadKey, FAIL_INIT};
    let (ka, pa, _, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut buf = [0; 256];
    FAIL_INIT.set(true);
    // Handshake construction seals with a derived key: it must fail, not fall back.
    let r = a.format_handshake_initiation(Clock::now(), &mut buf, true);
    assert!(
        matches!(r, TunnResult::Err(WireGuardError::InvalidAeadTag)),
        "{r:?}"
    );
    assert!(AeadKey::new(&[0; 32]).is_err());
    assert!(
        ermine_crypto::xchacha::seal_in_place(&[1; 32], &[2; 24], &[], &mut [0; 32], 16).is_err()
    );
    assert!(
        Session::new(1, 2, &[3; 32], &[4; 32], Clock::now(), 0).is_err(),
        "a session must not be built from substituted keys"
    );
    FAIL_INIT.set(false);
    assert!(AeadKey::new(&[0; 32]).is_ok());
    assert!(matches!(
        a.format_handshake_initiation(Clock::now(), &mut buf, true),
        TunnResult::WriteToNetwork(_)
    ));
}

#[test]
fn a_probed_tunnel_handshakes_after_silence() {
    let (ka, pa, _, pb) = keys(1, 2);
    let mut idle = Tunn::new(&ka, &pa, &pb, None, None, 1);
    idle.set_probe(SECOND * 20);
    let base = Clock::now();
    let mut buf = [0; 256];
    assert!(matches!(
        idle.update_timers(base.plus(SECOND * 19), &mut buf),
        TunnResult::Done
    ));
    assert!(matches!(
        idle.update_timers(base.plus(SECOND * 20), &mut buf),
        TunnResult::WriteToNetwork(m) if m.len() == 148
    ));
    assert!(matches!(
        idle.update_timers(base.plus(SECOND * 21), &mut buf),
        TunnResult::Done
    ));
    // Giving up does not stop it, and clearing the timers does not look like contact.
    assert!(matches!(
        idle.update_timers(base.plus(SECOND * 111), &mut buf),
        TunnResult::Err(WireGuardError::ConnectionExpired)
    ));
    assert!(idle.time_since_contact(base.plus(SECOND * 111)) >= SECOND * 110);
    assert!(matches!(
        idle.update_timers(base.plus(SECOND * 131), &mut buf),
        TunnResult::WriteToNetwork(m) if m.len() == 148
    ));

    let (mut a, mut b) = pair_with(None);
    handshake(&mut a, &mut b);
    a.tun.set_probe(SECOND * 20);
    let base = Clock::now();
    let _ = a.tun.update_timers(base.plus(SECOND * 10), &mut buf);
    send(&mut b, &mut a, base.plus(SECOND * 10), &ip_packet(64));
    assert!(a.tun.time_since_contact(base.plus(SECOND * 25)) < SECOND * 16);
    assert!(!matches!(
        a.tun.update_timers(base.plus(SECOND * 25), &mut buf),
        TunnResult::WriteToNetwork(m) if m.len() == 148
    ));
    assert!(matches!(
        a.tun.update_timers(base.plus(SECOND * 31), &mut buf),
        TunnResult::WriteToNetwork(m) if m.len() == 148
    ));
}

#[test]
fn clock_reads_boottime_only_where_the_kernel_can_sleep() {
    use std::io::{Error, ErrorKind};
    assert!(may_sleep(Ok("freeze mem disk\n".into()), true));
    assert!(!may_sleep(Ok("\n".into()), true));
    assert!(!may_sleep(Ok(String::new()), true));
    assert!(!may_sleep(Err(Error::from(ErrorKind::NotFound)), true));
    assert!(may_sleep(Err(Error::from(ErrorKind::NotFound)), false));
    assert!(may_sleep(
        Err(Error::from(ErrorKind::PermissionDenied)),
        true
    ));
}

// The libc clock crosses the 32-bit time ABI too (see `poll::tests`).
#[test]
fn clock_measures_a_sleep() {
    let wait = std::time::Duration::from_millis(30);
    let before = Clock::now();
    std::thread::sleep(wait);
    let spent = Clock::now().duration_since(before);
    assert!(
        spent >= std::time::Duration::from_millis(20) && spent < std::time::Duration::from_secs(10),
        "{spent:?}"
    );
}

#[test]
fn responder_failures_preserve_memory_and_outgoing_flight() {
    let (ka, pa, kb, pb) = keys(1, 2);
    for boundary in 0..2 {
        let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
        let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
        let now = Clock::now();
        let (mut wire, mut out) = ([0; 256], [0; 256]);
        let init = network(a.format_handshake_initiation(now, &mut wire, false)).to_vec();
        let _ = b.format_handshake_initiation(now, &mut out, true);
        let (memory, flight) = (format!("{:?}", b.memory()), b.handshake.timer());
        let packet = wire::parse_incoming(&init).unwrap();
        if boundary == 0 {
            let _ = b.handle_verified_packet(now, packet, &mut out[..91]);
        } else {
            ermine_crypto::aead::FAIL_INIT.set(true);
            let _ = b.handle_verified_packet(now, packet, &mut out);
            ermine_crypto::aead::FAIL_INIT.set(false);
        }
        assert_eq!(format!("{:?}", b.memory()), memory);
        assert_eq!(b.handshake.timer(), flight);
        assert!(b.transport_sender_ref_at(now).is_none());
        let packet = wire::parse_incoming(&init).unwrap();
        network_len(b.handle_verified_packet(now, packet, &mut out), 92);
    }
}

#[test]
fn response_failures_keep_the_initiations() {
    let (ka, pa, kb, pb) = keys(1, 2);
    for boundary in 0..2 {
        let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
        let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
        let now = Clock::now();
        let (mut out, mut response) = ([0; 256], [0; 256]);
        for _ in 0..2 {
            let init = network(a.format_handshake_initiation(now, &mut out, true));
            let init = wire::parse_incoming(init).unwrap();
            let _ = b.handle_verified_packet(now, init, &mut response);
        }
        let packet = wire::parse_incoming(&response[..92]).unwrap();
        if boundary == 0 {
            let _ = a.handle_verified_packet(now, packet, &mut out[..31]);
        } else {
            ermine_crypto::aead::FAIL_INIT.set(true);
            let _ = a.handle_verified_packet(now, packet, &mut out);
            ermine_crypto::aead::FAIL_INIT.set(false);
        }
        assert!(a.has_older_initiation() && a.handshake.is_in_progress());
        assert!(a.transport_sender_ref_at(now).is_none());
        let packet = wire::parse_incoming(&response[..92]).unwrap();
        network_len(a.handle_verified_packet(now, packet, &mut out), 32);
        assert!(!a.handshake.is_in_progress());
    }
}

#[test]
fn an_authenticated_completion_consumes_its_counter_after_expiry() {
    let (a, mut b) = pair_with(None);
    let (send, receive) = sessions(&a.tun, &b.tun);
    let now = Clock::now();
    let mut wire = [0; 128];
    wire[16..36].copy_from_slice(&ip_packet(20));
    let n = send.seal_test(1280, &mut wire, 20).unwrap();
    let mut again = wire;
    let opened = receive.open_unowned_at(now, &mut wire[..n]).unwrap();
    let duplicate = receive.open_unowned_at(now, &mut again[..n]).unwrap();
    error(
        b.tun.transport_received_unowned_at(
            now.plus(SECOND * 200),
            &receive,
            opened,
            &mut wire[16..n],
        ),
        WireGuardError::NoCurrentSession,
    );
    error(
        b.tun
            .transport_received_unowned_at(now, &receive, duplicate, &mut again[16..n]),
        WireGuardError::DuplicateCounter,
    );
}

#[test]
fn cookie_is_not_contact_and_expires_at_use() {
    let (ka, pa, _, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut limiter = RateLimiter::new(&pb, 0);
    let now = Clock::now();
    let (mut init, mut reply) = ([0; 256], [0; 256]);
    let packet = network(a.format_handshake_initiation(now, &mut init, true));
    let Err(TunnResult::WriteToNetwork(cookie)) = limiter.verify_from(
        now,
        Some(Origin::Node([9; 32])),
        || false,
        packet,
        &mut reply,
    ) else {
        panic!("cookie")
    };
    let contact = a.time_since_contact(now.plus(SECOND));
    let packet = wire::parse_incoming(cookie).unwrap();
    done(&a.handle_verified_packet(now, packet, &mut []));
    assert_eq!(a.time_since_contact(now.plus(SECOND)), contact);
    assert!(matches!(
        a.format_handshake_initiation(now.plus(SECOND), &mut init, true),
        TunnResult::WriteToNetwork(p) if p[132..148] != [0; 16]
    ));
    assert!(matches!(
        a.format_handshake_initiation(now.plus(SECOND * 120), &mut init, true),
        TunnResult::WriteToNetwork(p) if p[132..148] == [0; 16]
    ));
}

#[test]
fn keepalive_schedules_survive_a_failed_build() {
    let (mut a, _) = pair_with(Some(25));
    let now = Clock::now();
    let mut out = [0; 256];
    error(
        a.tun.update_timers(now.plus(SECOND * 26), &mut []),
        WireGuardError::DestinationBufferTooSmall,
    );
    network_len(a.tun.update_timers(now.plus(SECOND * 26), &mut out), 32);
}

#[track_caller]
fn network(result: TunnResult<'_>) -> &[u8] {
    match result {
        TunnResult::WriteToNetwork(bytes) => bytes,
        other => panic!("expected network packet: {other:?}"),
    }
}

#[track_caller]
fn network_len(result: TunnResult<'_>, len: usize) {
    assert_eq!(network(result).len(), len);
}

#[track_caller]
fn done(result: &TunnResult<'_>) {
    assert!(matches!(result, TunnResult::Done), "{result:?}");
}

#[track_caller]
fn error(result: TunnResult<'_>, expected: WireGuardError) {
    match result {
        TunnResult::Err(error) => assert_eq!(error, expected),
        other => panic!("expected {expected:?}: {other:?}"),
    }
}

fn sessions(a: &Tunn, b: &Tunn) -> (std::sync::Arc<Session>, std::sync::Arc<Session>) {
    let sender = a.transport_sender().expect("sender");
    let receiver = b
        .transport_receiver(sender.local_index_for_peer())
        .expect("receiver");
    (sender, receiver)
}

#[test]
fn an_unconfirmed_responder_session_does_not_stop_the_age_rekey() {
    let (mut a, mut b) = pair_with(None);
    let base = Clock::now();
    let mut buf = [0; 256];
    let _ = a.tun.update_timers(base.plus(SECOND * 100), &mut buf);
    send(&mut a, &mut b, base.plus(SECOND * 100), &ip_packet(60));
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let t = base.plus(SECOND * 110);
    let init = network(b.tun.format_handshake_initiation(t, &mut x, true)).to_vec();
    assert!(matches!(
        a.tun.decapsulate(t, &mut a.limiter, None, &init, &mut y),
        TunnResult::WriteToNetwork(_)
    ));
    assert!(
        a.tun
            .time_since_last_handshake(base.plus(SECOND * 125))
            .is_some_and(|age| age >= SECOND * 124)
    );
    let mut sealed = [0; 256];
    network(
        a.tun
            .encapsulate(base.plus(SECOND * 121), &ip_packet(60), &mut sealed),
    );
    network_len(a.tun.update_timers(base.plus(SECOND * 125), &mut buf), 148);
}

// Both sides send a packet right after every handshake (the disco key advertisement);
// a rekey by age alone would repeat the handshake every two minutes.
#[test]
fn packets_after_the_handshake_alone_bring_no_rekey() {
    let (mut a, mut b) = pair_with(None);
    let base = Clock::now();
    send(&mut a, &mut b, base.plus(SECOND), &ip_packet(60));
    send(&mut b, &mut a, base.plus(SECOND), &ip_packet(60));
    let (mut wire, mut out) = ([0; 256], [0; 256]);
    let at = base.plus(SECOND * 11);
    let keepalive = network(a.tun.update_timers(at, &mut wire));
    done(
        &b.tun
            .decapsulate(at, &mut b.limiter, None, keepalive, &mut out),
    );
    for tun in [&mut a.tun, &mut b.tun] {
        let events = drive(tun, base, SECOND * 12, SECOND * 1000, true);
        assert!(events.iter().all(|e| e.1 == 0), "{events:?}");
    }
}

// The initiator rekeys for a packet received on a session REKEY_ON_RECEIVE old. Between
// REKEY_AFTER_TIME and that, only the keepalive it causes rekeys, as in kernel WireGuard.
#[test]
fn data_received_on_an_aged_session_rekeys_only_near_its_end() {
    let (mut a, mut b) = pair_with(None);
    let base = Clock::now();
    let mut buf = [0; 256];
    send(&mut b, &mut a, base.plus(SECOND * 140), &ip_packet(60));
    assert!(!a.tun.take_timer_wake());
    done(&a.tun.update_timers(base.plus(SECOND * 141), &mut buf));
    done(&a.tun.update_timers(base.plus(SECOND * 149), &mut buf));
    network_len(a.tun.update_timers(base.plus(SECOND * 151), &mut buf), 32);
    assert_eq!(
        a.tun.next_timer(base.plus(SECOND * 151)),
        Some(Duration::ZERO)
    );
    network_len(a.tun.update_timers(base.plus(SECOND * 151), &mut buf), 148);
    let (mut a, mut b) = pair_with(None);
    send(&mut b, &mut a, base.plus(SECOND * 166), &ip_packet(60));
    assert!(a.tun.take_timer_wake());
    network_len(a.tun.update_timers(base.plus(SECOND * 166), &mut buf), 148);
    assert!(!b.tun.take_timer_wake());
}

#[test]
fn a_send_on_an_aged_session_asks_for_the_timers_now() {
    let (mut a, mut b) = pair_with(None);
    let base = Clock::now();
    let mut buf = [0; 256];
    send(&mut a, &mut b, base.plus(SECOND * 100), &ip_packet(60));
    send(&mut b, &mut a, base.plus(SECOND * 100), &ip_packet(60));
    assert!(!a.tun.take_timer_wake());
    let at = base.plus(SECOND * 121);
    send(&mut a, &mut b, at, &ip_packet(60));
    assert!(a.tun.take_timer_wake() && !a.tun.take_timer_wake());
    assert_eq!(a.tun.next_timer(at), Some(Duration::ZERO));
    network_len(a.tun.update_timers(at, &mut buf), 148);
    send(&mut a, &mut b, at, &ip_packet(60));
    assert!(!a.tun.take_timer_wake());
}

// As kernel WireGuard and wireguard-go: a persistent keepalive is a send like any other.
#[test]
fn persistent_keepalives_keep_the_key_fresh() {
    let (mut a, mut b) = pair_with(Some(25));
    let base = Clock::now();
    let events = drive(&mut a.tun, base, Duration::ZERO, SECOND * 170, true);
    let keepalives = events.iter().filter(|e| e.1 == 32).count();
    assert!((5..=6).contains(&keepalives), "{events:?}");
    let rekey = events.iter().find(|e| e.1 == 148).map(|e| e.0);
    assert!(
        rekey.is_some_and(|t| t >= SECOND * 120 && t <= SECOND * 126),
        "{events:?}"
    );
    let events = drive(&mut b.tun, base, Duration::ZERO, SECOND * 170, true);
    assert!(events.iter().all(|e| e.1 != 148), "passive: {events:?}");
    // A keepalive the timers build leaves no wake for the pass that built it: the
    // rekey is due by `next_timer`.
    let (mut a, _b) = pair_with(Some(25));
    let mut buf = [0; 256];
    let at = base.plus(SECOND * 125);
    network_len(a.tun.update_timers(at, &mut buf), 32);
    assert!(!a.tun.take_timer_wake());
    assert_eq!(a.tun.next_timer(at), Some(Duration::ZERO));
}

#[test]
fn reactive_keepalive_and_handshake_retry_after_short_output() {
    for receive in [false, true] {
        let (mut a, mut b) = pair_with(None);
        let now = Clock::now();
        let mut out = [0; 256];
        done(&a.tun.update_timers(now, &mut out));
        if receive {
            send(&mut b, &mut a, now, &ip_packet(60));
        } else {
            send(&mut a, &mut b, now, &ip_packet(60));
        }
        let due = now.plus(SECOND * if receive { 11 } else { 16 });
        error(
            a.tun.update_timers(due, &mut []),
            WireGuardError::DestinationBufferTooSmall,
        );
        network_len(
            a.tun.update_timers(due, &mut out),
            if receive { 32 } else { 148 },
        );
    }
}

#[test]
fn handshake_keepalive_records_a_send() {
    let (mut a, mut b) = pair_with(None);
    let now = Clock::now().plus(SECOND);
    let (mut out, mut response) = ([0; 256], [0; 256]);
    let init = network(a.tun.format_handshake_initiation(now, &mut out, true));
    let response = network(
        b.tun
            .decapsulate(now, &mut b.limiter, None, init, &mut response),
    );
    let later = now.plus(SECOND);
    network_len(
        a.tun
            .decapsulate(later, &mut a.limiter, None, response, &mut out),
        32,
    );
    assert_eq!(
        a.tun.timers[timers::TimerName::LastPacketSent],
        later.duration_since(a.tun.timers.started)
    );
}

#[test]
fn overflowing_seal_lengths_return_errors() {
    let (a, _) = pair_with(None);
    let session = a.tun.transport_sender().expect("sender");
    let now = Clock::now();
    for (len, expected) in [
        (usize::MAX, WireGuardError::IncorrectPacketLength),
        (usize::MAX - 16, WireGuardError::DestinationBufferTooSmall),
    ] {
        let ticket = session.reserve_unowned_at(now, usize::MAX).unwrap();
        let mut packet = [0; 64];
        assert!(
            matches!(ticket.seal_receipt_at(&session, now, &mut packet, len), Err(error) if error == expected)
        );
    }
}

// Tunnels start a moment before the test's base clock.
const MS10: Duration = Duration::from_millis(10);

// Runs `tun` only at its `next_timer` deadlines (250 ms floor); with `early`, checks that a call
// 300 ms earlier does nothing. Returns (offset, output len) per packet or error (len 0).
fn drive(
    tun: &mut Tunn,
    base: Clock,
    from: Duration,
    until: Duration,
    early: bool,
) -> Vec<(Duration, usize)> {
    let mut buf = [0; 256];
    let mut out = Vec::new();
    let mut t = from;
    while let Some(wait) = tun.next_timer(base.plus(t)) {
        let at = t + wait.max(Duration::from_millis(250));
        if at > until {
            break;
        }
        let before = at.saturating_sub(Duration::from_millis(300));
        if early && before > t {
            done(&tun.update_timers(base.plus(before), &mut buf));
        }
        t = at;
        match tun.update_timers(base.plus(t), &mut buf) {
            TunnResult::WriteToNetwork(p) => out.push((t, p.len())),
            TunnResult::Err(_) => out.push((t, 0)),
            _ => {}
        }
    }
    out
}

#[test]
fn deadlines_keep_handshake_retries_and_expiry() {
    let (ka, pa, _, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let base = Clock::now();
    let mut buf = [0; 256];
    network_len(a.encapsulate(base, &[1; 20], &mut buf), 148);
    let events = drive(&mut a, base, Duration::ZERO, SECOND * 200, true);
    let retries: Vec<_> = events.iter().filter(|e| e.1 == 148).collect();
    assert!(retries.len() >= 15, "{events:?}");
    let mut last = Duration::ZERO;
    for (at, _) in &retries {
        let gap = at.saturating_sub(last);
        assert!(
            gap >= SECOND * 5 && gap <= SECOND * 5 + Duration::from_millis(600),
            "{events:?}"
        );
        last = *at;
    }
    let expired = events.iter().find(|e| e.1 == 0).expect("expiry");
    assert!(
        expired.0 + MS10 >= SECOND * 90 && expired.0 <= SECOND * 91,
        "{events:?}"
    );
    assert_eq!(a.next_timer(base.plus(SECOND * 200)), None);
}

#[test]
fn refused_retransmits_still_give_up() {
    let (ka, pa, _, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let base = Clock::now();
    let mut buf = [0; 256];
    network_len(a.encapsulate(base, &[1; 20], &mut buf), 148);
    ermine_crypto::random::FAIL.with(|f| f.set(true));
    let _ = drive(&mut a, base, Duration::ZERO, SECOND * 120, true);
    ermine_crypto::random::FAIL.with(|f| f.set(false));
    assert!(a.handshake.is_expired());
    assert_eq!(a.next_timer(base.plus(SECOND * 120)), None);
    let mut b = Tunn::new(&ka, &pa, &pb, None, None, 2);
    network_len(b.encapsulate(base, &[1; 20], &mut buf), 148);
    ermine_crypto::random::FAIL.with(|f| f.set(true));
    let mut t = Duration::ZERO;
    while t < SECOND * 120 && !b.handshake.is_expired() {
        t += Duration::from_millis(250);
        assert!(b.begin_initiation(base.plus(t), true).is_none());
        let _ = b.update_timers(base.plus(t), &mut buf);
    }
    ermine_crypto::random::FAIL.with(|f| f.set(false));
    assert!(b.handshake.is_expired(), "no give-up by {t:?}");
    // A refusal with nothing under way waits like a start, or an exit probe is due on every tick.
    let mut c = Tunn::new(&ka, &pa, &pb, None, None, 3);
    c.set_probe(SECOND * 20);
    let later = base.plus(SECOND * 30);
    ermine_crypto::random::FAIL.with(|f| f.set(true));
    let _ = c.format_handshake_initiation(later, &mut buf, false);
    ermine_crypto::random::FAIL.with(|f| f.set(false));
    assert!(c.next_timer(later).is_some_and(|d| d >= SECOND));
}

#[test]
fn deadlines_keep_persistent_and_passive_keepalives() {
    let base = Clock::now();
    let (mut a, mut b) = pair_at(Some(25), base);
    let events = drive(&mut a.tun, base, Duration::ZERO, SECOND * 101, true);
    let keepalives: Vec<_> = events.iter().filter(|e| e.1 == 32).map(|e| e.0).collect();
    assert_eq!(keepalives.len(), 4, "{events:?}");
    for (i, at) in keepalives.iter().enumerate() {
        let want = SECOND * 25 * (u32::try_from(i).unwrap() + 1);
        assert!(
            *at + MS10 >= want && *at < want + Duration::from_millis(300),
            "{events:?}"
        );
    }
    let _ = b.tun.update_timers(base.plus(SECOND * 100), &mut [0; 256]);
    send(&mut a, &mut b, base.plus(SECOND * 100), &ip_packet(60));
    let wait = b
        .tun
        .next_timer(base.plus(SECOND * 100))
        .expect("keepalive due");
    assert!(wait <= SECOND * 10, "{wait:?}");
    let events = drive(&mut b.tun, base, SECOND * 100, SECOND * 111, true);
    assert_eq!(events.first().map(|e| e.1), Some(32), "{events:?}");
}

#[test]
fn deadlines_idle_tunnel_expires_then_handshakes_again() {
    let (mut a, mut b) = pair_with(None);
    let base = Clock::now();
    send(&mut a, &mut b, base, &ip_packet(60));
    // b's keepalive never reaches a, which would handshake and rekey; only the passive side runs.
    let events = drive(&mut b.tun, base, Duration::ZERO, SECOND * 1000, true);
    assert!(events.iter().all(|e| e.1 == 32 || e.1 == 0), "{events:?}");
    assert!(events.iter().any(|e| e.1 == 0), "{events:?}");
    let later = base.plus(SECOND * 1000);
    assert!(a.tun.transport_sender_ref_at(later).is_none());
    let (mut x, mut y, mut z) = ([0; 256], [0; 256], [0; 256]);
    let init = network(a.tun.encapsulate(later, &ip_packet(60), &mut x));
    assert_eq!(init.len(), 148);
    let resp = network(b.tun.decapsulate(later, &mut b.limiter, None, init, &mut y));
    assert!(matches!(
        a.tun.decapsulate(later, &mut a.limiter, None, resp, &mut z),
        TunnResult::WriteToNetwork(_)
    ));
    send(&mut a, &mut b, later.plus(SECOND), &ip_packet(60));
    assert!(a.tun.next_timer(later.plus(SECOND)).is_some());
}

#[test]
fn deadlines_keep_the_idle_probe() {
    let (ka, pa, _, pb) = keys(1, 2);
    // Timers start at Tunn::new; take base first so a slow build cannot look early.
    let base = Clock::now();
    let mut idle = Tunn::new(&ka, &pa, &pb, None, None, 1);
    idle.set_probe(SECOND * 20);
    let events = drive(&mut idle, base, Duration::ZERO, SECOND * 25, true);
    assert_eq!(events.first().map(|e| e.1), Some(148), "{events:?}");
    assert!(
        events[0].0 + MS10 >= SECOND * 20 && events[0].0 < SECOND * 20 + Duration::from_millis(300)
    );
}

#[test]
fn disco_answers_put_the_idle_probe_off() {
    let base = Clock::now();
    let (mut a, mut b) = pair_at(None, base);
    a.tun.set_probe(SECOND * 20);
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let mut handshakes = 0;
    for t in 1..=3600 {
        let now = base.plus(SECOND * t);
        if t % 8 == 0 {
            a.tun.note_alive(now, Duration::from_millis(50));
        }
        if let TunnResult::WriteToNetwork(sent) = a.tun.update_timers(now, &mut x) {
            handshakes += u32::from(sent.len() == 148);
            if let TunnResult::WriteToNetwork(answer) =
                b.tun.decapsulate(now, &mut b.limiter, None, sent, &mut y)
            {
                let _ = a.tun.decapsulate(now, &mut a.limiter, None, answer, &mut x);
            }
        }
        let silent = a.tun.time_since_contact(now);
        assert!(silent < SECOND * 45, "{silent:?} at {t} s");
    }
    assert!((1..=7).contains(&handshakes), "{handshakes}");
    let end = base.plus(SECOND * 3600);
    let events = drive(&mut a.tun, end, Duration::ZERO, SECOND * 21, false);
    assert!(events.iter().any(|e| e.1 == 148), "{events:?}");
}

#[test]
fn disco_answers_do_not_hide_a_peer_without_wireguard() {
    for (data, found) in [(Some(60), 60 + 45), (None, 540 + 45)] {
        let base = Clock::now();
        let (mut a, _) = pair_at(None, base);
        a.tun.set_probe(SECOND * 20);
        let mut buf = [0; 256];
        for t in 1..=1200 {
            let now = base.plus(SECOND * t);
            if data == Some(t) {
                let _ = a.tun.encapsulate(now, &ip_packet(60), &mut buf);
            }
            if t % 8 == 0 {
                a.tun.note_alive(now, Duration::from_millis(50));
            }
            let _ = a.tun.update_timers(now, &mut buf);
            let silent = a.tun.time_since_contact(now);
            assert!(t < found || silent >= SECOND * 45, "{silent:?} at {t} s");
        }
    }
}

#[test]
fn keepalive_owed_when_send_and_receive_share_a_tick() {
    let base = Clock::now();
    let (mut a, mut b) = pair_at(None, base);
    let t = base.plus(SECOND * 2);
    let mut out = [0; 256];
    done(&b.tun.update_timers(base.plus(SECOND), &mut out));
    send(&mut b, &mut a, t, &ip_packet(60));
    send(
        &mut a,
        &mut b,
        t.plus(Duration::from_millis(10)),
        &ip_packet(60),
    );
    done(
        &b.tun
            .update_timers(t.plus(Duration::from_millis(9900)), &mut out),
    );
    network_len(
        b.tun
            .update_timers(t.plus(Duration::from_millis(10100)), &mut out),
        32,
    );
}

#[test]
fn stamps_use_event_time() {
    let base = Clock::now();
    let (mut a, mut b) = pair_at(None, base);
    let mut out = [0; 256];
    done(&b.tun.update_timers(base.plus(SECOND), &mut out));
    send(
        &mut a,
        &mut b,
        base.plus(Duration::from_millis(5900)),
        &ip_packet(60),
    );
    done(
        &b.tun
            .update_timers(base.plus(Duration::from_millis(11500)), &mut out),
    );
    network_len(b.tun.update_timers(base.plus(SECOND * 16), &mut out), 32);
}

#[test]
fn new_handshake_counts_from_first_unanswered_send() {
    let base = Clock::now();
    let (mut a, mut b) = pair_at(None, base);
    let mut out = [0; 256];
    send(&mut b, &mut a, base.plus(SECOND), &ip_packet(60));
    network_len(
        a.tun
            .update_timers(base.plus(Duration::from_millis(11100)), &mut out),
        32,
    );
    let mut wire = [0; 2048];
    network(
        a.tun
            .encapsulate(base.plus(SECOND * 30), &ip_packet(60), &mut wire),
    );
    done(
        &a.tun
            .update_timers(base.plus(Duration::from_millis(30300)), &mut out),
    );
    network(
        a.tun
            .encapsulate(base.plus(SECOND * 40), &ip_packet(60), &mut wire),
    );
    assert!(a.tun.next_timer(base.plus(SECOND * 30)).is_some_and(|d| {
        d >= Duration::from_millis(14900) && d <= Duration::from_millis(15100)
    }));
    done(
        &a.tun
            .update_timers(base.plus(Duration::from_millis(44900)), &mut out),
    );
    network_len(
        a.tun
            .update_timers(base.plus(Duration::from_millis(45100)), &mut out),
        148,
    );
}

#[test]
fn authenticated_receive_disarms_the_new_handshake() {
    let base = Clock::now();
    let (mut a, mut b) = pair_at(None, base);
    let mut out = [0; 256];
    let mut wire = [0; 2048];
    network(
        a.tun
            .encapsulate(base.plus(SECOND * 30), &ip_packet(60), &mut wire),
    );
    send(&mut b, &mut a, base.plus(SECOND * 35), &[]);
    let r = a.tun.update_timers(base.plus(SECOND * 46), &mut out);
    done(&r);
}

#[test]
fn initiator_indexes_avoid_the_current_slot() {
    let (mut a, mut b) = pair_with(None);
    let now = Clock::now();
    let old = a.tun.current;
    let old_index = u32::try_from(old).unwrap();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let mut last = Vec::new();
    for _ in 0..9 {
        last = network(a.tun.format_handshake_initiation(now, &mut x, true)).to_vec();
        let index = u32::from_le_bytes(last[4..8].try_into().unwrap());
        assert_ne!(index as usize % N_SESSIONS, old % N_SESSIONS);
    }
    let resp = network(b.tun.decapsulate(now, &mut b.limiter, None, &last, &mut y)).to_vec();
    network_len(
        a.tun.decapsulate(now, &mut a.limiter, None, &resp, &mut x),
        32,
    );
    assert!(a.tun.transport_receiver(old_index).is_some());
    let mut wire = [0; 2048];
    let data = network(b.tun.encapsulate(now, &ip_packet(60), &mut wire)).to_vec();
    assert!(matches!(
        a.tun.decapsulate(now, &mut a.limiter, None, &data, &mut x),
        TunnResult::WriteToTunnel(..)
    ));
}

fn init_from(secret: &StaticSecret, to: &PublicKey, now: Clock) -> Vec<u8> {
    let public = PublicKey::from(secret);
    let mut tun = Tunn::new(secret, &public, to, None, None, 3);
    let mut x = [0; 256];
    network(tun.format_handshake_initiation(now, &mut x, true)).to_vec()
}

#[test]
fn half_from_another_peer_is_wrong_key_and_changes_nothing() {
    let (_, pa, kb, pb) = keys(1, 2);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let now = Clock::now();
    let init = init_from(&StaticSecret::from([3; 32]), &pb, now);
    let (p, half) = opened(&init, &kb, &pb);
    let mut y = [0; 256];
    error(
        b.handle_handshake_init_with(now, &p, &half, &mut y),
        WireGuardError::WrongKey,
    );
    assert!(b.transport_sender().is_none());
    assert!(b.time_since_last_handshake(now).is_none());
}

#[test]
fn an_incoming_initiation_costs_four_scalar_mults() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let init = network(a.format_handshake_initiation(now, &mut x, true)).to_vec();
    let before = scalar_mults();
    let (p, half) = opened(&init, &kb, &pb);
    network_len(b.handle_handshake_init_with(now, &p, &half, &mut y), 92);
    // Four, plus the static secret once per peer.
    assert_eq!(scalar_mults() - before, 5);
    let init = network(a.format_handshake_initiation(now, &mut x, true)).to_vec();
    let before = scalar_mults();
    let (p, half) = opened(&init, &kb, &pb);
    network_len(b.handle_handshake_init_with(now, &p, &half, &mut y), 92);
    assert_eq!(scalar_mults() - before, 4);
}

#[test]
fn a_new_tunnel_costs_no_scalar_mult_and_a_low_order_key_is_tried_once() {
    let (ka, pa, _, pb) = keys(1, 2);
    let before = scalar_mults();
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    assert_eq!(scalar_mults(), before);
    let now = Clock::now();
    let job = a.begin_initiation(now, false).unwrap();
    let _ = job.run().unwrap();
    let mut bad = Tunn::new(&ka, &pa, &PublicKey::from([0; 32]), None, None, 2);
    let job = bad.begin_initiation(now, false).unwrap();
    assert!(matches!(job.run(), Err(WireGuardError::WrongKey)));
    let before = scalar_mults();
    assert!(bad.handshake.is_in_progress());
    assert!(bad.begin_initiation(now, true).is_none());
    assert!(!bad.handshake.is_in_progress());
    bad.set_probe(Duration::from_secs(20));
    let later = now.plus(Duration::from_secs(30));
    assert!(bad.begin_initiation(later, true).is_none());
    assert!(
        bad.next_timer(later)
            .is_some_and(|d| d >= Duration::from_secs(1))
    );
    let mut buf = [0; 256];
    assert!(matches!(
        bad.format_handshake_initiation(now, &mut buf, true),
        TunnResult::Err(WireGuardError::WrongKey)
    ));
    assert_eq!(scalar_mults(), before);
}

#[test]
fn persistent_keepalive_keeps_trying_a_peer_that_does_not_answer() {
    const HOUR: Duration = Duration::from_secs(3600);
    let base = Clock::now();
    let (ka, pa, _, pb) = keys(1, 2);
    let mut fresh = Tunn::new(&ka, &pa, &pb, None, Some(25), 1);
    fresh.start_at(base);
    let (mut gone, mut peer) = pair_at(Some(25), base);
    for tun in [&mut fresh, &mut gone.tun] {
        let events = drive(tun, base, Duration::ZERO, HOUR, false);
        let starts: Vec<Duration> = events.iter().filter(|e| e.1 == 148).map(|e| e.0).collect();
        assert!(starts.len() > 400, "{}", starts.len());
        for pair in starts.windows(2) {
            assert!(pair[1].saturating_sub(pair[0]) < SECOND * 31, "{pair:?}");
        }
        assert!(starts[0] < SECOND * 150, "{:?}", starts[0]);
        assert!(HOUR.saturating_sub(starts[starts.len() - 1]) < SECOND * 31);
        let ends: Vec<Duration> = events.iter().filter(|e| e.1 == 0).map(|e| e.0).collect();
        assert!(ends.len() >= 25, "{}", ends.len());
        for end in &ends {
            let next = starts.iter().find(|s| *s > end).expect("a next attempt");
            let wait = next.saturating_sub(*end);
            assert!(wait >= SECOND * 25 && wait < SECOND * 26, "{wait:?}");
        }
    }
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let mut t = HOUR;
    let init = loop {
        t += gone.tun.next_timer(base.plus(t)).expect("a deadline");
        if let TunnResult::WriteToNetwork(p) = gone.tun.update_timers(base.plus(t), &mut x)
            && p.len() == 148
        {
            break p;
        }
        assert!(t < HOUR + SECOND * 120);
    };
    let now = base.plus(t);
    let resp = network(
        peer.tun
            .decapsulate(now, &mut peer.limiter, None, init, &mut y),
    );
    network_len(
        gone.tun
            .decapsulate(now, &mut gone.limiter, None, resp, &mut x),
        32,
    );
    assert!(gone.tun.transport_sender_ref_at(now).is_some());

    let mut deferred = Tunn::new(&ka, &pa, &pb, None, Some(25), 1);
    deferred.start_at(base);
    let mut job = None;
    done(&deferred.update_timers_deferred(base.plus(SECOND * 25), &mut x, &mut job));
    assert!(job.take().is_some());
    error(
        deferred.update_timers_deferred(base.plus(SECOND * 116), &mut x, &mut job),
        WireGuardError::ConnectionExpired,
    );
    error(
        deferred.update_timers_deferred(base.plus(SECOND * 140), &mut x, &mut job),
        WireGuardError::ConnectionExpired,
    );
    assert!(job.is_none());
    done(&deferred.update_timers_deferred(base.plus(SECOND * 141), &mut x, &mut job));
    assert!(job.is_some());

    let mut quiet = Tunn::new(&ka, &pa, &pb, None, None, 1);
    quiet.start_at(base);
    network_len(quiet.encapsulate(base, &[1; 20], &mut x), 148);
    let events = drive(&mut quiet, base, Duration::ZERO, HOUR, false);
    assert!(events.iter().all(|e| e.0 < SECOND * 91), "{events:?}");
    assert_eq!(quiet.next_timer(base.plus(HOUR)), None);
    network_len(quiet.encapsulate(base.plus(HOUR), &[1; 20], &mut x), 148);
}

// While `timers_due` is false, `update_timers` has nothing to do and `next_timer` is no earlier
// than the parked one, whatever traffic, handshakes and time did since.
#[test]
fn a_parked_tunnel_is_due_as_soon_as_its_timers_are() {
    fn check(side: &mut Side, now: Clock, run: bool) {
        if side.tun.timers_due(now) {
            return;
        }
        let (next, parked) = (side.tun.next_timer(now), side.tun.parked_timer(now));
        assert!(
            next.is_none_or(|n| parked.is_some_and(|p| n >= p && p > Duration::ZERO)),
            "{next:?} {parked:?}"
        );
        if run {
            let mut buf = [0; 256];
            let result = side.tun.update_timers(now, &mut buf);
            assert!(
                matches!(
                    result,
                    TunnResult::Done | TunnResult::Err(WireGuardError::ConnectionExpired)
                ),
                "{result:?}"
            );
            side.tun.park_timers(now);
        }
    }
    fn deliver(from: &mut Side, to: &mut Side, now: Clock, mut datagram: Vec<u8>, hops: u8) {
        let mut out = [0; 2048];
        let (mut from, mut to) = (from, to);
        for _ in 0..hops {
            let TunnResult::WriteToNetwork(reply) =
                to.tun
                    .decapsulate(now, &mut to.limiter, None, &datagram, &mut out)
            else {
                return;
            };
            datagram = reply.to_vec();
            (from, to) = (to, from);
        }
    }
    let mut seed = 0x9e37_79b9_u32;
    let mut random = move |below: u32| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 8) % below
    };
    for round in 0..27_u32 {
        let base = Clock::now();
        let keepalive = [None, Some(25), Some(3)][round as usize % 3];
        let (mut a, mut b) = pair_at(keepalive, base);
        if round % 4 == 1 {
            b.tun.set_probe(SECOND * 40);
        }
        let loss = [0, 2, 6][round as usize / 3 % 3];
        let mut t = Duration::ZERO;
        let mut wire = [0; 2048];
        for _ in 0..1000 {
            let now = base.plus(t);
            let (from, to) = if random(2) == 0 {
                (&mut a, &mut b)
            } else {
                (&mut b, &mut a)
            };
            let lost = random(8) < loss;
            match random(10) {
                0..=3 => {
                    let packet = ip_packet(60);
                    if let TunnResult::WriteToNetwork(p) =
                        from.tun.encapsulate(now, &packet, &mut wire)
                        && !lost
                    {
                        let datagram = p.to_vec();
                        deliver(from, to, now, datagram, 3);
                    }
                }
                4..=6 => {
                    let timed = from.tun.update_timers(now, &mut wire);
                    let datagram = match timed {
                        TunnResult::WriteToNetwork(p) if !lost => Some(p.to_vec()),
                        _ => None,
                    };
                    from.tun.park_timers(now);
                    if let Some(datagram) = datagram {
                        deliver(from, to, now, datagram, 3);
                    }
                }
                7 if lost => from.tun.set_probe(SECOND * random(60)),
                7 => t += Duration::from_millis(u64::from(random(900))),
                8 => t += SECOND * random(30),
                9 if lost => t += SECOND * (110 + random(60)),
                _ => t += SECOND * random(400),
            }
            let now = base.plus(t);
            let run = random(3) == 0;
            check(&mut a, now, run);
            check(&mut b, now, run);
        }
    }
}

#[test]
fn persistent_keepalive_is_sent_while_a_rekey_is_in_progress() {
    let base = Clock::now();
    let (mut a, _) = pair_at(Some(25), base);
    let mut out = [0; 256];
    network_len(
        a.tun
            .format_handshake_initiation(base.plus(SECOND * 24), &mut out, true),
        148,
    );
    // The retransmission is not due until 29 s: the keepalive is the next event.
    assert!(
        a.tun
            .next_timer(base.plus(SECOND * 24))
            .is_some_and(|d| d <= SECOND * 2)
    );
    network_len(
        a.tun
            .update_timers(base.plus(Duration::from_millis(25100)), &mut out),
        32,
    );
}

#[test]
fn keepalives_wait_when_the_session_is_gone() {
    let base = Clock::now();
    let (ka, pa, _, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, Some(25), 1);
    let mut out = [0; 256];
    network_len(a.format_handshake_initiation(base, &mut out, false), 148);
    network_len(a.update_timers(base.plus(SECOND * 26), &mut out), 148);
}

#[test]
fn data_received_arms_the_keepalive_before_ip_validation() {
    let base = Clock::now();
    let (mut a, mut b) = pair_at(None, base);
    let mut out = [0; 256];
    let mut wire = [0; 2048];
    let junk = [0xff; 40];
    let bytes = network(b.tun.encapsulate(base, &junk, &mut wire)).to_vec();
    let mut tun_out = [0; 2048];
    assert!(matches!(
        a.tun
            .decapsulate(base, &mut a.limiter, None, &bytes, &mut tun_out),
        TunnResult::Err(WireGuardError::InvalidPacket)
    ));
    done(
        &a.tun
            .update_timers(base.plus(Duration::from_millis(9900)), &mut out),
    );
    network_len(
        a.tun
            .update_timers(base.plus(Duration::from_millis(10100)), &mut out),
        32,
    );
}

fn opened<'a>(
    datagram: &'a [u8],
    private: &StaticSecret,
    public: &PublicKey,
) -> (wire::HandshakeInit<'a>, HalfHandshake) {
    let Ok(Packet::HandshakeInit(p)) = parse_incoming(datagram) else {
        panic!("init");
    };
    let half = parse_handshake_anon(private, public, &p).unwrap();
    (p, half)
}

fn response(datagram: &[u8]) -> HandshakeResponse<'_> {
    let Ok(Packet::HandshakeResponse(p)) = parse_incoming(datagram) else {
        panic!("response");
    };
    p
}

#[test]
fn a_split_handshake_carries_data() {
    let now = Clock::now();
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let (mut x, mut y) = ([0; 256], [0; 256]);

    let prepared = a.begin_initiation(now, false).unwrap().run().unwrap();
    let init = network(a.finish_initiation(now, &prepared, &mut y)).to_vec();

    let (p, half) = opened(&init, &kb, &pb);
    let prepared = b.begin_reply().run(&p, &half).unwrap();
    let resp = network(b.finish_reply(now, &prepared, &mut y)).to_vec();

    let keys = a.begin_response(&response(&resp)).unwrap().run().unwrap();
    let keepalive = network(a.finish_response(now, &keys, &mut x)).to_vec();
    let mut lim = RateLimiter::new(&pb, 100);
    done(&b.decapsulate(now, &mut lim, None, &keepalive, &mut y));
    let mut wire = [0; 2048];
    let data = network(a.encapsulate(now, &ip_packet(60), &mut wire)).to_vec();
    assert!(matches!(
        b.decapsulate(now, &mut lim, None, &data, &mut y),
        TunnResult::WriteToTunnel(..)
    ));
    let data = network(b.encapsulate(now, &ip_packet(60), &mut wire)).to_vec();
    let mut lim = RateLimiter::new(&pa, 100);
    assert!(matches!(
        a.decapsulate(now, &mut lim, None, &data, &mut x),
        TunnResult::WriteToTunnel(..)
    ));
}

#[test]
fn commits_cost_no_scalar_mult() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);

    let job = a.begin_initiation(now, false).unwrap();
    let before = scalar_mults();
    let prepared = job.run().unwrap();
    assert_eq!(scalar_mults() - before, 3);
    let init = network(a.finish_initiation(now, &prepared, &mut x)).to_vec();
    assert_eq!(scalar_mults() - before, 3);

    let (p, half) = opened(&init, &kb, &pb);
    let job = b.begin_reply();
    let before = scalar_mults();
    let prepared = job.run(&p, &half).unwrap();
    assert_eq!(scalar_mults() - before, 4);
    let resp = network(b.finish_reply(now, &prepared, &mut y)).to_vec();
    let job = a.begin_response(&response(&resp)).unwrap();
    let keys = job.run().unwrap();
    network_len(a.finish_response(now, &keys, &mut x), 32);
    // Committing costs none: only hashing and key setup run under the lock.
    assert_eq!(scalar_mults() - before, 6);

    let job = a.begin_initiation(now, true).unwrap();
    let before = scalar_mults();
    job.run().unwrap();
    assert_eq!(scalar_mults() - before, 2);
}

#[test]
fn an_older_initiation_committed_after_a_newer_one_is_rejected() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let first = network(a.format_handshake_initiation(now, &mut x, true)).to_vec();
    let second = network(a.format_handshake_initiation(now, &mut x, true)).to_vec();

    let (p1, half1) = opened(&first, &kb, &pb);
    let (p2, half2) = opened(&second, &kb, &pb);
    let older = b.begin_reply().run(&p1, &half1).unwrap();
    let newer = b.begin_reply().run(&p2, &half2).unwrap();
    let copy = b.begin_reply().run(&p2, &half2).unwrap();
    let resp = network(b.finish_reply(now, &newer, &mut y)).to_vec();
    let index = u32::from_le_bytes(resp[4..8].try_into().unwrap());
    error(
        b.finish_reply(now, &older, &mut y),
        WireGuardError::WrongTai64nTimestamp,
    );
    error(
        b.finish_reply(now, &copy, &mut y),
        WireGuardError::DuplicateInitiation,
    );
    let again = b.begin_reply().run(&p2, &half2);
    assert_eq!(again.err(), Some(WireGuardError::DuplicateInitiation));
    error(
        b.decapsulate(now, &mut RateLimiter::new(&pb, 100), None, &second, &mut y),
        WireGuardError::DuplicateInitiation,
    );
    assert!(b.transport_receiver(index).is_some());
    assert_eq!(b.handshake.inc_index_for_test(), index + 1);

    let before = scalar_mults();
    let replay = b.begin_reply().run(&p1, &half1);
    assert_eq!(replay.err(), Some(WireGuardError::WrongTai64nTimestamp));
    assert_eq!(scalar_mults(), before);

    let mut lim = RateLimiter::new(&pa, 100);
    network_len(a.decapsulate(now, &mut lim, None, &resp, &mut x), 32);
}

#[test]
fn results_for_a_replaced_tunnel_are_discarded() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);

    let stale = a.begin_initiation(now, false).unwrap().run().unwrap();
    let init = network(a.format_handshake_initiation(now, &mut x, true)).to_vec();
    let (p, half) = opened(&init, &kb, &pb);
    let reply = b.begin_reply().run(&p, &half).unwrap();
    let again = b.begin_reply().run(&p, &half).unwrap();
    let resp = network(b.finish_reply(now, &again, &mut y)).to_vec();
    let keys = a.begin_response(&response(&resp)).unwrap().run().unwrap();

    let memory = a.memory();
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    a.restore(memory);
    assert!(a.begin_initiation(now, false).is_some());
    error(
        a.finish_initiation(now, &stale, &mut x),
        WireGuardError::UnexpectedPacket,
    );
    error(
        a.finish_response(now, &keys, &mut x),
        WireGuardError::UnexpectedPacket,
    );
    // Not a replay for the new tunnel: only the identity stops it.
    error(
        b.finish_reply(now, &reply, &mut y),
        WireGuardError::UnexpectedPacket,
    );
    assert!(a.transport_sender().is_none() && b.transport_sender().is_none());
    assert!(b.time_since_last_handshake(now).is_none());
}

#[test]
fn a_reply_commits_into_the_state_it_finds() {
    let base = Clock::now();
    let (mut a, mut b) = pair_at(None, base);
    let now = base.plus(SECOND);
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let old = b.tun.current;

    let init = network(a.tun.format_handshake_initiation(now, &mut x, true)).to_vec();
    let (_, _, kb, pb) = keys(1, 2);
    let (p, half) = opened(&init, &kb, &pb);
    let reply = b.tun.begin_reply().run(&p, &half).unwrap();

    send(&mut a, &mut b, now, &ip_packet(60));
    let ours = b.tun.begin_initiation(now, true).unwrap();
    let ours = ours.run().unwrap();
    assert!(b.tun.handshake.is_in_progress());

    let resp = network(b.tun.finish_reply(now, &reply, &mut y)).to_vec();
    let index = u32::from_le_bytes(resp[4..8].try_into().unwrap());
    assert_ne!(index as usize % N_SESSIONS, old % N_SESSIONS);
    assert!(!b.tun.handshake.is_in_progress());
    error(
        b.tun.finish_initiation(now, &ours, &mut y),
        WireGuardError::UnexpectedPacket,
    );

    let keepalive = network(a.tun.decapsulate(now, &mut a.limiter, None, &resp, &mut x)).to_vec();
    done(
        &b.tun
            .decapsulate(now, &mut b.limiter, None, &keepalive, &mut y),
    );
    assert_eq!(b.tun.current, index as usize);
    send(&mut a, &mut b, now, &ip_packet(60));
    send(&mut b, &mut a, now, &ip_packet(60));
}

#[test]
fn a_deferred_initiation_is_in_progress_and_retried_like_a_lost_one() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let base = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let mut job = None;

    let mut slot = None;
    done(&a.encapsulate_with(base, &ip_packet(60), &mut x, Some(&mut slot)));
    let lost = slot.take().unwrap().run().unwrap();
    assert!(a.begin_initiation(base, false).is_none());
    done(&a.encapsulate(base, &ip_packet(60), &mut x));
    done(&a.format_handshake_initiation(base, &mut x, false));

    let early = base.plus(REKEY_TIMEOUT.saturating_sub(SECOND));
    done(&a.update_timers_deferred(early, &mut x, &mut job));
    assert!(job.is_none());
    assert!(a.next_timer(early).unwrap() >= SECOND);
    let late = base.plus(REKEY_TIMEOUT + SECOND);
    done(&a.update_timers_deferred(late, &mut x, &mut job));
    let retry = job.take().unwrap().run().unwrap();
    done(&a.update_timers_deferred(late, &mut x, &mut job));
    assert!(job.is_none());
    error(
        a.finish_initiation(late, &lost, &mut x),
        WireGuardError::UnexpectedPacket,
    );
    let init = network(a.finish_initiation(late, &retry, &mut x)).to_vec();

    // While a retry is being built the initiation already sent stays answerable.
    let later = late.plus(REKEY_TIMEOUT + SECOND);
    done(&a.update_timers_deferred(later, &mut x, &mut job));
    let unused = job.take().unwrap().run().unwrap();
    let mut lim = RateLimiter::new(&pb, 100);
    let resp = network(b.decapsulate(later, &mut lim, None, &init, &mut y)).to_vec();
    let keys = a.begin_response(&response(&resp)).unwrap().run().unwrap();
    network_len(a.finish_response(later, &keys, &mut x), 32);
    assert!(!a.handshake.is_in_progress());
    error(
        a.finish_initiation(later, &unused, &mut x),
        WireGuardError::UnexpectedPacket,
    );
    assert_eq!(
        a.begin_response(&response(&resp)).err(),
        Some(WireGuardError::UnexpectedPacket)
    );
}

#[test]
fn two_copies_of_a_response_in_flight_install_one_session() {
    let (ka, pa, kb, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut b = Tunn::new(&kb, &pb, &pa, None, None, 2);
    let now = Clock::now();
    let (mut x, mut y) = ([0; 256], [0; 256]);
    let init = network(a.format_handshake_initiation(now, &mut x, true)).to_vec();
    let mut lim = RateLimiter::new(&pb, 100);
    let resp = network(b.decapsulate(now, &mut lim, None, &init, &mut y)).to_vec();
    let one = a.begin_response(&response(&resp)).unwrap().run().unwrap();
    let two = a.begin_response(&response(&resp)).unwrap().run().unwrap();
    network_len(a.finish_response(now, &one, &mut x), 32);
    let first = a.transport_sender().unwrap();
    error(
        a.finish_response(now, &two, &mut x),
        WireGuardError::UnexpectedPacket,
    );
    assert!(std::sync::Arc::ptr_eq(
        &first,
        &a.transport_sender().unwrap()
    ));
}

#[test]
fn a_handshake_started_after_a_long_suspend_is_kept() {
    let base = Clock::now();
    let (mut a, _) = pair_at(None, base);
    let mut x = [0; 256];
    let mut job = None;
    let resumed = base.plus(REJECT_AFTER_TIME * 4);
    let packet = ip_packet(60);
    done(
        &a.tun
            .encapsulate_with(resumed, &packet, &mut x, Some(&mut job)),
    );
    done(&a.tun.update_timers_deferred(resumed, &mut x, &mut None));
    assert!(!a.tun.handshake.is_expired());
    assert_ne!(a.tun.next_timer(resumed), Some(Duration::ZERO));
    let sent = job.take().unwrap().run().unwrap();
    network_len(a.tun.finish_initiation(resumed, &sent, &mut x), 148);
}

#[test]
fn an_expired_tunnel_retries_a_deferred_initiation_that_never_returns() {
    let base = Clock::now();
    let (mut a, _) = pair_at(None, base);
    let mut x = [0; 256];
    let mut job = None;
    let dead = base.plus(REJECT_AFTER_TIME * 3 + SECOND);
    error(
        a.tun.update_timers_deferred(dead, &mut x, &mut job),
        WireGuardError::ConnectionExpired,
    );
    assert!(a.tun.handshake.is_expired());
    done(
        &a.tun
            .encapsulate_with(dead, &ip_packet(60), &mut x, Some(&mut job)),
    );
    drop(job.take().unwrap());
    let late = dead.plus(REKEY_TIMEOUT + SECOND);
    done(&a.tun.update_timers_deferred(late, &mut x, &mut job));
    let retry = job.take().unwrap().run().unwrap();
    network_len(a.tun.finish_initiation(late, &retry, &mut x), 148);
}

#[test]
fn a_deep_handshake_queue_is_load_for_a_second() {
    let (ka, pa, _, pb) = keys(1, 2);
    let mut a = Tunn::new(&ka, &pa, &pb, None, None, 1);
    let mut lim = RateLimiter::new(&pb, 100);
    let now = Clock::now();
    let mut x = [0; 256];
    let init = network(a.format_handshake_initiation(now, &mut x, true)).to_vec();
    let addr = Some(Origin::Addr("192.0.2.1".parse().unwrap()));
    let mut out = [0; 64];
    lim.backlog(now, 7, 8);
    assert!(
        lim.verify_from(now, addr, || false, &init, &mut out)
            .is_ok()
    );
    lim.backlog(now, 8, 8);
    for at in [now, now.plus(Duration::from_millis(999))] {
        lim.backlog(at, 0, 8);
        assert!(matches!(
            lim.verify_from(at, addr, || false, &init, &mut out),
            Err(TunnResult::WriteToNetwork(reply)) if reply.len() == 64
        ));
    }
    let after = now.plus(SECOND);
    assert!(
        lim.verify_from(after, addr, || false, &init, &mut out)
            .is_ok()
    );
    lim.backlog(after, 0, 0);
    assert!(
        lim.verify_from(after, addr, || false, &init, &mut out)
            .is_ok()
    );
    lim.backlog(after, 1, 0);
    assert!(
        lim.verify_from(after, addr, || false, &init, &mut out)
            .is_err()
    );
}

#[test]
fn only_exact_sizes_and_types_parse() {
    const RETRY: u32 = 1 << 31;
    for len in 0..2048 {
        for kind in 0..6u32 {
            for flags in [0, RETRY, 1 << 8, 1 << 30, RETRY | 1 << 16] {
                let mut m = vec![0; len];
                if len >= 4 {
                    m[..4].copy_from_slice(&(kind | flags).to_le_bytes());
                }
                let want = match (kind, flags, len) {
                    (1, 0 | RETRY, 148 | 1348) => "init",
                    (2, 0 | RETRY, 92 | 1196) => "response",
                    (3, 0, 64) => "cookie",
                    (4, 0, 32..) => "data",
                    _ => "",
                };
                let got = match parse_incoming(&m) {
                    Ok(Packet::HandshakeInit(p)) => {
                        assert_eq!(p.keyed() == pq::Keyed::Hybrid, len == 1348);
                        "init"
                    }
                    Ok(Packet::HandshakeResponse(_)) => "response",
                    Ok(Packet::PacketCookieReply(_)) => "cookie",
                    Ok(Packet::PacketData(_)) => "data",
                    Err(_) => "",
                };
                assert_eq!(got, want, "{kind} {flags:x} {len}");
                let handshake = matches!(kind, 1 | 2) && flags == RETRY && len >= 4;
                assert_eq!(is_retry(&m), handshake);
            }
        }
    }
}

// No key material until a handshake.
#[cfg(target_pointer_width = "64")]
#[test]
fn tunnel_size() {
    assert!(size_of::<Tunn>() <= 960, "{}", size_of::<Tunn>());
}

mod hybrid {
    use super::*;
    use crate::pq::{Hybrid, Keyed, kem_ops};

    const INIT: usize = 1348;
    const RESP: usize = 1196;

    struct Pair {
        now: Clock,
        a: Side,
        b: Side,
    }

    fn pair(a: Hybrid, b: Hybrid) -> Pair {
        let (ka, pa, kb, pb) = keys(1, 2);
        let mut p = Pair {
            now: Clock::now(),
            a: Side {
                tun: Tunn::new(&ka, &pa, &pb, None, None, 1),
                limiter: RateLimiter::new(&pa, 100_000),
            },
            b: Side {
                tun: Tunn::new(&kb, &pb, &pa, None, None, 2),
                limiter: RateLimiter::new(&pb, 100_000),
            },
        };
        p.a.tun.set_hybrid(a, false);
        p.b.tun.set_hybrid(b, false);
        p
    }

    impl Side {
        fn initiate(&mut self, now: Clock) -> Vec<u8> {
            let mut out = [0; 2048];
            match self.tun.format_handshake_initiation(now, &mut out, true) {
                TunnResult::WriteToNetwork(m) => m.to_vec(),
                other => panic!("{other:?}"),
            }
        }
        fn take(&mut self, now: Clock, m: &[u8]) -> Result<Vec<u8>, WireGuardError> {
            let mut out = [0; 2048];
            let from = Some(std::net::IpAddr::from([192, 0, 2, 1]));
            match self
                .tun
                .decapsulate(now, &mut self.limiter, from, m, &mut out)
            {
                TunnResult::WriteToNetwork(m) => Ok(m.to_vec()),
                TunnResult::Done => Ok(Vec::new()),
                TunnResult::Err(e) => Err(e),
                other @ TunnResult::WriteToTunnel(_) => panic!("{other:?}"),
            }
        }
        fn take_signed(&mut self, now: Clock, m: &[u8]) -> Result<Vec<u8>, WireGuardError> {
            let m = sign(self.public(), m);
            self.take(now, &m)
        }
        fn public(&self) -> PublicKey {
            self.tun.handshake.static_public()
        }
        fn keyed(&self, now: Clock) -> Option<Keyed> {
            self.tun.current_keyed(now)
        }
    }

    fn sign(to: PublicKey, m: &[u8]) -> Vec<u8> {
        let mut m = m.to_vec();
        let at = m.len() - 32;
        let key = ermine_crypto::blake2s::hash(&[b"mac1----", to.as_bytes()]);
        let mac = ermine_crypto::blake2s::mac16(&key, &[&m[..at]]);
        m[at..at + 16].copy_from_slice(&mac);
        m
    }

    fn run(p: &mut Pair) -> Result<(usize, usize, Keyed), WireGuardError> {
        let now = p.now;
        let m1 = p.a.initiate(now);
        let m2 = p.b.take(now, &m1)?;
        let m3 = p.a.take(now, &m2)?;
        p.b.take(now, &m3)?;
        let keyed = p.a.keyed(now).expect("session");
        assert_eq!(p.b.keyed(now), Some(keyed));
        Ok((m1.len(), m2.len(), keyed))
    }

    #[test]
    fn every_pair_of_modes() {
        use Hybrid::{Answer, Require, Use};
        for a in [Answer, Use, Require] {
            for b in [Answer, Use, Require] {
                let mut p = pair(a, b);
                let got = run(&mut p);
                let want = match (a.initiates(), b) {
                    (true, _) => Ok((INIT, RESP, Keyed::Hybrid)),
                    (false, Require) => Err(WireGuardError::ClassicalRefused),
                    (false, _) => Ok((148, 92, Keyed::Classical)),
                };
                assert_eq!(got, want, "{a:?} {b:?}");
                if got.is_err() {
                    continue;
                }
                for _ in 0..2 {
                    let now = p.now;
                    let wire = send(&mut p.a, &mut p.b, now, &ip_packet(900));
                    assert!(wire.len() > 900);
                    send(&mut p.b, &mut p.a, now, &ip_packet(60));
                    p.now = p.now.plus(SECOND * 120);
                    assert_eq!(run(&mut p), want, "{a:?} {b:?}: rekey");
                }
            }
        }
    }

    #[test]
    fn a_flipped_bit_gives_no_session() {
        let mut p = pair(Hybrid::Use, Hybrid::Use);
        let now = p.now;
        let m1 = p.a.initiate(now);
        let ops = kem_ops();
        for at in (8..INIT - 32)
            .step_by(7)
            .chain([40, 1239, 1240, 1287, 1288, 1315])
        {
            let mut bad = m1.clone();
            bad[at] ^= 1 << (at % 8);
            assert!(p.b.take(now, &bad).is_err(), "MAC1 covers {at}");
            assert!(p.b.take_signed(now, &bad).is_err(), "{at}");
        }
        assert_eq!(
            kem_ops(),
            ops,
            "no ML-KEM work for a message that does not open"
        );
        let m2 = p.b.take(now, &m1).expect("answered");
        for at in (4..RESP - 32)
            .step_by(5)
            .chain([8, 12, 44, 1147, 1148, 1163])
        {
            // The sender index is not authenticated, by design.
            if (4..8).contains(&at) {
                continue;
            }
            let mut bad = m2.clone();
            bad[at] ^= 1 << (at % 8);
            assert!(p.a.take_signed(now, &bad).is_err(), "{at}");
            assert_eq!(p.a.keyed(now), None);
        }
        let m3 = p.a.take(now, &m2).expect("still open");
        p.b.take(now, &m3).expect("confirmed");
        assert_eq!(p.b.keyed(now), Some(Keyed::Hybrid));
    }

    #[test]
    fn mangled_messages_give_no_session() {
        let mut p = pair(Hybrid::Use, Hybrid::Use);
        let now = p.now;
        let m1 = p.a.initiate(now);
        let m2 = p.b.take(now, &m1).expect("answered");
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 20) as usize % n
        };
        let sizes = [148, 92, INIT, RESP, INIT - 1, RESP + 1, 64, 33, 32];
        let mut to = pair(Hybrid::Answer, Hybrid::Answer).b;
        for _ in 0..1000 {
            let first = next(2) == 0;
            let mut bad = if first { m1.clone() } else { m2.clone() };
            for _ in 0..=next(6) {
                // Not the sender index of a response, which only MAC1 covers.
                let at = 8 + next(bad.len() - 8 - 32);
                bad[at] ^= 1 + next(255) as u8;
            }
            if next(3) == 0 {
                bad.resize(sizes[next(sizes.len())], 0);
            }
            if next(4) == 0 {
                bad[3] ^= 0x80;
            }
            assert!(to.take_signed(now, &bad).is_err());
            assert!(p.a.take_signed(now, &bad).is_err());
            assert_eq!(p.a.keyed(now), None);
        }
        p.a.take(now, &m2).expect("still open");
        to.take(now, &m1).expect("still answers");
    }

    #[test]
    fn messages_cut_to_the_other_type_are_refused() {
        let mut p = pair(Hybrid::Use, Hybrid::Use);
        let now = p.now;
        let m1 = p.a.initiate(now);
        let cut = [&m1[..40], &m1[1240..]].concat();
        assert_eq!(cut.len(), 148);
        assert!(p.b.take_signed(now, &cut).is_err());
        let m2 = p.b.take(now, &m1).expect("answered");
        let cut = [&m2[..44], &m2[1148..]].concat();
        assert_eq!(
            p.a.take_signed(now, &cut),
            Err(WireGuardError::ClassicalRefused)
        );
        let mut p = pair(Hybrid::Answer, Hybrid::Answer);
        let m1 = p.a.initiate(now);
        let grown = [&m1[..40], &[7; 1200], &m1[40..]].concat();
        assert!(p.b.take_signed(now, &grown).is_err());
        let m2 = p.b.take(now, &m1).expect("answered");
        let grown = [&m2[..44], &[7; 1104], &m2[44..]].concat();
        assert_eq!(
            p.a.take_signed(now, &grown),
            Err(WireGuardError::HybridRefused)
        );
        let m3 = p.a.take(now, &m2).expect("session");
        p.b.take(now, &m3).expect("confirmed");
    }

    #[test]
    fn a_key_outside_the_modulus_is_refused_and_consumes_nothing() {
        let mut p = pair(Hybrid::Use, Hybrid::Use);
        let now = p.now;
        let built = |p: &mut Pair, bad: bool| {
            let mut job = p.a.tun.begin_initiation(now, true).expect("job");
            job.break_key(bad);
            let built = job.run().expect("built");
            let mut out = [0; 2048];
            match p.a.tun.finish_initiation(now, &built, &mut out) {
                TunnResult::WriteToNetwork(m) => m.to_vec(),
                other => panic!("{other:?}"),
            }
        };
        let bad = built(&mut p, true);
        assert_eq!(p.b.take(now, &bad), Err(WireGuardError::WrongKey));
        assert_eq!(p.b.take(now, &bad), Err(WireGuardError::WrongKey));
        let good = built(&mut p, false);
        assert!(p.b.take(now, &good).is_ok());
    }

    #[test]
    fn replays_and_copies() {
        let mut p = pair(Hybrid::Use, Hybrid::Use);
        let now = p.now;
        let m1 = p.a.initiate(now);
        let m2 = p.b.take(now, &m1).expect("answered");
        let ops = kem_ops();
        assert_eq!(p.b.take(now, &m1), Err(WireGuardError::DuplicateInitiation));
        let newer = p.a.initiate(now);
        assert!(p.b.take(now, &newer).is_ok());
        assert_eq!(
            p.b.take(now, &m1),
            Err(WireGuardError::WrongTai64nTimestamp)
        );
        assert_eq!(kem_ops() - ops, 2);
        assert!(p.a.take(now, &m2).is_ok());
        assert_eq!(p.a.take(now, &m2), Err(WireGuardError::UnexpectedPacket));
    }

    #[test]
    fn a_stranger_costs_no_ml_kem_work() {
        let mut p = pair(Hybrid::Use, Hybrid::Use);
        let now = p.now;
        let (kc, pc, kb, pb) = keys(3, 2);
        let mut c = Tunn::new(&kc, &pc, &pb, None, None, 3);
        c.set_hybrid(Hybrid::Use, false);
        let mut out = [0; 2048];
        let m1 = network(c.format_handshake_initiation(now, &mut out, true)).to_vec();
        let Ok(Packet::HandshakeInit(i)) = parse_incoming(&m1) else {
            panic!("parse");
        };
        let (ops, mults) = (kem_ops(), scalar_mults());
        let half = parse_handshake_anon(&kb, &pb, &i).expect("half");
        assert_eq!(half.peer_static_public(), *pc.as_bytes());
        assert_eq!((kem_ops() - ops, scalar_mults() - mults), (0, 1));
        assert_eq!(p.b.take(now, &m1), Err(WireGuardError::WrongKey));
        assert_eq!(kem_ops(), ops);
    }

    #[test]
    fn the_retry_bit() {
        let mut p = pair(Hybrid::Use, Hybrid::Use);
        let now = p.now;
        assert!(!is_retry(&p.a.initiate(now)));
        let again = p.a.initiate(now.plus(SECOND * 6));
        assert_eq!(again[..4], [1, 0, 0, 0x80]);
        let m2 = p.b.take(now, &again).expect("answered");
        assert_eq!(m2[..4], [2, 0, 0, 0x80]);
        let mut clear = again.clone();
        clear[3] = 0;
        assert_eq!(p.b.take(now, &clear), Err(WireGuardError::InvalidMac));
        p.a.take(now, &m2).expect("session");
        let m1 = p.a.initiate(now.plus(SECOND * 120));
        assert!(!is_retry(&m1));
        let mut p = pair(Hybrid::Answer, Hybrid::Answer);
        p.a.initiate(now);
        let m1 = p.a.initiate(now.plus(SECOND * 6));
        assert_eq!(m1[..4], [1, 0, 0, 0]);
        let mut marked = m1.clone();
        marked[3] = 0x80;
        let m2 = p.b.take_signed(now, &marked).expect("answered");
        assert_eq!(m2[..4], [2, 0, 0, 0]);
        let mut marked = m2;
        marked[3] = 0x80;
        assert!(p.a.take_signed(now, &marked).is_ok());
    }

    #[test]
    fn a_response_of_the_type_of_the_other_pending_initiation() {
        let mut p = pair(Hybrid::Answer, Hybrid::Answer);
        let now = p.now;
        let classical = p.a.initiate(now);
        let late = p.b.take(now, &classical).expect("answered");
        p.a.tun.set_hybrid(Hybrid::Use, false);
        let hybrid = p.a.initiate(now.plus(SECOND * 6));
        assert_eq!(hybrid.len(), INIT);
        let m2 = p.b.take(now, &hybrid).expect("answered");
        let mut swapped = late.clone();
        swapped[8..12].copy_from_slice(&m2[8..12]);
        assert_eq!(
            p.a.take_signed(now, &swapped),
            Err(WireGuardError::ClassicalRefused)
        );
        let mut swapped = m2.clone();
        swapped[8..12].copy_from_slice(&late[8..12]);
        assert_eq!(
            p.a.take_signed(now, &swapped),
            Err(WireGuardError::HybridRefused)
        );
        assert!(p.a.take(now, &late).is_ok());
        assert_eq!(p.a.keyed(now), Some(Keyed::Classical));
    }

    #[test]
    fn policy_is_checked_again_at_commit() {
        let now = Clock::now();
        let mut p = pair(Hybrid::Answer, Hybrid::Use);
        let (_, _, kb, pb) = keys(1, 2);
        let m1 = p.a.initiate(now);
        let Ok(Packet::HandshakeInit(i)) = parse_incoming(&m1) else {
            panic!("parse");
        };
        let half = parse_handshake_anon(&kb, &pb, &i).expect("half");
        let reply = p.b.tun.begin_reply().run(&i, &half).expect("reply");
        p.b.tun.set_hybrid(Hybrid::Require, false);
        let mut out = [0; 2048];
        assert!(matches!(
            p.b.tun.finish_reply(now, &reply, &mut out),
            TunnResult::Err(WireGuardError::ClassicalRefused)
        ));
        let mut p = pair(Hybrid::Answer, Hybrid::Use);
        let m1 = p.a.initiate(now);
        let m2 = p.b.take(now, &m1).expect("answered");
        let Ok(Packet::HandshakeResponse(r)) = parse_incoming(&m2) else {
            panic!("parse");
        };
        let keys =
            p.a.tun
                .begin_response(&r)
                .expect("job")
                .run()
                .expect("keys");
        p.a.tun.set_hybrid(Hybrid::Require, false);
        assert!(matches!(
            p.a.tun.finish_response(now, &keys, &mut out),
            TunnResult::Err(WireGuardError::ClassicalRefused)
        ));
    }

    #[test]
    fn cookies_work_at_both_sizes() {
        let mut p = pair(Hybrid::Use, Hybrid::Use);
        let now = p.now;
        p.b.limiter = RateLimiter::new(&p.b.public(), 0);
        p.b.limiter.backlog(now, 100, 1);
        let m1 = p.a.initiate(now);
        let cookie = p.b.take(now, &m1).expect("cookie");
        assert_eq!(cookie.len(), 64);
        assert_eq!(p.a.take(now, &cookie), Ok(Vec::new()));
        let again = p.a.initiate(now.plus(SECOND));
        assert_ne!(again[INIT - 16..], [0; 16]);
        let m2 = p.b.take(now, &again).expect("answered");
        assert_eq!(m2.len(), RESP);
        p.a.limiter = RateLimiter::new(&p.a.public(), 0);
        p.a.limiter.backlog(now, 100, 1);
        let cookie = p.a.take(now, &m2).expect("cookie");
        assert_eq!(cookie.len(), 64);
        assert_eq!(p.b.take(now, &cookie), Ok(Vec::new()));
    }

    #[test]
    fn requirement_survives_a_replaced_tunnel() {
        let mut p = pair(Hybrid::Require, Hybrid::Use);
        let memory = p.a.tun.memory();
        p = pair(Hybrid::Answer, Hybrid::Use);
        p.a.tun.restore(memory);
        assert_eq!(p.a.tun.hybrid(), Hybrid::Require);
        p.a.tun
            .restore(pair(Hybrid::Use, Hybrid::Answer).a.tun.memory());
        assert_eq!(p.a.tun.hybrid(), Hybrid::Require);
    }

    fn tick(side: &mut Side, now: Clock) -> Vec<u8> {
        let mut out = [0; 2048];
        match side.tun.update_timers(now, &mut out) {
            TunnResult::WriteToNetwork(m) => m.to_vec(),
            _ => Vec::new(),
        }
    }

    #[test]
    fn a_classical_session_is_upgraded_early() {
        let mut p = pair(Hybrid::Answer, Hybrid::Answer);
        assert_eq!(run(&mut p).map(|r| r.2), Ok(Keyed::Classical));
        p.a.tun.set_hybrid(Hybrid::Use, true);
        assert_eq!(
            p.a.tun.next_timer(p.now).map(|d| d <= SECOND * 5),
            Some(true)
        );
        assert_eq!(tick(&mut p.a, p.now.plus(SECOND)), Vec::<u8>::new());
        let now = p.now.plus(SECOND * 6);
        let m1 = tick(&mut p.a, now);
        assert_eq!(m1.len(), INIT);
        assert!(!is_retry(&m1));
        let m2 = p.b.take(now, &m1).expect("answered");
        p.a.take(now, &m2).expect("session");
        assert_eq!(p.a.keyed(now), Some(Keyed::Hybrid));
        for s in 7..100 {
            assert!(tick(&mut p.a, p.now.plus(SECOND * s)).len() < 100);
        }
        let now = p.now.plus(SECOND * 100);
        p.a.tun.set_hybrid(Hybrid::Answer, false);
        assert!(tick(&mut p.a, now).len() < 100);
        assert_eq!(p.a.keyed(now), Some(Keyed::Hybrid));
    }

    #[test]
    fn a_failed_upgrade_keeps_the_session() {
        let mut p = pair(Hybrid::Answer, Hybrid::Answer);
        run(&mut p).expect("classical");
        p.a.tun.set_hybrid(Hybrid::Use, true);
        let mut sent = 0;
        for s in 1..110 {
            let now = p.now.plus(SECOND * s);
            let m = tick(&mut p.a, now);
            sent += usize::from(m.len() == INIT);
            assert_eq!(p.a.keyed(now), Some(Keyed::Classical), "{s}");
            assert!(p.a.tun.next_timer(now).is_some_and(|d| !d.is_zero()), "{s}");
        }
        assert!((2..=3).contains(&sent), "{sent}");
        assert!(!p.a.tun.handshake.is_in_progress());
    }

    // A host asleep past the end of the attempt: no timer stays due on the expired tunnel.
    #[test]
    fn an_upgrade_ends_with_its_tunnel() {
        let mut p = pair(Hybrid::Answer, Hybrid::Answer);
        run(&mut p).expect("classical");
        p.a.tun.set_hybrid(Hybrid::Use, true);
        assert_eq!(tick(&mut p.a, p.now.plus(SECOND * 6)).len(), INIT);
        for s in [700, 701] {
            let now = p.now.plus(SECOND * s);
            assert_eq!(tick(&mut p.a, now), Vec::<u8>::new());
            assert_eq!(p.a.tun.next_timer(now), None, "{s}");
        }
    }

    #[test]
    fn an_upgrade_asked_for_again_keeps_the_session() {
        let mut p = pair(Hybrid::Answer, Hybrid::Answer);
        run(&mut p).expect("classical");
        p.a.tun.set_hybrid(Hybrid::Use, true);
        for s in 1..110 {
            let now = p.now.plus(SECOND * s);
            if s == 8 {
                p.a.tun.set_hybrid(Hybrid::Answer, false);
                p.a.tun.set_hybrid(Hybrid::Use, true);
            }
            let _ = tick(&mut p.a, now);
            assert_eq!(p.a.keyed(now), Some(Keyed::Classical), "{s}");
        }
        assert!(!p.a.tun.handshake.is_in_progress());
    }

    #[test]
    fn a_pending_initiation_keeps_a_seed_only() {
        assert_eq!(size_of::<Option<pq::Seed>>(), size_of::<usize>());
    }

    // Less than the stack of any thread that runs a handshake.
    #[test]
    fn it_fits_a_small_stack() {
        std::thread::Builder::new()
            .stack_size(96 << 10)
            .spawn(|| run(&mut pair(Hybrid::Use, Hybrid::Use)).expect("handshake"))
            .expect("thread")
            .join()
            .expect("join");
    }
}
