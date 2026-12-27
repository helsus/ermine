#![no_main]
#![forbid(unsafe_code)]

use ermine_control::{Identity, Peer};
use ermine_crypto::keys::{DiscoKeyPair, Export, ExportableKey, NodePrivateKey, NodePublicKey};
use ermine_crypto::salsa20::SecretBox;
use ermine_crypto::x25519::{PublicKey, StaticSecret};
use ermine_derp::{region_of, synthetic};
use ermine_disco::discovery::{self, Discovery};
use ermine_disco::paths::Path;
use libfuzzer_sys::fuzz_target;
use std::sync::Arc;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

type Sent = Vec<(NodePublicKey, Vec<u8>, SocketAddr)>;

fn collect(out: &mut Sent) -> impl FnMut(&NodePublicKey, &[u8], SocketAddr) + '_ {
    |key, bytes, to| out.push((*key, bytes.to_vec(), to))
}

fn new(
    keys: &DiscoKeyPair,
    node: NodePublicKey,
    peer: NodePublicKey,
    disco: &DiscoKeyPair,
    at: SocketAddr,
) -> Discovery {
    let mut d = Discovery::new(
        Arc::new(Identity::new(
            Export::<NodePrivateKey>::from_bytes([5; 32]).import(),
            keys.clone(),
        )),
        node,
    );
    d.update(&[Peer {
        id: 1,
        public_key: peer,
        disco_key: Some(disco.public()),
        allowed_ips: Vec::new(),
        addresses: Vec::new(),
        subdomains: false,
        jailed: false,
        self_alias: (None, None),
        endpoints: vec![at],
        keepalive_secs: 0,
        home_derp: Some(900),
        primary_routes: Vec::new(),
        name: String::new(),
        host: String::new(),
        tags: Vec::new(),
        dns_proxy: None,
        hybrid: Default::default(),
        key_expiry: None,
    }]);
    d
}

fn seal(from: &DiscoKeyPair, to: &DiscoKeyPair, mut payload: Vec<u8>) -> Vec<u8> {
    let cipher = SecretBox::from_dh(
        &StaticSecret::from(*from.private().bytes()),
        &PublicKey::from(*to.public().bytes()),
    )
    .expect("dh");
    let tag = cipher.seal_detached(&[7; 24], &mut payload);
    let mut out = discovery::MAGIC.to_vec();
    out.extend_from_slice(from.public().bytes());
    out.extend_from_slice(&[7; 24]);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&payload);
    out
}

// One user ping from a to b, ponged after `delay`; returns the measured RTT.
fn user_round(
    a: &mut Discovery,
    b: &mut Discovery,
    b_node: NodePublicKey,
    a_addr: SocketAddr,
    b_addr: SocketAddr,
    at: Instant,
    delay: Duration,
) -> Option<Duration> {
    let mut out = Sent::new();
    let id = a
        .user_ping(b_node, b_addr, at, &mut collect(&mut out))
        .expect("user ping")
        .expect("unknown peer");
    let mut replies = Sent::new();
    b.receive(&mut out[0].1, a_addr, at, &mut collect(&mut replies))
        .expect("receive ping");
    assert_eq!(replies.len(), 1);
    a.receive(&mut replies[0].1, b_addr, at + delay, &mut |_, _, _| {})
        .expect("receive pong");
    a.user_result(id, true)
}

fuzz_target!(|data: &[u8]| {
    let a_keys = Export::<DiscoKeyPair>::from_bytes([1; 32]).import();
    let b_keys = Export::<DiscoKeyPair>::from_bytes([2; 32]).import();
    let a_node = Export::<NodePublicKey>::from_bytes([3; 32]).import();
    let b_node = Export::<NodePublicKey>::from_bytes([4; 32]).import();
    let a_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 41641);
    let b_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 41641);
    let mut a = new(&a_keys, a_node, b_node, &b_keys, b_addr);
    let mut b = new(&b_keys, b_node, a_node, &a_keys, a_addr);
    let now = Instant::now();
    let mut out = Sent::new();
    // Idle peers get no pings; outbound traffic makes this one active.
    a.note_tx(&b_node, 1, now);
    a.probe(b_node, None, now, &mut collect(&mut out))
        .expect("probe");
    let ping = out
        .iter()
        .find(|(_, _, to)| *to == b_addr)
        .expect("missing ping")
        .1
        .clone();
    let mut replies = Sent::new();
    b.receive(&mut ping.clone(), a_addr, now, &mut collect(&mut replies))
        .expect("receive ping");
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].2, a_addr);
    let pong = replies[0].1.clone();
    let changed = a
        .receive(&mut pong.clone(), b_addr, now, &mut |_, _, _| {})
        .expect("receive pong");
    assert!(matches!(changed, Some((key, Path::Direct(to))) if key == b_node && to == b_addr));
    assert_eq!(a.path(&b_node), Path::Direct(b_addr));
    // A replayed pong matches no outstanding ping.
    assert!(
        a.receive(&mut pong.clone(), b_addr, now, &mut |_, _, _| {})
            .expect("receive replay")
            .is_none()
    );
    // A pong is good up to the lifetime, and not 1 ns later.
    let lifetime = Duration::from_secs(10);
    let next = now + lifetime;
    assert_eq!(
        user_round(&mut a, &mut b, b_node, a_addr, b_addr, next, lifetime),
        Some(lifetime)
    );
    let third = next + lifetime;
    assert_eq!(
        user_round(
            &mut a,
            &mut b,
            b_node,
            a_addr,
            b_addr,
            third,
            lifetime + Duration::from_nanos(1)
        ),
        None
    );
    // Seals fuzzed plaintext with the known peer key, to reach the checks after decryption.
    let byte = |i: usize| data.get(i).copied().unwrap_or(0);
    let known_node = byte(0) & 1 == 0;
    let via_derp = byte(0) & 2 != 0;
    let node = if known_node {
        a_node
    } else {
        Export::<NodePublicKey>::from_bytes([9; 32]).import()
    };
    let mut payload = vec![1, 0];
    payload.extend((0..12).map(|i| byte(i + 2)));
    payload.extend_from_slice(node.bytes());
    payload.resize(payload.len() + usize::from(byte(1)), 0);
    let from = if via_derp { synthetic(900) } else { a_addr };
    let mut replies = Sent::new();
    b.receive(
        &mut seal(&a_keys, &b_keys, payload),
        from,
        now,
        &mut collect(&mut replies),
    )
    .expect("receive structured ping");
    assert_eq!(replies.len(), usize::from(known_node));
    assert!(
        replies
            .iter()
            .all(|(key, _, to)| *key == a_node && *to == from)
    );
    // CallMeMaybe with fuzzed endpoints: only DERP may deliver it, and it never adds synthetic DERP
    // addresses.
    let mut cmm = vec![3, 0];
    cmm.extend_from_slice(data.get(1..).unwrap_or_default());
    let mut sent = Sent::new();
    let result = b
        .receive(
            &mut seal(&a_keys, &b_keys, cmm),
            from,
            third,
            &mut collect(&mut sent),
        )
        .expect("receive call me maybe");
    if via_derp {
        assert!(
            sent.iter()
                .all(|(key, _, to)| *key == a_node && region_of(*to).is_none())
        );
    } else {
        assert!(result.is_none() && sent.is_empty());
    }
    let _ = b
        .receive(&mut data.to_vec(), a_addr, now, &mut |_, _, _| {})
        .expect("receive raw");
    let mut mutated = ping;
    for pair in data.chunks_exact(2).take(64) {
        let pos = usize::from(pair[0]) % mutated.len();
        mutated[pos] ^= pair[1];
    }
    let _ = b
        .receive(&mut mutated, a_addr, now, &mut |_, _, _| {})
        .expect("receive mutated");
});
