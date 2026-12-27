//! Known answers from tailscale/wireguard-go a8c4fbf26d6c.
use super::*;
use crate::{Packet, parse_incoming};

struct Run(serde_json::Value);

impl Run {
    fn load(name: &str) -> Self {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/hybrid-kat.json")).expect("json");
        Self(all[name].clone())
    }

    fn bytes(&self, name: &str) -> Vec<u8> {
        hex::decode(self.0[name].as_str().expect("field")).expect("hex")
    }

    fn get<const N: usize>(&self, name: &str) -> [u8; N] {
        self.bytes(name).try_into().expect("length")
    }

    fn side(&self, own: &str, peer: &str, message: &str) -> Handshake {
        let own = StaticSecret::from(self.get(own));
        let peer = PublicKey::from(self.get(peer));
        let index = u32::from_le_bytes(self.bytes(message)[4..8].try_into().expect("index"));
        // `inc_index` gives the index of the Go message.
        let before = (index & !0xff) | u32::from((index as u8).wrapping_sub(1));
        Handshake::new(&own, &PublicKey::from(&own), &peer, before, None)
    }

    fn initiate(&self, retry: bool) -> (Handshake, Vec<u8>) {
        let now = Clock::now();
        let mut i = self.side("si", "Sr", "message1");
        let mut job = i.begin_initiation(now).expect("job");
        job.stamp = self.get("stamp");
        job.retry = retry;
        let built = job
            .run_with(Ephemeral::fixed(self.get("ei")), self.seed())
            .expect("built");
        assert_eq!(*built.hash, self.get("h1"));
        assert_eq!(*built.chaining_key, self.get("c1"));
        let mut out = [0; 2048];
        let sent = i
            .finish_initiation(now, &built, &mut out, usize::MAX)
            .expect("sent")
            .to_vec();
        (i, sent)
    }

    fn seed(&self) -> Option<pq::Seed> {
        self.0.get("d_z").map(|_| pq::Seed::fixed(self.get("d_z")))
    }

    fn check(&self, hybrid: bool) {
        let message1 = self.bytes("message1");
        let (i, sent) = self.initiate(false);
        assert_eq!(sent, message1);
        let (_, again) = self.initiate(true);
        if hybrid {
            let n = again.len();
            assert_eq!(again[..8], self.bytes("retry_head"));
            assert_eq!(again[8..n - 32], message1[8..n - 32]);
            assert_eq!(again[n - 32..n - 16], self.bytes("retry_mac1"));
        } else {
            assert_eq!(again, message1);
        }

        let sr = StaticSecret::from(self.get("sr"));
        let Ok(Packet::HandshakeInit(p)) = parse_incoming(&message1) else {
            panic!("parse");
        };
        let half = parse_handshake_anon(&sr, &PublicKey::from(&sr), &p).expect("half");
        assert_eq!(half.peer_static_public(), self.get("Si"));
        let mut r = self.side("sr", "Si", "message2");
        r.set_hybrid(Hybrid::Answer);
        let reply = r
            .begin_reply()
            .run_with(&p, &half, || Ok(Ephemeral::fixed(self.get("er"))))
            .expect("reply");
        let mut out = [0; 2048];
        let (response, _) = r
            .finish_reply(Clock::now(), &reply, &mut out, 1, usize::MAX)
            .expect("response");
        let message2 = self.bytes("message2");
        assert_eq!(response.len(), message2.len());
        assert_eq!(response[..44], message2[..44]);
        if !hybrid {
            assert_eq!(response, message2);
            assert_eq!(*reply.receiving, self.get("t_send"));
            assert_eq!(*reply.sending, self.get("t_recv"));
        }

        let i = {
            let mut i = i;
            i.set_hybrid(Hybrid::Use);
            i
        };
        for (message, receiving, sending) in [
            (&*message2, self.get("t_recv"), self.get("t_send")),
            (&*response, *reply.sending, *reply.receiving),
        ] {
            let Ok(Packet::HandshakeResponse(p)) = parse_incoming(message) else {
                panic!("parse");
            };
            let keys = i.begin_response(&p).expect("job").run().expect("keys");
            assert_eq!(*keys.receiving, receiving);
            assert_eq!(*keys.sending, sending);
            assert_eq!(keys.keyed() == Keyed::Hybrid, hybrid);
        }
        let mut sealed = self.bytes("sealed");
        let plain = open_in_place(&self.get("t_send"), 0, &mut sealed, &[]).expect("open");
        assert_eq!(plain, b"ermine kat");
    }
}

#[test]
fn classical_matches_wireguard_go() {
    Run::load("classic").check(false);
}

// Run by testdata/hybrid_response_test.go, where wireguard-go opens the response.
#[test]
#[ignore = "needs wireguard-go"]
fn answers_for_wireguard_go() {
    let file = std::env::var("ERMINE_KAT_FILE").expect("ERMINE_KAT_FILE");
    let text = std::fs::read_to_string(&file).expect("read");
    let given = Run(serde_json::from_str(&text).expect("json"));
    let sr = StaticSecret::from(given.get("responder_private"));
    let message1 = given.bytes("initiation");
    let Ok(Packet::HandshakeInit(p)) = parse_incoming(&message1) else {
        panic!("parse");
    };
    assert_eq!(p.keyed(), Keyed::Hybrid);
    let half = parse_handshake_anon(&sr, &PublicKey::from(&sr), &p).expect("half");
    let initiator = PublicKey::from(given.get("initiator_public"));
    let mut r = Handshake::new(&sr, &PublicKey::from(&sr), &initiator, 7, None);
    r.set_hybrid(Hybrid::Answer);
    let reply = r.begin_reply().run(&p, &half).expect("reply");
    let mut out = [0; 2048];
    let (response, _) = r
        .finish_reply(Clock::now(), &reply, &mut out, 1, usize::MAX)
        .expect("response");
    let answer = serde_json::json!({
        "response": hex::encode(response),
        "send": hex::encode(*reply.sending),
        "receive": hex::encode(*reply.receiving),
    });
    std::fs::write(format!("{file}.out"), answer.to_string()).expect("write");
}

#[test]
fn hybrid_matches_wireguard_go() {
    let run = Run::load("hybrid");
    let seed = run.seed().expect("seed");
    assert_eq!(seed.ek().bytes()[..1184], run.bytes("ek"));
    run.check(true);
}
