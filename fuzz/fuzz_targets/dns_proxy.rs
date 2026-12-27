#![no_main]
#![forbid(unsafe_code)]
// Clients' queries and hostile upstreams' answers through the forwarder and its cache.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ermine_dns::config::{Https, WireDns};
use ermine_dns::forward::{Client, Io, Kind, Resolver};
use ermine_dns::zone::Zone;
use libfuzzer_sys::fuzz_target;

const NAMES: [&str; 5] = [
    "a.example",
    "b.corp.example",
    "me.tail.ts.net",
    "1.0.64.100.in-addr.arpa",
    "x.y.a.example",
];

#[derive(Clone, Copy)]
enum Via {
    Udp(SocketAddr),
    Tcp,
    Https(u8),
}

#[derive(Default)]
struct Net {
    sent: Vec<(usize, u16, Via, Vec<u8>)>,
    replies: Vec<(Client, Vec<u8>)>,
}

impl Io for Net {
    fn upstream(&mut self, slot: usize, to: SocketAddr, _: u32, data: &[u8]) {
        let id = u16::from_be_bytes([data[0], data[1]]);
        self.sent.push((slot, id, Via::Udp(to), data.to_vec()));
    }
    fn release(&mut self, _: usize) {}
    fn reply(&mut self, to: &Client, data: &[u8]) {
        self.replies.push((*to, data.to_vec()));
    }
    fn tcp_start(&mut self, slot: usize, id: u16, _: SocketAddr, _: u32, query: &[u8]) -> bool {
        self.sent.push((slot, id, Via::Tcp, query.to_vec()));
        true
    }
    fn https(&mut self, slot: usize, target: u8, id: u16, _: &Arc<Https>, query: &[u8]) -> bool {
        self.sent
            .push((slot, id, Via::Https(target), query.to_vec()));
        true
    }
}

fn resolver() -> Resolver {
    let wire: WireDns = serde_json::from_str(
        r#"{"Resolvers":[{"Addr":"192.0.2.1"},{"Addr":"https://dns.example/q"}],
            "Routes":{"corp.example":[{"Addr":"10.0.0.53"}],"ts.net":[]},
            "Domains":["tail.ts.net"],"Proxied":true}"#,
    )
    .expect("config");
    let cfg = wire.convert();
    let me = ["100.64.0.1".parse().expect("ip")];
    let zone = Zone::new(&cfg, [("me.tail.ts.net.", me.as_slice())]);
    Resolver::new(cfg, zone)
}

fuzz_target!(|data: &[u8]| {
    let mut r = resolver();
    let mut net = Net::default();
    let mut now = Instant::now();
    let mut asked: Vec<(Client, u16)> = Vec::new();
    let mut rest = data;
    while let Some((&[op, arg, len], after)) = rest.split_first_chunk::<3>() {
        let (body, after) = after.split_at(after.len().min(usize::from(len)));
        rest = after;
        let kind = if arg & 0x80 == 0 {
            Kind::Udp(0)
        } else {
            Kind::Tcp(u32::from(arg))
        };
        let client = Client {
            src: SocketAddr::from(([192, 168, 1, arg], 4000)),
            dst: SocketAddr::from(([192, 168, 1, 1], 53)),
            kind,
        };
        let sent = net.sent.get(usize::from(arg) % net.sent.len().max(1));
        let sent = sent.map(|(slot, id, via, query)| (*slot, *id, *via, query.clone()));
        let before = net.replies.len();
        match (op % 6, sent) {
            (0, _) => {
                if let Some(id) = body.first_chunk() {
                    asked.push((client, u16::from_be_bytes(*id)));
                }
                r.query(client, body, now, &mut net);
            }
            (1, _) => {
                let id = u16::from_be_bytes([op, arg]);
                let name = NAMES[body.len() % NAMES.len()];
                let kind = u16::from(body.first().copied().unwrap_or(1));
                asked.push((client, id));
                let query = build_query(id, name, kind);
                r.query(client, &query, now, &mut net);
            }
            // An answer to a query sent: its ID and question, then the input.
            (2 | 3, Some((slot, id, via, query))) => {
                let mut answer = query;
                let end = answer.len().min(12 + question(&answer));
                answer.truncate(end);
                let (head, body) = body.split_at(body.len().min(8));
                for (to, from) in answer[2..].iter_mut().zip(head) {
                    *to = *from;
                }
                answer[2] |= 0x80;
                answer[4..6].copy_from_slice(&[0, 1]);
                answer.extend_from_slice(body);
                match via {
                    Via::Udp(from) => r.response(slot, from, &answer, now, &mut net),
                    Via::Tcp => {
                        r.tcp_done(slot, id, Some(&answer), now, &mut net);
                    }
                    Via::Https(k) => r.https_done(slot, k, id, Some(&answer), now, &mut net),
                }
            }
            // Off path: a wrong source, or a wrong ID.
            (4, Some((slot, id, via, mut query))) => {
                query[2] |= 0x80;
                let other = SocketAddr::from(([203, 0, 113, 1], 53));
                r.response(slot, other, &query, now, &mut net);
                r.tcp_done(slot, id ^ 1, Some(&query), now, &mut net);
                if let Via::Udp(from) = via {
                    query[0] ^= 1;
                    r.response(slot, from, &query, now, &mut net);
                }
                assert_eq!(net.replies.len(), before, "an off-path answer was taken");
            }
            _ => {
                now += Duration::from_millis(u64::from(arg) * 40);
                r.tick(now, &mut net);
            }
        }
        for (to, reply) in &net.replies[before..] {
            let id = u16::from_be_bytes([reply[0], reply[1]]);
            assert!(asked.contains(&(*to, id)), "a reply nobody asked for");
        }
    }
});

fn question(query: &[u8]) -> usize {
    let mut at = 12;
    while let Some(&n) = query.get(at).filter(|n| **n != 0) {
        at += usize::from(n) + 1;
    }
    at + 5 - 12
}

fn build_query(id: u16, name: &str, kind: u16) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).expect("label"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out
}
