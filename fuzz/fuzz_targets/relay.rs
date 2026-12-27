#![no_main]
#![forbid(unsafe_code)]
// The peer relay's table: binds, answers and data from any address.
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ermine_crypto::keys::{DiscoKeyPair, Export, ExportableKey};
use ermine_disco::discovery::{box_for, open_with, seal_with};
use ermine_disco::relay::geneve;
use ermine_disco::relay::server::{Table, Verdict};
use ermine_disco::relay::wire::{self, Bind};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [server, a, b] =
        [1, 2, 3].map(|seed| Export::<DiscoKeyPair>::from_bytes([seed; 32]).import());
    let clients = [&a, &b];
    let boxes = clients.map(|c| box_for(c, &server.public()).expect("box"));
    let mut now = Instant::now();
    let mut table = Table::new(now);
    let mut reply = [0; 512];
    let mut issued: Vec<(usize, SocketAddr, Bind)> = Vec::new();
    let mut proven: HashSet<SocketAddr> = HashSet::new();
    let mut vni = 1;
    let mut rest = data;
    while let Some((&[op, arg, len], after)) = rest.split_first_chunk::<3>() {
        let (body, after) = after.split_at(after.len().min(usize::from(len)));
        rest = after;
        let side = usize::from(arg & 1);
        let from = SocketAddr::from(([192, 0, 2, arg >> 1 & 7], 1000));
        let control = |ty: u8, bind: &Bind| {
            let sealed = seal_with(
                &boxes[side],
                &clients[side].public(),
                [7; 24],
                wire::BIND_LEN,
                |plain| {
                    bind.encode(ty, plain);
                    for (to, change) in plain.iter_mut().zip(body.get(1..).unwrap_or_default()) {
                        *to ^= *change;
                    }
                },
            );
            packet(bind.vni, true, &sealed)
        };
        let mut answered = None;
        let sent = match op % 6 {
            0 => {
                if let Some((n, _)) = table.allocate_for(&a.public(), &a.public(), &b.public(), now)
                {
                    vni = n;
                }
                continue;
            }
            1 => control(
                wire::BIND,
                &Bind {
                    vni,
                    generation: u32::from(body.first().copied().unwrap_or(1)),
                    remote: *clients[1 - side].public().bytes(),
                    challenge: [0; 32],
                },
            ),
            2 if !issued.is_empty() => {
                let at = usize::from(body.first().copied().unwrap_or(0)) % issued.len();
                let (_, to, bind) = issued[at];
                answered = (to == from && body.len() <= 1).then_some(to);
                control(wire::ANSWER, &bind)
            }
            3 => packet(vni, false, body),
            4 => {
                now += Duration::from_secs(u64::from(arg));
                table.maintain(now);
                continue;
            }
            _ => body.to_vec(),
        };
        proven.extend(answered);
        match table.handle(&server, from, &sent, now, &mut reply) {
            None => {}
            Some(Verdict::Reply(n)) => {
                assert!(n <= sent.len(), "a reply larger than its request");
                let plain = open_with(&boxes[side], &mut reply[geneve::HEADER..n]);
                let plain = plain.expect("a sealed reply");
                assert_eq!(plain[0], wire::CHALLENGE);
                issued.push((side, from, Bind::parse(plain).expect("challenge")));
            }
            Some(Verdict::Forward(to)) => {
                assert!(
                    proven.contains(&from) && proven.contains(&to),
                    "an unproven address"
                );
            }
        }
    }
});

fn packet(vni: u32, control: bool, body: &[u8]) -> Vec<u8> {
    let mut header = [0; geneve::HEADER];
    let proto = if control {
        geneve::PROTO_DISCO
    } else {
        geneve::PROTO_WG
    };
    geneve::encode(&mut header, vni, proto, control);
    [&header, body].concat()
}
