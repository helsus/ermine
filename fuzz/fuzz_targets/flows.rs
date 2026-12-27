#![no_main]
#![forbid(unsafe_code)]

use ermine_io::packet;
use libfuzzer_sys::fuzz_target;
use packet::{Flows, Packet};
use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

fn reverse(p: Packet) -> Packet {
    Packet {
        src: p.dst,
        dst: p.src,
        src_port: p.dst_port,
        dst_port: p.src_port,
        echo: p.echo.map(|request| !request),
        ..p
    }
}

fuzz_target!(|data: &[u8]| {
    let base = Instant::now();
    let mut elapsed = 0u64;
    let mut actual = Flows::default();
    // A simple LRU with the same policy.
    let mut reference: VecDeque<(Packet, u64)> = VecDeque::new();
    for chunk in data.chunks_exact(5).take(8192) {
        elapsed += u64::from(chunk[1] % 5);
        while reference
            .front()
            .is_some_and(|(_, time)| elapsed - time > 120)
        {
            reference.pop_front();
        }
        let proto = [6, 17, 1, 58, 47][usize::from(chunk[2] % 5)];
        let echo = match proto {
            1 | 58 => match chunk[3] % 3 {
                0 => Some(true),
                1 => Some(false),
                _ => None,
            },
            _ => None,
        };
        let p = Packet {
            src: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            dst: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
            proto,
            src_port: u16::from_be_bytes([chunk[3], chunk[4]]),
            dst_port: if echo.is_some() {
                u16::from_be_bytes([chunk[3], chunk[4]])
            } else {
                53
            },
            echo,
            tcp_initial_syn: false,
        };
        let now = base + Duration::from_secs(elapsed);
        match chunk[0] % 3 {
            0 => {
                actual.record(&p, now);
                if matches!(p.proto, 6 | 17) || p.echo == Some(true) {
                    let expected = reverse(p);
                    if let Some(pos) = reference.iter().position(|(x, _)| *x == expected) {
                        reference.remove(pos);
                    } else if reference.len() == 4096 {
                        reference.pop_front();
                    }
                    reference.push_back((expected, elapsed));
                }
            }
            1 => {
                let query = reverse(p);
                let pos = reference.iter().position(|(x, _)| *x == query);
                assert_eq!(actual.contains(query, now), pos.is_some());
                if let Some(pos) = pos {
                    reference.remove(pos);
                    reference.push_back((query, elapsed));
                }
            }
            _ => {
                let pos = reference.iter().position(|(x, _)| *x == p);
                assert_eq!(actual.contains(p, now), pos.is_some());
                if let Some(pos) = pos {
                    reference.remove(pos);
                    reference.push_back((p, elapsed));
                }
            }
        }
    }
});
