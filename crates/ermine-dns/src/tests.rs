#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub local: u64,
    pub forwarded: u64,
    pub failed: u64,
    pub warned: u64,
}

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::forward::{Client, Io, Kind, Resolver, TCP_REPLY_MAX};
use super::zone::Zone;
use crate::config::{DnsConfig, Transport, WireDns};
use crate::msg::{self, A, AAAA, NOERROR, NXDOMAIN, Name, PTR, REFUSED, SERVFAIL, build_query};

type R = Result<(), Box<dyn std::error::Error>>;

#[derive(Default)]
struct Net {
    up: Vec<(SocketAddr, Vec<u8>)>,
    marks: Vec<u32>,
    tcp_marks: Vec<u32>,
    endpoints: Vec<std::sync::Arc<crate::config::Https>>,
    slots: Vec<usize>,
    released: Vec<usize>,
    down: Vec<Vec<u8>>,
    tcp: Vec<(usize, u16, SocketAddr, Vec<u8>)>,
    tcp_ok: bool,
    https: Vec<(usize, u8, u16, String, Vec<u8>)>,
    https_ok: bool,
}
impl Net {
    fn new(https_ok: bool, tcp_ok: bool) -> Self {
        Self {
            tcp_ok,
            https_ok,
            ..Self::default()
        }
    }
}
impl Io for Net {
    fn upstream(&mut self, slot: usize, to: SocketAddr, mark: u32, data: &[u8]) {
        self.up.push((to, data.to_vec()));
        self.marks.push(mark);
        self.slots.push(slot);
    }
    fn release(&mut self, slot: usize) {
        self.released.push(slot);
    }
    fn reply(&mut self, _: &Client, data: &[u8]) {
        self.down.push(data.to_vec());
    }
    fn tcp_start(&mut self, slot: usize, id: u16, to: SocketAddr, mark: u32, query: &[u8]) -> bool {
        self.tcp.push((slot, id, to, query.to_vec()));
        self.tcp_marks.push(mark);
        self.tcp_ok
    }
    fn https(
        &mut self,
        slot: usize,
        target: u8,
        id: u16,
        to: &std::sync::Arc<crate::config::Https>,
        query: &[u8],
    ) -> bool {
        self.endpoints.push(std::sync::Arc::clone(to));
        self.https
            .push((slot, target, id, to.host.to_string(), query.to_vec()));
        self.https_ok
    }
}

impl Net {
    fn query(&mut self, r: &mut Resolver, c: Client, id: u16, name: &str, now: Instant) {
        r.query(c, &build_query(id, name, A, false), now, self);
    }
}

fn config(json: &str) -> Result<DnsConfig, serde_json::Error> {
    Ok(serde_json::from_str::<WireDns>(json)?.convert())
}

fn resolver() -> Result<Resolver, Box<dyn std::error::Error>> {
    let cfg = config(
        r#"{"Resolvers":[{"Addr":"9.9.9.9"},{"Addr":"https://dns.example/dq"},{"Addr":"[2001:db8::1]:5353"}],
            "Routes":{"corp.example":[{"Addr":"10.0.0.53"}],"ts.net":[]},
            "Domains":["tail.ts.net","search.example"],"Proxied":true,
            "ExtraRecords":[{"Name":"extra.tail.ts.net","Value":"100.64.0.77"},
                            {"Name":"t.tail.ts.net","Type":"TXT","Value":"x"}]}"#,
    )?;
    let me: Vec<IpAddr> = vec!["100.64.0.1".parse()?, "fd7a:115c:a1e0::1".parse()?];
    let peer: Vec<IpAddr> = vec!["100.64.0.2".parse()?];
    let zone = Zone::new(
        &cfg,
        [
            ("me.tail.ts.net.", me.as_slice()),
            ("Peer.tail.ts.net.", peer.as_slice()),
        ],
    );
    Ok(Resolver::new(cfg, zone))
}

fn client() -> Client {
    Client {
        src: SocketAddr::from(([100, 64, 0, 2], 4000)),
        dst: SocketAddr::from(([100, 100, 100, 100], 53)),
        kind: Kind::Udp(0),
    }
}

fn tcp_client() -> Client {
    Client {
        kind: Kind::Tcp(1),
        ..client()
    }
}

#[test]
fn zone_answers_deduplicate_and_keep_ipv4_before_ipv6() -> R {
    let ips: Vec<IpAddr> = [
        "fd7a:115c:a1e0::2",
        "100.64.0.2",
        "100.64.0.1",
        "fd7a:115c:a1e0::1",
        "100.64.0.2",
        "fd7a:115c:a1e0::2",
    ]
    .iter()
    .map(|ip| ip.parse())
    .collect::<Result<_, _>>()?;
    let cfg = DnsConfig::default();
    let mut r = Resolver::new(
        cfg.clone(),
        Zone::new(&cfg, [("host.example", ips.as_slice())]),
    );
    for (ty, expected) in [(A, vec![1, 2]), (AAAA, vec![0, 3]), (255, vec![1, 2, 0, 3])] {
        let net = ask(&mut r, "host.example", ty);
        let packet = &net.down[0];
        assert_eq!(usize::from(packet[7]), expected.len());
        let mut at = msg::parse_query(packet).expect("question").end;
        for index in expected {
            let bytes = match ips[index] {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            assert_eq!(&packet[at + 12..at + 12 + bytes.len()], bytes);
            at += 12 + bytes.len();
        }
        assert_eq!(at, packet.len());
    }
    Ok(())
}

fn ask(r: &mut Resolver, name: &str, ty: u16) -> Net {
    let mut net = Net::default();
    r.query(
        client(),
        &build_query(0x1234, name, ty, false),
        Instant::now(),
        &mut net,
    );
    net
}

fn rcode(p: &[u8]) -> u8 {
    p[3] & 0xf
}

#[test]
fn router_upstreams_resolve_public_reverse_misses_without_loops() -> R {
    // A child process would hold every socket of the parallel tests until it execs.
    crate::router::register_local(&crate::router::Fake {
        tool: None,
        upstreams: &[
            "100.100.100.100:1053",
            "[fd7a:115c:a1e0::53]:53",
            "192.168.1.1:1053",
            "127.0.0.1:40500",
        ],
    });
    let t0 = Instant::now();
    let cfg = DnsConfig::default();
    let ips = ["100.64.0.2".parse()?];
    let zone = Zone::new(&cfg, [("peer.tail.ts.net.", ips.as_slice())]);
    let mut r = Resolver::new(cfg, zone);
    r.set_own(vec!["192.168.1.1:1053".parse()?]);
    for name in ["1.2.1.100.in-addr.arpa", "1.2.200.100.in-addr.arpa"] {
        let mut net = ask(&mut r, name, PTR);
        assert_eq!(net.up.len(), 1);
        assert_eq!(net.up[0].0, "127.0.0.1:40500".parse()?);
        let mut answer = net.up[0].1.clone();
        answer[2] |= 0x80;
        r.response(net.slots[0], net.up[0].0, &answer, t0, &mut net);
        assert_eq!(
            (rcode(&net.down[0]), &net.down[0][..2]),
            (NOERROR, &0x1234_u16.to_be_bytes()[..])
        );
    }
    let net = ask(&mut r, "2.0.64.100.in-addr.arpa", PTR);
    assert_eq!(
        (net.up.len(), rcode(&net.down[0]), net.down[0][7]),
        (0, NOERROR, 1)
    );
    let net = ask(&mut r, "9.0.64.100.in-addr.arpa", PTR);
    assert_eq!((net.up.len(), rcode(&net.down[0])), (0, NXDOMAIN));
    r.set_own(vec![
        "192.168.1.1:1053".parse()?,
        "127.0.0.1:40500".parse()?,
    ]);
    let net = ask(&mut r, "9.8.200.100.in-addr.arpa", PTR);
    assert_eq!((net.up.len(), rcode(&net.down[0])), (0, SERVFAIL));
    for cfg in [
        config(r#"{"Resolvers":[{"Addr":"192.0.2.53:5353"}]}"#)?,
        config(r#"{"FallbackResolvers":[{"Addr":"192.0.2.53:5353"}]}"#)?,
    ] {
        let mut r = Resolver::new(cfg, Zone::default());
        r.set_own(vec!["192.168.1.1:1053".parse()?]);
        // The public rest of 100/8 goes where the router would send it, the rest to control's.
        assert_eq!(
            ask(&mut r, "1.2.3.100.in-addr.arpa", PTR).up[0].0,
            "127.0.0.1:40500".parse()?
        );
        assert_eq!(
            ask(&mut r, "1.2.0.192.in-addr.arpa", PTR).up[0].0,
            "192.0.2.53:5353".parse()?
        );
    }
    let cfg = config(r#"{"Routes":{"corp.example":[]}}"#)?;
    let mut r = Resolver::new(cfg, Zone::default());
    let net = ask(&mut r, "private.corp.example", A);
    assert_eq!((net.up.len(), rcode(&net.down[0])), (0, NXDOMAIN));
    Ok(())
}

#[test]
fn abort_releases_pending_queries_without_retrying_old_policies() -> R {
    let t0 = Instant::now();
    let mut r = resolver()?;
    let mut net = ask(&mut r, "pending.example", A);
    let sent = net.up.len() + net.https.len();
    r.abort(t0, &mut net);
    assert_eq!(net.down.len(), 1);
    assert_eq!(rcode(&net.down[0]), SERVFAIL);
    assert_eq!(net.down[0][5], 1, "the question is echoed");
    assert_eq!(net.released.len(), 1);
    assert_eq!(r.stats.warned, 0, "no upstream failed");
    assert!(r.next_deadline().is_none());
    r.tick(Instant::now() + Duration::from_secs(30), &mut net);
    r.abort(t0, &mut net);
    assert_eq!(net.up.len() + net.https.len(), sent);
    assert_eq!(net.released.len(), 1);
    Ok(())
}

#[test]
fn answers_tailnet_names() -> R {
    let mut r = resolver()?;
    let n = ask(&mut r, "PEER.tail.ts.net", A);
    let p = &n.down[0];
    assert_eq!((rcode(p), p[7], p[2] & 4), (NOERROR, 1, 4));
    assert_eq!(&p[p.len() - 4..], &[100, 64, 0, 2]);
    // AAAA of a v4-only host: NOERROR, empty. Dual-stack self returns the v6.
    assert_eq!(
        (
            rcode(&ask(&mut r, "peer.tail.ts.net", AAAA).down[0]),
            ask(&mut r, "me.tail.ts.net", AAAA).down[0][7]
        ),
        (NOERROR, 1)
    );
    assert_eq!(ask(&mut r, "peer", A).down[0][7], 1);
    assert_eq!(ask(&mut r, "extra.tail.ts.net", A).down[0][7], 1);
    assert_eq!(rcode(&ask(&mut r, "t.tail.ts.net", A).down[0]), NXDOMAIN);
    // Unknown names in the zone and in route-local ts.net do not leave the box.
    let n = ask(&mut r, "nope.tail.ts.net", A);
    assert_eq!((rcode(&n.down[0]), n.up.len()), (NXDOMAIN, 0));
    let n = ask(&mut r, "other.ts.net", A);
    assert_eq!((rcode(&n.down[0]), n.up.len()), (NXDOMAIN, 0));
    assert_eq!(r.stats.local, 7);
    Ok(())
}

#[test]
fn reverse_lookups() -> R {
    let mut r = resolver()?;
    let p = &ask(&mut r, "2.0.64.100.in-addr.arpa", PTR).down[0];
    assert_eq!((rcode(p), p[7]), (NOERROR, 1));
    assert!(
        p.windows(4)
            .any(|w| w == b"Peer".to_ascii_lowercase().as_slice() || w == b"peer")
    );
    assert_eq!(
        rcode(&ask(&mut r, "9.0.64.100.in-addr.arpa", PTR).down[0]),
        NXDOMAIN
    );
    let v6 = format!("1.{}0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa", "0.".repeat(19));
    assert_eq!(ask(&mut r, &v6, PTR).down[0][7], 1);
    assert_eq!(ask(&mut r, "1.2.3.4.in-addr.arpa", PTR).up.len(), 1);
    Ok(())
}

#[test]
fn forwards_with_routes_ids_and_retries() -> R {
    let mut r = resolver()?;
    let t0 = Instant::now();
    let q = build_query(0x1234, "www.example.com", A, false);
    let mut net = Net::default();
    r.query(client(), &q, t0, &mut net);
    let (to, sent) = net.up[0].clone();
    assert_eq!(to, "9.9.9.9:53".parse()?);
    assert_ne!(&sent[..2], &q[..2]);
    assert_eq!(&sent[2..], &q[2..]);
    net.query(&mut r, client(), 5, "db.corp.example", t0);
    assert_eq!(net.up[1].0, "10.0.0.53:53".parse()?);
    let mut resp = sent.clone();
    resp[2] |= 0x80;
    r.response(net.slots[0], "9.9.9.8:53".parse()?, &resp, t0, &mut net);
    assert_eq!(net.down.len(), 0);
    r.response(net.slots[0], "9.9.9.9:53".parse()?, &resp, t0, &mut net);
    assert_eq!(&net.down[0][..2], &q[..2]);
    let mut net = Net::default();
    let t1 = t0 + Duration::from_secs(2);
    r.tick(t1, &mut net);
    assert_eq!(net.up.len(), 1);
    assert_eq!(net.up[0].0, "10.0.0.53:53".parse()?);
    r.tick(t1 + Duration::from_secs(2), &mut net);
    r.tick(t1 + Duration::from_secs(4), &mut net);
    assert_eq!(net.down.len(), 1);
    assert_eq!(rcode(&net.down[0]), SERVFAIL);
    assert_eq!(&net.down[0][..2], &[0, 5]);
    assert!(r.next_deadline().is_none());
    Ok(())
}

#[test]
fn bad_packets() -> R {
    let mut r = resolver()?;
    let mut net = Net::default();
    r.query(client(), &[1, 2, 3], Instant::now(), &mut net);
    let mut resp = build_query(1, "a.example", A, false);
    resp[2] |= 0x80;
    r.query(client(), &resp, Instant::now(), &mut net);
    assert!(net.down.is_empty() && net.up.is_empty());
    let mut bad = build_query(1, "a.example", A, false);
    bad[5] = 3;
    r.query(client(), &bad, Instant::now(), &mut net);
    assert_eq!(net.down[0][3] & 0xf, 1);
    let mut notify = build_query(1, "a.example", A, false);
    notify[2] |= 0x20;
    r.query(client(), &notify, Instant::now(), &mut net);
    assert_eq!((net.down[1][3] & 0xf, net.down[1][2] & 0x78), (4, 0x20));
    net.down.pop();
    let mut chaos = build_query(1, "a.example", A, false);
    let n = chaos.len();
    chaos[n - 1] = 3;
    r.query(client(), &chaos, Instant::now(), &mut net);
    assert_eq!(net.down[1][3] & 0xf, msg::REFUSED);
    Ok(())
}

#[test]
fn truncated_answers_retry_over_tcp_without_blocking() -> R {
    let mut r = resolver()?;
    let t0 = Instant::now();
    let q = build_query(9, "www.example.com", A, false);
    let truncated = |net: &Net| {
        let mut tc = net.up[0].1.clone();
        tc[2] |= 0x82;
        tc
    };
    let mut net = Net::new(false, true);
    r.query(tcp_client(), &q, t0, &mut net);
    let (to, tc) = (net.up[0].0, truncated(&net));
    r.response(net.slots[0], to, &tc, t0, &mut net);
    assert_eq!(net.down.len(), 0, "nothing sent until TCP finishes");
    let (slot, id, tcp_to, asked) = net.tcp[0].clone();
    assert_eq!(tcp_to, to);
    assert_eq!(&asked[2..], &q[2..]);
    r.response(net.slots[0], to, &tc, t0, &mut net);
    assert_eq!(net.tcp.len(), 1);
    let mut full = tc.clone();
    full[2] &= !0x02;
    full.extend_from_slice(&[0; 40]);
    assert!(r.tcp_done(slot, id, Some(&full), t0, &mut net));
    assert_eq!(
        (net.down.len(), net.down[0].len(), net.down[0][2] & 2),
        (1, full.len(), 0)
    );
    assert_eq!(&net.down[0][..2], &q[..2]);
    // Answers over the client's limit, failures and timeouts fall back to the truncated one.
    for case in 0..5 {
        let mut net = Net::new(false, true);
        r.query(tcp_client(), &q, t0, &mut net);
        let (to, tc) = (net.up[0].0, truncated(&net));
        r.response(net.slots[0], to, &tc, t0, &mut net);
        let (slot, id, ..) = net.tcp[0].clone();
        match case {
            0 => assert!(!r.tcp_done(slot, id, Some(&[0; 700]), t0, &mut net)),
            1 => assert!(!r.tcp_done(slot, id, None, t0, &mut net)),
            2 => {
                let mut query = full.clone();
                query[2] &= !0x80;
                assert!(!r.tcp_done(slot, id, Some(&query), t0, &mut net));
            }
            3 => {
                let mut other = build_query(0, "www.example.org", A, false);
                other[..2].copy_from_slice(&id.to_be_bytes());
                other[2] |= 0x80;
                assert!(!r.tcp_done(slot, id, Some(&other), t0, &mut net));
            }
            _ => r.tick(t0 + Duration::from_secs(4), &mut net),
        }
        assert_eq!(net.down.len(), 1, "case {case}");
        assert_eq!((net.down[0][2] & 2, &net.down[0][..2]), (2, &q[..2]));
        assert!(!r.tcp_done(slot, id, Some(&full), t0, &mut net));
        assert_eq!(net.down.len(), 1);
    }
    let mut net = Net::default();
    r.query(tcp_client(), &q, t0, &mut net);
    let (to, tc) = (net.up[0].0, truncated(&net));
    r.response(net.slots[0], to, &tc, t0, &mut net);
    assert_eq!(net.down.len(), 1);
    Ok(())
}

#[test]
fn new_host_servers_end_the_answers_of_the_old_network() -> R {
    let (old, new) = ("192.0.2.1:53".parse()?, "198.51.100.1:53".parse()?);
    let now = Instant::now();
    let mut r = Resolver::new(DnsConfig::default(), Zone::default());
    let mut net = Net::default();
    crate::accept::set_original(vec![old]);
    r.host_servers(crate::accept::original_servers());
    net.query(&mut r, client(), 1, "intranet.corp.example", now);
    assert_eq!(net.up[0].0, old);
    let answer = upstream_answer(&net, NOERROR, false);
    r.response(net.slots[0], old, &answer, now, &mut net);
    net.query(&mut r, client(), 2, "intranet.corp.example", now);
    assert_eq!((net.up.len(), net.down.len()), (1, 2), "cached");
    crate::accept::set_original(vec![new]);
    r.host_servers(crate::accept::original_servers());
    net.query(&mut r, client(), 3, "intranet.corp.example", now);
    assert_eq!(net.up.last().ok_or("no query")?.0, new);
    Ok(())
}

#[test]
fn upstream_ids_are_unique_and_the_whole_question_must_match() -> R {
    let mut r = resolver()?;
    let mut net = Net::default();
    let t0 = Instant::now();
    for i in 0..30 {
        net.query(&mut r, client(), i, &format!("a{i}.example.com"), t0);
    }
    let ids: std::collections::BTreeSet<_> = net.up.iter().map(|(_, p)| [p[0], p[1]]).collect();
    assert_eq!(ids.len(), 30);
    let (to, sent) = net.up[0].clone();
    let mut other = build_query(0, "a0.example.com", AAAA, false);
    other[..2].copy_from_slice(&sent[..2]);
    other[2] |= 0x80;
    r.response(net.slots[0], to, &other, t0, &mut net);
    let mut class = sent.clone();
    class[2] |= 0x80;
    let n = class.len();
    class[n - 1] = 3;
    r.response(net.slots[0], to, &class, t0, &mut net);
    let mut guess = sent;
    guess[2] |= 0x80;
    guess[0] ^= 1;
    r.response(net.slots[0], to, &guess, t0, &mut net);
    assert_eq!(net.down.len(), 0);
    Ok(())
}

#[test]
fn doh_only_routes_fail_without_leaking() -> R {
    let cfg = config(
        r#"{"Resolvers":[{"Addr":"https://dns.example/dq"}],"FallbackResolvers":[{"Addr":"8.8.8.8"}]}"#,
    )?;
    let mut r = Resolver::new(cfg, Zone::new(&DnsConfig::default(), []));
    let n = ask(&mut r, "www.example.com", A);
    assert_eq!((n.up.len(), rcode(&n.down[0])), (0, SERVFAIL));
    Ok(())
}

#[test]
fn peer_names_are_served_without_proxied() -> R {
    let ips: Vec<IpAddr> = vec!["100.64.0.2".parse()?];
    let cfg =
        config(r#"{"Resolvers":[{"Addr":"9.9.9.9"}],"Domains":["tail.ts.net"],"Proxied":false}"#)?;
    let zone = Zone::new(&cfg, [("p.tail.ts.net.", ips.as_slice())]);
    assert_eq!(zone.suffix(), Name::parse("tail.ts.net").as_ref());
    let mut r = Resolver::new(cfg, zone);
    let n = ask(&mut r, "p.tail.ts.net", A);
    assert_eq!(
        (n.up.len(), rcode(&n.down[0]), n.down[0][7]),
        (0, NOERROR, 1)
    );
    // Not authoritative without Proxied: unknown names go upstream, as in tailscaled.
    assert_eq!(ask(&mut r, "gone.tail.ts.net", A).up.len(), 1);
    Ok(())
}

/// The map a live tailnet with `MagicDNS` off sends: only a `DoH` resolver, no Proxied, no
/// Domains. Tailnet names must still answer, not SERVFAIL.
#[test]
fn magicdns_off_map_still_answers_tailnet_names() -> R {
    let cfg = config(
        r#"{"Resolvers":[{"Addr":"https://dns.nextdns.io/abc123?device_id=x\u0026device_name=y","UseWithExitNode":true}],
            "ExitNodeFilteredSet":[".ts.net",".tailscale.net"]}"#,
    )?;
    let me: Vec<IpAddr> = vec!["100.65.0.7".parse()?, "fd7a:115c:a1e0::74".parse()?];
    let attic: Vec<IpAddr> = vec!["100.64.0.48".parse()?, "fd7a:115c:a1e0::30".parse()?];
    let zone = Zone::new(
        &cfg,
        [
            ("lodge.tail1234.ts.net.", me.as_slice()),
            ("attic.tail1234.ts.net.", attic.as_slice()),
        ],
    );
    assert_eq!(zone.suffix(), Name::parse("tail1234.ts.net").as_ref());
    let rev: Vec<String> = zone
        .reverse_zones()
        .iter()
        .map(|n| format!("{n:?}"))
        .collect();
    assert_eq!(
        rev,
        [
            "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa.",
            "64.100.in-addr.arpa.",
            "65.100.in-addr.arpa."
        ]
    );
    let mut r = Resolver::new(cfg, zone);
    let n = ask(&mut r, "attic.tail1234.ts.net", A);
    let p = &n.down[0];
    assert_eq!((rcode(p), p[7], p[2] & 4), (NOERROR, 1, 4));
    assert_eq!(&p[p.len() - 4..], &[100, 64, 0, 48]);
    let p = &ask(&mut r, "48.0.64.100.in-addr.arpa", PTR).down[0];
    assert_eq!((rcode(p), p[7]), (NOERROR, 1));
    assert_eq!(ask(&mut r, "lodge.tail1234.ts.net", AAAA).down[0][7], 1);
    Ok(())
}

#[test]
fn tcp_clients_get_answers_too_large_for_udp() -> R {
    for (size, whole) in [(5000, true), (TCP_REPLY_MAX + 1, false)] {
        let mut r = resolver()?;
        let t0 = Instant::now();
        let mut net = Net::new(false, true);
        let q = build_query(9, "www.example.com", A, false);
        r.query(tcp_client(), &q, t0, &mut net);
        let mut tc = net.up[0].1.clone();
        tc[2] |= 0x82;
        r.response(net.slots[0], net.up[0].0, &tc, t0, &mut net);
        let (slot, id, ..) = net.tcp[0];
        let mut full = tc;
        full[2] &= !2;
        full.resize(size, 0);
        assert_eq!(r.tcp_done(slot, id, Some(&full), t0, &mut net), whole);
        assert_eq!(
            (net.down[0].len() == size, net.down[0][2] & 2 == 0),
            (whole, whole)
        );
    }
    Ok(())
}

#[test]
fn onion_names_are_not_forwarded() -> R {
    let n = ask(&mut resolver()?, "secret.Onion", A);
    assert_eq!((n.up.len(), rcode(&n.down[0])), (0, NXDOMAIN));
    Ok(())
}

#[test]
fn a_new_config_clears_the_upstream_warning() -> R {
    use ermine_core::health::{self, Warnable};
    let mut r = resolver()?;
    health::set(Warnable::DnsUpstream, true);
    let zone = || Zone::new(&DnsConfig::default(), []);
    r.update(DnsConfig::default(), zone());
    assert!(!health::holds(Warnable::DnsUpstream));
    Ok(())
}

#[test]
fn udp_clients_get_truncation_unchanged_and_slots_are_released() -> R {
    let mut r = resolver()?;
    let t0 = Instant::now();
    let q = build_query(9, "www.example.com", A, false);
    let mut net = Net::default();
    r.query(client(), &q, t0, &mut net);
    let mut tc = net.up[0].1.clone();
    tc[2] |= 0x82;
    r.response(net.slots[0], net.up[0].0, &tc, t0, &mut net);
    assert_eq!((net.tcp.len(), net.down.len()), (0, 1));
    assert_eq!((net.down[0][2] & 2, &net.down[0][..2]), (2, &q[..2]));
    assert_eq!(net.released, vec![net.slots[0]]);
    Ok(())
}

#[test]
fn forwarded_edns_size_is_clamped_and_matching_is_per_slot() -> R {
    let mut r = resolver()?;
    let t0 = Instant::now();
    let mut net = Net::default();
    let big = build_query(1, "a.example.com", A, true);
    r.query(client(), &big, t0, &mut net);
    let sent = &net.up[0].1;
    let at = sent.len() - 11 + 3;
    assert_eq!(u16::from_be_bytes([sent[at], sent[at + 1]]), 1232);
    net.query(&mut r, client(), 2, "b.example.com", t0);
    let (to, first) = net.up[0].clone();
    let mut resp = first;
    resp[2] |= 0x80;
    r.response(net.slots[1], to, &resp, t0, &mut net);
    assert_eq!(net.down.len(), 0);
    r.response(net.slots[0], to, &resp, t0, &mut net);
    assert_eq!(net.down.len(), 1);
    Ok(())
}

#[test]
fn tcp_clients_may_take_answers_beyond_the_udp_limit() -> R {
    let mut r = resolver()?;
    let t0 = Instant::now();
    let mut net = Net::default();
    // 60 extra A records do not fit 512 bytes; over TCP they do.
    let mut cfg = config(r#"{"Domains":["tail.ts.net"],"Proxied":true}"#)?;
    cfg.proxied = true;
    let many: Vec<IpAddr> = (1..=60).map(|i| IpAddr::from([100, 64, 1, i])).collect();
    let zone = Zone::new(&cfg, [("big.tail.ts.net.", many.as_slice())]);
    r.update(cfg, zone);
    let q = build_query(5, "big.tail.ts.net", A, false);
    r.query(client(), &q, t0, &mut net);
    assert_eq!(
        (net.down[0][2] & 2, net.down[0][7]),
        (2, 0),
        "UDP: truncated"
    );
    r.query(tcp_client(), &q, t0, &mut net);
    assert_eq!((net.down[1][2] & 2, net.down[1][7]), (0, 60), "TCP: whole");
    Ok(())
}

#[test]
fn own_endpoints_are_never_upstreams() -> R {
    let cfg = config(
        r#"{"Resolvers":[{"Addr":"100.100.100.100:1053"},{"Addr":"192.0.2.1:1053"},{"Addr":"192.0.2.1"}],
            "Domains":["tail.ts.net"],"Proxied":true}"#,
    )?;
    let zone = Zone::new(&cfg, std::iter::empty());
    let mut r = Resolver::new(cfg, zone);
    r.set_own(vec!["192.0.2.1:1053".parse()?]);
    let n = ask(&mut r, "example.org", A);
    assert_eq!(n.up.len(), 1);
    assert_eq!(n.up[0].0, "192.0.2.1:53".parse::<SocketAddr>()?);
    let n = ask(&mut r, "gone.tail.ts.net", A);
    assert_eq!(n.up.len(), 0);
    assert_eq!(rcode(&n.down[0]), NXDOMAIN);
    // With only ourselves as upstream the query fails instead of looping.
    let cfg =
        config(r#"{"Resolvers":[{"Addr":"100.100.100.100:1053"},{"Addr":"192.0.2.1:1053"}]}"#)?;
    let mut r = Resolver::new(cfg, Zone::default());
    r.set_own(vec!["192.0.2.1:1053".parse()?]);
    let n = ask(&mut r, "example.org", A);
    assert_eq!(n.up.len(), 0);
    assert_eq!(rcode(&n.down[0]), SERVFAIL);
    Ok(())
}

#[test]
fn known_resolvers_go_over_doh_first_and_race_plain_dns_after_a_head_start() -> R {
    let mut r = plain_resolver(&["1.1.1.1"]);
    let t0 = Instant::now();
    let q = build_query(0x1234, "www.example.com", A, false);
    let mut net = Net::new(true, false);
    r.query(client(), &q, t0, &mut net);
    assert_eq!(net.up.len(), 0);
    let (slot, target, id, host, sent) = net.https[0].clone();
    assert_eq!((target, host.as_str()), (0, "cloudflare-dns.com"));
    // A slow DoH answer: plain DNS starts after the head start, both stay open.
    r.tick(t0 + Duration::from_millis(400), &mut net);
    assert_eq!(net.up.len(), 0);
    r.tick(t0 + Duration::from_millis(600), &mut net);
    assert_eq!(net.up[0].0, "1.1.1.1:53".parse()?);
    let mut answer = sent.clone();
    answer[..2].fill(0);
    answer[2] |= 0x80;
    r.https_done(slot, target, id, Some(&answer), t0, &mut net);
    assert_eq!(&net.down[0][..2], &q[..2]);
    assert_eq!(&net.down[0][2..], &answer[2..]);
    let mut late = net.up[0].1.clone();
    late[2] |= 0x80;
    r.response(net.slots[0], "1.1.1.1:53".parse()?, &late, t0, &mut net);
    assert_eq!(net.down.len(), 1);
    Ok(())
}

#[test]
fn a_failed_doh_exchange_falls_back_at_once_and_big_answers_truncate() -> R {
    let cfg = config(
        r#"{"Resolvers":[{"Addr":"9.9.9.9"}],
            "Routes":{"corp.example":[{"Addr":"https://doh.corp.example/q"}]}}"#,
    )?;
    let mut r = Resolver::new(cfg, Zone::new(&DnsConfig::default(), []));
    let t0 = Instant::now();
    let mut net = Net::new(true, false);
    net.query(&mut r, client(), 1, "www.example.com", t0);
    let (slot, target, id, _, _) = net.https[0].clone();
    r.https_done(slot, target, id, None, t0, &mut net);
    assert_eq!(net.up[0].0, "9.9.9.9:53".parse()?);
    // A DoH-only route: a 2000-byte answer to a 512-byte UDP client is cut to its question.
    let q = build_query(2, "db.corp.example", A, false);
    r.query(client(), &q, t0, &mut net);
    let (slot, target, id, host, sent) = net.https[1].clone();
    assert_eq!(host, "doh.corp.example");
    let mut answer = sent.clone();
    answer[2] |= 0x80;
    answer[7] = 1;
    answer.resize(2000, 0);
    r.https_done(slot, target, id ^ 1, Some(&answer), t0, &mut net);
    r.https_done(slot, target + 1, id, Some(&answer), t0, &mut net);
    assert_eq!(net.down.len(), 0);
    r.https_done(slot, target, id, Some(&answer), t0, &mut net);
    let got = &net.down[0];
    assert_eq!((got.len(), got[2] & 0x02, got[7]), (q.len(), 0x02, 0));
    assert_eq!(&got[..2], &q[..2]);
    net.query(&mut r, client(), 3, "x.corp.example", t0);
    let (slot, target, id, _, _) = net.https[2].clone();
    r.https_done(slot, target, id, None, t0, &mut net);
    assert_eq!((rcode(&net.down[1]), r.stats.failed), (SERVFAIL, 1));
    Ok(())
}

#[test]
fn upgraded_resolvers_keep_plain_dns_when_https_stalls_or_fails() -> R {
    let resolvers = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "194.242.2.2"];
    for n in [3, 4] {
        for stall in [true, false] {
            let mut r = plain_resolver(&resolvers[..n]);
            let t0 = Instant::now();
            let q = build_query(0x1234, "www.example.com", A, false);
            let mut net = Net::new(true, false);
            r.query(client(), &q, t0, &mut net);
            let mut failed = 0;
            for ms in (0..10_000).step_by(100) {
                let now = t0 + Duration::from_millis(ms);
                while !stall && failed < net.https.len() {
                    let (slot, target, id, _, _) = net.https[failed].clone();
                    failed += 1;
                    r.https_done(slot, target, id, None, now, &mut net);
                }
                if !net.up.is_empty() || !net.down.is_empty() {
                    break;
                }
                r.tick(now, &mut net);
            }
            let case = format!("{n} resolvers, stall {stall}");
            assert!(net.down.is_empty(), "{case}: SERVFAIL before plain DNS");
            let (to, sent) = net
                .up
                .first()
                .ok_or(format!("{case}: no plain DNS"))?
                .clone();
            assert_eq!(to, "1.1.1.1:53".parse()?, "{case}");
            let mut resp = sent;
            resp[2] |= 0x80;
            r.response(net.slots[0], to, &resp, t0, &mut net);
            assert_eq!(rcode(&net.down[0]), NOERROR, "{case}");
        }
    }
    Ok(())
}

#[test]
fn the_seventeenth_waiter_gets_servfail_not_a_second_slot() {
    let mut r = plain_resolver(&["192.0.2.53"]);
    let mut net = Net::default();
    let now = Instant::now();
    for id in 1..=17 {
        net.query(&mut r, client(), id, "same.example", now);
    }
    // The 17th finds the query full: SERVFAIL, never a second slot for the key.
    assert_eq!((net.up.len(), net.down.len()), (1, 1));
    assert_eq!((rcode(&net.down[0]), net.down[0][5]), (SERVFAIL, 1));
    assert_eq!(&net.down[0][..2], &17u16.to_be_bytes());
    respond(&mut r, &mut net, 0, NOERROR, now);
    assert_eq!(net.down.len(), 17);
}

#[test]
fn a_full_table_evicts_the_oldest_only_after_two_seconds() {
    for (age, failed, evicted) in [(1, 99u16, 0), (3, 0, 1), (10, 0, 1)] {
        let mut r = plain_resolver(&["192.0.2.53"]);
        let mut net = Net::default();
        let t0 = Instant::now();
        for i in 0..64 {
            net.query(&mut r, client(), i, &format!("a{i}.example"), t0);
        }
        assert_eq!((net.up.len(), net.down.len()), (64, 0));
        let now = t0 + Duration::from_secs(age);
        net.query(&mut r, client(), 99, "new.example", now);
        assert_eq!(
            (net.up.len(), net.released.len()),
            (64 + evicted, evicted),
            "{age} s"
        );
        assert_eq!((net.down.len(), rcode(&net.down[0])), (1, SERVFAIL));
        assert_eq!(&net.down[0][..2], &failed.to_be_bytes(), "{age} s");
        if evicted == 1 {
            assert_eq!(r.stats.warned, 1);
        }
    }
}

#[test]
fn a_client_with_most_of_a_full_table_gives_a_slot_to_another() {
    let from = |ip: [u8; 4]| Client {
        src: SocketAddr::from((ip, 4000)),
        ..client()
    };
    let (one, two) = ([100, 64, 0, 2], [100, 64, 0, 3]);
    ermine_core::source::publish(ermine_core::source::Table {
        own: vec![[100, 100, 100, 100].into()],
        ..Default::default()
    });
    // Which client asked first, how many it holds, and whether the newcomer gets a slot.
    for (first, held, gets) in [
        (one, 64, true),
        (one, 33, true),
        (one, 32, false),
        ([127, 0, 0, 1], 64, false),
        ([100, 100, 100, 100], 64, false),
    ] {
        let mut r = plain_resolver(&["192.0.2.53"]);
        let mut net = Net::default();
        let t0 = Instant::now();
        for i in 0..64 {
            let c = from(if i < held { first } else { two });
            net.query(&mut r, c, 100 + i, &format!("a{i}.example"), t0);
        }
        let t1 = t0 + Duration::from_secs(1);
        net.query(&mut r, from(two), 99, "new.example", t1);
        assert_eq!(net.up.len(), if gets { 65 } else { 64 }, "{first:?} {held}");
        assert_eq!((net.down.len(), rcode(&net.down[0])), (1, SERVFAIL));
        let refused: u16 = if gets { 100 } else { 99 };
        assert_eq!(&net.down[0][..2], &refused.to_be_bytes());
        assert_eq!(r.stats.warned, 0);
    }
}

fn scoped_client(port: u16) -> Client {
    Client {
        dst: ([100, 100, 100, 100], port).into(),
        ..client()
    }
}

#[test]
fn exit_scopes_route_like_tailscaled_and_mark_what_leaves() -> R {
    use crate::config::{ExitRoot, ExitScope, Upstream};
    let cfg = config(
        r#"{"Resolvers":[{"Addr":"192.0.2.53"}],"Routes":{
        "local.example":[],"split.example":[{"Addr":"192.0.2.54"}],
        "flag.example":[{"Addr":"192.0.2.55","UseWithExitNode":true}],
        "tail.example":[{"Addr":"100.64.0.53","UseWithExitNode":true}],
        "v6.example":[{"Addr":"fd7a:115c:a1e0::54","UseWithExitNode":true}]}}"#,
    )?;
    let mut r = Resolver::new(cfg.clone(), Zone::new(&cfg, []));
    r.set_scopes(&[ExitScope {
        port: 1101,
        lan: Vec::new(),
        mark: 123,
        proxy_dns: true,
        root: ExitRoot::List(vec![Upstream::Udp("203.0.113.53:53".parse()?)]),
    }]);
    let now = Instant::now();
    for (name, dst, upstream, mark) in [
        ("www.example", scoped_client(1101), "203.0.113.53:53", 123),
        ("split.example", scoped_client(1101), "203.0.113.53:53", 123),
        ("flag.example", scoped_client(1101), "192.0.2.55:53", 123),
        ("tail.example", scoped_client(1101), "100.64.0.53:53", 0),
        (
            "v6.example",
            scoped_client(1101),
            "[fd7a:115c:a1e0::54]:53",
            0,
        ),
        ("split.example", client(), "192.0.2.54:53", 0),
        ("www.example", scoped_client(1102), "192.0.2.53:53", 0),
        (
            "ipv6.example",
            Client {
                dst: "[fd7a:115c:a1e0::53]:1101".parse()?,
                ..client()
            },
            "203.0.113.53:53",
            123,
        ),
        (
            "other.example",
            Client {
                dst: "127.0.0.1:1101".parse()?,
                ..client()
            },
            "192.0.2.53:53",
            0,
        ),
    ] {
        let mut net = Net::default();
        net.query(&mut r, dst, 1, name, now);
        assert_eq!(net.up.len(), 1, "{name} on {}", dst.dst);
        assert_eq!((net.up[0].0, net.marks[0]), (upstream.parse()?, mark));
    }
    let mut net = Net::default();
    net.query(&mut r, scoped_client(1101), 2, "local.example", now);
    assert_eq!(rcode(&net.down[0]), NXDOMAIN);
    assert_eq!(net.up.len(), 0);
    let mut net = Net::new(false, true);
    let c = Client {
        kind: Kind::Tcp(9),
        ..scoped_client(1101)
    };
    net.query(&mut r, c, 3, "tcp.example", now);
    let (to, mut truncated) = net.up[0].clone();
    truncated[2] |= 0x82;
    r.response(net.slots[0], to, &truncated, now, &mut net);
    assert_eq!(net.tcp_marks, [123]);
    Ok(())
}

#[test]
fn exit_root_none_fails_and_peer_uses_plain_pool_endpoint() -> R {
    use crate::config::{ExitRoot, ExitScope};
    let mut r = Resolver::new(DnsConfig::default(), Zone::new(&DnsConfig::default(), []));
    r.set_scopes(&[ExitScope {
        port: 1101,
        lan: Vec::new(),
        mark: 123,
        proxy_dns: false,
        root: ExitRoot::None,
    }]);
    let mut net = Net::default();
    let q = build_query(8, "www.example", A, false);
    r.query(scoped_client(1101), &q, Instant::now(), &mut net);
    assert_eq!(rcode(&net.down[0]), SERVFAIL);
    assert_eq!(net.up.len(), 0);
    r.set_scopes(&[ExitScope {
        port: 1101,
        lan: Vec::new(),
        mark: 123,
        proxy_dns: true,
        root: ExitRoot::Peer("100.64.0.9:8080".parse()?),
    }]);
    net.https_ok = true;
    r.query(scoped_client(1101), &q, Instant::now(), &mut net);
    let h = &net.endpoints[0];
    assert_eq!(
        (
            &*h.host,
            h.port,
            &*h.path,
            h.mark,
            h.transport == Transport::Http
        ),
        ("100.64.0.9", 8080, "/dns-query", 0, true)
    );
    assert_eq!(h.bootstrap, ["100.64.0.9".parse::<IpAddr>()?]);
    Ok(())
}

#[test]
fn scope_lists_upgrade_and_https_marks_follow_the_socket_address() -> R {
    use crate::config::{ExitRoot, ExitScope, Upstream};
    let mut r = Resolver::new(DnsConfig::default(), Zone::new(&DnsConfig::default(), []));
    r.set_scopes(&[ExitScope {
        port: 1101,
        lan: Vec::new(),
        mark: 123,
        proxy_dns: false,
        root: ExitRoot::List(vec![Upstream::Udp("1.1.1.1:53".parse()?)]),
    }]);
    let mut net = Net::new(true, false);
    net.query(
        &mut r,
        scoped_client(1101),
        1,
        "www.example",
        Instant::now(),
    );
    assert_eq!(
        (&*net.endpoints[0].host, net.endpoints[0].mark),
        ("cloudflare-dns.com", 123)
    );
    for (ip, mark) in [
        ("100.64.0.53", 0),
        ("100.127.255.255", 0),
        ("fd7a:115c:a1e0::53", 0),
        ("100.128.0.1", 123),
        ("2001:db8::1", 123),
    ] {
        assert_eq!(super::forward::socket_mark(ip.parse()?, 123), mark);
    }
    Ok(())
}

#[test]
fn pool_warming_covers_global_split_and_exit_upstreams() -> R {
    use crate::config::{ExitRoot, ExitScope, Upstream};
    let cfg = config(
        r#"{"Resolvers":[{"Addr":"https://root.test/q"}],
        "FallbackResolvers":[{"Addr":"https://fallback.test/q"}],
        "Routes":{"example":[{"Addr":"https://direct.test/q"},
        {"Addr":"https://exit.test/q","UseWithExitNode":true}]}}"#,
    )?;
    let mut r = Resolver::new(cfg, Zone::default());
    let upstream = |host: &str| {
        Upstream::Https(std::sync::Arc::new(
            crate::config::Https::parse(host, vec![]).expect("https"),
        ))
    };
    r.set_scopes(&[
        ExitScope {
            port: 1101,
            lan: Vec::new(),
            mark: 7,
            proxy_dns: true,
            root: ExitRoot::List(vec![upstream("https://scope.test/q")]),
        },
        ExitScope {
            port: 1102,
            lan: Vec::new(),
            mark: 8,
            proxy_dns: false,
            root: ExitRoot::List(vec![upstream("https://other.test/q")]),
        },
        ExitScope {
            port: 1103,
            lan: Vec::new(),
            mark: 9,
            proxy_dns: true,
            root: ExitRoot::Peer("100.64.0.9:8080".parse()?),
        },
    ]);
    let got: Vec<_> = r
        .https_upstreams()
        .into_iter()
        .map(|h| (h.host.to_string(), h.mark, h.transport == Transport::Http))
        .collect();
    let expected = [
        ("root.test", 0, false),
        ("fallback.test", 0, false),
        ("direct.test", 0, false),
        ("exit.test", 0, false),
        ("scope.test", 7, false),
        ("exit.test", 7, false),
        ("other.test", 8, false),
        ("direct.test", 8, false),
        ("exit.test", 8, false),
        ("100.64.0.9", 0, true),
        ("exit.test", 9, false),
    ]
    .map(|(host, mark, plain)| (host.to_owned(), mark, plain));
    assert_eq!(got, expected);
    Ok(())
}

fn upstream_answer(net: &Net, code: u8, negative: bool) -> Vec<u8> {
    if !negative {
        return reply_to(net, net.up.len() - 1, code);
    }
    let mut a = net.up.last().expect("query").1.clone();
    a[2] |= 0x80;
    a[3] = 0x80 | code;
    a[9] = 1;
    a.extend_from_slice(&[
        0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 120, 0, 24, 0xc0, 12, 0xc0, 12,
    ]);
    for n in [1u32, 2, 3, 4, 30] {
        a.extend_from_slice(&n.to_be_bytes());
    }
    a
}

#[test]
fn cache_hits_age_ttls_rewrite_ids_and_flush_on_new_upstreams() {
    use crate::config::{ExitRoot, ExitScope, Upstream};
    let t0 = Instant::now();
    let mut r = plain_resolver(&["192.0.2.53"]);
    let mut net = Net::default();
    net.query(&mut r, client(), 1, "www.example", Instant::now());
    let a = upstream_answer(&net, NOERROR, false);
    r.response(net.slots[0], net.up[0].0, &a, t0, &mut net);
    let later = Instant::now() + Duration::from_secs(5);
    net.query(&mut r, client(), 2, "WWW.Example", later);
    assert_eq!(net.up.len(), 1);
    let hit = &net.down[1];
    assert_eq!(&hit[..2], &2u16.to_be_bytes());
    let at = msg::parse_query(hit).expect("query").end + 6;
    assert_eq!(
        u32::from_be_bytes(hit[at..at + 4].try_into().expect("ttl")),
        55
    );
    let cfg = config(r#"{"Resolvers":[{"Addr":"192.0.2.54"}]}"#).expect("config");
    r.update(cfg.clone(), Zone::new(&cfg, []));
    net.query(&mut r, client(), 3, "www.example", later);
    assert_eq!(net.up.len(), 2);
    // A map with the same config, a new zone, or the same scopes keeps the cache.
    let a = upstream_answer(&net, NOERROR, false);
    r.response(net.slots[1], net.up[1].0, &a, later, &mut net);
    r.update(cfg.clone(), Zone::new(&cfg, [("peer.ts.net.", &[][..])]));
    r.set_scopes(&[]);
    net.query(&mut r, client(), 4, "www.example", later);
    assert_eq!(net.up.len(), 2, "cache kept");
    r.set_scopes(&[ExitScope {
        port: 1101,
        lan: Vec::new(),
        mark: 123,
        proxy_dns: false,
        root: ExitRoot::List(vec![Upstream::Udp("203.0.113.53:53".parse().expect("ip"))]),
    }]);
    net.query(&mut r, client(), 5, "www.example", later);
    assert_eq!(net.up.len(), 3);
}

#[test]
fn cached_and_coalesced_replies_restore_each_question_case() {
    for code in [NOERROR, NXDOMAIN, SERVFAIL] {
        let mut r = plain_resolver(&["192.0.2.53"]);
        let mut net = Net::default();
        let now = Instant::now();
        let mut queries = Vec::new();
        for (i, name) in [b"example".as_slice(), b"eXaMpLe", b"EXAMPLE"]
            .into_iter()
            .enumerate()
        {
            let mut q = build_query(u16::try_from(i + 1).unwrap(), "example.com", A, false);
            q[13..20].copy_from_slice(name);
            queries.push(q);
        }
        for q in &queries[..2] {
            r.query(client(), q, now, &mut net);
        }
        assert_eq!(net.up.len(), 1);
        let answer = upstream_answer(&net, code, code == NXDOMAIN);
        r.response(net.slots[0], net.up[0].0, &answer, now, &mut net);
        assert_eq!(net.down.len(), 2);
        if code != SERVFAIL {
            r.query(client(), &queries[2], now, &mut net);
            assert_eq!(net.up.len(), 1, "cache hit");
            assert_eq!(net.down.len(), 3);
        }
        for (reply, query) in net.down.iter().zip(&queries) {
            assert_eq!(&reply[..2], &query[..2]);
            assert_eq!(&reply[12..query.len()], &query[12..]);
            assert_eq!(rcode(reply), code);
        }
    }
}

#[test]
fn negative_cache_uses_soa_minimum_and_servfail_is_not_cached() {
    for code in [NXDOMAIN, NOERROR, SERVFAIL] {
        let mut r = plain_resolver(&["192.0.2.53"]);
        let mut net = Net::default();
        let q = build_query(1, "missing.example", A, false);
        let now = Instant::now();
        r.query(client(), &q, now, &mut net);
        let a = upstream_answer(&net, code, code != SERVFAIL);
        r.response(net.slots[0], net.up[0].0, &a, now, &mut net);
        r.query(client(), &q, now + Duration::from_secs(29), &mut net);
        assert_eq!(net.up.len(), if code == SERVFAIL { 2 } else { 1 });
        if code != SERVFAIL {
            assert_eq!(rcode(&net.down[1]), code);
            r.query(client(), &q, now + Duration::from_secs(30), &mut net);
            assert_eq!(net.up.len(), 2);
        }
    }
}

fn plain_resolver(addrs: &[&str]) -> Resolver {
    let list: Vec<String> = addrs
        .iter()
        .map(|a| format!(r#"{{"Addr":"{a}"}}"#))
        .collect();
    let cfg = config(&format!(r#"{{"Resolvers":[{}]}}"#, list.join(","))).expect("config");
    Resolver::new(cfg, Zone::default())
}

fn reply_to(net: &Net, n: usize, code: u8) -> Vec<u8> {
    let mut a = net.up[n].1.clone();
    a[2] |= 0x80;
    a[3] = 0x80 | code;
    if code == NOERROR {
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
    }
    a
}

#[test]
fn servfail_from_the_first_upstream_fails_over() {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    net.query(&mut r, client(), 7, "x.example", t0);
    assert_eq!(net.up.len(), 1);
    let bad = reply_to(&net, 0, SERVFAIL);
    r.response(net.slots[0], net.up[0].0, &bad, t0, &mut net);
    assert_eq!(net.down.len(), 0);
    assert_eq!(net.up.len(), 2, "the second upstream is asked at once");
    assert_eq!(net.up[1].0, "192.0.2.2:53".parse().expect("addr"));
    respond(&mut r, &mut net, 1, NOERROR, t0);
    assert_eq!((net.down.len(), rcode(&net.down[0])), (1, NOERROR));
    assert_eq!(&net.down[0][..2], &7u16.to_be_bytes());
    // A late duplicate of the failure changes nothing.
    r.response(net.slots[0], net.up[0].0, &bad, t0, &mut net);
    assert_eq!((net.down.len(), net.up.len()), (1, 2));
}

#[test]
fn refused_everywhere_returns_the_upstream_reply() {
    for code in [msg::REFUSED, msg::NOTIMP] {
        let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
        let mut net = Net::default();
        let t0 = Instant::now();
        net.query(&mut r, client(), 7, "x.example", t0);
        respond(&mut r, &mut net, 0, code, t0);
        assert_eq!(net.down.len(), 0);
        let bad = reply_to(&net, 1, code);
        r.response(net.slots[0], net.up[1].0, &bad, t0, &mut net);
        assert_eq!((net.down.len(), rcode(&net.down[0])), (1, code));
        assert_eq!(&net.down[0][..2], &7u16.to_be_bytes());
        assert!(r.next_deadline().is_none());
        // One bad reply and one silent upstream: the bad reply after the last wait.
        let mut net = Net::default();
        net.query(&mut r, client(), 8, "y.example", t0);
        respond(&mut r, &mut net, 0, code, t0);
        r.tick(t0 + Duration::from_secs(30), &mut net);
        assert_eq!((net.down.len(), rcode(&net.down[0])), (1, code));
    }
}

#[test]
fn a_fourth_resolver_is_asked() {
    let addrs = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"];
    let mut r = plain_resolver(&addrs);
    let mut net = Net::default();
    let t0 = Instant::now();
    net.query(&mut r, client(), 1, "x.example", t0);
    for ms in (0..9500).step_by(100) {
        r.tick(t0 + Duration::from_millis(ms), &mut net);
    }
    let asked: Vec<String> = net.up.iter().map(|(to, _)| to.ip().to_string()).collect();
    assert_eq!(&asked[..4], addrs);
    assert!(asked.len() <= 8);
    assert_eq!((net.down.len(), rcode(&net.down[0])), (1, SERVFAIL));
}

#[test]
fn a_doh_failure_or_an_answer_to_another_question_falls_back_to_plain() -> R {
    for (case, name, code) in [
        ("SERVFAIL", "x.example", SERVFAIL),
        ("another question", "y.example", NOERROR),
    ] {
        let mut r = plain_resolver(&["1.1.1.1"]);
        let t0 = Instant::now();
        let mut net = Net::new(true, false);
        net.query(&mut r, client(), 3, "x.example", t0);
        let (slot, target, id, ..) = net.https[0].clone();
        let mut bad = build_query(id, name, A, false);
        bad[2] |= 0x80;
        bad[3] = 0x80 | code;
        r.https_done(slot, target, id, Some(&bad), t0, &mut net);
        assert_eq!((net.down.len(), net.up.len()), (0, 1), "{case}");
        assert_eq!(net.up[0].0, "1.1.1.1:53".parse()?);
        respond(&mut r, &mut net, 0, NOERROR, t0);
        assert_eq!(
            (net.down.len(), rcode(&net.down[0])),
            (1, NOERROR),
            "{case}"
        );
    }
    Ok(())
}

/// The authority SOA of a reply: (owner pointer, TTL, minimum).
fn authority_soa(p: &[u8]) -> (u16, u32, u32) {
    let at = msg::parse_query(p).expect("question").end;
    assert_eq!(p[at] & 0xc0, 0xc0);
    assert_eq!(u16::from_be_bytes([p[at + 2], p[at + 3]]), msg::SOA);
    let ttl = u32::from_be_bytes(p[at + 6..at + 10].try_into().expect("ttl"));
    let min = u32::from_be_bytes(p[p.len() - 4..].try_into().expect("min"));
    (u16::from_be_bytes([p[at], p[at + 1]]) & 0x3fff, ttl, min)
}

#[test]
fn negative_local_answers_carry_the_soa() -> R {
    let mut r = resolver()?;
    let p = &ask(&mut r, "nope.tail.ts.net", A).down[0];
    assert_eq!((rcode(p), p[2] & 4, p[7], p[9]), (NXDOMAIN, 4, 0, 1));
    assert_eq!(authority_soa(p), (17, 30, 30));
    let p = &ask(&mut r, "peer.tail.ts.net", AAAA).down[0];
    assert_eq!((rcode(p), p[7], p[9]), (NOERROR, 0, 1));
    assert_eq!(authority_soa(p), (17, 30, 30));
    let p = &ask(&mut r, "9.0.64.100.in-addr.arpa", PTR).down[0];
    assert_eq!((rcode(p), p[9]), (NXDOMAIN, 1));
    assert_eq!(authority_soa(p), (16, 30, 30));
    assert_eq!(ask(&mut r, "peer.tail.ts.net", A).down[0][9], 0);
    // A long apex costs the SOA nothing: its names point at the zone in the question.
    let apex = [
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(60),
    ]
    .join(".");
    let cfg = config(&format!(r#"{{"Domains":["{apex}"],"Proxied":true}}"#))?;
    let mut r = Resolver::new(cfg.clone(), Zone::new(&cfg, []));
    let q = build_query(1, &format!("x.{apex}"), A, false);
    let mut net = Net::default();
    r.query(client(), &q, Instant::now(), &mut net);
    let p = &net.down[0];
    assert_eq!((p[2] & 2, p[7], p[9], rcode(p)), (0, 0, 1, NXDOMAIN));
    assert_eq!(p.len(), q.len() + 12 + 24);
    assert_eq!(authority_soa(p), (14, 30, 30));
    Ok(())
}

#[test]
fn via6_names() -> R {
    let mut r = resolver()?;
    let want: [u8; 16] = "fd7a:115c:a1e0:b1a:0:7:a01:110"
        .parse::<std::net::Ipv6Addr>()?
        .octets();
    for name in [
        "10-1-1-16-via-7.tail.ts.net",
        "10-1-1-16-via-7",
        "10-1-1-16-via-0x7",
        "10-1-1-16-via-07",
        "10-1-1-16-via-0b111",
        "10-1-1-16-via-0_7",
        "10-1-1-16-via-7.other.ts.net",
        "10-1-1-16-VIA-7.a.b.tailscale.net",
    ] {
        for ty in [AAAA, 255] {
            let net = ask(&mut r, name, ty);
            let p = &net.down[0];
            assert_eq!((rcode(p), p[7], net.up.len()), (NOERROR, 1, 0), "{name}");
            assert_eq!(&p[p.len() - 16..], want, "{name}");
        }
    }
    let p = &ask(&mut r, "10-1-1-16-via-4294967295", AAAA).down[0];
    assert_eq!(&p[p.len() - 8..], [0xff, 0xff, 0xff, 0xff, 10, 1, 1, 16]);
    let net = ask(&mut r, "10-1-1-16-via-7.tail.ts.net", A);
    assert_eq!(
        (rcode(&net.down[0]), net.down[0][7], net.up.len()),
        (NOERROR, 0, 0)
    );
    let net = ask(&mut r, "10-1-1-16-via-7.tail.ts.net", msg::SOA + 10);
    assert_eq!((rcode(&net.down[0]), net.down[0][7]), (NXDOMAIN, 0));
    for name in [
        "300-1-1-1-via-7.tail.ts.net",
        "1-2-3-via-7.tail.ts.net",
        "1-2-3-4-5-via-7.tail.ts.net",
        "010-1-1-16-via-7.tail.ts.net",
        "10-1-1-16-via-x.tail.ts.net",
        "10-1-1-16-via-4294967296.tail.ts.net",
        "10-1-1-16-via-0x.tail.ts.net",
        "10-1-1-16-via-1__0.tail.ts.net",
        "10-1-1-16-via-_7.tail.ts.net",
    ] {
        let net = ask(&mut r, name, AAAA);
        assert_eq!(
            (rcode(&net.down[0]), net.down[0][7]),
            (NXDOMAIN, 0),
            "{name}"
        );
    }
    for (name, forwarded) in [
        ("10-1-1-16-via-7.example.com", true),
        ("10-1-1-16-via-7.ts.net", false),
        ("10-1-1-16-via-7.notts.net", true),
        ("300-1-1-1-via-7.example.com", true),
        ("10-1-1-16-via-4294967296", true),
    ] {
        let net = ask(&mut r, name, AAAA);
        if forwarded {
            assert_eq!((net.up.len(), net.down.len()), (1, 0), "{name}");
        } else {
            assert_eq!((net.up.len(), net.down.len()), (0, 1), "{name}");
            assert_eq!(
                (rcode(&net.down[0]), net.down[0][7]),
                (NXDOMAIN, 0),
                "{name}"
            );
        }
    }
    Ok(())
}

#[test]
fn warnable_follows_who_failed() {
    use super::forward::upstream_failed;
    assert!(upstream_failed(false, false));
    // A relayed error means the upstream answered; evictions and aborts are ours.
    assert!(!upstream_failed(true, false));
    assert!(!upstream_failed(false, true));
    assert!(!upstream_failed(true, true));
}

#[test]
fn a_repeated_upstream_is_asked_once() {
    let t0 = Instant::now();
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    net.query(&mut r, client(), 7, "x.example", Instant::now());
    respond(&mut r, &mut net, 0, SERVFAIL, t0);
    assert_eq!(net.up[1].0, "192.0.2.2:53".parse().expect("addr"));
}

#[test]
fn client_retransmits_do_not_consume_waiter_slots() {
    let mut r = plain_resolver(&["192.0.2.53"]);
    let mut net = Net::default();
    let now = Instant::now();
    for _ in 0..40 {
        net.query(&mut r, client(), 5, "same.example", now);
    }
    assert_eq!((net.up.len(), net.down.len()), (1, 0));
    // Another client still gets in, and the answer reaches both once.
    net.query(&mut r, scoped_client(53), 6, "same.example", now);
    respond(&mut r, &mut net, 0, NOERROR, now);
    assert_eq!(net.down.len(), 2);
    assert_eq!(&net.down[0][..2], &5u16.to_be_bytes());
}

/// A resolver with plain upstreams `addrs`, one TCP client's query truncated and waiting for TCP.
fn tcp_pending(addrs: &[&str]) -> (Resolver, Net, Instant) {
    let mut r = plain_resolver(addrs);
    let mut net = Net::new(false, true);
    let t0 = Instant::now();
    net.query(&mut r, tcp_client(), 9, "a0.example", t0);
    let mut tc = reply_to(&net, 0, NOERROR);
    tc[2] |= 0x02;
    r.response(net.slots[0], net.up[0].0, &tc, t0, &mut net);
    assert_eq!((net.tcp.len(), net.down.len()), (1, 0));
    (r, net, t0)
}

#[test]
fn eviction_keeps_a_held_truncated_answer() {
    let (mut r, mut net, t0) = tcp_pending(&["192.0.2.1"]);
    for i in 1..64 {
        net.query(&mut r, client(), i, &format!("a{i}.example"), t0);
    }
    net.query(
        &mut r,
        client(),
        99,
        "new.example",
        t0 + Duration::from_secs(3),
    );
    // The oldest slot held the TCP client's truncated answer: it is delivered, not SERVFAIL.
    assert_eq!(net.released.len(), 1);
    let p = &net.down[0];
    assert_eq!(
        (rcode(p), p[2] & 2, &p[..2]),
        (NOERROR, 2, &9u16.to_be_bytes()[..])
    );
}

#[test]
fn a_tcp_error_keeps_the_truncated_answer_as_the_last_resort() {
    let t0 = Instant::now();
    for code in [SERVFAIL, msg::REFUSED] {
        let (mut r, mut net, _) = tcp_pending(&["192.0.2.1"]);
        let (slot, id, ..) = net.tcp[0].clone();
        let mut err = reply_to(&net, 0, code);
        err[..2].copy_from_slice(&id.to_be_bytes());
        assert!(r.tcp_done(slot, id, Some(&err), t0, &mut net));
        assert_eq!(net.down.len(), 1);
        assert_eq!((rcode(&net.down[0]), net.down[0][2] & 2), (NOERROR, 2));
        let (mut r, mut net, _) = tcp_pending(&["192.0.2.1", "192.0.2.2"]);
        let (slot, id, ..) = net.tcp[0].clone();
        let mut err = reply_to(&net, 0, code);
        err[..2].copy_from_slice(&id.to_be_bytes());
        assert!(r.tcp_done(slot, id, Some(&err), t0, &mut net));
        assert_eq!((net.down.len(), net.up.len()), (0, 2));
        let good = reply_to(&net, 1, NOERROR);
        r.response(slot, net.up[1].0, &good, t0, &mut net);
        assert_eq!((rcode(&net.down[0]), net.down[0][2] & 2), (NOERROR, 0));
    }
}

#[test]
fn a_large_error_reply_is_kept_as_its_question() {
    let t0 = Instant::now();
    let mut r = plain_resolver(&["192.0.2.1"]);
    let mut net = Net::default();
    net.query(&mut r, client(), 7, "x.example", Instant::now());
    let q = net.up[0].1.clone();
    let mut big = reply_to(&net, 0, msg::REFUSED);
    big[7] = 1;
    big.resize(900, 0);
    r.response(net.slots[0], net.up[0].0, &big, t0, &mut net);
    let p = &net.down[0];
    assert_eq!(
        (rcode(p), p.len(), &p[6..12]),
        (msg::REFUSED, q.len(), &[0u8; 6][..])
    );
    assert_eq!(&p[..2], &7u16.to_be_bytes());
}

#[test]
fn round_two_skips_a_failed_target() {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    net.query(&mut r, client(), 1, "x.example", t0);
    let mut failed_second = false;
    for ms in (0..9500).step_by(100) {
        r.tick(t0 + Duration::from_millis(ms), &mut net);
        if net.up.len() == 2 && !failed_second {
            failed_second = true;
            let bad = reply_to(&net, 1, SERVFAIL);
            r.response(net.slots[0], net.up[1].0, &bad, t0, &mut net);
        }
    }
    let asked: Vec<String> = net.up.iter().map(|(to, _)| to.ip().to_string()).collect();
    assert_eq!(
        asked,
        [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.1",
            "192.0.2.3"
        ]
    );
    assert_eq!((net.down.len(), rcode(&net.down[0])), (1, SERVFAIL));
}

#[test]
fn an_unasked_upstream_cannot_answer() {
    let t0 = Instant::now();
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    net.query(&mut r, client(), 1, "x.example", Instant::now());
    // The second upstream was never sent this query: neither its error nor its answer counts.
    let to = "192.0.2.2:53".parse().expect("addr");
    for code in [NOERROR, msg::REFUSED] {
        let early = reply_to(&net, 0, code);
        r.response(net.slots[0], to, &early, t0, &mut net);
    }
    assert_eq!((net.down.len(), net.up.len()), (0, 1));
    respond(&mut r, &mut net, 0, NOERROR, t0);
    assert_eq!((net.down.len(), rcode(&net.down[0])), (1, NOERROR));
}

#[test]
fn a_late_doh_failure_does_not_restart_the_query() {
    let mut r = plain_resolver(&["1.1.1.1"]);
    let t0 = Instant::now();
    let mut net = Net::new(true, false);
    net.query(&mut r, client(), 3, "x.example", t0);
    let (slot, target, id, _, _) = net.https[0].clone();
    // The head start passes and plain DNS is racing when DoH finally fails.
    r.tick(t0 + Duration::from_millis(600), &mut net);
    assert_eq!(net.up.len(), 1);
    r.https_done(
        slot,
        target,
        id,
        None,
        t0 + Duration::from_millis(700),
        &mut net,
    );
    assert_eq!((net.up.len(), net.down.len()), (1, 0));
    respond(&mut r, &mut net, 0, NOERROR, t0);
    assert_eq!((net.down.len(), rcode(&net.down[0])), (1, NOERROR));
}

#[test]
fn a_doh_answer_during_a_tcp_retry() {
    for good in [false, true] {
        let mut r = plain_resolver(&["1.1.1.1"]);
        let t0 = Instant::now();
        let mut net = Net::new(true, true);
        net.query(&mut r, tcp_client(), 4, "x.example", t0);
        let (slot, target, id, _, _) = net.https[0].clone();
        r.tick(t0 + Duration::from_millis(600), &mut net);
        let mut tc = reply_to(&net, 0, NOERROR);
        tc[2] |= 0x02;
        r.response(net.slots[0], net.up[0].0, &tc, t0, &mut net);
        assert_eq!(net.tcp.len(), 1);
        let mut answer = reply_to(&net, 0, NOERROR);
        answer[..2].copy_from_slice(&id.to_be_bytes());
        let answer = good.then_some(&answer[..]);
        let t1 = t0 + Duration::from_millis(700);
        r.https_done(slot, target, id, answer, t1, &mut net);
        let (tslot, tid, ..) = net.tcp[0].clone();
        if good {
            assert_eq!(net.down.len(), 1);
            assert_eq!(
                net.down[0][2] & 2,
                0,
                "the full answer, not the truncated one"
            );
            assert!(!r.tcp_done(tslot, tid, Some(&tc), t0, &mut net));
            assert_eq!(net.down.len(), 1);
        } else {
            // A failed DoH target is not waited on.
            let mut err = reply_to(&net, 0, SERVFAIL);
            err[..2].copy_from_slice(&tid.to_be_bytes());
            assert!(r.tcp_done(tslot, tid, Some(&err), t0, &mut net));
            assert_eq!(net.down.len(), 1);
            assert_eq!(net.down[0][2] & 2, 2, "the truncated answer");
        }
    }
}

#[test]
fn the_apex_itself_exists_without_addresses() -> R {
    let mut r = resolver()?;
    for ty in [A, AAAA, msg::SOA, 16] {
        let p = &ask(&mut r, "tail.ts.net", ty).down[0];
        assert_eq!(rcode(p), NOERROR, "type {ty}");
        let soa = usize::from(ty == msg::SOA);
        assert_eq!(
            (usize::from(p[7]), usize::from(p[9])),
            (soa, 1 - soa),
            "type {ty}"
        );
    }
    Ok(())
}

#[test]
fn servfail_echoes_the_question() {
    let mut r = plain_resolver(&["192.0.2.53"]);
    let mut net = Net::default();
    let now = Instant::now();
    let mut q = build_query(0x4321, "MiXed.Example", A, true);
    q[2] |= 1;
    r.query(client(), &q, now, &mut net);
    r.tick(now + Duration::from_secs(30), &mut net);
    let p = &net.down[0];
    assert_eq!(rcode(p), SERVFAIL);
    assert_eq!(&p[..2], &q[..2]);
    assert_eq!((p[4..6].to_vec(), p[2] & 1), (vec![0, 1], 1));
    assert!(msg::same_question(&q, p));
    assert_eq!(&p[12..q.len() - 11], &q[12..q.len() - 11], "name case");
    assert_eq!((p[11], p.len()), (1, q.len()), "OPT kept");
}

#[test]
fn coalesced_waiters_get_their_ids_limits_and_failures() {
    for fail in [false, true] {
        let mut r = plain_resolver(&["192.0.2.53"]);
        let mut net = Net::default();
        let now = Instant::now();
        for id in 1..=6 {
            net.query(&mut r, client(), id, "same.example", now);
        }
        assert_eq!(net.up.len(), 1, "one slot for all six");
        if fail {
            r.tick(now + Duration::from_secs(30), &mut net);
            assert_eq!(net.down.len(), 6);
            assert!(net.down.iter().all(|p| rcode(p) == SERVFAIL && p[5] == 1));
        } else {
            let a = upstream_answer(&net, NOERROR, false);
            let mut a = a;
            a[..2].copy_from_slice(&net.up[0].1[..2]);
            r.response(net.slots[0], net.up[0].0, &a, now, &mut net);
            assert_eq!(net.down.len(), 6);
        }
        for (i, p) in net.down.iter().enumerate() {
            assert_eq!(usize::from(u16::from_be_bytes([p[0], p[1]])), i + 1);
        }
    }
}

#[test]
fn coalesced_udp_waiter_gets_its_size_limit() {
    let mut r = plain_resolver(&["192.0.2.53"]);
    let mut net = Net::default();
    let now = Instant::now();
    net.query(
        &mut r,
        Client {
            kind: Kind::Tcp(1),
            ..client()
        },
        1,
        "big.example",
        now,
    );
    net.query(&mut r, client(), 2, "big.example", now);
    let mut a = upstream_answer(&net, NOERROR, false);
    let rr = a[a.len() - 16..].to_vec();
    for _ in 1..40 {
        a.extend_from_slice(&rr);
    }
    a[7] = 40;
    r.response(net.slots[0], net.up[0].0, &a, now, &mut net);
    assert_eq!(net.up.len(), 1);
    assert_eq!(net.down[0].len(), a.len());
    assert_eq!(&net.down[1][..2], &2u16.to_be_bytes());
    assert!(net.down[1].len() <= 512 && net.down[1][2] & 2 != 0);
    net.query(&mut r, client(), 3, "big.example", now);
    assert_eq!(net.up.len(), 1);
    assert!(net.down[2].len() <= 512 && net.down[2][2] & 2 != 0);
}

#[test]
fn fresh_edns_cache_hits_use_the_current_size_id_and_question_case() {
    use ermine_core::profile_memory::count_allocations;

    let mut r = plain_resolver(&["192.0.2.53"]);
    let mut net = Net::default();
    let now = Instant::now();
    let q = build_query(1, "large.example", A, true);
    let end = msg::parse_query(&q).expect("query").end;
    r.query(client(), &q, now, &mut net);
    let mut answer = net.up[0].1.clone();
    let opt = answer.split_off(end);
    answer[2] |= 0x80;
    answer[7] = 40;
    for _ in 0..40 {
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
    }
    answer.extend_from_slice(&opt);
    r.response(net.slots[0], net.up[0].0, &answer, now, &mut net);
    net.down.reserve(2);

    let later = now + Duration::from_secs(5);
    for (id, size) in [(2, 512u16), (3, 1232)] {
        let mut q = build_query(id, "LaRgE.eXample", A, true);
        q[end + 3..end + 5].copy_from_slice(&size.to_be_bytes());
        count_allocations(true);
        r.query(client(), &q, later, &mut net);
        let allocations = count_allocations(false);
        assert_eq!(net.up.len(), 1);
        let reply = net.down.last().expect("reply");
        assert_eq!(&reply[..2], &q[..2]);
        assert_eq!(&reply[12..end], &q[12..end]);
        if size == 512 {
            assert_eq!(
                (reply[2] & 2, &reply[6..12], reply.len()),
                (2, &[0; 6][..], end)
            );
        } else {
            assert_eq!((reply[2] & 2, reply[7], reply.len()), (0, 40, answer.len()));
            assert_eq!(&reply[end + 6..end + 10], &55u32.to_be_bytes());
            assert_eq!(&reply[reply.len() - opt.len()..], opt.as_slice());
        }
        // Net owns a copy of the reply. The resolver allocates nothing on the hit.
        assert_eq!(allocations, 1);
    }
}

#[test]
fn cache_and_coalescing_keys_separate_scopes_and_flags() -> R {
    use crate::config::{ExitRoot, ExitScope, Upstream};
    let mut r = plain_resolver(&["192.0.2.53"]);
    r.set_scopes(&[ExitScope {
        port: 1101,
        lan: Vec::new(),
        mark: 1,
        proxy_dns: false,
        root: ExitRoot::List(vec![Upstream::Udp("192.0.2.53:53".parse()?)]),
    }]);
    let mut net = Net::default();
    let now = Instant::now();
    let plain = build_query(1, "key.example", A, false);
    let flags = |at: usize, value: u8| {
        let mut q = plain.clone();
        q[at] = value;
        q
    };
    let edns = build_query(2, "key.example", A, true);
    let end = msg::parse_query(&edns).expect("query").end;
    let mut dnssec = edns.clone();
    dnssec[end + 7] |= 0x80;
    for (n, (case, c, q)) in [
        ("plain", client(), &plain),
        ("CD", client(), &flags(3, 0x10)),
        ("AD", client(), &flags(3, 0x20)),
        ("no RD", client(), &flags(2, 0)),
        ("EDNS", client(), &edns),
        ("DO", client(), &dnssec),
        ("a scope", scoped_client(1101), &plain),
    ]
    .into_iter()
    .enumerate()
    {
        r.query(c, q, now, &mut net);
        assert_eq!(net.up.len(), n + 1, "{case}");
    }
    Ok(())
}

#[test]
fn edns_options_bypass_cache_and_coalescing() {
    for (code, data) in [(8u16, vec![0, 1, 24, 0, 192, 0, 2])] {
        let mut r = plain_resolver(&["192.0.2.53"]);
        let mut net = Net::default();
        let now = Instant::now();
        for value in [1, 2, 2] {
            let mut q = build_query(value, "options.example", A, true);
            let end = msg::parse_query(&q).expect("query").end;
            let mut option = data.clone();
            *option.last_mut().expect("option") = u8::try_from(value).expect("value");
            q[end + 9..end + 11].copy_from_slice(
                &u16::try_from(option.len() + 4)
                    .expect("length")
                    .to_be_bytes(),
            );
            q.extend_from_slice(&code.to_be_bytes());
            q.extend_from_slice(&u16::try_from(option.len()).expect("length").to_be_bytes());
            q.extend_from_slice(&option);
            r.query(client(), &q, now, &mut net);
        }
        assert_eq!(net.up.len(), 3, "options must not coalesce");
        let mut a = upstream_answer(&net, NOERROR, false);
        a[..2].copy_from_slice(&net.up[0].1[..2]);
        let end = msg::parse_query(&a).expect("query").end;
        a.drain(end..a.len() - 16);
        a[11] = 0;
        r.response(net.slots[0], net.up[0].0, &a, now, &mut net);
        assert_eq!(net.down.len(), 1);
        let q = net.up[0].1.clone();
        r.query(client(), &q, now, &mut net);
        assert_eq!(net.up.len(), 4, "options must not use the cache");
        let q = build_query(4, "options.example", A, true);
        r.query(client(), &q, now, &mut net);
        assert_eq!(net.up.len(), 5, "options must not populate the cache");
    }
}

#[test]
fn cookie_queries_share_the_cache_and_leave_the_cookie_behind() {
    let mut r = plain_resolver(&["192.0.2.53"]);
    let mut net = Net::default();
    let now = Instant::now();
    let with_cookie = |id: u16, cookie: u8| {
        let mut q = build_query(id, "cookie.example", A, true);
        let end = msg::parse_query(&q).expect("query").end;
        q[end + 9..end + 11].copy_from_slice(&12u16.to_be_bytes());
        q.extend_from_slice(&[0, 10, 0, 8]);
        q.extend_from_slice(&[cookie; 8]);
        q
    };
    r.query(client(), &with_cookie(1, 1), now, &mut net);
    r.query(client(), &with_cookie(2, 2), now, &mut net);
    assert_eq!(net.up.len(), 1, "cookie queries coalesce");
    let sent = &net.up[0].1;
    let end = msg::parse_query(sent).expect("query").end;
    assert_eq!(sent.len(), end + 11, "the cookie is not passed upstream");
    let a = upstream_answer(&net, NOERROR, false);
    r.response(net.slots[0], net.up[0].0, &a, now, &mut net);
    assert_eq!(net.down.len(), 2);
    r.query(client(), &with_cookie(3, 3), now, &mut net);
    assert_eq!(
        (net.up.len(), net.down.len()),
        (1, 3),
        "answered from the cache"
    );
}

#[test]
fn exit_split_routes_filter_candidates_only_for_proxy_capable_exits() -> R {
    use crate::config::{ExitRoot, ExitScope, Upstream};
    let cfg = config(
        r#"{"Routes":{"example":[{"Addr":"192.0.2.54","UseWithExitNode":true}],
        "child.example":[{"Addr":"192.0.2.55"}],"local.child.example":[]}}"#,
    )?;
    for (proxy, peer) in [(true, true), (true, false), (false, false)] {
        let mut r = Resolver::new(cfg.clone(), Zone::new(&cfg, []));
        r.set_scopes(&[ExitScope {
            port: 1101,
            lan: Vec::new(),
            mark: 123,
            proxy_dns: proxy,
            root: if peer {
                ExitRoot::Peer("100.64.0.9:8080".parse()?)
            } else {
                ExitRoot::List(vec![Upstream::Udp("203.0.113.53:53".parse()?)])
            },
        }]);
        let mut net = Net::default();
        net.query(
            &mut r,
            scoped_client(1101),
            1,
            "www.child.example",
            Instant::now(),
        );
        assert_eq!(net.up.len(), 1);
        let expected = if proxy {
            "192.0.2.54:53"
        } else {
            "192.0.2.55:53"
        };
        assert_eq!(net.up[0].0, expected.parse()?, "proxy={proxy}");
        let mut net = Net::default();
        net.query(
            &mut r,
            scoped_client(1101),
            2,
            "local.child.example",
            Instant::now(),
        );
        assert_eq!(rcode(&net.down[0]), NXDOMAIN);
    }
    Ok(())
}

#[test]
fn coalesced_tcp_waiter_retries_truncated_udp_answers() {
    for fail in [false, true] {
        let mut r = plain_resolver(&["192.0.2.53"]);
        let mut net = Net::new(false, true);
        let now = Instant::now();
        net.query(&mut r, client(), 1, "same.example", now);
        net.query(&mut r, tcp_client(), 2, "same.example", now);
        assert_eq!(net.up.len(), 1);
        let mut tc = net.up[0].1.clone();
        tc[2] |= 0x82;
        r.response(net.slots[0], net.up[0].0, &tc, now, &mut net);
        assert_eq!(net.tcp.len(), 1);
        assert_eq!(net.down.len(), 0);
        let mut a = upstream_answer(&net, NOERROR, false);
        let rr = a[a.len() - 16..].to_vec();
        for _ in 1..40 {
            a.extend_from_slice(&rr);
        }
        a[7] = 40;
        let (slot, id, _, _) = net.tcp[0];
        r.tcp_done(slot, id, (!fail).then_some(a.as_slice()), now, &mut net);
        assert_eq!(net.down.len(), 2);
        assert_eq!(net.down[0][..2], 1u16.to_be_bytes());
        assert_eq!(net.down[1][..2], 2u16.to_be_bytes());
        assert!(net.down[0].len() <= 512 && net.down[0][2] & 2 != 0);
        assert_eq!(net.down[1][2] & 2 != 0, fail);
        assert_eq!(net.released.len(), 1);
    }
}

#[test]
fn negative_cache_expires_with_cname_chain() {
    let t0 = Instant::now();
    for code in [NXDOMAIN, NOERROR] {
        for ttl in [0u32, 1] {
            let mut r = plain_resolver(&["192.0.2.53"]);
            let mut net = Net::default();
            let q = build_query(1, "alias.example", A, false);
            r.query(client(), &q, t0, &mut net);
            let mut a = upstream_answer(&net, code, true);
            let end = msg::parse_query(&a).expect("query").end;
            let mut cname = vec![0xc0, 12, 0, 5, 0, 1];
            cname.extend_from_slice(&ttl.to_be_bytes());
            let target = Name::parse("missing.alias.example").expect("name");
            cname.extend_from_slice(
                &u16::try_from(target.as_bytes().len())
                    .expect("length")
                    .to_be_bytes(),
            );
            cname.extend_from_slice(target.as_bytes());
            a.splice(end..end, cname);
            a[7] = 1;
            r.response(net.slots[0], net.up[0].0, &a, t0, &mut net);
            let ms = Duration::from_millis;
            if ttl != 0 {
                r.query(client(), &q, t0 + ms(999), &mut net);
                assert_eq!((net.up.len(), net.down.len()), (1, 2));
            }
            let replies = net.down.len();
            let expired = t0 + Duration::from_secs(u64::from(ttl));
            r.query(client(), &q, expired, &mut net);
            assert_eq!(net.up.len(), 2, "rcode={code}, ttl={ttl}");
            r.tick(expired + ms(1800), &mut net);
            assert_eq!(net.down.len(), replies, "rcode={code}, ttl={ttl}");
            r.tick(expired + ms(3500), &mut net);
            assert_eq!(net.down.len(), replies + 1);
            assert_eq!(rcode(&net.down[replies]), SERVFAIL);
        }
    }
}

const RES_A: &str = "192.0.2.1:53";
const RES_B: &str = "192.0.2.2:53";

fn echo(r: &mut Resolver, net: &mut Net, n: usize, now: Instant) {
    let (from, mut answer) = net.up[n].clone();
    answer[2] |= 0x80;
    r.response(net.slots[n], from, &answer, now, net);
}

fn first_is_silent(r: &mut Resolver, net: &mut Net, id: u16, now: Instant) -> R {
    let sent = net.up.len();
    net.query(r, client(), id, &format!("n{id}.example"), now);
    assert_eq!((net.up.len(), net.up[sent].0), (sent + 1, RES_A.parse()?));
    r.tick(now + Duration::from_millis(400), net);
    assert_eq!(
        (net.up.len(), net.up[sent + 1].0),
        (sent + 2, RES_B.parse()?)
    );
    echo(r, net, sent + 1, now + Duration::from_millis(410));
    Ok(())
}

#[test]
fn a_dead_first_resolver_is_skipped_after_two_timeouts() -> R {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    let at = |ms| t0 + Duration::from_millis(ms);
    // A loss to the hedge is a failure, at most one per 1.7 s: the losses at 0.9 and
    // 1.4 s do not count, the one at 2.4 s is the second.
    for (id, ms) in [(1, 0), (10, 500), (11, 1000), (2, 2000)] {
        first_is_silent(&mut r, &mut net, id, at(ms))?;
    }
    assert_eq!(net.down.len(), 4);
    net.up.drain(..4);
    net.slots.drain(..4);
    net.down.drain(..2);
    net.query(&mut r, client(), 3, "n3.example", at(3700));
    assert_eq!((net.up.len(), net.up[4].0), (5, RES_B.parse()?));
    echo(&mut r, &mut net, 4, at(3710));
    assert_eq!(net.down.len(), 3);
    Ok(())
}

#[test]
fn a_burst_of_hedge_losses_is_one_failure() -> R {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    let at = |ms| t0 + Duration::from_millis(ms);
    net.query(&mut r, client(), 1, "n1.example", t0);
    echo(&mut r, &mut net, 0, at(5));
    // The first resolver is 10 ms late for each burst: one failure each time. Its answer to
    // the next query clears it, so it keeps its place.
    for round in 0..4u16 {
        let t = 1000 + u64::from(round) * 1000;
        let first = net.up.len();
        for id in 0..3 {
            let name = format!("b{round}-{id}.example");
            net.query(&mut r, client(), 10 + round * 3 + id, &name, at(t));
        }
        r.tick(at(t + 150), &mut net);
        let asked: Vec<SocketAddr> = net.up[first..].iter().map(|u| u.0).collect();
        assert_eq!(asked[..3], [RES_A.parse()?; 3]);
        assert_eq!(asked[3..], [RES_B.parse()?; 3]);
        for n in first + 3..first + 6 {
            echo(&mut r, &mut net, n, at(t + 160));
        }
        net.query(&mut r, client(), 100 + round, "again.example", at(t + 500));
        let sent = net.up.len() - 1;
        assert_eq!(net.up[sent].0, RES_A.parse()?, "{round}");
        echo(&mut r, &mut net, sent, at(t + 505));
    }
    for id in 0..3 {
        net.query(
            &mut r,
            client(),
            200 + id,
            &format!("c{id}.example"),
            at(6000),
        );
    }
    r.tick(at(6150), &mut net);
    for n in net.up.len() - 3..net.up.len() {
        echo(&mut r, &mut net, n, at(6160));
    }
    net.query(&mut r, client(), 300, "after.example", at(8000));
    assert_eq!(net.up.last().expect("sent").0, RES_A.parse()?);
    Ok(())
}

#[test]
fn a_fast_failure_of_the_hedge_leaves_the_first_resolver_its_try() -> R {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    let at = |ms| t0 + Duration::from_millis(ms);
    net.query(&mut r, client(), 1, "slow.example", t0);
    r.tick(at(400), &mut net);
    assert_eq!((net.up.len(), net.up[1].0), (2, RES_B.parse()?));
    respond(&mut r, &mut net, 1, msg::REFUSED, at(410));
    assert_eq!((net.up.len(), net.down.len()), (2, 0));
    assert_eq!(r.next_deadline(), Some(at(1700)));
    r.tick(at(1699), &mut net);
    assert_eq!(net.up.len(), 2);
    r.tick(at(1700), &mut net);
    assert_eq!((net.up.len(), net.up[2].0), (3, RES_A.parse()?));
    assert_eq!(r.next_deadline(), Some(at(3400)));
    echo(&mut r, &mut net, 2, at(2500));
    assert_eq!((net.down.len(), rcode(&net.down[0])), (1, NOERROR));
    Ok(())
}

#[test]
fn a_down_resolver_is_retried_after_its_backoff() -> R {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    let at = |ms| t0 + Duration::from_millis(ms);
    first_is_silent(&mut r, &mut net, 1, t0)?;
    first_is_silent(&mut r, &mut net, 2, at(2000))?;
    // Down for 2 s from the second loss at 2.41 s; then it gets its place back, and is
    // silent again.
    for (id, ms, first) in [(3, 3700, RES_B), (4, 4409, RES_B)] {
        let sent = net.up.len();
        net.query(&mut r, client(), id, &format!("n{id}.example"), at(ms));
        assert_eq!(net.up[sent].0, first.parse()?, "{ms}");
        echo(&mut r, &mut net, sent, at(ms));
    }
    first_is_silent(&mut r, &mut net, 5, at(4410))?;
    // That third failure, at 4.82 s, costs it 4 s; an answer after that puts it back for good.
    for (id, ms, first) in [(6, 5000, RES_B), (7, 8819, RES_B), (8, 8820, RES_A)] {
        let sent = net.up.len();
        net.query(&mut r, client(), id, &format!("n{id}.example"), at(ms));
        assert_eq!(net.up[sent].0, first.parse()?, "{ms}");
        echo(&mut r, &mut net, sent, at(ms));
    }
    net.query(&mut r, client(), 9, "n9.example", at(9500));
    assert_eq!(net.up.last().expect("sent").0, RES_A.parse()?);
    Ok(())
}

#[test]
fn the_faster_resolver_is_asked_first() -> R {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    // 100 ms from the first; the unmeasured second then gets its turn and takes 10 ms.
    for (id, first, rtt) in [
        (1, RES_A, 100),
        (2, RES_B, 10),
        (3, RES_B, 10),
        (4, RES_B, 10),
    ] {
        let now = t0 + Duration::from_secs(id.into());
        let sent = net.up.len();
        net.query(&mut r, client(), id, &format!("n{id}.example"), now);
        assert_eq!(net.up[sent].0, first.parse()?, "{id}");
        echo(&mut r, &mut net, sent, now + Duration::from_millis(rtt));
    }
    // A measurement ten minutes old no longer holds the slower one back.
    let later = t0 + Duration::from_secs(700);
    net.query(&mut r, client(), 5, "n5.example", later);
    assert_eq!(net.up.last().expect("sent").0, RES_A.parse()?);
    assert_eq!(net.down.len(), 4);
    Ok(())
}

#[test]
fn a_slow_first_answer_is_hedged() -> R {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    net.query(&mut r, client(), 1, "n1.example", t0);
    echo(&mut r, &mut net, 0, t0 + Duration::from_millis(5));
    // Measured at 5 ms: the second resolver is asked after the 150 ms floor, not 1.7 s.
    let t = t0 + Duration::from_secs(1);
    net.query(&mut r, client(), 2, "n2.example", t);
    r.tick(t + Duration::from_millis(149), &mut net);
    assert_eq!(net.up.len(), 2);
    assert_eq!(r.next_deadline(), Some(t + Duration::from_millis(150)));
    r.tick(t + Duration::from_millis(150), &mut net);
    assert_eq!((net.up.len(), net.up[2].0), (3, RES_B.parse()?));
    echo(&mut r, &mut net, 1, t + Duration::from_millis(160));
    assert_eq!(net.down.len(), 2);
    for id in 3..6 {
        let now = t + Duration::from_secs(id.into());
        net.query(&mut r, client(), id, &format!("n{id}.example"), now);
        let sent = net.up.len() - 1;
        assert_eq!(net.up[sent].0, RES_A.parse()?);
        echo(&mut r, &mut net, sent, now + Duration::from_millis(5));
    }
    Ok(())
}

#[test]
fn scores_survive_a_config_update() -> R {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    first_is_silent(&mut r, &mut net, 1, t0)?;
    first_is_silent(&mut r, &mut net, 2, t0 + Duration::from_secs(2))?;
    let cfg =
        config(r#"{"Resolvers":[{"Addr":"192.0.2.1"},{"Addr":"192.0.2.2"}],"Proxied":true}"#)?;
    r.update(cfg, Zone::default());
    r.set_scopes(&[]);
    let t = t0 + Duration::from_millis(3700);
    net.query(&mut r, client(), 3, "n3.example", t);
    assert_eq!(net.up.last().expect("sent").0, RES_B.parse()?);
    Ok(())
}

#[test]
fn a_fast_refusal_does_not_rank_a_resolver_first() -> R {
    let mut r = plain_resolver(&["192.0.2.1", "192.0.2.2"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    let at = |ms| t0 + Duration::from_millis(ms);
    // Real answers: 200 ms from the first resolver, 100 ms from the second, which leads.
    for (id, first, rtt) in [(1, RES_A, 200), (2, RES_B, 100), (3, RES_B, 100)] {
        let t = u64::from(id) * 1000;
        let sent = net.up.len();
        net.query(&mut r, client(), id, &format!("n{id}.example"), at(t));
        assert_eq!(net.up[sent].0, first.parse()?, "{id}");
        echo(&mut r, &mut net, sent, at(t + rtt));
    }
    // Twice the second is slow, and the hedge to the first is refused within 1 ms.
    for id in [4, 5] {
        let t = at(u64::from(id) * 1000);
        let sent = net.up.len();
        net.query(&mut r, client(), id, &format!("n{id}.example"), t);
        let hedge = r.next_deadline().expect("hedge");
        r.tick(hedge, &mut net);
        assert_eq!(
            (net.up.len(), net.up[sent + 1].0),
            (sent + 2, RES_A.parse()?)
        );
        let ms = Duration::from_millis;
        respond(&mut r, &mut net, sent + 1, msg::REFUSED, hedge + ms(1));
        echo(&mut r, &mut net, sent, hedge + ms(2));
    }
    assert_eq!(net.down.len(), 5);
    // The refusals are no round trips: the first keeps its 200 ms and its second place.
    net.query(&mut r, client(), 6, "n6.example", at(6000));
    assert_eq!(net.up.last().expect("sent").0, RES_B.parse()?);
    Ok(())
}

#[test]
fn more_than_four_resolvers_are_reached_when_the_first_are_down() {
    let addrs: Vec<String> = (1..=6).map(|n| format!("192.0.2.{n}")).collect();
    let addrs: Vec<&str> = addrs.iter().map(String::as_str).collect();
    let mut r = plain_resolver(&addrs);
    let mut net = Net::default();
    let t0 = Instant::now();
    let at = |ms| t0 + Duration::from_millis(ms);
    let res = |n: u8| SocketAddr::from(([192, 0, 2, n], 53));
    // Two queries the first two resolvers stay silent on for a whole try.
    for (id, t, answers) in [(1, 0, 3), (2, 3000, 4)] {
        let first = net.up.len();
        net.query(&mut r, client(), id, &format!("n{id}.example"), at(t));
        for step in 1..4 {
            r.tick(at(t + step * 400), &mut net);
        }
        assert_eq!(net.up.len(), first + 4);
        assert_eq!((net.up[first].0, net.up[first + 1].0), (res(1), res(2)));
        let n = (first..first + 4)
            .find(|&n| net.up[n].0 == res(answers))
            .expect("asked");
        echo(&mut r, &mut net, n, at(t + 2200));
    }
    assert_eq!(net.down.len(), 2);
    // Both are down: the four places go to the others, the fifth and sixth included.
    let first = net.up.len();
    net.query(&mut r, client(), 3, "n3.example", at(6000));
    for step in 1..4 {
        r.tick(at(6000 + step * 1700), &mut net);
    }
    let mut asked: Vec<SocketAddr> = net.up[first..first + 4].iter().map(|u| u.0).collect();
    assert_eq!(asked[0], res(5));
    asked.sort();
    assert_eq!(asked, [res(3), res(4), res(5), res(6)]);
}

fn give(r: &mut Resolver, net: &mut Net, n: usize, ttl: u32, now: Instant) {
    let (from, mut answer) = net.up[n].clone();
    answer[2] |= 0x80;
    answer[7] = 1;
    answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    answer.extend_from_slice(&ttl.to_be_bytes());
    answer.extend_from_slice(&[0, 4, 192, 0, 2, 9]);
    r.response(net.slots[n], from, &answer, now, net);
}

fn respond(r: &mut Resolver, net: &mut Net, n: usize, code: u8, now: Instant) {
    let a = reply_to(net, n, code);
    r.response(net.slots[n], net.up[n].0, &a, now, net);
}

fn cached() -> (Resolver, Net, Instant) {
    let mut r = plain_resolver(&["192.0.2.1"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    net.query(&mut r, client(), 1, "stale.example", t0);
    give(&mut r, &mut net, 0, 60, t0);
    assert_eq!((net.up.len(), net.down.len()), (1, 1));
    (r, net, t0)
}

fn answer_ttl(p: &[u8]) -> u32 {
    let at = p.len() - 10;
    u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

#[test]
fn a_stale_answer_is_served_after_1800_ms() {
    let (mut r, mut net, t0) = cached();
    let t = t0 + Duration::from_secs(120);
    let ms = Duration::from_millis;
    net.query(&mut r, client(), 2, "stale.example", t);
    r.tick(t + ms(1799), &mut net);
    assert_eq!(net.down.len(), 1);
    assert_eq!(r.next_deadline(), Some(t + ms(1800)));
    r.tick(t + ms(1800), &mut net);
    assert_eq!((net.down.len(), answer_ttl(&net.down[1])), (2, 30));
    let other = Client {
        src: SocketAddr::from(([100, 64, 0, 3], 4001)),
        ..client()
    };
    net.query(&mut r, other, 3, "stale.example", t + ms(1900));
    assert_eq!((net.down.len(), &net.down[2][..2]), (3, &[0, 3][..]));
    let last = net.up.len() - 1;
    give(&mut r, &mut net, last, 300, t + ms(2500));
    assert_eq!(net.down.len(), 3);
    let sent = net.up.len();
    net.query(&mut r, client(), 4, "stale.example", t + ms(3500));
    assert_eq!((net.up.len(), answer_ttl(&net.down[3])), (sent, 299));
}

#[test]
fn a_failed_refresh_serves_the_stale_answer_and_waits_30_s() {
    let (mut r, mut net, t0) = cached();
    let at = |secs| t0 + Duration::from_secs(secs);
    net.query(&mut r, client(), 2, "stale.example", at(30));
    assert_eq!((net.up.len(), answer_ttl(&net.down[1])), (1, 30));
    net.query(&mut r, client(), 3, "stale.example", at(120));
    assert_eq!((net.up.len(), net.down.len()), (2, 2));
    respond(&mut r, &mut net, 1, SERVFAIL, at(120));
    assert_eq!(net.released.len(), 2);
    assert_eq!(r.next_deadline(), None);
    net.query(&mut r, client(), 4, "stale.example", at(149));
    assert_eq!((net.up.len(), net.down.len()), (2, 4));
    for (stale, id) in net.down[2..].iter().zip([3, 4]) {
        assert_eq!(
            (rcode(stale), stale[7], answer_ttl(stale)),
            (NOERROR, 1, 30)
        );
        assert_eq!(&stale[..2], &[0, id]);
    }
    net.query(&mut r, client(), 5, "stale.example", at(150));
    assert_eq!((net.up.len(), net.down.len()), (3, 4));
}

#[test]
fn a_stale_answer_comes_at_once_when_every_resolver_is_down() {
    let (mut r, mut net, t0) = cached();
    for id in [10, 11] {
        net.query(&mut r, client(), id, &format!("n{id}.example"), t0);
    }
    let t = t0 + Duration::from_secs(120);
    r.tick(t, &mut net);
    assert_eq!(net.down.len(), 3);
    net.query(&mut r, client(), 2, "stale.example", t);
    assert_eq!((net.down.len(), answer_ttl(&net.down[3])), (4, 30));
    assert_eq!(net.up.last().expect("sent").1[12..18], *b"\x05stale");
    assert!(r.next_deadline().is_some());
}

#[test]
fn nxdomain_is_never_served_stale() {
    let mut r = plain_resolver(&["192.0.2.1"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    net.query(&mut r, client(), 1, "gone.example", t0);
    let (from, mut answer) = net.up[0].clone();
    answer[2] |= 0x80;
    answer[3] |= NXDOMAIN;
    answer[9] = 1;
    answer.extend_from_slice(&[0, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22, 0, 0]);
    answer.extend_from_slice(&[0; 16]);
    answer.extend_from_slice(&60u32.to_be_bytes());
    r.response(net.slots[0], from, &answer, t0, &mut net);
    net.query(
        &mut r,
        client(),
        2,
        "gone.example",
        t0 + Duration::from_secs(30),
    );
    assert_eq!((net.up.len(), rcode(&net.down[1])), (1, NXDOMAIN));
    let t = t0 + Duration::from_secs(120);
    net.query(&mut r, client(), 3, "gone.example", t);
    respond(&mut r, &mut net, 1, SERVFAIL, t);
    assert_eq!((net.down.len(), rcode(&net.down[2])), (3, SERVFAIL));
}

#[test]
fn stale_answers_are_dropped_on_a_config_update() -> R {
    let (mut r, mut net, t0) = cached();
    let t = t0 + Duration::from_secs(120);
    net.query(&mut r, client(), 2, "stale.example", t);
    r.update(
        config(r#"{"Resolvers":[{"Addr":"192.0.2.2"}]}"#)?,
        Zone::default(),
    );
    r.tick(t + Duration::from_millis(1800), &mut net);
    assert_eq!(net.down.len(), 1);
    respond(&mut r, &mut net, 1, SERVFAIL, t + Duration::from_secs(2));
    assert_eq!((net.down.len(), rcode(&net.down[1])), (2, SERVFAIL));
    net.query(
        &mut r,
        client(),
        3,
        "stale.example",
        t + Duration::from_secs(3),
    );
    let last = net.up.len() - 1;
    respond(&mut r, &mut net, last, SERVFAIL, t + Duration::from_secs(3));
    assert_eq!((net.down.len(), rcode(&net.down[2])), (3, SERVFAIL));
    Ok(())
}

#[test]
fn a_stale_answer_expires_after_a_day() {
    let (mut r, mut net, t0) = cached();
    for (id, age, code) in [(2, 60 + 86_399, NOERROR), (3, 60 + 86_400 + 31, SERVFAIL)] {
        let t = t0 + Duration::from_secs(age);
        let replies = net.down.len();
        net.query(&mut r, client(), id, "stale.example", t);
        let last = net.up.len() - 1;
        respond(&mut r, &mut net, last, SERVFAIL, t);
        assert_eq!(net.down.len(), replies + 1);
        assert_eq!(rcode(&net.down[replies]), code, "{age}");
    }
}

#[test]
fn a_popular_name_is_refreshed_before_it_expires() {
    let (mut r, mut net, t0) = cached();
    let at = |secs| t0 + Duration::from_secs(secs);
    net.query(&mut r, client(), 2, "stale.example", at(10));
    assert_eq!((net.up.len(), net.down.len()), (1, 2));
    net.query(&mut r, client(), 3, "stale.example", at(55));
    assert_eq!((net.up.len(), net.down.len()), (2, 3));
    assert_eq!(answer_ttl(&net.down[2]), 5);
    net.query(&mut r, client(), 4, "stale.example", at(56));
    assert_eq!((net.up.len(), net.down.len()), (2, 4));
    give(&mut r, &mut net, 1, 300, at(56));
    assert_eq!(net.down.len(), 4);
    net.query(&mut r, client(), 5, "stale.example", at(57));
    assert_eq!((net.up.len(), answer_ttl(&net.down[4])), (2, 299));
    assert_eq!(r.next_deadline(), None);
}

#[test]
fn a_failed_prefetch_is_silent() {
    let (mut r, mut net, t0) = cached();
    let at = |secs| t0 + Duration::from_secs(secs);
    net.query(&mut r, client(), 2, "stale.example", at(10));
    net.query(&mut r, client(), 3, "stale.example", at(55));
    assert_eq!((net.up.len(), net.down.len()), (2, 3));
    respond(&mut r, &mut net, 1, SERVFAIL, at(55));
    assert_eq!((net.down.len(), r.stats.warned), (3, 0));
    assert_eq!(r.next_deadline(), None);
    net.query(&mut r, client(), 4, "stale.example", at(59));
    assert_eq!((net.up.len(), answer_ttl(&net.down[3])), (2, 1));
    net.query(&mut r, client(), 5, "stale.example", at(61));
    assert_eq!((net.up.len(), answer_ttl(&net.down[4])), (2, 30));
}

#[test]
fn prefetch_yields_to_client_queries() {
    let mut r = plain_resolver(&["192.0.2.1"]);
    let mut net = Net::default();
    let t0 = Instant::now();
    let at = |secs| t0 + Duration::from_secs(secs);
    for id in 0..18 {
        net.query(&mut r, client(), id, &format!("p{id}.example"), t0);
        give(&mut r, &mut net, id.into(), 60, t0);
    }
    for id in 0..17 {
        net.query(&mut r, client(), id, &format!("p{id}.example"), at(50));
    }
    assert_eq!(net.up.len(), 18);
    for id in 0..17 {
        net.query(&mut r, client(), id, &format!("p{id}.example"), at(55));
    }
    assert_eq!((net.up.len(), net.down.len()), (18 + 16, 18 + 34));
    for id in 100..117 {
        net.query(&mut r, client(), id, &format!("busy{id}.example"), at(55));
    }
    assert_eq!(net.up.len(), 18 + 16 + 17);
    for secs in [50, 55] {
        net.query(&mut r, client(), 17, "p17.example", at(secs));
    }
    assert_eq!(net.up.len(), 18 + 16 + 17);
}

#[test]
fn counters_follow_queries_and_upstream_events() {
    type Counts<'a> = &'a [(&'a str, &'a str, usize)];
    use crate::counters::{queries, upstream};
    // Other tests of the process count too: only growth is checked.
    let (q0, u0) = (queries(), upstream());
    let total = |q: &[(&str, &str, usize)]| q.iter().map(|c| c.2).sum::<usize>();
    let (mut r, mut net, t0) = cached();
    let at = |ms| t0 + Duration::from_millis(ms);
    let mut asked = 1;
    net.query(&mut r, client(), 2, "stale.example", at(1000));
    r.query(
        client(),
        &build_query(3, "me.tail.ts.net", A, false),
        t0,
        &mut net,
    );
    let mut chaos = build_query(4, "x.example", A, false);
    let end = chaos.len();
    chaos[end - 1] = 3;
    r.query(client(), &chaos, t0, &mut net);
    asked += 3;
    net.query(&mut r, client(), 5, "stale.example", at(120_000));
    r.tick(at(121_800), &mut net);
    asked += 1;
    net.query(&mut r, client(), 6, "dead.example", at(200_000));
    r.tick(at(210_000), &mut net);
    asked += 1;
    assert_eq!(net.down.len(), asked);
    let (q, u) = (queries(), upstream());
    assert!(total(&q) >= total(&q0) + asked);
    let grew = |before: Counts<'_>, after: Counts<'_>, name: &str, reason: &str, by: usize| {
        let of = |list: Counts<'_>| {
            list.iter()
                .find(|c| (c.0, c.1) == (name, reason))
                .map(|c| c.2)
        };
        let (before, after) = (of(before).expect("counter"), of(after).expect("counter"));
        assert!(after >= before + by, "{name} {reason}: {before} to {after}");
    };
    grew(&q0, &q, "forwarded", "", 1);
    grew(&q0, &q, "cached", "", 1);
    grew(&q0, &q, "stale", "", 1);
    grew(&q0, &q, "failed", "refused", 1);
    grew(&q0, &q, "failed", "no-answer", 1);
    grew(&u0, &u, "failed", "timeout", 1);
}

#[test]
fn a_client_joining_a_prefetch_makes_its_failure_count() {
    let (mut r, mut net, t0) = cached();
    let at = |ms| t0 + Duration::from_millis(ms);
    net.query(&mut r, client(), 2, "stale.example", at(10_000));
    net.query(&mut r, client(), 3, "stale.example", at(59_000));
    assert_eq!((net.up.len(), net.down.len()), (2, 3));
    // The refresh is still out when the entry expires: the next client waits on it,
    // with the stale answer as its fallback after 1.8 s.
    net.query(&mut r, client(), 4, "stale.example", at(61_000));
    assert_eq!((net.up.len(), net.down.len()), (2, 3));
    assert_eq!(r.next_deadline(), Some(at(60_700)));
    r.tick(at(62_799), &mut net);
    assert_eq!(net.down.len(), 3);
    r.tick(at(62_800), &mut net);
    assert_eq!((net.down.len(), answer_ttl(&net.down[3])), (4, 30));
    assert_eq!(r.stats.warned, 0);
    r.tick(at(68_000), &mut net);
    assert_eq!((r.stats.warned, r.next_deadline()), (1, None));
}

#[test]
fn a_full_table_drops_unwatched_queries_first_and_still_serves_stale() {
    let (mut r, mut net, t0) = cached();
    let at = |ms| t0 + Duration::from_millis(ms);
    net.query(&mut r, client(), 2, "stale.example", at(120_000));
    let unwatched = *net.slots.last().expect("slot");
    r.tick(at(121_800), &mut net);
    assert_eq!((net.down.len(), answer_ttl(&net.down[1])), (2, 30));
    let slots = u16::try_from(super::forward::SLOTS).expect("slots");
    for id in 1..slots {
        net.query(
            &mut r,
            client(),
            100 + id,
            &format!("f{id}.example"),
            at(121_900),
        );
    }
    assert_eq!((net.down.len(), net.released.len()), (2, 1));
    net.query(&mut r, client(), 3, "new.example", at(121_900));
    assert_eq!((net.down.len(), net.released.last()), (2, Some(&unwatched)));
    assert_eq!(net.slots.last(), Some(&unwatched));
    assert_eq!(r.stats.warned, 0);
    let sent = net.up.len();
    net.query(&mut r, client(), 4, "stale.example", at(121_950));
    assert_eq!((net.up.len(), net.down.len()), (sent, 3));
    assert_eq!(
        (rcode(&net.down[2]), answer_ttl(&net.down[2])),
        (NOERROR, 30)
    );
    net.query(&mut r, client(), 5, "other.example", at(121_950));
    assert_eq!((net.up.len(), rcode(&net.down[3])), (sent, SERVFAIL));
}

#[test]
fn a_seventeenth_waiter_gets_the_stale_answer() {
    let (mut r, mut net, t0) = cached();
    let t = t0 + Duration::from_secs(120);
    for n in 0..17u16 {
        let c = Client {
            src: SocketAddr::from(([100, 64, 0, 9], 5000 + n)),
            ..client()
        };
        net.query(&mut r, c, n, "stale.example", t);
    }
    assert_eq!((net.up.len(), net.down.len()), (2, 2));
    assert_eq!(
        (rcode(&net.down[1]), answer_ttl(&net.down[1])),
        (NOERROR, 30)
    );
}

fn peer_client() -> Client {
    Client {
        dst: SocketAddr::from(([100, 64, 0, 1], 40000)),
        kind: Kind::Peer(1),
        ..client()
    }
}

fn exit_resolver(accept: bool) -> Result<Resolver, Box<dyn std::error::Error>> {
    let cfg = config(
        r#"{"Resolvers":[{"Addr":"192.0.2.9"}],
            "Routes":{"corp.example":[{"Addr":"10.0.0.53"}],"home.arpa":[{"Addr":"10.0.0.54"}],
                "168.192.in-addr.arpa":[{"Addr":"10.0.0.54"}],
                "peer.example":[{"Addr":"http://100.64.0.9:8080/dns-query"}]},
            "ExitNodeFilteredSet":[".filtered.example","exact.example",""]}"#,
    )?;
    let me: Vec<IpAddr> = vec!["100.64.0.1".parse()?];
    let zone = Zone::new(&cfg, [("me.tail.ts.net.", me.as_slice())]);
    crate::accept::set_original(vec!["192.0.2.53:53".parse()?]);
    let mut r = Resolver::new(cfg, zone);
    r.accept = accept;
    Ok(r)
}

fn exit_asks(r: &mut Resolver, name: &str) -> Result<SocketAddr, u8> {
    let mut net = Net::new(true, true);
    net.query(r, peer_client(), 7, name, Instant::now());
    assert!(net.https.is_empty(), "{name}: a peer's proxy was asked");
    match (net.up.first(), net.down.first()) {
        (Some((to, _)), None) => Ok(*to),
        (None, Some(reply)) => Err(rcode(reply)),
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn exit_clients_are_refused_tailnet_and_local_only_names() -> R {
    let host = Ok("192.0.2.53:53".parse()?);
    for accept in [false, true] {
        let mut r = exit_resolver(accept)?;
        for name in [
            "me.tail.ts.net",
            "other.tail.ts.net",
            "a.filtered.example",
            "exact.example",
            "printer",
            "nas.local",
            "nas.lan",
            "x.internal",
            "1.0.0.10.in-addr.arpa",
            "9.16.172.in-addr.arpa",
            "5.64.100.in-addr.arpa",
            "254.169.in-addr.arpa",
            "1.0.0.127.in-addr.arpa",
            "0.0.d.f.ip6.arpa",
            "0.0.8.e.f.ip6.arpa",
        ] {
            assert_eq!(exit_asks(&mut r, name), Err(REFUSED), "{name} {accept}");
        }
        // The public zone may have these.
        for name in [
            "sub.exact.example",
            "9.9.9.9.in-addr.arpa",
            "8.32.172.in-addr.arpa",
        ] {
            assert!(exit_asks(&mut r, name).is_ok(), "{name} {accept}");
        }
        // A peer's plain-HTTP proxy is never asked: the host's resolvers stand in.
        assert_eq!(exit_asks(&mut r, "x.peer.example"), host);
    }
    Ok(())
}

#[test]
fn exit_clients_get_the_resolvers_the_node_uses_itself() -> R {
    let host = Ok("192.0.2.53:53".parse()?);
    let mut r = exit_resolver(false)?;
    for name in ["example.org", "www.corp.example"] {
        assert_eq!(exit_asks(&mut r, name), host, "{name}");
    }
    for name in ["x.home.arpa", "1.1.168.192.in-addr.arpa"] {
        assert_eq!(exit_asks(&mut r, name), Err(REFUSED), "{name}");
    }
    // With --accept-dns: split DNS, also for a local-only suffix, then the tailnet's resolvers.
    let mut r = exit_resolver(true)?;
    assert_eq!(
        exit_asks(&mut r, "www.corp.example"),
        Ok("10.0.0.53:53".parse()?)
    );
    assert_eq!(
        exit_asks(&mut r, "x.home.arpa"),
        Ok("10.0.0.54:53".parse()?)
    );
    assert_eq!(
        exit_asks(&mut r, "1.1.168.192.in-addr.arpa"),
        Ok("10.0.0.54:53".parse()?)
    );
    assert_eq!(
        exit_asks(&mut r, "example.org"),
        Ok("192.0.2.9:53".parse()?)
    );
    // The node's own exit node is no resolver for its clients.
    let mut cfg = config("{}")?;
    let proxy = crate::config::Https::proxy("100.64.0.9:8080".parse()?);
    cfg.fallback = vec![crate::config::Upstream::Https(std::sync::Arc::new(proxy))];
    let mut r = Resolver::new(cfg, Zone::default());
    r.accept = true;
    assert_eq!(exit_asks(&mut r, "example.org"), host);
    Ok(())
}

#[test]
fn exit_clients_share_no_cached_answer_with_the_host() -> R {
    let (mut r, mut net, t0) = cached();
    crate::accept::set_original(vec!["192.0.2.53:53".parse()?]);
    net.query(&mut r, peer_client(), 2, "stale.example", t0);
    assert_eq!((net.up.len(), net.down.len()), (2, 1), "asked again");
    assert_eq!(net.up[1].0, "192.0.2.53:53".parse()?);
    give(&mut r, &mut net, 1, 60, t0);
    net.query(&mut r, peer_client(), 3, "stale.example", t0);
    net.query(&mut r, client(), 4, "stale.example", t0);
    assert_eq!(
        (net.up.len(), net.down.len()),
        (2, 4),
        "each view has its answer"
    );
    // A tailnet name is the host's alone.
    let mut r = resolver()?;
    let mut net = Net::default();
    net.query(&mut r, peer_client(), 5, "peer.tail.ts.net", t0);
    assert_eq!((net.up.len(), rcode(&net.down[0])), (0, REFUSED));
    Ok(())
}
