//! Uplink selection: U has wan1 (10.99.1.2, `fd00:1::2`), which main prefers, and wan2 (10.99.2.2,
//! `fd00:2::2`); B is at 10.99.3.2 and `fd00:3::2`.
use std::collections::BTreeMap;
use std::fs;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use super::internet_host;
use crate::headscale::{Headscale, Options};
use crate::lab::{Lab, Ns};
use crate::util::{Result, ensure, find, matches, number, read, wait};

struct Uplinks {
    hs: Headscale,
    u: Ns,
    b: Ns,
}

/// Control at CONTROL on the lab's loopback.
fn uplinks(lab: &mut Lab, control: &str) -> Result<Uplinks> {
    lab.host.sh(
        "ip addr add 10.99.0.1/32 dev lo; ip -6 addr add fd00:99::1/128 dev lo nodad
         sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1",
    )?;
    let hs = lab.headscale_at(control, &Options::default())?;
    let u = lab.netns()?;
    for n in [1, 2] {
        let (up, wan) = (format!("up{n}"), format!("wan{n}"));
        lab.link(
            &up,
            &format!("10.99.{n}.1"),
            u,
            &wan,
            &format!("10.99.{n}.2"),
        )?;
        lab.host
            .sh(&format!("ip -6 addr add fd00:{n}::1/64 dev up{n} nodad"))?;
        u.sh(&restore(n))?;
    }
    let b = internet_host(lab, 3)?;
    lab.host.sh("ip -6 addr add fd00:3::1/64 dev up3 nodad")?;
    b.sh("ip -6 addr add fd00:3::2/64 dev wan3 nodad; ip -6 route add default via fd00:3::1")?;
    Ok(Uplinks { hs, u, b })
}

/// Commands that bring wanN, its IPv6 address and its default routes back.
fn restore(n: u8) -> String {
    format!(
        "ip link set wan{n} up; ip -6 addr replace fd00:{n}::2/64 dev wan{n} nodad
         ip route replace default via 10.99.{n}.1 dev wan{n} metric {n}0
         ip -6 route replace default via fd00:{n}::1 dev wan{n} metric {n}0"
    )
}

fn sent(u: Ns) -> [i64; 2] {
    let links: Value = serde_json::from_str(&u.get("ip -s -j link show")).unwrap_or_default();
    ["wan1", "wan2"].map(|name| {
        let mut links = links.as_array().into_iter().flatten();
        let link = links.find(|l| l["ifname"] == name);
        link.and_then(|l| l["stats64"]["tx"]["packets"].as_i64())
            .unwrap_or(0)
    })
}

/// Whether a burst of pings leaves through wanN alone.
fn leaves_by(u: Ns, ip: &str, n: usize) -> bool {
    let before = sent(u);
    u.pings(ip, "-c 20 -i 0.05 -W 1");
    let after = sent(u);
    let counts = [after[0] - before[0], after[1] - before[1]];
    counts[n - 1] >= 20 && counts[2 - n] < 5
}

/// Local addresses of U's connections to control and DERP.
fn control_from(u: Ns, control: &str) -> Vec<String> {
    let all = u.get("ss -Htn state established");
    let ours = all
        .lines()
        .filter(|l| l.contains(&format!(" {control}:443")));
    // A socket bound to its device shows as ADDR%DEV:PORT.
    ours.filter_map(|l| find(r"^\s*\d+\s+\d+\s+(\S+?)(%[\w.-]+)?:\d+\s", l))
        .collect()
}

fn control_on(u: Ns, control: &str, addr: &str) -> bool {
    let from = control_from(u, control);
    !from.is_empty() && from.iter().all(|a| a == addr)
}

/// B's direct path to U's address on wanN in either family.
fn wan(n: u8) -> String {
    format!(r"direct (10\.99\.{n}\.2|\[fd00:{n}::2\]):")
}

/// Listed uplinks in order, the TUN listed too; one fails and comes back.
pub(super) fn failover(lab: &mut Lab) -> Result {
    let Uplinks { hs, u, b } = uplinks(lab, "10.99.0.1")?;
    lab.ermine(b, "ul-b", &["--endpoint", "10.99.3.2:41641"])?;
    lab.ermine_as_unit(
        u,
        "ul-u",
        &[
            "--interface",
            "ul0",
            "--underlay-interface",
            "ul0,wan2,wan1",
        ],
    )?;
    let (ip_b, ip_u) = (hs.ip("ul-b")?, hs.ip("ul-u")?);
    let shows = |pattern: &str| lab.status_has(u, "ul-u", &format!("(?m)^{pattern}"));
    let follows = |n: u8| lab.path_is(b, "ul-b", "ul-u", &wan(n));
    let control = |addr: &str| control_on(u, "10.99.0.1", addr);
    wait!(60, u.ping(&ip_b), "no tunnel");
    ensure!(shows("underlay wan2, listed 2 of 3"), "wan2 not selected");
    ensure!(
        shows("  ul0 +a tunnel of ours$") && shows("  wan1 +standby$"),
        "other uplinks"
    );
    let from = control_from(u, "10.99.0.1");
    ensure!(control("10.99.2.2"), "control and DERP from {from:?}");
    ensure!(leaves_by(u, &ip_b, 2), "WireGuard left through wan1");
    wait!(30, follows(2), "B does not reach U at wan2");

    u.sh("ip link set wan2 down")?;
    wait!(
        5,
        shows("underlay wan1, listed 3 of 3"),
        "did not move to wan1"
    );
    ensure!(shows("  wan2 +down$"), "wan2 not reported down");
    wait!(30, u.ping(&ip_b), "no tunnel after failover");
    wait!(
        15,
        control("10.99.1.2"),
        "control did not reconnect over wan1"
    );
    wait!(30, follows(1), "B did not follow U to wan1");
    wait!(10, b.ping(&ip_u), "B cannot reach U after failover");

    wait!(5, u.ok(&restore(2)), "wan2 not restored");
    wait!(
        5,
        shows("underlay wan2, listed 2 of 3"),
        "did not return to wan2"
    );
    wait!(
        30,
        u.pings(&ip_b, "-c 5 -i 0.2 -W 1"),
        "no tunnel after wan2 returned"
    );
    wait!(15, control("10.99.2.2"), "control did not return to wan2");
    ensure!(leaves_by(u, &ip_b, 2), "WireGuard stayed on wan1");
    Ok(())
}

/// Excluding wan1 steers around it and keeps its address from peers.
pub(super) fn exclude(lab: &mut Lab) -> Result {
    let Uplinks { hs, u, b } = uplinks(lab, "10.99.0.1")?;
    lab.ermine(b, "ux-b", &["--endpoint", "10.99.3.2:41641"])?;
    lab.ermine(u, "ux-u", &["--underlay-exclude", "wan1"])?;
    let ip_b = hs.ip("ux-b")?;
    wait!(60, u.ping(&ip_b), "no tunnel");
    let status = lab.status(u, "ux-u");
    ensure!(
        matches("(?m)^underlay wan2, around the excluded", &status)
            && matches("(?m)^  wan1 +excluded$", &status),
        "status: {status}"
    );
    let from = control_from(u, "10.99.0.1");
    ensure!(
        control_on(u, "10.99.0.1", "10.99.2.2"),
        "control and DERP from {from:?}"
    );
    ensure!(
        leaves_by(u, &ip_b, 2),
        "WireGuard left through the excluded wan1"
    );
    wait!(
        30,
        lab.path_is(b, "ux-b", "ux-u", &wan(2)),
        "B does not reach U at wan2"
    );
    Ok(())
}

/// `--underlay-family ipv6`: control, peers and `WireGuard` over IPv6 only.
pub(super) fn ipv6(lab: &mut Lab) -> Result {
    let Uplinks { hs, u, b } = uplinks(lab, "fd00:99::1")?;
    // B offers an IPv4 endpoint too, which U must not use.
    #[rustfmt::skip]
    lab.ermine(b, "u6-b", &["--endpoint", "[fd00:3::2]:41641", "--endpoint", "10.99.3.2:41641"])?;
    u.sh("iptables -A OUTPUT -p udp --dport 41641")?;
    lab.ermine(u, "u6-u", &["--underlay-family", "ipv6"])?;
    let (ip_b, ip_u) = (hs.ip("u6-b")?, hs.ip("u6-u")?);
    wait!(60, u.ping(&ip_b), "no tunnel");
    wait!(10, b.ping(&ip_u), "B cannot reach U");
    ensure!(
        lab.status_has(u, "u6-u", "(?m)^underlay any, family ipv6$"),
        "status does not show the family"
    );
    let direct = || lab.path_is(b, "u6-b", "u6-u", r"direct \[fd00:[12]::2\]:");
    wait!(
        30,
        b.ping(&ip_u) && direct(),
        "B does not reach U over IPv6"
    );
    let from = control_from(u, "[fd00:99::1]");
    ensure!(
        control_on(u, "[fd00:99::1]", "[fd00:1::2]"),
        "control from {from:?}"
    );
    ensure!(
        control_from(u, "10.99.0.1").is_empty(),
        "a TCP connection over IPv4"
    );
    let rules = u.get("iptables -nvxL OUTPUT");
    ensure!(
        matches(r"(?m)^\s*0\s+0 .*udp dpt:41641", &rules),
        "WireGuard over IPv4:\n{rules}"
    );
    Ok(())
}

/// Exit startup with control and transport over IPv6 only leaks nothing.
pub(super) fn exit_startup_ipv6(lab: &mut Lab) -> Result {
    let Uplinks { hs, u, b } = uplinks(lab, "fd00:99::1")?;
    let targets = ["203.0.113.1", "2001:db8:113::1"];
    lab.host.sh("ip addr add 203.0.113.1/32 dev lo
                 ip -6 addr add 2001:db8:113::1/128 dev lo nodad")?;
    lab.ermine(
        b,
        "es6-exit",
        &["--advertise-exit-node", "--endpoint", "[fd00:3::2]:41641"],
    )?;
    hs.approve("es6-exit", "0.0.0.0/0,::/0")?;
    // Hold back U's first map.
    u.sh(r"nft add table inet startup
        nft add chain inet startup out '{ type filter hook output priority 10; }'
        nft add rule inet startup out ip6 daddr fd00:99::1 tcp dport 443 drop
        nft add chain inet startup sent '{ type filter hook postrouting priority 200; }'
        nft add rule inet startup sent oifname '{ wan1, wan2 }' ip daddr 203.0.113.1 counter
        nft add rule inet startup sent oifname '{ wan1, wan2 }' ip6 daddr 2001:db8:113::1 counter")?;
    lab.ermine(
        u,
        "es6-client",
        &["--exit-node", "es6-exit", "--underlay-family", "ipv6"],
    )?;
    wait!(
        15,
        u.ok("ip rule | grep -q 'lookup 52'"),
        "U never armed startup routing"
    );
    thread::scope(|s| {
        for target in targets {
            s.spawn(move || u.pings(target, "-c 20 -i 0.1 -W 1"));
        }
    });
    let counters = u.sh("nft list chain inet startup sent")?;
    ensure!(
        counters.matches("packets 0 ").count() == 2,
        "startup leaked:\n{counters}"
    );
    // Neighbours must be found again, by their global addresses.
    for n in [1, 2] {
        u.sh(&format!("ip -6 neigh flush dev wan{n}"))?;
        lab.host.sh(&format!("ip -6 neigh flush dev up{n}"))?;
    }
    u.sh("nft delete table inet startup")?;
    for target in targets {
        wait!(60, u.ping(target), "no exit to {target}");
    }
    ensure!(
        !control_from(u, "[fd00:99::1]").is_empty() && control_from(u, "10.99.0.1").is_empty(),
        "control did not remain on IPv6"
    );
    Ok(())
}

/// Trouble with wan2 from the soak.
struct Event {
    name: &'static str,
    /// The uplink it leaves selected.
    to: u8,
    addr: &'static str,
    /// Run in the lab namespace, on the far end.
    far: &'static str,
    near: &'static str,
    undo: &'static str,
}

#[rustfmt::skip]
const EVENTS: &[Event] = &[
    Event { name: "link down", to: 1, addr: "10.99.1.2", far: "", near: "ip link set wan2 down", undo: "" },
    Event { name: "carrier lost", to: 1, addr: "10.99.1.2", far: "ip link set up2 down", near: "", undo: "" },
    Event {
        name: "defaults removed", to: 1, addr: "10.99.1.2", far: "",
        near: "ip route del default dev wan2; ip -6 route del default dev wan2", undo: "",
    },
    Event {
        name: "defaults flap", to: 2, addr: "10.99.2.2", far: "",
        near: "ip route del default dev wan2; ip -6 route del default dev wan2
               ip route add default via 10.99.2.1 dev wan2 metric 20
               ip -6 route add default via fd00:2::1 dev wan2 metric 20",
        undo: "",
    },
    Event {
        name: "new address", to: 2, addr: "10.99.2.3", far: "",
        near: "ip addr add 10.99.2.3/24 dev wan2; ip addr del 10.99.2.2/24 dev wan2
               ip route replace default via 10.99.2.1 dev wan2 metric 20",
        undo: "ip addr add 10.99.2.2/24 dev wan2; ip addr del 10.99.2.3/24 dev wan2",
    },
    Event {
        name: "rules removed", to: 2, addr: "10.99.2.2", far: "",
        near: "for p in 5210 5230 5250 5270; do ip rule del pref $p || true; ip -6 rule del pref $p || true; done",
        undo: "",
    },
    Event {
        name: "table 52 flushed", to: 2, addr: "10.99.2.2", far: "",
        near: "ip route flush table 52; ip -6 route flush table 52", undo: "",
    },
];

/// Random trouble on wan2 for `ERMINE_SOAK_MINUTES` (4) from `ERMINE_SOAK_SEED`; after each the
/// selection, control, `WireGuard` and the peer's path must follow and come back.
pub(super) fn soak(lab: &mut Lab) -> Result {
    let minutes = number("ERMINE_SOAK_MINUTES", 4)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut seed: u64 = number("ERMINE_SOAK_SEED", now % 100_000)?;
    println!("{minutes} min, seed {seed}");
    let Uplinks { hs, u, b } = uplinks(lab, "10.99.0.1")?;
    lab.ermine(b, "us-b", &["--endpoint", "10.99.3.2:41641"])?;
    let daemon = lab.ermine(u, "us-u", &["--underlay-interface", "wan2,wan1"])?;
    let (ip_b, ip_u) = (hs.ip("us-b")?, hs.ip("us-u")?);
    // B keeps any direct path that still answers.
    let any = r"direct (10\.99\.[12]\.[23]|\[fd00:[12]::2\]):";
    let settled = |n: u8, addr: &str, path: &str, what: &str| -> Result {
        let selected = format!("(?m)^underlay wan{n}, listed {} of 2", 3 - n);
        wait!(
            10,
            lab.status_has(u, "us-u", &selected),
            "{what}: wan{n} not selected"
        );
        wait!(30, u.pings(&ip_b, "-c 3 -i 0.2 -W 1"), "{what}: no tunnel");
        wait!(
            30,
            control_on(u, "10.99.0.1", addr),
            "{what}: control not from {addr}"
        );
        wait!(
            45,
            lab.path_is(b, "us-b", "us-u", path),
            "{what}: B's path is not {path}"
        );
        wait!(10, b.ping(&ip_u), "{what}: B cannot reach U");
        wait!(
            10,
            leaves_by(u, &ip_b, n.into()),
            "{what}: WireGuard left by the other uplink"
        );
        Ok(())
    };
    let routing = || {
        let show = "for f in -4 -6; do ip $f rule; ip $f route show table 52; ip $f route show table 5280 || true; done";
        let text = u.get(show);
        let mut lines: Vec<_> = text.lines().map(|l| l.trim().to_owned()).collect();
        lines.sort();
        lines
    };
    let usage = || -> Result<(usize, i64)> {
        let status = read(format!("/proc/{}/status", daemon.pid));
        let rss = find(r"VmRSS:\s+(\d+)", &status).unwrap_or_default();
        Ok((
            fs::read_dir(format!("/proc/{}/fd", daemon.pid))?.count(),
            rss.parse()?,
        ))
    };
    settled(2, "10.99.2.2", &wan(2), "start")?;
    let (baseline, first) = (routing(), usage()?);
    let end = Instant::now() + Duration::from_secs(minutes * 60);
    let mut counts = BTreeMap::new();
    while Instant::now() < end {
        seed = (seed % (1 << 31) * 1_103_515_245 + 12345) % (1 << 31);
        // The low bits of this generator repeat.
        let event = &EVENTS[usize::try_from(seed >> 16)? % EVENTS.len()];
        let what = event.name;
        println!("{what}");
        *counts.entry(what).or_insert(0) += 1;
        lab.host.sh(event.far)?;
        u.sh(event.near)?;
        let dead = event.to == 1 && what != "defaults removed";
        settled(
            event.to,
            event.addr,
            &if dead { wan(1) } else { any.to_owned() },
            what,
        )?;
        lab.host.sh("ip link set up2 up")?;
        u.sh(event.undo)?;
        wait!(5, u.ok(&restore(2)), "wan2 not restored");
        settled(2, "10.99.2.2", any, &format!("{what}, back"))?;
        wait!(
            40,
            routing() == baseline,
            "{what}: {:#?}\nbefore: {baseline:#?}",
            routing()
        );
        let fds = usage()?.0;
        ensure!(
            fds <= first.0 + 8,
            "{what}: descriptors {} -> {fds}",
            first.0
        );
    }
    let rss = usage()?.1;
    ensure!(rss <= first.1 + 4096, "RSS grew {} -> {rss} KiB", first.1);
    println!("{counts:?}, RSS {} -> {rss} KiB", first.1);
    Ok(())
}

fn unreachable(lab: &Lab, ns: Ns, name: &str) -> Option<i64> {
    let metrics = lab.ask(ns, name, "metrics");
    find(r#"reason="udp-unreachable"\} (\d+)"#, &metrics)?
        .parse()
        .ok()
}

/// U has one address family. Its uplink comes back, then gets the other one.
pub(super) fn one_family(lab: &mut Lab, v6: bool) -> Result {
    let (control, other) = if v6 {
        ("fd00:99::1", "ip daddr 10.99.0.1")
    } else {
        ("10.99.0.1", "ip6 daddr fd00:99::1")
    };
    let derp_map = format!(
        "regions:
  999:
    regionid: 999
    regioncode: lab
    regionname: Lab
    nodes:
      - name: 999a
        regionid: 999
        hostname: \"{control}\"
        ipv4: 10.99.0.1
        ipv6: \"fd00:99::1\"
        derpport: 443
        stunport: 3478
"
    );
    lab.host.sh(
        "ip addr add 10.99.0.1/32 dev lo; ip -6 addr add fd00:99::1/128 dev lo nodad
         sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1",
    )?;
    let options = Options {
        derp_map: Some(&derp_map),
        derp_server: true,
        ..Options::default()
    };
    let hs = lab.headscale_at(control, &options)?;
    let u = lab.netns()?;
    let uplink = |n: u8, metric: u8, v6: bool| {
        let (near, far) = (format!("fd00:{n}::2/64"), format!("fd00:{n}::1"));
        if v6 {
            lab.host
                .sh(&format!("ip -6 addr replace {far}/64 dev up{n} nodad"))?;
            u.sh(&format!(
                "ip -6 addr add {near} dev wan{n} nodad
                 ip -6 route add default via {far} dev wan{n} metric {metric}"
            ))
        } else {
            u.sh(&format!(
                "ip addr add 10.99.{n}.2/24 dev wan{n}
                 ip route add default via 10.99.{n}.1 dev wan{n} metric {metric}"
            ))
        }
    };
    let link = |n: u8, metric: u8| -> Result {
        let (up, wan) = (format!("up{n}"), format!("wan{n}"));
        lab.link(
            &up,
            &format!("10.99.{n}.1"),
            u,
            &wan,
            &format!("10.99.{n}.2"),
        )?;
        u.sh(&format!("ip addr flush dev wan{n} scope global"))?;
        uplink(n, metric, v6)?;
        Ok(())
    };
    link(1, 10)?;
    link(2, 20)?;
    u.sh(&format!(
        "nft add table inet stun
         nft add chain inet stun out '{{ type filter hook output priority 0; }}'
         nft add rule inet stun out {other} udp dport 3478 counter"
    ))?;
    let b = internet_host(lab, 3)?;
    lab.host.sh("ip -6 addr add fd00:3::1/64 dev up3 nodad")?;
    b.sh("ip -6 addr add fd00:3::2/64 dev wan3 nodad; ip -6 route add default via fd00:3::1")?;
    #[rustfmt::skip]
    lab.ermine(b, "of-b", &["--endpoint", "[fd00:3::2]:41641", "--endpoint", "10.99.3.2:41641"])?;
    lab.ermine(u, "of-u", &["--underlay-exclude", "wan1"])?;
    let (ip_b, ip_u) = (hs.ip("of-b")?, hs.ip("of-u")?);
    let shows = |pattern: &str| lab.status_has(u, "of-u", &format!("(?m)^{pattern}"));
    let (direct, mapped) = if v6 {
        (r"direct \[fd00:3::2\]:", r"  v6 +yes \[fd00:2::2\]:")
    } else {
        (r"direct 10\.99\.3\.2:", r"  v4 +yes 10\.99\.2\.2:")
    };
    let works = |what: &str| -> Result {
        wait!(60, u.ping(&ip_b), "{what}: no tunnel");
        wait!(10, b.ping(&ip_u), "{what}: B cannot reach U");
        wait!(
            30,
            lab.path_is(u, "of-u", "of-b", direct),
            "{what}: no direct path"
        );
        wait!(
            40,
            shows(mapped) && shows("  udp +yes$") && shows("  derp +lab .*home"),
            "{what}: {}",
            lab.status(u, "of-u")
        );
        Ok(())
    };
    works("start")?;
    ensure!(
        shows("underlay wan2, around the excluded"),
        "wan2 not selected"
    );

    // Now the best default.
    u.sh("ip link del wan2")?;
    link(2, 5)?;
    wait!(10, shows("underlay any"), "an interface stayed selected");
    works("uplink back")?;
    // B's other endpoint is tried until the new routes are read.
    thread::sleep(Duration::from_secs(5));
    let before = unreachable(lab, u, "of-u").ok_or("no drop counter")?;
    // Longer than a netcheck interval.
    for _ in 0..8 {
        thread::sleep(Duration::from_secs(5));
        ensure!(u.pings(&ip_b, "-c 2 -i 0.2 -W 1"), "tunnel lost");
    }
    let after = unreachable(lab, u, "of-u").ok_or("no drop counter")?;
    ensure!(
        after == before,
        "{} packets sent without a route",
        after - before
    );

    let asked = || !u.get("nft list chain inet stun out").contains("packets 0 ");
    uplink(2, 5, !v6)?;
    wait!(
        60,
        asked(),
        "no STUN to the other family once it has a route"
    );
    works("both families")
}
