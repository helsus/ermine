//! ermine with Tailscale's own client.
use std::fs;
use std::path::Path;
use std::thread;

use serde_json::Value;

use super::portmap::behind_nat;
use super::{TS, internet_host, loss, policy, routing_lab, routing_lab_with, stat};
use crate::headscale::{Headscale, Options};
use crate::lab::{Lab, Ns, Proc};
use crate::util::{
    Result, Run as _, cmd, ensure, eventually, find, matches, pause, read, var, wait,
};

/// ermine at 10.99.1.2 and tailscaled at 10.99.2.2, direct to each other.
struct Pair {
    hs: Headscale,
    a: Ns,
    b: Ns,
    ermine: Proc,
    /// Tailnet addresses.
    ip_a: String,
    ip_b: String,
}

fn pair(lab: &mut Lab) -> Result<Pair> {
    let hs = routing_lab(lab, None)?;
    let (a, b) = (internet_host(lab, 1)?, internet_host(lab, 2)?);
    let ermine = lab.ermine(a, "er", &["--endpoint", "10.99.1.2:41641", "--accept-dns"])?;
    lab.tailscaled(b, "ts", "ts0", TS)?;
    let (ip_a, ip_b) = (hs.ip("er")?, hs.ip("ts")?);
    let direct = || lab.path_is(a, "er", "ts", r"direct 10\.99\.2\.2");
    wait!(
        60,
        a.ping(&ip_b) && direct(),
        "no direct path from ermine to tailscaled"
    );
    Ok(Pair {
        hs,
        a,
        b,
        ermine,
        ip_a,
        ip_b,
    })
}

/// Random data over HTTP from FROM at ADDR to TO.
fn transfer(lab: &Lab, from: Ns, to: Ns, addr: &str, mib: u8) -> Result {
    let (file, got) = (lab.path("blob"), lab.path("got"));
    from.sh(&format!("head -c {mib}M /dev/urandom > {file}"))?;
    let server = lab.serve(from, &["file", addr, &file])?;
    let host = if addr.contains(':') {
        format!("[{addr}]")
    } else {
        addr.to_owned()
    };
    let fetch =
        format!("curl -sS --retry 10 --retry-connrefused -m 120 -o {got} http://{host}:8081/");
    to.sh(&fetch)?;
    ensure!(
        fs::read(&file)? == fs::read(&got)?,
        "data from {addr} corrupted in transit"
    );
    server.stop();
    Ok(())
}

/// Every kind of ping, `MagicDNS`, whois, IPv6, the inner MTU and bulk integrity.
pub(super) fn features(lab: &mut Lab) -> Result {
    let Pair {
        hs,
        a,
        b,
        ip_a,
        ip_b,
        ..
    } = pair(lab)?;
    let (ip6_a, ip6_b) = (hs.ip6("er")?, hs.ip6("ts")?);
    let ts = lab.tailscale("ts");
    for kind in ["", "--size=1200", "--tsmp", "--icmp"] {
        let ping = format!("{ts} ping --c 3 --timeout 3s --until-direct=false {kind} {ip_a}");
        ensure!(b.ok(&ping), "tailscale ping {kind} to ermine");
    }
    ensure!(
        b.ping(&ip_a) && a.ping(&ip6_b) && b.ping(&ip6_a),
        "ping between the two"
    );
    let dig = |ns: Ns, name: &str| {
        ns.get(&format!(
            "dig +short +time=2 +tries=2 @100.100.100.100 {name}.example.test A"
        ))
    };
    ensure!(
        dig(a, "ts") == ip_b,
        "ermine's MagicDNS cannot resolve tailscaled"
    );
    ensure!(
        dig(b, "er") == ip_a,
        "tailscaled's MagicDNS cannot resolve ermine"
    );
    ensure!(
        b.sh(&format!("{ts} whois {ip_a}"))?
            .contains("er.example.test"),
        "whois does not know ermine"
    );
    // 1252 bytes of ICMP payload fit the inner MTU of 1280.
    for (from, to) in [(a, &ip_b), (b, &ip_a)] {
        let ping = |size: u16| from.pings(to, &format!("-c 1 -W 2 -M do -s {size}"));
        for size in [0, 1, 100, 556, 1000, 1200, 1252] {
            ensure!(ping(size), "DF ping of {size} bytes to {to}");
        }
        ensure!(!ping(1253), "DF ping over the inner MTU passed to {to}");
    }
    for (from, to) in [(a, &ip_b), (b, &ip_a), (a, &ip6_b), (b, &ip6_a)] {
        ensure!(
            from.pings(to, "-c 2 -W 3 -s 4000"),
            "fragmented ping to {to}"
        );
    }
    transfer(lab, b, a, &ip_b, 32)?;
    transfer(lab, a, b, &ip_a, 32)?;
    transfer(lab, a, b, &ip6_a, 4)
}

/// Unix time of PEER's last handshake in NAME's status, or a value before 1.
fn handshake(lab: &Lab, ns: Ns, name: &str, peer: &str) -> i64 {
    let peer = lab.peer(ns, name, peer);
    let time = peer["LastHandshake"].as_str().unwrap_or_default();
    let seconds = cmd!("date", "-d", time, "+%s").text().unwrap_or_default();
    seconds.trim().parse().unwrap_or(0)
}

/// Hybrid handshakes with ermine and with tailscaled, also over a small path, and classical ones
/// with a tailscaled before 1.105 (`TAILSCALE_OLD_DIR`).
pub(super) fn pqc(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let (a, b, c) = (
        internet_host(lab, 1)?,
        internet_host(lab, 2)?,
        internet_host(lab, 3)?,
    );
    lab.ermine(a, "pq-a", &["--endpoint", "10.99.1.2:41641"])?;
    lab.ermine(
        b,
        "pq-b",
        &["--endpoint", "10.99.2.2:41641", "--pqc-require"],
    )?;
    let (ip_a, ip_b) = (hs.ip("pq-a")?, hs.ip("pq-b")?);
    let keyed = |ns: Ns, name: &str, peer: &str| {
        let state = lab.peer(ns, name, peer)["PostQuantum"].clone();
        state.as_str().unwrap_or_default().to_owned()
    };
    let both = || keyed(a, "pq-a", "pq-b") == "hybrid" && keyed(b, "pq-b", "pq-a") == "hybrid";
    wait!(60, a.ping(&ip_b) && both(), "no hybrid session");
    let direct = || {
        lab.path_is(a, "pq-a", "pq-b", r"direct 10\.99\.2\.2")
            && lab.path_is(b, "pq-b", "pq-a", r"direct 10\.99\.1\.2")
    };
    wait!(60, direct(), "no direct path");

    // tailscaled starts the first session; ermine starts the next after its restart.
    let stock = lab.tailscaled(c, "pq-ts", "ts0", TS)?;
    let ip_ts = hs.ip("pq-ts")?;
    let done = |role: &str| -> i64 {
        let metrics = c.get(&format!("{} debug metrics", lab.tailscale("pq-ts")));
        let count = find(
            &format!(r"(?m)^wireguard_handshake_{role}_completed (\d+)"),
            &metrics,
        );
        count.and_then(|c| c.parse().ok()).unwrap_or(0)
    };
    let classical = || done("initiator") + done("responder");
    let hybrid = || done("hybrid_initiator") + done("hybrid_responder");
    wait!(60, c.ping(&ip_a), "tailscaled cannot reach ermine");
    ensure!(
        done("hybrid_initiator") > 0,
        "tailscaled completed no hybrid handshake as initiator"
    );
    wait!(
        10,
        keyed(a, "pq-a", "pq-ts") == "hybrid",
        "the session with tailscaled is not hybrid"
    );
    stock.stop();
    lab.tailscaled_daemon(c, "pq-ts", "ts0", &var("TAILSCALE_DIR"))?;
    wait!(
        60,
        a.ping(&ip_ts) && done("hybrid_responder") > 0,
        "no hybrid handshake as responder"
    );
    ensure!(classical() == 0, "a classical handshake with tailscaled");

    // The direct path now drops fragments, before conntrack reassembles them, and an initiation
    // (1348 bytes) does not fit in one datagram.
    a.sh("ip route add 10.99.2.2 via 10.99.1.1 mtu 1300")?;
    b.sh("ip route add 10.99.1.2 via 10.99.2.1 mtu 1300")?;
    lab.host.sh("nft -f - <<'E'
table ip pq {
    set hosts { type ipv4_addr; elements = { 10.99.1.2, 10.99.2.2 } }
    counter fragments { }
    counter whole { }
    chain pre {
        type filter hook prerouting priority -450;
        ip saddr @hosts ip daddr @hosts ip frag-off & 0x3fff != 0 counter name fragments drop
        ip saddr @hosts ip daddr @hosts udp length 1356 counter name whole
    }
}
E")?;
    let count = |name: &str| -> i64 {
        let counter = lab.host.get(&format!("nft list counter ip pq {name}"));
        find(r"packets (\d+)", &counter)
            .and_then(|c| c.parse().ok())
            .unwrap_or(-1)
    };
    let last = || {
        [
            handshake(lab, a, "pq-a", "pq-b"),
            handshake(lab, b, "pq-b", "pq-a"),
            handshake(lab, a, "pq-a", "pq-ts"),
        ]
    };
    wait!(
        30,
        last().iter().all(|t| *t > 0),
        "status shows no handshake time"
    );
    let (before, hybrid_before) = (last(), hybrid());
    let now: i64 = cmd!("date", "+%s").text()?.trim().parse()?;
    // A rekey comes 120 s after the last one, and an old session ends after 180 s.
    let (lost, stayed) = thread::scope(|s| {
        let pings = [(&ip_b, before[0]), (&ip_ts, before[2])];
        let pings =
            pings.map(|(ip, last)| s.spawn(move || loss(a, ip, (last + 160 - now).max(10))));
        let mut stayed = true;
        while pings.iter().any(|p| !p.is_finished()) {
            stayed &= direct();
            pause(2.0);
        }
        (pings.map(|p| p.join().unwrap_or(100.0)), stayed)
    });
    ensure!(
        lost.iter().all(|l| *l <= 1.0),
        "{lost:?}% lost across the rekey"
    );
    ensure!(both(), "not hybrid after the rekey");
    ensure!(
        count("fragments") > 0 && count("whole") == 0,
        "the direct path did not drop the initiations"
    );
    ensure!(stayed, "the path did not stay direct");
    let after = last();
    ensure!(
        after
            .iter()
            .zip(before)
            .all(|(after, before)| *after > before),
        "no rekey: {before:?} {after:?}"
    );
    ensure!(
        hybrid() > hybrid_before && classical() == 0,
        "no hybrid rekey with tailscaled"
    );

    let old = var("TAILSCALE_OLD_DIR");
    if old.is_empty() {
        println!("no TAILSCALE_OLD_DIR: the old tailscaled is skipped");
        return Ok(());
    }
    let d = internet_host(lab, 4)?;
    lab.tailscaled_from(d, "pq-old", "ts0", TS, &old)?;
    let ip_old = hs.ip("pq-old")?;
    wait!(
        60,
        a.ping(&ip_old) && d.ping(&ip_a),
        "no session with an old tailscaled"
    );
    let shown = |ns, name, state| keyed(ns, name, "pq-old").starts_with(state);
    wait!(
        10,
        shown(a, "pq-a", "classical ("),
        "an old tailscaled is not shown as classical"
    );
    ensure!(
        !d.ping(&ip_b) && !b.ping(&ip_old),
        "--pqc-require let an old tailscaled in"
    );
    wait!(
        10,
        shown(b, "pq-b", "blocked: "),
        "a blocked peer is not shown"
    );
    #[rustfmt::skip]
    lab.ermine(lab.host, "pq-r", &[
        "--interface", "pqr0", "--pqc-require=pq-old", "--endpoint", "10.99.0.1:41642",
    ])?;
    hs.ip("pq-r")?;
    ensure!(
        !eventually(20, || lab.host.ping(&ip_old)),
        "--pqc-require=pq-old let it in"
    );
    wait!(60, lab.host.ping(&ip_a), "pq-r and pq-a have no session");
    Ok(())
}

/// Rekeys, restarts on both sides, a connection burst and roaming.
pub(super) fn churn(lab: &mut Lab) -> Result {
    let Pair {
        a,
        b,
        ermine,
        ip_a,
        ip_b,
        ..
    } = pair(lab)?;
    // Past the rekey after 120 s.
    let lost = thread::scope(|s| {
        let pings = [(a, &ip_b), (b, &ip_a)];
        let pings = pings.map(|(ns, ip)| s.spawn(move || loss(ns, ip, 200)));
        pings.map(|p| p.join().unwrap_or(100.0))
    });
    ensure!(
        lost.iter().all(|l| *l <= 1.0),
        "{lost:?}% lost across the rekey"
    );
    let ts = lab.tailscale("ts");
    b.sh(&format!("{ts} down"))?;
    wait!(15, !a.ping(&ip_b), "tailscaled down still answers");
    b.sh(&format!(
        "{ts} up --login-server=https://10.99.0.1 --hostname=ts {TS}"
    ))?;
    wait!(30, a.ping(&ip_b), "no path after tailscaled came back");
    ermine.stop();
    lab.ermine(a, "er", &["--endpoint", "10.99.1.2:41641"])?;
    wait!(30, b.ping(&ip_a), "no path after ermine restarted");
    lab.web(a, &ip_a)?;
    burst(b, &ip_a, 100, 100, 100)?;
    b.sh(
        "ip addr add 10.99.2.3/24 dev wan2; ip addr del 10.99.2.2/24 dev wan2
          ip route replace default via 10.99.2.1",
    )?;
    let moved = || lab.path_is(a, "er", "ts", r"direct 10\.99\.2\.3");
    wait!(
        60,
        a.ping(&ip_b) && moved(),
        "ermine did not follow tailscaled's new address"
    );
    Ok(())
}

/// COUNT short connections to the web server at IP, of which WANT succeed.
fn burst(from: Ns, ip: &str, count: u16, parallel: u16, want: u16) -> Result {
    let url = format!("http://{ip}:8080/");
    wait!(10, from.web(&url), "server at {ip} unreachable");
    let curl = format!(r"curl -s -m 15 -o /dev/null -w '%{{http_code}}\n' {url}");
    let ok = from.get(&format!(
        "seq {count} | xargs -P {parallel} -I@ {curl} | grep -c 200"
    ));
    ensure!(
        ok.parse::<u16>().is_ok_and(|ok| ok >= want),
        "{ok} of {count} connections succeeded"
    );
    Ok(())
}

/// Hole punching between two NATs, then a NAT with random ports.
pub(super) fn nat(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let (a, nat) = behind_nat(lab, 1, "")?;
    let (b, _) = behind_nat(lab, 2, "")?;
    lab.ermine(a, "er", &[])?;
    lab.tailscaled(b, "ts", "ts0", TS)?;
    let (ip_a, ip_b) = (hs.ip("er")?, hs.ip("ts")?);
    let direct = || lab.path_is(a, "er", "ts", r"direct 10\.99\.2\.2:");
    wait!(
        60,
        a.ping(&ip_b) && direct(),
        "no direct path through two easy NATs"
    );
    ensure!(b.ping(&ip_a), "tailscaled cannot reach ermine through NAT");
    let ping = format!("{} ping --c 5 --timeout 3s {ip_a}", lab.tailscale("ts"));
    ensure!(
        b.ok(&format!("{ping} | grep -q 'via 10.99.1.2:'")),
        "tailscale ping is not direct"
    );
    nat.sh("nft flush chain ip nat post
            nft add rule ip nat post oifname wan1 masquerade random,fully-random")?;
    nat.ok("conntrack -F");
    wait!(
        60,
        a.ping(&ip_b),
        "ermine lost tailscaled behind a hard NAT"
    );
    wait!(
        30,
        b.ping(&ip_a),
        "tailscaled lost ermine behind a hard NAT"
    );
    Ok(())
}

/// ermine among six tailscaled; some leave and one joins.
pub(super) fn mesh(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let a = internet_host(lab, 1)?;
    lab.ermine(a, "er", &["--endpoint", "10.99.1.2:41641", "--accept-dns"])?;
    let ip_a = hs.ip("er")?;
    let join = |n: u8| -> Result<(Ns, String, String)> {
        let (ns, name) = (internet_host(lab, n)?, format!("ts{n}"));
        lab.tailscaled(ns, &name, "ts0", TS)?;
        let ip = hs.ip(&name)?;
        Ok((ns, name, ip))
    };
    let nodes = (2..=7).map(join).collect::<Result<Vec<_>>>()?;
    for (ns, name, ip) in &nodes {
        wait!(60, a.ping(ip), "ermine cannot reach {name}");
        wait!(30, ns.ping(&ip_a), "{name} cannot reach ermine");
        let dig = "dig +short +time=2 +tries=2 @100.100.100.100";
        ensure!(
            a.get(&format!("{dig} {name}.example.test A")) == *ip,
            "MagicDNS for {name}"
        );
    }
    let (leave, stay) = nodes.split_at(3);
    for (_, name, _) in leave {
        hs.cli(&["nodes", "delete", "--identifier", &hs.id(name)?, "--force"])?;
    }
    for (_, name, ip) in leave {
        wait!(30, !a.ping(ip), "{name} still reachable after leaving");
    }
    for (_, name, ip) in stay {
        ensure!(a.ping(ip), "{name} lost while others left");
    }
    let (ns, _, ip) = join(8)?;
    wait!(
        60,
        a.ping(&ip),
        "ermine cannot reach a node that joined later"
    );
    wait!(
        30,
        ns.ping(&ip_a),
        "a node that joined later cannot reach ermine"
    );
    Ok(())
}

/// ermine through a tailscaled exit node, then tailscaled through an ermine one, which also
/// answers its DNS queries.
pub(super) fn exit(lab: &mut Lab) -> Result {
    // The tailnet's resolver, and another one for a split DNS domain.
    const SPLIT: &str = "203.0.113.53";
    let hs = routing_lab_with(
        lab,
        &Options {
            policy: Some(policy(&["*"], &["*:*", "autogroup:internet:*"])),
            nameservers: &["203.0.113.1"],
            split: &format!("corp.test: [{SPLIT}]"),
            ..Options::default()
        },
    )?;
    // The internet hosts answer only the exits' addresses.
    lab.host.sh(&format!(
        "ip addr add {SPLIT}/32 dev lo
         nft add table ip lab; nft 'add chain ip lab input {{ type filter hook input priority 0; }}'
         nft add rule ip lab input ip daddr '{{ 203.0.113.1, {SPLIT} }}' \
            ip saddr != '{{ 10.99.1.2, 10.99.2.2 }}' drop"
    ))?;
    lab.web(lab.host, "203.0.113.1")?;
    let servers = [
        ("203.0.113.1", "web.test=203.0.113.1"),
        (SPLIT, "app.corp.test=192.0.2.7"),
    ];
    for (addr, record) in servers {
        let ready = lab.path(&format!("dns-{addr}"));
        lab.serve(lab.host, &["dns", addr, &ready, record])?;
        wait!(
            5,
            Path::new(&ready).exists(),
            "no test DNS server at {addr}"
        );
    }
    let (er, ts, client) = (
        internet_host(lab, 1)?,
        internet_host(lab, 2)?,
        internet_host(lab, 3)?,
    );
    ts.sh("sysctl -qw net.ipv4.ip_forward=1; nft add table ip nat
           nft 'add chain ip nat post { type nat hook postrouting priority 100; }'
           nft add rule ip nat post oifname wan2 masquerade")?;
    let args = [
        "--endpoint",
        "10.99.1.2:41641",
        "--advertise-exit-node",
        "--accept-dns",
    ];
    lab.ermine(er, "er", &args)?;
    lab.tailscaled(ts, "ts", "ts0", &format!("{TS} --advertise-exit-node"))?;
    let (ip_er, ip_ts) = (hs.ip("er")?, hs.ip("ts")?);
    for name in ["er", "ts"] {
        hs.approve(name, "0.0.0.0/0,::/0")?;
    }
    let web = |ns: Ns| ns.web("http://203.0.113.1:8080/");
    ensure!(
        !web(client),
        "the client reaches the internet host without an exit node"
    );
    lab.ermine(
        client,
        "client",
        &["--endpoint", "10.99.3.2:41641", "--exit-node", &ip_ts],
    )?;
    wait!(60, web(client), "ermine cannot use tailscaled as exit node");
    ensure!(
        client.ping(&ip_er),
        "tailnet lost while using tailscaled as exit node"
    );
    let switch = format!("set --advertise-exit-node=false --exit-node={ip_er} --accept-dns");
    let tailscale = lab.tailscale("ts");
    ts.sh(&format!("{tailscale} {switch}"))?;
    wait!(60, web(ts), "tailscaled cannot use ermine as exit node");
    ensure!(
        ts.ping(&ip_er),
        "tailnet lost while using ermine as exit node"
    );
    exit_dns(lab, er, ts, &ip_er)
}

/// The exit node `er` answers the DNS queries of tailscaled in TS with its own resolvers.
fn exit_dns(lab: &Lab, er: Ns, ts: Ns, ip_er: &str) -> Result {
    let tailscale = lab.tailscale("ts");
    let taken = || {
        let count = r#"ermine_dns_exit_client_queries_total\{result="taken"\} (\d+)"#;
        let found = find(count, &lab.ask(er, "er", "metrics"));
        found.and_then(|n| n.parse::<u64>().ok()).unwrap_or(0)
    };
    ensure!(taken() == 0, "exit node DNS was used before any query");
    let dig = |name: &str| {
        ts.get(&format!(
            "dig +short +tries=1 +time=2 @100.100.100.100 {name} A"
        ))
    };
    wait!(
        30,
        dig("web.test") == "203.0.113.1",
        "tailscaled resolves nothing through ermine as exit node"
    );
    ensure!(taken() > 0, "tailscaled did not ask the exit node");
    ensure!(
        ts.ok(&format!(
            "{tailscale} ping --peerapi --c 1 --timeout 5s {ip_er}"
        )),
        "no answer to tailscale ping --peerapi"
    );
    // With an exit node tailscaled keeps no split DNS route: the exit node has it.
    ensure!(
        dig("app.corp.test") == "192.0.2.7",
        "no split DNS answer through ermine as exit node"
    );
    Ok(())
}

/// Bulk TCP, a small-packet UDP flood and a connection storm.
pub(super) fn stress(lab: &mut Lab) -> Result {
    let Pair {
        a,
        b,
        ermine,
        ip_a,
        ip_b,
        ..
    } = pair(lab)?;
    let rss = || -> i64 {
        let status = read(format!("/proc/{}/status", ermine.pid));
        find(r"VmRSS:\s+(\d+)", &status)
            .and_then(|k| k.parse().ok())
            .unwrap_or(0)
    };
    let before = rss();
    let iperf = |server: Ns, addr: &str, client: Ns, args: &str| -> Result<f64> {
        lab.spawn(server, &["iperf3", "-s", "-1", "-B", addr], "iperf", &[])?;
        pause(1.0);
        let out: Value = serde_json::from_str(&client.sh(&format!("iperf3 -c {addr} -J {args}"))?)?;
        let end = &out["end"];
        let sum = end.get("sum_received").unwrap_or(&end["sum"]);
        Ok(sum["bits_per_second"].as_f64().unwrap_or(0.0) / 1e6)
    };
    for args in ["-t 15 -P 4", "-u -b 0 -l 64 -t 10"] {
        let (up, down) = (iperf(b, &ip_b, a, args)?, iperf(a, &ip_a, b, args)?);
        println!("iperf3 {args}: {up:.0} Mbit/s to tailscaled, {down:.0} from it");
        ensure!(
            args.contains("-u") || (up > 0.0 && down > 0.0),
            "bulk TCP failed"
        );
    }
    ensure!(ermine.running(), "ermine exited under a small-packet flood");
    wait!(
        10,
        a.ping(&ip_b) && b.ping(&ip_a),
        "tunnel lost after the flood"
    );
    lab.web(a, &ip_a)?;
    burst(b, &ip_a, 2000, 200, 1990)?;
    let grown = rss() - before;
    ensure!(grown < 24 * 1024, "ermine grew by {grown} KiB under load");
    ensure!(
        !matches("(?i)panic|fatal", &lab.log("er")),
        "ermine logged a panic"
    );
    Ok(())
}

/// DERP only, then the upgrade once UDP between the two opens.
pub(super) fn derp(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    lab.host.sh(
        "nft add table ip lab
         nft add chain ip lab between '{ type filter hook forward priority 0; }'
         nft add rule ip lab between ip saddr 10.99.1.0/24 ip daddr 10.99.2.0/24 meta l4proto udp drop
         nft add rule ip lab between ip saddr 10.99.2.0/24 ip daddr 10.99.1.0/24 meta l4proto udp drop",
    )?;
    let (a, b) = (internet_host(lab, 1)?, internet_host(lab, 2)?);
    let stats = lab.path("stats.json");
    lab.ermine(
        a,
        "er",
        &["--endpoint", "10.99.1.2:41641", "--stats-file", &stats],
    )?;
    lab.tailscaled(b, "ts", "ts0", TS)?;
    let (ip_a, ip_b) = (hs.ip("er")?, hs.ip("ts")?);
    wait!(
        60,
        a.ping(&ip_b) && b.ping(&ip_a),
        "no DERP path between ermine and tailscaled"
    );
    wait!(
        5,
        lab.path_is(a, "er", "ts", "relay lab"),
        "ermine is not on DERP"
    );
    let ping = "ping --c 2 --timeout 3s --until-direct=false";
    ensure!(
        b.ok(&format!(
            "{} {ping} {ip_a} | grep -q 'via DERP'",
            lab.tailscale("ts")
        )),
        "tailscale ping does not go via DERP"
    );
    transfer(lab, a, b, &ip_a, 8)?;
    transfer(lab, b, a, &ip_b, 8)?;
    // Full queues pause DERP reads instead of dropping.
    pause(2.0);
    ensure!(
        read(&stats).contains("derp_rx_drop"),
        "no derp_rx_drop in the stats file"
    );
    let drops = stat(&stats, "derp_rx_drop");
    ensure!(
        drops == 0,
        "ermine dropped {drops} received DERP packets during the transfers"
    );
    lab.host.sh("nft flush chain ip lab between")?;
    let direct = || lab.path_is(a, "er", "ts", r"direct 10\.99\.2\.2");
    wait!(
        60,
        a.ping(&ip_b) && direct(),
        "no upgrade to direct once UDP opened"
    );
    Ok(())
}
