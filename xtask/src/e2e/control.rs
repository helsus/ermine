//! Control, DERP, name lookups and policy.
use std::fs::{self, File};
use std::path::Path;

use serde_json::{Value, json};

use super::{loss, policy, stat};
use crate::headscale::{Headscale, Options};
use crate::lab::{Lab, Ns};
use crate::util::{
    Result, Run as _, TempDir, cache_dir, cmd, ensure, eventually, find, matches, pause, read,
    var_or, wait, write_private,
};

/// Drops direct UDP ahead of ermine's own input rules.
pub(super) const BLOCK: &str = "nft add table inet derptest
    nft add chain inet derptest prerouting '{ type filter hook prerouting priority -300; }'
    nft add rule inet derptest prerouting udp dport 41641-41642 drop";

/// Registration, identity reuse and interactive login; needs no namespace.
pub(super) fn headscale(ermine: &Path) -> Result {
    let work = TempDir::new("headscale")?;
    let port = 20000 + u16::try_from(std::process::id() % 20000)?;
    let hs = Headscale::prepare(work.path(), "127.0.0.1", port, &Options::default())?;
    let result = hs.start().and_then(|()| logins(ermine, &hs, &work));
    hs.stop();
    result
}

fn logins(ermine: &Path, hs: &Headscale, work: &TempDir) -> Result {
    let login = |node: &str, port: u16| {
        let mut command = cmd!("timeout", "60s", ermine, "login", "--server", &hs.url);
        command
            .args([
                "--ca-file",
                &hs.ca(),
                "--hostname",
                &format!("ermine-{node}"),
            ])
            .args(["--endpoint", &format!("127.0.0.1:{port}"), "--state"])
            .arg(work.join(&format!("{node}.json")));
        command
    };
    for (node, port) in [("one", 41641), ("two", 41642)] {
        let key = work.join(&format!("key-{node}"));
        hs.key_file(&key)?;
        login(node, port).arg("--auth-key-file").arg(key).text()?;
    }
    login("one", 41641).text()?;
    ensure!(hs.nodes()?.len() == 2, "expected 2 registered nodes");

    let (out, err) = (work.join("three.log"), work.join("three.err"));
    let mut three = login("three", 41643)
        .stdout(File::create(&out)?)
        .stderr(File::create(&err)?)
        .spawn()?;
    let url = || find(r"/register/(\S+)", &read(&err)).unwrap_or_default();
    wait!(15, !url().is_empty(), "login printed no auth URL");
    pause(3.0);
    ensure!(
        three.try_wait()?.is_none(),
        "login did not wait for approval: {}",
        read(&err)
    );
    hs.cli(&["auth", "register", "--user", "test", "--auth-id", &url()])?;
    ensure!(
        three.wait()?.success() && read(&out).contains("Registered"),
        "login did not finish after approval: {}",
        read(&err)
    );
    ensure!(
        read(&err).matches("To authenticate").count() == 1,
        "auth URL not printed once: {}",
        read(&err)
    );
    Ok(())
}

/// A tightened policy refuses new flows; as with tailscaled, established ones go on.
pub(super) fn policy_revoke(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let mut allow = policy(&["*"], &["*:*"]);
    allow["grants"] = json!([{ "src": ["*"], "dst": ["*"],
        "app": { "example.com/cap/lab": [{ "role": "admin" }] } }]);
    let hs = lab.headscale(Some(allow.clone()))?;
    lab.ermine(lab.host, "policy-a", &["--endpoint", "10.99.0.1:41641"])?;
    lab.ermine(b, "policy-b", &["--endpoint", "10.99.0.2:41641"])?;
    let (ip_a, ip_b) = (hs.ip("policy-a")?, hs.ip("policy-b")?);
    wait!(45, b.ping(&ip_a), "policy peers cannot communicate");
    let whois = lab.host.sh(&format!(
        "curl -s --unix-socket {} 'http://local-tailscaled.sock/localapi/v0/whois?addr={ip_b}:1'",
        lab.socket("policy-a")
    ))?;
    let whois: Value = serde_json::from_str(&whois)?;
    ensure!(
        whois["CapMap"] == json!({ "example.com/cap/lab": [{ "role": "admin" }] }),
        "whois lacks the granted capability: {whois}"
    );
    let [received, replies, command] = ["received", "replies", "command"].map(|f| lab.path(f));
    fs::write(&command, "before")?;
    let server = lab.serve(lab.host, &["policy-server", &ip_a, &received])?;
    wait!(
        5,
        Path::new(&received).exists(),
        "policy server did not start"
    );
    let client = lab.serve(b, &["policy-client", &ip_a, &replies, &command])?;
    let both = |word: &str| {
        let text = read(&replies);
        ["tcp", "udp"]
            .iter()
            .all(|p| matches(&format!("{p}:.*{word}"), &text))
    };
    wait!(15, both("before"), "TCP/UDP flows were not established");
    let connects = || {
        b.ok(&format!(
            "socat -T1 - TCP:{ip_a}:38494,connect-timeout=2 </dev/null"
        ))
    };
    ensure!(connects(), "no new TCP connection under the first policy");
    hs.set_policy(&policy(&[&ip_a], &[&format!("{ip_b}:*")]))?;
    hs.reload()?;
    wait!(20, !b.ping(&ip_a), "policy was not tightened");
    ensure!(
        !connects(),
        "a new TCP connection passed the tightened policy"
    );
    fs::write(&command, "kept")?;
    wait!(
        10,
        both("kept"),
        "established flows did not survive the policy change"
    );
    ensure!(
        client.running() && server.running(),
        "the flow test stopped"
    );
    ensure!(
        lab.host.ping(&ip_b),
        "permitted direction stopped after tightening"
    );
    hs.set_policy(&allow)?;
    hs.reload()?;
    wait!(
        20,
        b.ping(&ip_a) && connects(),
        "the restored policy does not apply"
    );
    Ok(())
}

/// The receiver enforces the policy: by source, protocol and port, also for a network behind it.
pub(super) fn policy_ports(lab: &mut Lab) -> Result {
    const LAN: &str = "192.168.77.2";
    let (b, c, lan) = (lab.pair()?, lab.netns()?, lab.netns()?);
    lab.link("veth-c", "10.99.1.1", c, "veth-c-p", "10.99.1.2")?;
    c.sh("ip route add 10.99.0.1 via 10.99.1.1")?;
    lab.link("veth-lan", "192.168.77.1", lan, "veth-lan-p", LAN)?;
    let hs = lab.headscale(Some(policy(&["*"], &["*:*"])))?;
    #[rustfmt::skip]
    lab.ermine(lab.host, "ports-a", &[
        "--endpoint", "10.99.0.1:41641", "--advertise-routes", "192.168.77.0/24",
    ])?;
    lab.ermine(b, "ports-b", &["--endpoint", "10.99.0.2:41641"])?;
    lab.ermine(c, "ports-c", &["--endpoint", "10.99.1.2:41641"])?;
    let (a4, a6) = (hs.ip("ports-a")?, format!("[{}]", hs.ip6("ports-a")?));
    let (ip_b, ip_c) = (hs.ip("ports-b")?, hs.ip("ports-c")?);
    hs.approve("ports-a", "192.168.77.0/24")?;
    for ns in [lab.host, b, lan] {
        for proto in ["TCP", "UDP"] {
            for port in [8080, 9090] {
                let listen = format!("{proto}6-LISTEN:{port},fork,reuseaddr,ipv6only=0");
                lab.spawn(ns, &["socat", &listen, "SYSTEM:echo ok"], "socat", &[])?;
            }
        }
    }
    let answers = |from: Ns, to: &str, proto: &str, port: u16| {
        let to = format!("{proto}:{to}:{port},connect-timeout=2");
        from.ok(&format!("echo | socat -T2 - {to} | grep -q ok"))
    };
    // Whether exactly the ALLOWED ports of TO answer FROM.
    let only = |from: Ns, to: &str, allowed: &[(&str, u16)]| {
        ["TCP", "UDP"].iter().all(|proto| {
            [8080, 9090]
                .iter()
                .all(|&port| answers(from, to, proto, port) == allowed.contains(&(*proto, port)))
        })
    };
    let all = [("TCP", 8080), ("TCP", 9090), ("UDP", 8080), ("UDP", 9090)];
    for (from, to) in [
        (b, &*a4),
        (b, &a6),
        (b, LAN),
        (c, &a4),
        (c, LAN),
        (lab.host, &ip_b),
    ] {
        wait!(
            45,
            only(from, to, &all),
            "{to} does not answer without limits"
        );
    }
    let dropped = || {
        let metrics = lab.ask(lab.host, "ports-a", "metrics");
        let count = r#"tailscaled_inbound_dropped_packets_total\{reason="acl"\} (\d+)"#;
        find(count, &metrics).and_then(|n| n.parse::<u64>().ok())
    };
    let before = dropped().ok_or("no count of ACL drops")?;
    let a = [&*a4, a6.trim_matches(['[', ']'])];
    hs.set_policy(&json!({ "grants": [
        { "src": [ip_b], "dst": a, "ip": ["tcp:8080"] },
        { "src": [ip_b], "dst": [LAN], "ip": ["udp:9090"] },
        { "src": [ip_c], "dst": a, "ip": ["tcp:9090", "udp:8080"] },
    ] }))?;
    hs.reload()?;
    let limited = [
        ("B to A", b, &*a4, &[("TCP", 8080)][..]),
        ("B to A's network", b, LAN, &[("UDP", 9090)]),
        ("C to A", c, &a4, &[("TCP", 9090), ("UDP", 8080)]),
        ("C to A's network", c, LAN, &[]),
        ("A to B", lab.host, &ip_b, &[]),
    ];
    for (name, from, to, allowed) in limited {
        wait!(
            30,
            only(from, to, allowed),
            "{name}: not the policy's ports"
        );
    }
    ensure!(b.ping(&a4), "an open port does not allow a ping");
    ensure!(
        dropped().is_some_and(|after| after > before),
        "A counted no ACL drops"
    );
    Ok(())
}

pub(super) fn localapi_unavailable(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    let socket = "/proc/ermine-unusable/socket";
    let args = ["--socket", socket, "--endpoint", "10.99.0.1:41641"];
    let a = lab.ermine(lab.host, "localapi-a", &args)?;
    lab.ermine(b, "localapi-b", &["--endpoint", "10.99.0.2:41641"])?;
    let (ip_a, ip_b) = (hs.ip("localapi-a")?, hs.ip("localapi-b")?);
    wait!(
        30,
        lab.host.ping(&ip_b),
        "unavailable LocalAPI stopped the tunnel"
    );
    ensure!(b.ping(&ip_a), "receive failed without LocalAPI");
    ensure!(
        lab.log("localapi-a")
            .contains(&format!("localapi {socket}:")),
        "LocalAPI error did not identify its path"
    );
    a.stop();
    wait!(
        10,
        !lab.host.ok("ip link show ermine0"),
        "cleanup required LocalAPI"
    );
    Ok(())
}

/// Tunnels survive a Headscale outage, nodes reconnect, and an expired key ends a node until its
/// next start.
pub(super) fn control_loss(lab: &mut Lab) -> Result {
    let (b, c) = (lab.pair()?, lab.netns()?);
    lab.link("veth-c", "10.99.1.1", c, "veth-c-p", "10.99.1.2")?;
    c.sh("ip route add 10.99.0.1/32 via 10.99.1.1")?;
    let hs = lab.headscale(None)?;
    let start = |ns, name: &str, ip: &str| {
        let endpoint = format!("{ip}:41641");
        lab.ermine(ns, name, &["--no-firewall", "--endpoint", &endpoint])
    };
    let node_a = start(lab.host, "loss-a", "10.99.0.1")?;
    let node_b = start(b, "loss-b", "10.99.0.2")?;
    let node_c = start(c, "loss-c", "10.99.1.2")?;
    let (peer, healthy) = (hs.ip("loss-b")?, hs.ip("loss-c")?);
    wait!(
        90,
        lab.host.ping(&healthy),
        "no traffic to the healthy peer before the outage"
    );
    wait!(90, lab.host.ping(&peer), "no traffic before the outage");

    hs.stop();
    ensure!(
        lab.host.pings(&peer, "-c 150 -i 0.1 -W 1"),
        "no packet through the tunnel without control"
    );
    for name in ["loss-a", "loss-b"] {
        ensure!(
            lab.log(name).contains("reconnecting"),
            "{name} did not notice the outage"
        );
    }
    ensure!(
        node_a.running() && node_b.running(),
        "a node exited when control went away"
    );

    hs.start()?;
    // New names must cross both live map streams after the restart.
    for name in ["loss-a", "loss-b"] {
        hs.cli(&[
            "nodes",
            "rename",
            &format!("{name}-again"),
            "-i",
            &hs.id(name)?,
        ])?;
    }
    for (ns, local, remote) in [(lab.host, "loss-a", "loss-b"), (b, "loss-b", "loss-a")] {
        let name = format!("{remote}-again.example.test.");
        wait!(
            30,
            lab.peer(ns, local, &format!("{remote}-again"))["DNSName"] == name,
            "{local} got no new map after reconnecting"
        );
    }
    ensure!(
        lab.host.pings(&peer, "-c 5 -i 0.2 -W 1"),
        "no traffic after reconnecting"
    );

    // Headscale's stable ID is the node ID in decimal.
    let id = lab.json(lab.host, "loss-a")["Self"]["ID"].clone();
    ensure!(
        id == hs.id("loss-a-again")?,
        "Self.ID is {id}, not the stable ID"
    );
    hs.cli(&["nodes", "expire", "-i", &hs.id("loss-b-again")?])?;
    wait!(20, !node_b.running(), "B kept running with an expired key");
    let only_healthy = || {
        let status = lab.json(lab.host, "loss-a");
        let peers = status["Peer"].as_object();
        peers.is_some_and(|p| p.len() == 1) && status["Peer"].to_string().contains(&healthy)
    };
    wait!(10, only_healthy(), "expired B remained in A's status");
    ensure!(
        !lab.host.pings(&peer, "-c 3 -i 0.2 -W 1"),
        "expired B still reachable"
    );
    ensure!(
        lab.host.pings(&healthy, "-c 10 -i 0.2 -W 1"),
        "C unreachable after B expired"
    );
    ensure!(
        node_a.running() && node_c.running(),
        "healthy node stopped after peer expiry"
    );

    // The supervisor's restart: a new node key, with an unused auth key.
    fs::remove_file(lab.path("key-loss-b"))?;
    let node_b = start(b, "loss-b", "10.99.0.2")?;
    let again = || hs.ip("loss-b-again").is_ok_and(|ip| lab.host.ping(&ip));
    wait!(30, again(), "B did not log in again after its key expired");
    ensure!(node_b.running(), "B stopped after it logged in again");
    Ok(())
}

/// DERP with direct UDP dropped, `MagicDNS`, disco pings, then the direct path.
pub(super) fn derp(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    lab.host.sh(BLOCK)?;
    b.sh(BLOCK)?;
    let hs = lab.headscale(None)?;
    let stats = lab.path("stats-a.json");
    let args = [
        "--stats-file",
        &stats,
        "--endpoint",
        "10.99.0.1:41641",
        "--dns-listen",
        "127.0.0.1:5353",
        "--accept-dns",
    ];
    lab.ermine(lab.host, "derp-a", &args)?;
    lab.ermine(b, "derp-b", &["--endpoint", "10.99.0.2:41641"])?;
    let peer = hs.ip("derp-b")?;
    let count = |key: &str| stat(&stats, key);

    wait!(30, lab.host.ping(&peer), "no traffic over DERP");
    ensure!(loss(lab.host, &peer, 4) <= 10.0, "lossy DERP path");
    pause(1.2);
    ensure!(
        count("derp_sent") >= 20 && count("derp_received") >= 20,
        "traffic did not use DERP"
    );

    let dig = |args: &str| lab.host.get(&format!("dig +short +tries=1 {args} A"));
    let name = "derp-b.example.test";
    wait!(
        5,
        dig(&format!("+time=1 @100.100.100.100 {name}")) == peer,
        "MagicDNS"
    );
    ensure!(
        dig("+time=1 @100.100.100.100 derp-b") == peer,
        "MagicDNS: short name"
    );
    ensure!(
        dig(&format!("+time=1 @127.0.0.1 -p 5353 {name}")) == peer,
        "--dns-listen"
    );
    ensure!(
        dig(&format!("+tcp +time=2 @100.100.100.100 {name}")) == peer,
        "MagicDNS over TCP"
    );
    ensure!(
        dig(&format!("+tcp +time=2 @127.0.0.1 -p 5353 {name}")) == peer,
        "--dns-listen, TCP"
    );

    let pong = |via: &str| -> Result {
        let out = lab.ask(lab.host, "derp-a", &format!("ping -c 1 {peer}"));
        let pattern = format!(r"(?m)^pong from derp-b \({peer}\) via {via} in (.*)$");
        let rtt = find(&pattern, &out).unwrap_or_default();
        ensure!(
            !["", "0s", "0.000ms"].contains(&&*rtt),
            "ping via {via}: {out}"
        );
        Ok(())
    };
    pong(r"DERP\([^)]+\)")?;

    lab.host.sh("nft delete table inet derptest")?;
    b.sh("nft delete table inet derptest")?;
    let mut lost = false;
    let direct = eventually(90, || {
        let before = count("derp_sent");
        lost = !lab.host.pings(&peer, "-c 10 -i 0.1 -W 1");
        pause(1.2);
        lost || count("derp_sent") - before < 3
    });
    ensure!(!lost, "traffic lost during the upgrade");
    ensure!(direct, "never upgraded to a direct path");
    ensure!(loss(lab.host, &peer, 4) <= 10.0, "direct path lossy");
    pong(r"10\.99\.0\.2:41641")
}

/// Tailscale's derper with -verify-clients asks ermine's `LocalAPI` whom to admit: only peers in
/// the map. Skipped without a derper at `ERMINE_DERPER` or in the cache directory.
pub(super) fn derper_verify(lab: &mut Lab) -> Result {
    let default = cache_dir().join("derper");
    let derper = var_or("ERMINE_DERPER", &default.display().to_string());
    if !Path::new(&derper).exists() {
        println!("skipped: no {derper} (go build tailscale.com/cmd/derper, set ERMINE_DERPER)");
        return Ok(());
    }
    let b = lab.pair()?;
    lab.host.sh(BLOCK)?;
    b.sh(BLOCK)?;
    let derp_map = "regions:
  998:
    regionid: 998
    regioncode: dv
    regionname: Verifying
    nodes:
      - name: 998a
        regionid: 998
        hostname: 10.99.0.1
        ipv4: 10.99.0.1
        derpport: 8443
        stunport: -1
        insecurefortests: true
";
    // Addresses are sequential. A's policy has no C, so its map lacks it.
    let (ip_a, ip_b) = ("100.64.0.1", "100.64.0.2");
    let options = Options {
        derp_map: Some(derp_map),
        policy: Some(policy(&[ip_a, ip_b], &["100.64.0.1:*", "100.64.0.2:*"])),
        ..Options::default()
    };
    let hs = lab.headscale_at("10.99.0.1", &options)?;
    lab.ermine(lab.host, "dv-a", &["--endpoint", "10.99.0.1:41641"])?;
    ensure!(hs.ip("dv-a")? == ip_a, "dv-a did not get {ip_a}");
    let [certs, key] = ["derper-certs", "derper.key"].map(|f| lab.path(f));
    fs::create_dir(&certs)?;
    #[rustfmt::skip]
    lab.spawn(lab.host, &[
        &derper, "-c", &key, "-a", "10.99.0.1:8443", "-http-port", "-1", "-stun=false", "-certmode", "manual",
        "-certdir", &certs, "-hostname", "10.99.0.1", "-verify-clients", "-socket", &lab.socket("dv-a"),
    ], "derper", &[])?;
    lab.ermine(b, "dv-b", &["--endpoint", "10.99.0.2:41641"])?;
    ensure!(hs.ip("dv-b")? == ip_b, "dv-b did not get {ip_b}");
    wait!(
        45,
        lab.host.ping(ip_b),
        "no traffic through the verifying derper"
    );
    let path = lab.path_to(lab.host, "dv-a", "dv-b");
    ensure!(
        path == "relay dv",
        "A reaches B {path}, not over the verifying derper"
    );
    let args = ["--endpoint", "10.99.0.2:41643", "--listen", "41643"];
    lab.ermine(b, "dv-c", &args)?;
    let key = || {
        let status = lab.json(b, "dv-c");
        let key = status["Self"]["PublicKey"].as_str().unwrap_or_default();
        Some(key.to_owned()).filter(|k| matches("^nodekey:.*[1-9a-f]", k))
    };
    wait!(30, key().is_some(), "dv-c has no node key");
    let refused = format!("peer {} not authorized", key().unwrap_or_default());
    wait!(
        45,
        lab.log("derper").contains(&refused),
        "derper did not refuse dv-c"
    );
    let others = lab.log("derper").replace(&refused, "");
    ensure!(
        !others.contains("not authorized (not found"),
        "derper refused A or B"
    );
    ensure!(
        !others.contains("failed to query local tailscaled"),
        "derper could not query ermine's LocalAPI"
    );
    Ok(())
}

/// An IPv6-only underlay with one node on --listen 0; control stays on IPv4 TCP.
pub(super) fn ipv6(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let prohibit = "ip -4 rule add pref 10 to 10.99.0.0/24 ipproto udp prohibit";
    lab.host.sh(&format!(
        "ip addr add fd00:99::1/64 dev veth-a nodad; {prohibit}"
    ))?;
    b.sh(&format!(
        "ip addr add fd00:99::2/64 dev veth-b nodad; {prohibit}"
    ))?;
    let hs = lab.headscale(None)?;
    let stats = lab.path("stats-a.json");
    let args = [
        "--listen",
        "41641",
        "--endpoint",
        "[fd00:99::1]:41641",
        "--stats-file",
        &stats,
    ];
    lab.ermine(lab.host, "v6-a", &args)?;
    lab.ermine(b, "v6-b", &["--listen", "0"])?;
    let (ip_a, ip_b) = (hs.ip("v6-a")?, hs.ip("v6-b")?);
    // B has no advertised endpoint, so it dials first.
    wait!(30, b.ping(&ip_a), "B cannot reach A");
    ensure!(
        lab.host.pings(&ip_b, "-c 3 -i 0.2 -W 2"),
        "A cannot reach B"
    );
    ensure!(
        lab.log("v6-a")
            .contains("listening on UDP port 41641 (Dual)"),
        "A is not dual-stack"
    );
    let port = find(
        r"(?m)listening on UDP port (\d+) \(Dual\)$",
        &lab.log("v6-b"),
    );
    let port = port.unwrap_or_default();
    ensure!(!["", "0"].contains(&&*port), "--listen 0 port: '{port}'");
    let sockets = b.sh("ss -6 -uanp")?;
    ensure!(
        matches(&format!(r"(\[::\]|\*):{port} .*ermine"), &sockets),
        "B is not bound to [::]:{port}\n{sockets}"
    );
    wait!(
        3,
        stat(&stats, "decrypted") > 0 && stat(&stats, "encrypted") > 0,
        "no traffic counted"
    );
    Ok(())
}

/// The lookup chain: no resolver, a v4-only one on a v6-only host, the cache, /bootstrap-dns.
pub(super) fn lookups(lab: &mut Lab) -> Result {
    // C reaches the lab over IPv6 only.
    let (b, c) = (lab.pair()?, lab.netns()?);
    lab.host.sh(&format!(
        "ip link add veth-c type veth peer name veth-c-p; ip link set veth-c-p netns {}
         ip addr add fd00:98::1/64 dev veth-c nodad; ip link set veth-c up
         ip addr add 10.99.0.3/24 dev veth-a",
        c.0
    ))?;
    c.sh("ip addr add fd00:98::2/64 dev veth-c-p nodad; ip link set veth-c-p up")?;
    let options = Options {
        names: &["control.test", "derp.test"],
        listen: Some("[::]:443"),
        ..Options::default()
    };
    let hs = lab.headscale_at("10.99.0.1", &options)?;
    let [resolv, ready, queries] = ["resolv.conf", "ready", "queries"].map(|f| lab.path(f));
    fs::write(&resolv, "")?;
    lab.host
        .sh(&format!("mount --bind {resolv} /etc/resolv.conf"))?;
    let record = "control.test=10.99.0.1,fd00:98::1";
    let dns = lab.serve(lab.host, &["dns", "10.99.0.1,fd00:98::1", &ready, record])?;
    wait!(
        5,
        Path::new(&ready).exists(),
        "test DNS server did not start"
    );
    let up = |ns, name: &str, args: &[&str]| {
        let common = ["--server", "https://control.test", "--no-firewall"];
        lab.ermine(ns, name, &[&common, args].concat())
    };
    let answered = |ns: Ns, name: &str, by: &str, seconds| -> Result {
        let by = format!(r"(?ms)^ermine \S+  Running  .*^\s+control\.test\s+{by} \(system:");
        wait!(
            seconds,
            lab.status_has(ns, name, &by),
            "{name}: not registered by {by}"
        );
        Ok(())
    };

    let first = up(b, "lk-a", &["--bootstrap-dns", "10.99.0.1"])?;
    answered(b, "lk-a", "bootstrap-dns", 5)?;

    fs::write(&resolv, "nameserver 10.99.0.1\n")?;
    up(c, "lk-b", &["--bootstrap-dns", "10.99.0.1,fd00:98::1"])?;
    answered(c, "lk-b", "bootstrap-dns", 5)?;

    first.stop();
    dns.stop();
    let cache = lab.path("lk-a.json.dns");
    ensure!(
        lab.host.get(&format!("stat -c %a {cache}")) == "600",
        "no private address cache"
    );
    ensure!(
        read(&cache).contains(r#""name":"control.test","addrs":["10.99.0.1"]"#),
        "the cache lacks control.test: {}",
        read(&cache)
    );
    up(b, "lk-a", &[])?;
    answered(b, "lk-a", "cache", 15)?;

    // No DNS and no cached name: a DERP node of the stored map answers.
    let server = hs.work.join("server").display().to_string();
    let tls = format!(
        "OPENSSL-LISTEN:8443,bind=10.99.0.3,fork,reuseaddr,verify=0,cert={server}.crt,key={server}.key"
    );
    lab.spawn(
        lab.host,
        &["socat", &tls, "TCP:127.0.0.1:8444"],
        "socat",
        &[],
    )?;
    lab.serve(
        lab.host,
        &["bootstrap", "8444", &queries, "control.test=10.99.0.1"],
    )?;
    wait!(
        5,
        Path::new(&queries).exists(),
        "test /bootstrap-dns server did not start"
    );
    let derp = json!({ "host": "derp.test", "port": 8443, "ips": ["10.99.0.3"] });
    let stored = json!({ "version": 1, "names": [], "derp": [derp] }).to_string();
    write_private(Path::new(&lab.path("lk-d.json.dns")), &stored)?;
    up(b, "lk-d", &["--interface", "ermine1", "--listen", "41642"])?;
    answered(b, "lk-d", "cache", 10)?;
    ensure!(
        lab.log("lk-d").contains("dns: control.test from derp ("),
        "the first address is not from DERP"
    );
    ensure!(
        read(&queries).contains("q=control.test"),
        "the /bootstrap-dns server was not asked"
    );
    Ok(())
}

/// `--state mem:`: no identity on disk, a logout on a clean stop and none after `kill -9`.
/// Headscale deletes an offline ephemeral node only after 120 s, so a node gone sooner was
/// logged out.
pub(super) fn ephemeral(lab: &mut Lab) -> Result {
    lab.host.sh("ip addr add 10.99.0.1/32 dev lo")?;
    let hs = lab.headscale(None)?;
    let key = |name: &str| -> Result<Value> {
        let key = hs.node(name)?["node_key"].clone();
        ensure!(key.is_string(), "{name}: no node key");
        Ok(key)
    };
    let listed = |key: &Value| {
        hs.nodes()
            .unwrap_or_default()
            .iter()
            .any(|n| n["node_key"] == *key)
    };
    let log = |name: &str| read(lab.path(&format!("{name}.log")));
    // Wait for registration: a stop during it leaves nothing to log out.
    let start = |name: &str, state: &str| -> Result<crate::lab::Proc> {
        let daemon = lab.ermine(lab.host, name, &["--state", state])?;
        wait!(
            20,
            lab.status(lab.host, name).contains("Running"),
            "{name}: {}",
            lab.status(lab.host, name)
        );
        Ok(daemon)
    };

    hs.ephemeral_key_file(Path::new(&lab.path("key-eph-a")))?;
    let a = start("eph-a", "mem:eph-a")?;
    let first = key("eph-a")?;
    let status = lab.status(lab.host, "eph-a");
    ensure!(
        status.contains("identity in memory") && status.contains("persist  no writes"),
        "{status}"
    );
    for dir in [lab.path(""), lab.runtime.path().display().to_string()] {
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let outside = dir == lab.path("") && name.starts_with("mem:");
            ensure!(
                !outside && !read(&path).contains("privkey"),
                "{}",
                path.display()
            );
        }
    }
    a.stop();
    ensure!(
        !a.running(),
        "still running after SIGTERM: {}",
        log("eph-a")
    );
    wait!(
        10,
        !listed(&first),
        "a clean stop left the node: {}",
        log("eph-a")
    );
    ensure!(
        log("eph-a").contains("ephemeral: logged out"),
        "{}",
        log("eph-a")
    );

    // A crash leaves the node to Headscale's inactivity timeout.
    let a = start("eph-a", "mem:eph-a")?;
    let second = key("eph-a")?;
    ensure!(second != first, "a restart kept the node key");
    a.kill();
    pause(5.0);
    ensure!(listed(&second), "kill -9 removed the node");

    // An ordinary key: Headscale only expires the node.
    let b = start("eph-b", "mem:eph-b")?;
    let node = key("eph-b")?;
    b.stop();
    pause(5.0);
    let left = hs.nodes()?.into_iter().find(|n| n["node_key"] == node);
    ensure!(
        left.as_ref().is_some_and(|n| !n["expiry"].is_null()),
        "{left:?}"
    );

    // A state file never logs out, even with an ephemeral key.
    hs.ephemeral_key_file(Path::new(&lab.path("key-keep")))?;
    let keep = start("keep", &lab.path("keep.json"))?;
    let node = key("keep")?;
    keep.stop();
    pause(5.0);
    ensure!(
        listed(&node) && !log("keep").contains("ephemeral:"),
        "{}",
        log("keep")
    );
    Ok(())
}
