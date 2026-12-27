//! What ermine does to its host: instances, firewall, sysctls, state files, upgrades, Keenetic.
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use super::stat;
use crate::lab::{Lab, Ns, Proc};
use crate::util::{
    Result, Run as _, cmd, ensure, eventually, file_name, matches, number, pause, read, var, wait,
};

/// `MagicDNS` on the host is opt-in: no service address and nothing on port 53 without it. A killed
/// daemon leaves the original resolv.conf.
pub(super) fn no_quad100(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    let resolv = || lab.host.sh("cat /etc/resolv.conf").unwrap_or_default();
    let original = "nameserver 192.0.2.53\noptions edns0";
    lab.host.sh(&format!(
        "rm -f /etc/resolv.conf; echo '{original}' >/etc/resolv.conf"
    ))?;
    lab.ermine(lab.host, "nq-off", &["--endpoint", "10.99.0.1:41641"])?;
    let node = lab.ermine(
        b,
        "nq-on",
        &["--endpoint", "10.99.0.2:41641", "--accept-dns"],
    )?;
    let peer = hs.ip("nq-on")?;
    wait!(45, lab.host.ping(&peer), "nodes do not connect");
    let addr = "ip -o addr show dev ermine0 | grep -q -e 100.100.100.100 -e fd7a:115c:a1e0::53";
    let serving = format!("{addr} && ss -lnu | grep -q '100.100.100.100:53 '");
    wait!(
        15,
        b.ok(&serving),
        "--accept-dns does not serve 100.100.100.100"
    );
    let any = format!("{addr} || ss -lnut | grep -q ':53 '");
    ensure!(
        !lab.host.ok(&any),
        "the host holds the service address or port 53"
    );
    pause(3.0);
    ensure!(
        !lab.host.ok(&any),
        "the host took the service address later"
    );
    let servers = || {
        resolv()
            .lines()
            .filter(|l| l.starts_with("nameserver") && !l.ends_with("::53"))
            .collect::<Vec<_>>()
            .join(",")
    };
    wait!(
        15,
        servers() == "nameserver 100.100.100.100",
        "resolv.conf: {}",
        resolv()
    );
    node.kill();
    wait!(
        20,
        resolv().trim() == original,
        "not restored: {}",
        resolv()
    );
    Ok(())
}

/// `--lanes`: traffic both ways, directly through a lent socket and over DERP; the node stops.
pub(super) fn lanes(lab: &mut Lab) -> Result {
    if std::thread::available_parallelism().is_ok_and(|n| n.get() <= 4) {
        println!("skipped: --lanes needs more than 4 CPUs");
        return Ok(());
    }
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    lab.ermine(lab.host, "lanes-a", &["--endpoint", "10.99.0.1:41641"])?;
    let stats = lab.path("stats-lanes.json");
    let args = [
        "--endpoint",
        "10.99.0.2:41641",
        "--lanes",
        "3",
        "--stats-file",
        &stats,
    ];
    let node = lab.ermine(b, "lanes-b", &args)?;
    let peer = hs.ip("lanes-b")?;
    wait!(45, lab.host.ping(&peer), "nodes do not connect");
    let threads = |name: &str| {
        let tasks = fs::read_dir(format!("/proc/{}/task", node.pid));
        let names = tasks.into_iter().flatten().flatten();
        names
            .filter(|t| read(t.path().join("comm")).trim() == name)
            .count()
    };
    // The main loop is the first lane's receiver.
    ensure!(
        (threads("er-tx-io"), threads("er-rx-io")) == (3, 2),
        "not three lanes"
    );
    let busy = || -> Result {
        for options in ["", "-R"] {
            let line = format!("iperf3 -c {peer} -P 8 -t 2 {options}");
            ensure!(lab.host.ok(&line), "iperf3 {options} failed");
        }
        Ok(())
    };
    lab.spawn(b, &["iperf3", "-s"], "iperf", &[])?;
    pause(0.5);
    busy()?;
    ensure!(
        lab.path_is(lab.host, "lanes-a", "lanes-b", "^direct "),
        "not on a direct path"
    );
    // The peer's connected socket is lent to a lane.
    wait!(
        10,
        stat(&stats, "udp_received") > 20_000,
        "the lane's packets are not counted"
    );
    lab.host.sh(super::control::BLOCK)?;
    b.sh(super::control::BLOCK)?;
    wait!(60, lab.host.ping(&peer), "no fallback to DERP");
    let relayed = stat(&stats, "derp_sent");
    busy()?;
    pause(1.5);
    ensure!(
        stat(&stats, "derp_sent") > relayed + 1000,
        "traffic did not use DERP"
    );
    node.stop();
    wait!(10, !node.running(), "the node does not stop");
    Ok(())
}

/// After the first run, idle time and clean restarts leave the state directory as it was.
pub(super) fn flash(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    lab.ermine(
        b,
        "flash-b",
        &["--no-firewall", "--endpoint", "10.99.0.2:41641"],
    )?;
    let dir = lab.path("flash-state");
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let state = format!("{dir}/state.json");
    let run = |idle: f64| -> Result<String> {
        let args = [
            "--state",
            &state,
            "--no-firewall",
            "--endpoint",
            "10.99.0.1:41641",
        ];
        let a = lab.ermine(lab.host, "flash-a", &args)?;
        let peer = hs.ip("flash-b")?;
        wait!(30, lab.host.ping(&peer), "no traffic to flash-b");
        pause(idle);
        let status = lab.status(lab.host, "flash-a");
        a.stop();
        let line = status.lines().find(|l| l.starts_with("persist "));
        Ok(line.unwrap_or_default().to_owned())
    };
    let files = || -> Result<BTreeSet<_>> {
        let entry = |f: std::io::Result<fs::DirEntry>| {
            let f = f?;
            let m = f.metadata()?;
            Ok((f.file_name(), m.ino(), m.mtime(), m.mtime_nsec()))
        };
        fs::read_dir(&dir)?.map(entry).collect()
    };
    run(2.0)?;
    let first = files()?;
    for seconds in [number("ERMINE_FLASH_IDLE", 60.0)?, 2.0] {
        let persist = run(seconds)?;
        ensure!(
            persist.ends_with("no writes"),
            "status after {seconds} s: '{persist}'"
        );
        let now = files()?;
        ensure!(
            now == first,
            "{seconds} s wrote to the state:\n{first:?}\n{now:?}"
        );
    }
    Ok(())
}

/// Type=notify: READY=1 once the map's addresses are on the TUN, STOPPING=1 on SIGTERM.
pub(super) fn sd_notify(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    let (socket, out) = (lab.path("notify.sock"), lab.path("notify.out"));
    let from = format!("UNIX-RECV:{socket},unlink-early");
    let to = format!("OPEN:{out},creat,append");
    lab.spawn(b, &["socat", "-u", &from, &to], "notify", &[])?;
    wait!(5, Path::new(&socket).exists(), "notify socket missing");
    let args = ["--endpoint", "10.99.0.2:41641"];
    let daemon = lab.ermine_env(b, "nt-b", &args, &[("NOTIFY_SOCKET", &socket)])?;
    let ip = hs.ip("nt-b")?;
    wait!(30, read(&out).contains("READY=1"), "no READY=1");
    ensure!(
        read(&out).contains(&format!("STATUS=Running as {ip}")),
        "STATUS lacks the address: {}",
        read(&out)
    );
    ensure!(
        b.ok(&format!("ip -4 addr show ermine0 | grep -q {ip}")),
        "READY before the address was on the TUN"
    );
    daemon.stop();
    wait!(5, read(&out).contains("STOPPING=1"), "no STOPPING=1");
    ensure!(
        read(&out).matches("READY=1").count() == 1,
        "READY=1 sent more than once"
    );
    Ok(())
}

/// --sysctls external: an exit never writes them, and warns while they do not fit.
pub(super) fn sysctls_external(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    lab.headscale(None)?;
    let names = "net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter";
    b.sh(&format!("for name in {names}; do sysctl -qw $name=0; done"))?;
    let values = || b.sh(&format!("sysctl -n {names}"));
    let args = [
        "--endpoint",
        "10.99.0.2:41641",
        "--advertise-exit-node",
        "--sysctls",
        "external",
    ];
    lab.ermine(b, "sx-b", &args)?;
    let warned = || lab.status_has(b, "sx-b", "sysctls do not fit");
    wait!(30, warned(), "no health warning without IPv4 forwarding");
    ensure!(values()? == "0\n0\n0\n", "external mode wrote a sysctl");
    // IPv4 forwarding alone is enough for an IPv4-only exit.
    b.sh("sysctl -qw net.ipv4.ip_forward=1")?;
    wait!(90, !warned(), "the warning stayed with IPv4 forwarding on");
    ensure!(values()? == "1\n0\n0\n", "IPv6 forwarding was turned on");
    Ok(())
}

/// --firewall-scope own: B's rules stay in its own tables, and a guard's drops still apply.
pub(super) fn firewall_own(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    lab.ermine(lab.host, "fo-a", &["--endpoint", "10.99.0.1:41641"])?;
    let guard = "nft add table inet guard
        nft add chain inet guard input '{ type filter hook input priority 0; }'
        nft add rule inet guard input iifname ermine0 tcp dport 8081 drop";
    let reload = format!("nft delete table inet guard; {guard}");
    b.sh(guard)?;
    for port in [8080, 8081] {
        let listen = format!("TCP-LISTEN:{port},fork,reuseaddr");
        lab.spawn(b, &["socat", &listen, "SYSTEM:echo ok"], "socat", &[])?;
    }
    // Shared scope hooks into the guard.
    let args = ["--endpoint", "10.99.0.2:41641"];
    let daemon = lab.ermine(b, "fo-b", &args)?;
    let ip = hs.ip("fo-b")?;
    let open = |port: u16| {
        let to = format!("TCP:{ip}:{port},connect-timeout=2");
        lab.host
            .ok(&format!("socat -T2 - {to} </dev/null | grep -q ok"))
    };
    wait!(30, lab.host.ping(&ip), "A cannot reach B");
    let hooked = || b.get("nft list ruleset").contains("ermine-input");
    ensure!(hooked(), "shared scope did not hook the guard");
    daemon.stop();
    // Docker and UFW keep such iptables-nft rules.
    b.sh("iptables -N LAB-INPUT; iptables -A INPUT -j LAB-INPUT")?;
    b.sh(&reload)?;
    let foreign = || b.sh("nft list table inet guard; iptables -S; ip6tables -S");
    let before = foreign()?;
    let daemon = lab.ermine(
        b,
        "fo-b",
        &[&args[..], &["--firewall-scope", "own"]].concat(),
    )?;
    wait!(30, lab.host.ping(&ip), "A cannot reach B in own scope");
    wait!(10, open(8080), "port 8080 is closed to the tailnet");
    ensure!(!open(8081), "the guard's drop of port 8081 does not hold");
    let now = foreign()?;
    ensure!(
        now == before,
        "own scope wrote into foreign tables:\n{now}\n--\n{before}"
    );
    ensure!(!hooked(), "a hook into another table is left");
    let own = || {
        b.get(
            "nft list table ip ermine 2>/dev/null || true
             nft list table ip6 ermine 2>/dev/null || true",
        )
    };
    let ours = own();
    ensure!(
        ours.contains("table ip ermine") && ours.contains("table ip6 ermine"),
        "own scope made no tables: {ours}"
    );
    b.sh(&reload)?;
    wait!(10, open(8080), "port 8080 closed after the guard reload");
    ensure!(
        !open(8081),
        "the guard's drop does not hold after its reload"
    );
    ensure!(own() == ours, "the guard reload changed our tables");
    b.sh("nft flush ruleset")?;
    wait!(
        30,
        own() == ours,
        "our tables did not come back after a flush"
    );
    daemon.stop();
    ensure!(own().is_empty(), "own tables left after exit");
    Ok(())
}

const SLOT_0: &str = r"(?m)^instance 0\n  table +52$";

/// tailscaled dies on tailscale0 and leaves its rules; ermine pinned to slot 0 takes them over.
pub(super) fn pinned_slot(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    lab.env.push(("SSL_CERT_FILE".into(), hs.ca()));
    lab.ermine(lab.host, "ps-a", &["--endpoint", "10.99.0.1:41641"])?;
    let tailscaled = lab.tailscaled(b, "ps-ts", "tailscale0", "--accept-dns=false")?;
    wait!(
        30,
        b.ok("ip rule | grep -q 'lookup 52'"),
        "tailscaled installed no rules"
    );
    tailscaled.kill();
    wait!(
        10,
        !b.ok("ip link show tailscale0"),
        "tailscale0 stayed after tailscaled died"
    );
    ensure!(
        b.ok("ip rule | grep -q 'lookup 52'"),
        "tailscaled left no rules; nothing to test"
    );
    #[rustfmt::skip]
    lab.ermine(b, "ps-b", &[
        "--endpoint", "10.99.0.2:41641", "--instance", "0", "--listen", "41641", "--interface", "tailscale0",
    ])?;
    wait!(
        30,
        lab.status_has(b, "ps-b", SLOT_0),
        "not slot 0 with table 52"
    );
    let ports = b.sh("ss -uln")?;
    ensure!(
        ports.contains(":41641 ") && !ports.contains(":41642 "),
        "wrong port:\n{ports}"
    );
    let (ip, peer) = (hs.ip("ps-b")?, hs.ip("ps-a")?);
    wait!(30, lab.host.ping(&ip), "A cannot reach B on tailscale0");
    ensure!(
        b.ok(&format!("ip -4 addr show tailscale0 | grep -q {ip}")),
        "B's address is not on tailscale0"
    );
    wait!(30, b.ping(&peer), "B cannot reach A through table 52");
    Ok(())
}

/// Kills a daemon and its network helper, so nothing cleans up.
fn crash(daemon: &Proc) -> Result {
    let marker = format!("\0--network-helper\0{}\0", daemon.pid);
    let mut helper = String::new();
    for process in fs::read_dir("/proc")?.flatten() {
        if read(process.path().join("cmdline")).contains(&marker) {
            helper = file_name(&process.path());
        }
    }
    ensure!(!helper.is_empty(), "network helper not found");
    cmd!("kill", "-KILL", helper).run()?;
    daemon.kill();
    Ok(())
}

/// Policy rules of both families into the tables TABLES matches.
fn rules(ns: Ns, tables: &str) -> Vec<String> {
    let mut rules = Vec::new();
    for family in ["-4", "-6"] {
        let all = ns.get(&format!("ip {family} rule"));
        let ours = all
            .lines()
            .filter(|l| matches(&format!(r"lookup ({tables})\b"), l));
        rules.extend(ours.map(|l| format!("{family} {l}")));
    }
    rules.sort();
    rules
}

/// Two instances on one host; a crash leaves what only that instance's restart removes.
pub(super) fn instances(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    lab.ermine(lab.host, "inst-peer", &["--endpoint", "10.99.0.1:41641"])?;
    lab.ermine(b, "inst-a", &[])?;
    let (peer, ip_a) = (hs.ip("inst-peer")?, hs.ip("inst-a")?);
    wait!(30, b.ping(&peer), "instance 0 cannot reach the peer");
    let second = lab.ermine(b, "inst-b", &[])?;
    let ip_b = hs.ip("inst-b")?;
    let tables = || rules(b, "52|5201");
    let chains = |table: &str, chain: &str| {
        b.ok(&format!("nft list table ip {table} || iptables -S {chain}"))
    };
    let left = || chains("ermine1", "ERMINE1-INPUT");
    let firewalls = || chains("ermine", "ERMINE-INPUT") && left();
    let from = |ip: &str| b.pings(&peer, &format!("-c 1 -W 1 -I {ip}"));
    let both = || from(&ip_a) && from(&ip_b) && lab.host.ping(&ip_a) && lab.host.ping(&ip_b);
    wait!(45, both(), "both instances do not reach the peer and back");
    ensure!(
        b.ok("ip link show ermine0; ip link show ermine1"),
        "not on ermine0 and ermine1"
    );
    ensure!(
        b.sh("ss -uln")?.contains(":41642 "),
        "instance 1 is not on port 41642"
    );
    ensure!(
        lab.status_has(b, "inst-a", SLOT_0),
        "status does not show instance 0"
    );
    let status = lab.status(b, "inst-b");
    ensure!(
        matches(r"(?m)^instance 1\n  table +5201$", &status)
            && status.contains("instance 0 holds 100.100.100.100"),
        "status does not show instance 1: {status}"
    );
    let route = |rest: &str| b.get(&format!("ip route get {peer} {rest}"));
    ensure!(
        route(&format!("from {ip_b}")).contains("dev ermine1"),
        "instance 1's source does not use its table"
    );
    ensure!(
        route("").contains("dev ermine0"),
        "unsourced traffic does not use table 52 first"
    );
    let ping = format!("ping -c 2 {ip_b}");
    wait!(
        20,
        lab.ask(b, "inst-a", &ping).contains("pong"),
        "instances do not reach each other"
    );
    ensure!(
        firewalls(),
        "each instance does not have its own firewall rules"
    );
    let before = tables();
    let own = format!("from {ip_b} lookup 5201");
    ensure!(
        before.iter().any(|r| r.contains(&own)),
        "instance 1 rules missing: {before:?}"
    );

    crash(&second)?;
    wait!(
        5,
        !b.ok("ip link show ermine1"),
        "TUN of the killed instance stayed"
    );
    ensure!(
        !rules(b, "5201").is_empty() && left(),
        "the crash left nothing to clean up"
    );
    ensure!(from(&ip_a), "instance 0 broke when instance 1 was killed");
    let second = lab.ermine(b, "inst-b", &[])?;
    wait!(45, both(), "restarted instance 1 does not reach the peer");
    ensure!(
        tables() == before,
        "rules after the restart differ:\n{before:?}\n{:?}",
        tables()
    );
    ensure!(
        lab.status_has(b, "inst-b", "(?m)^instance 1$"),
        "restart did not get slot 1 back"
    );
    second.stop();
    wait!(
        10,
        rules(b, "5201").is_empty() && !left(),
        "instance 1 left rules or chains on exit"
    );
    wait!(
        10,
        !tables().is_empty() && chains("ermine", "ERMINE-INPUT"),
        "instance 1 removed instance 0's rules"
    );
    ensure!(from(&ip_a), "instance 0 broke when instance 1 stopped");
    Ok(())
}

/// The last release to this build on one state: a clean restart, a crash, then this build takes
/// over the identity, slot, address cache and cleanup ledger.
pub(super) fn upgrade(lab: &mut Lab) -> Result {
    fn identity(lab: &Lab, b: Ns) -> String {
        let me = &lab.json(b, "up-b")["Self"];
        ["ID", "PublicKey", "TailscaleIPs", "DNSName"]
            .map(|k| me[k].to_string())
            .join(" ")
    }
    fn reach(lab: &Lab, b: Ns, peer: &str, ip: &str) -> bool {
        b.ping(peer) && lab.host.ping(ip)
    }
    let (previous, next) = (var("ERMINE_PREV_BIN"), lab.bin.clone());
    ensure!(
        fs::read(&previous)? != fs::read(&next)?,
        "both builds are the same"
    );
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    lab.ermine(lab.host, "up-peer", &["--endpoint", "10.99.0.1:41641"])?;
    #[rustfmt::skip]
    let args = [
        "--endpoint", "10.99.0.2:41641", "--instance", "0", "--listen", "41641", "--interface", "tailscale0",
        "--advertise-exit-node", "--accept-dns",
    ];
    let peer = hs.ip("up-peer")?;
    let left =
        || b.ok("ip link show tailscale0 || nft list table ip ermine || iptables -S ERMINE0-INPUT");

    lab.bin = previous.into();
    let daemon = lab.ermine(b, "up-b", &args)?;
    let ip = hs.ip("up-b")?;
    wait!(
        45,
        reach(lab, b, &peer, &ip),
        "the last release does not reach the peer"
    );
    let before = identity(lab, b);
    ensure!(
        !before.contains("null"),
        "status of the last release: {before}"
    );
    let rules_before = rules(b, "52");
    daemon.stop();
    wait!(10, !left(), "the last release left its TUN or firewall");
    let daemon = lab.ermine(b, "up-b", &args)?;
    wait!(
        45,
        reach(lab, b, &peer, &ip),
        "the last release does not come back"
    );
    for file in ["", ".slot", ".dns"] {
        let file = lab.path(&format!("up-b.json{file}"));
        ensure!(
            Path::new(&file).exists(),
            "the last release wrote no {file}"
        );
    }
    // A package upgrade swaps the binary before the restart.
    lab.bin = next;
    let seen = identity(lab, b);
    ensure!(
        seen == before,
        "this build's status does not read the last release: {seen}"
    );
    crash(&daemon)?;
    ensure!(
        !rules(b, "52").is_empty(),
        "the crash left nothing to clean up"
    );
    let nodes = hs.nodes()?.len();

    let daemon = lab.ermine(b, "up-b", &args)?;
    wait!(
        45,
        reach(lab, b, &peer, &ip),
        "this build does not reach the peer on the old state"
    );
    let now = identity(lab, b);
    ensure!(now == before, "identity changed:\n{before}\n{now}");
    ensure!(hs.nodes()?.len() == nodes, "control registered a new node");
    ensure!(
        lab.status_has(b, "up-b", SLOT_0),
        "not on slot 0 with table 52"
    );
    let rules_after = rules(b, "52");
    let unique: BTreeSet<_> = rules_after.iter().collect();
    ensure!(
        unique.len() == rules_after.len() && rules_after.len() == rules_before.len(),
        "rules differ:\n{rules_before:#?}\n{rules_after:#?}"
    );
    daemon.stop();
    wait!(
        10,
        !left() && rules(b, "52").is_empty(),
        "old rules, TUN or firewall left behind"
    );
    Ok(())
}

/// The router's ndmc; MODE picks what it refuses.
const NDMC: &str = r#"#!/bin/sh
[ "$1" = -c ] || exit 2
made=DIR
mode=$(cat $made/mode)
echo "$2" >>$made/commands
refuse() { echo "Network::Interface::Repository error[6553730]: refused by the test"; exit 122; }
case "$2" in
"show version")
    if [ $mode = no-opkg ]; then printf '   title: 5.1.8\n   components: base,ip6\n'
    else printf '   title: 5.1.8\n   components: base,opkg,\n               ip6\n'; fi ;;
"show rc interface "*)
    i=${2#show rc interface }
    [ -e $made/$i.made ] || { echo "Network::Interface::Base error[6553609]: unable to find $i"; exit 122; }
    printf 'config, name = interface: \nname: %s\n' "$i"
    [ -e $made/$i.up ] && printf 'config, name = up, final = yes: \nup: yes\n' ;;
"interface "*)
    set -- $2; i=$2; shift 2
    [ $mode = refuse ] && refuse
    [ $mode = address ] && [ "$1 $2" = "ip address" ] && refuse
    case "$*" in "") touch $made/$i.made ;; up) touch $made/$i.up ;; down) rm -f $made/$i.up ;; esac ;;
esac
exit 0
"#;

/// Flags refused without ndm, a kernel TUN without `OpkgTun`, and an address ndm refuses.
pub(super) fn keenetic_fallback(lab: &mut Lab) -> Result {
    let b = lab.pair()?;
    let hs = lab.headscale(None)?;
    let none = lab.ermine(lab.host, "kn-none", &["--keenetic-ui=Tail"])?;
    eventually(15, || !none.running());
    ensure!(
        none.exited().is_some_and(|s| !s.success())
            && lab
                .log("kn-none")
                .contains("--keenetic-ui needs KeeneticOS"),
        "--keenetic-ui without ndm was not refused"
    );
    let fake = lab.path("ndm");
    let (mode, commands) = (format!("{fake}/mode"), format!("{fake}/commands"));
    fs::create_dir(&fake)?;
    fs::write(format!("{fake}/ndmc"), NDMC.replace("DIR", &fake))?;
    fs::set_permissions(format!("{fake}/ndmc"), fs::Permissions::from_mode(0o755))?;
    lab.host.sh(&format!(
        "mount -t overlay overlay -o lowerdir={fake}:/usr/sbin /usr/sbin"
    ))?;

    fs::write(&mode, "refuse")?;
    let endpoint = ["--endpoint", "10.99.0.1:41641"];
    let ui = [&endpoint[..], &["--keenetic-ui=Tail"]].concat();
    let exits = [&ui[..], &["--keenetic-exits", "far"]].concat();
    let a = lab.ermine(lab.host, "kn-a", &exits)?;
    wait!(
        30,
        lab.host.ok("ip link show ermine0"),
        "no kernel TUN after ndm refused OpkgTun"
    );
    fs::write(&mode, "no-opkg")?;
    lab.ermine(b, "kn-b", &["--endpoint", "10.99.0.2:41641"])?;
    let (ip_a, ip_b) = (hs.ip("kn-a")?, hs.ip("kn-b")?);
    wait!(
        45,
        lab.host.ping(&ip_b),
        "fallback peers cannot communicate"
    );
    ensure!(b.ping(&ip_a), "fallback receive failed");
    let status = lab.status(lab.host, "kn-a");
    for want in [
        "no OpkgTun (ndm refused interface OpkgTun0",
        "--keenetic-ui is off",
        "--keenetic-exits is off",
        "kernel TUN, no OpkgTun",
    ] {
        ensure!(
            status.contains(want),
            "status of kn-a lacks '{want}':\n{status}"
        );
    }
    let status = lab.status(b, "kn-b");
    ensure!(
        status.contains("the opkg component (Open Package support) is not installed"),
        "status of kn-b lacks the opkg reason:\n{status}"
    );
    ensure!(b.ok("ip link show ermine0"), "kn-b is not on ermine0");
    let asked = read(&commands);
    ensure!(
        asked
            .lines()
            .filter(|l| l.starts_with("interface "))
            .count()
            == 1,
        "ndm was asked again:\n{asked}"
    );
    ensure!(a.running(), "kn-a exited");

    // The tunnel runs with a warning until ndm takes the address.
    a.stop();
    fs::write(&mode, "address")?;
    lab.ermine(lab.host, "kn-c", &ui)?;
    wait!(
        30,
        lab.host.ok("ip link show opkgtun0"),
        "kn-c is not on opkgtun0"
    );
    let ip_c = hs.ip("kn-c")?;
    wait!(
        45,
        b.ping(&ip_c),
        "kn-c unreachable while ndm refuses its address"
    );
    let warned = || lab.status_has(lab.host, "kn-c", "OpkgTun0 in ndm: .*retrying in");
    wait!(20, warned(), "no warning for the refused address");
    ensure!(
        lab.status_has(lab.host, "kn-c", r#"OpkgTun0 named "Tail""#),
        "the web UI name did not apply"
    );
    fs::write(&mode, "accept")?;
    wait!(60, !warned(), "the warning outlived the retry");
    ensure!(
        read(&commands).contains("interface OpkgTun0 ip address "),
        "the address was never retried"
    );
    Ok(())
}
