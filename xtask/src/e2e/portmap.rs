//! Port mapping on a NAT: a scripted gateway (`servers`) and a real miniupnpd.
use std::fs;

use serde_json::Value;

use super::{TS, internet_host, routing_lab};
use crate::lab::{Lab, Ns, Proc};
use crate::util::{Result, ensure, find, matches, pause, read, wait, which};

const LIFETIME: &str = "ERMINE_PORTMAP_LIFETIME";

/// A host at 192.168.N.2 and its NAT router, whose uplink is 10.99.N.2.
pub(super) fn behind_nat(lab: &Lab, n: u8, masquerade: &str) -> Result<(Ns, Ns)> {
    let (nat, host) = (internet_host(lab, n)?, lab.netns()?);
    nat.sh(&format!(
        "sysctl -qw net.ipv4.ip_forward=1
         ip link add lan{n} type veth peer name lan{n}h; ip link set lan{n}h netns {}
         ip addr add 192.168.{n}.1/24 dev lan{n}; ip link set lan{n} up
         nft add table ip nat
         nft 'add chain ip nat post {{ type nat hook postrouting priority 100; }}'
         nft add rule ip nat post oifname wan{n} masquerade {masquerade}
         nft add table ip filter
         nft 'add chain ip filter input {{ type filter hook input priority 0; }}'
         nft add rule ip filter input iifname wan{n} udp dport != 53 drop",
        host.0
    ))?;
    host.sh(&format!(
        "ip addr add 192.168.{n}.2/24 dev lan{n}h; ip link set lan{n}h up
         ip route add default via 192.168.{n}.1"
    ))?;
    Ok((host, nat))
}

/// Each protocol is used, renewed, advertised and released.
pub(super) fn fake(lab: &mut Lab) -> Result {
    routing_lab(lab, None)?;
    let (host, nat) = behind_nat(lab, 1, "")?;
    let peer = internet_host(lab, 2)?;
    lab.tailscaled(peer, "pm-ts", "ts0", TS)?;
    let log = lab.path("requests");
    let asked = |pattern: &str| read(&log).lines().filter(|l| matches(pattern, l)).count();
    let gateway = |protocols: &str| -> Result<Proc> {
        fs::write(&log, "")?;
        lab.serve(
            nat,
            &["gateway", "192.168.1.1", "10.99.1.2", protocols, &log],
        )
    };
    let ermine =
        |name: &str, lifetime: &str| lab.ermine_env(host, name, &[], &[(LIFETIME, lifetime)]);
    // `status --json` has no endpoints of peers.
    let advertised = |name: &str| {
        let map = peer.get(&format!("{} debug netmap", lab.tailscale("pm-ts")));
        let map: Value = serde_json::from_str(&map).unwrap_or_default();
        let peers = map["Peers"].as_array().into_iter().flatten();
        let mut peers = peers.filter(|p| {
            let full = p["Name"].as_str().unwrap_or_default();
            full.split('.').next() == Some(name)
        });
        peers.next().map_or_default(|p| p["Endpoints"].to_string())
    };
    // The scripted gateway maps to the internal port plus 1000. ermine's cleanup ledger needs the
    // port in advance, so it uses AddPortMapping, which names it.
    for (name, protocols, shows, via, port, map, release) in [
        (
            "all",
            "pcp,pmp,upnp",
            "UPnP, NAT-PMP, PCP",
            "PCP",
            42641,
            "pcp map",
            "pcp map 0",
        ),
        (
            "pmp",
            "pmp",
            "NAT-PMP",
            "NAT-PMP",
            42641,
            "pmp map",
            "pmp map 0",
        ),
        (
            "igd2",
            "upnp",
            "UPnP",
            "UPnP",
            41641,
            "upnp AddPortMapping",
            "upnp DeletePortMapping",
        ),
        (
            "igd1",
            "upnp1",
            "UPnP",
            "UPnP",
            41641,
            "upnp AddPortMapping",
            "upnp DeletePortMapping",
        ),
    ] {
        let gateway = gateway(protocols)?;
        let daemon = ermine(name, "6")?;
        let endpoint = format!("10.99.1.2:{port}");
        let shown = |pattern: &str| lab.status_has(host, name, &format!("(?m)^  {pattern}$"));
        wait!(
            40,
            shown(&format!("portmap +{shows}")),
            "{name}: netcheck lacks {shows}"
        );
        wait!(
            20,
            shown(&format!("mapped +{endpoint} {via}")),
            "{name}: no {via} mapping"
        );
        wait!(
            20,
            asked(&format!("^{map} 6 41641")) >= 3,
            "{name}: mapping not renewed"
        );
        wait!(
            30,
            advertised(name).contains(&endpoint),
            "{name}: {endpoint} not advertised"
        );
        ensure!(
            lab.log(name).contains(&format!("{endpoint}/3")),
            "{name}: not in the report"
        );
        daemon.stop();
        wait!(
            5,
            asked(&format!("^{release} 41641")) > 0,
            "{name}: mapping not released on exit"
        );
        ensure!(
            asked("AddAnyPortMapping") == 0,
            "{name}: asked with AddAnyPortMapping"
        );
        gateway.stop();
    }

    // A grant shorter than asked is renewed at half the grant.
    for protocol in ["pcp", "pmp"] {
        let gateway = gateway(&format!("{protocol},grant4"))?;
        let name = format!("short-{protocol}");
        let daemon = ermine(&name, "60")?;
        let pattern = format!("^{protocol} map 60 41641");
        wait!(30, asked(&pattern) >= 1, "{name}: no mapping");
        pause(9.0);
        ensure!(
            asked(&pattern) >= 4,
            "{name}: a 4 s grant was not renewed within it"
        );
        daemon.stop();
        gateway.stop();
    }

    // A gateway restart resets the PCP epoch: mapped again before the renewal at 30 s. The old
    // gateway must have run for a while.
    let first = gateway("pcp")?;
    pause(8.0);
    let daemon = ermine("restart", "60")?;
    wait!(
        30,
        asked("^pcp map 60 ") >= 1,
        "no PCP mapping before the restart"
    );
    first.stop();
    let second = gateway("pcp")?;
    wait!(
        20,
        lab.log("restart").contains("the gateway lost PCP"),
        "the restart went unnoticed"
    );
    wait!(
        5,
        asked("^pcp map 60 ") >= 1,
        "no new PCP mapping after the restart"
    );
    daemon.stop();
    second.stop();

    gateway("pcp,pmp,upnp")?;
    lab.ermine(host, "off", &["--no-port-mapping"])?;
    wait!(
        30,
        lab.status_has(host, "off", "(?m)^net "),
        "off: no netcheck"
    );
    pause(8.0);
    ensure!(
        asked(".") == 0,
        "off: the gateway was asked: {}",
        read(&log)
    );
    ensure!(
        !lab.status_has(host, "off", "(?m)^  portmap "),
        "off: status shows port mapping"
    );
    Ok(())
}

const TABLE: &str = "nft -f - <<'E'
table inet mu {
    chain forward { type filter hook forward priority 0; jump miniupnpd; }
    chain miniupnpd {}
    chain prerouting { type nat hook prerouting priority -100; iifname wan1 jump pre; }
    chain postrouting { type nat hook postrouting priority 99; oifname wan1 jump post; }
    chain pre {}
    chain post {}
}
E";

fn start(lab: &Lab, nat: Ns, name: &str, options: &str) -> Result<Proc> {
    nat.ok("nft delete table inet mu");
    nat.sh(TABLE)?;
    let conf = lab.path(&format!("{name}.conf"));
    let leases = lab.path(&format!("{name}.leases"));
    fs::write(
        &conf,
        format!(
            "ext_ifname=wan1\nlistening_ip=lan1\nhttp_port=0\nsecure_mode=yes\nsystem_uptime=yes
uuid=3b0e1a2c-1111-4b4b-9c9c-0123456789ab\nmin_lifetime=1
upnp_table_name=mu\nupnp_nat_table_name=mu\nupnp_forward_chain=miniupnpd
upnp_nat_chain=pre\nupnp_nat_postrouting_chain=post\nlease_file={leases}
{}
allow 1024-65535 192.168.1.0/24 1024-65535\ndeny 0-65535 0.0.0.0/0 0-65535\n",
            options.replace(' ', "\n")
        ),
    )?;
    let pid = lab.path(&format!("{name}.pid"));
    let argv = ["miniupnpd", "-d", "-f", &conf, "-P", &pid];
    lab.spawn(nat, &argv, &format!("{name}-gw"), &[])
}

/// The NAT picks ports at random, so only a mapping gives a direct path. miniupnpd maps nothing
/// behind a private address, so most of it runs behind 44.1.1.2.
pub(super) fn miniupnpd(lab: &mut Lab) -> Result {
    ensure!(
        which("miniupnpd") && which("upnpc"),
        "needs miniupnpd (nftables) and upnpc"
    );
    let hs = routing_lab(lab, None)?;
    let (host, nat) = behind_nat(lab, 1, "random,fully-random")?;
    let gateway = start(lab, nat, "private", "enable_upnp=yes enable_natpmp=yes")?;
    let ermine =
        |name: &str, lifetime: &str| lab.ermine_env(host, name, &[], &[(LIFETIME, lifetime)]);
    let daemon = ermine("private", "6")?;
    wait!(
        40,
        lab.status_has(host, "private", "(?m)^net "),
        "private: no netcheck"
    );
    pause(10.0);
    ensure!(
        !lab.status_has(host, "private", "(?m)^  mapped "),
        "mapped behind a private address"
    );
    let refused = "not suitable for external IP|Port forwarding is impossible";
    ensure!(
        matches(refused, &lab.log("private-gw")),
        "miniupnpd accepted 10.99.1.2"
    );
    daemon.stop();
    gateway.stop();

    nat.sh(
        "ip addr add 44.1.1.2/32 dev wan1; nft flush chain ip nat post
            nft add rule ip nat post oifname wan1 snat to 44.1.1.2 fully-random",
    )?;
    lab.host.sh("ip route add 44.1.1.2/32 via 10.99.1.2")?;
    let peer = internet_host(lab, 2)?;
    lab.tailscaled(peer, "ts", "ts0", TS)?;
    let ip_peer = hs.ip("ts")?;
    let rules = || nat.get("nft list chain inet mu pre");
    let rule = r"dnat ip to 192\.168\.1\.2:41641";
    let mapped = |port: &str| matches(&format!("(udp|th) dport {port} {rule}"), &rules());
    let port = |name: &str, via: &str| {
        let pattern = format!(r"(?m)^  mapped +44\.1\.1\.2:(\d+) {via}$");
        find(&pattern, &lab.status(host, name)).unwrap_or_default()
    };
    for (name, options, via) in [
        ("igd2", "enable_upnp=yes enable_natpmp=no", "UPnP"),
        (
            "igd1",
            "enable_upnp=yes enable_natpmp=no force_igd_desc_v1=yes",
            "UPnP",
        ),
        ("pcp", "enable_upnp=no enable_natpmp=yes", "PCP"),
    ] {
        let gateway = start(lab, nat, name, &format!("{options} ext_ip=44.1.1.2"))?;
        pause(1.0);
        let daemon = ermine(name, "6")?;
        let ip = hs.ip(name)?;
        wait!(
            40,
            !port(name, via).is_empty(),
            "{name}: no {via} mapping in status"
        );
        let port = port(name, via);
        wait!(
            10,
            mapped(&port),
            "{name}: miniupnpd has no rule for {port}: {}",
            rules()
        );
        if via == "UPnP" {
            let listed = host.get("upnpc -l 2>&1");
            let entry = format!(r"UDP\s+{port}->192\.168\.1\.2:41641");
            ensure!(
                matches(&entry, &listed),
                "{name}: upnpc does not list it: {listed}"
            );
        }
        // Three lifetimes.
        pause(20.0);
        ensure!(mapped(&port), "{name}: the mapping lapsed");
        let ping = format!("{} ping --c 5 --timeout 3s {ip}", lab.tailscale("ts"));
        let direct = format!("{ping} | grep -q 'via 44.1.1.2:{port}'");
        wait!(
            60,
            peer.ok(&direct),
            "{name}: the peer has no direct path to port {port}"
        );
        wait!(
            20,
            host.ping(&ip_peer),
            "{name}: ermine cannot reach the peer"
        );
        daemon.stop();
        wait!(
            5,
            !mapped(&port),
            "{name}: the mapping was not released on exit"
        );
        gateway.stop();
    }

    // A gateway reboot: no rules and a new PCP epoch.
    let options = "enable_upnp=yes enable_natpmp=yes ext_ip=44.1.1.2";
    let gateway = start(lab, nat, "restart", options)?;
    pause(8.0);
    ermine("restart", "60")?;
    wait!(40, matches(rule, &rules()), "restart: no mapping");
    gateway.stop();
    start(lab, nat, "restart", options)?;
    wait!(30, matches(rule, &rules()), "restart: not mapped again");
    Ok(())
}
