//! Exit nodes, subnet routes and VPN links.
use std::thread;

use rustix::process::Signal;

use super::{internet_host, loss, policy, routing_lab};
use crate::lab::{Lab, Ns};
use crate::util::{Result, ensure, find, pause, wait};

const EVERYWHERE: &str = "0.0.0.0/0,::/0";
const EXIT_DEFAULT: &str = "ip route show table 52 | grep -q '^default'";

/// A LAN host at 10.77.8.1 behind ROUTER's lan0.
fn lan_behind(lab: &Lab, router: Ns) -> Result<Ns> {
    let c = lab.netns()?;
    router.sh(&format!(
        "sysctl -qw net.ipv4.ip_forward=1
         ip link add lan0 type veth peer name lan1; ip link set lan1 netns {}
         ip addr add 10.77.8.254/24 dev lan0; ip link set lan0 up",
        c.0
    ))?;
    c.sh("ip addr add 10.77.8.1/24 dev lan1; ip link set lan1 up
          ip route add default via 10.77.8.254")?;
    Ok(c)
}

/// The host sends 203.0.113.9, by a mark, into a `WireGuard` link to INET.
fn marked_into_vpn(lab: &Lab, inet: Ns) -> Result {
    let (key_a, key_b) = (lab.wg_key("exit-a.key")?, lab.wg_key("exit-b.key")?);
    inet.sh(&format!(
        "ip link add wg0 type wireguard
         wg set wg0 private-key {} listen-port 51820 peer {key_a} allowed-ips 10.77.0.1/32
         ip addr add 10.77.0.2/24 dev wg0; ip link set wg0 up; ip addr add 203.0.113.9/32 dev lo",
        lab.path("exit-b.key")
    ))?;
    lab.host.sh(&format!(
        "ip link add wg0 type wireguard
         wg set wg0 private-key {} peer {key_b} allowed-ips 203.0.113.9/32 endpoint 198.18.0.2:51820
         ip addr add 10.77.0.1/24 dev wg0; ip link set wg0 up
         sysctl -qw net.ipv4.conf.wg0.rp_filter=0
         iptables -t mangle -A PREROUTING -d 203.0.113.9 -j MARK --set-mark 7
         ip rule add fwmark 7 lookup 77; ip route add default dev wg0 table 77",
        lab.path("exit-a.key")
    ))?;
    Ok(())
}

/// A is a subnet router and exit node behind its own firewall; a policy can take the exit away.
pub(super) fn exit(lab: &mut Lab) -> Result {
    let (b, lan, inet) = (lab.netns()?, lab.netns()?, lab.netns()?);
    lab.link("veth-b", "10.99.0.1", b, "veth-b-p", "10.99.0.2")?;
    lab.link(
        "veth-lan",
        "192.168.77.1",
        lan,
        "veth-lan-p",
        "192.168.77.2",
    )?;
    // An exit delivers nothing on its own subnets, so the internet host is one hop further.
    lab.link("veth-inet", "198.18.0.1", inet, "veth-inet-p", "198.18.0.2")?;
    lab.host
        .sh("ip -6 addr add 2001:db8:ff::1/64 dev veth-inet nodad
         ip route add 203.0.113.2/32 via 198.18.0.2
         ip -6 route add 2001:db8:113::2/128 via 2001:db8:ff::2
         iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
         iptables -A INPUT -i lo -j ACCEPT
         iptables -A INPUT -p tcp --dport 443 -j ACCEPT
         iptables -A INPUT -p udp --dport 3478 -j ACCEPT
         iptables -P INPUT DROP
         iptables -P FORWARD DROP")?;
    inet.sh("ip -6 addr add 2001:db8:ff::2/64 dev veth-inet-p nodad
         ip addr add 203.0.113.2/32 dev lo; ip -6 addr add 2001:db8:113::2/128 dev lo nodad
         ip route add default via 198.18.0.1; ip -6 route add default via 2001:db8:ff::1")?;
    marked_into_vpn(lab, inet)?;
    b.sh(r#"for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 1 > "$f"; done"#)?;
    let hs = lab.headscale(Some(policy(&["*"], &["*:*", "autogroup:internet:*"])))?;
    #[rustfmt::skip]
    lab.ermine(lab.host, "exit-a", &[
        "--endpoint", "10.99.0.1:41641", "--advertise-routes", "192.168.77.0/24", "--advertise-exit-node",
    ])?;
    let args = ["--endpoint", "10.99.0.2:41641"];
    let daemon = lab.ermine(b, "exit-b", &args)?;
    let ip_a = hs.ip("exit-a")?;
    hs.ip("exit-b")?;
    wait!(30, b.ping(&ip_a), "B cannot reach A");
    ensure!(
        !b.ping("203.0.113.2"),
        "B reaches the internet host without an exit node"
    );
    hs.approve("exit-a", &format!("192.168.77.0/24,{EVERYWHERE}"))?;
    wait!(
        30,
        b.ping("192.168.77.2"),
        "B cannot reach the LAN host behind A"
    );
    ensure!(loss(b, "192.168.77.2", 4) <= 10.0, "subnet path lossy");
    daemon.stop();

    let daemon = lab.ermine(
        b,
        "exit-b",
        &[&args[..], &["--exit-node", "exit-a"]].concat(),
    )?;
    wait!(
        30,
        b.ping("203.0.113.2"),
        "B cannot reach the internet host through A"
    );
    ensure!(loss(b, "203.0.113.2", 4) <= 10.0, "exit path lossy");
    wait!(10, b.ping("2001:db8:113::2"), "no IPv6 through A");
    let source = b.sh("ip -6 route get 2001:db8:113::2")?;
    ensure!(
        !source.contains("::53 "),
        "B's source is the MagicDNS address: {source}"
    );
    lab.web(inet, "::")?;
    wait!(
        10,
        b.web("http://[2001:db8:113::2]:8080/"),
        "no IPv6 TCP through A"
    );
    // A black hole behind the exit: B is refused at once, whatever it connects to.
    inet.sh("ip -6 addr add 2001:db8:114::2/128 dev lo nodad; ip6tables -I INPUT -p tcp -j DROP")?;
    lab.host
        .sh("ip -6 route add 2001:db8:114::2/128 via 2001:db8:ff::2")?;
    let refused = |net: u8| {
        let url = format!("http://[2001:db8:{net}::2]:8080/");
        // 7: refused, 28: timed out.
        b.ok(&format!(
            "if curl -sm 1 {url}; then false; else [ $? = 7 ]; fi"
        ))
    };
    wait!(
        30,
        refused(113) & refused(114),
        "a dead exit is not refused for"
    );
    ensure!(
        (0..20).all(|_| refused(113) && refused(114)),
        "IPv6 passed to an exit without it"
    );
    inet.sh("ip6tables -D INPUT -p tcp -j DROP")?;
    // Trials are up to a minute apart.
    wait!(
        90,
        b.web("http://[2001:db8:113::2]:8080/"),
        "IPv6 did not come back"
    );
    wait!(
        10,
        b.ping("203.0.113.9"),
        "the exit ignores a policy route into a VPN"
    );
    ensure!(b.ping(&ip_a), "tailnet lost with the exit node");
    // As with tailscaled, the exit serves A's uplink address but not its subnet.
    for neighbour in ["198.18.0.2", "2001:db8:ff::2"] {
        let reached = b.pings(neighbour, "-c 2 -i 0.2 -W 1");
        ensure!(
            !reached,
            "B reaches {neighbour} on A's own subnet through the exit"
        );
    }
    ensure!(
        b.ping("198.18.0.1"),
        "B cannot reach A's own uplink address"
    );
    ensure!(
        lab.log("exit-b")
            .contains("exit node exit-a: routing IPv4 and IPv6 through peer"),
        "exit node status not logged"
    );
    ensure!(
        b.ok("ip rule | grep -q 'lookup 52'"),
        "table 52 rule missing on B"
    );
    // A link-local resolver; B has no 169.254 address.
    b.sh("ip route add 169.254.1.1 dev veth-b-p")?;
    let route = b.sh("ip route get 169.254.1.1")?;
    ensure!(
        route.contains("dev veth-b-p"),
        "link-local traffic taken by the exit: {route}"
    );
    b.sh("ip route del 169.254.1.1 dev veth-b-p")?;
    ensure!(
        b.ok("ip -6 route show table 52 | grep -q '^throw fe80::/10'"),
        "IPv6 link-local not kept off the exit"
    );
    let rp_filter = || b.get("cat /proc/sys/net/ipv4/conf/veth-b-p/rp_filter");
    ensure!(rp_filter() == "2", "strict rp_filter left on B");
    ensure!(
        lab.host
            .ok("iptables -S INPUT | grep -q -- '-j ERMINE-INPUT'"),
        "A did not hook its INPUT chain"
    );

    hs.set_policy(&policy(&["*"], &["100.64.0.0/10:*", "192.168.77.0/24:*"]))?;
    hs.reload()?;
    wait!(
        30,
        !b.ping("203.0.113.2"),
        "the policy did not cut the exit path"
    );
    pause(1.0);
    ensure!(
        !b.pings("203.0.113.2", "-c 3 -i 0.2 -W 1"),
        "exit path came back"
    );
    ensure!(
        b.ping("192.168.77.2"),
        "subnet path lost with the policy change"
    );
    ensure!(b.ping(&ip_a), "tailnet lost with the policy change");

    // With the tunnel down, internet traffic is refused and does not take B's uplink.
    b.sh("ip route add default via 10.99.0.1 dev veth-b-p; ip route flush table 52")?;
    wait!(
        5,
        b.ok(EXIT_DEFAULT),
        "table 52 default not restored after a flush"
    );
    b.sh("ip link set ermine0 down")?;
    pause(1.0);
    ensure!(
        !b.ok("ip route get 203.0.113.2"),
        "internet traffic leaks with the tunnel down"
    );
    b.sh("ip link set ermine0 up")?;
    wait!(
        30,
        b.ping(&ip_a),
        "tailnet not back after the tunnel came up"
    );
    wait!(
        5,
        b.ok("ip route get 203.0.113.2 | grep -q 'dev ermine0'"),
        "internet traffic still refused with the tunnel up"
    );
    ensure!(
        b.ok("ip route show table 52 | grep -q unreachable"),
        "no unreachable default under the tunnel's"
    );
    b.sh("ip route del default via 10.99.0.1 dev veth-b-p")?;
    daemon.stop();
    ensure!(rp_filter() == "1", "rp_filter not restored on B");
    ensure!(
        !b.ok("ip rule | grep -q 'lookup 52'"),
        "table 52 rule left on B"
    );
    Ok(())
}

/// R uses its own LAN client A as exit node, and A's gateway is R.
pub(super) fn exit_lan(lab: &mut Lab, startup: bool) -> Result {
    let hs = routing_lab(lab, None)?;
    let (r, a, c) = (internet_host(lab, 1)?, lab.netns()?, lab.netns()?);
    r.sh(
        "sysctl -qw net.ipv4.ip_forward=1; ip link add br-lan type bridge
          ip addr add 10.98.0.1/24 dev br-lan; ip link set br-lan up",
    )?;
    for (host, ns) in [(2, a), (3, c)] {
        r.sh(&format!(
            "ip link add p{host} type veth peer name lan0; ip link set lan0 netns {}
             ip link set p{host} master br-lan up",
            ns.0
        ))?;
        ns.sh(&format!(
            "ip addr add 10.98.0.{host}/24 dev lan0; ip link set lan0 up
             ip route add default via 10.98.0.1"
        ))?;
    }
    // What the internet sees of each host.
    lab.host.sh(
        r#"ip route add 10.98.0.0/24 via 10.99.1.2; nft add table ip seen
           nft add chain ip seen i '{ type filter hook input priority 0; }'
           to="ip daddr 203.0.113.1 counter comment"
           nft add rule ip seen i ip saddr 10.98.0.2 $to '"a"'
           nft add rule ip seen i ip saddr 10.98.0.3 $to '"c"'
           nft add rule ip seen i ip saddr 10.99.1.2 $to '"r"'"#,
    )?;
    let seen = |who: &str| -> i64 {
        let list = lab.host.get("nft list table ip seen");
        let count = find(&format!(r#"packets (\d+) .*comment "{who}""#), &list);
        count.and_then(|c| c.parse().ok()).unwrap_or(-1)
    };

    lab.ermine(
        a,
        "exit-a",
        &["--endpoint", "10.98.0.2:41641", "--advertise-exit-node"],
    )?;
    hs.approve("exit-a", EVERYWHERE)?;
    ensure!(
        a.pings("203.0.113.1", "-c 1 -W 2"),
        "A has no internet before the exit"
    );
    if startup {
        // Hold back R's first map.
        r.sh("nft add table inet startup
              nft add chain inet startup out '{ type filter hook output priority 10; }'
              nft add rule inet startup out ip daddr 10.99.0.1 tcp dport 443 drop")?;
    }
    #[rustfmt::skip]
    let daemon = lab.ermine(r, "exit-r", &[
        "--endpoint", "10.99.1.2:41641", "--exit-node", "exit-a", "--exit-node-allow-lan",
    ])?;
    if startup {
        wait!(
            15,
            r.ok("ip rule | grep -q 'lookup 52'"),
            "R never armed startup routing"
        );
        ensure!(
            !r.ok(EXIT_DEFAULT),
            "exit default installed before the first map"
        );
        thread::scope(|s| {
            for ns in [r, c] {
                s.spawn(move || ns.pings("203.0.113.1", "-c 20 -i 0.1 -W 1"));
            }
        });
        ensure!(
            seen("r") == 0 && seen("c") == 0,
            "startup leaked local or forwarded data"
        );
        ensure!(
            !a.ping("203.0.113.1"),
            "unproven exit traffic escaped during startup"
        );
        r.sh("nft delete table inet startup")?;
    }
    wait!(40, r.ok(EXIT_DEFAULT), "R never installed the exit");
    let ip_a = hs.ip("exit-a")?;
    wait!(40, r.ping(&ip_a), "R cannot reach A");
    let bypass = "ip rule | grep -q 'from 10.98.0.2 iif br-lan'";
    wait!(40, r.ok(bypass), "no bypass rule for A");
    wait!(20, a.ping("203.0.113.1"), "A lost its internet");
    wait!(
        20,
        r.ping("203.0.113.1"),
        "R has no internet through the exit"
    );
    wait!(
        20,
        c.ping("203.0.113.1"),
        "C has no internet through the exit"
    );
    let before = seen("a");
    ensure!(
        c.pings("203.0.113.1", "-c 5 -i 0.2 -W 2"),
        "C lost packets through the exit"
    );
    ensure!(seen("c") == 0, "C escaped the exit");
    ensure!(
        seen("a") >= before + 5,
        "C's packets did not leave through A"
    );
    daemon.signal(Signal::TERM);
    wait!(10, !r.ok(bypass), "bypass rule left behind");
    Ok(())
}

/// R's exit node A sits behind another LAN router, two hops from R, which is A's way out.
pub(super) fn exit_lan_routed(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let (r, middle, a) = (internet_host(lab, 1)?, lab.netns()?, lab.netns()?);
    lab.host.sh("ip route add 10.97.0.0/24 via 10.99.1.2")?;
    r.sh(&format!(
        "sysctl -qw net.ipv4.ip_forward=1
         ip link add lan0 type veth peer name up0; ip link set up0 netns {}
         ip addr add 10.98.0.1/24 dev lan0; ip link set lan0 up
         ip route add 10.97.0.0/24 via 10.98.0.9",
        middle.0
    ))?;
    middle.sh(&format!(
        "sysctl -qw net.ipv4.ip_forward=1
         ip addr add 10.98.0.9/24 dev up0; ip link set up0 up; ip route add default via 10.98.0.1
         ip link add lan1 type veth peer name up0a; ip link set up0a netns {}
         ip addr add 10.97.0.1/24 dev lan1; ip link set lan1 up",
        a.0
    ))?;
    a.sh("ip addr add 10.97.0.2/24 dev up0a; ip link set up0a up
          ip route add default via 10.97.0.1")?;
    lab.ermine(
        a,
        "far-exit",
        &["--endpoint", "10.97.0.2:41641", "--advertise-exit-node"],
    )?;
    hs.approve("far-exit", EVERYWHERE)?;
    ensure!(
        a.pings("203.0.113.1", "-c 1 -W 2"),
        "A has no internet before the exit"
    );
    #[rustfmt::skip]
    let daemon = lab.ermine(r, "far-r", &[
        "--endpoint", "10.99.1.2:41641", "--exit-node", "far-exit", "--exit-node-allow-lan",
    ])?;
    wait!(40, r.ok(EXIT_DEFAULT), "R never installed the exit");
    let bypass = "ip rule | grep -q 'from 10.97.0.2 iif lan0'";
    wait!(40, r.ok(bypass), "no bypass rule for A");
    wait!(20, a.ping("203.0.113.1"), "A lost its internet");
    wait!(
        20,
        r.ping("203.0.113.1"),
        "R has no internet through the exit"
    );
    ensure!(
        loss(r, "203.0.113.1", 4) <= 10.0,
        "R lost packets through the exit"
    );
    daemon.signal(Signal::TERM);
    wait!(10, !r.ok(bypass), "bypass rule left behind");
    Ok(())
}

/// A LAN client of an exit client uses the exit; another peer's subnet needs --snat-lan.
pub(super) fn exit_subnet(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let (r, x, s) = (
        internet_host(lab, 1)?,
        internet_host(lab, 2)?,
        internet_host(lab, 3)?,
    );
    let c = lan_behind(lab, r)?;
    s.sh("ip addr add 10.77.7.1/32 dev lo")?;
    lab.web(s, "10.77.7.1")?;
    lab.ermine(
        x,
        "sub-exit",
        &["--endpoint", "10.99.2.2:41641", "--advertise-exit-node"],
    )?;
    hs.approve("sub-exit", EVERYWHERE)?;
    let args = [
        "--endpoint",
        "10.99.3.2:41641",
        "--advertise-routes",
        "10.77.7.0/24",
    ];
    lab.ermine(s, "sub-site", &args)?;
    #[rustfmt::skip]
    let args = ["--endpoint", "10.99.1.2:41641", "--exit-node", "sub-exit", "--exit-node-allow-lan"];
    let first = lab.ermine(r, "sub-r", &args)?;
    let site = "http://10.77.7.1:8080/";
    wait!(
        40,
        c.ping("203.0.113.1"),
        "the LAN client has no internet through the exit"
    );
    // Offered later: the rules follow the map.
    hs.approve("sub-site", "10.77.7.0/24")?;
    wait!(60, r.web(site), "R cannot reach the site");
    pause(2.0);
    ensure!(
        !c.web(site),
        "the LAN client reached the site without --snat-lan"
    );
    ensure!(c.ping("203.0.113.1"), "the LAN client lost the exit");
    first.stop();
    lab.ermine(r, "sub-r2", &[&args[..], &["--snat-lan"]].concat())?;
    wait!(
        60,
        c.web(site),
        "the LAN client cannot use the site with --snat-lan"
    );
    wait!(
        20,
        c.ping("203.0.113.1"),
        "the LAN client has no internet with --snat-lan"
    );
    Ok(())
}

/// A `WireGuard` link between A (10.77.0.1) and B (10.77.0.2).
fn wire_vpn(lab: &Lab, a: Ns, b: Ns) -> Result {
    let (key_a, key_b) = (lab.wg_key("a.key")?, lab.wg_key("b.key")?);
    for (ns, me, file, peer, key) in [(a, 1, "a.key", 2, key_b), (b, 2, "b.key", 1, key_a)] {
        ns.sh(&format!(
            "ip link add wg0 type wireguard
             wg set wg0 private-key {} listen-port 51820 peer {key} \
                allowed-ips 10.77.0.{peer}/32 endpoint 10.99.{peer}.2:51820 persistent-keepalive 5
             ip addr add 10.77.0.{me}/24 dev wg0; ip link set wg0 up",
            lab.path(file)
        ))?;
    }
    wait!(10, a.ping("10.77.0.2"), "WireGuard link is down");
    Ok(())
}

/// No tunnel in a tunnel: two ermine stay on DERP while only a VPN connects them.
pub(super) fn vpn(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let (a, b) = (internet_host(lab, 1)?, internet_host(lab, 2)?);
    wire_vpn(lab, a, b)?;
    lab.host.sh("nft add table inet blocked
         nft add chain inet blocked f '{ type filter hook forward priority 0; }'
         nft add rule inet blocked f udp dport 41641 drop
         nft add rule inet blocked f udp sport 41641 drop")?;
    lab.ermine(a, "vpn-a", &["--endpoint", "10.99.1.2:41641"])?;
    lab.ermine(b, "vpn-b", &["--endpoint", "10.99.2.2:41641"])?;
    let (ip_a, ip_b) = (hs.ip("vpn-a")?, hs.ip("vpn-b")?);
    wait!(30, a.pings(&ip_b, "-c 1 -W 2"), "no data over DERP");
    b.pings(&ip_a, "-i 0.5 -w 25");
    ensure!(a.pings(&ip_b, "-c 5 -W 2"), "DERP stopped carrying data");
    let paths = |to_b: &str, to_a: &str| {
        (
            lab.path_is(a, "vpn-a", "vpn-b", &format!("direct {to_b}")),
            lab.path_is(b, "vpn-b", "vpn-a", &format!("direct {to_a}")),
        )
    };
    let nested = paths(r"10\.77", r"10\.77");
    ensure!(nested == (false, false), "a peer path runs inside the VPN");
    // The real path wins even where the VPN has the better round trip.
    let netem = a.ok("tc qdisc add dev wan1 root handle 1: prio
         tc qdisc add dev wan1 parent 1:3 handle 30: netem delay 20ms
         tc filter add dev wan1 parent 1: protocol ip u32 match ip dport 41641 0xffff flowid 1:3");
    if !netem {
        println!("no netem: round trips stay equal");
    }
    lab.host.sh("nft delete table inet blocked")?;
    let native = || a.ping(&ip_b) && paths(r"10\.99\.2\.2", r"10\.99\.1\.2") == (true, true);
    wait!(90, native(), "peers never took the real path");
    Ok(())
}

/// The same with a tailscaled peer: ermine stays on the real path.
pub(super) fn vpn_ts(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let (a, b) = (internet_host(lab, 1)?, internet_host(lab, 2)?);
    wire_vpn(lab, a, b)?;
    lab.ermine(a, "vpnts-a", &["--endpoint", "10.99.1.2:41641"])?;
    lab.tailscaled(b, "vpnts-b", "userspace-networking", "")?;
    let ip = hs.ip("vpnts-b")?;
    let real = || lab.path_is(a, "vpnts-a", "vpnts-b", r"direct 10\.99\.2\.2");
    wait!(
        60,
        a.ping(&ip) && real(),
        "ermine did not take the real path"
    );
    // 65 s: a whole round of path probes.
    a.pings(&ip, "-i 0.5 -w 65");
    ensure!(real(), "ermine left the real path");
    Ok(())
}

/// tailscaled advertises a route to ermine, and ermine one to tailscaled.
pub(super) fn subnet(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let (a, b) = (internet_host(lab, 1)?, internet_host(lab, 2)?);
    b.sh("ip addr add 10.77.7.1/32 dev lo")?;
    lab.web(b, "10.77.7.1")?;
    let flags = "--netfilter-mode=off --advertise-routes=10.77.7.0/24";
    lab.tailscaled(b, "sub-ts", "ts0", flags)?;
    hs.approve("sub-ts", "10.77.7.0/24")?;
    let c = lan_behind(lab, a)?;
    lab.web(c, "10.77.8.1")?;
    let args = [
        "--endpoint",
        "10.99.1.2:41641",
        "--advertise-routes",
        "10.77.8.0/24",
    ];
    lab.ermine(a, "sub-er", &args)?;
    hs.approve("sub-er", "10.77.8.0/24")?;
    let there = || a.web("http://10.77.7.1:8080/");
    wait!(60, there(), "ermine cannot reach tailscaled's subnet");
    b.sh(&format!("{} set --accept-routes", lab.tailscale("sub-ts")))?;
    wait!(
        60,
        b.web("http://10.77.8.1:8080/"),
        "tailscaled cannot reach ermine's subnet"
    );
    hs.approve("sub-ts", "")?;
    wait!(
        40,
        !there(),
        "tailscaled's subnet still reachable after withdrawal"
    );
    Ok(())
}

/// A LAN client reaches a peer and its route only with --snat-lan.
pub(super) fn snat_lan(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let (a, b) = (internet_host(lab, 1)?, internet_host(lab, 2)?);
    let c = lan_behind(lab, a)?;
    b.sh("ip addr add 10.77.7.1/32 dev lo")?;
    lab.web(b, "10.77.7.1")?;
    let flags = "--netfilter-mode=off --advertise-routes=10.77.7.0/24";
    lab.tailscaled(b, "snat-ts", "ts0", flags)?;
    hs.approve("snat-ts", "10.77.7.0/24")?;
    let ip = hs.ip("snat-ts")?;
    lab.web(b, &ip)?;
    let first = lab.ermine(a, "snat-er", &["--endpoint", "10.99.1.2:41641"])?;
    let (route, peer) = ("http://10.77.7.1:8080/", format!("http://{ip}:8080/"));
    wait!(60, a.web(route), "ermine cannot reach the route");
    ensure!(
        !c.web(route) && !c.web(&peer),
        "the LAN client got through without --snat-lan"
    );
    first.stop();
    lab.ermine(
        a,
        "snat-er2",
        &["--endpoint", "10.99.1.2:41641", "--snat-lan"],
    )?;
    wait!(
        60,
        c.web(route),
        "the LAN client cannot use the route with --snat-lan"
    );
    ensure!(
        c.web(&peer),
        "the LAN client cannot reach the peer with --snat-lan"
    );
    Ok(())
}

/// ermine on a host with IPv6 disabled still carries IPv4.
pub(super) fn no_ipv6(lab: &mut Lab) -> Result {
    let hs = routing_lab(lab, None)?;
    let (a, b) = (internet_host(lab, 1)?, internet_host(lab, 2)?);
    a.sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")?;
    lab.tailscaled(b, "no6-ts", "ts0", "--netfilter-mode=off")?;
    let ip = hs.ip("no6-ts")?;
    lab.web(b, &ip)?;
    lab.ermine(a, "no6-er", &["--endpoint", "10.99.1.2:41641"])?;
    wait!(
        60,
        a.web(&format!("http://{ip}:8080/")),
        "no IPv4 on a host without IPv6"
    );
    ensure!(
        lab.log("no6-er").contains("no IPv6 here"),
        "the host has IPv6"
    );
    Ok(())
}
