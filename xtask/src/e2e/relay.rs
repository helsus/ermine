//! Peer relays: two hosts that reach each other only through the lab namespace.
use std::thread;
use std::time::Instant;

use serde_json::{Value, json};

use super::{policy, routing_lab};
use crate::headscale::Headscale;
use crate::lab::{Lab, Ns, find_peer};
use crate::util::{Result, ensure, number, pause, wait};

const UP: &str = "--accept-dns=false --reset";
const USERSPACE: &str = "userspace-networking";

fn relay_lab(lab: &mut Lab) -> Result<(Headscale, Ns, Ns)> {
    let mut policy = policy(&["*"], &["*:*"]);
    let app = json!({ "tailscale.com/cap/relay": [{}] });
    policy["grants"] = json!([{ "src": ["*"], "dst": ["*"], "app": app }]);
    let hs = routing_lab(lab, Some(policy))?;
    let (a, b) = (super::internet_host(lab, 1)?, super::internet_host(lab, 2)?);
    lab.host.sh("nft add table inet relaytest
         nft add chain inet relaytest isolate '{ type filter hook forward priority 0; }'
         nft add rule inet relaytest isolate iifname up1 oifname up2 drop
         nft add rule inet relaytest isolate iifname up2 oifname up1 drop")?;
    Ok((hs, a, b))
}

/// Sends TRAFFIC every STEP seconds for `ERMINE_RELAY_HOLD` seconds, and fails once `on_relay`
/// is false.
fn hold(on_relay: impl Fn() -> bool, traffic: impl Fn(), step: f64) -> Result {
    let seconds = number("ERMINE_RELAY_HOLD", 300)?;
    let sent = || {
        traffic();
        on_relay()
    };
    wait!(30, sent(), "never on the relay");
    let start = Instant::now();
    while start.elapsed().as_secs() < seconds {
        traffic();
        ensure!(
            on_relay(),
            "fell off the relay after {} s",
            start.elapsed().as_secs()
        );
        pause(step);
    }
    Ok(())
}

fn ts_on_relay(lab: &Lab, ns: Ns, name: &str, peer: &str) -> bool {
    let status = ns.get(&format!("{} status --json", lab.tailscale(name)));
    let status: Value = serde_json::from_str(&status).unwrap_or_default();
    let relay = &find_peer(&status, peer)["PeerRelay"];
    relay.as_str().is_some_and(|r| !r.is_empty())
}

/// Whether a disco ping from tailscaled NAME is answered over a peer relay.
fn ts_pong(lab: &Lab, ns: Ns, name: &str, target: &str) -> bool {
    let ping = format!("{} ping -c 1 --timeout 3s {target}", lab.tailscale(name));
    ns.get(&format!("{ping} || true")).contains("vni:")
}

fn ts_relay(lab: &Lab) -> Result {
    lab.tailscaled(lab.host, "srv", USERSPACE, UP)?;
    lab.host.sh(&format!(
        "{} set --relay-server-port=40000",
        lab.tailscale("srv")
    ))?;
    Ok(())
}

fn on_relay(lab: &Lab, ns: Ns, name: &str, peer: &str) -> bool {
    lab.path_is(ns, name, peer, "peer-relay")
}

/// ermine and tailscaled through tailscaled.
pub(super) fn ts_server(lab: &mut Lab) -> Result {
    let (hs, a, b) = relay_lab(lab)?;
    ts_relay(lab)?;
    lab.ermine(a, "era", &["--endpoint", "10.99.1.2:41641"])?;
    lab.tailscaled(b, "tsb", USERSPACE, UP)?;
    let (ip_a, ip_b) = (hs.ip("era")?, hs.ip("tsb")?);
    wait!(
        160,
        ts_pong(lab, b, "tsb", &ip_a),
        "tsb never reached era over the relay"
    );
    ensure!(
        a.pings(&ip_b, "-c 5 -W 2"),
        "no data from era to tsb over the relay"
    );
    ensure!(
        on_relay(lab, a, "era", "tsb"),
        "era does not report a peer relay path"
    );
    let both = || on_relay(lab, a, "era", "tsb") && ts_on_relay(lab, b, "tsb", "era");
    hold(both, || _ = a.pings(&ip_b, "-c 5 -i 0.2 -W 1"), 5.0)?;
    let metrics = lab.ask(a, "era", "metrics");
    for way in ["inbound", "outbound"] {
        let bytes = format!("tailscaled_{way}_bytes_total{{path=\"peer_relay_ipv4\"}} ");
        let counted = (metrics.lines()).any(|l| l.strip_prefix(&bytes).is_some_and(|n| n != "0"));
        ensure!(counted, "no {way} bytes on the relay:\n{metrics}");
    }
    Ok(())
}

/// Two tailscaled through ermine.
pub(super) fn ermine_server(lab: &mut Lab) -> Result {
    let (hs, a, b) = relay_lab(lab)?;
    let args = [
        "--endpoint",
        "10.99.0.1:41641",
        "--relay-server-port",
        "40000",
    ];
    lab.ermine(lab.host, "srv", &args)?;
    lab.tailscaled(a, "tsa", USERSPACE, UP)?;
    lab.tailscaled(b, "tsb", USERSPACE, UP)?;
    let (ip_a, ip_b) = (hs.ip("tsa")?, hs.ip("tsb")?);
    wait!(
        160,
        ts_pong(lab, a, "tsa", &ip_b),
        "tsa never reached tsb over the relay"
    );
    let both = || ts_on_relay(lab, a, "tsa", "tsb") && ts_on_relay(lab, b, "tsb", "tsa");
    // Kernel ICMP never enters a userspace tailnet.
    let tsmp = |ns: Ns, name: &str, ip: &str| {
        ns.ok(&format!(
            "{} ping --tsmp -c 1 --timeout 2s {ip}",
            lab.tailscale(name)
        ))
    };
    let traffic = || {
        thread::scope(|s| {
            s.spawn(|| tsmp(a, "tsa", &ip_b));
            s.spawn(|| tsmp(b, "tsb", &ip_a));
        });
    };
    hold(both, traffic, 5.0)
}

/// Two ermine through tailscaled.
pub(super) fn ermine_pair(lab: &mut Lab) -> Result {
    let (hs, a, b) = relay_lab(lab)?;
    ts_relay(lab)?;
    lab.ermine(a, "era", &["--endpoint", "10.99.1.2:41641"])?;
    lab.ermine(b, "erb", &["--endpoint", "10.99.2.2:41641"])?;
    let (ip_a, ip_b) = (hs.ip("era")?, hs.ip("erb")?);
    let both = || on_relay(lab, a, "era", "erb") && on_relay(lab, b, "erb", "era");
    // DERP carries the pings too: they count only while the relay stays the path.
    let passes =
        || a.ping(&ip_b) && b.ping(&ip_a) && both() && a.pings(&ip_b, "-c 5 -W 2") && both();
    wait!(120, passes(), "era and erb never used the relay");
    hold(both, || _ = a.pings(&ip_b, "-c 5 -i 0.2 -W 1"), 5.0)?;
    // CLI pings alone, as a monitoring script sends, count as activity.
    let traffic = || {
        thread::scope(|s| {
            s.spawn(|| lab.ask(a, "era", &format!("ping -c 1 {ip_b}")));
            s.spawn(|| lab.ask(b, "erb", &format!("ping -c 1 {ip_a}")));
        });
    };
    hold(both, traffic, 30.0)
}
