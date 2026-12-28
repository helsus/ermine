//! End-to-end tests against a throwaway Headscale, each in its own rootless lab, whose own
//! namespace is "the internet": `e2e CASE|GROUP|all...`.
//!
//! `ERMINE_BIN`, `ERMINE_PREV_BIN`, `HEADSCALE_BIN` and `TAILSCALE_DIR` replace the fresh build,
//! the last release and the pinned downloads. Needs /dev/net/tun, iproute2, nft, ping, openssl,
//! curl and socat; some cases also iptables, wg, tc, ss, dig, iperf3, miniupnpd and upnpc.
mod control;
mod host;
mod interop;
mod portmap;
mod relay;
mod routing;
mod underlay;

use std::path::Path;

use serde_json::{Value, json};

use crate::lab::{self, Lab, Ns, with_lab};
use crate::util::{Result, Run as _, bail, ensure, read, var};
use crate::{headscale, util};

/// `tailscale up` flags for a kernel TUN in a rootless lab.
const TS: &str = "--netfilter-mode=off --accept-dns=false";

/// What a case needs besides ermine and Headscale.
#[derive(Clone, Copy, PartialEq)]
enum Needs {
    Nothing,
    Tailscale,
    Previous,
}
use Needs::{Nothing, Previous, Tailscale};

type Case = fn(&mut Lab) -> Result;

const CASES: &[(&str, Needs, Case)] = &[
    ("policy-revoke", Nothing, control::policy_revoke),
    ("policy-ports", Nothing, control::policy_ports),
    (
        "localapi-unavailable",
        Nothing,
        control::localapi_unavailable,
    ),
    ("instances", Nothing, host::instances),
    ("control-loss", Nothing, control::control_loss),
    ("derp", Nothing, control::derp),
    ("derper-verify", Nothing, control::derper_verify),
    ("no-quad100", Nothing, host::no_quad100),
    ("exit", Nothing, routing::exit),
    ("ipv6", Nothing, control::ipv6),
    ("lookups", Nothing, control::lookups),
    ("ephemeral", Nothing, control::ephemeral),
    ("flash", Nothing, host::flash),
    ("relay-ts-server", Tailscale, relay::ts_server),
    ("relay-ermine-server", Tailscale, relay::ermine_server),
    ("relay-ermine-pair", Tailscale, relay::ermine_pair),
    ("exit-lan", Nothing, |lab| routing::exit_lan(lab, false)),
    ("exit-lan-routed", Nothing, routing::exit_lan_routed),
    ("exit-subnet", Nothing, routing::exit_subnet),
    ("sysctls-external", Nothing, host::sysctls_external),
    ("pinned-slot", Tailscale, host::pinned_slot),
    ("upgrade", Previous, host::upgrade),
    ("firewall-own", Nothing, host::firewall_own),
    ("sd-notify", Nothing, host::sd_notify),
    ("lanes", Nothing, host::lanes),
    ("exit-startup", Nothing, |lab| routing::exit_lan(lab, true)),
    ("exit-startup-ipv6", Nothing, underlay::exit_startup_ipv6),
    ("keenetic-fallback", Nothing, host::keenetic_fallback),
    ("vpn", Nothing, routing::vpn),
    ("vpn-ts", Tailscale, routing::vpn_ts),
    ("subnet", Tailscale, routing::subnet),
    ("snat-lan", Tailscale, routing::snat_lan),
    ("no-ipv6", Tailscale, routing::no_ipv6),
    ("ts-interop", Tailscale, interop::features),
    ("pqc", Tailscale, interop::pqc),
    ("ts-churn", Tailscale, interop::churn),
    ("ts-nat", Tailscale, interop::nat),
    ("portmap", Tailscale, portmap::fake),
    ("portmap-miniupnpd", Tailscale, portmap::miniupnpd),
    ("ts-mesh", Tailscale, interop::mesh),
    ("ts-exit", Tailscale, interop::exit),
    ("ts-stress", Tailscale, interop::stress),
    ("ts-derp", Tailscale, interop::derp),
    ("underlay", Nothing, underlay::failover),
    ("underlay-exclude", Nothing, underlay::exclude),
    ("underlay-ipv6", Nothing, underlay::ipv6),
    ("underlay-soak", Nothing, underlay::soak),
    ("underlay-no-ipv6", Nothing, |lab| {
        underlay::one_family(lab, false)
    }),
    ("underlay-no-ipv4", Nothing, |lab| {
        underlay::one_family(lab, true)
    }),
];

#[rustfmt::skip]
const GROUPS: &[(&str, &[&str])] = &[
    ("relay", &["relay-ts-server", "relay-ermine-server", "relay-ermine-pair"]),
    ("routing", &[
        "exit-lan", "exit-lan-routed", "exit-subnet", "exit-startup", "exit-startup-ipv6", "vpn", "vpn-ts",
        "subnet", "snat-lan", "no-ipv6", "portmap", "portmap-miniupnpd",
    ]),
    ("underlay", &["underlay", "underlay-exclude", "underlay-ipv6", "underlay-no-ipv6", "underlay-no-ipv4"]),
    ("interop", &["ts-interop", "ts-churn", "ts-nat", "ts-mesh", "ts-exit", "ts-stress", "ts-derp"]),
];

fn policy(src: &[&str], dst: &[&str]) -> Value {
    json!({ "acls": [{ "action": "accept", "src": src, "dst": dst }] })
}

/// KEY anywhere in a stats file, or 0.
fn stat(file: &str, key: &str) -> i64 {
    fn find(value: &Value, key: &str) -> Option<i64> {
        let object = value.as_object()?;
        match object.get(key) {
            Some(found) => found.as_i64(),
            None => object.values().find_map(|v| find(v, key)),
        }
    }
    let stats: Value = serde_json::from_str(&read(file)).unwrap_or_default();
    find(&stats, key).unwrap_or(0)
}

/// Headscale on the lab's loopback, for hosts behind the lab namespace.
fn routing_lab(lab: &mut Lab, policy: Option<Value>) -> Result<headscale::Headscale> {
    let options = headscale::Options {
        policy,
        ..headscale::Options::default()
    };
    routing_lab_with(lab, &options)
}

fn routing_lab_with(lab: &mut Lab, options: &headscale::Options) -> Result<headscale::Headscale> {
    lab.host.sh(
        "ip addr add 10.99.0.1/32 dev lo; ip addr add 203.0.113.1/32 dev lo
         sysctl -qw net.ipv4.ip_forward=1",
    )?;
    let hs = lab.headscale_at("10.99.0.1", options)?;
    lab.env.push(("SSL_CERT_FILE".into(), hs.ca()));
    Ok(hs)
}

/// A namespace at 10.99.N.2 behind 10.99.N.1 in the lab namespace.
fn internet_host(lab: &Lab, n: u8) -> Result<Ns> {
    let ns = lab.netns()?;
    lab.link(
        &format!("up{n}"),
        &format!("10.99.{n}.1"),
        ns,
        &format!("wan{n}"),
        &format!("10.99.{n}.2"),
    )?;
    ns.sh(&format!("ip route add default via 10.99.{n}.1"))?;
    Ok(ns)
}

/// Percent of pings lost over SECONDS.
fn loss(from: Ns, to: &str, seconds: i64) -> f64 {
    let out = from.get(&format!("ping -n -q -i 0.2 -w {seconds} {to} || true"));
    let lost = util::find(r"([\d.]+)% packet loss", &out);
    lost.and_then(|l| l.parse().ok()).unwrap_or(100.0)
}

pub(crate) fn run(args: &[String]) -> Result {
    if lab::inside() {
        let name = args.first().map_or("", String::as_str);
        let case = CASES.iter().find(|c| c.0 == name);
        let (_, _, case) = case.ok_or_else(|| format!("no such case: {name}"))?;
        return with_lab(name, case);
    }
    let mut names = Vec::new();
    for arg in args {
        if arg == "all" {
            names.push("headscale");
            // The first release has nothing to upgrade from.
            let first = lab::previous_tag().is_err() && var("ERMINE_PREV_BIN").is_empty();
            if first {
                eprintln!("no earlier release tag: skipping the upgrade cases");
            }
            let cases = CASES.iter().filter(|c| !(first && c.1 == Previous));
            names.extend(cases.map(|c| c.0));
        } else if let Some((_, cases)) = GROUPS.iter().find(|g| g.0 == arg) {
            names.extend(*cases);
        } else if arg == "headscale" || CASES.iter().any(|c| c.0 == arg) {
            names.push(arg);
        } else {
            let known: Vec<_> = CASES.iter().map(|c| c.0).collect();
            let groups: Vec<_> = GROUPS.iter().map(|g| g.0).collect();
            let (known, groups) = (known.join(" "), groups.join(" "));
            bail!("unknown case {arg}; cases: headscale {known}; groups: {groups} all");
        }
    }
    ensure!(!names.is_empty(), "usage: e2e CASE|GROUP|all...");
    let needs = |what| CASES.iter().any(|c| c.1 == what && names.contains(&c.0));
    let ermine = lab::ermine(false)?;
    let headscale = headscale::binary()?;
    let tailscale = if needs(Tailscale) {
        lab::tailscale_dir()?
    } else {
        Path::new("").into()
    };
    let previous = if needs(Previous) {
        lab::previous_ermine()?
    } else {
        Path::new("").into()
    };
    for name in &names {
        println!("== {name}");
        if *name == "headscale" {
            control::headscale(&ermine)?;
        } else {
            lab::unshare(&["e2e", name])?
                .env("ERMINE_BIN", &ermine)
                .env("HEADSCALE_BIN", &headscale)
                .env("TAILSCALE_DIR", &tailscale)
                .env("ERMINE_PREV_BIN", &previous)
                .run()
                .map_err(|_| format!("{name} failed"))?;
        }
    }
    println!("passed: {}", names.join(" "));
    Ok(())
}
