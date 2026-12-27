//! Tailnet benchmark between two rootless network namespaces: throughput, latency, CPU, memory.
//!
//! - `bench-e2e [ermine] [tailscaled] [wireguard]`
//! - `bench-e2e report FILE.jsonl`: Markdown tables of a run
//!
//! Environment:
//! - `BENCH_SECONDS` (10), `BENCH_REPS` (3), `BENCH_WARMUP` (2), `BENCH_PINGS` (3000), `BENCH_OUT`
//! - `BENCH_SCENARIOS` (tcp,udp1200): those of `SCENARIOS`, `udpSIZE[-pSTREAMS][-r]`, churn, or all
//! - `BENCH_MTU` (1280), `BENCH_WORKERS` (1, or auto), `BENCH_ERMINE_ARGS`
//! - `BENCH_SERVER_ARGS`, `BENCH_CLIENT_ARGS`: more ermine options for B alone and for the others
//! - `BENCH_SOCKET_BUFFER` (7340032, what tailscaled forces)
//! - `BENCH_INTERLEAVE` (1): several implementations take turns, one repetition each
//! - `BENCH_PIN`: CPUs of iperf3 and ping; `BENCH_CPU_A` and `BENCH_CPU_B`: of the daemons
//! - `BENCH_UDP_RATE` (0), `BENCH_CONNECTIONS` (5000)
//! - `BENCH_PEERS` (1): clients that load B at once, each in its own namespace (TCP only)
//! - `BENCH_ALLOW_DIRTY=1` accepts uncommitted changes
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{Value, json};

use crate::bench_report::report;
use crate::headscale::{self, Headscale};
use crate::lab::{self, Lab, Ns, Proc, with_lab};
use crate::util::{
    Result, Run as _, append, bail, cmd, ensure, eventually, find, number, pause, read, root,
    sha256, target_dir, var, var_or, wait, which,
};

const SCENARIOS: &[(&str, &str)] = &[
    ("tcp", ""),
    ("tcp-reverse", "-R"),
    ("tcp-p4", "-P 4"),
    ("tcp-p8", "-P 8"),
    ("tcp-bidir", "--bidir"),
    ("tcp-1g", "-b 1G"),
    ("tcp-5g", "-b 5G"),
    // Below the path's capacity, so a retransmit means loss or reordering.
    ("tcp-reverse-200m", "-R -b 200M"),
    ("tcp-reverse-p4", "-R -P 4"),
];
const ALL: &str =
    "tcp,tcp-reverse,tcp-p4,tcp-p8,tcp-bidir,udp64,udp256,udp1200,tcp-1g,tcp-5g,churn";
const IPERF_PORT: u16 = 5201;
const IMPLEMENTATIONS: &[&str] = &["ermine", "tailscaled", "wireguard"];

/// A `/proc` number after KEY.
fn field(text: &str, key: &str) -> i64 {
    let value = find(&format!(r"(?m)^{key}:\s+(\d+)"), text);
    value.and_then(|v| v.parse().ok()).unwrap_or(0)
}

/// A daemon with its network helper.
struct Node {
    ns: Ns,
    pids: Vec<u32>,
    tun: &'static str,
    /// ermine's counters, rewritten every second.
    stats: String,
}

impl Node {
    fn new(lab: &Lab, ns: Ns, daemon: Option<&Proc>, tun: &'static str, side: &str) -> Self {
        let mut pids = Vec::new();
        if let Some(Proc { pid, .. }) = daemon {
            pids.push(*pid);
            let children = read(format!("/proc/{pid}/task/{pid}/children"));
            let children = children.split_whitespace().filter_map(|c| c.parse().ok());
            pids.extend(children.filter(|child: &u32| {
                read(format!("/proc/{child}/cmdline")).contains("--network-helper")
            }));
        }
        let stats = lab.path(&format!("stats-{side}.json"));
        Self {
            ns,
            pids,
            tun,
            stats,
        }
    }

    fn sum(&self, file: &str, value: impl Fn(&str) -> i64) -> i64 {
        let files = self
            .pids
            .iter()
            .map(|pid| read(format!("/proc/{pid}/{file}")));
        files.map(|text| value(&text)).sum()
    }

    fn status(&self, key: &str) -> i64 {
        self.sum("status", |text| field(text, key))
    }

    fn rollup(&self, key: &str) -> i64 {
        self.sum("smaps_rollup", |text| field(text, key))
    }

    /// Clock ticks used.
    fn cpu(&self) -> i64 {
        self.sum("stat", |text| {
            let rest = text.rsplit(") ").next().unwrap_or_default();
            let ticks = rest.split(' ').skip(11).take(2);
            ticks.filter_map(|t| t.parse::<i64>().ok()).sum()
        })
    }

    fn reset_peak(&self) {
        for pid in &self.pids {
            let _ = fs::write(format!("/proc/{pid}/clear_refs"), "5");
        }
    }

    fn alive(&self) -> bool {
        self.pids
            .first()
            .is_none_or(|pid| Path::new(&format!("/proc/{pid}/stat")).exists())
    }

    /// Null without a stats file.
    fn counters(&self) -> Value {
        let mut stats = Value::Null;
        eventually(1, || {
            stats = serde_json::from_str(&read(&self.stats)).unwrap_or_default();
            !stats.is_null() || !Path::new(&self.stats).exists()
        });
        stats
    }

    /// Packets the kernel dropped on a full TUN queue.
    fn tun_drops(&self) -> Option<i64> {
        let links = self.ns.get(&format!("ip -j -s link show dev {}", self.tun));
        let links: Value = serde_json::from_str(&links).ok()?;
        links[0]["stats64"]["tx"]["dropped"].as_i64()
    }

    fn kernel(&self) -> String {
        self.ns
            .get("cat /proc/net/snmp /proc/net/netstat; ip -s link")
    }

    fn socket_buffers(&self, port: u16) -> String {
        let sockets = self.ns.get(&format!("ss -uanm 'sport = :{port}'"));
        let pattern = Regex::new(r"rb(\d+).*?tb(\d+)");
        let pairs = pattern.iter().flat_map(|p| p.captures_iter(&sockets));
        let mut pairs: Vec<_> = pairs.map(|c| format!("{}/{}", &c[1], &c[2])).collect();
        pairs.dedup();
        pairs.join(", ")
    }
}

fn minus(after: Option<i64>, before: Option<i64>) -> Option<i64> {
    Some(after? - before?)
}

/// Round trips in ms from ping's output.
fn rtts(text: &str) -> Vec<f64> {
    let pattern = Regex::new(r"time[=<]([0-9.]+)");
    let found = pattern.iter().flat_map(|p| p.captures_iter(text));
    found.filter_map(|c| c[1].parse().ok()).collect()
}

/// Every sealed packet must have left on the UDP socket, not over DERP.
fn check_direct(before: &[Value; 2], after: &[Value; 2]) -> Result {
    for (me, peer) in [(0, 1), (1, 0)] {
        let delta = |side: usize, key: &str| {
            after[side][key].as_i64().unwrap_or(0) - before[side][key].as_i64().unwrap_or(0)
        };
        let sealed = delta(me, "encrypted");
        let sent = ["udp_sent", "udp_unsent", "deadline_drop"].map(|k| delta(me, k));
        let (sent, opened) = (sent.iter().sum::<i64>(), delta(peer, "decrypted"));
        ensure!(
            sealed > 0 && sent >= sealed && opened > 0,
            "not on the direct path: encrypted {sealed}, sent {sent}, peer decrypted {opened}"
        );
    }
    Ok(())
}

/// One short connection after another.
fn churn(peer: &str, count: u32) -> Result<Value> {
    let start = Instant::now();
    for _ in 0..count {
        let mut stream = TcpStream::connect((peer, 5202))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(b"x")?;
        stream.read_exact(&mut [0])?;
    }
    let rate = f64::from(count) / start.elapsed().as_secs_f64();
    Ok(json!({ "connections_per_second": rate }))
}

/// One iperf3 client per namespace, each with its own server; returns the sums.
fn iperf_all(clients: &[Ns], peer: &str, seconds: u32, options: &str) -> Result<Value> {
    let ends: Vec<_> = thread::scope(|s| {
        let runs: Vec<_> = clients
            .iter()
            .zip(IPERF_PORT..)
            .map(|(ns, port)| {
                s.spawn(move || iperf(*ns, peer, port, seconds, options).map_err(|e| e.to_string()))
            })
            .collect();
        let ends = runs.into_iter().map(|run| {
            run.join()
                .unwrap_or_else(|_| Err("an iperf3 client panicked".to_owned()))
        });
        ends.collect::<std::result::Result<_, _>>()
    })?;
    if let [end] = &ends[..] {
        return Ok(end.clone());
    }
    let mut all = json!({});
    for sum in [
        "sum_sent",
        "sum_received",
        "sum_sent_bidir_reverse",
        "sum_received_bidir_reverse",
    ] {
        for key in ["bytes", "bits_per_second", "retransmits"] {
            let values = ends.iter().filter_map(|end| end[sum][key].as_f64());
            all[sum][key] = values.sum::<f64>().into();
        }
    }
    all["clients"] = ends.into();
    Ok(all)
}

pub(crate) fn iperf(ns: Ns, peer: &str, port: u16, seconds: u32, options: &str) -> Result<Value> {
    let mut command = ns.command("iperf3");
    let out = command
        .args(["-c", peer, "-J", "-t", &seconds.to_string()])
        .args(["-p", &port.to_string()])
        .args(options.split_whitespace())
        .stderr(Stdio::inherit())
        .output()?;
    let out: Value = serde_json::from_slice(&out.stdout)?;
    ensure!(out["error"].is_null(), "iperf3: {}", out["error"]);
    Ok(out["end"].clone())
}

/// iperf3 options of a scenario; none for churn.
fn options(scenario: &str) -> Result<Option<String>> {
    if scenario == "churn" {
        return Ok(None);
    }
    if let Some((_, options)) = SCENARIOS.iter().find(|s| s.0 == scenario) {
        return Ok(Some((*options).to_owned()));
    }
    let size = find(r"^udp(\d+)(-p\d+)?(-r)?$", scenario);
    let size = size.ok_or_else(|| format!("unknown scenario {scenario}"))?;
    let streams = find(r"-p(\d+)", scenario).map_or(String::new(), |n| format!(" -P {n}"));
    let reverse = if scenario.ends_with("-r") { " -R" } else { "" };
    let rate = var_or("BENCH_UDP_RATE", "0");
    Ok(Some(format!("-u -b {rate} -l {size}{streams}{reverse}")))
}

struct Run<'a> {
    implementation: &'a str,
    binary: &'a str,
    /// The address under test.
    peer: &'a str,
    clients: &'a [Ns],
    round: u32,
    reps: u32,
}

impl Run<'_> {
    fn record(row: &Value) -> Result {
        append(Path::new(&var("BENCH_OUT")), &format!("{row}\n"))
    }

    fn metadata(&self, nodes: [&Node; 2]) -> Result {
        let git = |args: &[&str]| cmd!("git", "-C", root()).args(args).text();
        let port = if self.implementation == "wireguard" {
            51820
        } else {
            41641
        };
        let [a, b] = nodes;
        Self::record(&json!({
            "impl": self.implementation, "test": "metadata", "round": self.round,
            "git": git(&["rev-parse", "HEAD"])?.trim(),
            "dirty": !git(&["status", "--porcelain"])?.is_empty(),
            "sha256": if self.binary.is_empty() { String::new() } else { sha256(&fs::read(self.binary)?) },
            "kernel": cmd!("uname", "-a").text()?,
            "mtu": var_or("BENCH_MTU", "1280"), "workers_requested": var_or("BENCH_WORKERS", "1"),
            "affinity_a": var("BENCH_CPU_A"), "affinity_b": var("BENCH_CPU_B"), "pin_tools": var("BENCH_PIN"),
            "peers": self.clients.len(),
            "congestion_control": b.ns.get("sysctl -n net.ipv4.tcp_congestion_control"),
            "socket_buffer_requested": var("BENCH_SOCKET_BUFFER"),
            "socket_buffers_a": a.socket_buffers(port), "socket_buffers_b": b.socket_buffers(port),
            "offloads_a": a.ns.get("ip -details link; ethtool -k veth-a"),
            "offloads_b": b.ns.get("ip -details link; ethtool -k veth-b"),
        }))
    }

    fn all(&self, lab: &Lab, nodes: [&Node; 2]) -> Result {
        let pin = var("BENCH_PIN");
        if !pin.is_empty() {
            let me = std::process::id().to_string();
            cmd!("taskset", "-apc", pin, me).text()?;
        }
        self.metadata(nodes)?;
        let count = var_or("BENCH_PINGS", "3000");
        let idle = cmd!("ping", "-n", "-c", count, "-i", ".002", self.peer).text()?;
        let idle = rtts(&idle);
        let mut scenarios = var_or("BENCH_SCENARIOS", "tcp,udp1200");
        if scenarios == "all" {
            ALL.clone_into(&mut scenarios);
        }
        for scenario in scenarios.split(',') {
            let options = options(scenario)?;
            ensure!(
                self.clients.len() == 1 || scenario.starts_with("tcp"),
                "BENCH_PEERS takes TCP scenarios only"
            );
            let mut servers = Vec::new();
            if options.is_none() {
                servers.push(lab.serve(nodes[1].ns, &["echo", "5202"])?);
            } else {
                for (_, port) in self.clients.iter().zip(IPERF_PORT..) {
                    let port = port.to_string();
                    servers.push(lab.spawn(
                        nodes[1].ns,
                        &["iperf3", "-s", "-p", &port],
                        "iperf",
                        &[],
                    )?);
                }
            }
            pause(0.3);
            let load = |seconds, connections| match &options {
                Some(options) => iperf_all(self.clients, self.peer, seconds, options),
                None => churn(self.peer, connections),
            };
            let warmup = number("BENCH_WARMUP", 2)?;
            if warmup > 0 {
                load(warmup, 500)?;
            }
            for repetition in 0..self.reps {
                let mut row = measure(lab, nodes, self.peer, &load)?;
                row["impl"] = self.implementation.into();
                row["scenario"] = scenario.into();
                let test = ["udp", "churn"]
                    .into_iter()
                    .find(|t| scenario.starts_with(t));
                row["test"] = test.unwrap_or("tcp").into();
                row["repetition"] = (repetition + self.round).into();
                row["rtt_idle"] = idle.clone().into();
                Self::record(&row)?;
            }
            for server in servers {
                server.kill();
            }
        }
        Ok(())
    }
}

/// One repetition of LOAD(seconds, connections).
fn measure(
    lab: &Lab,
    nodes: [&Node; 2],
    peer: &str,
    load: &(impl Fn(u32, u32) -> Result<Value> + Sync),
) -> Result<Value> {
    let (seconds, connections) = (
        number("BENCH_SECONDS", 10)?,
        number("BENCH_CONNECTIONS", 5000)?,
    );
    // Let the stats files catch up.
    pause(1.2);
    for node in nodes {
        node.reset_peak();
    }
    let before = nodes.map(Node::counters);
    let kernel = nodes.map(Node::kernel);
    let drops = nodes.map(Node::tun_drops);
    let rss = nodes.map(|n| n.status("VmRSS"));
    let cpu = nodes.map(Node::cpu);
    let log = lab.path("rtt");
    let mut ping = cmd!("ping", "-n", "-i", ".002", peer)
        .stdout(File::create(&log)?)
        .spawn()?;
    let start = Instant::now();
    let mut peak = rss;
    let end = thread::scope(|s| {
        let loaded = s.spawn(|| load(seconds, connections).map_err(|e| e.to_string()));
        while !loaded.is_finished() {
            let now = nodes.map(|n| n.status("VmRSS"));
            peak = [peak[0].max(now[0]), peak[1].max(now[1])];
            pause(0.05);
        }
        loaded
            .join()
            .unwrap_or_else(|_| Err("the load panicked".to_owned()))
    });
    let wall = start.elapsed().as_secs_f64();
    let used = nodes.map(Node::cpu);
    ping.kill()?;
    ping.wait()?;
    let end = end?;
    ensure!(nodes.iter().all(|n| n.alive()), "a daemon exited");
    let high = nodes.map(|n| n.status("VmHWM"));
    let pss = nodes.map(|n| n.rollup("Pss"));
    let dirty = nodes.map(|n| n.rollup("Private_Dirty"));
    let threads = nodes.map(|n| n.status("Threads"));
    // The send thread's last counts take one more round.
    pause(2.5);
    let after = nodes.map(Node::counters);
    if after.iter().all(Value::is_object) {
        check_direct(&before, &after)?;
    }
    let mut row = json!({
        "seconds": seconds, "wall": wall, "iperf": end, "rtt_load": rtts(&read(&log)),
        // USER_HZ, the same on every Linux architecture we use.
        "clk": 100,
    });
    let dropped = nodes.map(Node::tun_drops);
    let kernel_after = nodes.map(Node::kernel);
    for (i, side) in ["a", "b"].into_iter().enumerate() {
        let mut set = |key: &str, value: Value| row[format!("{key}_{side}")] = value;
        set("cpu", (used[i] - cpu[i]).into());
        set("rss_start_kib", rss[i].into());
        set("rss_peak_kib", peak[i].into());
        set("hwm_kib", high[i].into());
        set("pss_kib", pss[i].into());
        set("private_dirty_kib", dirty[i].into());
        set("threads", threads[i].into());
        set("workers", after[i]["workers"].clone());
        set("stats_before", before[i].clone());
        set("stats", after[i].clone());
        set("tun_tx_dropped", minus(dropped[i], drops[i]).into());
        set("kernel_before", kernel[i].clone().into());
        set("kernel", kernel_after[i].clone().into());
    }
    Ok(row)
}

/// The command prefix that keeps a daemon on its CPUs.
fn pinned(side: &str) -> Vec<String> {
    let cpus = var(&format!("BENCH_CPU_{}", side.to_uppercase()));
    if cpus.is_empty() {
        return Vec::new();
    }
    ["taskset".to_owned(), "-c".to_owned(), cpus].into()
}

fn spawn(lab: &Lab, ns: Ns, side: &str, argv: &[&str], env: &[(&str, &str)]) -> Result<Proc> {
    let mut all = pinned(side);
    all.extend(argv.iter().map(|a| (*a).to_owned()));
    let all: Vec<_> = all.iter().map(String::as_str).collect();
    lab.spawn(ns, &all, side, env)
}

fn ermine(lab: &Lab, hs: &Headscale, ns: Ns, side: &str) -> Result<Proc> {
    let address = match side {
        "a" => "10.99.0.1".to_owned(),
        "b" => "10.99.0.2".to_owned(),
        // c1 and on, see `more_clients`.
        more => format!("10.99.{}.1", &more[1..]),
    };
    let mut args = format!(
        "{} up --server {} --ca-file {} --hostname bench-{side} --endpoint {address}:41641 \
         --mtu {} --socket-buffer {} {}",
        lab.bin.display(),
        hs.url,
        hs.ca(),
        var_or("BENCH_MTU", "1280"),
        var("BENCH_SOCKET_BUFFER"),
        var("BENCH_ERMINE_ARGS")
    );
    for (flag, file) in [
        ("state", format!("state-{side}.json")),
        ("socket", format!("{side}.sock")),
        ("stats-file", format!("stats-{side}.json")),
        ("auth-key-file", format!("key-{side}")),
    ] {
        write!(args, " --{flag} {}", lab.path(&file))?;
    }
    let workers = var_or("BENCH_WORKERS", "1");
    if workers != "auto" {
        write!(args, " --workers {workers}")?;
    }
    let own = match side {
        "b" => "BENCH_SERVER_ARGS",
        _ => "BENCH_CLIENT_ARGS",
    };
    write!(args, " {}", var(own))?;
    spawn(
        lab,
        ns,
        side,
        &args.split_whitespace().collect::<Vec<_>>(),
        &[],
    )
}

fn tailscaled(lab: &Lab, hs: &Headscale, ns: Ns, side: &str) -> Result<Proc> {
    let (dir, ca) = (var("TAILSCALE_DIR"), hs.ca());
    let (daemon, state) = (format!("{dir}/tailscaled"), lab.path(&format!("ts-{side}")));
    let socket = lab.socket(side);
    let (statedir, at) = (format!("--statedir={state}"), format!("--socket={socket}"));
    let mut argv = lab::OWN_SYSFS.to_vec();
    argv.extend([&*daemon, "--tun=ts0", "--port=41641", &statedir, &at]);
    let env = [("SSL_CERT_FILE", &*ca), ("TS_NO_LOGS_NO_SUPPORT", "true")];
    let daemon = spawn(lab, ns, side, &argv, &env)?;
    eventually(10, || Path::new(&socket).exists());
    let key = read(lab.path(&format!("key-{side}")));
    ns.sh(&format!(
        "{} up --login-server={} --auth-key={} --hostname=bench-{side} --timeout=30s \
            --netfilter-mode=off --accept-dns=false
         ip link set ts0 mtu {}",
        lab.tailscale(side),
        hs.url,
        key.trim(),
        var_or("BENCH_MTU", "1280")
    ))?;
    Ok(daemon)
}

/// Clients c1 and on, each on its own link to B, which routes them to Headscale.
fn more_clients(lab: &Lab, b: Ns) -> Result<Vec<Ns>> {
    let mut clients = Vec::new();
    for n in 1..number("BENCH_PEERS", 1)? {
        let ns = lab.netns()?;
        b.sh(&format!(
            "ip link add veth-c{n} type veth peer name veth-c; ip link set veth-c netns {}
             ip link set veth-c{n} up; ip route add 10.99.{n}.1 dev veth-c{n} src 10.99.0.2
             sysctl -qw net.ipv4.ip_forward=1",
            ns.0
        ))?;
        ns.sh(&format!(
            "ip addr add 10.99.{n}.1/32 dev veth-c; ip link set veth-c up
             ip route add 10.99.0.0/24 dev veth-c src 10.99.{n}.1"
        ))?;
        b.sh("sysctl -qw net.ipv4.conf.all.proxy_arp=1")?;
        lab.host
            .sh(&format!("ip route add 10.99.{n}.1 via 10.99.0.2"))?;
        clients.push(ns);
    }
    Ok(clients)
}

/// Kernel `WireGuard` at 100.127.0.1 and .2.
fn wireguard(lab: &Lab, nodes: [Ns; 2]) -> Result {
    let public = [lab.wg_key("wg-a")?, lab.wg_key("wg-b")?];
    for (ns, file, me, peer) in [(nodes[0], "wg-a", 1, 2), (nodes[1], "wg-b", 2, 1)] {
        ns.sh(&format!(
            "ip link add wg0 type wireguard
             wg set wg0 listen-port 51820 private-key {} peer {} endpoint 10.99.0.{peer}:51820 \
                allowed-ips 100.127.0.{peer}/32
             ip addr add 100.127.0.{me}/32 peer 100.127.0.{peer}/32 dev wg0
             ip link set wg0 mtu {} up",
            lab.path(file),
            public[peer - 1],
            var_or("BENCH_MTU", "1280")
        ))?;
    }
    Ok(())
}

fn reachable(from: Ns, peer: &str) -> Result {
    wait!(30, from.ping(peer), "{peer} never became reachable");
    pause(1.0);
    Ok(())
}

fn round(lab: &mut Lab, run: &mut Run, b: Ns) -> Result {
    let a = lab.host;
    let mut sides = vec!["a".to_owned()];
    sides.extend((1..run.clients.len()).map(|n| format!("c{n}")));
    if run.implementation == "wireguard" {
        wireguard(lab, [a, b])?;
        run.peer = "100.127.0.2";
        reachable(a, run.peer)?;
        let nodes = [a, b].map(|ns| Node::new(lab, ns, None, "wg0", "none"));
        run.all(lab, [&nodes[0], &nodes[1]])?;
        for ns in [a, b] {
            ns.sh("ip link del wg0")?;
        }
        return Ok(());
    }
    lab.stop_headscale();
    let _ = fs::remove_dir_all(lab.path("hs"));
    let hs = lab.headscale(None)?;
    for side in sides.iter().map(|s| &**s).chain(["b"]) {
        for old in [format!("state-{side}.json"), format!("stats-{side}.json")] {
            let _ = fs::remove_file(lab.path(&old));
        }
        let _ = fs::remove_dir_all(lab.path(&format!("ts-{side}")));
        hs.key_file(Path::new(&lab.path(&format!("key-{side}"))))?;
    }
    let stock = run.implementation == "tailscaled";
    let daemon_b = if stock {
        tailscaled(lab, &hs, b, "b")?
    } else {
        ermine(lab, &hs, b, "b")?
    };
    let ip = hs.ip("bench-b")?;
    let daemon_a = if stock {
        tailscaled(lab, &hs, a, "a")?
    } else {
        ermine(lab, &hs, a, "a")?
    };
    let mut daemons = Vec::new();
    for (ns, side) in run.clients.iter().zip(&sides).skip(1) {
        daemons.push(if stock {
            tailscaled(lab, &hs, *ns, side)?
        } else {
            ermine(lab, &hs, *ns, side)?
        });
    }
    if stock {
        for (ns, side) in run.clients.iter().zip(&sides) {
            let ping = format!(
                "{} ping -c 1 {ip} | grep -q 'via 10.99.0.2:'",
                lab.tailscale(side)
            );
            wait!(30, ns.ok(&ping), "tailscaled found no direct path");
        }
    }
    for ns in run.clients {
        reachable(*ns, &ip)?;
    }
    let tun = if stock { "ts0" } else { "ermine0" };
    let node_a = Node::new(lab, a, Some(&daemon_a), tun, "a");
    let node_b = Node::new(lab, b, Some(&daemon_b), tun, "b");
    let run = Run { peer: &ip, ..*run };
    run.all(lab, [&node_a, &node_b])?;
    for daemon in daemons {
        daemon.stop();
    }
    daemon_a.stop();
    daemon_b.stop();
    Ok(())
}

fn inner(lab: &mut Lab, implementations: &[String]) -> Result {
    let b = lab.pair()?;
    let mut clients = vec![lab.host];
    clients.extend(more_clients(lab, b)?);
    ensure!(
        clients.len() == 1 || !implementations.iter().any(|i| i == "wireguard"),
        "BENCH_PEERS does not take wireguard"
    );
    let reps = number("BENCH_REPS", 3)?;
    let interleave = implementations.len() > 1 && var_or("BENCH_INTERLEAVE", "1") == "1";
    let (rounds, reps) = if interleave { (reps, 1) } else { (1, reps) };
    for number in 1..=rounds {
        for implementation in implementations {
            eprintln!("== {implementation}, round {number}");
            let binary = match &**implementation {
                "ermine" => lab.bin.display().to_string(),
                "tailscaled" => format!("{}/tailscaled", var("TAILSCALE_DIR")),
                _ => String::new(),
            };
            let mut run = Run {
                implementation,
                binary: &binary,
                peer: "",
                clients: &clients,
                round: number,
                reps,
            };
            round(lab, &mut run, b)?;
        }
    }
    Ok(())
}

pub(crate) fn run(args: &[String]) -> Result {
    if let [command, file] = args
        && command == "report"
    {
        print!("{}", report(&read(file))?);
        return Ok(());
    }
    if lab::inside() {
        return with_lab("bench", |lab| inner(lab, args));
    }
    let mut names: Vec<_> = args.iter().map(String::as_str).collect();
    if names.is_empty() {
        names = IMPLEMENTATIONS.to_vec();
    }
    if let Some(bad) = names.iter().find(|n| !IMPLEMENTATIONS.contains(n)) {
        bail!(
            "cannot benchmark {bad}; one of: {}",
            IMPLEMENTATIONS.join(" ")
        );
    }
    if !cmd!("git", "-C", root(), "status", "--porcelain")
        .text()?
        .is_empty()
    {
        ensure!(
            var("BENCH_ALLOW_DIRTY") == "1",
            "dirty tree; commit or set BENCH_ALLOW_DIRTY=1"
        );
    }
    ensure!(
        !names.contains(&"wireguard") || which("wg"),
        "wg (wireguard-tools) is required"
    );
    let time = cmd!("date", "+%Y%m%d-%H%M%S").text()?;
    let default = target_dir().join(format!("bench/e2e-{}.jsonl", time.trim()));
    let out = PathBuf::from(var_or("BENCH_OUT", &default.display().to_string()));
    if let Some(dir) = out.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(&out, "")?;
    let mut lab = lab::unshare(&[&["bench-e2e"], &names[..]].concat())?;
    lab.env("HEADSCALE_BIN", headscale::binary()?)
        .env("BENCH_OUT", &out)
        .env(
            "BENCH_SOCKET_BUFFER",
            var_or("BENCH_SOCKET_BUFFER", "7340032"),
        );
    if names.contains(&"ermine") {
        lab.env("ERMINE_BIN", lab::ermine(true)?);
    }
    if names.contains(&"tailscaled") {
        lab.env("TAILSCALE_DIR", lab::tailscale_dir()?);
    }
    lab.run()?;
    print!("{}", report(&read(&out))?);
    println!("\nResults: {}", out.display());
    Ok(())
}
