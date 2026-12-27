//! `lab test NAME [CASE...]`: regression tests of routing and exit nodes on a machine of `lab.env`.
//!
//! This process builds Ermine, locks the machine and restores it at the end, also after Ctrl-C.
//! A child runs the cases in a network lab with Headscale, two exit nodes and their internet. The
//! machine reaches the lab through ports of this host, so only the tunnel of the LAN device needs
//! root. `ERMINE_LAB_BIN` replaces the build for the machine, `ERMINE_BIN` the one for this host.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::IsTerminal as _;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{DumpableBehavior, Pid, Signal, kill_process, set_dumpable_behavior};
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

use crate::bench::iperf;
use crate::hardware::Lab as Machine;
use crate::headscale::{Headscale, Options};
use crate::lab::{self, Lab, Ns, find_peer, path_of, with_lab};
use crate::util::{
    Result, Run as _, TempDir, bail, catch_signals, cmd, ensure, eventually, find, lock, matches,
    pause, read, sh, stopped, var, wait, which,
};
use crate::{build, headscale, package};

const LOCK: &str = "/tmp/ermine-lab.lock";
/// Ports of this host that the machine uses. TCP: control server and relays. UDP: STUN of the near
/// and the far relay, and the nodes. Both: iperf3.
const PORT: u16 = 47100;
const IPERF: u16 = PORT + 9;
const NODES: [&str; 3] = ["exit-a", "exit-b", "client"];
/// The LAN device and its tunnel to the router.
const MAC: &str = "02:00:5e:00:53:01";
const TUNNEL: &str = "4711";
/// Internet hosts behind the exit nodes. The first name server is silent.
const WEB: &str = "198.18.77.2";
const DNS: [&str; 2] = ["198.18.77.53", "198.18.77.54"];
/// The least share of the older version's throughput.
const SHARE: f64 = 0.85;

/// What a case needs besides the machine.
#[derive(Clone, Copy, PartialEq)]
enum Needs {
    Nothing,
    /// A user of the exit nodes: the LAN device, or curl on the machine.
    User,
    /// One with IPv6.
    Ipv6,
    LanDevice,
    Entware,
}

type Case = fn(&Test) -> Result;

const CASES: &[(&str, Needs, Case)] = &[
    ("exit-ipv6", Needs::Ipv6, exit_ipv6),
    ("exit-refuses-ipv6", Needs::Ipv6, exit_refuses),
    ("exit-drops-ipv6", Needs::Ipv6, exit_drops),
    ("recovery", Needs::Ipv6, recovery),
    ("restart", Needs::User, restart),
    ("move", Needs::LanDevice, move_device),
    ("firewall", Needs::LanDevice, firewall),
    ("dns", Needs::User, dns),
    ("relay", Needs::Nothing, relay),
    ("path", Needs::User, path),
    ("throughput", Needs::Nothing, throughput),
    ("package", Needs::Entware, package_life),
];

/// The machine's `NAME=VALUE` lines.
fn facts(text: &str) -> BTreeMap<&str, Vec<&str>> {
    let mut facts = BTreeMap::<_, Vec<_>>::new();
    for (name, value) in text.lines().filter_map(|line| line.split_once('=')) {
        facts.entry(name).or_default().push(value);
    }
    facts
}

/// The exit code and seconds that `fetch` prints.
fn parse_fetch(text: &str) -> Option<(i32, f64)> {
    let (seconds, code) = text.trim().split_once(' ')?;
    Some((code.trim().parse().ok()?, seconds.parse().ok()?))
}

/// Whether VALUE is good, and a line about it. Times have an upper limit, rates a lower one.
fn judge(what: &str, value: f64, limit: f64, unit: &str) -> (bool, String) {
    if unit != "s" {
        let line = format!("{what}: {value:.0} {unit}, at least {limit:.0}");
        (value > 0.0 && value >= limit, line)
    } else if value.is_finite() {
        (
            value <= limit,
            format!("{what}: {value:.1} s, at most {limit}"),
        )
    } else {
        (false, format!("{what}: not within {limit} s"))
    }
}

/// The machine over one SSH connection, whose socket is in `dir`.
struct Remote<'a> {
    machine: &'a Machine,
    dir: &'a Path,
}

impl Remote<'_> {
    fn ssh(&self, line: &str) -> Result<Command> {
        let path = format!("ControlPath={}", self.dir.join("ssh").display());
        let options = ["ControlMaster=auto", &path, "ControlPersist=yes"];
        let options = options.map(|option| ["-o", option]).concat();
        let alive = ["-o", "ServerAliveInterval=15"];
        let mut ssh = self.machine.ssh(&[options, alive.to_vec()].concat())?;
        ssh.arg(line);
        Ok(ssh)
    }

    /// Runs machine.sh, which may not be on the machine yet.
    fn script(&self, args: &str) -> Result<Command> {
        let mut ssh = self.ssh(&format!("sh -s {args}"))?;
        ssh.stdin(File::open(self.dir.join("machine.sh"))?);
        Ok(ssh)
    }

    fn upload(&self, from: &Path, name: &str) -> Result {
        let file = File::open(from).map_err(|e| format!("{}: {e}", from.display()))?;
        self.ssh(&format!("cat >{LOCK}/{name} && chmod 700 {LOCK}/{name}"))?
            .stdin(file)
            .run()
    }

    fn clean(&self, owner: &str) -> Result {
        println!("== cleaning up");
        for _ in 0..3 {
            match self.script(&format!("clean '{owner}'"))?.status()?.code() {
                Some(0) => return Ok(()),
                // No connection.
                Some(255) => pause(5.0),
                _ => bail!("the machine did not confirm that it is as it was before"),
            }
        }
        bail!("cannot connect; the machine cleans up by itself in about 5 minutes")
    }

    /// Runs the cases and sends heartbeats: without them the machine cleans up by itself.
    fn supervise(&self, cases: &mut Command) -> Result {
        let mut child = cases.spawn()?;
        let pid = Pid::from_child(&child);
        let (mut heard, mut lost) = (Instant::now(), false);
        loop {
            if let Some(status) = child.try_wait()? {
                ensure!(!stopped(), "interrupted");
                ensure!(!lost, "lost the connection");
                ensure!(status.success(), "a case failed");
                return Ok(());
            }
            if stopped() || lost {
                let _ = kill_process(pid, Signal::TERM);
            } else if heard.elapsed() > Duration::from_secs(20) {
                let mut beat = self.ssh(&format!("sh {LOCK}/machine.sh beat"))?;
                // sudo may be asking for a password.
                lost = !beat.stdin(Stdio::null()).ok();
                heard = Instant::now();
            }
            pause(0.5);
        }
    }

    fn test(&self, name: &str, cases: &[&str]) -> Result {
        let text = self.script("probe")?.text()?;
        let facts = facts(&text);
        let fact = |name: &str| facts.get(name).map_or("", |v| v[0]);
        let refuse = facts.get("refuse").map_or_default(|v| v.join(", "));
        ensure!(refuse.is_empty(), "{name} cannot run the tests: {refuse}");
        let local = Some(&*self.machine.local).filter(|l| !l.is_empty());
        let host = local.unwrap_or(fact("client").trim_start_matches("::ffff:"));
        let ours = |ip: Ipv4Addr| UdpSocket::bind((ip, 0)).is_ok();
        ensure!(
            host.parse().is_ok_and(ours),
            "{host} is not an IPv4 address of this host: set {}_LOCAL in lab.env",
            name.to_uppercase()
        );

        println!("== building");
        let arch = fact("arch");
        let mut new = PathBuf::from(var("ERMINE_LAB_BIN"));
        if new.as_os_str().is_empty() {
            new = build::build(arch, &[])?;
        }
        let mut files = vec![(new.clone(), "ermine-new")];
        let mut flags = vec![fact("server")];
        let known = ["keenetic", "entware", "curl"];
        flags.extend(known.into_iter().filter(|flag| !fact(flag).is_empty()));
        if !self.machine.old.is_empty() {
            flags.push("old");
            let mut old = self.machine.old_file();
            if old.extension().is_some_and(|e| e == "ipk") {
                flags.push("old-package");
                files.push((old.clone(), "old.ipk"));
                let binary = self.dir.join("old");
                sh(r#"tar -xOf "$0" ./data.tar.gz | tar -xzO ./opt/sbin/ermine >"$1""#)
                    .args([&old, &binary])
                    .run()?;
                old = binary;
            }
            files.push((old, "ermine-old"));
        }
        if cases.contains(&"package") && flags.contains(&"entware") {
            let package = package::package(
                arch,
                &package::workspace_version()?,
                Some(&new.display().to_string()),
                self.dir,
            )?;
            files.push((package, "new.ipk"));
        }
        files.push((self.dir.join("machine.sh"), "machine.sh"));
        let mut child = cmd!(std::env::current_exe()?, "lab-cases", self.dir, host);
        child
            .arg(flags.join(","))
            .args(cases)
            .env("ERMINE_LAB", "1")
            .env("ERMINE_BIN", lab::ermine(true)?)
            .env("HEADSCALE_BIN", headscale::binary()?)
            .env("NO_PROXY", "*")
            .env("no_proxy", "*");

        let us = read("/proc/sys/kernel/hostname");
        let (user, us, run) = (var("USER"), us.trim(), std::process::id());
        let owner = format!("{user}@{us}, just lab test, {run}");
        self.script(&format!("lock '{owner}'"))?.run()?;
        let uploaded = files
            .iter()
            .try_for_each(|(from, to)| self.upload(from, to));
        let result = uploaded.and_then(|()| self.supervise(&mut child));
        let cleaned = self.clean(&owner).inspect_err(|e| eprintln!("{e}"));
        result.and(cleaned)
    }
}

/// Runs CASES, all if there are none, on the machine NAME.
pub(crate) fn test(name: &str, machine: &Machine, cases: &[String]) -> Result {
    let known: Vec<_> = CASES.iter().map(|c| c.0).collect();
    if let Some(case) = cases.iter().find(|case| !known.contains(&&***case)) {
        bail!("unknown case {case}; cases: {}", known.join(" "));
    }
    let wanted = |case: &&str| cases.is_empty() || cases.iter().any(|c| c == case);
    let cases: Vec<_> = known.into_iter().filter(wanted).collect();
    for tool in ["curl", "ip", "iperf3", "openssl", "socat", "unshare"] {
        ensure!(which(tool), "{tool} is not installed here");
    }
    catch_signals()?;
    let dir = TempDir::new("lab")?;
    fs::write(dir.join("machine.sh"), include_str!("machine.sh"))?;
    let remote = Remote {
        machine,
        dir: dir.path(),
    };
    let result = remote.test(name, &cases);
    let socket = dir.join("ssh").display().to_string();
    machine.ssh(&["-O", "exit", "-S", &socket])?.ok();
    result
}

/// Moves this single-threaded process into new user, network and mount namespaces. Its sockets stay
/// with the host.
fn enter() -> Result {
    let ours = fs::read_link("/proc/self/ns/net")?;
    let mut holder = cmd!("unshare", "--user", "--map-root-user", "--net", "--mount")
        .args(["sleep", "infinity"])
        .spawn()?;
    let proc = format!("/proc/{}", holder.id());
    let ready = eventually(10, || {
        read(format!("{proc}/comm")).trim() == "sleep"
            && fs::read_link(format!("{proc}/ns/net")).is_ok_and(|n| n != ours)
    });
    let kinds = [
        ("user", LinkNameSpaceType::User),
        ("net", LinkNameSpaceType::Network),
        ("mnt", LinkNameSpaceType::Mount),
    ];
    let spaces = kinds.map(|(name, kind)| (File::open(format!("{proc}/ns/{name}")), kind));
    holder.kill()?;
    holder.wait()?;
    ensure!(ready, "no user namespaces: see docs/build.md");
    for (space, kind) in spaces {
        move_into_link_name_space(space?.as_fd(), Some(kind))?;
    }
    // The change of user cleared it, and children need our /proc/PID/exe.
    Ok(set_dumpable_behavior(DumpableBehavior::Dumpable)?)
}

/// Joins each connection to LISTENER with one to TO.
fn join_tcp(listener: TcpListener, to: SocketAddr) {
    let pipe = |mut from: TcpStream, mut to: TcpStream| {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(std::net::Shutdown::Both);
    };
    let join = move |outside: TcpStream| -> std::io::Result<()> {
        let inside = TcpStream::connect(to)?;
        let (from, back) = (outside.try_clone()?, inside.try_clone()?);
        thread::spawn(move || pipe(from, inside));
        pipe(back, outside);
        Ok(())
    };
    thread::spawn(move || {
        for outside in listener.incoming().flatten() {
            thread::spawn(move || join(outside));
        }
    });
}

/// Joins the machine, which sends to OUTSIDE, with the node at TO while the result is true.
fn join_udp(outside: UdpSocket, to: &str) -> Result<Arc<AtomicBool>> {
    let inside = UdpSocket::bind("0.0.0.0:0")?;
    inside.connect(to)?;
    let sockets = Arc::new((outside, inside, Mutex::new(None)));
    let open = Arc::new(AtomicBool::new(true));
    for inward in [true, false] {
        let (sockets, open) = (Arc::clone(&sockets), Arc::clone(&open));
        thread::spawn(move || {
            let (outside, inside, machine) = &*sockets;
            let mut buffer = [0; 2048];
            // An ICMP error counts as a lost datagram.
            let mut pass = || -> std::io::Result<()> {
                if inward {
                    let (n, from) = outside.recv_from(&mut buffer)?;
                    *lock(machine) = Some(from);
                    if open.load(Relaxed) {
                        inside.send(&buffer[..n])?;
                    }
                } else {
                    let n = inside.recv(&mut buffer)?;
                    let to = lock(machine).filter(|_| open.load(Relaxed));
                    if let Some(to) = to {
                        outside.send_to(&buffer[..n], to)?;
                    }
                }
                Ok(())
            };
            loop {
                let _ = pass();
            }
        });
    }
    Ok(open)
}

/// Answers STUN requests after DELAY.
fn stun(socket: UdpSocket, delay: f64) {
    thread::spawn(move || {
        let mut buffer = [0; 1500];
        loop {
            if let Ok((n, SocketAddr::V4(from))) = socket.recv_from(&mut buffer)
                && let Some(reply) = stun_reply(&buffer[..n], *from.ip(), from.port())
            {
                pause(delay);
                let _ = socket.send_to(&reply, from);
            }
        }
    });
}

/// A binding response with XOR-MAPPED-ADDRESS.
fn stun_reply(request: &[u8], ip: Ipv4Addr, port: u16) -> Option<Vec<u8>> {
    const MAGIC: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
    let head = request.get(..20)?;
    if head[..2] != [0, 1] || head[4..8] != MAGIC {
        return None;
    }
    let mut reply = [&[1, 1, 0, 12], &head[4..], &[0, 0x20, 0, 8, 0, 1]].concat();
    let address = [&port.to_be_bytes()[..], &ip.octets()].concat();
    let mask = MAGIC[..2].iter().chain(&MAGIC);
    reply.extend(address.iter().zip(mask).map(|(a, m)| a ^ m));
    Some(reply)
}

/// Starts this host's end of the tunnel to the router's LAN, as root for its GRE socket. It ends
/// when the result is dropped, or with this process.
fn tunnel(router: &str, socket: &Path) -> Result<Child> {
    if !cmd!("sudo", "-n", "true").ok() {
        ensure!(std::io::stdin().is_terminal(), "sudo needs a password");
        println!("The tunnel to the router's LAN needs a socket of root:");
        cmd!("sudo", "-v").run()?;
    }
    let mut helper = cmd!("sudo", "-n", "--", std::env::current_exe()?);
    helper.args(["serve", "eoip", router, TUNNEL]).arg(socket);
    let helper = helper.stdin(Stdio::piped()).spawn()?;
    wait!(10, socket.exists(), "the tunnel did not start");
    Ok(helper)
}

/// `lab-cases DIR HOST FLAGS CASE...`, in this host's network at first.
pub(crate) fn run(args: &[String]) -> Result {
    let [dir, host, flags, cases @ ..] = args else {
        bail!("`lab test` starts this");
    };
    catch_signals()?;
    let flags: Vec<_> = flags.split(',').map(str::to_owned).collect();
    let chosen = |case: &&(&str, Needs, Case)| cases.iter().any(|name| name == case.0);
    let cases: Vec<_> = CASES.iter().filter(chosen).collect();
    let user = [Needs::User, Needs::Ipv6, Needs::LanDevice];
    let used = cases.iter().any(|case| user.contains(&case.1));

    let listener = TcpListener::bind((&**host, PORT))?;
    let udp = (PORT..PORT + 5).map(|port| UdpSocket::bind((&**host, port)));
    let udp = udp.collect::<std::io::Result<Vec<_>>>()?;
    let mut iperf = cmd!("iperf3", "-s", "-B", host, "-p", IPERF.to_string());
    let mut iperf = iperf.stdout(Stdio::null()).spawn()?;
    let mut lan = if !used {
        Err("not needed".to_owned())
    } else if !flags.iter().any(|f| f == "keenetic") {
        Err("needs KeeneticOS".into())
    } else {
        tunnel(&flags[0], &Path::new(dir).join("lan")).map_err(|e| e.to_string())
    };
    enter().inspect_err(|_| drop(iperf.kill()))?;

    let mut rows = Vec::new();
    let result = with_lab("lab-test", |lab| {
        let mut test = Test::new(lab, dir, host, flags, (listener, udp))?;
        let device = lan.as_mut().map_err(std::mem::take);
        test.lan = device.and_then(|_| test.lan_device().map_err(|e| e.to_string()));
        if used && let Err(why) = &test.lan {
            println!("no LAN device: {why}");
            test.machine("guard")?;
        } else if used {
            let log = |_: &_| eprintln!("{}", test.machine("log").unwrap_or_default());
            test.policies().inspect_err(log)?;
        }
        for (name, needs, case) in &cases {
            ensure!(!stopped(), "interrupted");
            println!("== {name}");
            if let Some(why) = test.missing(*needs) {
                println!("skipped: {why}");
                rows.push((*name, "skipped", why));
                continue;
            }
            let error = test.reset().and_then(|()| case(&test)).err();
            let error = error.map(|e| (false, e.to_string()));
            for (good, line) in test.results.take().into_iter().chain(error) {
                println!("{line}");
                rows.push((*name, if good { "pass" } else { "FAIL" }, line));
            }
            if rows.iter().any(|row| (row.0, row.1) == (*name, "FAIL")) {
                eprintln!("{}", test.machine("log").unwrap_or_default());
            }
        }
        ensure!(rows.iter().all(|row| row.1 != "FAIL"), "a case failed");
        Ok(())
    });
    let _ = iperf.kill();
    println!();
    for (name, result, line) in rows {
        println!("{name:<18} {result:<8} {line}");
    }
    result
}

struct Test<'a> {
    lab: &'a Lab,
    hs: Headscale,
    dir: PathBuf,
    host: String,
    /// The machine's address, and what it has.
    flags: Vec<String>,
    /// The LAN device, or why there is none.
    lan: std::result::Result<Ns, String>,
    ipv6: bool,
    nodes: Vec<Ns>,
    /// Whether the machine and a node reach each other directly.
    direct: Vec<Arc<AtomicBool>>,
    results: RefCell<Vec<(bool, String)>>,
}

impl<'a> Test<'a> {
    fn new(
        lab: &'a mut Lab,
        dir: &str,
        host: &str,
        flags: Vec<String>,
        (listener, udp): (TcpListener, Vec<UdpSocket>),
    ) -> Result<Self> {
        let [silent, dns] = DNS;
        lab.host.sh(&format!(
            "for a in {host} {WEB} {silent} {dns}; do ip addr add $a/32 dev lo; done
             for n in 1 2 3 4 5 6; do ip -6 addr add 2001:db8:$n::2/128 dev lo nodad; done
             sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1"
        ))?;
        // The nodes also find these ports at this host's address.
        let server = SocketAddr::new(host.parse()?, 443);
        join_tcp(listener, server);
        join_tcp(TcpListener::bind((host, PORT))?, server);
        let mut udp = udp.into_iter();
        for (delay, (port, outside)) in [0.0, 0.06].into_iter().zip((PORT..).zip(udp.by_ref())) {
            stun(outside, delay);
            stun(UdpSocket::bind((host, port))?, delay);
        }
        // The far relay first, so the order cannot decide.
        let region = |id: u8, code: &str, port: u16| {
            format!(
                "{id}: {{regionid: {id}, regioncode: {code}, regionname: {code}, nodes: [{{name: {id}a, \
                 regionid: {id}, hostname: {host}, ipv4: {host}, stunport: {port}, derpport: {PORT}}}]}}"
            )
        };
        let (far, near) = (region(1, "far", PORT + 1), region(2, "near", PORT));
        let options = Options {
            derp_map: Some(&format!("regions: {{{far}, {near}}}\n")),
            derp_server: true,
            nameservers: &DNS,
            ..Options::default()
        };
        let hs = lab.headscale_at(host, &options)?;
        let lab: &Lab = lab;

        lab.web(lab.host, "::")?;
        for address in [WEB, "2001:db8:1::2"] {
            lab.serve(lab.host, &["policy-server", address, &lab.path("echo")])?;
        }
        let silent = UdpSocket::bind((silent, 53))?;
        thread::spawn(move || while silent.recv(&mut [0]).is_ok() {});
        let names = (0..200).map(|n| format!("web{n}.example={WEB}"));
        let names: Vec<_> = names.collect();
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        let log = lab.path("dns");
        lab.serve(lab.host, &[&["dns", dns, &log], &names[..]].concat())?;

        let mut test = Self {
            lab,
            hs,
            dir: dir.into(),
            host: host.into(),
            flags,
            lan: Err(String::new()),
            ipv6: true,
            nodes: Vec::new(),
            direct: Vec::new(),
            results: RefCell::default(),
        };
        for (n, (name, outside)) in (1..).zip(NODES.into_iter().zip(udp)) {
            test.node(n, name, outside)?;
        }
        test.upload(&format!("https://{host}:{PORT}"), "server")?;
        test.upload(&read(test.hs.ca()), "ca.crt")?;
        for build in ["new", "old", "package"] {
            test.upload(&test.hs.auth_key()?, &format!("key-{build}"))?;
        }
        Ok(test)
    }

    /// Starts node N, which the machine reaches at OUTSIDE.
    fn node(&mut self, n: u8, name: &str, outside: UdpSocket) -> Result {
        let ns = self.lab.netns()?;
        let (near, far) = (format!("10.99.{n}.1"), format!("10.99.{n}.2"));
        self.lab.link(&format!("node{n}"), &near, ns, "wan", &far)?;
        let v6 = |end| format!("ip -6 addr add 2001:db8:f00{n}::{end}/64 nodad dev");
        self.lab.host.sh(&format!("{} node{n}", v6(1)))?;
        ns.sh(&format!("{} wan; ip route add default via {near}", v6(2)))?;
        let endpoint = outside.local_addr()?.to_string();
        let direct = join_udp(outside, &format!("{far}:41641"))?;
        self.direct.push(direct);
        self.nodes.push(ns);
        let args = format!("--listen 41641 --no-port-mapping --endpoint {endpoint}");
        let mut args: Vec<_> = args.split(' ').collect();
        if name == "client" {
            self.lab.ermine(ns, name, &args)?;
            return Ok(());
        }
        // The machine asks the exit nodes, and they the name servers of the tailnet.
        args.extend(["--advertise-exit-node", "--accept-dns"]);
        self.lab.ermine(ns, name, &args)?;
        self.hs.approve(name, "0.0.0.0/0,::/0")
    }

    fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }

    /// Why a case cannot run.
    fn missing(&self, needs: Needs) -> Option<String> {
        let why = match (needs, &self.lan) {
            (Needs::Ipv6, Ok(_)) if !self.ipv6 => "the router gives its LAN no IPv6",
            (Needs::User | Needs::Ipv6, Err(why)) if !self.has("curl") => {
                return Some(format!("no curl on the machine, and no LAN device: {why}"));
            }
            (Needs::LanDevice, Err(why)) => return Some(format!("no LAN device: {why}")),
            (Needs::Entware, _) if !self.has("entware") => {
                "needs Entware, and a processor with a package"
            }
            _ => return None,
        };
        Some(why.to_owned())
    }

    fn time(&self, what: &str, seconds: f64, limit: f64) {
        let result = judge(what, seconds, limit, "s");
        self.results.borrow_mut().push(result);
    }

    /// Uses the parent's connection: this namespace cannot reach the machine.
    fn ssh(&self, line: &str) -> Command {
        let mut ssh = cmd!("ssh", "-F", "none", "-o", "BatchMode=yes", "-S");
        ssh.arg(self.dir.join("ssh")).args(["machine", line]);
        ssh
    }

    /// Runs a command of machine.sh.
    fn machine(&self, args: &str) -> Result<String> {
        let out = self.ssh(&format!("sh {LOCK}/machine.sh {args}")).text();
        out.map_err(|e| {
            let e = e.to_string();
            format!(
                "machine: {args}: {}",
                e.lines().skip(1).last().unwrap_or("failed")
            )
            .into()
        })
    }

    fn upload(&self, text: &str, name: &str) -> Result {
        let file = self.dir.join(name);
        fs::write(&file, text)?;
        let mut ssh = self.ssh(&format!("umask 077; cat >{LOCK}/{name}"));
        ssh.stdin(File::open(file)?).run()
    }

    /// A device in the router's Home segment, with a policy for each exit node.
    fn lan_device(&mut self) -> Result<Ns> {
        let out = self.machine(&format!("lan {} {TUNNEL}", self.host))?;
        let (gateway, address) = out.trim().split_once(' ').ok_or("no address")?;
        let ns = self.lab.netns()?;
        let socket = self.dir.join("lan").display().to_string();
        let socket = format!("UNIX-SENDTO:{socket},bind={socket}.lan");
        let tap = "TUN,tun-type=tap,tun-name=lan0,iff-no-pi";
        self.lab.spawn(ns, &["socat", &socket, tap], "lan", &[])?;
        wait!(10, ns.ok("ip link show lan0"), "no TAP device");
        ns.sh(&format!(
            "sysctl -qw net.ipv6.conf.lan0.accept_dad=0 net.ipv6.conf.lan0.use_tempaddr=0 \
               net.ipv6.conf.lan0.router_solicitation_max_interval=4
             ip link set lan0 address {MAC} mtu 1458 up
             ip addr add {address} dev lan0; ip route add default via {gateway}"
        ))?;
        // The bridge needs a while to learn.
        wait!(40, ns.ping(gateway), "it does not reach the router");
        let ipv6 = "ip -6 route show default | grep . && ip -6 addr show scope global | grep .";
        self.ipv6 = eventually(15, || ns.ok(ipv6));
        // Programs in the lab ask the router, not this host's resolver.
        self.lab.host.sh(&format!(
            "rm -f /etc/resolv.conf /etc/nsswitch.conf
             echo nameserver {gateway} >/etc/resolv.conf; echo hosts: files dns >/etc/nsswitch.conf"
        ))?;
        Ok(ns)
    }

    /// A policy of the LAN device for each exit node.
    fn policies(&self) -> Result {
        self.start("new --keenetic-exits exit-a,exit-b")?;
        let hint = self.hint();
        for (exit, policy) in [("exit-a", "A"), ("exit-b", "B")] {
            let row = format!(r"(OpkgTun\d+) .*exit {exit} id \d+: up");
            let up = || matches(&row, &self.status());
            wait!(60, up(), "no connection of {exit}: {hint}");
            let device = find(&row, &self.status()).unwrap_or_default();
            self.machine(&format!("policy {MAC} {policy} {device}"))?;
        }
        Ok(())
    }

    /// Runs a line where the exit nodes are used.
    fn user(&self, line: &str) -> String {
        match &self.lan {
            Ok(ns) => ns.get(line),
            Err(_) => self.ssh(line).text().unwrap_or_default(),
        }
    }

    /// curl's exit code and seconds.
    fn fetch(&self, host: &str, seconds: u8) -> (i32, f64) {
        let line = format!(
            "c=0; curl -sS -o /dev/null -m {seconds} -w '%{{time_total}}' 'http://{host}:8080/' 2>/dev/null || c=$?
             echo \" $c\""
        );
        parse_fetch(&self.user(&line)).unwrap_or((-1, f64::INFINITY))
    }

    fn web(&self) -> bool {
        self.fetch(WEB, 2).0 == 0
    }

    /// Connects to COUNT IPv6 networks. All must end with curl's exit code WANT; returns the
    /// longest time.
    fn web6(&self, count: u8, want: i32) -> Result<f64> {
        let tries = (0..count).map(|n| self.fetch(&format!("[2001:db8:{}::2]", n % 6 + 1), 8));
        let tries: Vec<_> = tries.collect();
        let good = tries.iter().all(|t| t.0 == want);
        ensure!(good, "IPv6: curl's codes are not all {want}: {tries:?}");
        Ok(slowest(&tries))
    }

    fn status(&self) -> String {
        self.machine("status -v").unwrap_or_default()
    }

    /// Gives both exit nodes IPv6 and a direct path.
    fn reset(&self) -> Result {
        for exit in [0, 1] {
            self.exit_ipv6(exit, &format!("default via 2001:db8:f00{}::1", exit + 1))?;
        }
        for direct in &self.direct {
            direct.store(true, Relaxed);
        }
        Ok(())
    }

    fn exit_ipv6(&self, exit: usize, route: &str) -> Result {
        let line = format!("ip -6 route del default || true; ip -6 route add {route}");
        self.nodes[exit].sh(&line)?;
        Ok(())
    }

    fn start(&self, options: &str) -> Result {
        self.machine(&format!("start {options} --listen {}", PORT + 8))?;
        Ok(())
    }

    fn hint(&self) -> String {
        let host = &self.host;
        format!("does the firewall of {host} allow TCP and UDP {PORT}-{IPERF}?")
    }

    /// Starts Ermine with the exit nodes. Returns the seconds until traffic passes.
    fn start_exits(&self, more: &str) -> Result<f64> {
        let start = Instant::now();
        let options = match self.lan {
            Ok(_) => "--keenetic-exits exit-a,exit-b",
            Err(_) => "--exit-node exit-a --exit-node-allow-lan",
        };
        self.start(&format!("new {options} {more}"))?;
        let hint = self.hint();
        wait!(60, self.web(), "no traffic through the exit node: {hint}");
        Ok(start.elapsed().as_secs_f64())
    }

    /// Gives the exit node ROUTE for IPv6: connections must always be refused at once.
    fn without_ipv6(&self, route: &str) -> Result {
        self.exit_ipv6(0, route)?;
        self.start_exits("")?;
        let closed = took(30, || {
            self.web6(1, 0).is_err() && matches("exit-a.*IPv4 only", &self.status())
        });
        self.time("IPv6 closed", closed, 30.0);
        self.time("slowest of 20 refusals", self.web6(20, 7)?, 3.0);
        ensure!(self.web(), "no IPv4 through the exit node");
        Ok(())
    }

    /// Sends 20 datagrams a second each way between the LAN device and the internet, over IPv4 and
    /// any IPv6. The result ends this and returns the longest gap.
    fn flow(&self) -> Result<impl FnOnce() -> Result<f64> + use<>> {
        let exe = format!("/proc/{}/exe", std::process::id());
        let mut flow = self.lan.clone()?.command(&exe);
        flow.args(["serve", "flow", WEB])
            .args(self.ipv6.then_some("2001:db8:1::2"));
        let flow = flow.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        Ok(move || {
            // Closes its stdin.
            let out = String::from_utf8(flow.wait_with_output()?.stdout)?;
            let gaps = out.lines().map(str::parse);
            let gaps = gaps.collect::<std::result::Result<Vec<f64>, _>>()?;
            gaps.into_iter()
                .reduce(f64::max)
                .ok_or_else(|| "the flows failed".into())
        })
    }

    fn path_is(&self, kind: &str) -> bool {
        let status = self.machine("status --json").unwrap_or_default();
        let status = serde_json::from_str(&status).unwrap_or_default();
        path_of(&find_peer(&status, "exit-a")).starts_with(kind)
    }
}

/// Seconds until the condition holds, or infinity after LIMIT.
fn took(limit: u64, condition: impl FnMut() -> bool) -> f64 {
    let start = Instant::now();
    let held = eventually(limit, condition);
    if held {
        start.elapsed().as_secs_f64()
    } else {
        f64::INFINITY
    }
}

fn slowest(tries: &[(i32, f64)]) -> f64 {
    tries.iter().map(|t| t.1).fold(0.0, f64::max)
}

fn exit_ipv6(t: &Test) -> Result {
    t.time("exit node ready", t.start_exits("")?, 60.0);
    // Its rules come just after those for IPv4.
    t.time("IPv6 ready", took(10, || t.web6(1, 0).is_ok()), 10.0);
    t.time("slowest of 10 IPv6 connections", t.web6(10, 0)?, 5.0);
    let closed = matches("exit-a.*IPv4 only", &t.status());
    ensure!(!closed, "the exit node counts as IPv4 only");
    Ok(())
}

/// The exit node answers with `ICMPv6` errors.
fn exit_refuses(t: &Test) -> Result {
    t.without_ipv6("unreachable default")
}

fn exit_drops(t: &Test) -> Result {
    t.without_ipv6("blackhole default")
}

/// The exit node gets its IPv6 back.
fn recovery(t: &Test) -> Result {
    t.without_ipv6("blackhole default")?;
    t.reset()?;
    // Ermine retries a network after a minute at most.
    t.time("IPv6 back", took(90, || t.web6(1, 0).is_ok()), 90.0);
    Ok(())
}

fn restart(t: &Test) -> Result {
    t.start_exits("")?;
    for how in ["stop", "kill"] {
        t.machine(how)?;
        t.time(&format!("traffic after a {how}"), t.start_exits("")?, 60.0);
    }
    Ok(())
}

/// The LAN device changes its policy, and so its exit node, while its flows run.
fn move_device(t: &Test) -> Result {
    // Packets from the internet to an exit node.
    let received = |exit: usize| -> u32 {
        let count = r"sed -n 's/^ *wan: *[0-9]* *\([0-9]*\) .*/\1/p' /proc/net/dev";
        t.nodes[exit].get(count).parse().unwrap_or(0)
    };
    t.start_exits("")?;
    let flow = t.flow()?;
    for (policy, exit) in [("B", 1), ("A", 0), ("B", 1), ("A", 0)] {
        t.machine(&format!("move {MAC} {policy}"))?;
        let moved = took(30, || {
            let before = received(exit);
            pause(1.0);
            received(exit) >= before + 15
        });
        t.time(&format!("moved to policy {policy}"), moved, 30.0);
    }
    t.time("longest gap in the flows", flow()?, 25.0);
    Ok(())
}

fn firewall(t: &Test) -> Result {
    t.start_exits("")?;
    let flow = t.flow()?;
    t.machine("rebuild 30")?;
    t.time("rules back", took(20, || t.machine("hooked").is_ok()), 20.0);
    // The last rebuild may have begun a gap.
    pause(2.0);
    t.time("longest gap in 30 rebuilds", flow()?, 10.0);
    Ok(())
}

fn dns(t: &Test) -> Result {
    t.start_exits("--accept-dns")?;
    // ndm still rewrites the rules just after the start, and the client repeats a lost question
    // after 5 s. New names only: a name asked too early may be cached as missing.
    let mut names = (0..200).map(|n| format!("web{n}.example"));
    let settled = took(30, || {
        (0..5).all(|_| {
            let end = names.next().map(|name| t.fetch(&name, 10));
            end.is_some_and(|(code, time)| code == 0 && time < 2.0)
        })
    });
    t.time("5 names in a row", settled, 30.0);
    Ok(())
}

fn relay(t: &Test) -> Result {
    for _ in 0..3 {
        t.start("new")?;
        let chosen = took(30, || matches(r"near .*\(home\)", &t.status()));
        t.time("near relay chosen", chosen, 30.0);
    }
    Ok(())
}

/// The direct path to the exit node disappears and comes back.
fn path(t: &Test) -> Result {
    t.start_exits("")?;
    let path = |kind| t.web() && t.path_is(kind);
    wait!(60, path("direct"), "no direct path");
    t.direct[0].store(false, Relaxed);
    let relayed = took(60, || path("relay"));
    t.time("traffic over the relay", relayed, 60.0);
    t.direct[0].store(true, Relaxed);
    t.time("direct again", took(90, || path("direct")), 90.0);
    Ok(())
}

/// The client reaches iperf3 on this host through the machine: `out` opens and forwards, `in`
/// takes and seals. The best of two rounds counts, as noise only slows down.
fn throughput(t: &Test) -> Result {
    let (client, route) = (t.nodes[2], format!("{}/32", t.host));
    let run = |seconds, options: &str| -> Result<f64> {
        let end = iperf(client, &t.host, IPERF, seconds, options)?;
        let bits = end["sum_received"]["bits_per_second"].as_f64();
        let bits = bits.or(end["sum"]["bits_per_second"].as_f64());
        Ok(bits.unwrap_or(0.0) / 1e6)
    };
    let old: &[_] = if t.has("old") { &["old", "old"] } else { &[] };
    let mut best = BTreeMap::<_, f64>::new();
    let mut last = String::new();
    for build in [&["new"], old, &["new"]].concat() {
        let node = format!("lab-{build}");
        t.start(&format!("{build} --advertise-routes {route}"))?;
        // Only one node can have the route.
        if !last.is_empty() && last != node {
            t.hs.approve(&last, "")?;
        }
        t.hs.approve(&node, &route)?;
        let direct = eventually(60, || {
            t.lab.ask(client, "client", &format!("ping -c 1 {node}"));
            t.lab.path_is(client, "client", &node, "direct")
        });
        ensure!(direct, "no direct path from the client to {node}");
        let short = || run(1, "--connect-timeout 3000");
        wait!(60, short().is_ok(), "no traffic through {node}");
        t.machine("settle")?;
        for (way, option) in [("out", ""), ("in", "-R")] {
            let tcp = run(6, &format!("-P 4 {option}"))?;
            // Slightly more than the TCP rate.
            let udp = run(6, &format!("-u -l 1200 -b {:.0}M {option}", tcp * 1.2))?;
            for (kind, rate) in [("TCP", tcp), ("UDP", udp)] {
                let best = best.entry((build, format!("{kind} {way}"))).or_default();
                *best = best.max(rate);
            }
        }
        last = node;
    }
    for ((_, test), new) in best.iter().filter(|(key, _)| key.0 == "new") {
        let old = best.get(&("old", test.clone()));
        let limit = old.map_or(0.0, |old| old * SHARE);
        let result = judge(test, *new, limit, "Mbit/s");
        t.results.borrow_mut().push(result);
    }
    Ok(())
}

fn package_life(t: &Test) -> Result {
    t.machine("stop")?;
    let mut before = String::new();
    for build in ["old", "new"] {
        if build == "old" && !t.has("old-package") {
            continue;
        }
        let version = t.machine(&format!("version {build}"))?.trim().to_owned();
        ensure!(version != before, "both packages have {version}");
        t.machine(&format!("install {build}.ipk"))?;
        if before.is_empty() {
            t.machine("configure")?;
        }
        let runs = took(90, || t.machine(&format!("running '{version}'")).is_ok());
        t.time(&format!("{version} connected"), runs, 90.0);
        before = version;
    }
    let halted = took(60, || t.machine("halt").is_ok());
    t.time("stopped", halted, 60.0);
    t.machine("remove")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_depend_on_the_unit() {
        assert!(judge("a", 5.0, 5.0, "s").0);
        assert!(!judge("a", 5.1, 5.0, "s").0);
        assert!(!judge("a", f64::INFINITY, 5.0, "s").0);
        assert_eq!(
            judge("a", 90.0, 85.2, "Mbit/s"),
            (true, "a: 90 Mbit/s, at least 85".into())
        );
        assert!(!judge("a", 80.0, 85.0, "Mbit/s").0);
        // There is no limit without an older version, but it must work.
        assert!(judge("a", 1.0, 0.0, "Mbit/s").0 && !judge("a", 0.0, 0.0, "Mbit/s").0);
    }

    #[test]
    fn output_of_the_machine() {
        let facts = facts("arch=mipsel\nnoise\nrefuse=a\nrefuse=b=c\n");
        assert_eq!(facts["arch"], ["mipsel"]);
        assert_eq!(facts["refuse"], ["a", "b=c"]);
        assert_eq!(parse_fetch("0.012 7\n"), Some((7, 0.012)));
        assert_eq!(parse_fetch("7"), None);
        assert_eq!(parse_fetch(""), None);
    }

    #[test]
    fn stun_names_the_client() -> Result {
        let request = [&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42][..], &[7; 12]].concat();
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let reply = stun_reply(&request, ip, 32853).ok_or("no reply")?;
        // The example of RFC 5769, section 2.2.
        let address = [0, 0x20, 0, 8, 0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43];
        assert_eq!((&reply[8..20], &reply[20..]), (&[7; 12][..], &address[..]));
        assert!(stun_reply(&request[..19], ip, 1).is_none());
        Ok(())
    }
}
