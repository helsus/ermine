//! Rootless network labs: a user, network and mount namespace per case, with child network
//! namespaces as hosts, veth links, and daemons that end with the lab.
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::Value;

use crate::headscale::{Headscale, Options};
use crate::util::{
    Result, Run as _, TempDir, cache_dir, cargo, cmd, ensure, eventually, fetch_pinned, file_name,
    lock, matches, read, root, sh, target_dir, var, write_private,
};

/// Prefix for tailscaled, which reads the queues of its TUN from /sys/class/net.
pub(crate) const OWN_SYSFS: [&str; 6] = [
    "unshare",
    "--mount",
    "sh",
    "-c",
    r#"mount -t sysfs sysfs /sys && exec "$@""#,
    "sh",
];
// renovate: datasource=custom.tailscale depName=tailscale
const TAILSCALE: &str = "1.106.6";

pub(crate) fn inside() -> bool {
    var("ERMINE_LAB") == "1"
}

/// This program with ARGS in a fresh user, network and mount namespace.
pub(crate) fn unshare(args: &[&str]) -> Result<Command> {
    let mut command = cmd!("unshare", "--user", "--map-root-user", "--net", "--mount");
    command
        .arg("--kill-child")
        .arg(std::env::current_exe()?)
        .args(args)
        .env("ERMINE_LAB", "1")
        // Local HTTPS never goes through an inherited proxy.
        .env("NO_PROXY", "*")
        .env("no_proxy", "*");
    for name in ["http_proxy", "https_proxy", "all_proxy"] {
        command.env_remove(name).env_remove(name.to_uppercase());
    }
    Ok(command)
}

/// `ERMINE_BIN`, or a fresh build.
pub(crate) fn ermine(release: bool) -> Result<PathBuf> {
    let given = var("ERMINE_BIN");
    if !given.is_empty() {
        return Ok(given.into());
    }
    let (flags, dir): (&[&str], _) = if release {
        (&["--release"], "release")
    } else {
        (&[], "debug")
    };
    cargo().args(["build", "--locked"]).args(flags).run()?;
    Ok(target_dir().join(dir).join("ermine"))
}

pub(crate) fn previous_tag() -> Result<String> {
    // HEAD^: a tagged HEAD must not find its own tag.
    let tag = cmd!("git", "-C", root(), "describe", "--tags", "--abbrev=0")
        .args(["--match", "v[0-9]*", "HEAD^"])
        .text()
        .map_err(|e| format!("no earlier release tag; fetch tags or set ERMINE_PREV_BIN: {e}"))?;
    Ok(tag.trim().to_owned())
}

/// `ERMINE_PREV_BIN`, or the last release before HEAD, built from its tag into the cache.
pub(crate) fn previous_ermine() -> Result<PathBuf> {
    let given = var("ERMINE_PREV_BIN");
    if !given.is_empty() {
        return Ok(given.into());
    }
    let tag = previous_tag()?;
    let src = cache_dir().join(format!("ermine-{tag}"));
    let binary = src.join("target/debug/ermine");
    if !binary.exists() {
        fs::create_dir_all(&src)?;
        sh(r#"git -C "$ROOT" archive "$TAG" | tar -x -C "$SRC""#)
            .env("ROOT", root())
            .env("TAG", &tag)
            .env("SRC", &src)
            .run()?;
        cargo()
            .args(["build", "--locked", "--package", "ermine"])
            .current_dir(&src)
            .env("CARGO_TARGET_DIR", src.join("target"))
            .run()?;
    }
    Ok(binary)
}

/// `TAILSCALE_DIR`, or the official release from the cache.
pub(crate) fn tailscale_dir() -> Result<PathBuf> {
    let given = var("TAILSCALE_DIR");
    if !given.is_empty() {
        return Ok(given.into());
    }
    ensure!(
        std::env::consts::ARCH == "x86_64",
        "set TAILSCALE_DIR on this architecture"
    );
    let name = format!("tailscale_{TAILSCALE}_amd64");
    let dir = cache_dir();
    if dir.join(&name).exists() {
        return Ok(dir.join(&name));
    }
    let archive = dir.join(format!("{name}.tgz"));
    let url = format!("https://pkgs.tailscale.com/stable/{name}.tgz");
    let hash = cmd!("curl", "-fsSL", "-m", "30", format!("{url}.sha256")).text()?;
    fetch_pinned(&url, hash.trim(), &archive)?;
    // Renamed when whole: an interrupted run must not leave a partial release.
    let part = dir.join(format!("{name}.part"));
    let _ = fs::remove_dir_all(&part);
    fs::create_dir_all(&part)?;
    cmd!("tar", "-xzf", archive, "-C", &part).run()?;
    fs::rename(part.join(&name), dir.join(&name))?;
    fs::remove_dir(&part)?;
    Ok(dir.join(&name))
}

/// A network namespace by the pid that holds it; 0 is the lab's own.
#[derive(Clone, Copy)]
pub(crate) struct Ns(pub(crate) u32);

impl Ns {
    pub(crate) fn command(self, program: &str) -> Command {
        if self.0 == 0 {
            return Command::new(program);
        }
        let pid = self.0.to_string();
        cmd!("nsenter", "--target", pid, "--net", "--", program)
    }

    /// Runs shell lines; fails at the first error.
    pub(crate) fn sh(self, lines: &str) -> Result<String> {
        self.command("sh").args(["-ec", lines]).text()
    }

    pub(crate) fn ok(self, lines: &str) -> bool {
        self.command("sh").args(["-ec", lines]).ok()
    }

    /// The output of shell lines, or an empty string.
    pub(crate) fn get(self, lines: &str) -> String {
        self.sh(lines).unwrap_or_default().trim().to_owned()
    }

    pub(crate) fn ping(self, target: &str) -> bool {
        self.pings(target, "-c 1 -W 1")
    }

    pub(crate) fn pings(self, target: &str, options: &str) -> bool {
        self.ok(&format!("ping -n -q {options} {target}"))
    }

    pub(crate) fn web(self, url: &str) -> bool {
        self.ok(&format!("curl -sS -m 3 -o /dev/null {url}"))
    }
}

#[derive(Clone)]
pub(crate) struct Proc {
    pub(crate) pid: u32,
    child: Arc<Mutex<Child>>,
}

impl Proc {
    pub(crate) fn exited(&self) -> Option<ExitStatus> {
        lock(&self.child).try_wait().ok().flatten()
    }

    pub(crate) fn running(&self) -> bool {
        self.exited().is_none()
    }

    pub(crate) fn signal(&self, signal: Signal) {
        if self.running()
            && let Some(pid) = i32::try_from(self.pid).ok().and_then(Pid::from_raw)
        {
            let _ = kill_process(pid, signal);
        }
    }

    /// Sends SIGTERM and waits up to 10 s.
    pub(crate) fn stop(&self) {
        self.signal(Signal::TERM);
        eventually(10, || !self.running());
    }

    pub(crate) fn kill(&self) {
        self.signal(Signal::KILL);
        eventually(5, || !self.running());
    }
}

pub(crate) struct Lab {
    /// "The internet", where Headscale runs.
    pub(crate) host: Ns,
    pub(crate) bin: PathBuf,
    /// More variables for the daemons.
    pub(crate) env: Vec<(String, String)>,
    /// The daemons' `RUNTIME_DIRECTORY`.
    pub(crate) runtime: TempDir,
    work: TempDir,
    hs: Option<Headscale>,
    procs: Mutex<Vec<Proc>>,
}

impl Lab {
    /// Sets up the namespace this process is in.
    fn create(name: &str) -> Result<Self> {
        ensure!(inside(), "not in a lab namespace");
        let lab = Self {
            host: Ns(0),
            bin: var("ERMINE_BIN").into(),
            env: Vec::new(),
            runtime: TempDir::under(Path::new("/dev/shm"), "runtime")?,
            // Unix socket paths are limited to 107 bytes.
            work: TempDir::under(Path::new("/tmp"), name)?,
            hs: None,
            procs: Mutex::default(),
        };
        // A private /etc: --accept-dns replaces resolv.conf there.
        let work = lab.work.path().display();
        lab.host.sh(&format!(
            "mount -t tmpfs tmpfs {work}
             mkdir {work}/etc-up {work}/etc-work
             mount -t overlay overlay -o userxattr,lowerdir=/etc,upperdir={work}/etc-up,workdir={work}/etc-work /etc
             # tailscaled would configure the DNS of the real host through D-Bus.
             [ ! -d /run/dbus ] || mount -t tmpfs tmpfs /run/dbus
             ip link set lo up"
        ))?;
        Ok(lab)
    }

    pub(crate) fn path(&self, name: &str) -> String {
        self.work.join(name).display().to_string()
    }

    /// Writes a new `WireGuard` private key to `file` and returns its public key.
    pub(crate) fn wg_key(&self, file: &str) -> Result<String> {
        let file = self.path(file);
        write_private(Path::new(&file), &cmd!("wg", "genkey").text()?)?;
        Ok(self
            .host
            .sh(&format!("wg pubkey < {file}"))?
            .trim()
            .to_owned())
    }

    pub(crate) fn log(&self, name: &str) -> String {
        read(self.path(&format!("{name}.log")))
    }

    pub(crate) fn netns(&self) -> Result<Ns> {
        let holder = self.spawn(
            self.host,
            &["unshare", "--net", "sleep", "infinity"],
            "netns",
            &[],
        )?;
        let ours = fs::read_link("/proc/self/ns/net")?;
        let theirs = format!("/proc/{}/ns/net", holder.pid);
        ensure!(
            eventually(10, || fs::read_link(&theirs).is_ok_and(|n| n != ours)),
            "no new network namespace"
        );
        let ns = Ns(holder.pid);
        ns.sh("ip link set lo up")?;
        Ok(ns)
    }

    /// A veth pair: NAME in the lab namespace at LOCAL/24, PEER in NS at REMOTE/24.
    pub(crate) fn link(&self, name: &str, local: &str, ns: Ns, peer: &str, remote: &str) -> Result {
        self.host.sh(&format!(
            "ip link add {name} type veth peer name {peer}; ip link set {peer} netns {}
             ip addr add {local}/24 dev {name}; ip link set {name} up",
            ns.0
        ))?;
        ns.sh(&format!(
            "ip addr add {remote}/24 dev {peer}; ip link set {peer} up"
        ))?;
        Ok(())
    }

    /// The two-node lab: this namespace is A (10.99.0.1), the new one is B (10.99.0.2).
    pub(crate) fn pair(&self) -> Result<Ns> {
        let b = self.netns()?;
        self.link("veth-a", "10.99.0.1", b, "veth-b", "10.99.0.2")?;
        Ok(b)
    }

    /// Starts a daemon with its output in LOG.log.
    pub(crate) fn spawn(
        &self,
        ns: Ns,
        argv: &[&str],
        log: &str,
        env: &[(&str, &str)],
    ) -> Result<Proc> {
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.path(&format!("{log}.log")))?;
        // nsenter execs, so the pid is the daemon's.
        let child = ns
            .command(argv[0])
            .args(&argv[1..])
            .env("RUNTIME_DIRECTORY", self.runtime.path())
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?;
        let process = Proc {
            pid: child.id(),
            child: Arc::new(Mutex::new(child)),
        };
        lock(&self.procs).push(process.clone());
        Ok(process)
    }

    /// Starts one of this program's test servers.
    pub(crate) fn serve(&self, ns: Ns, args: &[&str]) -> Result<Proc> {
        // Works after a rebuild replaces the file.
        let exe = format!("/proc/{}/exe", std::process::id());
        let argv = [&[&*exe, "serve"], args].concat();
        self.spawn(ns, &argv, &format!("serve-{}", args[0]), &[])
    }

    /// An HTTP server on port 8080 in NS.
    pub(crate) fn web(&self, ns: Ns, addr: &str) -> Result<Proc> {
        self.serve(ns, &["web", addr])
    }

    /// Starts Headscale on port 443, with an embedded DERP server unless OPTIONS has a map.
    pub(crate) fn headscale_at(&mut self, addr: &str, options: &Options) -> Result<Headscale> {
        let hs = Headscale::prepare(&self.work.join("hs"), addr, 443, options)?;
        self.hs = Some(hs.clone());
        hs.start()?;
        Ok(hs)
    }

    pub(crate) fn headscale(&mut self, policy: Option<Value>) -> Result<Headscale> {
        let options = Options {
            policy,
            ..Options::default()
        };
        self.headscale_at("10.99.0.1", &options)
    }

    fn hs(&self) -> Result<&Headscale> {
        Ok(self.hs.as_ref().ok_or("no Headscale in this lab")?)
    }

    /// `ermine up` as NAME, which also names its key, state, socket and log.
    pub(crate) fn ermine(&self, ns: Ns, name: &str, args: &[&str]) -> Result<Proc> {
        self.ermine_env(ns, name, args, &[])
    }

    pub(crate) fn ermine_env(
        &self,
        ns: Ns,
        name: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Result<Proc> {
        self.ermine_by(ns, name, &[], args, env)
    }

    /// With only the capabilities of the systemd unit.
    pub(crate) fn ermine_as_unit(&self, ns: Ns, name: &str, args: &[&str]) -> Result<Proc> {
        let unit = include_str!("../../deploy/ermine-server.service");
        let line = unit
            .lines()
            .find_map(|l| l.strip_prefix("CapabilityBoundingSet="));
        let caps = line
            .ok_or("no capabilities in the unit")?
            .to_ascii_lowercase();
        let caps = caps.replace("cap_", "+").replace(' ', ",");
        let (bounding, inherited) = (
            format!("--bounding-set=-all,{caps}"),
            format!("--inh-caps=-all,{caps}"),
        );
        self.ermine_by(ns, name, &["setpriv", &bounding, &inherited], args, &[])
    }

    fn ermine_by(
        &self,
        ns: Ns,
        name: &str,
        by: &[&str],
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Result<Proc> {
        let hs = self.hs()?;
        let key = self.path(&format!("key-{name}"));
        if !Path::new(&key).exists() {
            hs.key_file(Path::new(&key))?;
        }
        let (bin, ca) = (self.bin.display().to_string(), hs.ca());
        let (state, socket) = (self.path(&format!("{name}.json")), self.socket(name));
        let mut argv = [by, &[&*bin, "up", "--hostname", name]].concat();
        for (flag, value) in [
            ("--server", &hs.url),
            ("--ca-file", &ca),
            ("--state", &state),
            ("--auth-key-file", &key),
            ("--socket", &socket),
        ] {
            if !args.contains(&flag) {
                argv.extend([flag, value]);
            }
        }
        argv.extend(args);
        self.spawn(ns, &argv, name, env)
    }

    pub(crate) fn socket(&self, name: &str) -> String {
        self.path(&format!("{name}.sock"))
    }

    /// The output of an `ermine` command that asks NAME, also if it fails.
    pub(crate) fn ask(&self, ns: Ns, name: &str, command: &str) -> String {
        let (bin, socket) = (self.bin.display(), self.socket(name));
        let line = format!("{bin} {command} --socket {socket} || true");
        ns.sh(&line).unwrap_or_default()
    }

    pub(crate) fn status(&self, ns: Ns, name: &str) -> String {
        self.ask(ns, name, "status -v")
    }

    pub(crate) fn status_has(&self, ns: Ns, name: &str, pattern: &str) -> bool {
        matches(pattern, &self.status(ns, name))
    }

    /// `ermine status --json`, or null.
    pub(crate) fn json(&self, ns: Ns, name: &str) -> Value {
        serde_json::from_str(&self.ask(ns, name, "status --json")).unwrap_or_default()
    }

    /// PEER in NAME's JSON status.
    pub(crate) fn peer(&self, ns: Ns, name: &str, peer: &str) -> Value {
        find_peer(&self.json(ns, name), peer)
    }

    /// NAME's path to PEER: `direct ADDR`, `peer-relay ADDR`, `relay CODE` or nothing.
    pub(crate) fn path_to(&self, ns: Ns, name: &str, peer: &str) -> String {
        path_of(&self.peer(ns, name, peer))
    }

    pub(crate) fn path_is(&self, ns: Ns, name: &str, peer: &str, pattern: &str) -> bool {
        matches(&format!("^{pattern}"), &self.path_to(ns, name, peer))
    }

    /// Starts tailscaled from DIR on TUN without joining it.
    pub(crate) fn tailscaled_daemon(
        &self,
        ns: Ns,
        name: &str,
        tun: &str,
        dir: &str,
    ) -> Result<Proc> {
        let daemon = format!("{dir}/tailscaled");
        ensure!(
            Path::new(&daemon).exists(),
            "no {daemon}; set TAILSCALE_DIR"
        );
        let (tun, state) = (
            format!("--tun={tun}"),
            format!("--statedir={}", self.path(name)),
        );
        let socket = format!("--socket={}", self.socket(name));
        let mut argv = OWN_SYSFS.to_vec();
        argv.extend([&*daemon, &tun, &state, &socket, "--port=41641"]);
        self.spawn(ns, &argv, name, &[])
    }

    /// tailscaled as NAME, joined with more `tailscale up` FLAGS.
    pub(crate) fn tailscaled(&self, ns: Ns, name: &str, tun: &str, flags: &str) -> Result<Proc> {
        self.tailscaled_from(ns, name, tun, flags, &var("TAILSCALE_DIR"))
    }

    pub(crate) fn tailscaled_from(
        &self,
        ns: Ns,
        name: &str,
        tun: &str,
        flags: &str,
        dir: &str,
    ) -> Result<Proc> {
        let daemon = self.tailscaled_daemon(ns, name, tun, dir)?;
        eventually(5, || Path::new(&self.socket(name)).exists());
        let hs = self.hs()?;
        let (server, key) = (&hs.url, hs.auth_key()?);
        ns.sh(&format!(
            "{dir}/tailscale --socket={} up --login-server={server} --authkey={key} --hostname={name} {flags}",
            self.socket(name)
        ))?;
        Ok(daemon)
    }

    pub(crate) fn tailscale(&self, name: &str) -> String {
        let dir = var("TAILSCALE_DIR");
        format!("{dir}/tailscale --socket={}", self.socket(name))
    }

    /// The last lines of every log; `E2E_LOG_DIR` keeps them whole.
    fn print_logs(&self) -> Result {
        let keep = var("E2E_LOG_DIR");
        let mut files: Vec<_> = fs::read_dir(self.work.path())?
            .filter_map(|f| Some(f.ok()?.path()))
            .filter(|f| f.extension().is_some_and(|e| e == "log"))
            .collect();
        files.sort();
        for file in files {
            if !keep.is_empty() {
                fs::create_dir_all(&keep)?;
                fs::copy(&file, Path::new(&keep).join(file_name(&file)))?;
            }
            let text = read(&file);
            let lines: Vec<_> = text.lines().collect();
            if !lines.is_empty() {
                eprintln!("== {}", file_name(&file));
                eprintln!("{}", lines[lines.len().saturating_sub(25)..].join("\n"));
            }
        }
        Ok(())
    }

    pub(crate) fn stop_headscale(&self) {
        if let Some(hs) = &self.hs {
            hs.stop();
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        // Processes in other namespaces outlive this one.
        let procs = std::mem::take(&mut *lock(&self.procs));
        for p in &procs {
            p.signal(Signal::TERM);
        }
        self.stop_headscale();
        eventually(5, || procs.iter().all(|p| !p.running()));
        for p in &procs {
            p.signal(Signal::KILL);
        }
        let work = self.work.path().display();
        self.host.ok(&format!("umount -l /etc {work}"));
    }
}

/// The path in a peer's JSON status, as `Lab::path_to`.
pub(crate) fn path_of(peer: &Value) -> String {
    let field = |key: &str| peer[key].as_str().unwrap_or_default();
    if !field("CurAddr").is_empty() {
        format!("direct {}", field("CurAddr"))
    } else if !field("PeerRelay").is_empty() {
        format!("peer-relay {}", field("PeerRelay"))
    } else if peer["Online"] == true && !field("Relay").is_empty() {
        format!("relay {}", field("Relay"))
    } else {
        String::new()
    }
}

pub(crate) fn find_peer(status: &Value, name: &str) -> Value {
    let is = |p: &&Value| {
        let dns = p["DNSName"].as_str().unwrap_or_default();
        p["HostName"] == name || dns.split('.').next() == Some(name)
    };
    let mut peers = status["Peer"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values());
    peers.find(is).cloned().unwrap_or_default()
}

/// Runs CASE in a lab and prints the daemons' logs when it fails.
pub(crate) fn with_lab(name: &str, case: impl FnOnce(&mut Lab) -> Result) -> Result {
    let mut lab = Lab::create(name)?;
    let result = case(&mut lab);
    if result.is_err() {
        let _ = lab.print_logs();
    }
    result
}
