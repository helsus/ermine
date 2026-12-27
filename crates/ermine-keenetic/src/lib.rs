//! Keenetic integration: ndm's view of the tunnel, `MagicDNS` and named exits.
// Changes only the RAM config: never runs `system configuration save`. The name and `ip global`
// stay after exit: without `ip global`, ndm drops policy bindings.

pub mod counters;
pub mod dns;
mod events;
pub mod exits;
pub mod forwarding;
pub mod health;
pub mod helper;
pub mod kdns;
mod marks;
mod memo;
pub mod probe;
mod rewrites;
mod socket;
mod underlay;
mod watch;
mod worker;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ermine_control::Snapshot;
use ermine_core::small::lock;
use ermine_core::state::sibling;
use health::{Area, Backoff};

const DIRS: [&str; 4] = ["/bin", "/usr/bin", "/usr/sbin", "/sbin"];
const TIMEOUT: Duration = Duration::from_secs(5);

pub trait Runner {
    fn run(&mut self, cmd: &str) -> Result<String, String>;
    fn proxy_conf(&mut self) -> Option<String> {
        std::fs::read_to_string(watch::PROXY_CONF).ok()
    }
    /// ermine's tunnel is gone from ndm's config: a config reset.
    fn tunnel_gone(&mut self) -> Result<bool, String>;
    fn tunnel_down(&mut self) -> bool {
        main_down()
    }
}

#[cfg(test)]
pub(crate) struct Script<F: FnMut(&str) -> Result<String, String>>(pub F);

#[cfg(test)]
impl<F: FnMut(&str) -> Result<String, String>> Runner for Script<F> {
    fn run(&mut self, cmd: &str) -> Result<String, String> {
        (self.0)(cmd)
    }
    fn tunnel_gone(&mut self) -> Result<bool, String> {
        Ok(false)
    }
}

pub struct Ndmc(pub PathBuf);

fn config_exists(config: &str, iface: &str) -> bool {
    let head = format!("interface {iface}");
    config.lines().any(|l| l.trim_end() == head)
}

fn interface_gone(r: &mut dyn Runner, iface: &str) -> Result<bool, String> {
    Ok(!config_exists(&interface_config(r, iface)?, iface))
}

fn tunnel_lost(r: &mut dyn Runner, iface: &str) -> Result<bool, String> {
    Ok(!config_exists(&fresh_interface_config(r, iface)?, iface))
}

// Confirms a loss with a second read: one empty answer is no proof.
const CONFIRM: Duration = Duration::from_secs(1);

fn confirmed_lost(r: &mut dyn Runner, iface: &str, pause: impl FnOnce()) -> bool {
    if tunnel_lost(r, iface) != Ok(true) {
        return false;
    }
    pause();
    tunnel_lost(r, iface) == Ok(true)
}

#[derive(Default)]
struct Watch {
    suspect: bool,
    at: Option<Instant>,
    retry: Backoff,
}

impl Watch {
    fn due(&self, now: Instant) -> bool {
        self.at.is_some_and(|t| now >= t)
    }

    fn after(&mut self, read: Option<bool>, now: Instant) -> bool {
        self.at = None;
        let Some(lost) = read else {
            self.at = Some(now + self.retry.failed(now));
            return false;
        };
        self.retry.succeeded();
        let confirmed = lost && self.suspect;
        self.suspect = lost && !confirmed;
        if self.suspect {
            self.at = Some(now + CONFIRM);
        }
        confirmed
    }
}

static LOOK: AtomicBool = AtomicBool::new(false);

fn ask_look() {
    LOOK.store(true, Ordering::Release);
    worker::poke("main");
}

#[cfg(test)]
fn look_asked() -> bool {
    LOOK.load(Ordering::Acquire)
}

// Bumped when the tunnel is gone: so are the DNS lines.
static RESET: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn note_reset() {
    RESET.fetch_add(1, Ordering::AcqRel);
}

pub(crate) fn reset_generation() -> usize {
    RESET.load(Ordering::Acquire)
}

pub const RESTART_STATUS: i32 = 75;

static RESTART: AtomicBool = AtomicBool::new(false);
static STOP: OnceLock<fn()> = OnceLock::new();
static STOPPED: AtomicBool = AtomicBool::new(false);

pub fn restart_requested() -> bool {
    RESTART.load(Ordering::Acquire)
}

pub fn on_restart(stop: fn()) {
    let _ = STOP.set(stop);
    if restart_requested() {
        fire_stop();
    }
}

fn fire_stop() {
    if let Some(stop) = STOP.get()
        && !STOPPED.swap(true, Ordering::AcqRel)
    {
        stop();
    }
}

// ndm cannot make an interface over a device with open queues, so ermine restarts. Returns the
// issue to report.
fn lose_tunnel(iface: &str) -> String {
    note_reset();
    RESTART.store(true, Ordering::Release);
    fire_stop();
    format!("{iface} is missing in ndm; stopping so that a new start makes it again")
}

fn orphan_ops(addresses: &[(u32, ipnet::IpNet)], index: u32) -> Vec<ermine_net::netlink::Op> {
    addresses
        .iter()
        .filter(|(i, a)| {
            *i == index
                && match a.addr() {
                    IpAddr::V4(ip) => !ip.is_link_local(),
                    IpAddr::V6(ip) => !ip.is_unicast_link_local(),
                }
        })
        .map(|&(ifindex, prefix)| ermine_net::netlink::Op::DelAddress { prefix, ifindex })
        .collect()
}

// Cleared if the first exchange fails: this firmware has another protocol.
static SOCKET_OK: AtomicBool = AtomicBool::new(true);
static SOCKET_SEEN: AtomicBool = AtomicBool::new(false);

// Once the socket has answered, a lost change is not sent again, as it may have run; a read is.
fn via_socket(
    cmd: &str,
    ok: &AtomicBool,
    seen: &AtomicBool,
    socket: impl FnOnce() -> Result<String, socket::Error>,
    ndmc: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    if ok.load(Ordering::Relaxed) {
        let res = socket();
        let was_seen = seen.load(Ordering::Relaxed);
        match res {
            Ok(text) => {
                seen.store(true, Ordering::Relaxed);
                return Ok(text);
            }
            Err(socket::Error::Refused(e)) => {
                seen.store(true, Ordering::Relaxed);
                return Err(e);
            }
            Err(socket::Error::Lost(e)) if was_seen && !cmd.starts_with("show ") => {
                return Err(format!("ndm gave no usable answer: {e}"));
            }
            Err(socket::Error::Lost(e) | socket::Error::Unsent(e)) => {
                if !was_seen && ok.swap(false, Ordering::Relaxed) {
                    tracing::warn!("ndm socket unusable ({e}): using ndmc");
                }
            }
        }
    }
    ndmc()
}

impl Runner for Ndmc {
    fn tunnel_gone(&mut self) -> Result<bool, String> {
        let Some(main) = MAIN.get() else {
            return Ok(false);
        };
        let gone = tunnel_lost(self, &main.iface)?;
        if gone {
            note_reset();
            ask_look();
        }
        Ok(gone)
    }

    fn run(&mut self, cmd: &str) -> Result<String, String> {
        if !cmd.starts_with("show ") {
            return memo::write(cmd, || self.send(cmd));
        }
        self.send(cmd)
    }
}
impl Ndmc {
    fn send(&mut self, cmd: &str) -> Result<String, String> {
        if ermine_core::helper::remote() {
            counters::helper_rpc();
            if helper::is_ndm(cmd) {
                counters::ndm_request(cmd);
            }
            return helper::run(cmd);
        }
        let result = self.run_local(cmd);
        ermine_core::instance::recovery_progress().map_err(|e| e.to_string())?;
        result
    }

    fn run_local(&mut self, cmd: &str) -> Result<String, String> {
        if let Some(result) = helper::internal(cmd) {
            return result;
        }
        counters::ndm_request(cmd);
        if cmd.starts_with("show ") {
            return self.deliver(cmd);
        }
        let _ = ermine_net::cleanup::set_config(true)
            .inspect_err(|e| tracing::warn!("cleanup ledger: {e}"));
        let result = self.deliver(cmd);
        ermine_net::routing::expect_rewrite();
        result
    }

    fn deliver(&mut self, cmd: &str) -> Result<String, String> {
        via_socket(
            cmd,
            &SOCKET_OK,
            &SOCKET_SEEN,
            || socket::run(Path::new(socket::PATH), cmd, TIMEOUT),
            || exec("ndmc", &[&self.0.to_string_lossy(), "-c", cmd], None),
        )
    }
}

fn transport() -> &'static str {
    if ermine_core::helper::remote() {
        "through the network helper"
    } else if SOCKET_OK.load(Ordering::Relaxed) && SOCKET_SEEN.load(Ordering::Relaxed) {
        "socket"
    } else {
        "ndmc"
    }
}

/// Whether ndmc or its socket is there.
pub fn ndm_present() -> bool {
    !matches!(probe::get().ndm, probe::Ndm::Absent)
}

pub fn require(flag: &str) -> Result<(), String> {
    match probe::get().ndm {
        probe::Ndm::Absent => Err(format!(
            "{flag} needs KeeneticOS: neither ndmc nor {} found",
            socket::PATH
        )),
        _ => Ok(()),
    }
}

fn exec(name: &str, argv: &[&str], input: Option<&[u8]>) -> Result<String, String> {
    let (code, out) = ermine_net::firewall::run(argv, input, true, None, Instant::now() + TIMEOUT)
        .map_err(|e| format!("{name}: {e}"))?;
    let out = String::from_utf8_lossy(&out);
    if code != 0 {
        return Err(format!("{name}: status {code}: {}", first_line(&out)));
    }
    Ok(out.into_owned())
}

pub fn detect() -> Option<PathBuf> {
    detect_in(&DIRS)
}

fn detect_in(dirs: &[&str]) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    dirs.iter()
        .map(|d| PathBuf::from(d).join("ndmc"))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

pub fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.next_if_eq(&'[').is_some() {
                while chars.next_if(|c| !('\x40'..='\x7e').contains(c)).is_some() {}
            }
            chars.next();
        } else if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out
}

fn no_such_command(error: &str) -> bool {
    error.contains("no such command")
}

pub fn first_line(text: &str) -> String {
    clean(text)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default()
        .chars()
        .take(120)
        .collect()
}

/// One interface's settings worded as in the running config, which is slow to print and holds the
/// Wi-Fi keys. Empty when ndm has no such interface.
pub fn interface_config(r: &mut dyn Runner, iface: &str) -> Result<String, String> {
    match memo::Memo(r).run(&format!("show rc interface {iface}")) {
        Ok(text) => {
            let rc = clean(&text);
            Ok(if rc.trim().is_empty() {
                String::new()
            } else {
                config_lines(iface, &rc)
            })
        }
        Err(e) if e.contains("unable to find") => Ok(String::new()),
        Err(e) => Err(e),
    }
}

pub(crate) fn fresh_interface_config(r: &mut dyn Runner, iface: &str) -> Result<String, String> {
    memo::fresh(&format!("show rc interface {iface}"));
    interface_config(r, iface)
}

/// Who set ndm's `up`: a `down` in the boot in which we raised the interface is the admin's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Init {
    #[default]
    Unknown,
    Raising(String),
    Seen(String),
    Set,
}

impl Init {
    pub(crate) fn parse(field: &str) -> Self {
        let boot = |prefix: &str| {
            field
                .strip_prefix(prefix)
                .filter(|boot| !boot.is_empty())
                .map(str::to_owned)
        };
        match field {
            "set" => Self::Set,
            "seen" => Self::Seen(String::new()),
            _ => boot("seen:")
                .map(Self::Seen)
                .or_else(|| boot("raising:").map(Self::Raising))
                .unwrap_or_default(),
        }
    }

    pub(crate) fn field(&self) -> String {
        match self {
            Self::Unknown => String::new(),
            Self::Raising(boot) => format!("raising:{boot}"),
            Self::Seen(boot) if boot.is_empty() => "seen".to_owned(),
            Self::Seen(boot) => format!("seen:{boot}"),
            Self::Set => "set".to_owned(),
        }
    }

    /// Whether to send `up`, and the mark to store after that. If an interface is up and we did not
    /// raise it in this boot, the saved config has `up`.
    pub(crate) fn admit(&self, up: bool, boot: &str) -> (bool, Self) {
        let this = |b: &String| !b.is_empty() && b == boot;
        match (self, up) {
            (Self::Set, _) => (false, Self::Set),
            (Self::Seen(b) | Self::Raising(b), true) if !this(b) => (false, Self::Set),
            (Self::Seen(b), false) if this(b) => (false, Self::Set),
            (_, up) => (!up, Self::Seen(boot.to_owned())),
        }
    }
}

/// Unlike the boot time, it does not change with NTP.
pub(crate) fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_or_default(|id| id.trim().to_owned())
}

pub(crate) fn write_durable(path: &Path, text: &str) -> std::io::Result<()> {
    ermine_core::persist::write(path, text.as_bytes()).map(drop)
}

fn description<'a>(lines: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    lines.into_iter().find_map(|l| {
        let d = l.trim().strip_prefix("description ")?;
        Some(
            d.strip_prefix('"')
                .and_then(|d| d.strip_suffix('"'))
                .unwrap_or(d),
        )
    })
}

// ndm wraps a long value onto lines indented to its column.
fn unwrapped(rc: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut column = None;
    for raw in rc.lines() {
        let text = raw.trim();
        let indent = raw.len() - raw.trim_start().len();
        if let Some(last) = out.last_mut()
            && !text.is_empty()
            && column == Some(indent)
        {
            last.push(' ');
            last.push_str(text);
            continue;
        }
        column = raw
            .find(": ")
            .filter(|_| !text.starts_with("config, name = ") && !text.ends_with(':'))
            .map(|at| at + 2);
        out.push(text.to_owned());
    }
    out
}

fn config_lines(iface: &str, rc: &str) -> String {
    let mut out = format!("interface {iface}\n");
    let (mut section, mut ipv6, mut address) = ("", false, None);
    let mut line = |text: String| {
        out.push_str("    ");
        out.push_str(&text);
        out.push('\n');
    };
    let lines = unwrapped(rc);
    for l in lines.iter().map(String::as_str) {
        if let Some(head) = l.strip_prefix("config, name = ") {
            section = head.split([',', ':']).next().unwrap_or_default();
            ipv6 |= section == "ipv6";
            continue;
        }
        let Some((key, value)) = l.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match (key, section) {
            ("description", _) => line(format!("description \"{value}\"")),
            ("public" | "private" | "protected", "security-level") if value == "yes" => {
                line(format!("security-level {key}"));
            }
            ("up", "up") if value == "yes" => line("up".to_owned()),
            ("block", "address") if ipv6 => {
                let a = value.split('/').next().unwrap_or(value);
                line(format!("ipv6 address {a}"));
            }
            (_, _) if ipv6 => {}
            ("address", "address") => address = Some(value),
            ("mask", "address") => {
                if let Some(a) = address.take() {
                    line(format!("ip address {a} {value}"));
                }
            }
            ("mtu", "mtu") => line(format!("ip mtu {value}")),
            (_, "global") => line(format!("ip global {value}")),
            ("pmtu", "adjust-mss") if value == "yes" => {
                line("ip tcp adjust-mss pmtu".to_owned());
            }
            _ => {}
        }
    }
    out.push_str("!\n");
    out
}

#[cfg(test)]
pub(crate) fn rc_form<'a>(iface: &str, lines: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut out = format!("config, name = interface: \nname: {iface}\n");
    for l in lines {
        let words: Vec<&str> = l.split(' ').collect();
        let text = match words[..] {
            ["up"] => "config, name = up, final = yes: \nup: yes\n".to_owned(),
            ["description", ..] => format!(
                "config, name = description, final = yes: \ndescription: {}\n",
                l["description ".len()..].trim_matches('"')
            ),
            ["security-level", level] => format!("config, name = security-level: \n{level}: yes\n"),
            ["ip", "mtu", mtu] => format!("config, name = mtu, final = yes: \nmtu: {mtu}\n"),
            ["ip", "global", value] => format!("config, name = global: \npriority: {value}\n"),
            ["ip", "address", a, m] => {
                format!("config, name = address: \naddress: {a}\nmask: {m}\n")
            }
            ["ipv6", "address", a] => {
                format!("config, name = ipv6: \nconfig, name = address: \nblock: {a}/128\n")
            }
            ["ip", "tcp", "adjust-mss", "pmtu"] => {
                "config, name = adjust-mss: \npmtu: yes\n".to_owned()
            }
            _ => return None,
        };
        out.push_str(&text);
    }
    Some(out)
}

fn permitted(rc: &str, iface: &str) -> bool {
    kdns::conf::policies(rc)
        .iter()
        .any(|(_, permits)| permits.iter().any(|p| p == iface))
}

const NAME_LIMIT: usize = 48;
const DEFAULT_NAME: &str = "Tailscale";

pub fn valid_name(s: &str) -> bool {
    (1..=NAME_LIMIT).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._():-".contains(&b))
}

/// ndm lists only the name servers of its top interface: run this while no tunnel outranks the
/// WAN. An empty list changes nothing.
pub fn remember_name_servers() {
    static AT: AtomicUsize = AtomicUsize::new(usize::MAX);
    let at = events::generation(events::GEN_CONFIG);
    if AT.load(Ordering::Acquire) == at {
        return;
    }
    let Some(text) = detect().and_then(|path| Ndmc(path).run("show ip name-server").ok()) else {
        return;
    };
    AT.store(at, Ordering::Release);
    ermine_core::settings::set_name_servers(parse_name_servers(&clean(&text)));
}

// Outside our tunnels. A link-local one would need a zone index.
fn parse_name_servers(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for block in text.split("server:").skip(1) {
        let Some(ip) = field(block, "address").and_then(|a| a.parse::<IpAddr>().ok()) else {
            continue;
        };
        let scoped = field(block, "domain").is_some_and(|d| !d.is_empty());
        let tunnel = field(block, "interface").is_some_and(|i| i.starts_with("OpkgTun"));
        let link_local = matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
        if !scoped && !tunnel && !link_local && !ip.is_loopback() {
            out.push(ip);
        }
    }
    out
}

fn ndm_interface(device: &str) -> Option<String> {
    let n = device.to_ascii_lowercase();
    let n = n.strip_prefix("opkgtun")?;
    (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then(|| format!("OpkgTun{n}"))
}

/// Sets the name and, only for an exit node, `ip global`, once per run. The admin's settings stay.
/// Returns the status line.
fn claim(r: &mut dyn Runner, iface: &str, ui: &Ui, record: &mut Record) -> Result<String, String> {
    let name = ui.name.as_str();
    // The admin may have renamed it since the last read.
    let config = fresh_interface_config(r, iface)?;
    let block: Vec<&str> = config.lines().collect();
    if block.is_empty() {
        return Err(format!("no {iface} in ndm"));
    }
    let current = description(block.iter().copied());
    let provisional = !ui.explicit && name == DEFAULT_NAME;
    let write = match (current, record.name.as_deref()) {
        (None, _) => true,
        (Some(c), _) if c == name => false,
        (Some(_), Some(_)) if provisional => false,
        (Some(c), Some(last)) => c == last || (ui.explicit && last != name),
        (Some(c), None) => ui.explicit || c == DEFAULT_NAME,
    };
    if write {
        r.run(&format!("interface {iface} description \"{name}\""))?;
    }
    if !provisional {
        record.name = Some(name.to_owned());
    }
    let mut line = format!(
        "{iface} named \"{}\"",
        current.filter(|_| !write).unwrap_or(name)
    );
    if !write && current != Some(name) {
        line.push_str(" in the web UI");
    }
    let global = block.iter().any(|l| l.trim().starts_with("ip global"));
    record.global &= global;
    if ui.global {
        if !global {
            r.run(&format!("interface {iface} ip global auto"))?;
            record.global = true;
        }
        line.push_str(", ip global set");
        return Ok(line);
    }
    // The web UI's page crashes if a policy permits a non-global interface.
    let stale = !global && permitted(&clean(&r.run("show rc ip policy")?), iface);
    if stale {
        r.run(&format!("interface {iface} ip global auto"))?;
        // Ours to remove, also if the removal fails and is retried.
        record.global = true;
    }
    if record.global {
        r.run(&format!("interface {iface} no ip global"))?;
        record.global = false;
    } else if global {
        line.push_str(", ip global from the web UI kept");
    }
    Ok(line)
}

struct Ui {
    name: String,
    explicit: bool,
    global: bool,
}

struct UiConfig {
    name: Option<String>,
    global: bool,
}

struct Main {
    path: PathBuf,
    iface: String,
    mtu: u16,
    fresh: bool,
    record: PathBuf,
    marks: marks::Marks,
    boot: String,
    off: AtomicBool,
}

impl Main {
    fn record(&self) -> Record {
        std::fs::read_to_string(&self.record).map_or_default(|t| parse_record(&t, &self.iface))
    }

    fn init(&self, record: &Record) -> Init {
        self.marks.effective(&self.iface, &record.init)
    }

    fn mark(&self, record: &Record, init: &Init) -> Result<(), String> {
        self.marks
            .put(&self.iface, init)
            .map_err(|e| format!("boot mark: {e}"))?;
        self.note(&Record {
            init: marks::durable(init, &record.init),
            ..record.clone()
        });
        Ok(())
    }

    fn note(&self, record: &Record) {
        let name = record.name.as_deref().unwrap_or_default();
        let global = if record.global { "ours" } else { "-" };
        let text = format!(
            "{}\t{}\t{global}\t{name}\n",
            self.iface,
            record.init.field()
        );
        if let Err(e) = write_durable(&self.record, &text) {
            tracing::warn!("{}: {e}", self.record.display());
        }
    }
}

// Stored as iface, init, "ours" or "-", and name, separated by tabs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Record {
    init: Init,
    global: bool,
    name: Option<String>,
}

fn parse_record(text: &str, iface: &str) -> Record {
    let mut parts = text.lines().next().unwrap_or_default().split('\t');
    if parts.next() != Some(iface) {
        return Record::default();
    }
    Record {
        init: Init::parse(parts.next().unwrap_or_default()),
        global: parts.next() == Some("ours"),
        name: parts.next().filter(|n| valid_name(n)).map(str::to_owned),
    }
}

static UI: OnceLock<UiConfig> = OnceLock::new();
static MAIN: OnceLock<Main> = OnceLock::new();
// Why the main device is no ndm OpkgTun on a Keenetic.
static FALLBACK: OnceLock<String> = OnceLock::new();
type Shown = (Option<Ipv4Addr>, Option<Ipv6Addr>);
const TAILNET_V6: &str = "fd7a:115c:a1e0:";
static RESULT: Mutex<Option<Result<String, String>>> = Mutex::new(None);
pub fn main_off() -> bool {
    MAIN.get().is_some_and(|m| m.off.load(Ordering::Acquire))
}

fn main_down() -> bool {
    main_off() || managed().is_some_and(|i| !exits::link_up_named(&i.to_ascii_lowercase()))
}

pub fn ui_state() -> Option<&'static str> {
    UI.get()?;
    Some(match *lock(&RESULT) {
        None => "pending",
        Some(Ok(_)) => "ok",
        Some(Err(_)) => "failed",
    })
}

pub fn managed() -> Option<&'static str> {
    MAIN.get().map(|m| m.iface.as_str())
}

fn unmanaged_reason(device: &str) -> String {
    FALLBACK.get().map_or_else(
        || format!("{device} is not an ndm OpkgTun interface"),
        |why| format!("no OpkgTun ({why})"),
    )
}

/// ndm only knows its own `OpkgTun` interfaces; any other device breaks its IPv6 route listing and
/// firewall zones.
pub fn warning(name: &str, existed: bool) -> Option<String> {
    let ndm = detect().is_some() && FALLBACK.get().is_none();
    unmanaged(name, existed, ndm).then(|| {
        format!(
            "warning: KeeneticOS detected but {name} is not an ndm-managed OpkgTun interface; \
             leave out --interface to get one"
        )
    })
}

fn unmanaged(name: &str, existed: bool, ndm: bool) -> bool {
    ndm && (!existed || !name.to_ascii_lowercase().starts_with("opkgtun"))
}

pub fn set_zone(options: &mut ermine_net::routing::Options, zone: bool) {
    options.managed = zone;
    options.exit_ifaces = zone.then(|| "opkgtun+".into());
}

pub(crate) fn in_use(device: &str) -> bool {
    ermine_io::tun::in_use(device).unwrap_or(true)
}

fn pick_interface(state: &Path) -> Option<String> {
    detect()?;
    let exits = exits::mapped(state);
    let others = ermine_core::instance::others();
    let recorded = std::fs::read_to_string(sibling(state, ".ndm")).unwrap_or_default();
    let mut ours = marks::Marks::of(state).unfinished();
    ours.insert(
        0,
        recorded.split('\t').next().unwrap_or_default().to_owned(),
    );
    choose_interface(
        &ours,
        |n| !exits.contains(&n),
        |device| !in_use(device) && !others.iter().any(|(_, name)| name == device),
        |device| Path::new("/sys/class/net").join(device).exists(),
    )
}

/// The device of the last run or of a start cut short, else one that ndm does not have: after a
/// boot, ndm shows another program's device before that program starts.
fn choose_interface(
    ours: &[String],
    allowed: impl Fn(u32) -> bool,
    free: impl Fn(&str) -> bool,
    exists: impl Fn(&str) -> bool,
) -> Option<String> {
    let devices: Vec<String> = (0..=exits::MAX_N)
        .filter(|n| allowed(*n))
        .map(|n| format!("opkgtun{n}"))
        .collect();
    let ours = (ours.iter()).filter_map(|o| devices.iter().find(|d| d.eq_ignore_ascii_case(o)));
    let fresh = devices.iter().filter(|d| !exists(d));
    let held = devices.iter().filter(|d| exists(d));
    ours.chain(fresh).chain(held).find(|d| free(d)).cloned()
}

// `fresh`: made bare at start. Returns the commands and whether the admin has it off; `init`
// becomes the mark to store once they have run.
fn create_commands(
    config: &str,
    iface: &str,
    mtu: u16,
    fresh: bool,
    init: &mut Init,
    boot: &str,
) -> (Vec<String>, bool) {
    let head = format!("interface {iface}");
    let exists = config_exists(config, iface);
    if exists && !fresh {
        let up = config.lines().any(|l| l.trim() == "up");
        let (raise, next) = init.admit(up, boot);
        *init = next;
        return if raise {
            (vec![format!("{head} up")], false)
        } else {
            (Vec::new(), !up)
        };
    }
    *init = Init::Set;
    let mut out = if exists {
        Vec::new()
    } else {
        vec![head.clone()]
    };
    for line in [
        format!("ip mtu {mtu}"),
        "ip tcp adjust-mss pmtu".to_owned(),
        "security-level private".to_owned(),
        "up".to_owned(),
    ] {
        out.push(format!("{head} {line}"));
    }
    (out, false)
}

/// The device to run on: with ndm an `OpkgTunN`, else `chosen` or `fallback`. Fails if ndm does not
/// answer.
pub fn main_interface(
    chosen: Option<&str>,
    fallback: &str,
    state: &Path,
    mtu: u16,
) -> Result<String, String> {
    let probe = probe::get();
    let path = detect().unwrap_or_default();
    let marks = marks::Marks::of(state);
    let start = decide(
        probe,
        chosen,
        fallback,
        || pick_interface(state),
        |iface| create_interface(&mut Ndmc(path.clone()), iface, &marks),
    );
    Ok(match start {
        Start::Silent(why) => return Err(why),
        Start::Plain(device) => device,
        Start::Managed {
            device,
            iface,
            fresh,
        } => {
            let _ = MAIN.set(Main {
                path,
                iface,
                mtu,
                fresh,
                record: sibling(state, ".ndm"),
                marks,
                boot: boot_id(),
                off: AtomicBool::new(false),
            });
            device
        }
        Start::Fallback { device, why } => {
            let _ = FALLBACK.set(why.clone());
            health::report(
                Area::Interface,
                Some(format!(
                    "no OpkgTun ({why}), so {device} runs without ndm interface integration"
                )),
            );
            device
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Start {
    Plain(String),
    Silent(String),
    Managed {
        device: String,
        iface: String,
        fresh: bool,
    },
    Fallback {
        device: String,
        why: String,
    },
}

fn decide(
    probe: &probe::Probe,
    chosen: Option<&str>,
    fallback: &str,
    pick: impl FnOnce() -> Option<String>,
    ensure: impl FnOnce(&str) -> Result<bool, NoInterface>,
) -> Start {
    let device = chosen.unwrap_or(fallback).to_owned();
    match &probe.ndm {
        probe::Ndm::Absent => return Start::Plain(device),
        probe::Ndm::Silent(why) if why != probe::NO_NDMC => {
            return Start::Silent(format!("ndm does not answer: {why}"));
        }
        _ => (),
    }
    let picked = match (chosen, probe.no_opkgtun()) {
        (_, Some(why)) => Err(NoInterface::Refused(why)),
        (Some(device), None) => Ok(device.to_owned()),
        (None, None) => {
            let held = || format!("every OpkgTun 0 to {} is held", exits::MAX_N);
            pick().ok_or_else(|| NoInterface::Refused(held()))
        }
    };
    let made = picked.and_then(|picked| {
        let Some(iface) = ndm_interface(&picked) else {
            return Ok(Start::Plain(picked));
        };
        let fresh = ensure(&iface)?;
        Ok(Start::Managed {
            device: picked,
            iface,
            fresh,
        })
    });
    made.unwrap_or_else(|no| match no {
        NoInterface::Refused(why) => Start::Fallback { device, why },
        NoInterface::Silent(why) => Start::Silent(why),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum NoInterface {
    Refused(String),
    Silent(String),
}
impl NoInterface {
    fn new(iface: &str, why: &str) -> Self {
        let why = first_line(why);
        // ndm's errors have a code; anything else is a lost answer.
        if why.contains("error[") || why.contains("critical[") {
            Self::Refused(format!("ndm refused interface {iface}: {why}"))
        } else {
            Self::Silent(format!("ndm did not answer for interface {iface}: {why}"))
        }
    }
}

/// Before the lease, as ndm ignores a kernel TUN it did not make. Returns whether an unfinished
/// start, this or an earlier one, made it.
fn create_interface(
    r: &mut dyn Runner,
    iface: &str,
    marks: &marks::Marks,
) -> Result<bool, NoInterface> {
    if !interface_gone(r, iface).map_err(|e| NoInterface::new(iface, &e))? {
        return Ok(marks.get(iface) == Some(Init::Unknown));
    }
    let mark = |init: &Init| {
        if let Err(e) = marks.put(iface, init) {
            tracing::warn!("{iface}: boot mark: {e}");
        }
    };
    mark(&Init::Unknown);
    let said = r.run(&format!("interface {iface}")).err();
    match interface_config(r, iface) {
        Ok(config) if config_exists(&config, iface) => Ok(true),
        other => {
            let no = match other.err().or(said) {
                Some(why) => NoInterface::new(iface, &why),
                None => NoInterface::Refused(format!(
                    "ndm refused interface {iface}: it did not appear"
                )),
            };
            if matches!(no, NoInterface::Refused(_)) {
                mark(&Init::Set);
            }
            Err(no)
        }
    }
}

pub fn bring_up() {
    let Some(main) = MAIN.get() else { return };
    let asked = Job {
        create: true,
        ..Job::default()
    };
    run_job(&mut Ndmc(main.path.clone()), main, None, asked, true);
    start_worker();
}

fn run_job(r: &mut dyn Runner, main: &Main, ui: Option<&Ui>, asked: Job, create: bool) {
    let mut left = asked;
    let result = step(r, main, ui, &mut left);
    let mut w = lock(&WORK);
    w.create |= create;
    let issue = settle(&mut w, &main.iface, asked, left, result, Instant::now());
    drop(w);
    health::report(Area::Main, issue);
}

/// `--snat-lan` covers private segments only: the devices of ndm's segments, or without ndm's zone
/// their static IPv4 networks. Needs `managed` set.
pub fn scope_snat_lan(options: &mut ermine_net::routing::Options) {
    let snat = options.snat_lan.is_some();
    let (true, Some(path)) = (snat || options.uses_exit_node(), detect()) else {
        return;
    };
    let what = if snat { "--snat-lan" } else { "--exit-node" };
    let scope = lan_scope(&mut Ndmc(path.clone())).unwrap_or_else(|e| {
        tracing::warn!(
            "{what}: ndm's segments unread, none for now: {}",
            first_line(&e)
        );
        Segments::default()
    });
    if options.managed {
        tracing::info!(
            "{what}: masquerading what {:?} forward into the tunnel",
            scope.accept
        );
        ermine_net::routing::set_lan_ifaces(scope.accept.clone(), scope.all.clone());
        options.lan_ifaces = Some(scope.accept);
        options.lan_segments = Some(scope.all);
        return;
    }
    if options.uses_exit_node() {
        ermine_net::routing::set_lan_ifaces(Vec::new(), scope.all.clone());
        options.lan_segments = Some(scope.all);
    }
    let nets = Ndmc(path)
        .run("show running-config")
        .map(|text| private_subnets(&clean(&text)));
    match nets {
        Ok(nets) if !nets.is_empty() => {
            tracing::info!("{what}: masquerading {nets:?}");
            if snat {
                options.snat_lan = Some(nets);
            } else {
                options.exit_lan = Some(nets);
            }
        }
        other => {
            let why = other
                .err()
                .map_or_else(|| "none listed".into(), |e| first_line(&e));
            tracing::warn!("{what}: no private segment found, so no LAN NAT: {why}");
            options.snat_lan = None;
            options.lan_nat_closed = true;
        }
    }
}

pub(crate) const NEVER: Duration = Duration::from_hours(24);

/// Follows the segments on link and address changes and on ndm's netfilter rewrites. A failed read
/// is retried after 1 s, doubling up to 30 s.
pub fn follow_lan(options: &ermine_net::routing::Options) {
    let accepts = options.lan_ifaces.is_some();
    let (true, Some(path)) = (accepts || options.lan_segments.is_some(), detect()) else {
        return;
    };
    let job = Lan {
        ndm: Ndmc(path),
        accepts,
        nets: None,
        failed: false,
        read: false,
        ready: false,
        next: Instant::now(),
        retry: ermine_core::backoff::Backoff::new(Duration::from_secs(1), Duration::from_secs(30)),
    };
    if let Err(e) = worker::add("lan", Box::new(job)) {
        tracing::warn!("LAN NAT: cannot follow ndm's segments: {e}");
    }
}

fn unread_is_news(failed: bool, error: &str) -> bool {
    !failed && !exits::helper_closing(error)
}

#[allow(clippy::struct_excessive_bools)] // Independent flags.
struct Lan {
    ndm: Ndmc,
    accepts: bool,
    nets: Option<Vec<ipnet::IpNet>>,
    failed: bool,
    read: bool,
    ready: bool,
    next: Instant,
    retry: ermine_core::backoff::Backoff,
}

impl worker::Job for Lan {
    fn wants(&self) -> events::Trig {
        events::LINK | events::NETFILTER
    }

    fn turn(&mut self, why: events::Trig) -> Option<Instant> {
        if why != 0 || Instant::now() >= self.next {
            self.next = Instant::now() + NEVER;
            match lan_scope(&mut self.ndm) {
                Ok(scope) => {
                    (self.failed, self.read) = (false, true);
                    self.retry.reset();
                    let accept = if self.accepts {
                        scope.accept
                    } else {
                        Vec::new()
                    };
                    ermine_net::routing::set_lan_ifaces(accept, scope.all);
                    self.nets = self.accepts.then_some(scope.nets);
                }
                Err(e) => {
                    if unread_is_news(self.failed, &e) {
                        tracing::warn!("LAN: ndm's segments unread: {}", first_line(&e));
                    }
                    self.failed = true;
                    self.next = Instant::now() + self.retry.step();
                }
            }
        }
        // The `out` list must not let in what nothing translates yet.
        self.ready = self.ready || ermine_net::routing::ready();
        if self.ready
            && let Some(nets) = &self.nets
            && forwarding::set_lan(nets)
        {
            reshow();
        }
        if self.ready || !self.accepts || !self.read {
            Some(self.next)
        } else {
            Some(Instant::now() + Duration::from_secs(1))
        }
    }
}

fn reshow() {
    let mut w = lock(&WORK);
    w.shown = None;
    w.reshown += 1;
    drop(w);
    worker::poke("main");
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Segments {
    // `security-level private`: accepted into the tunnel and masqueraded.
    accept: Vec<String>,
    nets: Vec<ipnet::IpNet>,
    // Private and protected: kept off an exit's table 52.
    all: Vec<String>,
}

fn lan_scope(ndm: &mut dyn Runner) -> Result<Segments, String> {
    let addresses = ermine_net::netlink::addresses().map_err(|e| e.to_string())?;
    let mut devices = lock(&underlay::DEVICES);
    segment_devices(
        &mut memo::Memo(ndm),
        &addresses,
        &mut devices,
        &mut |name| ermine_net::netlink::ifindex(name).ok(),
    )
}

fn segment_devices(
    ndm: &mut dyn Runner,
    addresses: &[(u32, ipnet::IpNet)],
    devices: &mut underlay::Devices,
    ifindex: &mut dyn FnMut(&str) -> Option<u32>,
) -> Result<Segments, String> {
    let mut out = Segments::default();
    for iface in underlay::parse(&ndm.run("show interface")?)
        .iter()
        .filter(|i| {
            i.up && matches!(i.security.as_str(), "private" | "protected")
                && !i.id.starts_with("OpkgTun")
        })
    {
        let Some((device, index)) = devices.get(ndm, &iface.id, ifindex)?.filter(|(d, _)| {
            d.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        }) else {
            continue;
        };
        let held: Vec<ipnet::IpNet> = addresses
            .iter()
            .filter(|(i, _)| *i == index)
            .map(|(_, net)| net.trunc())
            .collect();
        if out.all.contains(&device) {
            continue;
        }
        if iface.security == "private" && !held.is_empty() {
            out.nets.extend(
                held.into_iter()
                    .filter(|n| n.addr().is_ipv4() && n.prefix_len() > 0),
            );
            out.accept.push(device.clone());
        }
        out.all.push(device);
    }
    out.accept.sort();
    out.all.sort();
    out.nets.sort();
    out.nets.dedup();
    Ok(out)
}

fn private_subnets(config: &str) -> Vec<ipnet::IpNet> {
    let mut out = Vec::new();
    let (mut name, mut private, mut net) = ("", false, None);
    for line in config.lines().chain(std::iter::once("!")) {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("interface ") {
            (name, private, net) = (rest, false, None);
        } else if line == "security-level private" {
            private = true;
        } else if let Some(rest) = line.strip_prefix("ip address ") {
            net = rest.split_once(' ').and_then(|(ip, mask)| {
                let mask = u32::from(mask.parse::<Ipv4Addr>().ok()?);
                let prefix = mask.count_ones();
                (mask.leading_ones() == prefix && (1..32).contains(&prefix))
                    .then_some(())
                    .and(ipnet::Ipv4Net::new(ip.parse().ok()?, u8::try_from(prefix).ok()?).ok())
                    .map(|n| ipnet::IpNet::V4(n.trunc()))
            });
        } else if line == "!" {
            if private && !name.starts_with("OpkgTun") {
                out.extend(net);
            }
            (name, private, net) = ("", false, None);
        }
    }
    out
}

fn ipv6_commands(config: &str, iface: &str, want: Option<Ipv6Addr>) -> Vec<String> {
    let want = want.map(|a| a.to_string());
    let head = format!("interface {iface}");
    let have: Vec<&str> = exits::block(config, iface)
        .into_iter()
        .filter_map(|l| l.strip_prefix("ipv6 address "))
        .collect();
    let mut out: Vec<String> = have
        .iter()
        .filter(|a| a.starts_with(TAILNET_V6) && Some(**a) != want.as_deref())
        .map(|a| format!("{head} no ipv6 address {a}"))
        .collect();
    if let Some(want) = want.filter(|w| !have.contains(&w.as_str())) {
        out.push(format!("{head} ipv6 address {want}"));
    }
    out
}

fn configured_v4(config: &str) -> Option<(Ipv4Addr, &str)> {
    config
        .lines()
        .find_map(|l| l.trim().strip_prefix("ip address "))
        .and_then(|l| l.split_once(' '))
        .and_then(|(a, m)| Some((a.parse::<Ipv4Addr>().ok()?, m.trim())))
}

pub(crate) fn tailnet_v4(a: Ipv4Addr) -> bool {
    a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64
}

fn released_addresses(config: &str, iface: &str) -> Vec<String> {
    let mut out: Vec<String> = configured_v4(config)
        .filter(|(a, m)| tailnet_v4(*a) && *m == forwarding::SUBNET_MASK)
        .map(|(a, _)| format!("interface {iface} ip address {a} {}", forwarding::HOST_MASK))
        .into_iter()
        .collect();
    out.extend(ipv6_commands(config, iface, None));
    out
}

// Without an IPv4 address the web UI reads a running interface as Unknown.
fn shown_addresses(
    config: &str,
    iface: &str,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    mask: &str,
) -> Vec<String> {
    let current = configured_v4(config);
    let ours = current.is_none_or(|(a, _)| tailnet_v4(a));
    let mut out = Vec::new();
    if let Some(v4) = v4.filter(|v4| ours && current != Some((*v4, mask))) {
        out.push(format!("interface {iface} ip address {v4} {mask}"));
    }
    out.extend(ipv6_commands(config, iface, v6));
    out
}

fn picked(addresses: &[ipnet::IpNet]) -> Shown {
    let v4 = addresses.iter().find_map(|a| match a.addr() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    });
    let v6 = addresses.iter().find_map(|a| match a.addr() {
        IpAddr::V6(ip) => Some(ip),
        IpAddr::V4(_) => None,
    });
    (v4, v6)
}

fn shown_in(work: &Work, addresses: &[ipnet::IpNet]) -> bool {
    let want = picked(addresses);
    want == (None, None) || work.shown == Some(want)
}

/// Whether ndm wrote these addresses: the engine adds them to the kernel only after that. None
/// when ndm does not manage the main interface.
pub fn shown(addresses: &[ipnet::IpNet]) -> Option<bool> {
    MAIN.get()?;
    Some(shown_in(&lock(&WORK), addresses))
}

/// ndm keeps its own copy of the node's IPv4 address, with the tailnet mask. If the engine's old
/// /32 is still there, the mask lands on it.
pub fn copies() -> bool {
    MAIN.get().is_some() && forwarding::mask() == forwarding::SUBNET_MASK
}

pub fn observe(snapshot: &Arc<Snapshot>) {
    exits::observe(snapshot);
    if MAIN.get().is_none() {
        return;
    }
    if UI.get().is_some_and(|ui| ui.name.is_none()) {
        let name = exits::network_name(snapshot).unwrap_or_else(|| DEFAULT_NAME.to_owned());
        let mut work = lock(&WORK);
        if work.auto.as_deref() != Some(name.as_str()) {
            work.auto = Some(name);
            work.named += 1;
            if work.ready {
                work.claim = true;
                drop(work);
                start_worker();
                worker::poke("main");
            }
        }
    }
    let (v4, v6) = picked(&snapshot.addresses);
    if v4.is_none() && v6.is_none() {
        return;
    }
    let mut work = lock(&WORK);
    if work.want != Some((v4, v6)) {
        work.want = Some((v4, v6));
        drop(work);
        start_worker();
        worker::poke("main");
    }
}

#[derive(Default)]
struct Work {
    create: bool,
    claim: bool,
    ready: bool,
    auto: Option<String>,
    // Bumped when `auto` changes, so a claim of an older name does not clear a newer one.
    named: u64,
    want: Option<Shown>,
    shown: Option<Shown>,
    // Bumped when the forwarding settings change, so an older show does not count.
    reshown: u64,
    backoff: Backoff,
}

static WORK: LazyLock<Mutex<Work>> = LazyLock::new(Mutex::default);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Job {
    create: bool,
    claim: bool,
    named: u64,
    show: Option<Shown>,
    reshown: u64,
}

impl Job {
    fn of(w: &Work) -> Self {
        Self {
            create: w.create,
            claim: w.claim,
            named: w.named,
            show: w.want.filter(|want| w.shown != Some(*want)),
            reshown: w.reshown,
        }
    }

    fn pending(self) -> bool {
        self.create || self.claim || self.show.is_some()
    }
}

fn step(r: &mut dyn Runner, main: &Main, ui: Option<&Ui>, job: &mut Job) -> Result<(), String> {
    let iface = main.iface.as_str();
    if job.create {
        // Afresh: a cached empty reply would overwrite the settings of an existing interface.
        let config = fresh_interface_config(r, iface)?;
        let record = main.record();
        let mut init = main.init(&record);
        let (commands, off) =
            create_commands(&config, iface, main.mtu, main.fresh, &mut init, &main.boot);
        // The intent first: `up` may succeed and the mark fail.
        if !main.fresh && !commands.is_empty() {
            main.mark(&record, &Init::Raising(main.boot.clone()))?;
        }
        for c in commands {
            r.run(&c)?;
        }
        main.mark(&record, &init)?;
        // The engine raised it before ndm answered: the admin's `down` holds.
        if off
            && !main.off.load(Ordering::Acquire)
            && exits::link_up_named(&iface.to_ascii_lowercase())
        {
            r.run(&format!("interface {iface} down"))?;
        }
        main.off.store(off, Ordering::Release);
        job.create = false;
    }
    if job.claim {
        if let Some(ui) = ui {
            let mut record = main.record();
            let result = claim(r, iface, ui, &mut record);
            main.note(&record);
            *lock(&RESULT) = Some(result.clone());
            result?;
        }
        job.claim = false;
    }
    if let Some((v4, v6)) = job.show {
        let config = fresh_interface_config(r, iface)?;
        let v6 = v6.filter(|_| !probe::get().lacks("ip6"));
        let mut v6_failed = None;
        for c in shown_addresses(&config, iface, v4, v6, forwarding::mask()) {
            match r.run(&c) {
                // IPv6 must not delay the IPv4 SNAT and filter.
                Err(e) if c.contains(" ipv6 ") => {
                    if !no_such_command(&e) {
                        v6_failed.get_or_insert(e);
                    }
                }
                other => drop(other?),
            }
        }
        if let Some(v4) = v4 {
            forwarding::apply(r, iface, v4)?;
        }
        if let Some(e) = v6_failed {
            return Err(e);
        }
        job.show = None;
    }
    Ok(())
}

fn settle(
    w: &mut Work,
    iface: &str,
    asked: Job,
    left: Job,
    result: Result<(), String>,
    now: Instant,
) -> Option<String> {
    if asked.create && !left.create {
        w.create = false;
    }
    if asked.claim && !left.claim && asked.named == w.named {
        w.claim = false;
    }
    if asked.show.is_some() && left.show.is_none() && asked.reshown == w.reshown {
        w.shown = asked.show;
    }
    match result {
        Ok(()) => {
            w.backoff.succeeded();
            None
        }
        Err(e) => {
            let wait = w.backoff.failed(now);
            Some(format!(
                "{iface} in ndm: {}; retrying in {} s",
                first_line(&e),
                wait.as_secs()
            ))
        }
    }
}

fn start_worker() {
    let Some(main) = MAIN.get() else { return };
    let job = MainJob {
        ndm: Ndmc(main.path.clone()),
        main,
        follow: Instant::now(),
        flag: None,
        checked: events::generation(events::GEN_CONFIG),
        looked: None,
        watch: Watch::default(),
    };
    if let Err(e) = worker::add("main", Box::new(job)) {
        health::report(Area::Main, Some(format!("ndm thread: {e}")));
    }
}

struct MainJob {
    ndm: Ndmc,
    main: &'static Main,
    follow: Instant,
    flag: Option<bool>,
    checked: usize,
    looked: Option<Instant>,
    watch: Watch,
}

const LINK_LOOK: Duration = Duration::from_secs(5);

fn should_look(changed: bool, link: bool, last: Option<Instant>, now: Instant) -> bool {
    changed || (link && last.is_none_or(|t| now.duration_since(t) >= LINK_LOOK))
}

impl MainJob {
    // Once per config change, and at link events. Only a successful read settles that generation.
    fn verify_tunnel(&mut self, why: events::Trig) {
        let generation = events::generation(events::GEN_CONFIG);
        let now = Instant::now();
        let changed = generation != self.checked;
        let asked = LOOK.load(Ordering::Acquire);
        let look = if self.watch.at.is_some() {
            self.watch.due(now)
        } else {
            asked || should_look(changed, why & events::LINK != 0, self.looked, now)
        };
        if restart_requested() || !look {
            return;
        }
        let asked = LOOK.swap(false, Ordering::AcqRel);
        self.looked = Some(now);
        let iface = self.main.iface.as_str();
        let read = tunnel_lost(&mut self.ndm, iface);
        if let Err(e) = &read {
            tracing::debug!("{iface}: {e}");
            if asked {
                ask_look();
            }
        } else {
            self.checked = generation;
        }
        let suspected = self.watch.suspect;
        let back = read == Ok(false);
        if self.watch.after(read.ok(), now) {
            health::report(Area::Main, Some(lose_tunnel(iface)));
        } else if back && (suspected || asked) {
            worker::poke("dns");
        }
    }

    fn watching(&self) -> bool {
        self.flag.is_some() && !lock(&WORK).create
    }
}

impl worker::Job for MainJob {
    fn wants(&self) -> events::Trig {
        events::LINK | events::NETFILTER
    }

    fn turn(&mut self, why: events::Trig) -> Option<Instant> {
        if self.watching() && (self.watch.due(Instant::now()) || LOOK.load(Ordering::Acquire)) {
            self.verify_tunnel(0);
        }
        let next = self.settle_turn(why)?;
        // Only while `verify_tunnel` runs on a due time: a past one would spin.
        let at = (self.watching() && !restart_requested())
            .then_some(self.watch.at)
            .flatten();
        Some(at.map_or(next, |t| next.min(t)))
    }
}

impl MainJob {
    fn settle_turn(&mut self, why: events::Trig) -> Option<Instant> {
        if why & worker::Job::wants(self) != 0 {
            self.follow = Instant::now();
        }
        let (asked, auto) = {
            let w = lock(&WORK);
            let job = Job::of(&w);
            let now = Instant::now();
            if job.pending() && w.backoff.due(now) {
                (job, w.auto.clone())
            } else if !w.create && now >= self.follow {
                (Job::default(), None)
            } else {
                return main_waits(&w, job, self.follow);
            }
        };
        if !asked.pending() {
            self.follow = Instant::now()
                + if worker::degraded() {
                    FOLLOW_MAIN
                } else {
                    NEVER
                };
            follow_main(&mut self.ndm, self.main, &mut self.flag);
            self.verify_tunnel(why);
            return Some(Instant::now());
        }
        let ui = UI.get().and_then(|c| {
            Some(Ui {
                name: c.name.clone().or(auto)?,
                explicit: c.name.is_some(),
                global: c.global,
            })
        });
        run_job(&mut self.ndm, self.main, ui.as_ref(), asked, false);
        Some(Instant::now())
    }
}

fn main_waits(w: &Work, job: Job, follow: Instant) -> Option<Instant> {
    let retry = w.backoff.next().filter(|_| job.pending());
    let follow = (!w.create).then_some(follow);
    retry.into_iter().chain(follow).min()
}

const FOLLOW_MAIN: Duration = Duration::from_secs(5);

// A switch in the web UI makes `up` and `down` the admin's. ndm is read only when the link flag
// changes.
fn follow_main(r: &mut dyn Runner, main: &Main, flag: &mut Option<bool>) {
    let up = exits::link_up_named(&main.iface.to_ascii_lowercase());
    if *flag == Some(up) {
        return;
    }
    let switched = flag.is_some();
    if switched {
        memo::fresh(&format!("show rc interface {}", main.iface));
    }
    let Ok(config) = interface_config(r, &main.iface) else {
        return;
    };
    *flag = Some(up);
    if config.is_empty() {
        return;
    }
    let switched_on = config.lines().any(|l| l.trim() == "up");
    let record = main.record();
    if !switched_on
        && main.init(&record) != Init::Set
        && let Err(e) = main.mark(&record, &Init::Set)
    {
        tracing::warn!("{}: {e}", main.iface);
    }
    main.off.store(!switched_on, Ordering::Release);
    if switched {
        worker::poke("dns");
    }
}

pub fn stand_down(device: &str) {
    if !ermine_net::cleanup::config_owed() {
        return;
    }
    let (Some(path), Some(iface)) = (detect(), ndm_interface(device)) else {
        return;
    };
    let mut ndm = Ndmc(path);
    let forwarding = forwarding::remove(&mut ndm, &iface)
        .inspect_err(|e| tracing::warn!("cannot clear ndm forwarding on {iface}: {e}"));
    if confirmed_lost(&mut ndm, &iface, || std::thread::sleep(CONFIRM)) {
        drop_orphan_addresses(device);
    }
    if release_addresses(&mut ndm, &iface) && forwarding.is_ok() {
        let _ = ermine_net::cleanup::set_config(false)
            .inspect_err(|e| tracing::warn!("cleanup ledger: {e}"));
    }
}

fn drop_orphan_addresses(device: &str) {
    let Ok(index) = ermine_net::netlink::ifindex(device) else {
        return;
    };
    let Ok(all) = ermine_net::netlink::addresses() else {
        return;
    };
    if let Err(e) = exits::apply(&orphan_ops(&all, index)) {
        tracing::warn!("cannot clear the addresses ndm left on {device}: {e}");
    }
}

/// Removes the tailnet IPv6 address in ndm before the kernel loses it: ndm reinstalls a static
/// address that vanishes.
pub fn release_ipv6(device: &str) {
    if !ermine_net::cleanup::config_owed() {
        return;
    }
    let (Some(path), Some(iface)) = (detect(), ndm_interface(device)) else {
        return;
    };
    let released = release_v6(&mut Ndmc(path), &iface);
    if released.is_empty() {
        return;
    }
    // ndm answers before it takes the address out of the kernel.
    let deadline = Instant::now() + Duration::from_secs(1);
    while ermine_net::netlink::ifindex(device).is_ok_and(|index| {
        ermine_net::netlink::addresses().is_ok_and(|all| {
            all.iter().any(|(i, a)| {
                *i == index && matches!(a.addr(), IpAddr::V6(v6) if released.contains(&v6))
            })
        })
    }) {
        if Instant::now() >= deadline {
            tracing::warn!("ndm kept the tailnet IPv6 address on {iface}");
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn release_v6(r: &mut dyn Runner, iface: &str) -> Vec<Ipv6Addr> {
    let config = match fresh_interface_config(r, iface) {
        Ok(config) => config,
        Err(e) => {
            tracing::warn!("cannot read {iface} in ndm: {e}");
            return Vec::new();
        }
    };
    ipv6_commands(&config, iface, None)
        .into_iter()
        .filter_map(|c| {
            r.run(&c).inspect_err(|e| tracing::warn!("{c}: {e}")).ok()?;
            c.rsplit(' ').next()?.split('/').next()?.parse().ok()
        })
        .collect()
}

fn release_addresses(r: &mut dyn Runner, iface: &str) -> bool {
    let config = match interface_config(r, iface) {
        Ok(config) => config,
        Err(e) => {
            tracing::warn!("cannot read {iface} in ndm: {e}");
            return false;
        }
    };
    let mut clean = true;
    for c in released_addresses(&config, iface) {
        if let Err(e) = r.run(&c) {
            tracing::warn!("{c}: {e}");
            clean = false;
        }
    }
    clean
}

/// In every process of ours, before it uses `ermine_net`.
pub fn register() {
    if detect().is_none() && !Path::new("/opt/etc/ndm").is_dir() {
        return;
    }
    ermine_net::manager::set(ermine_net::manager::Manager {
        name: "ndm",
        chains: "_NDM_",
        zones: "_NDM_SL_FORWARD",
        // The first policy slot.
        probe: (0x0fff_faaa, 4096),
        exit_lan: (exits::PREF_LAN, exits::PREF_LAN_END),
        rewrites: || Some(Box::new(rewrites::Rewrites::new()?)),
    });
}

pub fn install() {
    ermine_dns::router::register(&dns::NdmResolver);
    if let Some(path) = detect() {
        underlay::install(path);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiName {
    Tailnet,
    Named(String),
}

/// Stays off with a warning where it cannot work. True: tunnel routes belong in the main table,
/// the only one the web UI and connection policies see.
#[must_use]
pub fn configure(name: Option<UiName>, device: &str, global: bool) -> bool {
    let Some(name) = name else { return false };
    let name = match name {
        UiName::Tailnet => None,
        UiName::Named(name) => Some(name),
    };
    if MAIN.get().is_none() {
        let why = unmanaged_reason(device);
        health::report(Area::WebUi, Some(format!("--keenetic-ui is off: {why}")));
        return false;
    }
    UI.set(UiConfig { name, global }).is_ok()
}

pub fn device_ready() {
    let Some(ui) = UI.get() else { return };
    let mut work = lock(&WORK);
    work.ready = true;
    work.claim = ui.name.is_some() || work.auto.is_some();
    drop(work);
    start_worker();
    worker::poke("main");
}

pub fn write_status(verbose: bool, out: &mut String) {
    use std::fmt::Write as _;
    // Some admin edits raise no event. This is a LocalAPI thread, so `er-ndm` needs the wake.
    events::notify(events::STATUS);
    exits::refresh();
    let probe = probe::get_if_run().filter(|p| p.ndm != probe::Ndm::Absent);
    let ui = UI.get();
    if probe.is_none() && ui.is_none() && !exits::configured() {
        return;
    }
    let interface = match (MAIN.get(), FALLBACK.get()) {
        (Some(main), _) => {
            let device = main.iface.to_ascii_lowercase();
            let off = main_off() && !exits::link_up_named(&device);
            Some(format!(
                "{}{}",
                main.iface,
                if off { " off in the web UI" } else { "" }
            ))
        }
        (None, Some(why)) => Some(format!("kernel TUN, no OpkgTun ({why})")),
        (None, None) => None,
    };
    let ui_state = ui.map(|ui| match lock(&RESULT).clone() {
        None => (ui, Err("pending".to_owned())),
        Some(Ok(line)) => (ui, Ok(line)),
        Some(Err(e)) => (ui, Err(format!("failed: {e}"))),
    });
    if !verbose {
        let mut parts: Vec<String> = probe.map(probe::summary_short).into_iter().collect();
        parts.extend(interface);
        if let Some((ui, state)) = &ui_state {
            let name = ui
                .name
                .as_deref()
                .map_or_else(String::new, |n| format!(" {n}"));
            match state {
                Ok(_) => parts.push(format!("UI{name} ok")),
                Err(e) => parts.push(format!("UI{name} {e}")),
            }
        }
        parts.extend(exits::summary());
        let _ = writeln!(out, "keenetic {}", parts.join(", "));
        return;
    }
    out.push_str("keenetic\n");
    if let Some(p) = probe {
        probe::write_items(p, out);
    }
    if let Some(interface) = interface {
        let _ = writeln!(out, "  {:<10} {interface}", "interface");
    }
    if let Some((_, state)) = ui_state {
        let line = state.unwrap_or_else(|e| format!("{} {e}", managed().unwrap_or_default()));
        let _ = writeln!(out, "  {:<10} {line}", "ui");
    }
    if probe.is_some() {
        dns::write_block(out);
    }
    exits::write_status(out);
}

fn name_servers(rc: &str) -> impl Iterator<Item = (String, Option<&str>, Option<&str>)> {
    rc.split("config, name = name-server")
        .skip(1)
        .filter_map(|block| {
            let address = field(block, "address")?;
            let address = field(block, "port")
                .map_or_else(|| address.to_owned(), |port| format!("{address}:{port}"));
            Some((
                address,
                field(block, "domain"),
                field(block, "on").or_else(|| field(block, "interface")),
            ))
        })
}

pub(crate) fn field<'a>(block: &'a str, name: &str) -> Option<&'a str> {
    block
        .lines()
        .find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(':'))
        .map(str::trim)
}

#[cfg(test)]
pub mod tests {
    pub(crate) fn child(marker: &str, test: &str) -> Option<()> {
        ermine_core::testing::rerun_in_child(test, marker)
            .unwrap()
            .then_some(())
    }

    use super::*;

    static STOPS: AtomicUsize = AtomicUsize::new(0);
    fn count_stop() {
        STOPS.fetch_add(1, Ordering::AcqRel);
    }

    #[test]
    fn an_unread_segment_list_is_read_again_soon() {
        use super::worker::Job as _;
        let now = std::time::Instant::now();
        let second = std::time::Duration::from_secs(1);
        let mut lan = super::Lan {
            ndm: super::Ndmc("/nonexistent".into()),
            accepts: false,
            nets: None,
            failed: false,
            read: true,
            ready: false,
            next: now,
            retry: ermine_core::backoff::Backoff::new(second, 30 * second),
        };
        let next = lan.turn(0);
        assert!(lan.failed);
        assert!(next.is_some_and(|at| at < now + 40 * second));
    }

    #[test]
    fn a_lost_tunnel_stops_ermine_for_a_new_start() {
        let before = reset_generation();
        let issue = lose_tunnel("OpkgTun3");
        assert!(
            issue.contains("OpkgTun3") && issue.contains("missing"),
            "{issue}"
        );
        assert!(restart_requested());
        assert!(reset_generation() > before);
        assert!(!WORK.lock().unwrap().create);
        on_restart(count_stop);
        let _ = lose_tunnel("OpkgTun3");
        assert_eq!(STOPS.load(Ordering::Acquire), 1);
    }

    #[test]
    fn a_loss_is_confirmed_by_a_later_read() {
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let mut w = Watch::default();
        assert!(!w.due(t0));
        assert!(!w.after(Some(true), t0));
        assert!(!w.due(t0 + Duration::from_millis(500)));
        assert!(w.due(at(1)));
        assert!(w.after(Some(true), at(1)));
        let mut w = Watch::default();
        assert!(!w.after(Some(true), t0));
        assert!(!w.after(Some(false), at(1)));
        assert!(!w.due(at(100)));
        assert!(!w.after(Some(true), at(2)));
        let mut w = Watch::default();
        assert!(!w.after(None, t0));
        assert!(!w.due(at(1)) && w.due(at(3)));
        assert!(!w.after(None, at(3)));
        assert!(!w.due(at(8)) && w.due(at(9)));
        assert!(!w.after(Some(true), at(9)));
        assert!(!w.after(None, at(10)));
        assert!(w.after(Some(true), at(13)));
    }

    #[test]
    fn a_stop_confirms_a_loss_after_a_pause() {
        let log = std::cell::RefCell::new(Vec::new());
        let mut ndm = crate::Script(|cmd: &str| {
            log.borrow_mut().push(cmd.to_owned());
            Ok(String::new())
        });
        let pause = || log.borrow_mut().push("pause".to_owned());
        assert!(confirmed_lost(&mut ndm, "OpkgTun3", pause));
        assert_eq!(
            *log.borrow(),
            [
                "show rc interface OpkgTun3",
                "pause",
                "show rc interface OpkgTun3"
            ]
        );
        let mut present = Fake {
            lines: vec!["interface OpkgTun3\n    up\n!".to_owned()],
            ..Fake::default()
        };
        let mut paused = false;
        assert!(!confirmed_lost(&mut present, "OpkgTun3", || paused = true));
        assert!(!paused);
        let mut answers = vec!["config, name = interface: \n    up: yes\n", ""];
        let mut blip = crate::Script(|_: &str| Ok(answers.pop().unwrap().to_owned()));
        assert!(!confirmed_lost(&mut blip, "OpkgTun3", || {}));
    }

    #[test]
    fn an_empty_answer_is_a_missing_interface_everywhere() {
        let mut log = Vec::new();
        let mut ndm = crate::Script(|cmd: &str| {
            log.push(cmd.to_owned());
            Ok(String::new())
        });
        assert_eq!(interface_gone(&mut ndm, "OpkgTun3"), Ok(true));
        let (_main_dir, main) = test_main("OpkgTun3", false, "quiet");
        let mut job = Job {
            create: true,
            ..Job::default()
        };
        step(&mut ndm, &main, None, &mut job).unwrap();
        assert!(log.iter().any(|c| c == "interface OpkgTun3"), "{log:?}");
        assert!(log.iter().any(|c| c.ends_with("ip mtu 1280")));
    }

    #[test]
    fn link_events_alone_look_for_the_tunnel_at_most_every_few_seconds() {
        let t0 = Instant::now();
        let later = |s| t0 + Duration::from_secs(s);
        assert!(should_look(true, false, Some(t0), later(1)));
        assert!(should_look(false, true, None, t0));
        assert!(!should_look(false, true, Some(t0), later(1)));
        assert!(should_look(false, true, Some(t0), later(6)));
        assert!(!should_look(false, false, None, later(60)));
    }

    #[test]
    fn a_create_reads_the_interface_afresh() {
        let there = std::cell::Cell::new(false);
        let mut log = Vec::new();
        let mut ndm = crate::Script(|cmd: &str| {
            log.push(cmd.to_owned());
            if cmd.starts_with("show rc interface") {
                return Ok(if there.get() {
                    "config, name = interface: \n    up: yes\n".to_owned()
                } else {
                    String::new()
                });
            }
            Ok(String::new())
        });
        crate::memo::enable();
        assert_eq!(interface_gone(&mut ndm, "OpkgTun3"), Ok(true));
        there.set(true);
        let (_main_dir, main) = test_main("OpkgTun3", false, "afresh");
        let mut job = Job {
            create: true,
            ..Job::default()
        };
        step(&mut ndm, &main, None, &mut job).unwrap();
        assert!(!log.iter().any(|c| c == "interface OpkgTun3"), "{log:?}");
    }

    #[test]
    fn a_lost_tunnel_is_seen_through_a_sticky_read() {
        crate::memo::enable();
        let mut ndm = Fake {
            lines: vec!["interface OpkgTun3\n    up\n!".to_owned()],
            ..Fake::default()
        };
        assert_eq!(interface_gone(&mut ndm, "OpkgTun3"), Ok(false));
        ndm.lines.clear();
        assert_eq!(tunnel_lost(&mut ndm, "OpkgTun3"), Ok(true));
    }

    #[test]
    fn a_stop_after_ndm_lost_the_tunnel_takes_its_global_addresses() {
        let net = |s: &str| -> ipnet::IpNet { s.parse().unwrap() };
        let addrs = [
            (7, net("100.64.0.10/10")),
            (7, net("100.100.100.100/32")),
            (7, net("fd7a:115c:a1e0::1/128")),
            (7, net("10.9.9.9/32")),
            (7, net("fe80::1/64")),
            (8, net("100.64.0.10/32")),
        ];
        let ops = orphan_ops(&addrs, 7);
        assert_eq!(ops.len(), 4, "{ops:?}");
    }

    #[test]
    fn a_failed_create_waits_for_its_retry() {
        let mut w = Work {
            create: true,
            claim: false,
            ready: true,
            auto: None,
            named: 0,
            want: None,
            shown: None,
            reshown: 0,
            backoff: Backoff::new(),
        };
        let start = Instant::now();
        let now = start + Duration::from_secs(1);
        let wait = w.backoff.failed(now);
        assert_eq!(main_waits(&w, Job::of(&w), start), Some(now + wait));
        w.create = false;
        w.claim = true;
        assert_eq!(main_waits(&w, Job::of(&w), start), Some(start));
        w.claim = false;
        assert_eq!(main_waits(&w, Job::of(&w), start), Some(start));
    }

    #[test]
    fn ndm_commands_publish_recovery_progress_once_the_daemon_is_gone()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::FileExt;
        if child(
            "ERMINE_NDM_PROGRESS_CHILD",
            "tests::ndm_commands_publish_recovery_progress_once_the_daemon_is_gone",
        )
        .is_some()
        {
            return Ok(());
        }
        SOCKET_OK.store(false, Ordering::Relaxed);
        let dir = ermine_core::testing::TempDir::new("ndm-progress")?;
        let path = dir.join("progress");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        file.write_all_at(&0_u32.to_le_bytes(), 0)?;
        ermine_core::instance::track_recovery(file.try_clone()?)?;
        let mut bytes = [0; 4];
        Ndmc("/bin/echo".into()).run("show version")?;
        file.read_exact_at(&mut bytes, 0)?;
        assert_eq!(u32::from_le_bytes(bytes), 0);
        ermine_core::instance::recovering();
        Ndmc("/bin/echo".into()).run("show version")?;
        file.read_exact_at(&mut bytes, 0)?;
        assert_eq!(u32::from_le_bytes(bytes), 1);
        assert!(Ndmc("/missing-ndmc".into()).run("show version").is_err());
        file.read_exact_at(&mut bytes, 0)?;
        assert_eq!(u32::from_le_bytes(bytes), 2);
        Ok(())
    }

    #[test]
    fn snat_lan_takes_only_private_segments() {
        let config = "interface GigabitEthernet1\n    security-level public\n    ip address dhcp\n!\n\
            interface Bridge0\n    security-level private\n    ip address 192.168.1.1 255.255.255.0\n    up\n!\n\
            interface Bridge1\n    security-level protected\n    ip address 10.1.30.1 255.255.255.0\n!\n\
            interface Bridge2\n    ip address 10.1.31.1 255.255.255.0\n!\n\
            interface Bridge3\n    security-level private\n    ip address 10.1.32.1 255.0.255.0\n!\n\
            interface WifiMaster0/AccessPoint2\n    security-level private\n!\n\
            interface OpkgTun0\n    security-level private\n    ip address 100.64.0.1 255.255.255.255\n!\n\
            interface OpkgTun1\n    security-level private\n    ip address 192.0.2.1 255.255.255.0";
        let nets = private_subnets(config);
        assert_eq!(
            nets,
            vec!["192.168.1.0/24".parse::<ipnet::IpNet>().unwrap()]
        );
    }

    #[test]
    fn lan_nat_takes_the_private_devices_that_hold_an_address() {
        struct Ndm(Vec<String>, bool);
        impl Runner for Ndm {
            fn tunnel_gone(&mut self) -> Result<bool, String> {
                Ok(false)
            }
            fn run(&mut self, cmd: &str) -> Result<String, String> {
                if self.1 {
                    return Err("ndm is busy".into());
                }
                self.0.push(cmd.to_owned());
                let block = |name: &str, id: &str, state: &str, level: &str| {
                    format!(
                        "interface, name = {name}:\n id: {id}\n state: {state}\n security-level: {level}\n"
                    )
                };
                match cmd {
                    "show interface" => Ok([
                        block("Home", "Bridge0", "up", "private"),
                        block("Guest", "Bridge1", "up", "protected"),
                        block("Lab", "Bridge2", "up", "private"),
                        block("Off", "Bridge3", "down", "private"),
                        block("Wan", "Bridge4", "up", "public"),
                        block("Tailnet", "OpkgTun0", "up", "private"),
                    ]
                    .concat()),
                    c => c
                        .strip_prefix("show interface Bridge")
                        .and_then(|c| c.strip_suffix(" system-name"))
                        .map(|n| format!("system-name: br{n}"))
                        .ok_or_else(|| format!("unexpected: {cmd}")),
                }
            }
        }
        let addresses = [
            (7, "192.168.1.1/24"),
            (7, "fd00:1::1/64"),
            (7, "2001:db8:1::1/64"),
            (8, "10.1.30.1/24"),
        ]
        .map(|(i, p)| (i, p.parse().unwrap()));
        let known = ["br0", "br1", "br2", "br3", "br4"];
        let index = |name: &str| known.iter().position(|n| *n == name);
        let index = |name: &str| index(name).map(|i| 7 + u32::try_from(i).unwrap());
        let mut index = index;
        let mut ndm = Ndm(Vec::new(), false);
        let mut devices = underlay::Devices::default();
        let scope = segment_devices(&mut ndm, &addresses, &mut devices, &mut index).unwrap();
        assert_eq!(scope.accept, ["br0"]);
        assert_eq!(
            scope.nets,
            ["192.168.1.0/24".parse::<ipnet::IpNet>().unwrap()]
        );
        assert_eq!(scope.all, ["br0", "br1", "br2"]);
        assert_eq!(ndm.0.len(), 4, "{:?}", ndm.0);
        ndm.0.clear();
        assert_eq!(
            segment_devices(&mut ndm, &addresses, &mut devices, &mut index),
            Ok(scope)
        );
        assert_eq!(ndm.0, ["show interface"]);
        ndm.0.clear();
        let mut moved = |name: &str| if name == "br1" { Some(20) } else { index(name) };
        segment_devices(&mut ndm, &addresses, &mut devices, &mut moved).unwrap();
        assert_eq!(
            ndm.0,
            ["show interface", "show interface Bridge1 system-name"]
        );
        ndm.1 = true;
        assert!(segment_devices(&mut ndm, &addresses, &mut devices, &mut index).is_err());
    }

    #[test]
    fn warns_only_on_keenetic_without_a_managed_opkgtun() {
        assert!(unmanaged("ermine0", true, true));
        assert!(unmanaged("opkgtun0", false, true));
        assert!(!unmanaged("opkgtun0", true, true));
        assert!(!unmanaged("OpkgTun1", true, true));
        assert!(!unmanaged("ermine0", false, false));
    }

    #[test]
    fn the_nodes_addresses_replace_old_ones_and_leave_the_users() {
        let v4: Ipv4Addr = "100.64.0.6".parse().expect("v4");
        let v6: Ipv6Addr = "fd7a:115c:a1e0::6".parse().expect("v6");
        let fresh = "interface OpkgTun5\n    up\n!\n";
        assert_eq!(
            shown_addresses(fresh, "OpkgTun5", Some(v4), Some(v6), forwarding::HOST_MASK),
            [
                "interface OpkgTun5 ip address 100.64.0.6 255.255.255.255",
                "interface OpkgTun5 ipv6 address fd7a:115c:a1e0::6",
            ]
        );
        let old = "interface OpkgTun5\n    ip address 100.64.0.5 255.255.255.255\n    \
                   ipv6 address fd7a:115c:a1e0::5\n    ipv6 address 2001:db8::1\n!\n";
        assert_eq!(
            shown_addresses(old, "OpkgTun5", Some(v4), Some(v6), forwarding::HOST_MASK),
            [
                "interface OpkgTun5 ip address 100.64.0.6 255.255.255.255",
                "interface OpkgTun5 no ipv6 address fd7a:115c:a1e0::5",
                "interface OpkgTun5 ipv6 address fd7a:115c:a1e0::6",
            ]
        );
        let same = "interface OpkgTun5\n    ip address 100.64.0.6 255.255.255.255\n    \
                    ipv6 address fd7a:115c:a1e0::6\n!\n";
        assert_eq!(
            shown_addresses(same, "OpkgTun5", Some(v4), Some(v6), forwarding::HOST_MASK),
            [""; 0]
        );
        assert_eq!(
            shown_addresses(same, "OpkgTun5", Some(v4), Some(v6), "255.192.0.0"),
            ["interface OpkgTun5 ip address 100.64.0.6 255.192.0.0"]
        );
        let user = "interface OpkgTun5\n    ip address 10.1.1.1 255.255.255.0\n!\n";
        assert_eq!(
            shown_addresses(user, "OpkgTun5", Some(v4), None, forwarding::HOST_MASK),
            [""; 0]
        );
    }

    #[test]
    fn ipv6_addresses_read_back_as_ndm_stores_them() {
        let rc = "config, name = interface: \nname: OpkgTun5\n\
                  config, name = ipv6: \nconfig, name = address: \nauto: no\n\
                  config, name = address: \nblock: fd7a:115c:a1e0::6/128\n\
                  config, name = up, final = yes: \nup: yes\n";
        let config = config_lines("OpkgTun5", rc);
        assert!(
            config.contains("    ipv6 address fd7a:115c:a1e0::6\n"),
            "{config}"
        );
        assert!(config.contains("    up\n"), "{config}");
    }

    pub fn rc_of(config: &str, iface: &str) -> Result<String, String> {
        let head = format!("interface {iface}");
        let lines: Vec<&str> = config
            .lines()
            .skip_while(|l| l.trim_end() != head)
            .take_while(|l| l.trim() != "!")
            .collect();
        if lines.is_empty() {
            return Err(format!("unable to find {iface}"));
        }
        Ok(rc_form(iface, lines.iter().skip(1).map(|l| l.trim())).expect("an rc form"))
    }

    #[test]
    fn narrow_reads_word_it_as_the_running_config() {
        let rc = "\u{1b}[K\n   config, name = interface: \n  name: OpkgTun9\n\n  config, name = description, final = yes: \n  description: a b: Exit c\n\n  config, name = security-level: \n  public: yes\n\n  config, name = ip: \n  config, name = address: \n  address: 192.0.2.9\n  mask: 255.255.255.255\n\n  config, name = mtu, final = yes: \n  mtu: 1280\n\n  config, name = global: \n  priority: 175\n\n  config, name = tcp: \n  config, name = adjust-mss: \n  pmtu: yes\n\n  config, name = ipv6: \n  config, name = address: \n  auto: no\n\n  config, name = prefix: \n  auto: no\n\n  config, name = up, final = yes: \n  up: yes\n";
        assert_eq!(
            config_lines("OpkgTun9", &clean(rc)),
            "interface OpkgTun9\n    description \"a b: Exit c\"\n    security-level public\n    \
             ip address 192.0.2.9 255.255.255.255\n    ip mtu 1280\n    ip global 175\n    \
             ip tcp adjust-mss pmtu\n    up\n!\n"
        );
        let wrapped = "\u{1b}[K\n           config, name = interface: \n                 name: OpkgTun1\n\n               config, name = description, final = yes: \n              description: example: Exit exit-a\n                           100.64.0.7\n\n               config, name = security-level: \n                   public: yes\n";
        assert_eq!(
            config_lines("OpkgTun1", &clean(wrapped)),
            "interface OpkgTun1\n    description \"example: Exit exit-a 100.64.0.7\"\n    security-level public\n!\n"
        );
        let down = "config, name = interface: \n name: OpkgTun9\n config, name = ip: \n";
        assert_eq!(config_lines("OpkgTun9", down), "interface OpkgTun9\n!\n");
    }

    #[test]
    fn a_missing_interface_reads_as_empty_and_a_failure_does_not() {
        let says = |e: &'static str| crate::Script(move |_: &str| Err(e.to_owned()));
        let missing = "ndmc: exit status: 127: Network::Interface::Base error[6553609]: unable to find OpkgTun9";
        assert_eq!(
            interface_config(&mut says(missing), "OpkgTun9"),
            Ok(String::new())
        );
        assert!(interface_config(&mut says("ndmc: timed out"), "OpkgTun9").is_err());
    }

    fn test_main(iface: &str, fresh: bool, name: &str) -> (ermine_core::testing::TempDir, Main) {
        let dir = ermine_core::testing::TempDir::new(&format!("main-{name}")).expect("dir");
        let record = dir.join("main.ndm");
        let marks = record.with_extension("init");
        let main = Main {
            path: PathBuf::new(),
            iface: iface.to_owned(),
            mtu: 1280,
            fresh,
            record,
            marks: marks::Marks::at(marks),
            boot: "b1".to_owned(),
            off: AtomicBool::new(false),
        };
        (dir, main)
    }

    #[test]
    fn a_failed_read_keeps_the_request_to_look() {
        let (_dir, main) = test_main("OpkgTun9", false, "look");
        let main: &'static Main = Box::leak(Box::new(main));
        let mut job = MainJob {
            ndm: Ndmc("/nonexistent/ndmc".into()),
            main,
            follow: Instant::now(),
            flag: Some(true),
            checked: events::generation(events::GEN_CONFIG),
            looked: None,
            watch: Watch::default(),
        };
        ask_look();
        job.verify_tunnel(0);
        assert!(job.watch.at.is_some() && LOOK.load(Ordering::Acquire));
    }

    #[test]
    fn creates_only_a_missing_interface() {
        let create = |config: &str, fresh: bool, mut init: Init| {
            let (commands, off) = create_commands(config, "OpkgTun5", 1280, fresh, &mut init, "b2");
            (commands, off, init)
        };
        let (made, off, init) = create("interface OpkgTun1\n    up\n!\n", false, Init::Unknown);
        assert_eq!(made[0], "interface OpkgTun5");
        assert!(!made.iter().any(|c| c.contains("ip address")));
        assert_eq!(
            made.last().map(String::as_str),
            Some("interface OpkgTun5 up")
        );
        assert!(!off);
        assert_eq!(init, Init::Set);
        let (made, _, init) = create("interface OpkgTun5\n!\n", true, Init::Unknown);
        assert_eq!(
            made,
            [
                "interface OpkgTun5 ip mtu 1280",
                "interface OpkgTun5 ip tcp adjust-mss pmtu",
                "interface OpkgTun5 security-level private",
                "interface OpkgTun5 up"
            ]
        );
        assert_eq!(init, Init::Set);
    }

    #[test]
    fn up_and_down_of_an_existing_interface_are_the_admins() {
        let (up, down) = ("interface OpkgTun5\n    up\n!\n", "interface OpkgTun5\n!\n");
        let seen = |boot: &str| Init::Seen(boot.to_owned());
        let create = |config: &str, mut init: Init| {
            let (commands, off) = create_commands(config, "OpkgTun5", 1280, false, &mut init, "b2");
            (commands, off, init)
        };
        assert_eq!(create(down, Init::Set), (vec![], true, Init::Set));
        assert_eq!(create(up, Init::Set), (vec![], false, Init::Set));
        let raised = vec!["interface OpkgTun5 up".to_owned()];
        assert_eq!(
            create(down, Init::Unknown),
            (raised.clone(), false, seen("b2"))
        );
        assert_eq!(
            create(down, seen("b1")),
            (raised.clone(), false, seen("b2"))
        );
        assert_eq!(create(down, seen("b2")), (vec![], true, Init::Set));
        let raising = |b: &str| Init::Raising(b.to_owned());
        assert_eq!(create(down, raising("b2")), (raised, false, seen("b2")));
        assert_eq!(create(up, raising("b2")), (vec![], false, seen("b2")));
        assert_eq!(create(up, raising("b1")), (vec![], false, Init::Set));
        assert_eq!(create(up, Init::Unknown), (vec![], false, seen("b2")));
        // Up in this boot may be our raise; after a reboot it is the saved config.
        assert_eq!(create(up, seen("b2")), (vec![], false, seen("b2")));
        assert_eq!(create(up, seen("b1")), (vec![], false, Init::Set));
        for init in [
            Init::Unknown,
            seen("b1"),
            Init::Raising("b1".to_owned()),
            Init::Set,
        ] {
            assert_eq!(Init::parse(&init.field()), init);
        }
        assert_eq!(Init::parse("seen:"), Init::Unknown);
    }

    #[test]
    fn a_lost_answer_is_not_sent_again() {
        let run = |e: fn() -> socket::Error, seen: bool, cmd: &str| {
            let (ok, was_seen) = (AtomicBool::new(true), AtomicBool::new(seen));
            let mut ndmc_ran = false;
            let ndmc = || {
                ndmc_ran = true;
                Ok("ndmc".to_owned())
            };
            let got = via_socket(cmd, &ok, &was_seen, || Err(e()), ndmc);
            assert_eq!(ndmc_ran, got.is_ok());
            assert_eq!(ok.load(Ordering::Relaxed), seen);
            got
        };
        let lost = || socket::Error::Lost("answer timed out".to_owned());
        let unsent = || socket::Error::Unsent("refused".to_owned());
        assert!(run(lost, true, "ip nat X").is_err_and(|e| e.contains("answer timed out")));
        assert_eq!(run(lost, true, "show rc ip nat").as_deref(), Ok("ndmc"));
        assert_eq!(run(lost, false, "ip nat X").as_deref(), Ok("ndmc"));
        assert_eq!(run(unsent, true, "ip nat X").as_deref(), Ok("ndmc"));
        assert_eq!(run(unsent, false, "ip nat X").as_deref(), Ok("ndmc"));
    }

    #[test]
    fn a_raise_records_its_intent_first() {
        let (_main_dir, main) = test_main("OpkgTun3", false, "intent");
        main.note(&Record {
            init: Init::Seen("b0".to_owned()),
            ..Record::default()
        });
        let mut ndm = Refusing {
            inner: Fake {
                lines: vec!["interface OpkgTun3\n!".to_owned()],
                ..Fake::default()
            },
            refuse: vec!["interface OpkgTun3 up"],
        };
        let mut job = Job {
            create: true,
            ..Job::default()
        };
        assert!(step(&mut ndm, &main, None, &mut job).is_err());
        assert_eq!(main.init(&main.record()), Init::Raising("b1".to_owned()));
        ndm.refuse.clear();
        assert_eq!(step(&mut ndm, &main, None, &mut job), Ok(()));
        assert_eq!(main.init(&main.record()), Init::Seen("b1".to_owned()));
        assert_eq!(main.record().init, Init::Seen("b0".to_owned()));
    }

    #[test]
    fn a_new_interface_costs_two_flash_writes_ever() {
        let (_main_dir, main) = test_main("OpkgTun8", false, "new");
        let mut ndm = Fake {
            lines: vec!["interface OpkgTun8\n    up\n!\n".to_owned()],
            ..Fake::default()
        };
        let job = || Job {
            create: true,
            ..Job::default()
        };
        assert_eq!(step(&mut ndm, &main, None, &mut job()), Ok(()));
        assert_eq!(main.record().init, Init::Seen(String::new()));
        assert_eq!(main.init(&main.record()), Init::Seen("b1".to_owned()));
        let (_next_dir, base) = test_main("OpkgTun8", false, "new2");
        let next = Main {
            boot: "b2".to_owned(),
            record: main.record.clone(),
            ..base
        };
        assert_eq!(step(&mut ndm, &next, None, &mut job()), Ok(()));
        assert_eq!(next.record().init, Init::Set);
        assert!(!ndm.log.iter().any(|c| c.ends_with(" up")));
    }

    #[test]
    fn a_switch_while_running_is_the_admins() {
        let (_main_dir, main) = test_main("OpkgTun97", false, "follow");
        main.note(&Record {
            init: Init::Seen("b1".to_owned()),
            ..Record::default()
        });
        let mut ndm = Fake {
            lines: vec!["interface OpkgTun97\n!".to_owned()],
            ..Fake::default()
        };
        crate::memo::enable();
        interface_config(&mut ndm, "OpkgTun97").unwrap();
        let reads = ndm.log.len();
        let mut flag = None;
        follow_main(&mut ndm, &main, &mut flag);
        assert_eq!(ndm.log.len(), reads);
        assert_eq!(main.record().init, Init::Set);
        assert!(main.off.load(Ordering::Acquire));
        follow_main(&mut ndm, &main, &mut flag);
        assert_eq!(ndm.log.len(), reads);
        let (tx, turns) = std::sync::mpsc::channel();
        worker::add("dns", Box::new(DnsTurns(tx))).unwrap();
        turns.recv().unwrap();
        flag = Some(true);
        follow_main(&mut ndm, &main, &mut flag);
        assert_eq!(ndm.log.len(), reads + 1);
        assert_eq!(
            turns.recv_timeout(Duration::from_secs(10)),
            Ok(events::WAKE)
        );
    }

    struct DnsTurns(std::sync::mpsc::Sender<events::Trig>);
    impl worker::Job for DnsTurns {
        fn wants(&self) -> events::Trig {
            0
        }
        fn turn(&mut self, why: events::Trig) -> Option<Instant> {
            let _ = self.0.send(why);
            Some(Instant::now() + NEVER)
        }
    }

    #[test]
    fn the_main_record_is_per_interface() {
        let record = Record {
            init: Init::Set,
            global: true,
            name: Some("Tail net".to_owned()),
        };
        let text = "OpkgTun0\tset\tours\tTail net\n";
        assert_eq!(parse_record(text, "OpkgTun0"), record);
        assert_eq!(parse_record(text, "OpkgTun1"), Record::default());
        assert_eq!(parse_record("", "OpkgTun0"), Record::default());
    }

    #[derive(Default)]
    struct Fake {
        lines: Vec<String>,
        policies: String,
        log: Vec<String>,
    }
    impl Runner for Fake {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            self.log.push(cmd.to_owned());
            if let Some(iface) = cmd.strip_prefix("show rc interface ") {
                return rc_of(&self.lines.join("\n"), iface);
            }
            if cmd == "show rc ip policy" {
                return Ok(self.policies.clone());
            }
            Ok(String::new())
        }
    }

    #[test]
    fn only_an_enabled_permit_of_the_interface_counts() {
        let rc = "config, name = policy: \n name: P\n config, name = permit: \n no: yes\n enabled: no\n interface: OpkgTun0\n config, name = permit: \n enabled: yes\n interface: ISP\n";
        assert!(!permitted(rc, "OpkgTun0"));
        assert!(permitted(rc, "ISP"));
    }

    #[test]
    fn claim_keeps_an_existing_priority() {
        let block = |extra: &str| Fake {
            lines: vec![format!("interface OpkgTun0\n    up\n{extra}!\nother")],
            ..Fake::default()
        };
        let ui = |name: &str, global| Ui {
            name: name.to_owned(),
            explicit: true,
            global,
        };
        let named = |global| Record {
            name: Some("Tail net".to_owned()),
            global,
            ..Record::default()
        };
        let mut f = block("");
        let mut record = Record::default();
        assert_eq!(
            claim(&mut f, "OpkgTun0", &ui("Tail net", true), &mut record).as_deref(),
            Ok("OpkgTun0 named \"Tail net\", ip global set")
        );
        assert_eq!(
            f.log[1..],
            [
                "interface OpkgTun0 description \"Tail net\"",
                "interface OpkgTun0 ip global auto"
            ]
        );
        assert_eq!(record, named(true));
        let mut f = block("    description \"Tail net\"\n    ip global 900\n");
        assert!(claim(&mut f, "OpkgTun0", &ui("Tail net", true), &mut named(false)).is_ok());
        assert_eq!(f.log.len(), 1);
        let mut f = block("");
        assert!(
            claim(
                &mut f,
                "OpkgTun0",
                &ui("Tail net", false),
                &mut Record::default()
            )
            .is_ok()
        );
        assert_eq!(
            f.log[1..],
            [
                "interface OpkgTun0 description \"Tail net\"",
                "show rc ip policy"
            ]
        );
        let mut record = named(true);
        let mut f = block("    description \"Tail net\"\n    ip global 900\n");
        assert!(claim(&mut f, "OpkgTun0", &ui("Tail net", false), &mut record).is_ok());
        assert_eq!(f.log[1..], ["interface OpkgTun0 no ip global"]);
        assert_eq!(record, named(false));
        let mut f = block("    description \"Tail net\"\n    ip global 900\n");
        assert_eq!(
            claim(
                &mut f,
                "OpkgTun0",
                &ui("Tail net", false),
                &mut named(false)
            )
            .as_deref(),
            Ok("OpkgTun0 named \"Tail net\", ip global from the web UI kept")
        );
        assert_eq!(f.log.len(), 1);
        let mut f = block("");
        f.policies = "config, name = policy: \n name: P\n config, name = permit: \n \
                      enabled: yes\n interface: OpkgTun0\n"
            .to_owned();
        assert!(
            claim(
                &mut f,
                "OpkgTun0",
                &ui("Tail net", false),
                &mut named(false)
            )
            .is_ok()
        );
        assert_eq!(
            f.log[f.log.len() - 2..],
            [
                "interface OpkgTun0 ip global auto",
                "interface OpkgTun0 no ip global"
            ]
        );
        let mut f = Fake::default();
        assert!(claim(&mut f, "OpkgTun0", &ui("x", true), &mut Record::default()).is_err());
    }

    #[test]
    fn a_failed_removal_of_our_global_is_done_by_the_retry() {
        let config = std::cell::RefCell::new(String::from(
            "interface OpkgTun0\n    description \"x\"\n!\n",
        ));
        let mut fail = true;
        let mut f = Script(|cmd: &str| match cmd {
            "show rc interface OpkgTun0" => rc_of(&config.borrow(), "OpkgTun0"),
            "show rc ip policy" => Ok(
                "config, name = policy: \n name: P\n config, name = permit: \n \
                 enabled: yes\n interface: OpkgTun0\n"
                    .to_owned(),
            ),
            "interface OpkgTun0 ip global auto" => {
                *config.borrow_mut() =
                    "interface OpkgTun0\n    description \"x\"\n    ip global 900\n!\n".to_owned();
                Ok(String::new())
            }
            "interface OpkgTun0 no ip global" if std::mem::take(&mut fail) => {
                Err("timed out".to_owned())
            }
            "interface OpkgTun0 no ip global" => {
                *config.borrow_mut() = "interface OpkgTun0\n    description \"x\"\n!\n".to_owned();
                Ok(String::new())
            }
            _ => Ok(String::new()),
        });
        let ui = Ui {
            name: "x".to_owned(),
            explicit: true,
            global: false,
        };
        let mut record = Record::default();
        assert!(claim(&mut f, "OpkgTun0", &ui, &mut record).is_err());
        let line = claim(&mut f, "OpkgTun0", &ui, &mut record);
        assert_eq!(line.as_deref(), Ok("OpkgTun0 named \"x\""));
        assert!(!config.borrow().contains("ip global"));
    }

    #[test]
    fn claim_keeps_a_name_from_the_web_ui() {
        let renamed = |current: &str, wanted: &str, explicit, last: Option<&str>| {
            let mut f = Fake {
                lines: vec![format!(
                    "interface OpkgTun0\n    description \"{current}\"\n    ip global 900\n!\n"
                )],
                ..Fake::default()
            };
            let ui = Ui {
                name: wanted.to_owned(),
                explicit,
                global: true,
            };
            let mut record = Record {
                name: last.map(str::to_owned),
                ..Record::default()
            };
            let line = claim(&mut f, "OpkgTun0", &ui, &mut record).unwrap_or_default();
            assert_eq!(record.name.as_deref(), Some(wanted));
            let wrote = f.log.iter().any(|c| c.contains("description"));
            (wrote, line)
        };
        let kept = (
            false,
            "OpkgTun0 named \"Mine\" in the web UI, ip global set".to_owned(),
        );
        assert_eq!(renamed("Mine", "tail", false, Some("tail")), kept);
        assert_eq!(renamed("Mine", "next", false, Some("tail")), kept);
        assert_eq!(renamed("Mine", "Tail net", true, Some("Tail net")), kept);
        assert!(renamed("tail", "next", false, Some("tail")).0);
        assert!(renamed("Mine", "Other", true, Some("Tail net")).0);
        assert!(renamed("Mine", "Tail net", true, None).0);
        assert!(!renamed("Mine", "tail", false, None).0);
        assert!(renamed(DEFAULT_NAME, "tail", false, None).0);
    }

    #[test]
    fn the_name_before_the_map_is_never_recorded() {
        let claimed = |current: Option<&str>, last: Option<&str>| {
            let described = current.map_or_default(|c| format!("    description \"{c}\"\n"));
            let mut f = Fake {
                lines: vec![format!("interface OpkgTun0\n{described}!\n")],
                ..Fake::default()
            };
            let ui = Ui {
                name: DEFAULT_NAME.to_owned(),
                explicit: false,
                global: false,
            };
            let mut record = Record {
                name: last.map(str::to_owned),
                ..Record::default()
            };
            assert!(claim(&mut f, "OpkgTun0", &ui, &mut record).is_ok());
            let wrote = f.log.iter().any(|c| c.contains("description"));
            (wrote, record.name)
        };
        assert_eq!(
            claimed(Some("tail"), Some("tail")),
            (false, Some("tail".to_owned()))
        );
        assert_eq!(claimed(None, None), (true, None));
    }

    #[test]
    fn a_claim_reads_the_interface_afresh() {
        crate::memo::enable();
        let mut ndm = Fake {
            lines: vec!["interface OpkgTun0\n    description \"Mine\"\n!\n".to_owned()],
            ..Fake::default()
        };
        interface_config(&mut ndm, "OpkgTun0").unwrap();
        let before = ndm.log.len();
        let ui = Ui {
            name: "tail".to_owned(),
            explicit: false,
            global: false,
        };
        assert!(claim(&mut ndm, "OpkgTun0", &ui, &mut Record::default()).is_ok());
        assert!(
            ndm.log[before..]
                .iter()
                .any(|c| c == "show rc interface OpkgTun0")
        );
    }

    fn probe_with(ndm: probe::Ndm, components: &[&str]) -> probe::Probe {
        probe::Probe {
            ndm,
            components: components.iter().map(|c| (*c).to_owned()).collect(),
            ip6tables: true,
            ram: None,
        }
    }

    #[test]
    fn the_main_interface_falls_back_to_a_kernel_tun() {
        let up = || probe::Ndm::Answering {
            transport: "socket",
            release: "5.1.8".to_owned(),
            model: String::new(),
        };
        let fine = |_: &str| Ok(true);
        let never = || -> Option<String> { panic!("picked") };
        let start =
            |p: &probe::Probe, chosen, pick: Option<&str>, ensure: Result<bool, NoInterface>| {
                decide(
                    p,
                    chosen,
                    "ermine0",
                    || pick.map(str::to_owned),
                    |_| ensure.clone(),
                )
            };
        let p = probe_with(probe::Ndm::Absent, &[]);
        assert_eq!(
            decide(&p, None, "ermine0", never, fine),
            Start::Plain("ermine0".to_owned())
        );
        let p = probe_with(up(), &["base", "opkg"]);
        assert_eq!(
            start(&p, None, Some("opkgtun1"), Ok(false)),
            Start::Managed {
                device: "opkgtun1".to_owned(),
                iface: "OpkgTun1".to_owned(),
                fresh: false
            }
        );
        let fallback = |start: Start| match start {
            Start::Fallback { device, why } => (device, why),
            other => panic!("{other:?}"),
        };
        let (device, why) = fallback(start(
            &p,
            None,
            Some("opkgtun1"),
            Err(NoInterface::new("OpkgTun1", "Command::Base error[7]: x")),
        ));
        assert_eq!(device, "ermine0");
        assert!(why.starts_with("ndm refused"), "{why}");
        let (device, why) = fallback(start(&p, None, None, Ok(false)));
        assert_eq!(device, "ermine0");
        assert!(why.contains("is held"), "{why}");
        let (device, _) = fallback(start(
            &p,
            Some("opkgtun4"),
            None,
            Err(NoInterface::Refused("no".to_owned())),
        ));
        assert_eq!(device, "opkgtun4");
        assert!(matches!(
            start(
                &p,
                None,
                Some("opkgtun1"),
                Err(NoInterface::new("OpkgTun1", "ndmc: timed out"))
            ),
            Start::Silent(_)
        ));
        assert_eq!(
            decide(&p, Some("wg9"), "ermine0", never, fine),
            Start::Plain("wg9".to_owned())
        );
        let p = probe_with(up(), &["base", "ip6"]);
        let (_, why) = fallback(decide(&p, None, "ermine0", never, fine));
        assert!(why.contains("opkg component"), "{why}");
        let p = probe_with(probe::Ndm::Silent("ndmc: timed out".to_owned()), &[]);
        assert!(matches!(
            decide(&p, None, "ermine0", never, fine),
            Start::Silent(_)
        ));
        let p = probe_with(probe::Ndm::Silent(probe::NO_NDMC.to_owned()), &[]);
        let (device, _) = fallback(decide(&p, None, "ermine0", never, fine));
        assert_eq!(device, "ermine0");
    }

    #[test]
    fn the_main_interface_is_the_last_one_or_a_new_one() {
        let pick = |recorded: &str, busy: &[&str], there: &[&str]| {
            choose_interface(
                &[String::new(), recorded.to_owned()],
                |n| n != 2,
                |d| !busy.contains(&d),
                |d| there.contains(&d),
            )
        };
        // After a boot both exist, and neither is attached.
        let there = ["opkgtun0", "opkgtun1"];
        assert_eq!(pick("OpkgTun1", &[], &there).as_deref(), Some("opkgtun1"));
        assert_eq!(pick("", &[], &there).as_deref(), Some("opkgtun3"));
        assert_eq!(
            pick("OpkgTun1", &["opkgtun1"], &there).as_deref(),
            Some("opkgtun3")
        );
        assert_eq!(pick("OpkgTun2", &[], &[]).as_deref(), Some("opkgtun0"));
        let all: Vec<String> = (0..=exits::MAX_N).map(|n| format!("opkgtun{n}")).collect();
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        assert_eq!(pick("", &["opkgtun0"], &all).as_deref(), Some("opkgtun1"));
    }

    struct Refusing {
        inner: Fake,
        refuse: Vec<&'static str>,
    }
    impl Runner for Refusing {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            if self.refuse.iter().any(|r| cmd == *r || *r == "*") {
                return Err(format!("Network::Interface::Base error[1]: refused {cmd}"));
            }
            self.inner.run(cmd)
        }
    }

    #[test]
    fn ipv6_address_refusals_do_not_stop_the_rest() {
        fn says<'a>(
            fake: &'a mut Fake,
            e: &'static str,
        ) -> crate::Script<impl FnMut(&str) -> Result<String, String> + 'a> {
            crate::Script(move |cmd: &str| {
                if cmd.contains(" ipv6 ") {
                    return Err(e.to_owned());
                }
                fake.run(cmd)
            })
        }
        let (_main_dir, main) = test_main("OpkgTun3", false, "show");
        let show = Some((
            Some(Ipv4Addr::new(100, 64, 0, 6)),
            Some("fd7a:115c:a1e0::6".parse().expect("ip")),
        ));
        let fake = || Fake {
            lines: vec!["interface OpkgTun3\n!".to_owned()],
            ..Fake::default()
        };
        let v4_set = |ndm: &Fake| ndm.log.iter().any(|c| c.contains(" ip address 100.64.0.6"));

        let missing = "Command::Base error[7405600]: no such command: ipv6.";
        let mut ndm = fake();
        let mut job = Job {
            show,
            ..Job::default()
        };
        assert_eq!(
            step(&mut says(&mut ndm, missing), &main, None, &mut job),
            Ok(())
        );
        assert!(job.show.is_none());
        assert!(v4_set(&ndm));

        let mut ndm = fake();
        let busy = "Network::Interface::Base error[1]: busy";
        let mut job = Job {
            show,
            ..Job::default()
        };
        assert!(step(&mut says(&mut ndm, busy), &main, None, &mut job).is_err());
        assert!(job.show.is_some());
        assert!(v4_set(&ndm));
    }

    #[test]
    fn creating_the_interface_tells_refused_from_made() {
        let dir = ermine_core::testing::TempDir::new("create").expect("dir");
        let marks = marks::Marks::at(dir.join("init"));
        let mut refused = Refusing {
            inner: Fake::default(),
            refuse: vec!["interface OpkgTun3"],
        };
        let e = create_interface(&mut refused, "OpkgTun3", &marks).expect_err("refused");
        assert!(matches!(e, NoInterface::Refused(_)), "{e:?}");
        let mut there = Refusing {
            inner: Fake {
                lines: vec!["interface OpkgTun3\n!".to_owned()],
                ..Fake::default()
            },
            refuse: vec!["*"],
        };
        assert_eq!(
            create_interface(&mut there, "OpkgTun3", &marks),
            Err(NoInterface::new(
                "OpkgTun3",
                "Network::Interface::Base error[1]: refused show rc interface OpkgTun3"
            ))
        );
        there.refuse.clear();
        assert_eq!(create_interface(&mut there, "OpkgTun3", &marks), Ok(false));
        assert_eq!(there.inner.log, ["show rc interface OpkgTun3"]);
        let mut quiet = Fake::default();
        let e = create_interface(&mut quiet, "OpkgTun3", &marks).expect_err("absent");
        assert!(
            matches!(&e, NoInterface::Refused(why) if why.ends_with("it did not appear")),
            "{e:?}"
        );
        assert_eq!(marks.unfinished(), [] as [String; 0]);

        // ndm makes it but both answers are lost: the next start still sets it up.
        let mut fake = Fake::default();
        let mut mute = crate::Script(|cmd: &str| {
            if cmd == "interface OpkgTun3" {
                fake.lines.push(format!("{cmd}\n!"));
            }
            if !fake.lines.is_empty() {
                return Err("ndmc: timed out".to_owned());
            }
            fake.run(cmd)
        });
        let e = create_interface(&mut mute, "OpkgTun3", &marks).expect_err("silent");
        assert!(matches!(e, NoInterface::Silent(_)), "{e:?}");
        assert_eq!(marks.unfinished(), ["OpkgTun3"]);
        assert_eq!(create_interface(&mut fake, "OpkgTun3", &marks), Ok(true));
    }

    #[test]
    fn bring_up_failures_retry_with_the_settings_of_a_fresh_interface() {
        let (_main_dir, main) = test_main("OpkgTun3", true, "fresh");
        let mut ndm = Refusing {
            inner: Fake {
                lines: vec!["interface OpkgTun3\n!".to_owned()],
                ..Fake::default()
            },
            refuse: vec!["interface OpkgTun3 up"],
        };
        let mut job = Job {
            create: true,
            ..Job::default()
        };
        assert!(step(&mut ndm, &main, None, &mut job).is_err());
        assert!(job.create);
        ndm.refuse.clear();
        assert_eq!(step(&mut ndm, &main, None, &mut job), Ok(()));
        assert!(!job.create);
        let mtu = ndm
            .inner
            .log
            .iter()
            .filter(|c| c.ends_with("ip mtu 1280"))
            .count();
        assert_eq!(mtu, 2, "{:?}", ndm.inner.log);
    }

    #[test]
    fn main_work_backs_off_keeps_what_applied_and_clears() {
        let (_main_dir, main) = test_main("OpkgTun0", false, "work");
        let ui = Ui {
            name: "Tail".to_owned(),
            explicit: true,
            global: false,
        };
        let v4: Ipv4Addr = "100.64.0.6".parse().expect("v4");
        let mut w = Work {
            create: false,
            claim: true,
            ready: true,
            auto: None,
            named: 0,
            want: Some((Some(v4), None)),
            shown: None,
            reshown: 0,
            backoff: Backoff::new(),
        };
        let mut ndm = Refusing {
            inner: Fake {
                lines: vec!["interface OpkgTun0\n    up\n!".to_owned()],
                ..Fake::default()
            },
            refuse: vec!["interface OpkgTun0 ip address 100.64.0.6 255.255.255.255"],
        };
        let now = Instant::now();
        let mut issues = Vec::new();
        for _ in 0..2 {
            let asked = Job::of(&w);
            assert!(asked.pending() && w.backoff.due(now + Duration::from_secs(60)));
            let mut left = asked;
            let result = step(&mut ndm, &main, Some(&ui), &mut left);
            issues.push(settle(&mut w, &main.iface, asked, left, result, now));
        }
        assert!(!w.claim);
        let named = ndm
            .inner
            .log
            .iter()
            .filter(|c| c.contains("description"))
            .count();
        assert_eq!(named, 1, "{:?}", ndm.inner.log);
        assert!(
            issues[0]
                .as_deref()
                .is_some_and(|i| i.ends_with("retrying in 3 s")),
            "{issues:?}"
        );
        assert!(
            issues[1]
                .as_deref()
                .is_some_and(|i| i.ends_with("retrying in 6 s")),
            "{issues:?}"
        );
        assert!(!w.backoff.due(now + Duration::from_secs(5)));
        ndm.refuse.clear();
        let asked = Job::of(&w);
        let mut left = asked;
        let result = step(&mut ndm, &main, Some(&ui), &mut left);
        assert_eq!(settle(&mut w, &main.iface, asked, left, result, now), None);
        assert_eq!(w.shown, Some((Some(v4), None)));
        assert!(!Job::of(&w).pending());
        assert!(w.backoff.due(now));
    }

    #[test]
    fn a_read_cut_by_shutdown_is_not_news() {
        assert!(unread_is_news(false, "ndmc: timed out"));
        assert!(!unread_is_news(true, "ndmc: timed out"));
        assert!(!unread_is_news(false, "network helper closed for shutdown"));
    }

    #[test]
    fn addresses_count_as_shown_only_after_their_show() {
        let mut w = Work {
            create: false,
            claim: false,
            ready: true,
            auto: None,
            named: 0,
            want: None,
            shown: None,
            reshown: 0,
            backoff: Backoff::new(),
        };
        let net = |s: &str| s.parse::<ipnet::IpNet>().unwrap_or_default();
        let old = [net("100.64.0.6/32"), net("fd7a:115c:a1e0::6/128")];
        let new = [net("100.64.0.7/32"), net("fd7a:115c:a1e0::6/128")];
        w.want = Some(picked(&old));
        assert!(!shown_in(&w, &old));
        let asked = Job::of(&w);
        let left = Job {
            show: None,
            ..asked
        };
        let now = Instant::now();
        assert_eq!(settle(&mut w, "OpkgTun0", asked, left, Ok(()), now), None);
        assert!(shown_in(&w, &old));
        assert!(!shown_in(&w, &new));
        w.want = Some(picked(&new));
        let asked = Job::of(&w);
        assert!(settle(&mut w, "OpkgTun0", asked, asked, Err("busy".into()), now).is_some());
        assert!(!shown_in(&w, &new));
        let left = Job {
            show: None,
            ..asked
        };
        assert_eq!(settle(&mut w, "OpkgTun0", asked, left, Ok(()), now), None);
        assert!(shown_in(&w, &new) && !shown_in(&w, &old));
        assert!(shown_in(&w, &[]));
    }

    #[test]
    fn a_claim_asked_during_a_step_survives_it() {
        let mut w = Work {
            create: false,
            claim: true,
            ready: true,
            auto: Some("Tailscale".to_owned()),
            named: 1,
            want: None,
            shown: None,
            reshown: 0,
            backoff: Backoff::new(),
        };
        let now = Instant::now();
        let asked = Job::of(&w);
        w.auto = Some("example".to_owned());
        w.named += 1;
        let left = Job {
            claim: false,
            ..asked
        };
        assert_eq!(settle(&mut w, "OpkgTun0", asked, left, Ok(()), now), None);
        assert!(w.claim);
        w.claim = false;
        let asked = Job::of(&w);
        w.claim = true;
        w.create = true;
        assert_eq!(settle(&mut w, "OpkgTun0", asked, asked, Ok(()), now), None);
        assert!(w.claim && w.create);
        let asked = Job::of(&w);
        let left = Job {
            create: false,
            claim: false,
            ..asked
        };
        assert_eq!(settle(&mut w, "OpkgTun0", asked, left, Ok(()), now), None);
        assert!(!w.claim && !w.create);
        w.want = Some((Some(Ipv4Addr::new(100, 64, 0, 6)), None));
        let asked = Job::of(&w);
        w.shown = None;
        w.reshown += 1;
        let left = Job {
            show: None,
            ..asked
        };
        assert_eq!(settle(&mut w, "OpkgTun0", asked, left, Ok(()), now), None);
        assert!(Job::of(&w).show.is_some());
        let asked = Job::of(&w);
        let left = Job {
            show: None,
            ..asked
        };
        settle(&mut w, "OpkgTun0", asked, left, Ok(()), now);
        assert!(Job::of(&w).show.is_none());
    }

    #[test]
    fn name_servers_skip_what_cannot_bootstrap() {
        let block = |address: &str, domain: &str, interface: &str| {
            format!(
                "           server: \n              address: {address}\n               domain: {domain}\n               global: 700\n            interface: {interface}\n\n"
            )
        };
        let text = [
            block("198.51.100.1", "", "GigabitEthernet1"),
            block("fe80::1", "", "GigabitEthernet1"),
            block("2001:db8::53", "", "PPPoE0"),
            block("10.0.0.53", "corp.example", "GigabitEthernet1"),
            block("100.100.100.100", "", "OpkgTun0"),
            block("127.0.0.1", "", "Loopback0"),
            block("garbage", "", "GigabitEthernet1"),
        ]
        .concat();
        let want: Vec<IpAddr> = vec![
            "198.51.100.1".parse().expect("ip"),
            "2001:db8::53".parse().expect("ip"),
        ];
        assert_eq!(parse_name_servers(&text), want);
        assert_eq!(parse_name_servers("no servers"), Vec::<IpAddr>::new());
    }

    #[test]
    fn names_and_interfaces() {
        for ok in ["Tailscale", "Tail net (ermine)", "a.b_c-d"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "a\"b", "a\nb", "a;b", "\\", &"x".repeat(NAME_LIMIT + 1)] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert_eq!(ndm_interface("opkgtun0").as_deref(), Some("OpkgTun0"));
        assert_eq!(ndm_interface("OpkgTun12").as_deref(), Some("OpkgTun12"));
        assert_eq!(ndm_interface("opkgtun"), None);
        assert_eq!(ndm_interface("tun0"), None);
    }

    #[test]
    fn a_clean_exit_gives_back_the_mask_and_the_tailnet_ipv6_address() {
        let run = "interface OpkgTun0\n    ip address 100.64.0.46 255.192.0.0\n    \
            ipv6 address fd7a:115c:a1e0::46\n    ipv6 address 2001:db8::1\n    up\n!\n";
        assert_eq!(
            released_addresses(run, "OpkgTun0"),
            [
                "interface OpkgTun0 ip address 100.64.0.46 255.255.255.255",
                "interface OpkgTun0 no ipv6 address fd7a:115c:a1e0::46",
            ]
        );
        for untouched in [
            "interface OpkgTun0\n    ip address 100.64.0.46 255.255.255.255\n    up\n!\n",
            "interface OpkgTun0\n    ip address 10.1.1.1 255.192.0.0\n    up\n!\n",
            "interface OpkgTun0\n    up\n!\n",
        ] {
            assert_eq!(released_addresses(untouched, "OpkgTun0"), [""; 0]);
        }
    }

    #[test]
    fn before_kernel_cleanup_ndm_lets_go_of_only_the_tailnet_ipv6_address() {
        let mut ndm = Fake {
            lines: vec![
                "interface OpkgTun0\n    ip address 100.64.0.46 255.192.0.0\n    \
                ipv6 address fd7a:115c:a1e0::46\n    ipv6 address 2001:db8::1\n    up\n!"
                    .into(),
            ],
            ..Fake::default()
        };
        let released: Vec<Ipv6Addr> = vec!["fd7a:115c:a1e0::46".parse().unwrap()];
        assert_eq!(release_v6(&mut ndm, "OpkgTun0"), released);
        assert_eq!(
            ndm.log,
            [
                "show rc interface OpkgTun0",
                "interface OpkgTun0 no ipv6 address fd7a:115c:a1e0::46",
            ]
        );
        ndm.lines =
            vec!["interface OpkgTun0\n    ip address 100.64.0.46 255.192.0.0\n    up\n!".into()];
        ndm.log.clear();
        assert!(release_addresses(&mut ndm, "OpkgTun0"));
        assert_eq!(
            ndm.log,
            [
                "show rc interface OpkgTun0",
                "interface OpkgTun0 ip address 100.64.0.46 255.255.255.255",
            ]
        );
    }

    #[test]
    fn exec_feeds_input_and_returns_output_or_the_first_line_of_a_failure() {
        let sh = |script, input| exec("sh", &["sh", "-c", script], input);
        let out = sh("cat; echo done", Some(b"in\n".as_slice()));
        assert_eq!(out.as_deref(), Ok("in\ndone\n"));
        for script in ["echo nope; exit 3", "echo nope >&2; exit 3"] {
            assert_eq!(sh(script, None), Err("sh: status 3: nope".to_owned()));
        }
    }

    #[test]
    fn detects_an_executable_ndmc() {
        use std::os::unix::fs::PermissionsExt;
        let dir = ermine_core::testing::TempDir::new("ndm").expect("dir");
        let dir_s = dir.to_str().expect("utf8").to_owned();
        assert_eq!(detect_in(&["/nonexistent-ermine", &dir_s]), None);
        let f = dir.join("ndmc");
        std::fs::write(&f, "#!/bin/sh\n").expect("write");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).expect("mode");
        assert_eq!(detect_in(&[&dir_s]), None);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).expect("mode");
        assert_eq!(detect_in(&["/nonexistent-ermine", &dir_s]), Some(f));
    }
}
