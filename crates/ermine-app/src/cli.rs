//! The command line: one table of flags for parsing, checks and help.
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ermine_core::settings::{Pqc, UnderlayFamily};
use lexopt::Arg;

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // Built once at startup.
pub(crate) enum Command {
    Login(Common),
    Up(Up),
    Check(Up),
    Client {
        socket: PathBuf,
        tool: crate::localapi::Tool,
    },
    Release(crate::upgrade::Task),
}

#[derive(Debug)]
pub(crate) struct Common {
    pub(crate) server: String,
    pub(crate) state: PathBuf,
    /// `--state mem:`: no identity file, and a logout on stop.
    pub(crate) ephemeral: bool,
    pub(crate) auth_key_file: Option<PathBuf>,
    pub(crate) ca_file: Option<PathBuf>,
    pub(crate) hostname: Option<String>,
    pub(crate) tags: Vec<String>,
    pub(crate) endpoint: Vec<SocketAddr>,
    pub(crate) tailscaled_state: Option<PathBuf>,
    pub(crate) lookups: ermine_core::lookups::Options,
}

// /var is in RAM on KeeneticOS.
fn default_state(keenetic: bool) -> &'static str {
    if keenetic {
        "/opt/var/lib/ermine/state.json"
    } else {
        "/var/lib/ermine/state.json"
    }
}

impl Default for Common {
    fn default() -> Self {
        Self {
            server: "https://controlplane.tailscale.com".into(),
            state: default_state(Path::new("/opt/etc/ndm").is_dir()).into(),
            ephemeral: false,
            auth_key_file: None,
            ca_file: None,
            hostname: None,
            tags: Vec::new(),
            endpoint: Vec::new(),
            tailscaled_state: None,
            lookups: ermine_core::lookups::Options::default(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Up {
    pub(crate) common: Common,
    pub(crate) listen: u16,
    pub(crate) interface: String,
    pub(crate) auto: Auto,
    pub(crate) instance: Option<u8>,
    pub(crate) dataplane: crate::dataplane::Config,
    pub(crate) routing: crate::routing::Options,
    pub(crate) localapi: crate::localapi::Options,
    pub(crate) dns_listen: Option<SocketAddr>,
    pub(crate) accept_dns: bool,
    #[cfg(feature = "keenetic")]
    pub(crate) keenetic_ui: Option<crate::keenetic::UiName>,
    #[cfg(feature = "keenetic")]
    pub(crate) keenetic_exits: Option<Vec<String>>,
    pub(crate) relay_port: Option<u16>,
    pub(crate) port_mapping: bool,
    pub(crate) pqc: Pqc,
    pub(crate) pqc_require: Vec<String>,
    pub(crate) log: ermine_core::log::Target,
}

impl Default for Up {
    fn default() -> Self {
        Self {
            common: Common::default(),
            listen: 41641,
            interface: "ermine0".into(),
            auto: Auto {
                listen: true,
                interface: true,
                socket: true,
            },
            instance: None,
            dataplane: crate::dataplane::Config::default(),
            routing: crate::routing::Options {
                firewall: true,
                ..crate::routing::Options::default()
            },
            localapi: crate::localapi::Options::default(),
            dns_listen: None,
            accept_dns: false,
            #[cfg(feature = "keenetic")]
            keenetic_ui: None,
            #[cfg(feature = "keenetic")]
            keenetic_exits: None,
            relay_port: None,
            port_mapping: true,
            pqc: Pqc::Auto,
            pqc_require: Vec::new(),
            log: ermine_core::log::Target::Stderr,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Auto {
    pub(crate) listen: bool,
    pub(crate) interface: bool,
    pub(crate) socket: bool,
}

#[derive(Debug)]
pub(crate) struct Exit {
    pub(crate) text: String,
    pub(crate) code: i32,
}

/// Whether other hosts' packets enter the TUN. A router forwards its LAN in any case.
pub(crate) fn forwards(routing: &crate::routing::Options, flash_router: bool) -> bool {
    flash_router
        || routing.advertise_exit_node
        || !routing.advertise_routes.is_empty()
        || routing.snat_lan.is_some()
}

/// As tailscaled's `CheckTag`: control refuses the login otherwise.
fn valid_tag(tag: &str) -> bool {
    tag.strip_prefix("tag:").is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

const LOGIN: u16 = 1;
const UP: u16 = 2;
const STATUS: u16 = 4;
const IP: u16 = 8;
const PING: u16 = 16;
const LOG: u16 = 32;
const METRICS: u16 = 64;
const VERIFY: u16 = 256;
const UPGRADE: u16 = 512;
const CLIENT: u16 = STATUS | IP | PING | LOG | METRICS;

const COMMANDS: [(&str, u16, &str, &str); 10] = [
    ("login", LOGIN, "", "Register this device, then exit"),
    ("up", UP, "", "Run the daemon in the foreground"),
    (
        "check",
        UP,
        "",
        "Check the options of `ermine up`, then exit",
    ),
    ("status", STATUS, "", "Show state, peers, and problems"),
    ("ip", IP, "", "Show this device's tailnet addresses"),
    (
        "ping",
        PING,
        " <IP|NAME>",
        "Ping a peer over its current path",
    ),
    (
        "log",
        LOG,
        "",
        "Show recent log lines, or set the log level",
    ),
    ("metrics", METRICS, "", "Print Prometheus metrics"),
    (
        "verify",
        VERIFY,
        " <SHA256SUMS>",
        "Check the signature of SHA256SUMS, and the files next to it",
    ),
    (
        "upgrade",
        UPGRADE,
        "",
        "Install the newest signed Ermine package (Keenetic only)",
    ),
];

enum Value {
    Switch,
    Is(&'static str),
    May(&'static str),
}

struct Flag(&'static str, u16, Value, &'static str);

const FLAGS: &[(&str, &[Flag])] = {
    use Value::{Is, May, Switch};
    &[
        (
            "Options",
            &[
                Flag("json", STATUS, Switch, "Print JSON"),
                Flag("verbose", STATUS, Switch, "Show all details (-v)"),
                Flag("4", IP, Switch, "Show only IPv4 addresses"),
                Flag("6", IP, Switch, "Show only IPv6 addresses"),
                Flag(
                    "count",
                    PING,
                    Is("N"),
                    "Maximum number of pings (-c); stops at the first direct reply [default: 10]",
                ),
                Flag(
                    "level",
                    LOG,
                    Is("LEVEL"),
                    "error, warn, info, debug, or a list such as info,ermine_engine=debug; does not change routing and firewall logs, which keep ERMINE_LOG_LEVEL",
                ),
                Flag("check", UPGRADE, Switch, "Show what would be installed"),
                Flag(
                    "channel",
                    UPGRADE,
                    Is("CHANNEL"),
                    "stable or testing [default: testing for a release candidate, else stable]",
                ),
                Flag(
                    "allow-downgrade",
                    UPGRADE,
                    Switch,
                    "Install the newest version of the channel even if it is older",
                ),
                Flag(
                    "server",
                    LOGIN | UP,
                    Is("URL"),
                    "Control server [default: https://controlplane.tailscale.com]",
                ),
                Flag(
                    "auth-key-file",
                    LOGIN | UP,
                    Is("PATH"),
                    "File with an auth key, readable only by its owner",
                ),
                Flag(
                    "hostname",
                    LOGIN | UP,
                    Is("NAME"),
                    "Device name in the tailnet [default: the system's]",
                ),
                Flag(
                    "advertise-tags",
                    LOGIN | UP,
                    Is("TAGS"),
                    "Tags to request at login, such as tag:router,tag:home",
                ),
            ],
        ),
        (
            "Features",
            &[
                Flag("accept-dns", UP, Switch, "Resolve tailnet names (MagicDNS)"),
                Flag(
                    "advertise-routes",
                    UP,
                    Is("CIDRS"),
                    "Networks to share with the tailnet, such as 192.168.1.0/24",
                ),
                Flag(
                    "advertise-exit-node",
                    UP,
                    Switch,
                    "Offer this device as an exit node",
                ),
                Flag(
                    "exit-node",
                    UP,
                    Is("IP|NAME"),
                    "Send internet traffic through this exit node",
                ),
                Flag(
                    "exit-node-allow-lan",
                    UP,
                    Switch,
                    "Keep local networks reachable with --exit-node",
                ),
                Flag(
                    "snat-lan",
                    UP,
                    Switch,
                    "Let LAN hosts reach the tailnet through this device's address",
                ),
                Flag(
                    "snat-subnet-routes",
                    UP,
                    Switch,
                    "Hide peers behind this device's address in advertised networks; =no turns it off [default: yes]",
                ),
                Flag(
                    "relay-server-port",
                    UP,
                    Is("PORT"),
                    "Act as a peer relay on this UDP port",
                ),
                #[cfg(feature = "keenetic")]
                Flag(
                    "keenetic-ui",
                    UP,
                    May("NAME"),
                    "Show the tunnel in the web UI and in connection policies, as NAME [default: the tailnet's name]",
                ),
                #[cfg(feature = "keenetic")]
                Flag(
                    "keenetic-exits",
                    UP,
                    Is("NAMES"),
                    "Exit nodes to offer as connections in the web UI, at most 8",
                ),
            ],
        ),
        (
            "Connections",
            &[
                Flag(
                    "underlay-interface",
                    UP,
                    Is("NAMES"),
                    "Connect only through the first usable interface in this list; on Keenetic, you can also use names such as ISP, or wan",
                ),
                Flag(
                    "underlay-exclude",
                    UP,
                    Is("NAMES"),
                    "Never connect through these interfaces",
                ),
                Flag(
                    "underlay-family",
                    UP,
                    Is("FAMILY"),
                    "any, ipv4, ipv6, prefer-ipv4, or prefer-ipv6 [default: any]",
                ),
                Flag(
                    "listen",
                    UP,
                    Is("PORT"),
                    "UDP port, or 0 for any free port [default: 41641 + instance]",
                ),
                Flag(
                    "endpoint",
                    LOGIN | UP,
                    Is("ADDR:PORT"),
                    "Public address and port that you forward to this device (repeatable)",
                ),
                Flag(
                    "no-port-mapping",
                    UP,
                    Switch,
                    "Do not ask the gateway to forward the UDP port",
                ),
                Flag(
                    "pqc-require",
                    UP,
                    May("PEERS"),
                    "Require post-quantum handshakes with all peers, or only with PEERS",
                ),
                Flag(
                    "bootstrap-dns",
                    LOGIN | UP,
                    Is("IPS"),
                    "Name servers for control and DERP when the system's fail",
                ),
                Flag(
                    "no-bootstrap-fallback",
                    LOGIN | UP,
                    Switch,
                    "Use only the system's name servers and --bootstrap-dns",
                ),
                Flag(
                    "fallback-server",
                    LOGIN | UP,
                    Is("IPS"),
                    "Addresses of the control server to use if all lookups fail",
                ),
                Flag(
                    "ca-file",
                    LOGIN | UP,
                    Is("PATH"),
                    "CA certificates (PEM) to trust in addition to the system's",
                ),
            ],
        ),
        (
            "System",
            &[
                Flag(
                    "state",
                    LOGIN | UP,
                    Is("PATH"),
                    "File with the private device identity [default: /var/lib/ermine/state.json; on Keenetic, /opt/var/lib/ermine/state.json]; mem: or mem:NAME keeps it in memory and leaves the tailnet on stop (not on Keenetic)",
                ),
                Flag(
                    "tailscaled-state",
                    LOGIN | UP,
                    Is("PATH"),
                    "Import tailscaled's identity if the --state file does not exist",
                ),
                Flag(
                    "instance",
                    UP | CLIENT,
                    Is("0..15"),
                    "Instance to run or query [default: a free one for up, else 0]",
                ),
                Flag(
                    "interface",
                    UP,
                    Is("NAME"),
                    "TUN interface [default: ermine<instance>; on Keenetic, a free opkgtun]",
                ),
                Flag(
                    "socket",
                    UP | CLIENT,
                    Is("PATH"),
                    "LocalAPI socket [default: /run/ermine/ermine.sock, or /run/ermine/N/ermine.sock for instance N from 1 up; if /run is not in RAM, /tmp/ermine-UID replaces /run/ermine]",
                ),
                Flag(
                    "dns-listen",
                    UP,
                    Is("ADDR:PORT"),
                    "Answer DNS queries from local, LAN, and tailnet clients on this address",
                ),
                Flag(
                    "metrics-listen",
                    UP,
                    Is("ADDR:PORT"),
                    "Serve /metrics to local, LAN, and tailnet clients on this address",
                ),
                Flag(
                    "log",
                    UP,
                    Is("TARGET"),
                    "stderr or syslog; ERMINE_LOG_LEVEL sets the level [default: stderr]",
                ),
                Flag("no-firewall", UP, Switch, "Do not install firewall rules"),
                Flag(
                    "firewall-scope",
                    UP,
                    Is("SCOPE"),
                    "shared, or own to use only Ermine's nftables tables (not on Keenetic) [default: shared]",
                ),
                Flag(
                    "sysctls",
                    UP,
                    Is("MODE"),
                    "managed, or external to check kernel options but not change them [default: managed]",
                ),
                Flag(
                    "stats-file",
                    UP,
                    Is("PATH"),
                    "Write packet counters to this file every second; on a router, use a file in RAM, such as in /tmp",
                ),
            ],
        ),
        (
            "Performance (defaults depend on the hardware)",
            &[
                Flag(
                    "mtu",
                    UP,
                    Is("1280..1420"),
                    "MTU inside the tunnel [default: 1280]",
                ),
                Flag(
                    "workers",
                    UP,
                    Is("0..4"),
                    "Crypto threads for each direction",
                ),
                Flag(
                    "lanes",
                    UP,
                    Is("1..8"),
                    "Experimental: parallel packet paths on a server [default: 1]",
                ),
                Flag(
                    "socket-buffer",
                    UP,
                    Is("BYTES"),
                    "UDP buffer size, from 16384 to 67108864",
                ),
                Flag(
                    "offload",
                    UP,
                    Is("MODE"),
                    "auto, or off to turn off GSO, GRO, and checksum offload [default: auto]",
                ),
                Flag(
                    "tun-queue",
                    UP,
                    Is("16..10000"),
                    "Packets that can wait in the TUN device",
                ),
            ],
        ),
    ]
};

fn dashed(name: &str) -> String {
    format!("{}{name}", if name.len() == 1 { "-" } else { "--" })
}

/// Writes the description of an option for a terminal of 80 columns.
fn wrap(out: &mut String, about: &str) {
    let mut column = 32;
    for word in about.split(' ') {
        // Keeps a short default on the line of `[default:`.
        let more = if word == "[default:" { 10 } else { 0 };
        if column > 32 && column + 1 + word.len() + more > 80 {
            let _ = write!(out, "\n{:32}", "");
            column = 32;
        } else if column > 32 {
            out.push(' ');
            column += 1;
        }
        out.push_str(word);
        column += word.len();
    }
    out.push('\n');
}

fn help(command: Option<&str>) -> String {
    let mut out = String::new();
    let Some((name, bit, args, about)) = COMMANDS.iter().find(|c| Some(c.0) == command) else {
        out.push_str("A Tailscale-compatible client for Keenetic routers and Linux servers\n\nUsage: ermine <COMMAND> [OPTIONS]\n\nCommands:\n");
        for (name, _, _, about) in COMMANDS {
            let _ = writeln!(out, "  {name:<10}{about}");
        }
        out.push_str(
            "\nTo list the options of a command, run `ermine help <COMMAND>`.\nTo print the version, run `ermine --version`.\n",
        );
        return out;
    };
    let options = FLAGS
        .iter()
        .any(|(_, flags)| flags.iter().any(|f| f.1 & bit != 0));
    let options = if options { " [OPTIONS]" } else { "" };
    let _ = writeln!(out, "{about}\n\nUsage: ermine {name}{options}{args}");
    if bit & (LOGIN | UP) != 0 {
        out.push_str("\nSeparate list items with commas.\n");
    }
    for (section, flags) in FLAGS {
        let mut flags = flags.iter().filter(|f| f.1 & bit != 0).peekable();
        if flags.peek().is_some() {
            let _ = writeln!(out, "\n{section}:");
        }
        for Flag(name, _, value, about) in flags {
            let name = match value {
                Value::Switch => dashed(name),
                Value::Is(v) => format!("{} <{v}>", dashed(name)),
                Value::May(v) => format!("{}[={v}]", dashed(name)),
            };
            let _ = write!(out, "  {name:<30}");
            wrap(&mut out, about);
        }
    }
    out
}

fn shown(text: String) -> Exit {
    Exit { text, code: 0 }
}

fn error(message: &str) -> Exit {
    Exit {
        text: format!("error: {message}\n\nFor more information, try 'ermine help'.\n"),
        code: 2,
    }
}

pub(crate) fn parse<I>(args: I) -> Result<Command, Exit>
where
    I: IntoIterator<Item = OsString>,
{
    parse_with(args, std::env::var_os("ERMINE_LOG"))
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // One per switch.
struct Parsed {
    up: Up,
    json: bool,
    verbose: bool,
    v4: bool,
    v6: bool,
    count: Option<u32>,
    level: Option<String>,
    upgrade: crate::upgrade::Upgrade,
}

fn parse_with<I>(args: I, log: Option<OsString>) -> Result<Command, Exit>
where
    I: IntoIterator<Item = OsString>,
{
    let mut parser = lexopt::Parser::from_args(args);
    let first = match parser.next().map_err(|e| error(&e.to_string()))? {
        None => {
            return Err(Exit {
                text: help(None),
                code: 2,
            });
        }
        Some(Arg::Short('h') | Arg::Long("help")) => return Err(shown(help(None))),
        Some(Arg::Short('V') | Arg::Long("version")) => {
            return Err(shown(format!(
                "ermine {}\n",
                ermine_crypto::release::version()
            )));
        }
        Some(Arg::Value(v)) => v,
        Some(arg) => return Err(error(&arg.unexpected().to_string())),
    };
    let find = |name: &OsStr| {
        COMMANDS
            .iter()
            .find(|c| name == c.0)
            .ok_or_else(|| error(&format!("no command '{}'", name.to_string_lossy())))
    };
    if first == "help" {
        let command = parser.raw_args().ok().and_then(|mut a| a.next());
        let command = command.map(|c| find(&c)).transpose()?;
        return Err(shown(help(command.map(|c| c.0))));
    }
    let &(command, bit, ..) = find(&first)?;

    // `login` takes the arguments of `up`, so that both can share them.
    let takes = if bit == LOGIN { LOGIN | UP } else { bit };
    let mut parsed = Parsed::default();
    let mut seen: Vec<&str> = Vec::new();
    let mut positional = Vec::new();
    if let Some(log) = log.filter(|v| bit == UP && !v.is_empty()) {
        set(&mut parsed, "log", Some(log)).map_err(|e| error(&format!("{e} (ERMINE_LOG)")))?;
    }
    while let Some(arg) = parser.next().map_err(|e| error(&e.to_string()))? {
        let name = match arg {
            Arg::Value(v) if bit & (PING | VERIFY) != 0 => {
                positional.push(v.to_string_lossy().into_owned());
                continue;
            }
            Arg::Value(v) => {
                return Err(error(&format!(
                    "unexpected argument '{}'",
                    v.to_string_lossy()
                )));
            }
            Arg::Short('h') => "help".to_owned(),
            Arg::Short('v') => "verbose".to_owned(),
            Arg::Short('c') => "count".to_owned(),
            Arg::Short(c) => c.to_string(),
            Arg::Long(name) => name.to_owned(),
        };
        if name == "help" {
            return Err(shown(help(Some(command))));
        }
        let Some(Flag(name, _, kind, _)) = FLAGS
            .iter()
            .flat_map(|(_, flags)| *flags)
            .find(|f| f.0 == name && f.1 & takes != 0)
        else {
            return Err(error(&format!(
                "'ermine {command}' has no option '{}'",
                dashed(&name)
            )));
        };
        if seen.contains(name) && *name != "endpoint" {
            return Err(error(&format!("{} is given twice", dashed(name))));
        }
        seen.push(name);
        let mut value = parser.optional_value();
        if value.is_none() && matches!(kind, Value::Is(_)) {
            // An option is no value; a lone `-` is.
            value = parser.try_raw_args().and_then(|mut raw| {
                raw.next_if(|v| v == "-" || !v.as_encoded_bytes().starts_with(b"-"))
            });
            if value.is_none() {
                return Err(error(&format!("{} needs a value", dashed(name))));
            }
        }
        set(&mut parsed, name, value).map_err(|e| error(&e))?;
    }
    let given = |name| seen.contains(&name);
    parsed.up.auto = Auto {
        listen: !given("listen"),
        interface: !given("interface"),
        socket: !given("socket"),
    };
    finish(bit, parsed, &positional).map(|parsed| match parsed {
        Command::Up(up) if command == "check" => Command::Check(up),
        other => other,
    })
}

#[allow(clippy::too_many_lines)] // One arm per flag.
fn set(p: &mut Parsed, name: &str, value: Option<OsString>) -> Result<(), String> {
    let bare = value.is_none();
    let value = value.unwrap_or_default();
    let bad = |why: &str| {
        format!(
            "invalid value '{}' for {}: {why}",
            value.to_string_lossy(),
            dashed(name)
        )
    };
    let text = || value.to_str().ok_or_else(|| bad("not UTF-8"));
    let on = || match value.to_str() {
        _ if bare => Ok(true),
        Some("yes" | "true" | "on" | "1") => Ok(true),
        Some("no" | "false" | "off" | "0") => Ok(false),
        _ => Err(bad("use yes or no")),
    };
    let number = |low: u32, high: u32| {
        text()?
            .parse()
            .ok()
            .filter(|n| (low..=high).contains(n))
            .ok_or_else(|| bad(&format!("use {low}..{high}")))
    };
    let port = |low| {
        let port = number(low, u16::MAX.into())?;
        Ok::<_, String>(u16::try_from(port).unwrap_or_default())
    };
    let address = || {
        text()?
            .parse::<SocketAddr>()
            .map_err(|_| bad("use ADDR:PORT, e.g. 100.64.0.1:5252"))
    };
    let list = || -> Result<Vec<String>, String> {
        let mut names: Vec<String> = Vec::new();
        for item in text()?.split(',').map(str::trim) {
            if item.is_empty() || item.len() > 253 || item.contains(char::is_whitespace) {
                return Err(bad("use names separated by commas"));
            }
            if names.iter().any(|n| n == item) {
                return Err(bad(&format!("{item} is listed twice")));
            }
            names.push(item.to_owned());
        }
        Ok(names)
    };
    let ips = || {
        (list()?.iter().map(|ip| ip.parse().ok()))
            .collect::<Option<Vec<std::net::IpAddr>>>()
            .filter(|ips| ips.len() <= 8)
            .ok_or_else(|| bad("use 1 to 8 IP addresses"))
    };
    let Up {
        common,
        dataplane,
        routing,
        localapi,
        ..
    } = &mut p.up;
    match name {
        "json" => p.json = on()?,
        "verbose" => p.verbose = on()?,
        "4" => p.v4 = on()?,
        "6" => p.v6 = on()?,
        "count" => p.count = Some(number(1, u32::MAX)?),
        "level" => p.level = Some(text()?.to_owned()),
        "check" => p.upgrade.check = on()?,
        "allow-downgrade" => p.upgrade.allow_downgrade = on()?,
        "channel" => match text()? {
            channel if crate::upgrade::CHANNELS.contains(&channel) => {
                p.upgrade.channel = Some(channel.to_owned());
            }
            _ => return Err(bad("use stable or testing")),
        },

        "server" => {
            crate::control::server_host(text()?).map_err(|e| bad(&e.to_string()))?;
            text()?.clone_into(&mut common.server);
        }
        "auth-key-file" => common.auth_key_file = Some(value.into()),
        "hostname" => common.hostname = Some(text()?.to_owned()),
        "advertise-tags" => {
            common.tags = list()?;
            if !common.tags.iter().all(|t| valid_tag(t)) {
                return Err(bad("use tag:NAME, with letters, digits and dashes"));
            }
        }
        "state" => {
            use std::os::unix::ffi::OsStrExt as _;
            let name = value.as_bytes().strip_prefix(b"mem:");
            let named = |b: &u8| b.is_ascii_alphanumeric() || b"._-".contains(b);
            if name.is_some_and(|n| n.len() > 32 || !n.iter().all(named)) {
                return Err(bad("after mem: use up to 32 letters, digits or ._-"));
            }
            common.ephemeral = name.is_some();
            common.state = value.into();
        }
        "tailscaled-state" => common.tailscaled_state = Some(value.into()),
        "ca-file" => common.ca_file = Some(value.into()),
        "endpoint" => {
            let address = address()?;
            if address.ip().is_unspecified() || address.port() == 0 {
                return Err(bad("use the public address and port"));
            }
            if common.endpoint.len() == 8 {
                return Err(bad("at most 8 are taken"));
            }
            common.endpoint.push(address);
        }
        "no-bootstrap-fallback" => common.lookups.no_fallback = on()?,
        "bootstrap-dns" => common.lookups.bootstrap_dns = ips()?,
        "fallback-server" => common.lookups.server_ips = ips()?,

        "accept-dns" => p.up.accept_dns = on()?,
        "advertise-routes" => {
            for route in list()? {
                let net: ipnet::IpNet = route.parse().map_err(|_| bad("use CIDRs"))?;
                if net != net.trunc() {
                    return Err(bad(&format!("did you mean {}?", net.trunc())));
                }
                if net.prefix_len() == 0 {
                    routing.advertise_exit_node = true;
                    continue;
                }
                routing.advertise_routes.push(net);
            }
        }
        "advertise-exit-node" => routing.advertise_exit_node = on()?,
        "exit-node" => match list()?.as_slice() {
            [peer] => routing.exit_node = Some(peer.clone()),
            _ => return Err(bad("use one peer")),
        },
        "exit-node-allow-lan" => routing.exit_node_allow_lan = on()?,
        "snat-lan" => routing.snat_lan = on()?.then(Vec::new),
        "snat-subnet-routes" => routing.no_snat_subnet_routes = !on()?,
        // Not 0: the firewall opens it before the socket exists.
        "relay-server-port" => p.up.relay_port = Some(port(1)?),
        #[cfg(feature = "keenetic")]
        "keenetic-ui" => {
            use crate::keenetic::UiName;
            p.up.keenetic_ui = if let Ok(on) = on() {
                on.then_some(UiName::Tailnet)
            } else {
                let name = Some(text()?).filter(|n| crate::keenetic::valid_name(n));
                let name =
                    name.ok_or_else(|| bad("use up to 48 letters, digits, spaces or ._():-"))?;
                Some(UiName::Named(name.to_owned()))
            };
        }
        #[cfg(feature = "keenetic")]
        "keenetic-exits" => {
            let names = list()?;
            if names.len() > crate::keenetic::exits::MAX_EXITS || names == ["auto"] {
                return Err(bad("name up to 8 exit nodes, separated by commas"));
            }
            p.up.keenetic_exits = Some(names);
        }

        "underlay-interface" => routing.underlay_interface = list()?,
        "underlay-exclude" => routing.underlay_exclude = list()?,
        "underlay-family" => {
            routing.underlay_family = UnderlayFamily::parse(text()?)
                .ok_or_else(|| bad("use any, ipv4, ipv6, prefer-ipv4 or prefer-ipv6"))?;
        }
        "listen" => p.up.listen = port(0)?,
        "no-port-mapping" => p.up.port_mapping = !on()?,
        "pqc-require" => match on() {
            Ok(true) => p.up.pqc = Pqc::Require,
            Ok(false) => {}
            Err(_) => p.up.pqc_require = list()?,
        },

        "instance" => {
            let slots = u32::from(ermine_core::instance::SLOTS);
            p.up.instance = u8::try_from(number(0, slots - 1)?).ok();
        }
        "interface" => {
            let name = text()?;
            let wrong = |c: char| c.is_whitespace() || c.is_control() || "/:%".contains(c);
            if name.is_empty()
                || name.len() > 15
                || [".", ".."].contains(&name)
                || name.contains(wrong)
            {
                return Err(bad("use 1 to 15 characters, without spaces and / : %"));
            }
            name.clone_into(&mut p.up.interface);
        }
        "socket" => localapi.socket = value.into(),
        "dns-listen" => p.up.dns_listen = Some(address()?),
        "metrics-listen" => {
            let address = address()?;
            if address.port() == 0 {
                return Err(bad("the port cannot be 0"));
            }
            localapi.metrics_listen = Some(address);
        }
        "log" => {
            p.up.log = ermine_core::log::Target::parse(text()?)
                .ok_or_else(|| bad("use stderr or syslog"))?;
        }
        "no-firewall" => routing.firewall = !on()?,
        "firewall-scope" => {
            routing.firewall_own = match text()? {
                "own" => true,
                "shared" => false,
                _ => return Err(bad("use shared or own")),
            };
        }
        "sysctls" => {
            routing.sysctls_external = match text()? {
                "external" => true,
                "managed" => false,
                _ => return Err(bad("use managed or external")),
            };
        }
        "stats-file" => dataplane.stats_file = Some(value.into()),

        "mtu" => {
            dataplane.mtu = u16::try_from(number(1280, 1420)?).unwrap_or(1280);
            dataplane.manual.mtu = true;
        }
        "workers" => {
            dataplane.workers = number(0, 4)? as usize;
            dataplane.manual.workers = true;
        }
        "lanes" => dataplane.lanes = number(1, 8)? as usize,
        "socket-buffer" => {
            dataplane.socket_buffer = number(16_384, 67_108_864)?.cast_signed();
            dataplane.manual.socket_buffer = true;
        }
        "offload" => {
            use crate::dataplane::Offload;
            dataplane.offload = match text()? {
                "auto" => Offload::Auto,
                "off" => Offload::Off,
                _ => return Err(bad("use auto or off")),
            };
            dataplane.manual.offload = true;
        }
        "tun-queue" => dataplane.tun_queue = Some(number(16, 10_000)?),
        _ => return Err(format!("{} is not handled", dashed(name))),
    }
    Ok(())
}

fn finish(command: u16, p: Parsed, positional: &[String]) -> Result<Command, Exit> {
    use crate::localapi::Tool;
    use crate::upgrade::Task;
    let up = p.up;
    let args: Vec<&str> = positional.iter().map(String::as_str).collect();
    let tool = match (command, args.as_slice()) {
        (LOGIN, _) if up.common.ephemeral => {
            return Err(error(
                "login stores an identity and --state mem: keeps none: pass the auth key to 'ermine up'",
            ));
        }
        (LOGIN, _) => return Ok(Command::Login(up.common)),
        (UP, _) => return check(up).map(Command::Up),
        (VERIFY, [file]) => return Ok(Command::Release(Task::Verify(file.into()))),
        (UPGRADE, []) => return Ok(Command::Release(Task::Upgrade(p.upgrade))),
        (STATUS, _) => Tool::Status {
            json: p.json,
            verbose: p.verbose,
        },
        (IP, _) => Tool::Ip { v4: p.v4, v6: p.v6 },
        (LOG, _) => Tool::Log { level: p.level },
        (METRICS, _) => Tool::Metrics,
        (PING, [peer]) => Tool::Ping {
            ip: (*peer).to_owned(),
            count: p.count.unwrap_or(10),
        },
        _ => return Err(error("expected one argument; see the command's help")),
    };
    let socket = if up.auto.socket {
        ermine_core::instance::socket_of(up.instance.unwrap_or(0), &up.localapi.socket)
    } else {
        up.localapi.socket
    };
    Ok(Command::Client { socket, tool })
}

fn check(up: Up) -> Result<Up, Exit> {
    let routing = &up.routing;
    if let Some(both) = routing
        .underlay_interface
        .iter()
        .find(|n| routing.underlay_exclude.contains(n))
    {
        return Err(error(&format!(
            "{both} is in both --underlay-interface and --underlay-exclude"
        )));
    }
    if up.common.ephemeral && up.common.tailscaled_state.is_some() {
        return Err(error(
            "--tailscaled-state needs a state file: with --state mem: the imported device would be logged out when ermine stops",
        ));
    }
    #[cfg(feature = "keenetic")]
    if up.keenetic_exits.is_some() && routing.exit_node.is_some() {
        return Err(error(
            "use --exit-node for the whole router or --keenetic-exits per host, not both",
        ));
    }
    Ok(up)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::localapi::Tool;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    fn run(args: &str) -> Result<Command, Exit> {
        parse_with(args.split_whitespace().map(OsString::from), None)
    }
    fn up(args: &str) -> Up {
        match run(&format!("up {args}")) {
            Ok(Command::Up(up)) => up,
            other => panic!("{args}: {other:?}"),
        }
    }

    /// Commands and options with their descriptions, from the tables in docs/commands.md.
    fn reference() -> Vec<(String, String)> {
        let page = include_str!("../../../docs/commands.md");
        let page = (page.split("\n## Keenetic settings\n").next()).expect("the first part");
        let plain = |cell: &str| {
            let mut text = cell.replace(['`', '['], "").replace('\0', "|");
            while let Some((link, rest)) = text.split_once("](") {
                let rest = rest.split_once(')').expect("a link").1;
                text = format!("{link}{rest}");
            }
            text
        };
        (page.lines().filter(|line| line.starts_with("| `")))
            .map(|line| {
                let line = line.replace("\\|", "\0");
                let mut cells = line.split('|').map(str::trim).skip(1);
                let mut name = cells.next().expect("a name");
                let mut about = cells.next().expect("a description");
                // An option of a command other than `up`.
                if about.starts_with("`-") {
                    (name, about) = (about, cells.next().expect("a description"));
                }
                (plain(name), plain(about))
            })
            .collect()
    }

    #[test]
    fn the_reference_has_every_command_and_option() {
        let plain = |text: &str| text.replace(['`', '['], "");
        let mut want: Vec<_> = COMMANDS
            .iter()
            .map(|(name, _, args, about)| {
                let args = args.replace(['<', '>'], "");
                (format!("ermine {name}{args}"), plain(about))
            })
            .collect();
        for Flag(name, _, value, about) in FLAGS.iter().flat_map(|(_, flags)| *flags) {
            let value = match value {
                Value::Switch => String::new(),
                Value::Is(v) => format!(" {v}"),
                Value::May(v) => format!("={v}]"),
            };
            want.push((format!("{}{value}", dashed(name)), plain(about)));
        }
        let mut have = reference();
        have.retain(|(name, _)| cfg!(feature = "keenetic") || !name.starts_with("--keenetic-"));
        want.sort();
        have.sort();
        assert_eq!(have, want);
    }
    fn refused(args: &str) -> String {
        match run(args) {
            Err(Exit { text, code: 2 }) => text,
            other => panic!("{args}: {other:?}"),
        }
    }

    #[test]
    fn verify_and_upgrade_parse() {
        use crate::upgrade::Task;
        let parsed = |args| match run(args) {
            Ok(Command::Release(task)) => task,
            other => panic!("{args}: {other:?}"),
        };
        assert!(
            matches!(parsed("verify SHA256SUMS"), Task::Verify(p) if p == Path::new("SHA256SUMS"))
        );
        refused("verify");
        refused("verify a b");
        refused("verify a --check");
        let upgrade = |args| match parsed(args) {
            Task::Upgrade(u) => (u.check, u.allow_downgrade, u.channel),
            Task::Verify(_) => panic!("{args}"),
        };
        assert_eq!(upgrade("upgrade"), (false, false, None));
        assert_eq!(
            upgrade("upgrade --check --allow-downgrade --channel testing",),
            (true, true, Some("testing".into()),)
        );
        refused("upgrade --channel beta");
        refused("upgrade 1.0.0");
        refused("upgrade --force");
        refused("up --check");
    }

    #[test]
    fn every_flag_has_an_arm_and_one_row_per_command() {
        let flags: Vec<_> = FLAGS.iter().flat_map(|(_, f)| *f).collect();
        for (i, Flag(name, cmds, ..)) in flags.iter().enumerate() {
            let result = set(&mut Parsed::default(), name, Some("?".into()));
            assert!(!result.is_err_and(|e| e.contains("not handled")), "{name}");
            let again = flags[i + 1..]
                .iter()
                .any(|f| f.0 == *name && f.1 & cmds != 0);
            assert!(!again, "{name}");
        }
    }

    #[test]
    fn defaults_are_conservative() {
        let up = up("");
        assert_eq!(up.routing.routable_ips(), []);
        assert!(up.routing.firewall && up.port_mapping && !up.accept_dns);
        assert!(up.routing.exit_node.is_none() && up.routing.snat_lan.is_none());
        assert!(!up.routing.no_snat_subnet_routes && !up.routing.firewall_own);
        assert!(up.localapi.metrics_listen.is_none() && up.dns_listen.is_none());
        assert!(up.relay_port.is_none() && up.pqc == Pqc::Auto);
        #[cfg(feature = "keenetic")]
        assert!(up.keenetic_ui.is_none() && up.keenetic_exits.is_none());
        assert!(up.auto.listen && up.auto.interface && up.auto.socket);
        assert_eq!(up.common.state, PathBuf::from(default_state(false)));
        assert!(default_state(true).starts_with("/opt/"));
        assert_eq!(
            up.dataplane.workers,
            crate::dataplane::Config::default().workers
        );
        assert!(up.dataplane.describe().iter().all(|l| !l.manual));
    }

    #[test]
    fn switches_take_yes_and_no() {
        for (args, on) in [
            ("--accept-dns", true),
            ("--accept-dns=yes", true),
            ("--accept-dns=no", false),
            ("--accept-dns=false", false),
        ] {
            assert_eq!(up(args).accept_dns, on, "{args}");
        }
        assert!(up("--snat-subnet-routes=no").routing.no_snat_subnet_routes);
        assert!(!up("--no-port-mapping").port_mapping);
        assert!(!up("--no-firewall").routing.firewall);
        assert!(refused("up --accept-dns=override").contains("use yes or no"));
        refused("up --accept-dns yes");
    }

    #[test]
    fn repeats_and_missing_values_are_refused() {
        refused("up --accept-dns --accept-dns");
        refused("up --listen 1 --listen 2");
        refused("up --interface");
        refused("up --state --interface ermine1");
        assert_eq!(
            up("--endpoint 192.0.2.1:1 --endpoint=[2001:db8::1]:2")
                .common
                .endpoint
                .len(),
            2
        );
        assert_eq!(up("--state -").common.state, PathBuf::from("-"));
    }

    #[test]
    fn lists_take_spaces_after_commas() {
        let parse = |args: &[&str]| {
            let args = ["up"].iter().chain(args).map(OsString::from);
            match parse_with(args, None) {
                Ok(Command::Up(up)) => up,
                other => panic!("{other:?}"),
            }
        };
        let routes = parse(&["--advertise-routes", "10.0.0.0/8, 192.168.1.0/24"]);
        assert_eq!(routes.routing.advertise_routes.len(), 2);
        #[cfg(feature = "keenetic")]
        assert_eq!(
            parse(&["--keenetic-exits", "a, b"]).keenetic_exits,
            Some(vec!["a".into(), "b".into()])
        );
    }

    #[test]
    fn check_parses_the_options_of_up() {
        let check = |args: &str| parse_with(args.split(' ').map(OsString::from), None);
        assert!(matches!(check("check --accept-dns"), Ok(Command::Check(_))));
        for wrong in [
            "--server headscale.example.com",
            "--endpoint 0.0.0.0:41641",
            "--endpoint 192.0.2.1:0",
            "--interface ermine-home-tunnel",
            "--interface a/b",
            "--interface=",
        ] {
            refused(&format!("check {wrong}"));
            refused(&format!("up {wrong}"));
        }
        assert_eq!(
            up("--interface ermine-tunnel-0").interface,
            "ermine-tunnel-0"
        );
        assert!(refused("check --pqc auto").contains("no option"));
        assert!(refused("check --listen x").contains("--listen"));
        refused("check --underlay-interface a --underlay-exclude a");
    }

    #[test]
    fn login_takes_the_options_of_up() {
        let args = "login --server https://a.test --accept-dns --state /s --snat-lan";
        match parse_with(args.split(' ').map(OsString::from), None) {
            Ok(Command::Login(common)) => {
                assert_eq!(
                    (&*common.server, common.state.to_str()),
                    ("https://a.test", Some("/s"))
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn routes_are_network_addresses() {
        let o = up("--advertise-routes=10.0.0.0/8,192.168.1.0/24 --advertise-exit-node").routing;
        assert_eq!((o.advertise_routes.len(), o.routable_ips().len()), (2, 4));
        assert!(refused("up --advertise-routes 192.168.1.1/24").contains("192.168.1.0/24"));
        let o = up("--advertise-routes=0.0.0.0/0,::/0,10.0.0.0/8").routing;
        assert!(o.advertise_exit_node);
        assert_eq!((o.advertise_routes.len(), o.routable_ips().len()), (1, 3));
        refused("up --advertise-routes home");
        let o = up("--advertise-tags tag:router,tag:Home-1");
        assert_eq!(o.common.tags, ["tag:router", "tag:Home-1"]);
        for bad in [
            "router",
            "tag:",
            "tag:1a",
            "tag:a_b",
            "tag:a\\\"",
            "tag:a,b",
        ] {
            refused(&format!("up --advertise-tags {bad}"));
        }
    }

    #[test]
    fn forwarding_roles() {
        let role = |args, flash| forwards(&up(args).routing, flash);
        assert!(!role("", false) && !role("--exit-node gw", false));
        assert!(role("--advertise-exit-node", false) && role("--snat-lan", false));
        assert!(role("--advertise-routes 192.168.1.0/24", false) && role("", true));
    }

    #[test]
    fn underlay() {
        let o = up("--underlay-interface eth3,ppp0 --underlay-exclude=br0 --underlay-family ipv4");
        assert_eq!(o.routing.underlay_interface, ["eth3", "ppp0"]);
        assert_eq!(o.routing.underlay_exclude, ["br0"]);
        assert_eq!(o.routing.underlay_family, UnderlayFamily::Ipv4);
        refused("up --underlay-interface a,a");
        refused("up --underlay-interface a,,b");
        refused("up --underlay-interface a --underlay-exclude a");
        refused("up --underlay-family v4");
    }

    #[cfg(feature = "keenetic")]
    #[test]
    fn keenetic() {
        use crate::keenetic::UiName;
        assert!(matches!(
            up("--keenetic-ui").keenetic_ui,
            Some(UiName::Tailnet)
        ));
        assert!(
            matches!(up("--keenetic-ui=Home").keenetic_ui, Some(UiName::Named(n)) if n == "Home")
        );
        assert!(up("--keenetic-ui=no").keenetic_ui.is_none());
        assert_eq!(
            up("--keenetic-exits exit-a,exit-b").keenetic_exits,
            Some(vec!["exit-a".into(), "exit-b".into()])
        );
        for off in ["off", "false", "0"] {
            assert!(up(&format!("--keenetic-ui={off}")).keenetic_ui.is_none());
        }
        refused("up --keenetic-exits auto");
        refused("up --keenetic-exits a,");
        refused("up --keenetic-exits a,b,c,d,e,f,g,h,i");
        refused("up --keenetic-exits a --exit-node b");
    }

    #[test]
    fn post_quantum() {
        assert_eq!(up("--pqc-require").pqc, Pqc::Require);
        let some = up("--pqc-require=a,100.64.0.2");
        assert_eq!((some.pqc, some.pqc_require.len()), (Pqc::Auto, 2));
        assert_eq!(up("--pqc-require=yes").pqc, Pqc::Require);
        let off = up("--pqc-require=no");
        assert!(off.pqc == Pqc::Auto && off.pqc_require.is_empty());
        refused("up --pqc-require=a,,b");
    }

    #[test]
    fn performance() {
        let c = up("--mtu 1412 --workers 2 --offload off --socket-buffer 65536");
        assert_eq!((c.dataplane.mtu, c.dataplane.socket_buffer), (1412, 65536));
        assert_eq!(
            (c.dataplane.rx_workers(), c.dataplane.tx_worker_count()),
            (2, 2)
        );
        assert_eq!((c.dataplane.lanes, up("--lanes 4").dataplane.lanes), (1, 4));
        for bad in [
            "--mtu 1500",
            "--mtu 1279",
            "--workers 5",
            "--lanes 0",
            "--lanes 9",
            "--offload maybe",
            "--socket-buffer 1",
        ] {
            refused(&format!("up {bad}"));
        }
    }

    #[test]
    fn addresses_and_ports() {
        let o = up("--metrics-listen 100.64.0.1:5252 --relay-server-port 3478 --listen 0");
        assert_eq!(
            (o.relay_port, o.listen, o.auto.listen),
            (Some(3478), 0, false)
        );
        assert!(o.localapi.metrics_listen.is_some());
        for bad in [
            "--metrics-listen 5252",
            "--metrics-listen 127.0.0.1:0",
            "--relay-server-port 0",
            "--listen 65536",
            "--instance 16",
        ] {
            refused(&format!("up {bad}"));
        }
        refused("login --json");
        let ips = up("--bootstrap-dns 192.0.2.1,2001:db8::1")
            .common
            .lookups
            .bootstrap_dns;
        assert_eq!(ips.len(), 2);
        refused("up --bootstrap-dns 192.0.2.300");
        let lookups = up("--fallback-server 192.0.2.2,2001:db8::2").common.lookups;
        assert_eq!(lookups.server_ips.len(), 2);
    }

    #[test]
    fn log_flag_beats_the_environment() {
        use ermine_core::log::Target;
        let log = |args: &str, env: &str| {
            parse_with(args.split(' ').map(OsString::from), Some(env.into()))
        };
        assert!(matches!(log("up", "syslog"), Ok(Command::Up(u)) if u.log == Target::Syslog));
        assert!(
            matches!(log("up --log stderr", "syslog"), Ok(Command::Up(u)) if u.log == Target::Stderr)
        );
        assert!(matches!(log("up", ""), Ok(Command::Up(u)) if u.log == Target::Stderr));
        assert!(log("up", "file").is_err());
        assert!(log("status", "file").is_ok());
    }

    #[test]
    fn state_mem_keeps_the_identity_in_memory() {
        for (args, ephemeral) in [
            ("--state mem:", true),
            ("--state mem:lab-1.a_B", true),
            ("--state=mem:", true),
            ("--state ./mem:x", false),
            ("--state /tmp/mem:x", false),
            ("", false),
        ] {
            assert_eq!(up(args).common.ephemeral, ephemeral, "{args}");
        }
        assert_eq!(up("--state mem:a").common.state, PathBuf::from("mem:a"));
        refused("up --state mem:a/b");
        refused(&format!("up --state mem:{}", "a".repeat(33)));
        assert!(refused("login --state mem:").contains("keeps none"));
        assert!(matches!(run("login --state /s"), Ok(Command::Login(_))));
        assert!(matches!(run("check --state mem:"), Ok(Command::Check(_))));
        for args in [
            "up --state mem: --tailscaled-state /t",
            "up --tailscaled-state /t --state=mem:",
            "check --state mem: --tailscaled-state /t",
        ] {
            assert!(refused(args).contains("--tailscaled-state needs a state file"));
        }
    }

    #[test]
    fn paths_keep_their_bytes() {
        let path = OsStr::from_bytes(b"/tmp/\xff=x");
        for args in [
            vec![OsString::from("up"), "--state".into(), path.into()],
            vec![
                OsString::from("up"),
                OsString::from_vec([b"--state=", path.as_bytes()].concat()),
            ],
        ] {
            let Ok(Command::Up(up)) = parse_with(args, None) else {
                panic!("refused")
            };
            assert_eq!(up.common.state, PathBuf::from(path));
        }
        let name = vec!["up".into(), "--hostname".into(), path.to_owned()];
        assert!(parse_with(name, None).is_err());
    }

    #[test]
    fn client_commands() {
        let tool = |args: &str| match run(args) {
            Ok(Command::Client { tool, .. }) => tool,
            other => panic!("{args}: {other:?}"),
        };
        let status = |json, verbose| Tool::Status { json, verbose };
        assert_eq!(tool("status"), status(false, false));
        assert_eq!(tool("status --json"), status(true, false));
        assert_eq!(tool("status -v"), status(false, true));
        assert_eq!(
            tool("ip -4"),
            Tool::Ip {
                v4: true,
                v6: false
            }
        );
        assert_eq!(tool("metrics"), Tool::Metrics);
        assert_eq!(
            tool("log --level info"),
            Tool::Log {
                level: Some("info".into())
            }
        );
        for (args, count) in [
            ("ping gw", 10),
            ("ping -c 2 gw", 2),
            ("ping gw --count=2", 2),
        ] {
            assert_eq!(
                tool(args),
                Tool::Ping {
                    ip: "gw".into(),
                    count
                }
            );
        }
        for bad in [
            "metrics extra",
            "metrics --json",
            "ping",
            "ping a b",
            "ping -c 0 x",
            "ip --json",
            "log now",
            "log --level",
            "zap",
        ] {
            refused(bad);
        }
    }

    #[test]
    fn a_client_finds_the_socket_of_its_instance() {
        let socket = |args: &str| match run(args) {
            Ok(Command::Client { socket, .. }) => socket,
            other => panic!("{args}: {other:?}"),
        };
        let default = ermine_core::runtime_dir::default_socket();
        assert_eq!(socket("status"), default);
        assert_eq!(
            socket("status --instance 2"),
            ermine_core::instance::socket_of(2, &default)
        );
        assert_eq!(socket("status --socket=/tmp/s"), PathBuf::from("/tmp/s"));
    }

    #[test]
    fn the_service_does_not_restart_on_a_wrong_option() {
        let unit = include_str!("../../../deploy/ermine-server.service");
        let Err(exit) = run("up --zap") else {
            panic!("accepted")
        };
        let line = format!("RestartPreventExitStatus={}", exit.code);
        assert!(unit.lines().any(|l| l == line), "{line}");
    }

    #[test]
    fn help_and_version() {
        for (args, code, has) in [
            ("", 2, "Commands:"),
            ("--help", 0, "Commands:"),
            ("help", 0, "Commands:"),
            ("help up", 0, "--underlay-interface <NAMES>"),
            ("status -h", 0, "--json"),
            ("--version", 0, ermine_crypto::release::version()),
        ] {
            let Err(exit) = run(args) else {
                panic!("{args}")
            };
            assert!(
                exit.code == code && exit.text.contains(has),
                "{args}: {}",
                exit.text
            );
        }
        assert!(!help(Some("status")).contains("--mtu"));
        for command in std::iter::once(None).chain(COMMANDS.iter().map(|c| Some(c.0))) {
            let help = help(command);
            assert!(help.lines().all(|l| l.len() <= 80), "{help}");
        }
        refused("help zap");
        refused("--zap");
    }
}
