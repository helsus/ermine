//! `LocalAPI`: the unix socket server, which the `tailscale` CLI can use too, and the
//! `ermine status|ip|ping|log|metrics` clients.

mod metrics;
mod metrics_http;
mod server;
mod status;

pub use metrics_http::serve as serve_metrics;

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::SyncSender;
use std::time::Duration;

use ermine_core::http1;
use ermine_core::small::printable;
use ermine_engine::status::{PingKind, PingRequest, SharedStatus};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const PING_TIMEOUT: Duration = Duration::from_secs(5);
const NO_PONG: &str = "timeout waiting for ping reply";
static STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub socket: PathBuf,
    pub metrics_listen: Option<std::net::SocketAddr>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            socket: ermine_core::runtime_dir::default_socket(),
            metrics_listen: None,
        }
    }
}

#[cold]
fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
        && !dir.exists()
    {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    // Replace only a stale socket, one that refuses connections.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => match ermine_core::helper::connect_unix(path) {
            Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
            Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) => std::fs::remove_file(path)?,
            Err(e) => return Err(e),
        },
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    create(path, &mut || ())
}

// Linux takes the socket file's mode from its inode, so the file starts at 0600 whatever the umask,
// and gets 0660 once the socket listens. `between` runs after bind.
fn create(path: &Path, between: &mut dyn FnMut()) -> io::Result<UnixListener> {
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, listen, socket_with,
    };
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::fs::fchmod(&fd, rustix::fs::Mode::from_raw_mode(0o600))?;
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    between();
    listen(&fd, 128)?;
    let listener = UnixListener::from(fd);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

// Ermine routes that change state are for root and our own user. As in tailscaled, anyone who can
// connect can read and ping.
fn owner(uid: u32, euid: u32) -> bool {
    uid == 0 || uid == euid
}

pub fn listen(options: &Options) -> io::Result<UnixListener> {
    STARTED.get_or_init(std::time::Instant::now);
    bind(&options.socket)
}

pub async fn serve(
    listener: UnixListener,
    status: SharedStatus,
    pings: SyncSender<PingRequest>,
    stop: ermine_core::rt::Stop,
) {
    if let Err(error) = server::run(listener, server::Api { status, pings }, stop).await {
        tracing::warn!("localapi: {error}");
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Routed {
    Reply(server::Reply),
    Metrics(Vec<u8>),
    Ping(IpAddr, PingKind),
}
impl From<server::Reply> for Routed {
    fn from(reply: server::Reply) -> Self {
        Self::Reply(reply)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Request<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
}

fn parse_request(head: &[u8], limit: usize) -> Result<Option<Request<'_>>, http1::Invalid> {
    Ok(http1::request_head(head, limit)?.map(|head| {
        let (path, query) = head.target.split_once('?').unwrap_or((head.target, ""));
        Request {
            method: head.method,
            path,
            query,
        }
    }))
}

fn unescape(s: &str) -> String {
    let form = s.replace('+', " ");
    percent_encoding::percent_decode_str(&form)
        .decode_utf8_lossy()
        .into_owned()
}

fn escape(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).collect()
}

fn param(query: &str, key: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| unescape(v))
}

fn error(code: u16, message: &str) -> (u16, Vec<u8>) {
    let mut out = String::new();
    status::Obj::new(&mut out).str("error", message).end();
    (code, out.into_bytes())
}

#[cold]
fn route(req: &Request<'_>, shared: &SharedStatus, owner: bool) -> Routed {
    let get = req.method == "GET";
    // Taken only by routes that need it, and shared, so rendering never holds the engine's status
    // lock.
    let snapshot = || shared.snapshot();
    let mut out = String::with_capacity(4096);
    match req.path {
        "/localapi/v0/status" if get => {
            let peers = param(req.query, "peers").is_none_or(|v| v != "false");
            status::write_status(&snapshot(), peers, &mut out);
        }
        "/localapi/v0/ermine/status" if get => {
            let verbose = param(req.query, "verbose").is_some_and(|v| v == "1");
            status::write_text(&snapshot(), verbose, &mut out);
        }
        "/localapi/v0/ermine/ip" if get => {
            let family = param(req.query, "family");
            let addresses = match param(req.query, "peer") {
                Some(name) => {
                    let status = snapshot();
                    let own = &status.self_.dns_name;
                    match ermine_control::named(&status.peers, own, &name, |p| {
                        (&p.dns_name, &p.host)
                    }) {
                        Ok(peer) => peer.addresses.clone(),
                        Err(e) => return error(404, &format!("{name}: {e}")).into(),
                    }
                }
                None => shared.lock().self_.addresses.clone(),
            };
            for ip in &addresses {
                match family.as_deref() {
                    Some("4") if !ip.is_ipv4() => continue,
                    Some("6") if !ip.is_ipv6() => continue,
                    _ => (),
                }
                let _ = writeln!(out, "{ip}");
            }
        }
        "/localapi/v0/ermine/log" if get => out = ermine_core::log::recent(),
        "/localapi/v0/ermine/log" if req.method == "POST" => {
            if !owner {
                return error(403, "log level is for the owner").into();
            }
            let Some(spec) = param(req.query, "level") else {
                return error(400, "missing 'level' parameter").into();
            };
            match ermine_core::log::Directives::parse(&spec) {
                Ok(directives) => {
                    tracing::info!(level = %directives, "log level set");
                    ermine_core::log::set_directives(directives);
                    let _ = writeln!(out, "{}", ermine_core::log::directives());
                }
                Err(message) => return error(400, &message).into(),
            }
        }
        // derper -verify-clients admits a DERP client when this answers 200 for its key.
        "/localapi/v0/whois" if get => return whois(req, shared),
        "/localapi/v0/ping" if req.method != "POST" => return error(400, "want POST").into(),
        "/localapi/v0/ping" => {
            let local = shared.lock().self_.addresses.clone();
            return ping(req, &local);
        }
        // `tailscale metrics print` asks for usermetrics.
        "/localapi/v0/metrics" | "/localapi/v0/usermetrics" if get => {
            metrics::render(&snapshot(), &mut out);
            return Routed::Metrics(out.into_bytes());
        }
        "/localapi/v0/derpmap" if get => {
            let map = Arc::clone(&shared.lock().derp_map);
            status::write_derp_map(&map, &mut out);
        }
        "/localapi/v0/serve-config" | "/localapi/v0/services" if get => out.push_str("{}"),
        _ => return error(404, "not found").into(),
    }
    (200, out.into_bytes()).into()
}

#[cold]
fn whois(req: &Request<'_>, shared: &SharedStatus) -> Routed {
    let Some(addr) = param(req.query, "addr") else {
        return error(400, "missing 'addr' parameter").into();
    };
    let who = if addr.starts_with("nodekey:") {
        match addr.parse() {
            Ok(key) => status::Who::Key(key),
            Err(_) => return error(400, "invalid nodekey in 'addr' parameter").into(),
        }
    } else if let Ok(ip) = addr.parse::<IpAddr>() {
        status::Who::Ip(ip)
    } else if let Ok(at) = addr.parse::<std::net::SocketAddr>() {
        status::Who::Ip(at.ip())
    } else {
        return error(400, "invalid 'addr' parameter").into();
    };
    let mut out = String::with_capacity(1024);
    if !status::write_whois(&shared.snapshot(), &who, &mut out) {
        return error(404, "no match for IP:port").into();
    }
    (200, out.into_bytes()).into()
}

#[cold]
fn ping(req: &Request<'_>, local: &[IpAddr]) -> Routed {
    let Some(ip) = param(req.query, "ip").and_then(|ip| ip.parse::<IpAddr>().ok()) else {
        return error(400, "invalid 'ip' parameter").into();
    };
    let kind = match param(req.query, "type").as_deref() {
        Some("disco") | None => PingKind::Disco,
        Some("TSMP") => PingKind::Tsmp,
        Some(_) => return error(400, "unsupported ping type").into(),
    };
    if local.contains(&ip) {
        let mut out = String::with_capacity(128);
        status::Obj::new(&mut out)
            .str("IP", &ip.to_string())
            .str("Err", &format!("{ip} is local Tailscale IP"))
            .raw("IsLocalIP", true)
            .end();
        return (200, out.into_bytes()).into();
    }
    Routed::Ping(ip, kind)
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn head(code: u16, content_type: &str, len: usize) -> Vec<u8> {
    format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
        reason(code)
    )
    .into_bytes()
}

#[cold]
fn request(socket: &Path, method: &str, target: &str) -> io::Result<(u16, Vec<u8>)> {
    let mut stream = ermine_core::helper::connect_unix(socket)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", socket.display())))?;
    stream.set_read_timeout(Some(PING_TIMEOUT + IO_TIMEOUT))?;
    stream.set_write_timeout(Some(PING_TIMEOUT + IO_TIMEOUT))?;
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let head = http1::response_head(&response, response.len())?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed response"))?;
    Ok((head.status, response[head.len..].to_vec()))
}

#[cold]
fn call(socket: &Path, method: &str, target: &str) -> io::Result<String> {
    let (code, body) = request(socket, method, target)?;
    let body = String::from_utf8(body)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 response"))?;
    if code != 200 {
        let message = status::field(&body, "error").unwrap_or("request failed");
        return Err(io::Error::other(format!("{code}: {message}")));
    }
    Ok(body)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tool {
    Status {
        json: bool,
        verbose: bool,
    },
    Ip {
        v4: bool,
        v6: bool,
    },
    Ping {
        ip: String,
        count: u32,
    },
    Metrics,
    /// Recent lines, or new log directives with `level`.
    Log {
        level: Option<String>,
    },
}

#[cold]
fn run(socket: &Path, tool: &Tool) -> io::Result<String> {
    match tool {
        Tool::Status { json: true, .. } => {
            call(socket, "GET", "/localapi/v0/status").map(|s| s + "\n")
        }
        Tool::Status { verbose: true, .. } => {
            call(socket, "GET", "/localapi/v0/ermine/status?verbose=1")
        }
        Tool::Status { .. } => call(socket, "GET", "/localapi/v0/ermine/status"),
        Tool::Log { level: None } => call(socket, "GET", "/localapi/v0/ermine/log"),
        Tool::Log { level: Some(level) } => call(
            socket,
            "POST",
            &format!("/localapi/v0/ermine/log?level={}", escape(level)),
        )
        .map(|set| format!("log level: {set}")),
        Tool::Metrics => call(socket, "GET", "/localapi/v0/metrics"),
        Tool::Ip { v4, v6 } => {
            let family = match (v4, v6) {
                (true, false) => "4",
                (false, true) => "6",
                _ => "",
            };
            let out = call(
                socket,
                "GET",
                &format!("/localapi/v0/ermine/ip?family={family}"),
            )?;
            if out.is_empty() {
                return Err(io::Error::other("no matching Tailscale IP"));
            }
            Ok(out)
        }
        Tool::Ping { ip, count } => {
            let target: IpAddr = match ip.parse() {
                Ok(ip) => ip,
                Err(_) => resolve(socket, ip)?,
            };
            let query = format!("/localapi/v0/ping?ip={target}&type=disco");
            let mut answered = false;
            for round in 0..*count {
                if round > 0 {
                    std::thread::sleep(Duration::from_secs(1));
                }
                let v = match call(socket, "POST", &query) {
                    Err(e) if e.to_string().contains(NO_PONG) => {
                        writeln!(io::stdout(), "no answer from {target}")?;
                        continue;
                    }
                    reply => reply?,
                };
                answered = true;
                let field = |k| status::field(&v, k).unwrap_or_default();
                let err = field("Err");
                if !err.is_empty() {
                    if field("IsLocalIP") == "true" {
                        return Ok(format!("{err}\n"));
                    }
                    return Err(io::Error::other(err.to_owned()));
                }
                let endpoint = field("Endpoint");
                let relay = field("PeerRelay");
                let via = match field("DERPRegionCode") {
                    _ if !relay.is_empty() => format!("peer-relay({relay})"),
                    "" if endpoint.is_empty() => "disco".to_owned(),
                    "" => endpoint.to_owned(),
                    code => format!("DERP({code})"),
                };
                let us = micros(field("LatencySeconds"));
                let line = format!(
                    "pong from {} ({}) via {via} in {}.{:03}ms\n",
                    field("NodeName"),
                    field("NodeIP"),
                    us / 1000,
                    us % 1000
                );
                show(&mut io::stdout().lock(), &line)?;
                if !endpoint.is_empty() {
                    return Ok(String::new());
                }
            }
            Err(io::Error::other(if answered {
                "direct connection not established"
            } else {
                "no reply"
            }))
        }
    }
}

fn resolve(socket: &Path, name: &str) -> io::Result<IpAddr> {
    let out = call(
        socket,
        "GET",
        &format!("/localapi/v0/ermine/ip?peer={}", escape(name)),
    )?;
    let ips: Vec<IpAddr> = out.lines().filter_map(|l| l.parse().ok()).collect();
    ips.iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| ips.first())
        .copied()
        .ok_or_else(|| io::Error::other("peer has no Tailscale IP"))
}

fn micros(seconds: &str) -> u64 {
    let (mut us, mut digits) = (0_u64, None::<u32>);
    for b in seconds.bytes() {
        match (b, digits) {
            (b'.', None) => digits = Some(0),
            (b'0'..=b'9', Some(n)) if n >= 6 => (),
            (b'0'..=b'9', _) => {
                us = us.saturating_mul(10).saturating_add(u64::from(b - b'0'));
                digits = digits.map(|n| n + 1);
            }
            _ => break,
        }
    }
    us.saturating_mul(10_u64.pow(6 - digits.unwrap_or(0)))
}

fn show(out: &mut dyn Write, text: &str) -> io::Result<()> {
    out.write_all(printable(text).as_bytes())
}

#[cold]
pub fn command(socket: &Path, tool: &Tool) -> i32 {
    match run(socket, tool).and_then(|text| show(&mut io::stdout().lock(), &text)) {
        Ok(()) => 0,
        // The reader closed the pipe, as in `ermine status | head`.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(e) => {
            eprintln!("{}", printable(&e.to_string()));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_disco::paths::Path as PeerPath;
    use ermine_engine::status::{PeerStatus, PingResult, StatusSnapshot};
    use std::process::Command;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn a_peer_name_cannot_drive_the_terminal() -> Result<()> {
        let shared = StatusSnapshot::starting();
        let mut peer = test_peer(2);
        peer.host = "evil\x1b]0;x\x07\u{9b}2J".into();
        shared.lock().peers.push(peer);
        let (code, text) = get(&shared, "/localapi/v0/ermine/status", "");
        assert_eq!(code, 200);
        let mut out = Vec::new();
        show(&mut out, &text)?;
        let out = String::from_utf8(out)?;
        assert!(out.contains("evil"), "{out:?}");
        assert!(out.lines().count() > 1, "{out:?}");
        assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
        Ok(())
    }

    pub(crate) fn test_peer(n: u8) -> PeerStatus {
        PeerStatus {
            addresses: vec![IpAddr::from([100, 64, 0, n])],
            ..PeerStatus::new(
                format!("nodekey:{}", format!("{n:02x}").repeat(32))
                    .parse()
                    .unwrap(),
            )
        }
    }

    fn get(shared: &SharedStatus, path: &str, query: &str) -> (u16, String) {
        let req = Request {
            method: "GET",
            path,
            query,
        };
        match route(&req, shared, false) {
            Routed::Reply((code, body)) => (code, String::from_utf8_lossy(&body).into_owned()),
            other => panic!("{other:?}"),
        }
    }

    const PEER: &str = "nodekey:0202020202020202020202020202020202020202020202020202020202020202";

    #[test]
    fn query_values_preserve_form_escaping_and_lossy_utf8() {
        for (input, expected) in [
            ("a+b%2Bc", "a b+c"),
            ("%2b+%20", "+  "),
            ("%", "%"),
            ("%2", "%2"),
            ("%zz", "%zz"),
            ("%00", "\0"),
            ("%ff", "\u{fffd}"),
            ("%c3%a9", "\u{e9}"),
        ] {
            assert_eq!(unescape(input), expected);
        }
    }

    #[test]
    fn requests_parse() {
        let req = parse_request(
            b"POST /localapi/v0/ping?ip=fd7a%3A115c%3A%3A2&size=0 HTTP/1.1\r\nHost: x\r\n\r\n",
            4096,
        );
        let Ok(Some(req)) = req else {
            panic!("parse failed");
        };
        assert_eq!((req.method, req.path), ("POST", "/localapi/v0/ping"));
        assert_eq!(param(req.query, "ip").as_deref(), Some("fd7a:115c::2"));
        assert_eq!(param(req.query, "size").as_deref(), Some("0"));
        assert!(parse_request(b"GET /\r\n\r\n", 4096).is_err());
        assert_eq!(parse_request(b"GET / HTTP/1.1\r\n", 4096), Ok(None));
        assert_eq!(unescape("a%2"), "a%2");
        assert_eq!(micros("1.0025"), 1_002_500);
        assert_eq!(micros("0.0003001"), 300);
        assert_eq!(micros("2"), 2_000_000);
    }

    struct TestServer {
        _dir: ermine_core::testing::TempDir,
        socket: PathBuf,
        _server: ermine_core::rt::Handle,
    }

    #[test]
    fn a_status_request_shares_the_snapshot_and_keeps_what_it_read() {
        let shared = StatusSnapshot::starting();
        shared.lock().self_.host = "before".into();
        let (first, second) = (shared.snapshot(), shared.snapshot());
        assert!(Arc::ptr_eq(&first, &second));
        let at = Arc::as_ptr(&first);
        drop((first, second));
        shared.lock().derp_home = 7;
        assert!(std::ptr::eq(Arc::as_ptr(&shared.snapshot()), at));
        let held = shared.snapshot();
        shared.lock().self_.host = "after".into();
        assert_eq!((held.self_.host.as_str(), held.derp_home), ("before", 7));
        let (_, text) = get(&shared, "/localapi/v0/status", "peers=false");
        assert!(text.contains(r#""HostName":"after""#), "{text}");
    }

    #[test]
    fn a_shared_device_does_not_take_a_name_of_this_tailnet() {
        let shared = StatusSnapshot::starting();
        let peer = |n: u8, full: &str| PeerStatus {
            host: "same".into(),
            dns_name: full.into(),
            ..test_peer(n)
        };
        {
            let mut s = shared.lock();
            s.self_.dns_name = "me.example.ts.net.".into();
            s.peers = vec![peer(2, "nas.other.ts.net."), peer(3, "nas.example.ts.net.")];
        }
        let ip = |name: &str| get(&shared, "/localapi/v0/ermine/ip", &format!("peer={name}")).1;
        assert_eq!(ip("nas").trim(), "100.64.0.3");
        assert_eq!(ip("nas.other.ts.net").trim(), "100.64.0.2");
        assert!(ip("same").contains("several devices"));
    }

    fn server(name: &str) -> Result<TestServer> {
        let dir = ermine_core::testing::TempDir::new(&format!("localapi-{name}"))?;
        let socket = dir.join("s.sock");
        let shared = StatusSnapshot::starting();
        let mut s = shared.lock();
        s.backend_state = "Running";
        s.self_.host = "me".into();
        s.self_.dns_name = "me.example.ts.net.".into();
        s.self_.addresses = vec!["100.64.0.1".parse()?, "fd7a:115c:a1e0::1".parse()?];
        s.peers.push(PeerStatus {
            addresses: vec!["100.64.0.2".parse()?],
            path: PeerPath::Direct("192.0.2.2:41641".parse()?),
            rx_bytes: 1,
            tx_bytes: 2,
            last_handshake: Some(std::time::SystemTime::now()),
            last_active: Some(std::time::SystemTime::now()),
            host: "peer".into(),
            dns_name: "peer.example.ts.net.".into(),
            ..PeerStatus::new(PEER.parse()?)
        });
        drop(s);
        let (pings, requests) = std::sync::mpsc::sync_channel::<PingRequest>(8);
        std::thread::spawn(move || {
            for req in requests {
                // A lost pong: the engine drops the request.
                if req.ip == IpAddr::from([100, 64, 0, 3]) {
                    continue;
                }
                let _ = req.reply.try_send(PingResult {
                    ip: Some(req.ip),
                    node_name: "peer.example.ts.net.".into(),
                    latency: Some(Duration::from_millis(3)),
                    endpoint: "192.0.2.2:41641".parse().ok(),
                    ..PingResult::default()
                });
            }
        });
        let listener = listen(&Options {
            socket: socket.clone(),
            metrics_listen: None,
        })?;
        let server = ermine_core::rt::spawn_thread("er-svc", 256 * 1024, move |stop| {
            serve(listener, shared, pings, stop)
        })?;
        Ok(TestServer {
            _dir: dir,
            socket,
            _server: server,
        })
    }

    #[test]
    fn native_clients_talk_to_server() -> Result<()> {
        let s = server("native")?;
        let compact = Tool::Status {
            json: false,
            verbose: false,
        };
        let text = run(&s.socket, &compact)?;
        assert!(
            text.starts_with(&format!(
                "ermine {}  Running  me ",
                ermine_crypto::release::version()
            )) && text.contains("\n100.64.0.2  peer  active  direct 192.0.2.2  2B  1B\n")
                && !text.contains("\ninstance"),
            "{text}"
        );
        let verbose = Tool::Status {
            json: false,
            verbose: true,
        };
        let text = run(&s.socket, &verbose)?;
        assert!(
            text.contains("active  direct 192.0.2.2:41641  2B")
                && text.contains("\ninstance 0\n  table"),
            "{text}"
        );
        assert_eq!(
            run(
                &s.socket,
                &Tool::Ip {
                    v4: true,
                    v6: false
                }
            )?,
            "100.64.0.1\n"
        );
        let ping = Tool::Ping {
            ip: "100.64.0.2".into(),
            count: 1,
        };
        assert!(run(&s.socket, &ping).is_ok());
        for name in ["peer", "PEER.example.ts.net", "peer.example.ts.net."] {
            let ping = Tool::Ping {
                ip: name.into(),
                count: 1,
            };
            assert!(run(&s.socket, &ping).is_ok(), "{name}");
        }
        let unknown = Tool::Ping {
            ip: "nobody".into(),
            count: 1,
        };
        assert!(
            run(&s.socket, &unknown)
                .is_err_and(|e| e.to_string().contains("nobody: not in the network map"))
        );
        let local = Tool::Ping {
            ip: "100.64.0.1".into(),
            count: 1,
        };
        assert!(run(&s.socket, &local)?.contains("local Tailscale IP"));
        let lost = Tool::Ping {
            ip: "100.64.0.3".into(),
            count: 1,
        };
        assert!(run(&s.socket, &lost).is_err_and(|e| e.to_string() == "no reply"));
        let metrics = run(&s.socket, &Tool::Metrics)?;
        assert!(
            metrics.contains("\nermine_peer_tx_bytes_total{peer=\"peer\"} 2\n"),
            "{metrics}"
        );
        assert_eq!(request(&s.socket, "GET", "/localapi/v0/ping")?.0, 400);
        assert_eq!(request(&s.socket, "GET", "/nope")?.0, 404);
        assert!(bind(&s.socket).is_err());
        Ok(())
    }

    #[test]
    fn log_level_and_lines_over_the_socket() -> Result<()> {
        let s = server("log")?;
        let set = |level: &str| {
            run(
                &s.socket,
                &Tool::Log {
                    level: Some(level.into()),
                },
            )
        };
        assert_eq!(
            set("warn, ermine_net::firewall=debug")?,
            "log level: warn,ermine_net::firewall=debug\n"
        );
        assert_eq!(
            ermine_core::log::directives().to_string(),
            "warn,ermine_net::firewall=debug"
        );
        assert!(set("loud").is_err_and(|e| e.to_string().contains("unknown log level")));
        assert_eq!(set("info")?, "log level: info\n");
        assert_eq!(run(&s.socket, &Tool::Log { level: None })?, "");
        assert_eq!(
            request(&s.socket, "POST", "/localapi/v0/ermine/log")?.0,
            400
        );
        Ok(())
    }

    #[test]
    fn the_socket_is_never_wider_than_its_mode() -> Result<()> {
        let dir = ermine_core::testing::TempDir::new("localapi-mode")?;
        let path = dir.join("s.sock");
        let old = rustix::process::umask(rustix::fs::Mode::empty());
        let mut seen = None;
        let made = create(&path, &mut || {
            seen = std::fs::metadata(&path)
                .map(|m| m.permissions().mode())
                .ok();
        });
        rustix::process::umask(old);
        let listener = made?;
        assert!(rustix::io::fcntl_getfd(&listener)?.contains(rustix::io::FdFlags::CLOEXEC));
        assert_eq!(seen.map(|m| m & 0o777), Some(0o600));
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o660
        );
        Ok(())
    }

    #[test]
    fn log_and_unknown_routes_do_not_take_the_status_lock() {
        let shared: SharedStatus = Arc::default();
        let held = shared.lock();
        let (tx, rx) = std::sync::mpsc::channel();
        let other = Arc::clone(&shared);
        let worker = std::thread::spawn(move || {
            for (method, path) in [("GET", "/localapi/v0/ermine/log"), ("GET", "/nope")] {
                let req = Request {
                    method,
                    path,
                    query: "",
                };
                let _ = route(&req, &other, true);
            }
            let _ = tx.send(());
        });
        let done = rx.recv_timeout(Duration::from_secs(2));
        drop(held);
        let _ = worker.join();
        assert!(done.is_ok(), "route waited for the status lock");
    }

    #[test]
    fn whois_answers_derper_by_status() {
        let shared: SharedStatus = Arc::default();
        let key = ermine_crypto::keys::NodePrivateKey::random().public_key();
        shared.lock().self_.key = Some(key);
        let code = |query: &str| get(&shared, "/localapi/v0/whois", query).0;
        assert_eq!(code(&format!("addr={key}")), 200);
        let other = ermine_crypto::keys::NodePrivateKey::random().public_key();
        assert_eq!(code(&format!("addr={other}")), 404);
        assert_eq!(code("addr=100.64.0.9:41641"), 404);
        assert_eq!(code("addr=nodekey:00"), 400);
        assert_eq!(code("addr=not-an-address"), 400);
        assert_eq!(code(""), 400);
    }

    #[test]
    fn writes_need_the_owner() {
        assert!(owner(0, 1000));
        assert!(owner(1000, 1000));
        assert!(!owner(1000, 0));
        assert!(!owner(u32::MAX, 1000));
    }

    #[test]
    fn bind_replaces_only_stale_sockets() -> Result<()> {
        let dir = ermine_core::testing::TempDir::new("localapi-bind")?;
        let path = dir.join("s.sock");
        std::fs::write(&path, b"state")?;
        assert!(bind(&path).is_err());
        assert_eq!(std::fs::read(&path)?, b"state");
        std::fs::remove_file(&path)?;
        drop(UnixListener::bind(dir.join("old.sock"))?);
        std::os::unix::fs::symlink(dir.join("old.sock"), &path)?;
        assert!(bind(&path).is_err());
        assert!(std::fs::symlink_metadata(&path)?.file_type().is_symlink());
        std::fs::remove_file(&path)?;
        std::fs::create_dir(&path)?;
        assert!(bind(&path).is_err());
        std::fs::remove_dir(&path)?;
        drop(UnixListener::bind(&path)?);
        // A child forked by a parallel test holds the old listener until exec.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let live = loop {
            match bind(&path) {
                Err(e)
                    if e.kind() == io::ErrorKind::AddrInUse
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                other => break other?,
            }
        };
        assert_eq!(
            bind(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::AddrInUse)
        );
        rustix::net::listen(&live, 1)?;
        let mut clients = Vec::new();
        let mut full = false;
        for _ in 0..8 {
            match ermine_core::helper::connect_unix(&path) {
                Ok(client) => clients.push(client),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    full = true;
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }
        assert!(full, "listener backlog never filled");
        let start = std::time::Instant::now();
        assert_eq!(
            bind(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        assert_eq!(
            request(&path, "GET", "/localapi/v0/status")
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        // Well under IO_TIMEOUT, the limit of a blocking connect.
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(std::fs::symlink_metadata(&path)?.file_type().is_socket());
        drop(clients);
        drop(live);
        Ok(())
    }

    fn stock_cli() -> Option<PathBuf> {
        std::env::var_os("ERMINE_TAILSCALE_CLI").map(PathBuf::from)
    }

    #[test]
    fn stock_tailscale_cli_works() -> Result<()> {
        let Some(cli) = stock_cli() else {
            eprintln!("skipping: no tailscale CLI (set ERMINE_TAILSCALE_CLI)");
            return Ok(());
        };
        let s = server("stock")?;
        let socket = format!("--socket={}", s.socket.display());
        let run = |args: &[&str]| -> Result<String> {
            let out = Command::new(&cli).arg(&socket).args(args).output()?;
            let text = String::from_utf8(out.stdout)? + &String::from_utf8(out.stderr)?;
            if !out.status.success() {
                return Err(format!("tailscale {args:?}: {text}").into());
            }
            Ok(text)
        };
        let status = run(&["status"])?;
        assert!(
            status.contains("100.64.0.2") && status.contains("peer"),
            "{status}"
        );
        assert!(status.contains("direct 192.0.2.2:41641"), "{status}");
        let json: serde_json::Value = serde_json::from_str(&run(&["status", "--json"])?)?;
        assert_eq!(json["Peer"][PEER]["TailscaleIPs"][0], "100.64.0.2");
        assert_eq!(run(&["ip", "-4"])?.trim(), "100.64.0.1");
        assert_eq!(run(&["ip", "-6"])?.trim(), "fd7a:115c:a1e0::1");
        let metrics = run(&["metrics", "print"])?;
        assert!(
            metrics.contains("tailscaled_inbound_bytes_total{"),
            "{metrics}"
        );
        let ping = run(&["ping", "-c", "1", "100.64.0.2"])?;
        assert!(
            ping.contains("pong from peer")
                && ping.contains("via 192.0.2.2:41641")
                && ping.contains(" in 3ms"),
            "{ping}"
        );
        Ok(())
    }
}
