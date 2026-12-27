//! `--metrics-listen`: plain HTTP `GET /metrics`, like tailscaled's user metrics on port 5252.
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener as StdListener};
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::time::Duration;

use ermine_core::backoff::Backoff;
use ermine_core::http1;
use ermine_core::rt::Stop;
use ermine_engine::status::SharedStatus;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};

const SESSIONS: usize = 4;
pub(crate) const MAX_HEAD: usize = 4096;
const DEADLINE: Duration = Duration::from_secs(5);
// A tailnet address appears only once the interface is up.
const REBIND: Duration = Duration::from_secs(5);
const REBIND_MAX: Duration = Duration::from_secs(60);
const ACCEPT_RETRY_MIN: Duration = Duration::from_millis(100);
const ACCEPT_RETRY_MAX: Duration = Duration::from_secs(5);

// The wait after a failed accept; a good one resets the delays. If a queued connection died, accept
// the next one at once.
fn accept_delay<T>(accepted: &io::Result<T>, backoff: &mut Backoff) -> Option<Duration> {
    match accepted {
        Ok(_) => {
            backoff.reset();
            None
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
            ) =>
        {
            None
        }
        Err(_) => Some(backoff.step()),
    }
}

pub async fn serve(addr: SocketAddr, status: SharedStatus, stop: Stop) {
    let mut logged = None;
    let mut rebind = Backoff::new(REBIND, REBIND_MAX);
    let listener = loop {
        match StdListener::bind(addr) {
            Ok(listener) => break listener,
            Err(e) => {
                if logged != e.raw_os_error() {
                    tracing::warn!(%addr, "metrics: {e}; retrying");
                    logged = e.raw_os_error();
                }
                tokio::select! {
                    biased;
                    () = stop.stopped() => return,
                    () = sleep(rebind.step()) => (),
                }
            }
        }
    };
    if logged.is_some() {
        tracing::info!(%addr, "metrics listening");
    }
    if let Err(e) = run(listener, status, stop).await {
        tracing::error!(%addr, "metrics: {e}");
    }
}

pub(crate) async fn run(listener: StdListener, status: SharedStatus, stop: Stop) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;
    let mut sessions = JoinSet::new();
    let mut backoff = Backoff::new(ACCEPT_RETRY_MIN, ACCEPT_RETRY_MAX);
    loop {
        let accepted = tokio::select! {
            biased;
            () = stop.stopped() => return Ok(()),
            Some(_) = sessions.join_next() => continue,
            accepted = listener.accept() => accepted,
        };
        if let Some(delay) = accept_delay(&accepted, &mut backoff) {
            tokio::select! {
                biased;
                () = stop.stopped() => return Ok(()),
                () = sleep(delay) => (),
            }
            continue;
        }
        let Ok((stream, peer)) = accepted else {
            continue;
        };
        if !admit(stream.as_fd(), peer) || sessions.len() >= SESSIONS {
            continue;
        }
        let status = Arc::clone(&status);
        sessions.spawn(async move {
            let _ = session(stream, &status).await;
        });
    }
}

pub(crate) fn admit(stream: BorrowedFd<'_>, peer: SocketAddr) -> bool {
    let ingress = ermine_core::underlay::accepted_ingress(stream);
    let ok = ermine_core::source::admit(peer.ip(), ingress);
    if !ok {
        ermine_core::source::count_refused();
    }
    ok
}

async fn session(mut stream: TcpStream, status: &SharedStatus) -> io::Result<()> {
    let due = Instant::now() + DEADLINE;
    let name = status.lock().self_.dns_name.clone();
    let mut head = Vec::with_capacity(512);
    let mut buf = [0; 1024];
    let (code, body) = loop {
        match answer(&head, &name) {
            Some(reply) => break reply,
            None => match timeout_at(due, stream.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => return Ok(()),
                Ok(Ok(n)) => head.extend_from_slice(&buf[..n.min(MAX_HEAD + 1 - head.len())]),
                Ok(Err(e)) => return Err(e),
            },
        }
    };
    let (content_type, len, bytes) = match body {
        Body::Metrics(head_only) => {
            let snapshot = status.snapshot();
            let mut out = String::with_capacity(8192);
            super::metrics::render(&snapshot, &mut out);
            let len = out.len();
            if head_only {
                out.clear();
            }
            (ermine_core::metrics::CONTENT_TYPE, len, out.into_bytes())
        }
        Body::Text(text) => ("text/plain; charset=utf-8", text.len(), text.into()),
    };
    let mut out = super::head(code, content_type, len);
    out.extend_from_slice(&bytes);
    timeout_at(due, stream.write_all(&out))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    // Closing with unread bytes resets the connection before the client reads the answer.
    let _ = stream.shutdown().await;
    let mut drained = 0;
    while drained < 64 * 1024 {
        match timeout_at(due, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => drained += n,
            _ => break,
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Body {
    Metrics(bool),
    Text(&'static str),
}

/// The Host of a request to this device: an address, a name without a dot, or NAME. A web page
/// can point a name of its own at our address (DNS rebinding) and then read the answer.
fn own_host(host: &str, name: &str) -> bool {
    if host.parse::<SocketAddr>().is_ok() || host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let host = host.rsplit_once(':').map_or(host, |(host, _)| host);
    let name = name.trim_end_matches('.');
    !host.contains('.')
        || (!name.is_empty() && host.trim_end_matches('.').eq_ignore_ascii_case(name))
}

pub(crate) fn answer(head: &[u8], name: &str) -> Option<(u16, Body)> {
    let req = match http1::request_head(head, MAX_HEAD) {
        Ok(Some(req)) => req,
        Ok(None) if head.len() <= MAX_HEAD => return None,
        Ok(None) => return Some((431, Body::Text("request too large\n"))),
        Err(_) if head.len() > MAX_HEAD => return Some((431, Body::Text("request too large\n"))),
        Err(_) => return Some((400, Body::Text("malformed request\n"))),
    };
    if !req.headers.values("host").all(|host| own_host(host, name)) {
        let why = "use the address or the tailnet name of this device\n";
        return Some((403, Body::Text(why)));
    }
    let path = req.target.split_once('?').map_or(req.target, |(p, _)| p);
    Some(match (req.method, path) {
        ("GET", "/metrics") => (200, Body::Metrics(false)),
        ("HEAD", "/metrics") => (200, Body::Metrics(true)),
        (_, "/metrics") => (405, Body::Text("want GET or HEAD\n")),
        _ => (404, Body::Text("not found\n")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_engine::status::StatusSnapshot;
    use std::io::{Read, Write};
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn only_the_host_is_admitted_before_the_links_are_known() -> Result<()> {
        let unknown = StdListener::bind("127.0.0.1:0")?;
        for ok in ["127.0.0.1:1", "[::1]:1", "[::ffff:127.0.0.1]:1"] {
            assert!(admit(unknown.as_fd(), ok.parse()?), "{ok}");
        }
        for bad in [
            "8.8.8.8:1",
            "[2001:db8::1]:1",
            "100.100.1.2:5",
            "[fd7a:115c:a1e0::9]:7",
            "192.168.1.2:9",
        ] {
            assert!(!admit(unknown.as_fd(), bad.parse()?), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn a_tailnet_source_is_refused_on_another_link() -> Result<()> {
        use ermine_core::source::{Class, Table, publish};
        let listener = StdListener::bind("127.0.0.1:0")?;
        let _client = std::net::TcpStream::connect(listener.local_addr()?)?;
        let (stream, _) = listener.accept()?;
        let Some(link) = ermine_core::underlay::accepted_ingress(stream.as_fd()) else {
            return Ok(()); // qemu-user
        };
        for (class, admitted) in [(Class::Wan, false), (Class::Tunnel, true)] {
            publish(Table {
                nets: vec![("100.64.0.0/10".parse()?, Class::Tunnel)],
                links: vec![(link, class)],
                own: Vec::new(),
            });
            let ok = admit(stream.as_fd(), "100.90.0.7:5".parse()?);
            assert_eq!(ok, admitted, "{class:?}");
        }
        Ok(())
    }

    #[test]
    fn accept_errors_back_off_and_a_good_accept_resets() {
        let mut backoff = Backoff::new(ACCEPT_RETRY_MIN, ACCEPT_RETRY_MAX);
        let bad: io::Result<()> = Err(io::ErrorKind::OutOfMemory.into());
        let waits: Vec<_> = (0..8).map(|_| accept_delay(&bad, &mut backoff)).collect();
        let ms = Duration::from_millis;
        assert_eq!(waits[..3], [Some(ms(100)), Some(ms(200)), Some(ms(400))]);
        assert_eq!(waits[7], Some(ACCEPT_RETRY_MAX));
        assert_eq!(accept_delay(&Ok(()), &mut backoff), None);
        assert_eq!(accept_delay(&bad, &mut backoff), Some(ACCEPT_RETRY_MIN));
        let aborted: io::Result<()> = Err(io::ErrorKind::ConnectionAborted.into());
        assert_eq!(accept_delay(&aborted, &mut backoff), None);
        assert_eq!(accept_delay(&bad, &mut backoff), Some(ACCEPT_RETRY_MIN * 2));
    }

    #[test]
    fn a_page_on_another_name_gets_no_metrics() {
        let code = |host: &str| {
            let head = format!("GET /metrics HTTP/1.1\r\nHost: {host}\r\n\r\n");
            answer(head.as_bytes(), "router.tail1.ts.net.").map(|r| r.0)
        };
        for ok in [
            "192.168.1.1:5252",
            "100.64.0.1",
            "[fd7a::1]:5252",
            "[fd7a::1]",
            "localhost:5252",
            "router",
            "Router.tail1.ts.net:5252",
        ] {
            assert_eq!(code(ok), Some(200), "{ok}");
        }
        for bad in [
            "rebind.example:5252",
            "192.168.1.1.rebind.example",
            "x.tail1.ts.net",
        ] {
            assert_eq!(code(bad), Some(403), "{bad}");
        }
    }

    #[test]
    fn requests_are_bounded_and_routed() {
        assert_eq!(answer(b"GET /metrics HTTP/1.1\r\n", ""), None);
        assert_eq!(
            answer(b"GET /metrics?x=1 HTTP/1.1\r\nHost: a\r\n\r\n", ""),
            Some((200, Body::Metrics(false)))
        );
        assert_eq!(
            answer(b"HEAD /metrics HTTP/1.0\r\n\r\n", ""),
            Some((200, Body::Metrics(true)))
        );
        assert_eq!(
            answer(b"POST /metrics HTTP/1.1\r\n\r\n", "").map(|r| r.0),
            Some(405)
        );
        assert_eq!(
            answer(b"GET / HTTP/1.1\r\n\r\n", "").map(|r| r.0),
            Some(404)
        );
        assert_eq!(
            answer(b"\r\nGET / HTTP/1.1\r\n\r\n", "").map(|r| r.0),
            Some(400)
        );
        let mut big = b"GET /metrics HTTP/1.1\r\nX: ".to_vec();
        big.resize(MAX_HEAD, b'a');
        assert_eq!(answer(&big, ""), None);
        big.push(b'a');
        assert_eq!(answer(&big, "").map(|r| r.0), Some(431));
    }

    fn start(listener: StdListener) -> io::Result<ermine_core::rt::Handle> {
        let status = StatusSnapshot::starting();
        ermine_core::rt::spawn_thread("er-svc", 256 * 1024, move |stop| async move {
            let _ = run(listener, status, stop).await;
        })
    }

    fn fetch(addr: SocketAddr, request: &[u8]) -> Result<String> {
        let mut s = std::net::TcpStream::connect(addr)?;
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        let _ = s.write_all(request);
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        Ok(String::from_utf8(out)?)
    }

    #[test]
    fn the_listener_drops_a_public_source() -> Result<()> {
        const MARKER: &str = "ERMINE_TEST_METRICS_SOURCE";
        if std::env::var_os(MARKER).is_none() {
            return Ok(ermine_core::testing::in_user_namespace(
                "metrics_http::tests::the_listener_drops_a_public_source",
                MARKER,
                "1",
                "the metrics source test",
            )?);
        }
        let ip = |args: &[&str]| {
            let done = std::process::Command::new("ip").args(args).status();
            done.is_ok_and(|s| s.success())
        };
        if !ip(&["link", "set", "lo", "up"]) || !ip(&["addr", "add", "8.8.8.8/32", "dev", "lo"]) {
            eprintln!("skipped, no ip");
            return Ok(());
        }
        ermine_core::source::publish(ermine_core::source::Table::default());
        let listener = StdListener::bind("0.0.0.0:0")?;
        let port = listener.local_addr()?.port();
        let _server = start(listener)?;
        let get = |host: &str| -> Result<String> {
            fetch(
                format!("{host}:{port}").parse()?,
                b"GET /metrics HTTP/1.1\r\n\r\n",
            )
        };
        assert!(get("127.0.0.1")?.starts_with("HTTP/1.1 200 "));
        // The kernel takes the address it connects to as the source.
        assert_eq!(get("8.8.8.8")?, "");
        Ok(())
    }

    #[test]
    fn the_listener_drops_a_session_over_the_cap() -> Result<()> {
        let listener = StdListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let _server = start(listener)?;
        // Again on a stalled machine, where the idle sessions may end before the last one starts.
        for _ in 0..5 {
            let _idle = (0..SESSIONS)
                .map(|_| std::net::TcpStream::connect(addr))
                .collect::<io::Result<Vec<_>>>()?;
            if fetch(addr, b"GET /metrics HTTP/1.1\r\n\r\n")?.is_empty() {
                return Ok(());
            }
        }
        Err("a session over the cap was served".into())
    }

    #[test]
    fn the_listener_serves_metrics_and_refuses_oversize_heads() -> Result<()> {
        let listener = StdListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let _server = start(listener)?;
        let ok = fetch(addr, b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")?;
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");
        assert!(
            ok.contains("Content-Type: text/plain; version=0.0.4"),
            "{ok}"
        );
        assert!(
            ok.contains("\r\n\r\n# HELP tailscaled_inbound_bytes_total "),
            "{ok}"
        );
        assert!(
            ok.contains("ermine_backend_state{state=\"Starting\"} 1\n"),
            "{ok}"
        );
        let mut big = b"GET /metrics HTTP/1.1\r\nX: ".to_vec();
        big.resize(64 * 1024, b'a');
        let refused = fetch(addr, &big)?;
        assert!(refused.starts_with("HTTP/1.1 431 "), "{refused}");
        assert!(fetch(addr, b"GET /x HTTP/1.1\r\n\r\n")?.starts_with("HTTP/1.1 404 "));
        Ok(())
    }
}
