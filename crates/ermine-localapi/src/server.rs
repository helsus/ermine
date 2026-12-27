//! `LocalAPI` on the `er-svc` runtime: an accept task and bounded sessions with absolute deadlines.
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TryRecvError};
use std::time::Duration;

use ermine_core::backoff::Backoff;
use ermine_core::poll::{PollFd, PollFlags, Timespec, poll};
use ermine_core::rt::{Signal, Stop};
use ermine_engine::status::{PingKind, PingRequest, SharedStatus};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::Routed;

/// Served at once; more connections wait in the socket's own queue.
const SESSIONS: usize = 4;
const DEADLINE: Duration = Duration::from_secs(5);
const MAX_REQUEST: usize = 64 * 1024;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

pub(crate) type Reply = (u16, Vec<u8>);

#[derive(Clone)]
pub(crate) struct Api {
    pub status: SharedStatus,
    pub pings: SyncSender<PingRequest>,
}

fn transient(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc::EMFILE
                | libc::ENFILE
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::ECONNABORTED
                | libc::EPROTO
                | libc::EPERM
        )
    ) || e.kind() == io::ErrorKind::Interrupted
}

pub(crate) async fn run(
    listener: std::os::unix::net::UnixListener,
    api: Api,
    stop: Stop,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(listener)?;
    let mut sessions = JoinSet::new();
    let mut backoff = Backoff::new(ACCEPT_BACKOFF, ACCEPT_BACKOFF_MAX);
    loop {
        let accepted = tokio::select! {
            biased;
            () = stop.stopped() => return Ok(()),
            Some(_) = sessions.join_next() => continue,
            accepted = listener.accept(), if sessions.len() < SESSIONS => accepted,
        };
        match accepted {
            Ok((stream, _)) => {
                backoff.reset();
                let api = api.clone();
                sessions.spawn(async move {
                    let _ = serve(stream, &api).await;
                });
            }
            Err(e) if transient(&e) => {
                tokio::select! {
                    biased;
                    () = stop.stopped() => return Ok(()),
                    () = sleep(backoff.step()) => (),
                }
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("accept: {e}"))),
        }
    }
}

fn typed((code, mut body): Reply, content_type: &str) -> Vec<u8> {
    let mut out = super::head(code, content_type, body.len());
    out.append(&mut body);
    out
}

async fn request(
    stream: &mut UnixStream,
    status: &SharedStatus,
    uid: u32,
) -> io::Result<Option<Routed>> {
    let owner = super::owner(uid, rustix::process::geteuid().as_raw());
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0; 2048];
    loop {
        if head.len() > MAX_REQUEST {
            return Ok(Some(super::error(400, "request too large").into()));
        }
        match super::parse_request(&head, MAX_REQUEST) {
            Ok(Some(req)) => return Ok(Some(super::route(&req, status, owner))),
            Ok(None) => (),
            Err(_) => return Ok(Some(super::error(400, "malformed request").into())),
        }
        match stream.read(&mut buf).await? {
            0 => return Ok(None),
            n => head.extend_from_slice(&buf[..n]),
        }
    }
}

async fn serve(mut stream: UnixStream, api: &Api) -> io::Result<()> {
    let uid = stream.peer_cred().map_or(u32::MAX, |c| c.uid());
    let routed = match timeout(DEADLINE, request(&mut stream, &api.status, uid)).await {
        Ok(Ok(Some(routed))) => routed,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => super::error(408, "request timeout").into(),
    };
    let bytes = match routed {
        Routed::Reply(reply) => typed(reply, "application/json"),
        Routed::Metrics(body) => typed((200, body), ermine_core::metrics::CONTENT_TYPE),
        Routed::Ping(ip, kind) => typed(
            ping(&api.pings, ip, kind, &stream).await,
            "application/json",
        ),
    };
    timeout(DEADLINE, stream.write_all(&bytes))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

// Completes when the peer hangs up: HUP or ERR, not a half-close. Drops bytes after the request
// head, so readiness can clear.
async fn gone(client: &UnixStream) {
    let mut buf = [0; 512];
    loop {
        if client.ready(Interest::READABLE).await.is_err() {
            return;
        }
        let mut fds = [PollFd::new(client, PollFlags::empty())];
        if poll(&mut fds, Some(&Timespec::default())).is_ok()
            && fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR)
        {
            return;
        }
        loop {
            match client.try_read(&mut buf) {
                // A half-close: no event follows a later hangup.
                Ok(0) => return std::future::pending().await,
                // A client that never stops must not hold the thread.
                Ok(_) => tokio::task::yield_now().await,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return,
            }
        }
    }
}

// Waits for the engine's answer. The lease cancels the ping on any early return, also when the
// session is dropped at stop.
async fn ping(
    pings: &SyncSender<PingRequest>,
    ip: IpAddr,
    kind: PingKind,
    client: &UnixStream,
) -> Reply {
    let answered = Signal::new();
    let (reply, result) = std::sync::mpsc::sync_channel(1);
    let req = PingRequest::new(ip, kind, reply, Some(answered.waker()));
    let _cancel = Cancel(Arc::clone(&req.cancel));
    if pings.try_send(req).is_err() {
        return super::error(503, "ping is not available");
    }
    ermine_engine::notify_ping();
    let answer = async move {
        loop {
            match result.try_recv() {
                Ok(result) => return Some(result),
                Err(TryRecvError::Disconnected) => return None,
                Err(TryRecvError::Empty) => answered.signaled().await,
            }
        }
    };
    let result = tokio::select! {
        biased;
        result = timeout(DEADLINE, answer) => result.ok().flatten(),
        () = gone(client) => None,
    };
    let Some(result) = result else {
        return super::error(500, super::NO_PONG);
    };
    let mut out = String::with_capacity(256);
    super::status::write_ping(ip, &result, &mut out);
    (200, out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_engine::status::PingResult;
    use tokio::time::Instant;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    // Paused time jumps to the next timer when all tasks are idle, so "prompt" means that no
    // deadline passed.
    const PROMPT: Duration = Duration::from_secs(1);

    fn api() -> (Api, std::sync::mpsc::Receiver<PingRequest>) {
        let status = ermine_engine::status::StatusSnapshot::starting();
        let (pings, requests) = std::sync::mpsc::sync_channel(8);
        (Api { status, pings }, requests)
    }

    // All that the server wrote. A reset after it, from unread request bytes, is the end.
    async fn read_all(mut client: UnixStream) -> String {
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test(start_paused = true)]
    async fn connections_over_the_limit_wait_and_stop_closes_silent_sessions() -> Result<()> {
        let dir = ermine_core::testing::TempDir::new("localapi-limit")?;
        let path = dir.join("sock");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        let (api, _requests) = api();
        let stop = Stop::default();
        let server = tokio::spawn(run(listener, api, stop.clone()));
        // derper asks about all its clients at once when it starts.
        let mut burst = Vec::new();
        for _ in 0..40 {
            let mut client = UnixStream::connect(&path).await?;
            client.write_all(b"GET /nothing HTTP/1.1\r\n\r\n").await?;
            burst.push(client);
        }
        for client in burst {
            let response = read_all(client).await;
            assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        }
        let t0 = Instant::now();
        let mut silent = Vec::new();
        for _ in 0..SESSIONS {
            silent.push(UnixStream::connect(&path).await?);
        }
        sleep(PROMPT).await;
        let mut waiting = UnixStream::connect(&path).await?;
        waiting.write_all(b"GET /nothing HTTP/1.1\r\n\r\n").await?;
        let response = read_all(waiting).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        assert_eq!(t0.elapsed(), DEADLINE);
        for client in silent {
            let response = read_all(client).await;
            assert!(response.starts_with("HTTP/1.1 408"), "{response}");
        }
        let silent = UnixStream::connect(&path).await?;
        let mut partial = UnixStream::connect(&path).await?;
        partial.write_all(b"G").await?;
        sleep(PROMPT).await;
        let t0 = Instant::now();
        stop.stop();
        server.await??;
        assert_eq!(read_all(silent).await, "");
        assert_eq!(read_all(partial).await, "");
        assert!(t0.elapsed() < PROMPT);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn requests_get_their_status_codes() -> Result<()> {
        let (api, _requests) = api();
        let huge = format!("GET /{} HTTP/1.1\r\n", "a".repeat(MAX_REQUEST));
        for (request, code) in [
            ("GET /localapi/v0/status HTTP/1.1\r\n\r\n", "200"),
            ("GET /nothing HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
            (
                "GET /localapi/v0/ping?ip=100.64.0.2 HTTP/1.1\r\n\r\n",
                "400",
            ),
            ("GET /\r\n\r\n", "400"),
            (huge.as_str(), "400"),
        ] {
            let (server, mut client) = UnixStream::pair()?;
            let request = request.to_owned();
            let client = tokio::spawn(async move {
                // The server may answer and close before it has the whole request.
                let _ = client.write_all(request.as_bytes()).await;
                read_all(client).await
            });
            let _ = serve(server, &api).await;
            let response = client.await?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {code}")),
                "{response}"
            );
            assert!(response.contains("\r\nConnection: close\r\n"), "{response}");
        }
        let (server, mut client) = UnixStream::pair()?;
        client.write_all(b"GET / HT").await?;
        client.shutdown().await?;
        serve(server, &api).await?;
        assert_eq!(read_all(client).await, "");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_owner_sets_the_log_level() -> Result<()> {
        let (api, _requests) = api();
        let foreign = rustix::process::geteuid().as_raw().wrapping_add(1);
        for (request, code) in [
            (
                "POST /localapi/v0/ermine/log?level=info HTTP/1.1\r\n\r\n",
                "403",
            ),
            (
                "POST /localapi/v0/ping?ip=100.64.0.1 HTTP/1.1\r\n\r\n",
                "200",
            ),
            ("GET /localapi/v0/status HTTP/1.1\r\n\r\n", "200"),
            ("POST /nothing HTTP/1.1\r\n\r\n", "404"),
        ] {
            let (mut server, mut client) = UnixStream::pair()?;
            let (text, request) = (request.to_owned(), request);
            let client = tokio::spawn(async move {
                let _ = client.write_all(text.as_bytes()).await;
                read_all(client).await
            });
            let routed = super::request(&mut server, &api.status, foreign)
                .await
                .ok()
                .flatten();
            drop(server);
            client.abort();
            let Some(Routed::Reply((status, body))) = routed else {
                assert_ne!(code, "403");
                continue;
            };
            assert_eq!(status.to_string(), code, "{request}");
            if code == "403" {
                assert!(String::from_utf8_lossy(&body).contains("\"error\""));
            }
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn trickled_header_ends_by_the_accept_deadline() -> Result<()> {
        let (server, mut client) = UnixStream::pair()?;
        let t0 = Instant::now();
        let trickle = tokio::spawn(async move {
            while client.write_all(b"G").await.is_ok() {
                sleep(Duration::from_millis(50)).await;
                if t0.elapsed() > 2 * DEADLINE {
                    break;
                }
            }
            read_all(client).await
        });
        let (api, _requests) = api();
        serve(server, &api).await?;
        assert_eq!(t0.elapsed(), DEADLINE);
        let out = trickle.await?;
        assert!(out.starts_with("HTTP/1.1 408"), "{out}");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_response_ends_by_the_write_deadline() -> Result<()> {
        let (server, mut client) = UnixStream::pair()?;
        let status = ermine_engine::status::StatusSnapshot::starting();
        status.lock().self_.host = "h".repeat(1 << 20);
        let (pings, _requests) = std::sync::mpsc::sync_channel(1);
        client
            .write_all(b"GET /localapi/v0/status HTTP/1.1\r\n\r\n")
            .await?;
        let t0 = Instant::now();
        let error = serve(server, &Api { status, pings }).await.err();
        assert_eq!(error.map(|e| e.kind()), Some(io::ErrorKind::TimedOut));
        assert_eq!(t0.elapsed(), DEADLINE);
        Ok(())
    }

    const PING: &[u8] = b"POST /localapi/v0/ping?ip=100.64.0.2&type=disco HTTP/1.1\r\n\r\n";

    #[tokio::test(start_paused = true)]
    async fn a_peer_close_cancels_a_waiting_ping() -> Result<()> {
        let (server, mut client) = UnixStream::pair()?;
        let (api, requests) = api();
        client.write_all(PING).await?;
        let t0 = Instant::now();
        let hangup = tokio::spawn(async move {
            sleep(Duration::from_millis(100)).await;
            drop(client);
        });
        let _ = serve(server, &api).await;
        hangup.await?;
        assert_eq!(t0.elapsed(), Duration::from_millis(100));
        let req = requests.try_recv()?;
        assert!(!req.active(std::time::Instant::now()));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_ping_survives_a_half_close_and_times_out_unanswered() -> Result<()> {
        let (server, mut client) = UnixStream::pair()?;
        let (api, requests) = api();
        client.write_all(PING).await?;
        client.write_all(b"trailing bytes").await?;
        client.shutdown().await?;
        let t0 = Instant::now();
        serve(server, &api).await?;
        assert_eq!(t0.elapsed(), DEADLINE);
        let out = read_all(client).await;
        assert!(out.starts_with("HTTP/1.1 500"), "{out}");
        assert!(out.contains("timeout waiting for ping reply"), "{out}");
        assert!(!requests.try_recv()?.active(std::time::Instant::now()));
        Ok(())
    }

    #[tokio::test]
    async fn a_client_that_never_stops_writing_does_not_hold_the_thread() -> Result<()> {
        use std::io::Write as _;
        let (server, mut client) = UnixStream::pair()?;
        let (api, _requests) = api();
        client.write_all(PING).await?;
        let client = client.into_std()?;
        client.set_nonblocking(false)?;
        let t0 = std::time::Instant::now();
        let client = Arc::new(client);
        let writers = [(); 16].map(|()| {
            let client = Arc::clone(&client);
            std::thread::spawn(move || {
                while t0.elapsed() < DEADLINE * 3 && (&*client).write_all(&[0; 16384]).is_ok() {}
            })
        });
        drop(client);
        let _ = serve(server, &api).await;
        assert!(t0.elapsed() < DEADLINE * 2);
        for writer in writers {
            writer.join().map_err(|_| "writer panicked")?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_ping_is_answered_or_dropped_by_another_thread() -> Result<()> {
        for answer in [true, false] {
            let (server, mut client) = UnixStream::pair()?;
            let (api, requests) = api();
            let engine = std::thread::spawn(move || {
                let Ok(req) = requests.recv() else { return };
                std::thread::sleep(Duration::from_millis(20));
                if answer {
                    let _ = req.reply.try_send(PingResult {
                        ip: Some(IpAddr::from([100, 64, 0, 7])),
                        latency: Some(Duration::from_millis(3)),
                        ..PingResult::default()
                    });
                }
            });
            client.write_all(PING).await?;
            let t0 = std::time::Instant::now();
            serve(server, &api).await?;
            assert!(t0.elapsed() < PROMPT);
            let out = read_all(client).await;
            if answer {
                assert!(out.starts_with("HTTP/1.1 200"), "{out}");
                assert!(out.contains("\"LatencySeconds\":0.003"), "{out}");
                let ips = r#""IP":"100.64.0.2","NodeIP":"100.64.0.7""#;
                assert!(out.contains(ips), "{out}");
            } else {
                assert!(out.starts_with("HTTP/1.1 500"), "{out}");
            }
            engine.join().map_err(|_| "engine panicked")?;
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_ping_queue_is_reported() -> Result<()> {
        let (server, mut client) = UnixStream::pair()?;
        let status = ermine_engine::status::StatusSnapshot::starting();
        let (pings, requests) = std::sync::mpsc::sync_channel(0);
        drop(requests);
        client.write_all(PING).await?;
        serve(server, &Api { status, pings }).await?;
        let out = read_all(client).await;
        assert!(out.starts_with("HTTP/1.1 503"), "{out}");
        Ok(())
    }
}
