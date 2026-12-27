//! The service's only child. It owns kernel cleanup and TUN releases.
use ermine_core::helper::{self, recv_fd, send_fd};
use ermine_core::procstat;
use ermine_core::small::lock;
use ermine_core::wire;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub(crate) const ARG: &str = "--network-helper";
const KEEP: u8 = 0;
const CONFIGURE: u8 = 7;
const DRAIN: u8 = 13;
const STATE_PROGRESS: u8 = 15;
const CLEANUP_WAIT: Duration = Duration::from_secs(60);
static CONFIGURATION: OnceLock<Vec<u8>> = OnceLock::new();
static STATE_CLAIM: Mutex<Option<File>> = Mutex::new(None);
static CLIENT: OnceLock<Client> = OnceLock::new();
static KEEPERS: Mutex<Vec<Arc<Candidate>>> = Mutex::new(Vec::new());
static DRAIN_PLANS: Mutex<Vec<DrainPlan>> = Mutex::new(Vec::new());
struct DrainPlan {
    config: Option<Vec<u8>>,
    recovery: Vec<Vec<u8>>,
}
struct Candidate {
    socket: OwnedFd,
    child: Mutex<Child>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Cold,
    Starting,
    Running,
    Recovering,
    Kept,
    Unsecured,
    Stopped,
}
struct Lifecycle {
    phase: Phase,
    forwarding: bool,
    deadline: Option<std::time::Instant>,
}
const COLD: Lifecycle = Lifecycle {
    phase: Phase::Cold,
    forwarding: false,
    deadline: None,
};
static LIFECYCLE: Mutex<Lifecycle> = Mutex::new(COLD);
impl Lifecycle {
    fn complete(&mut self, from: Phase, to: Phase) -> bool {
        if self.phase != from {
            return false;
        }
        self.phase = to;
        true
    }
}
pub(crate) fn publish<T>(commit: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let held = lock(&LIFECYCLE);
    if held.phase != Phase::Running || !continuing() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    commit()
}
static ACTIVE: Mutex<Vec<UnixStream>> = Mutex::new(Vec::new());
static BROKER_CLOSED: AtomicBool = AtomicBool::new(false);
static STOPPING: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "network-fixture")]
pub(crate) static FAIL_REPLACEMENT: AtomicBool = AtomicBool::new(false);
static CANCEL: OnceLock<std::sync::Arc<AtomicBool>> = OnceLock::new();
#[derive(Clone, Copy)]
struct Parent {
    pid: rustix::process::Pid,
    identity: u64,
}
impl Parent {
    // False also when unsure.
    fn gone(self) -> bool {
        if let Some(now) = procstat::start_time(self.pid.as_raw_nonzero()) {
            if now != self.identity {
                return true;
            }
        } else {
            match rustix::process::test_kill_process(self.pid) {
                Err(rustix::io::Errno::SRCH) => return true,
                Ok(()) => (),
                Err(_) => return false,
            }
        }
        let tasks = format!("/proc/{}/task", self.pid.as_raw_nonzero());
        let Ok(tasks) = std::fs::read_dir(tasks) else {
            return false;
        };
        let mut gone = false;
        for task in tasks {
            let Ok(stat) = task.and_then(|task| std::fs::read_to_string(task.path().join("stat")))
            else {
                return false;
            };
            match procstat::stat_fields(&stat).next() {
                Some("Z" | "X") => gone = true,
                _ => return false,
            }
        }
        gone
    }
}
struct Client {
    socket: OwnedFd,
    signal: OwnedFd,
    wake: OwnedFd,
    child: Mutex<Child>,
    failed: AtomicBool,
    loss: OwnedFd,
    notify: OwnedFd,
}

// The running image, not its path: an upgrade replaces the file, and a newer binary may speak
// another helper protocol.
const IMAGE: &str = "/proc/self/exe";
fn launch() -> io::Result<(OwnedFd, Child)> {
    use std::os::unix::process::CommandExt as _;
    let started = procstat::start_time(rustix::process::getpid().as_raw_nonzero())
        .ok_or_else(|| io::Error::other("cannot read helper parent start time"))?;
    let (socket, child) = helper::seqpacket_pair()?;
    let mut command = Command::new(IMAGE);
    if let Some(name) = std::env::args_os().next() {
        command.arg0(name);
    }
    let child = command
        .env("ERMINE_LOG", ermine_core::log::requested().name())
        // The helper and the tools it runs never log in.
        .env_remove("ERMINE_AUTH_KEY")
        .arg(ARG)
        .arg(std::process::id().to_string())
        .arg(started.to_string())
        .stdin(Stdio::from(child))
        // Ctrl-C and SIGHUP of the terminal must not kill it before it cleans up.
        .process_group(0)
        .spawn()?;
    Ok((socket, child))
}
pub(crate) fn start() -> io::Result<()> {
    if !lock(&LIFECYCLE).complete(Phase::Cold, Phase::Starting) {
        return Err(io::Error::other("network helper already started"));
    }
    let result = start_attempt();
    if result.is_err() {
        lock(&LIFECYCLE).complete(Phase::Starting, Phase::Stopped);
    }
    result
}
fn start_attempt() -> io::Result<()> {
    let cancel = Arc::new(AtomicBool::new(false));
    let (signal, writer) = rustix::pipe::pipe_with(
        rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK,
    )?;
    for signal in [libc::SIGINT, libc::SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&cancel))?;
        signal_hook::low_level::pipe::register(signal, writer.try_clone()?)?;
    }
    let _ = CANCEL.set(cancel);
    let (loss, notify) = rustix::pipe::pipe_with(
        rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK,
    )?;
    let (socket, mut child) = launch()?;
    let mut held = lock(&LIFECYCLE);
    if STOPPING.load(Ordering::Acquire) || !held.complete(Phase::Starting, Phase::Running) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::ErrorKind::Interrupted.into());
    }
    CLIENT
        .set(Client {
            socket,
            signal,
            wake: writer,
            child: Mutex::new(child),
            failed: AtomicBool::new(false),
            loss,
            notify,
        })
        .map_err(|_| io::Error::other("network helper already started"))?;
    helper::install(connect)?;
    helper::loss_handler(session_lost);
    helper::failure_handler(cancel_parent);
    std::thread::Builder::new()
        .name("er-helper-watch".into())
        .stack_size(64 * 1024)
        .spawn(watch)?;
    Ok(())
}
fn cancel_parent() {
    if let Some(cancel) = CANCEL.get() {
        cancel.store(true, Ordering::Release);
    }
}
fn session_lost() {
    if let Some(client) = CLIENT.get() {
        let _ = rustix::io::write(&client.notify, &[1]);
    }
}

fn connect(domain: u8) -> io::Result<UnixStream> {
    let client = CLIENT
        .get()
        .ok_or_else(|| io::Error::other("network helper unavailable"))?;
    if STOPPING.load(Ordering::Acquire) {
        return Err(io::Error::other("network helper closed for shutdown"));
    }
    if client.failed.load(Ordering::Acquire) {
        return Err(io::Error::other("network helper died"));
    }
    let (stream, peer) = UnixStream::pair()?;
    let mut active = ermine_core::small::lock(&ACTIVE);
    if STOPPING.load(Ordering::Acquire) || client.failed.load(Ordering::Acquire) {
        return Err(io::Error::other("network helper unavailable"));
    }
    active.retain(|stream| {
        use ermine_core::poll::{PollFd, PollFlags, Timespec, poll};
        let mut fds = [PollFd::new(stream, PollFlags::IN)];
        let _ = poll(&mut fds, Some(&Timespec::default()));
        !fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR)
    });
    if active.len() >= 64 {
        return Err(io::Error::other("too many helper requests"));
    }
    #[cfg(feature = "network-fixture")]
    let untracked = matches!(domain, helper::TUN | helper::EXIT_TUN)
        || domain == crate::network_fixture::DOMAIN;
    #[cfg(not(feature = "network-fixture"))]
    let untracked = matches!(domain, helper::TUN | helper::EXIT_TUN);
    if !untracked {
        active.push(stream.try_clone()?);
    }
    send_fd(&client.socket, domain, peer.as_fd())?;
    Ok(stream)
}
fn watch() {
    let Some(client) = CLIENT.get() else { return };
    loop {
        use ermine_core::poll::{PollFd, PollFlags, poll};
        if CANCEL
            .get()
            .is_some_and(|cancel| cancel.load(Ordering::Acquire))
        {
            disconnect_on_signal();
        }
        let wait = lock(&LIFECYCLE)
            .deadline
            .filter(|_| !STOPPING.load(Ordering::Acquire));
        if wait.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            tracing::warn!("network helper stop timed out; cleanup retained by the helper ledger");
            disconnect();
            continue;
        }
        let timeout = wait.map(ermine_core::poll::until);
        let mut fds = [
            PollFd::new(&client.socket, PollFlags::IN),
            PollFd::new(&client.signal, PollFlags::IN),
            PollFd::new(&client.loss, PollFlags::IN),
        ];
        match poll(&mut fds, timeout.as_ref()) {
            Ok(_) => (),
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => break,
        }
        if !fds[1].revents().is_empty() {
            let _ = rustix::io::read(&client.signal, &mut [0; 64]);
        }
        if !fds[0].revents().is_empty() || !fds[2].revents().is_empty() {
            break;
        }
    }
    if BROKER_CLOSED.load(Ordering::Acquire) {
        return;
    }
    if !lock(&LIFECYCLE).complete(Phase::Running, Phase::Recovering) {
        return;
    }
    client.failed.store(true, Ordering::Release);
    disconnect();
    let _ = lock(&client.child).kill();
    let _ = wait_child(
        &client.child,
        std::time::Instant::now() + Duration::from_millis(500),
    );
    let result = replace();
    if let Err(error) = &result {
        tracing::warn!("replacement helper: {error}");
    }
    lock(&LIFECYCLE).complete(
        Phase::Recovering,
        if result.is_ok() {
            Phase::Kept
        } else {
            Phase::Unsecured
        },
    );
    helper::fail();
}
fn replace() -> io::Result<()> {
    #[cfg(feature = "network-fixture")]
    if FAIL_REPLACEMENT.load(Ordering::Acquire) {
        return Err(io::Error::other("injected replacement spawn failure"));
    }
    let files = helper::retention_snapshot();
    let recovery = lock(&helper::RECOVERY).clone();
    let (socket, child) = launch()?;
    let keeper = Arc::new(Candidate {
        socket,
        child: Mutex::new(child),
    });
    // After a partial transfer, keep the process and descriptors until the parent exits.
    lock(&KEEPERS).push(Arc::clone(&keeper));
    let (mut stream, peer) = UnixStream::pair()?;
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    if let Some(file) = lock(&STATE_CLAIM).as_ref() {
        handover_tag(&keeper.socket, STATE_PROGRESS, file.as_fd(), deadline)?;
    }
    handover_tag(&keeper.socket, KEEP, peer.as_fd(), deadline)?;
    let roles: Vec<_> = files.descriptors().map(|(kind, _)| kind).collect();
    let request = keep_message(
        &roles,
        CONFIGURATION.get().map(Vec::as_slice),
        &recovery,
        &files.exit_tags(),
        files.released_exits(),
    )?;
    helper::write_until(&stream, &request.bytes, deadline)?;
    for (kind, fd) in files.descriptors() {
        handover_tag(&stream, kind.tag(), fd, deadline)?;
    }
    request.acknowledge(&helper::read_until(&mut stream, deadline)?)
}

fn handover_tag(
    stream: &impl AsFd,
    tag: u8,
    fd: std::os::fd::BorrowedFd<'_>,
    deadline: std::time::Instant,
) -> io::Result<()> {
    use ermine_core::poll::{PollFd, PollFlags, poll, timespec};
    loop {
        let wait = helper::remaining(deadline)?.min(Duration::from_millis(20));
        match send_fd(stream, tag, fd) {
            Ok(()) => return Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
        let mut fds = [PollFd::new(stream, PollFlags::OUT)];
        poll(&mut fds, Some(&timespec(wait)))?;
    }
}
pub(crate) fn main(parent: u32) -> io::Result<()> {
    if let Some(name) = std::env::args_os().next()
        && let Some(name) = std::path::Path::new(&name).file_name()
    {
        let name = name.as_encoded_bytes();
        let short =
            std::ffi::CString::new(&name[..name.len().min(15)]).map_err(io::Error::other)?;
        let _ = rustix::thread::set_name(&short);
    }
    let input = std::io::stdin();
    rustix::io::fcntl_setfd(&input, rustix::io::FdFlags::CLOEXEC)?;
    let socket = input.as_fd().try_clone_to_owned()?;
    let expected = rustix::process::Pid::from_raw(i32::try_from(parent).map_err(io::Error::other)?)
        .ok_or_else(|| io::Error::other("invalid helper parent"))?;
    let started = std::env::args()
        .nth(3)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::other("missing helper parent start time"))?;
    let parent = Parent {
        pid: expected,
        identity: started,
    };
    helper::hold_sessions();
    let mut workers = helper::drain::Workers::new();
    let result = broker(&socket, &mut workers, spawn_session);
    // The daemon is ending: a successor may now wait on the state lock.
    ermine_core::instance::recovering();
    let quiesced = matches!(result, Ok(true));
    helper::drain::run(|| parent.gone(), quiesced, workers, finish_helper).and(result.map(drop))
}
fn broker(
    socket: &impl AsFd,
    workers: &mut helper::drain::Workers,
    mut spawn: impl FnMut(u8, OwnedFd) -> io::Result<std::thread::JoinHandle<io::Result<()>>>,
) -> io::Result<bool> {
    loop {
        let message = match recv_fd(socket) {
            Ok(message) => message,
            Err(error) => {
                rustix::net::shutdown(socket, rustix::net::Shutdown::Write)?;
                return Err(error);
            }
        };
        let Some((domain, fd)) = message else {
            return Ok(false);
        };
        if domain == DRAIN {
            return Ok(true);
        }
        if domain == STATE_PROGRESS {
            ermine_core::instance::track_recovery(File::from(fd))?;
            continue;
        }
        workers.reap(false);
        if workers.active.len() >= 64 {
            tracing::warn!("network helper: request {domain}: too many helper sessions");
            continue;
        }
        match spawn(domain, fd) {
            Ok(worker) => workers.active.push(worker),
            Err(error) => tracing::warn!("network helper: request {domain}: {error}"),
        }
    }
}
fn spawn_session(domain: u8, fd: OwnedFd) -> io::Result<std::thread::JoinHandle<io::Result<()>>> {
    let stream = UnixStream::from(fd);
    std::thread::Builder::new()
        .name("er-net-session".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let result = match domain {
                KEEP => keep(stream),
                #[cfg(feature = "network-fixture")]
                crate::network_fixture::DOMAIN => crate::network_fixture::serve(stream),
                CONFIGURE => configuration(stream),
                #[cfg(feature = "keenetic")]
                ermine_keenetic::exits::HELPER_DOMAIN => {
                    ermine_keenetic::exits::helper_session(stream)
                }
                #[cfg(feature = "keenetic")]
                ermine_keenetic::helper::DOMAIN => ermine_keenetic::helper::serve(stream),
                helper::ENGINE => network_session(stream),
                helper::TUN => tun(stream),
                helper::EXIT_TUN => exit_tun(stream),
                helper::TUN_PROBE => probe(stream),
                helper::TUN_RELEASE => release_exit(stream),
                helper::TOPOLOGY => ermine_net::helper::topology(stream),
                ermine_net::helper::DOMAIN => ermine_net::helper::serve(stream),
                ermine_net::routing::HELPER_DOMAIN => ermine_net::routing::helper_session(stream),
                _ => Err(io::Error::other("unknown helper request")),
            };
            session_result(domain, result)
        })
}
fn session_result(domain: u8, result: io::Result<()>) -> io::Result<()> {
    let Err(error) = result else { return Ok(()) };
    match error.kind() {
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::UnexpectedEof => Ok(()),
        _ => {
            tracing::warn!("network helper: request {domain}: {error}");
            Err(error)
        }
    }
}
struct KeepRequest {
    id: u32,
    roles: Vec<u8>,
    bytes: Vec<u8>,
}
impl KeepRequest {
    fn acknowledge(self, bytes: &[u8]) -> io::Result<()> {
        let (id, roles): (u32, Vec<u8>) = wire::decode(bytes)?;
        if id != self.id || roles != self.roles {
            return Err(io::Error::other("KEEP receipt does not match batch"));
        }
        Ok(())
    }
}
fn keep_message(
    roles: &[helper::RetentionKind],
    config: Option<&[u8]>,
    recovery: &[Vec<u8>],
    exits: &[Option<helper::ExitLeaseId>],
    released: &[helper::ExitLeaseId],
) -> io::Result<KeepRequest> {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let id = NEXT
        .try_update(Ordering::AcqRel, Ordering::Acquire, |next| {
            next.checked_add(1)
        })
        .map_err(|_| io::Error::other("KEEP sequence exhausted"))?;
    let roles = roles.iter().map(|kind| kind.tag()).collect::<Vec<_>>();
    let bytes = wire::encode(&(id, &roles, config, recovery, exits, released));
    Ok(KeepRequest { id, roles, bytes })
}
type Keep = (
    u32,
    Vec<u8>,
    Option<Vec<u8>>,
    Vec<Vec<u8>>,
    Vec<Option<helper::ExitLeaseId>>,
    Vec<helper::ExitLeaseId>,
);
fn keep(mut stream: UnixStream) -> io::Result<()> {
    let bytes = helper::read(&mut stream)?;
    let (id, roles, config, recovery, exits, released): Keep = wire::decode(&bytes)?;
    if roles.len() != exits.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for id in released {
        helper::release_exit_tun(&id)?;
    }
    if rustix::process::getrlimit(rustix::process::Resource::Nofile)
        .current
        .is_some_and(|limit| u64::try_from(roles.len()).is_ok_and(|count| count > limit))
    {
        return Err(io::Error::other("too many retained queues"));
    }
    let acknowledgment = wire::encode(&(id, roles.clone()));
    lock(&DRAIN_PLANS).push(DrainPlan { config, recovery });
    let mut staged = helper::IncomingBatch::default();
    for (role, exit) in roles.into_iter().zip(exits) {
        let kind = helper::RetentionKind::from_tag(role)?;
        let (tag, fd) = helper::recv_fd_retained(&stream, &mut |fd| {
            staged.push(helper::RetentionKind::Claim, fd);
        })?
        .ok_or_else(|| io::Error::other("missing retained descriptor"))?;
        if tag != role {
            staged.push(helper::RetentionKind::Claim, fd);
            return Err(io::Error::other("retained descriptor role mismatch"));
        }
        staged.push_exit(kind, exit, fd)?;
    }
    drop(staged);
    helper::write(&mut stream, &acknowledgment)
}

use ermine_engine::network_session;

fn replay(init: &[u8]) -> io::Result<()> {
    let (mut input, output) = UnixStream::pair()?;
    // Start the receiver first: a full frame may exceed the socket buffer.
    let init = init.to_vec();
    let writer = std::thread::Builder::new()
        .name("er-replay-init".into())
        .stack_size(64 * 1024)
        .spawn(move || helper::write(&mut input, &init))?;
    let result = network_session(output);
    let written = writer
        .join()
        .map_err(|_| io::Error::other("replay writer panicked"))?;
    result.and(written)
}
fn finish_helper() -> io::Result<()> {
    let plans = std::mem::take(&mut *lock(&DRAIN_PLANS));
    let mut result = Ok(());
    for plan in plans {
        if let Some(config) = plan.config {
            result = result.and(load_configuration(&config));
        }
        for init in plan.recovery {
            result = result.and(replay(&init));
        }
    }
    result.and(recover_kernel())
}

fn reply_tun(mut stream: UnixStream, result: io::Result<impl AsFd>) -> io::Result<()> {
    helper::write(
        &mut stream,
        &wire::encode(&result.as_ref().map(|_| ()).map_err(ToString::to_string)),
    )?;
    send_fd(&stream, helper::TUN, result?.as_fd())
}
fn tun(mut stream: UnixStream) -> io::Result<()> {
    let bytes = helper::read(&mut stream)?;
    let (name, mtu, offload, multiqueue): (String, u16, bool, bool) = wire::decode(&bytes)?;
    let result = if multiqueue {
        ermine_io::tun::create_queue(&name, mtu, offload)
    } else {
        ermine_io::tun::create(&name, mtu, offload)
    };
    let result = result.and_then(helper::retain_created);
    reply_tun(stream, result)
}
fn exit_tun(mut stream: UnixStream) -> io::Result<()> {
    let (name, mtu, offload, id): (String, u16, bool, helper::ExitLeaseId) =
        wire::decode(&helper::read(&mut stream)?)?;
    let result = helper::acquire_exit_tun(id, || ermine_io::tun::create(&name, mtu, offload));
    reply_tun(stream, result)
}

fn probe(mut stream: UnixStream) -> io::Result<()> {
    let name: String = wire::decode(&helper::read(&mut stream)?)?;
    let busy = ermine_io::tun::in_use(&name)?;
    helper::write(&mut stream, &wire::encode(&busy))
}

fn release_exit(mut stream: UnixStream) -> io::Result<()> {
    let id: helper::ExitLeaseId = wire::decode(&helper::read(&mut stream)?)?;
    // The helper may still be closing its duplicate of the queue.
    let until = std::time::Instant::now() + Duration::from_millis(200);
    let result = loop {
        match helper::release_exit_tun(&id) {
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < until =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            result => break result,
        }
    };
    let result = result
        .map(|released| released.identity().clone())
        .map_err(|e| e.to_string());
    helper::write(&mut stream, &wire::encode(&result))
}

pub(crate) fn disconnect() {
    disconnect_inner(true);
}
pub(crate) struct StopGuard<T> {
    _guard: T,
}
impl<T> StopGuard<T> {
    pub(crate) fn new(guard: T) -> Self {
        Self { _guard: guard }
    }
}
impl<T> Drop for StopGuard<T> {
    fn drop(&mut self) {
        begin_stop();
    }
}
pub(crate) fn begin_stop() {
    let mut held = lock(&LIFECYCLE);
    if held.deadline.is_some() {
        return;
    }
    ermine_core::notify::send("STOPPING=1");
    held.deadline = Some(std::time::Instant::now() + CLEANUP_WAIT);
    drop(held);
    if let Some(client) = CLIENT.get() {
        let _ = rustix::io::write(&client.wake, &[1]);
    }
}
fn stop_deadline() -> std::time::Instant {
    *lock(&LIFECYCLE)
        .deadline
        .get_or_insert_with(|| std::time::Instant::now() + CLEANUP_WAIT)
}
fn disconnect_on_signal() {
    begin_stop();
    disconnect_inner(false);
}
fn disconnect_inner(force: bool) {
    let mut held = lock(&LIFECYCLE);
    if !force && held.forwarding {
        return;
    }
    STOPPING.store(true, Ordering::Release);
    helper::set_stopping();
    if matches!(held.phase, Phase::Cold | Phase::Starting) {
        held.phase = Phase::Stopped;
    }
    drop(held);
    helper::stop_tun();
    for stream in lock(&ACTIVE).drain(..) {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
}
pub(crate) fn finish() {
    if let Err(error) = finish_inner() {
        tracing::warn!("network helper cleanup: {error}");
    }
}
fn broker_unavailable(client: &Client) -> bool {
    use ermine_core::poll::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(&client.socket, PollFlags::IN)];
    poll(&mut fds, Some(&Timespec::default())).is_err()
        || !fds[0].revents().is_empty()
        || client.failed.load(Ordering::Acquire)
}
fn finish_inner() -> io::Result<()> {
    let deadline = stop_deadline();
    disconnect();
    let Some(client) = CLIENT.get() else {
        return Ok(());
    };
    let until = (std::time::Instant::now() + Duration::from_secs(1)).min(deadline);
    loop {
        let phase = lock(&LIFECYCLE).phase;
        if phase == Phase::Running && broker_unavailable(client) {
            session_lost();
        } else if phase != Phase::Recovering {
            break;
        }
        if std::time::Instant::now() >= until {
            lock(&LIFECYCLE).phase = Phase::Stopped;
            return Err(io::Error::other(
                "replacement retention pending; descriptors kept until exit",
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let phase = {
        let mut held = lock(&LIFECYCLE);
        let phase = held.phase;
        if !matches!(phase, Phase::Running | Phase::Kept) {
            return Ok(());
        }
        held.phase = Phase::Stopped;
        BROKER_CLOSED.store(true, Ordering::Release);
        phase
    };
    let keeper = if phase == Phase::Kept {
        let keeper = lock(&KEEPERS)
            .last()
            .cloned()
            .ok_or_else(|| io::Error::other("replacement retention missing"))?;
        if lock(&keeper.child).try_wait()?.is_some() {
            return Err(io::Error::other(
                "replacement exited; local retention preserved",
            ));
        }
        Some(keeper)
    } else {
        None
    };
    crate::release_claims();
    helper::release_retention();
    lock(&STATE_CLAIM).take();
    let (socket, child) = match keeper.as_deref() {
        Some(keeper) => (&keeper.socket, &keeper.child),
        None => (&client.socket, &client.child),
    };
    handover_tag(socket, DRAIN, socket.as_fd(), deadline)?;
    wait_child(child, deadline)
}
fn wait_child(child: &Mutex<Child>, deadline: std::time::Instant) -> io::Result<()> {
    loop {
        match lock(child).try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(io::Error::other(format!(
                    "network helper exited with {status}"
                )));
            }
            Ok(None) => (),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "network helper cleanup timed out; recovery continues after parent exit",
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub(crate) fn admit() -> bool {
    let mut held = lock(&LIFECYCLE);
    if held.phase != Phase::Running || !continuing() {
        return false;
    }
    held.forwarding = true;
    true
}

pub(crate) fn continuing() -> bool {
    !STOPPING.load(Ordering::Acquire)
        && !CANCEL
            .get()
            .is_some_and(|cancel| cancel.load(Ordering::Acquire))
}

pub(crate) fn configure(
    interface: &str,
    path: &std::path::Path,
    runtime: &std::path::Path,
) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let mut name = path.as_os_str().to_owned();
    name.push(".helper");
    let init = wire::encode(&(
        interface,
        name.as_bytes(),
        ermine_core::instance::slot(),
        runtime.as_os_str().as_bytes(),
    ));
    let _ = CONFIGURATION.set(init.clone());
    let mut stream = connect(CONFIGURE)?;
    helper::write(&mut stream, &init)?;
    let reply: Result<(), String> = wire::decode(&helper::read(&mut stream)?)?;
    reply.map_err(io::Error::other)?;
    publish(|| Ok(()))
}
fn load_configuration(bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::ffi::OsStringExt;
    let (interface, path, slot, runtime): (String, Vec<u8>, u8, Vec<u8>) = wire::decode(bytes)?;
    if interface.is_empty()
        || interface.len() > 15
        || interface.contains(['/', '\0', '\n'])
        || slot >= ermine_core::instance::SLOTS
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    ermine_core::instance::set(slot);
    ermine_core::instance::set_runtime(std::path::Path::new(&std::ffi::OsString::from_vec(
        runtime,
    )));
    #[cfg(feature = "keenetic")]
    ermine_keenetic::helper::configure(&interface);
    ermine_net::cleanup::open(
        std::path::Path::new(&std::ffi::OsString::from_vec(path)),
        &interface,
    )?;
    LOADED.store(true, Ordering::Release);
    Ok(())
}
fn configuration(mut stream: UnixStream) -> io::Result<()> {
    let result = load_configuration(&helper::read(&mut stream)?)
        .and_then(|()| {
            #[cfg(feature = "keenetic")]
            ermine_keenetic::helper::sweep();
            recover_kernel()?;
            #[cfg(feature = "keenetic")]
            ermine_keenetic::helper::expect_lines();
            Ok(())
        })
        .map_err(|e| e.to_string());
    helper::write(&mut stream, &wire::encode(&result))
}
// The helper's slot is known: only then is a marked resolv.conf this instance's.
static LOADED: AtomicBool = AtomicBool::new(false);
// The daemon restores resolv.conf itself, unless it was killed.
fn recover_resolv() {
    if LOADED.load(Ordering::Acquire) {
        ermine_dns::accept::recover();
    }
}
fn recover_kernel() -> io::Result<()> {
    recover_resolv();
    #[cfg(not(feature = "keenetic"))]
    return ermine_net::cleanup::recover(false);
    #[cfg(feature = "keenetic")]
    {
        let dns_left = ermine_keenetic::helper::recover();
        let exits = (|| -> io::Result<()> {
            let exits = ermine_net::cleanup::exits();
            // An exit ndm refused stays owed and never fails a start.
            let clean = ermine_keenetic::exits::helper_recover(&exits).map_err(io::Error::other)?;
            for n in clean {
                ermine_net::cleanup::exit_removed(n)?;
            }
            Ok(())
        })();
        ermine_keenetic::helper::release_ipv6(None);
        let kernel = ermine_net::cleanup::recover(dns_left);
        ermine_keenetic::helper::stand_down();
        exits.and(kernel)
    }
}

#[cfg(feature = "network-fixture")]
pub(crate) fn pid() -> io::Result<u32> {
    CLIENT
        .get()
        .ok_or_else(|| io::Error::other("missing helper"))
        .map(|c| ermine_core::small::lock(&c.child).id())
}
#[cfg(feature = "network-fixture")]
pub(crate) fn close_broker() {
    BROKER_CLOSED.store(true, Ordering::Release);
    if let Some(client) = CLIENT.get() {
        let _ = rustix::net::shutdown(&client.socket, rustix::net::Shutdown::Both);
    }
}

pub(crate) fn retain_claim(file: &File) -> io::Result<()> {
    helper::retain_claims(&[file.as_fd()])?;
    let mut stream = connect(KEEP)?;
    let request = keep_message(&[helper::RetentionKind::Claim], None, &[], &[None], &[])?;
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    helper::write_until(&stream, &request.bytes, deadline)?;
    handover_tag(
        &stream,
        helper::RetentionKind::Claim.tag(),
        file.as_fd(),
        deadline,
    )?;
    request.acknowledge(&helper::read_until(&mut stream, deadline)?)?;
    publish(|| Ok(()))
}

pub(crate) fn track_recovery(file: &File) -> io::Result<()> {
    let client = CLIENT
        .get()
        .ok_or_else(|| io::Error::other("missing helper"))?;
    *lock(&STATE_CLAIM) = Some(file.try_clone()?);
    handover_tag(
        &client.socket,
        STATE_PROGRESS,
        file.as_fd(),
        std::time::Instant::now() + Duration::from_millis(500),
    )
}

#[cfg(feature = "network-fixture")]
pub(crate) fn break_broker() -> io::Result<()> {
    let client = CLIENT
        .get()
        .ok_or_else(|| io::Error::other("missing helper"))?;
    rustix::io::write(&client.socket, &[CONFIGURE])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result = std::result::Result<(), Box<dyn std::error::Error>>;

    mod early_dns {
        use super::*;
        use ermine_dns::router::{Closed, ListenerId, Request, RequestId, RouterResolver};
        use std::path::PathBuf;
        static CLEANED: AtomicBool = AtomicBool::new(false);
        struct Resolver;
        impl RouterResolver for Resolver {
            fn detect(&self) -> Option<PathBuf> {
                None
            }
            fn domains(
                &self,
                _: &ermine_dns::config::DnsConfig,
                _: Option<&ermine_dns::msg::Name>,
                _: &[ermine_dns::msg::Name],
            ) -> Vec<String> {
                Vec::new()
            }
            fn view(&self, _: RequestId, _: ListenerId) -> ermine_dns::Integration {
                ermine_dns::Integration::Off
            }
            fn request(&self, _: PathBuf, _: Request) -> std::result::Result<RequestId, Closed> {
                Err(Closed)
            }
            fn shutdown(&self) {
                assert!(
                    lock(&LIFECYCLE).deadline.is_some(),
                    "DNS cleanup ran before the stop deadline was armed"
                );
                assert!(!STOPPING.load(Ordering::Acquire));
                CLEANED.store(true, Ordering::Release);
            }
        }
        #[test]
        fn startup_error_arms_stop_before_dns_cleanup() -> Result {
            fn denied(_: u8) -> io::Result<UnixStream> {
                Err(io::Error::other("startup failure"))
            }
            let test =
                "network_helper::tests::early_dns::startup_error_arms_stop_before_dns_cleanup";
            let Some(mode) = std::env::var_os("ERMINE_EARLY_DNS_CHILD") else {
                for mode in ["startup", "engine"] {
                    ermine_core::testing::run_child(test, "ERMINE_EARLY_DNS_CHILD", mode)?;
                }
                return Ok(());
            };
            helper::install(denied)?;
            ermine_core::instance::set(1);
            ermine_dns::router::register(&Resolver);
            ermine_dns::start()?;
            if mode == "engine" {
                let resolv = StopGuard::new(ermine_dns::guard());
                let (socket, _peer) = std::os::unix::net::UnixDatagram::pair()?;
                let socket = std::net::UdpSocket::from(OwnedFd::from(socket));
                let (mut mailbox, _publisher) = crate::runtime::Mailbox::new()?;
                let result = crate::engine::run(
                    "early-stop-test",
                    &socket,
                    &mut mailbox,
                    &crate::dataplane::Config::default(),
                    None,
                    crate::engine::Forwarding::default(),
                    None,
                    (
                        || panic!("failed setup reached admission"),
                        begin_stop,
                        || crate::stop_forwarding(|| drop(resolv)),
                    ),
                );
                assert!(result.is_err());
                assert!(CLEANED.load(Ordering::Acquire));
                return Ok(());
            }
            let dir = ermine_core::testing::TempDir::new("early-stop")?;
            let config = crate::PreparedControl::new(crate::ControlConfig {
                server_url: "https://127.0.0.1:1".into(),
                auth_key: None,
                hostname: "early-stop-test".into(),
                state_path: Some(dir.join("state.json")),
                endpoints: Vec::new(),
                ca_file: None,
                routable_ips: Vec::new(),
                tags: Vec::new(),
                reporter: None,
                tailscaled_state: None,
            })?;
            let result = crate::run(crate::Daemon {
                config,
                listen: 0,
                interface: "early-stop-test".into(),
                dataplane: crate::dataplane::Config::default(),
                reporter: Arc::new(crate::Reporter::default()),
                endpoints: Vec::new(),
                routing: crate::routing::Options::default(),
                localapi: crate::localapi::Options::default(),
                port_mapping: false,
                underlay: None,
            });
            assert!(result.is_err());
            assert!(CLEANED.load(Ordering::Acquire));
            Ok(())
        }
    }

    #[test]
    fn startup_error_arms_stop_before_underlay_cleanup() -> Result {
        static ENTERED: AtomicBool = AtomicBool::new(false);
        static ARMED: AtomicBool = AtomicBool::new(false);
        fn denied(_: u8) -> io::Result<UnixStream> {
            if std::thread::current().name() == Some("er-underlay") {
                ENTERED.store(true, Ordering::Release);
                let until = std::time::Instant::now() + Duration::from_secs(10);
                while lock(&LIFECYCLE).deadline.is_none() && std::time::Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(1));
                }
                ARMED.store(lock(&LIFECYCLE).deadline.is_some(), Ordering::Release);
            }
            Err(io::Error::other("startup failure"))
        }
        let test = "network_helper::tests::startup_error_arms_stop_before_underlay_cleanup";
        if ermine_core::testing::rerun_in_child(test, "ERMINE_EARLY_UNDERLAY_CHILD")? {
            return Ok(());
        }
        helper::install(denied)?;
        let result = (|| -> io::Result<()> {
            let underlay = crate::select_underlay(
                &crate::routing::Options {
                    underlay_interface: vec!["wan".into()],
                    ..Default::default()
                },
                "early-stop-test",
            )
            .map_err(io::Error::other)?;
            assert!(underlay.is_some());
            assert!(ermine_core::testing::within(
                Duration::from_secs(10),
                || { ENTERED.load(Ordering::Acquire) }
            ));
            Err(io::Error::other("later startup failure"))
        })();
        assert!(result.is_err());
        assert!(
            ARMED.load(Ordering::Acquire),
            "underlay cleanup ran before the stop deadline was armed"
        );
        assert!(!STOPPING.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn duplicate_state_is_rejected_before_a_helper_is_launched() -> Result {
        let dir = ermine_core::testing::TempDir::new("startup-claim")?;
        let state = dir.join("state.json");
        let held = ermine_core::instance::lock_state(&dir, &state)?;
        let args = [
            std::ffi::OsString::from("up"),
            "--state".into(),
            state.into_os_string(),
        ];
        let crate::Command::Up(mut options) = crate::cli::parse(args).map_err(|e| e.text)? else {
            return Err("expected up".into());
        };
        assert!(CLIENT.get().is_none());
        let Err(crate::AppError::Runtime(error)) = crate::take_slot(&mut options, &dir) else {
            return Err("duplicate state accepted".into());
        };
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(CLIENT.get().is_none());
        drop(held);
        Ok(())
    }

    #[test]
    fn signal_keeps_the_helper_live_until_exit_workers_stop() -> Result {
        let test = "network_helper::tests::signal_keeps_the_helper_live_until_exit_workers_stop";
        if ermine_core::testing::rerun_in_child(test, "ERMINE_HELPER_SIGNAL_CHILD")? {
            return Ok(());
        }
        lock(&LIFECYCLE).phase = Phase::Running;
        assert!(admit());
        disconnect_on_signal();
        assert!(
            !STOPPING.load(Ordering::Acquire),
            "signal closed the helper before exit cleanup"
        );
        disconnect();
        assert!(STOPPING.load(Ordering::Acquire));
        STOPPING.store(false, Ordering::Release);
        {
            let mut held = lock(&LIFECYCLE);
            held.forwarding = false;
            held.phase = Phase::Starting;
        }
        disconnect_on_signal();
        assert!(STOPPING.load(Ordering::Acquire));
        assert_eq!(lock(&LIFECYCLE).phase, Phase::Stopped);
        Ok(())
    }

    #[test]
    fn ordered_stop_bounds_a_stalled_helper_reply() -> Result {
        let test = "network_helper::tests::ordered_stop_bounds_a_stalled_helper_reply";
        if ermine_core::testing::rerun_in_child(test, "ERMINE_STOP_CHILD")? {
            return Ok(());
        }
        let (socket, broker) = helper::seqpacket_pair()?;
        let (signal, wake) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK)?;
        let (loss, notify) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK)?;
        let child = Command::new("sleep").arg("30").spawn()?;
        CLIENT
            .set(Client {
                socket,
                signal,
                wake,
                child: Mutex::new(child),
                failed: AtomicBool::new(false),
                loss,
                notify,
            })
            .map_err(|_| "client already set")?;
        lock(&LIFECYCLE).phase = Phase::Running;
        assert!(admit());
        let (probe, _probe_peer) = UnixStream::pair()?;
        let shutdown = probe.shutdown(std::net::Shutdown::Both);
        let shutdown_allowed = match shutdown {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => false,
            Err(e) => return Err(e.into()),
        };
        let (mut stream, peer) = UnixStream::pair()?;
        lock(&ACTIVE).push(stream.try_clone()?);
        let (done, reply) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let _ = done.send(helper::read(&mut stream));
        });
        begin_stop();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        lock(&LIFECYCLE).deadline = Some(deadline);
        let watcher = std::thread::spawn(watch);
        // The engine ends, then two signals come.
        for again in [begin_stop, disconnect_on_signal, disconnect_on_signal] {
            again();
            assert_eq!(stop_deadline(), deadline, "stop renewed its grace period");
        }
        assert!(reply.recv_timeout(Duration::from_millis(20)).is_err());
        let result = reply.recv_timeout(Duration::from_secs(15));
        let stopped = STOPPING.load(Ordering::Acquire);
        // Release even if shutdown(2) is denied or the test fails.
        drop(peer);
        disconnect();
        worker.join().map_err(|_| "reader panicked")?;
        let finished = finish_inner();
        drop(broker);
        watcher.join().map_err(|_| "watcher panicked")?;
        let client = CLIENT.get().ok_or("client missing")?;
        let alive = lock(&client.child).try_wait()?.is_none();
        lock(&client.child).kill()?;
        lock(&client.child).wait()?;
        assert!(stopped, "stalled reply outlived the stop deadline");
        if shutdown_allowed {
            assert!(result?.is_err(), "stalled helper replied successfully");
        } else {
            eprintln!("sandbox: shutdown(2) denied with EPERM; deadline and ownership checked");
        }
        assert!(!helper::tun_accepting());
        assert_eq!(finished.map_err(|e| e.kind()), Err(io::ErrorKind::TimedOut));
        assert!(alive, "stop killed the recovery owner");
        assert!(std::time::Instant::now() < deadline + Duration::from_secs(10));
        Ok(())
    }

    #[test]
    fn forwarding_stop_joins_dns_cleanup_before_closing_the_helper() -> Result {
        let test =
            "network_helper::tests::forwarding_stop_joins_dns_cleanup_before_closing_the_helper";
        if ermine_core::testing::rerun_in_child(test, "ERMINE_DNS_STOP_CHILD")? {
            return Ok(());
        }
        lock(&LIFECYCLE).phase = Phase::Running;
        assert!(admit());
        let (stream, peer) = UnixStream::pair()?;
        lock(&ACTIVE).push(stream.try_clone()?);
        let mut stream = File::from(OwnedFd::from(stream));
        let mut peer = File::from(OwnedFd::from(peer));
        let helper = std::thread::spawn(move || -> io::Result<()> {
            let command = helper::read(&mut peer)?;
            assert_eq!(command, b"DNS cleanup");
            helper::write(&mut peer, b"ledger empty")
        });
        let (stop, stopping) = std::sync::mpsc::sync_channel(1);
        let dns = std::thread::spawn(move || -> io::Result<()> {
            stopping.recv().map_err(io::Error::other)?;
            helper::write(&mut stream, b"DNS cleanup")?;
            assert_eq!(helper::read(&mut stream)?, b"ledger empty");
            Ok(())
        });
        let mut result = Ok(());
        crate::stop_forwarding(|| {
            assert!(
                !STOPPING.load(Ordering::Acquire),
                "helper closed before DNS cleanup"
            );
            stop.send(()).unwrap();
            result = dns.join().unwrap();
        });
        let served = helper.join().unwrap();
        result?;
        served?;
        assert!(STOPPING.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn broker_spawn_failure_rejects_one_session_and_still_serves_and_drains() -> Result {
        use std::io::Read;
        let (client, socket) = helper::seqpacket_pair()?;
        let (mut rejected, peer) = UnixStream::pair()?;
        send_fd(&client, CONFIGURE, peer.as_fd())?;
        drop(peer);
        let (mut accepted, peer) = UnixStream::pair()?;
        send_fd(&client, CONFIGURE, peer.as_fd())?;
        send_fd(&client, DRAIN, peer.as_fd())?;
        drop(peer);
        let mut workers = helper::drain::Workers::new();
        let mut attempts = 0;
        let result = broker(&socket, &mut workers, |_, fd| {
            attempts += 1;
            if attempts == 1 {
                return Err(rustix::io::Errno::AGAIN.into());
            }
            std::thread::Builder::new().spawn(move || helper::write(&mut File::from(fd), b"served"))
        });
        workers.reap(true);
        assert!(result?, "DRAIN was not accepted after spawn failure");
        assert_eq!(attempts, 2);
        assert_eq!(rejected.read(&mut [0])?, 0);
        assert_eq!(helper::read(&mut accepted)?, b"served");
        Ok(())
    }

    #[test]
    fn broker_admission_failure_rejects_the_session_and_still_drains() -> Result {
        use std::io::Read;
        let (client, socket) = helper::seqpacket_pair()?;
        let mut workers = helper::drain::Workers::new();
        let mut gates = Vec::new();
        for _ in 0..64 {
            let (release, gate) = std::sync::mpsc::channel::<()>();
            gates.push(release);
            workers
                .active
                .push(std::thread::Builder::new().spawn(move || {
                    let _ = gate.recv();
                    Ok(())
                })?);
        }
        let (mut rejected, peer) = UnixStream::pair()?;
        send_fd(&client, CONFIGURE, peer.as_fd())?;
        send_fd(&client, DRAIN, peer.as_fd())?;
        drop(peer);
        let mut admitted = false;
        let result = broker(&socket, &mut workers, |_, _| {
            admitted = true;
            Err(io::Error::other("session admitted past the limit"))
        });
        drop(gates);
        workers.reap(true);
        assert!(result?, "DRAIN was not accepted after admission failure");
        assert!(!admitted);
        assert_eq!(rejected.read(&mut [0])?, 0);
        Ok(())
    }

    #[test]
    fn terminal_broker_failure_notifies_before_parent_death() -> Result {
        use ermine_core::poll::{PollFd, PollFlags, Timespec, poll};
        let (client, socket) = helper::seqpacket_pair()?;
        rustix::io::write(&client, &[CONFIGURE])?;
        let mut workers = helper::drain::Workers::new();
        let result = broker(&socket, &mut workers, spawn_session);
        assert_eq!(
            result.map_err(|error| error.kind()),
            Err(io::ErrorKind::InvalidData)
        );
        let mut fds = [PollFd::new(&client, PollFlags::IN)];
        poll(&mut fds, Some(&Timespec::default()))?;
        assert!(
            fds[0].revents().contains(PollFlags::IN),
            "broker did not wake the supervisor"
        );
        Ok(())
    }

    #[test]
    fn cancelled_replies_do_not_fail_cleanup_but_worker_errors_do() {
        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert!(session_result(helper::TOPOLOGY, Err(kind.into())).is_ok());
        }
        assert_eq!(
            session_result(helper::TOPOLOGY, Err(io::ErrorKind::InvalidData.into()))
                .map_err(|error| error.kind()),
            Err(io::ErrorKind::InvalidData)
        );
    }

    #[test]
    fn cleanup_wait_is_bounded_and_leaves_the_helper_alive() -> Result {
        let child = Mutex::new(Command::new("sleep").arg("30").spawn()?);
        let result = wait_child(
            &child,
            std::time::Instant::now() + Duration::from_millis(20),
        );
        let alive = lock(&child).try_wait()?.is_none();
        lock(&child).kill()?;
        lock(&child).wait()?;
        assert_eq!(
            result.map_err(|error| error.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        assert!(alive, "a cleanup timeout killed the recovery owner");
        Ok(())
    }

    #[test]
    fn failed_helper_cleanup_is_reported() -> Result {
        let child = Mutex::new(Command::new("sh").args(["-c", "exit 1"]).spawn()?);
        let result = wait_child(&child, std::time::Instant::now() + Duration::from_secs(1));
        lock(&child).wait()?;
        assert_eq!(
            result.map_err(|error| error.kind()),
            Err(io::ErrorKind::Other)
        );
        Ok(())
    }

    #[test]
    fn retention_receipts_bind_the_exact_batch_and_descriptor_roles() -> Result {
        let request = keep_message(
            &[
                helper::RetentionKind::Tun,
                helper::RetentionKind::Escrow,
                helper::RetentionKind::Claim,
            ],
            Some(b"config"),
            &[b"plan".to_vec()],
            &[None, None, None],
            &[],
        )?;
        let id = request.id;
        assert!(
            request
                .acknowledge(&wire::encode(&(id, vec![1_u8, 2, 3])))
                .is_ok()
        );
        let request = keep_message(&[helper::RetentionKind::Claim], None, &[], &[None], &[])?;
        assert!(
            request
                .acknowledge(&wire::encode(&(id, vec![3_u8])))
                .is_err()
        );
        let request = keep_message(&[helper::RetentionKind::Claim], None, &[], &[None], &[])?;
        let id = request.id;
        assert!(
            request
                .acknowledge(&wire::encode(&(id, vec![1_u8])))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn the_helper_of_a_killed_daemon_restores_resolv_conf() {
        const CHILD: &str = "ERMINE_RESOLV_RECOVER_TEST";
        const TEST: &str =
            "network_helper::tests::the_helper_of_a_killed_daemon_restores_resolv_conf";
        const LEFT: &str = "# Generated by ermine --accept-dns\nnameserver 100.100.100.100\n#orig nameserver 192.0.2.1\n";
        if let Some(dir) = std::env::var_os(CHILD) {
            let mount = Command::new("mount")
                .args(["--bind".as_ref(), dir.as_os_str(), "/etc".as_ref()])
                .status();
            assert!(mount.expect("mount").success());
            let read = || std::fs::read_to_string("/etc/resolv.conf").expect("read");
            std::fs::write("/etc/resolv.conf", LEFT).expect("write");
            recover_resolv();
            assert_eq!(read(), LEFT, "no slot yet: the file may be another's");
            LOADED.store(true, Ordering::Release);
            ermine_core::instance::set(1);
            recover_resolv();
            assert_eq!(read(), LEFT, "slot 0 holds the file");
            ermine_core::instance::set(0);
            recover_resolv();
            assert_eq!(read(), "nameserver 192.0.2.1\n");
            return;
        }
        let dir = ermine_core::testing::TempDir::new("resolv-recover").expect("dir");
        let status = Command::new("unshare")
            .arg("-rm")
            .arg(std::env::current_exe().expect("exe"))
            .args(["--exact", TEST])
            .env(CHILD, dir.join(""))
            .status();
        // libtest exits 101 on failure; unshare itself fails with 1.
        assert_ne!(status.ok().and_then(|s| s.code()), Some(101));
    }

    #[test]
    fn a_stopped_lifecycle_completes_neither_a_start_nor_a_recovery() {
        for (from, to) in [
            (Phase::Starting, Phase::Running),
            (Phase::Recovering, Phase::Kept),
        ] {
            let mut life = COLD;
            life.phase = from;
            assert!(life.complete(from, to));
            life.phase = Phase::Stopped;
            assert!(!life.complete(from, to));
            assert_eq!(life.phase, Phase::Stopped);
        }
    }

    #[test]
    fn a_reaped_or_zombie_group_counts_as_gone() -> Result {
        let mut child = Command::new("sleep").arg("30").spawn()?;
        let pid = rustix::process::Pid::from_raw(child.id().cast_signed()).ok_or("pid")?;
        let parent = Parent {
            pid,
            identity: procstat::start_time(pid.as_raw_nonzero()).ok_or("pid")?,
        };
        assert!(!parent.gone());
        let reused = Parent {
            pid,
            identity: parent.identity + 1,
        };
        assert!(reused.gone(), "a reused PID is another process");
        child.kill()?;
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !parent.gone() {
            assert!(
                std::time::Instant::now() < until,
                "zombie counted as running"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        child.wait()?;
        assert!(parent.gone());
        Ok(())
    }
}
