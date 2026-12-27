//! Private process IPC. Packet threads never wait for a helper request.
use crate::small::invalid;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::OnceLock;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

pub fn seqpacket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )?)
}

pub const ENGINE: u8 = 1;
pub const TUN: u8 = 2;
pub const TOPOLOGY: u8 = 3;
pub const TUN_PROBE: u8 = 11;
// Children die with the thread that started them; one forked after this process died exits before
// exec.
#[allow(unsafe_code)]
pub fn die_with_parent(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    let parent = rustix::process::getpid();
    // SAFETY: the hook makes only async-signal-safe syscalls and takes no locks.
    unsafe {
        command.pre_exec(move || {
            rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
            if rustix::process::getppid() != Some(parent) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        })
    };
}
// A full Unix listen backlog must not block a CLI or the stale-socket probe.
pub fn connect_unix(path: &std::path::Path) -> io::Result<UnixStream> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, socket_with};
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    rustix::net::connect(&socket, &SocketAddrUnix::new(path)?)?;
    let stream = UnixStream::from(socket);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

pub const TUN_RELEASE: u8 = 12;
pub const EXIT_TUN: u8 = 14;
static FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static ON_FAILURE: OnceLock<fn()> = OnceLock::new();
pub fn failure_handler(handler: fn()) {
    let _ = ON_FAILURE.set(handler);
}
static FAILURE_WAKE: OnceLock<OwnedFd> = OnceLock::new();
pub fn failure_wake(fd: OwnedFd) {
    let _ = FAILURE_WAKE.set(fd);
    // Failure is a level: a late subscriber must also receive the wake.
    if failed() {
        wake_failure();
    }
}
fn wake_failure() {
    if let Some(wake) = FAILURE_WAKE.get() {
        let _ = rustix::io::write(wake, &[1]);
    }
}
static ON_LOST: OnceLock<fn()> = OnceLock::new();
pub fn loss_handler(handler: fn()) {
    let _ = ON_LOST.set(handler);
}
pub fn lost() {
    if let Some(handler) = ON_LOST.get() {
        handler();
    }
}
/// Publish only after replacement retention has settled.
pub fn fail() {
    stop_tun();
    if let Some(cancel) = ON_FAILURE.get() {
        cancel();
    }
    FAILED.store(true, std::sync::atomic::Ordering::Release);
    wake_failure();
}
pub fn failed() -> bool {
    FAILED.load(std::sync::atomic::Ordering::Acquire)
}
mod tun;
pub use tun::{
    ExitAttachmentId, ExitDelivery, ExitLeaseId, ExitSessionId, IncomingBatch, ReleasedExit,
    RetentionKind, RetentionSnapshot, TunRequest, acquire_exit_tun, exit_tun_request,
    forget_tun_channel, receive_tun, release_exit_tun, release_retention, retain_claims,
    retain_created, retain_tun, retention_snapshot, stop_tun, tun_channel,
};

static STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn set_stopping() {
    STOPPING.store(true, std::sync::atomic::Ordering::Release);
}
pub fn stopping() -> bool {
    STOPPING.load(std::sync::atomic::Ordering::Acquire)
}
#[cfg(test)]
pub(crate) fn clear_stopping() {
    STOPPING.store(false, std::sync::atomic::Ordering::Release);
}
static HOLD_SESSIONS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static QUIESCED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn hold_sessions() {
    HOLD_SESSIONS.store(true, std::sync::atomic::Ordering::Release);
}
pub fn quiesce() {
    QUIESCED.store(true, std::sync::atomic::Ordering::Release);
}
pub fn wait_quiesced() {
    while HOLD_SESSIONS.load(std::sync::atomic::Ordering::Acquire)
        && !QUIESCED.load(std::sync::atomic::Ordering::Acquire)
    {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
pub struct SessionCleanup;
impl Drop for SessionCleanup {
    fn drop(&mut self) {
        wait_quiesced();
    }
}
pub fn tun_accepting() -> bool {
    tun::accepting()
}
pub fn read_tun(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    read_polled(stream, &mut || {
        if tun::accepting() {
            Ok(std::time::Duration::from_millis(20))
        } else {
            Err(io::ErrorKind::Interrupted.into())
        }
    })
}

fn wait_fd(
    stream: &UnixStream,
    flags: crate::poll::PollFlags,
    wait: std::time::Duration,
) -> io::Result<()> {
    use crate::poll::{PollFd, poll, timespec};
    match poll(&mut [PollFd::new(stream, flags)], Some(&timespec(wait))) {
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(error) => Err(error.into()),
    }
}
fn tun_readable(stream: &UnixStream) -> io::Result<()> {
    wait_fd(
        stream,
        crate::poll::PollFlags::IN,
        std::time::Duration::from_millis(20),
    )
}
struct Polled<'a> {
    stream: &'a UnixStream,
    budget: &'a mut dyn FnMut() -> io::Result<std::time::Duration>,
}
impl Polled<'_> {
    fn run(
        &mut self,
        flags: crate::poll::PollFlags,
        mut call: impl FnMut(&UnixStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            let wait = (self.budget)()?.min(std::time::Duration::from_millis(20));
            match call(self.stream) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    wait_fd(self.stream, flags, wait)?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                result => return result,
            }
        }
    }
}
impl Read for Polled<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.run(crate::poll::PollFlags::IN, |mut stream| stream.read(bytes))
    }
    // The default would retry an `Interrupted` from the budget, which means cancelled.
    fn read_exact(&mut self, mut bytes: &mut [u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let n = self.read(bytes)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            bytes = &mut bytes[n..];
        }
        Ok(())
    }
}
impl Write for Polled<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.run(crate::poll::PollFlags::OUT, |mut stream| {
            stream.write(bytes)
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn read_polled(
    stream: &UnixStream,
    budget: &mut dyn FnMut() -> io::Result<std::time::Duration>,
) -> io::Result<Vec<u8>> {
    stream.set_nonblocking(true)?;
    read_frame(&mut Polled { stream, budget }, "oversized helper reply")
}
pub fn remaining(deadline: std::time::Instant) -> io::Result<std::time::Duration> {
    deadline
        .checked_duration_since(std::time::Instant::now())
        .filter(|wait| !wait.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}
pub fn read_until(stream: &mut UnixStream, deadline: std::time::Instant) -> io::Result<Vec<u8>> {
    read_polled(stream, &mut || remaining(deadline))
}
pub fn write_until(
    stream: &UnixStream,
    bytes: &[u8],
    deadline: std::time::Instant,
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    write(
        &mut Polled {
            stream,
            budget: &mut || remaining(deadline),
        },
        bytes,
    )
}
pub const MAX_FRAME: usize = 1024 * 1024;
pub mod drain;
pub static RECOVERY: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());
static CONNECT: OnceLock<fn(u8) -> io::Result<UnixStream>> = OnceLock::new();

pub fn install(connect: fn(u8) -> io::Result<UnixStream>) -> io::Result<()> {
    CONNECT
        .set(connect)
        .map_err(|_| io::Error::other("helper already installed"))
}
pub fn remote() -> bool {
    CONNECT.get().is_some()
}
pub fn connect(domain: u8) -> io::Result<UnixStream> {
    CONNECT
        .get()
        .ok_or_else(|| io::Error::other("network helper unavailable"))?(domain)
}

pub fn write(stream: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_FRAME {
        return Err(invalid("oversized helper frame"));
    }
    let len = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(bytes)
}
pub fn read(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    read_frame(stream, "oversized helper frame")
}
fn read_frame(stream: &mut impl Read, oversized: &str) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(invalid(oversized));
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}
#[inline(never)]
pub fn send_fd(socket: &impl AsFd, domain: u8, fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let files = [fd];
    if !control.push(SendAncillaryMessage::ScmRights(&files)) {
        return Err(invalid("missing ancillary space"));
    }
    if sendmsg(
        socket,
        &[IoSlice::new(&[domain])],
        &mut control,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )? != 1
    {
        return Err(invalid("incomplete descriptor handover"));
    }
    Ok(())
}
#[inline(never)]
pub fn recv_fd(socket: &impl AsFd) -> io::Result<Option<(u8, OwnedFd)>> {
    recv_fd_retained(socket, &mut drop)
}

pub fn recv_fd_retained(
    socket: &impl AsFd,
    retain: &mut dyn FnMut(OwnedFd),
) -> io::Result<Option<(u8, OwnedFd)>> {
    // Linux accepts at most 253 descriptors in one SCM_RIGHTS message.
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(253))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let message = recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut received = None;
    let mut extra = false;
    for item in control.drain() {
        if let RecvAncillaryMessage::ScmRights(files) = item {
            for file in files {
                if extra {
                    retain(file);
                } else if let Some(first) = received.replace(file) {
                    retain(first);
                    extra = true;
                }
            }
        }
    }
    let truncated = message
        .flags
        .intersects(rustix::net::ReturnFlags::CTRUNC | rustix::net::ReturnFlags::TRUNC);
    if message.bytes == 0 && received.is_none() && !truncated {
        return Ok(None);
    }
    if extra || message.bytes != 1 || truncated {
        if let Some(file) = received {
            retain(file);
        }
        return Err(invalid("invalid descriptor handover"));
    }
    received
        .map(|fd| Some((byte[0], fd)))
        .ok_or_else(|| invalid("missing helper descriptor"))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn children_die_with_their_parent() -> io::Result<()> {
        use std::os::unix::process::ExitStatusExt;
        let mut child = std::thread::spawn(|| {
            let mut command = std::process::Command::new("sleep");
            command.arg("10");
            die_with_parent(&mut command);
            command.spawn()
        })
        .join()
        .map_err(|_| io::Error::other("spawner panicked"))??;
        let started = Instant::now();
        let status = child.wait()?;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert!(started.elapsed() < Duration::from_secs(5));
        Ok(())
    }

    #[test]
    fn failed_session_reply_keeps_resources_until_parent_quiesces() -> io::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Resource(std::sync::Arc<AtomicBool>);
        impl Drop for Resource {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        if crate::testing::rerun_in_child(
            "helper::tests::failed_session_reply_keeps_resources_until_parent_quiesces",
            "ERMINE_SESSION_CLEANUP_CHILD",
        )? {
            return Ok(());
        }
        hold_sessions();
        let dropped = std::sync::Arc::new(AtomicBool::new(false));
        let seen = std::sync::Arc::clone(&dropped);
        let (started, ready) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || -> io::Result<()> {
            let _resource = Resource(seen);
            let _cleanup = SessionCleanup;
            started.send(()).map_err(io::Error::other)?;
            Err(io::ErrorKind::BrokenPipe.into())
        });
        ready
            .recv_timeout(Duration::from_secs(10))
            .map_err(io::Error::other)?;
        assert!(!dropped.load(Ordering::Acquire));
        quiesce();
        assert_eq!(
            worker.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(dropped.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn malformed_handover_retains_every_received_right() -> io::Result<()> {
        for (data, count) in [(vec![TUN], 3), (vec![TUN, TUN], 1)] {
            let (sender, receiver) = seqpacket_pair()?;
            let file = std::fs::File::open("/dev/null")?;
            let files = vec![file.as_fd(); count];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            assert!(control.push(SendAncillaryMessage::ScmRights(&files)));
            sendmsg(
                &sender,
                &[IoSlice::new(&data)],
                &mut control,
                SendFlags::NOSIGNAL,
            )?;
            let mut kept = Vec::new();
            let result = recv_fd_retained(&receiver, &mut |fd| kept.push(fd));
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(kept.len(), count);
            for fd in kept {
                assert!(rustix::io::fcntl_getfd(fd)?.contains(rustix::io::FdFlags::CLOEXEC));
            }
        }
        Ok(())
    }

    #[test]
    fn polled_frames_preserve_partial_progress_and_empty_frames() -> io::Result<()> {
        for size in [0, MAX_FRAME] {
            let (writer, mut reader) = UnixStream::pair()?;
            let deadline = Instant::now() + Duration::from_secs(10);
            let worker = std::thread::spawn(move || write_until(&writer, &vec![7; size], deadline));
            let result = read_until(&mut reader, deadline);
            worker
                .join()
                .map_err(|_| io::Error::other("writer panicked"))??;
            assert_eq!(result?, vec![7; size]);
        }
        Ok(())
    }

    #[test]
    fn polled_reads_propagate_cancellation_instead_of_retrying_it() -> io::Result<()> {
        let (reader, mut writer) = UnixStream::pair()?;
        writer.write_all(&4_u32.to_le_bytes())?;
        let mut calls = 0;
        let result = read_polled(&reader, &mut || {
            calls += 1;
            if calls == 1 {
                Ok(Duration::from_millis(20))
            } else {
                Err(io::ErrorKind::Interrupted.into())
            }
        });
        assert_eq!(
            result.map_err(|error| error.kind()),
            Err(io::ErrorKind::Interrupted)
        );
        assert_eq!(calls, 2);
        Ok(())
    }

    #[test]
    fn polled_framing_keeps_deadlines_size_limits_and_eof_errors() -> io::Result<()> {
        let (mut reader, mut writer) = UnixStream::pair()?;
        writer.write_all(&[1, 0])?;
        assert_eq!(
            read_until(&mut reader, Instant::now() + Duration::from_millis(30))
                .map_err(|e| e.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        let (mut reader, mut writer) = UnixStream::pair()?;
        writer
            .write_all(&(u32::try_from(MAX_FRAME).map_err(io::Error::other)? + 1).to_le_bytes())?;
        assert_eq!(
            read_until(&mut reader, Instant::now() + Duration::from_secs(1))
                .unwrap_err()
                .to_string(),
            "oversized helper reply"
        );
        assert_eq!(
            write_until(&writer, &vec![0; MAX_FRAME + 1], Instant::now())
                .unwrap_err()
                .to_string(),
            "oversized helper frame"
        );
        let (mut reader, mut writer) = UnixStream::pair()?;
        writer.write_all(&[2, 0, 0, 0, 1])?;
        drop(writer);
        assert_eq!(
            read_until(&mut reader, Instant::now() + Duration::from_secs(1)).map_err(|e| e.kind()),
            Err(io::ErrorKind::UnexpectedEof)
        );
        Ok(())
    }
}
