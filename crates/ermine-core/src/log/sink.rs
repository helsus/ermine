//! Where lines go: RFC 3164 datagrams (with local time) to `/dev/log`, never blocking, or
//! stderr with a level prefix except at info.
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;

use super::Level;
use super::limit::{BUDGET, Budget};
use crate::date::local_stamp;
use crate::small::printable;

pub(super) const SOCKET: &str = "/dev/log";
const TAG: &str = "ermine";
// daemon (3) << 3.
const FACILITY: u8 = 24;
// Stays well under the 1024 bytes classic syslogd reads.
const MAX_MESSAGE: usize = 900;
const MAX_BACKOFF: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Stderr,
    Syslog,
}

impl Target {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "stderr" => Some(Self::Stderr),
            "syslog" => Some(Self::Syslog),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Stderr => "stderr",
            Self::Syslog => "syslog",
        }
    }
}

/// One RFC 3164 datagram: `<PRI>Mmm dd hh:mm:ss ermine[PID]: msg`.
pub fn syslog_line(level: Level, stamp: &str, pid: u32, msg: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(stamp.len() + 32 + msg.len().min(MAX_MESSAGE));
    let _ = write!(out, "<{}>{stamp} {TAG}[{pid}]: ", FACILITY + level as u8);
    let mut used = 0;
    for c in msg.chars() {
        used += c.len_utf8();
        if used > MAX_MESSAGE {
            break;
        }
        let c = if c.is_control() { ' ' } else { c };
        let mut buf = [0; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
    out
}

pub(super) fn is_journal(stream: &str, fd: impl AsFd) -> bool {
    let Some((dev, ino)) = stream.split_once(':') else {
        return false;
    };
    rustix::fs::fstat(fd)
        .is_ok_and(|stat| dev.parse() == Ok(stat.st_dev) && ino.parse() == Ok(stat.st_ino))
}

#[derive(Debug)]
pub(super) struct Sink {
    pub(super) target: Target,
    pub(super) journal: bool,
    path: PathBuf,
    socket: Option<UnixDatagram>,
    budget: Budget,
    retry_at: u64,
    backoff: u64,
    #[cfg(test)]
    attempts: u32,
}

enum Sent {
    Ok,
    Dropped,
    Failed(std::io::Error),
}

impl Sink {
    pub(super) const fn new() -> Self {
        Self {
            target: Target::Stderr,
            journal: false,
            path: PathBuf::new(),
            socket: None,
            budget: Budget::new(),
            retry_at: 0,
            backoff: 1,
            #[cfg(test)]
            attempts: 0,
        }
    }

    fn connect(&self) -> std::io::Result<UnixDatagram> {
        let socket = UnixDatagram::unbound()?;
        socket.set_nonblocking(true)?;
        socket.connect(&self.path)?;
        Ok(socket)
    }

    pub(super) fn open(&mut self, target: Target, path: PathBuf, err: &mut dyn Write) {
        self.target = target;
        self.path = path;
        self.socket = None;
        self.retry_at = 0;
        self.backoff = 1;
        if target == Target::Syslog {
            match self.connect() {
                Ok(socket) => self.socket = Some(socket),
                Err(e) => {
                    let path = self.path.display();
                    let text = format!("cannot open {path}: {e}; logging to stderr");
                    self.stderr(Level::Warn, &text, err);
                }
            }
        }
    }

    fn back_off(&mut self, now: u64) {
        self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
        self.retry_at = now + self.backoff;
    }

    fn reconnect(&mut self, now: u64) {
        if self.target != Target::Syslog || self.socket.is_some() || now < self.retry_at {
            return;
        }
        #[cfg(test)]
        {
            self.attempts += 1;
        }
        if let Ok(socket) = self.connect() {
            self.socket = Some(socket);
        } else {
            self.back_off(now);
        }
    }

    fn send(&self, level: Level, line: &str) -> Sent {
        let Some(socket) = &self.socket else {
            return Sent::Failed(std::io::ErrorKind::NotConnected.into());
        };
        match socket.send(&syslog_line(
            level,
            &local_stamp(),
            std::process::id(),
            line,
        )) {
            Ok(_) => Sent::Ok,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.raw_os_error() == Some(libc::ENOBUFS) =>
            {
                Sent::Dropped
            }
            Err(e) => Sent::Failed(e),
        }
    }

    fn syslog(&mut self, now: u64, level: Level, line: &str, err: &mut dyn Write) -> bool {
        if self.socket.is_none() {
            return false;
        }
        let mut sent = self.send(level, line);
        if matches!(sent, Sent::Failed(_)) {
            self.socket = self.connect().ok();
            sent = self.send(level, line);
        }
        match sent {
            Sent::Ok => {
                self.backoff = 1;
                self.retry_at = 0;
                true
            }
            Sent::Dropped => true,
            Sent::Failed(e) => {
                self.socket = None;
                self.back_off(now);
                let text = format!("syslog send failed: {e}; logging to stderr");
                self.stderr(Level::Warn, &text, err);
                false
            }
        }
    }

    fn stderr(&self, level: Level, line: &str, err: &mut dyn Write) {
        let mut text = printable(line);
        text.insert_str(0, level.prefix(self.journal));
        text.push('\n');
        let _ = err.write_all(text.as_bytes());
    }

    pub(super) fn write(&mut self, now: u64, level: Level, text: &str, err: &mut dyn Write) {
        for line in text.lines().filter(|l| !l.is_empty()) {
            self.reconnect(now);
            if self.socket.is_some() {
                let (send, dropped) = self.budget.take(now, BUDGET);
                if let Some(n) = dropped {
                    let note = format!("syslog budget: suppressed {n} lines");
                    self.syslog(now, Level::Warn, &note, err);
                }
                if !send || self.syslog(now, level, line, err) {
                    continue;
                }
            }
            self.stderr(level, line, err);
        }
    }

    #[cfg(test)]
    pub(super) fn connected(&self) -> bool {
        self.socket.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syslog_datagram_format() {
        let ts = "Nov  4 09:05:07";
        let line = |l, m: &str| syslog_line(l, ts, 42, m);
        assert_eq!(
            line(Level::Info, "up"),
            b"<30>Nov  4 09:05:07 ermine[42]: up"
        );
        assert_eq!(
            line(Level::Error, "x"),
            b"<27>Nov  4 09:05:07 ermine[42]: x"
        );
        assert_eq!(
            line(Level::Warn, "a\tb\x1b"),
            b"<28>Nov  4 09:05:07 ermine[42]: a b "
        );
        assert_eq!(
            line(Level::Debug, "d"),
            b"<31>Nov  4 09:05:07 ermine[42]: d"
        );
        let long = line(Level::Info, &"\u{e9}".repeat(2000));
        assert!(long.len() <= MAX_MESSAGE + 40);
        assert!(std::str::from_utf8(&long).is_ok());
    }

    pub(crate) fn receiver(dir: &std::path::Path) -> (UnixDatagram, PathBuf) {
        let path = dir.join("log");
        (UnixDatagram::bind(&path).unwrap(), path)
    }

    fn opened(dir: &std::path::Path) -> (UnixDatagram, Sink, Vec<u8>) {
        let (rx, path) = receiver(dir);
        let (mut sink, mut err) = (Sink::new(), Vec::new());
        sink.open(Target::Syslog, path, &mut err);
        (rx, sink, err)
    }

    #[test]
    fn stderr_gets_no_control_characters() {
        let mut err = Vec::new();
        Sink::new().write(0, Level::Info, "a\x1b[2J\u{9b}b\nc", &mut err);
        assert_eq!(err, b"a [2J b\nc\n");
    }

    #[test]
    fn syslog_sink_sends_and_splits_lines() {
        let dir = crate::testing::TempDir::new("log-sink").unwrap();
        let (rx, mut sink, mut err) = opened(&dir);
        sink.write(0, Level::Warn, "one\ntwo", &mut err);
        let mut buf = [0; 256];
        let n = rx.recv(&mut buf).unwrap();
        assert!(buf[..n].starts_with(b"<28>"));
        assert!(buf[..n].ends_with(b"]: one"));
        let n = rx.recv(&mut buf).unwrap();
        assert!(buf[..n].ends_with(b"]: two"));
        assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
    }

    #[test]
    fn syslog_budget_holds_a_minute_back() {
        let dir = crate::testing::TempDir::new("log-budget").unwrap();
        let (rx, path) = receiver(&dir);
        rx.set_nonblocking(true).unwrap();
        let mut sink = Sink::new();
        let mut err = Vec::new();
        sink.open(Target::Syslog, path.clone(), &mut err);
        let mut buf = [0; 256];
        let mut received = 0;
        for n in 0..BUDGET + 50 {
            sink.write(0, Level::Info, &format!("line {n}"), &mut err);
            while rx.recv(&mut buf).is_ok() {
                received += 1;
            }
        }
        assert_eq!(received, BUDGET);
        sink.write(60, Level::Info, "next minute", &mut err);
        let n = rx.recv(&mut buf).unwrap();
        assert!(
            buf[..n].ends_with(b"]: syslog budget: suppressed 50 lines"),
            "{}",
            String::from_utf8_lossy(&buf[..n])
        );
        let n = rx.recv(&mut buf).unwrap();
        assert!(buf[..n].ends_with(b"]: next minute"));
        assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
    }

    #[test]
    fn full_socket_drops_without_falling_back() {
        let dir = crate::testing::TempDir::new("log-full").unwrap();
        let (rx, mut sink, mut err) = opened(&dir);
        for n in 0..1000 {
            sink.write(n * 60, Level::Info, &format!("line {n}"), &mut err);
        }
        assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
        assert!(sink.connected());
        drop(rx);
    }

    #[test]
    fn missing_socket_falls_back_to_stderr_once() {
        let mut sink = Sink::new();
        let mut err = Vec::new();
        sink.open(Target::Syslog, "/nonexistent/dev/log".into(), &mut err);
        sink.write(0, Level::Error, "boom", &mut err);
        sink.write(0, Level::Info, "fine", &mut err);
        let text = String::from_utf8(err).unwrap();
        assert_eq!(text.matches("logging to stderr").count(), 1, "{text}");
        assert!(text.ends_with("error: boom\nfine\n"), "{text}");
    }

    #[test]
    fn dead_socket_falls_back_after_one_retry() {
        let dir = crate::testing::TempDir::new("log-dead").unwrap();
        let (rx, mut sink, mut err) = opened(&dir);
        drop(rx);
        std::fs::remove_file(dir.join("log")).unwrap();
        sink.write(0, Level::Warn, "lost", &mut err);
        sink.write(0, Level::Warn, "again", &mut err);
        let text = String::from_utf8(err).unwrap();
        assert_eq!(text.matches("syslog send failed").count(), 1, "{text}");
        assert!(text.contains("warning: lost\n"), "{text}");
        assert!(text.contains("warning: again\n"), "{text}");
    }

    #[test]
    fn syslog_reconnects_after_backoff() {
        let dir = crate::testing::TempDir::new("log-again").unwrap();
        let (rx, mut sink, mut err) = opened(&dir);
        drop(rx);
        std::fs::remove_file(dir.join("log")).unwrap();
        sink.write(10, Level::Warn, "lost", &mut err);
        assert!(!sink.connected());
        let (rx, _) = receiver(&dir);
        rx.set_nonblocking(true).unwrap();
        sink.write(10, Level::Warn, "early", &mut err);
        assert!(!sink.connected());
        sink.write(12, Level::Warn, "back", &mut err);
        assert!(sink.connected());
        let mut buf = [0; 256];
        let n = rx.recv(&mut buf).unwrap();
        assert!(buf[..n].ends_with(b"]: back"));
        let text = String::from_utf8(err).unwrap();
        assert_eq!(text.matches("syslog send failed").count(), 1, "{text}");
    }

    #[test]
    fn backoff_resets_on_a_delivered_line_not_on_connect() {
        let dir = crate::testing::TempDir::new("log-reset").unwrap();
        let (rx, mut sink, mut err) = opened(&dir);
        drop(rx);
        std::fs::remove_file(dir.join("log")).unwrap();
        sink.write(10, Level::Warn, "lost", &mut err);
        assert_eq!((sink.backoff, sink.retry_at), (2, 12));
        sink.write(10, Level::Warn, "a\nb", &mut err);
        assert_eq!((sink.backoff, sink.retry_at), (2, 12));
        let (rx, _) = receiver(&dir);
        rx.set_nonblocking(true).unwrap();
        sink.reconnect(12);
        assert!(sink.connected());
        assert_eq!(sink.backoff, 2);
        sink.write(12, Level::Warn, "back", &mut err);
        assert_eq!((sink.backoff, sink.retry_at), (1, 0));
    }

    #[test]
    fn reconnect_attempts_back_off() {
        let mut sink = Sink::new();
        let mut err = Vec::new();
        sink.open(Target::Syslog, "/nonexistent/dev/log".into(), &mut err);
        for now in 1..=4 {
            let before = sink.attempts;
            sink.write(now, Level::Info, "x", &mut err);
            assert_eq!(sink.attempts - before, u32::from(now == 1 || now == 3));
        }
    }

    #[test]
    fn journal_lines_carry_a_priority() {
        let mut sink = Sink::new();
        sink.journal = true;
        let mut err = Vec::new();
        sink.write(0, Level::Error, "e", &mut err);
        sink.write(0, Level::Warn, "a\nb", &mut err);
        sink.write(0, Level::Info, "<0>i", &mut err);
        sink.write(0, Level::Debug, "d", &mut err);
        sink.open(Target::Syslog, "/nonexistent/dev/log".into(), &mut err);
        let text = String::from_utf8(err).unwrap();
        assert!(
            text.starts_with(
                "<3>error: e\n<4>warning: a\n<4>warning: b\n<6><0>i\n<7>debug: d\n<4>warning: cannot open "
            ),
            "{text}"
        );
    }

    #[test]
    fn only_the_named_stream_is_the_journal() {
        let (ours, other) = UnixDatagram::pair().unwrap();
        let stat = rustix::fs::fstat(&ours).unwrap();
        let stream = format!("{}:{}", stat.st_dev, stat.st_ino);
        assert!(is_journal(&stream, &ours));
        assert!(!is_journal(&stream, &other));
        assert!(!is_journal("", &ours));
    }

    #[test]
    fn stderr_mode_prefixes_by_level() {
        let mut sink = Sink::new();
        let mut err = Vec::new();
        sink.write(0, Level::Info, "plain", &mut err);
        sink.write(0, Level::Warn, "w", &mut err);
        sink.write(0, Level::Debug, "d", &mut err);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "plain\nwarning: w\ndebug: d\n"
        );
    }
}
