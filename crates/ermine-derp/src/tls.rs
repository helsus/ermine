//! rustls unbuffered client over a `TcpStream`: handshake, then records.
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ermine_core::small::invalid;
use rustls::ClientConfig;
use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::ServerName;
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError};

const MAX_PLAIN: usize = 16 * 1024;
// One whole TLS record (16 KiB plus expansion) must fit.
const INBUF: usize = 16 * 1024 + 1024;
const RECORD_MAX: usize = MAX_PLAIN + 512;

pub(super) enum Run {
    Progress,
    Wrote(usize),
    Closed,
    NeedInput,
}

pub(super) struct Session {
    conn: UnbufferedClientConnection,
    inb: Box<[u8]>,
    in_off: usize,
    used: usize,
    // Longer than what it holds: zeroing it for every record is slow on a router.
    outb: Vec<u8>,
    out_off: usize,
    out_len: usize,
    plain: Vec<u8>,
    plain_off: usize,
    closed: bool,
    deadline: Option<std::time::Instant>,
    // Ciphertext was written since the last `take_sent`.
    sent: bool,
}

fn rustls_error(e: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

pub(super) fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(left)
    }
}

fn reserve(buffer: &mut Vec<u8>, len: usize) {
    if buffer.len() < len {
        buffer.resize(len, 0);
    }
}

impl Session {
    pub(super) fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    fn limit_io(&self, tcp: &TcpStream, read: bool) -> io::Result<()> {
        if let Some(deadline) = self.deadline {
            let timeout = Some(remaining(deadline)?.min(Duration::from_secs(10)));
            if read {
                tcp.set_read_timeout(timeout)?;
            } else {
                tcp.set_write_timeout(timeout)?;
            }
        }
        Ok(())
    }
    fn io_error(&self, error: io::Error) -> io::Error {
        if matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ) && self.deadline.is_some_and(|d| Instant::now() >= d)
        {
            io::ErrorKind::TimedOut.into()
        } else {
            error
        }
    }

    pub(super) fn new(config: Arc<ClientConfig>, name: ServerName<'static>) -> io::Result<Self> {
        Ok(Self {
            conn: UnbufferedClientConnection::new(config, name).map_err(rustls_error)?,
            inb: vec![0; INBUF].into_boxed_slice(),
            in_off: 0,
            used: 0,
            outb: vec![0; RECORD_MAX],
            out_off: 0,
            out_len: 0,
            plain: Vec::new(),
            plain_off: 0,
            closed: false,
            deadline: None,
            sent: false,
        })
    }

    /// Whether bytes were written since the last call, also by a read.
    pub(super) fn take_sent(&mut self) -> bool {
        std::mem::take(&mut self.sent)
    }

    pub(super) fn out_pending(&self) -> bool {
        self.out_off < self.out_len
    }

    pub(super) fn plain_pending(&self) -> bool {
        self.plain_off < self.plain.len()
    }

    pub(super) fn take_plain(&mut self, sink: &mut Vec<u8>) {
        sink.extend_from_slice(&self.plain[self.plain_off..]);
        self.plain.clear();
        self.plain_off = 0;
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed && !self.plain_pending()
    }

    pub(super) fn send_out(&mut self, tcp: &mut TcpStream) -> io::Result<()> {
        while self.out_off < self.out_len {
            self.limit_io(tcp, false)?;
            match tcp.write(&self.outb[self.out_off..self.out_len]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.out_off += n;
                    self.sent = true;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) => return Err(self.io_error(e)),
            }
        }
        (self.out_off, self.out_len) = (0, 0);
        Ok(())
    }

    /// `tx`: data to encrypt once allowed.
    pub(super) fn run(&mut self, tcp: &mut TcpStream, tx: &[u8]) -> io::Result<Run> {
        self.run_into(tcp, tx, None)
    }

    /// As `run`, with received data appended to `sink`: call `take_plain` on it first.
    pub(super) fn run_into(
        &mut self,
        tcp: &mut TcpStream,
        tx: &[u8],
        sink: Option<&mut Vec<u8>>,
    ) -> io::Result<Run> {
        match self.send_out(tcp) {
            // A full send buffer does not stop the reader, or its poll would spin.
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && tx.is_empty()
                    && self.deadline.is_none() =>
            {
                if self.out_len > 4 * RECORD_MAX {
                    return Err(invalid("the server asks for replies it does not read"));
                }
            }
            sent => sent?,
        }
        let status = self
            .conn
            .process_tls_records(&mut self.inb[self.in_off..self.used]);
        let discard = status.discard;
        let mut result = Run::Progress;
        match status.state.map_err(rustls_error)? {
            ConnectionState::EncodeTlsData(mut enc) => {
                let start = self.out_len;
                reserve(&mut self.outb, start + RECORD_MAX);
                let mut written = enc.encode(&mut self.outb[start..]);
                if let Err(EncodeError::InsufficientSize(i)) = &written {
                    reserve(&mut self.outb, start + i.required_size);
                    written = enc.encode(&mut self.outb[start..]);
                }
                match written {
                    Ok(n) => self.out_len += n,
                    Err(EncodeError::AlreadyEncoded) => (),
                    Err(e) => return Err(io::Error::other(e)),
                }
            }
            ConnectionState::TransmitTlsData(t) => t.done(),
            ConnectionState::BlockedHandshake => result = Run::NeedInput,
            ConnectionState::ReadTraffic(mut rt) => {
                let plain = sink.unwrap_or_else(|| {
                    if self.plain_off == self.plain.len() {
                        self.plain.clear();
                        self.plain_off = 0;
                    }
                    &mut self.plain
                });
                while let Some(record) = rt.next_record() {
                    plain.extend_from_slice(record.map_err(rustls_error)?.payload);
                }
            }
            ConnectionState::WriteTraffic(mut w) => {
                if tx.is_empty() {
                    result = Run::NeedInput;
                } else {
                    let n = tx.len().min(MAX_PLAIN);
                    let start = self.out_len;
                    reserve(&mut self.outb, start + RECORD_MAX);
                    let mut written = w.encrypt(&tx[..n], &mut self.outb[start..]);
                    if let Err(EncryptError::InsufficientSize(i)) = &written {
                        reserve(&mut self.outb, start + i.required_size);
                        written = w.encrypt(&tx[..n], &mut self.outb[start..]);
                    }
                    self.out_len += written.map_err(io::Error::other)?;
                    result = Run::Wrote(n);
                }
            }
            ConnectionState::PeerClosed | ConnectionState::Closed => {
                self.closed = true;
                result = Run::Closed;
            }
            _ => return Err(io::Error::other("unexpected TLS connection state")),
        }
        self.in_off += discard;
        Ok(result)
    }

    pub(super) fn read_input(&mut self, tcp: &mut TcpStream) -> io::Result<()> {
        if self.in_off > 0 {
            self.inb.copy_within(self.in_off..self.used, 0);
            self.used -= self.in_off;
            self.in_off = 0;
        }
        if self.used == self.inb.len() {
            return Err(invalid("TLS record exceeds the input buffer"));
        }
        loop {
            self.limit_io(tcp, true)?;
            match tcp.read(&mut self.inb[self.used..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    self.used += n;
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) => return Err(self.io_error(e)),
            }
        }
    }

    #[cfg(test)]
    pub(super) fn complete(&mut self, tcp: &mut TcpStream) -> io::Result<()> {
        while self.conn.is_handshaking() {
            if let Run::NeedInput = self.run(tcp, &[])?
                && self.conn.is_handshaking()
            {
                self.read_input(tcp)?;
            }
        }
        self.send_out(tcp)
    }

    /// Plaintext into `out`; 0 after `close_notify`; EOF without it is truncation, an error.
    pub(super) fn read(&mut self, tcp: &mut TcpStream, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.plain_pending() {
                let n = out.len().min(self.plain.len() - self.plain_off);
                out[..n].copy_from_slice(&self.plain[self.plain_off..self.plain_off + n]);
                self.plain_off += n;
                return Ok(n);
            }
            if self.closed {
                return Ok(0);
            }
            if let Run::NeedInput = self.run(tcp, &[])? {
                self.read_input(tcp)?;
            }
        }
    }

    pub(super) fn write(&mut self, tcp: &mut TcpStream, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        loop {
            match self.run(tcp, data)? {
                Run::Wrote(n) => return Ok(n),
                Run::NeedInput => self.read_input(tcp)?,
                // A closed session can never take the data; never loop on it.
                Run::Closed => return Err(io::ErrorKind::BrokenPipe.into()),
                Run::Progress => (),
            }
        }
    }
}

pub(super) struct Blocking<'a> {
    pub session: &'a mut Session,
    pub tcp: &'a mut TcpStream,
}

impl Read for Blocking<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.session.read(self.tcp, out)
    }
}

impl Write for Blocking<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.session.write(self.tcp, data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.session.send_out(self.tcp)
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn slow_tls_progress_cannot_extend_deadline() -> io::Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let mut tcp = TcpStream::connect(listener.local_addr()?)?;
        let (mut server, _) = listener.accept()?;
        tcp.set_read_timeout(Some(Duration::from_secs(1)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(1)))?;
        let worker = std::thread::spawn(move || {
            if server.write_all(&[22, 3, 3, 4, 0]).is_err() {
                return;
            }
            for _ in 0..100 {
                if server.write_all(&[0]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let provider = Arc::new(ermine_crypto::tls::provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut session = Session::new(
            Arc::new(config),
            ServerName::try_from("localhost").map_err(io::Error::other)?,
        )?;
        session.deadline = Some(Instant::now() + Duration::from_millis(40));
        let error = session.read(&mut tcp, &mut [0; 1]).unwrap_err();
        drop(tcp);
        worker
            .join()
            .map_err(|_| io::Error::other("server panic"))?;
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        Ok(())
    }
}
