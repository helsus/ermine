//! Cancellation of blocking connection setup.
use ermine_core::helper::remaining;
use ermine_core::selection::{UnderlayId, underlay_id};
use ermine_core::small::lock;
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
enum GateState {
    #[default]
    Open,
    Watching(TcpStream),
    Cancelled,
}

#[derive(Debug, Default)]
pub struct Gate(Mutex<GateState>, tokio::sync::Notify);

pub struct SocketWatch<'a>(&'a Gate);

impl Drop for SocketWatch<'_> {
    fn drop(&mut self) {
        let mut state = lock(&self.0.0);
        if let GateState::Watching(_) = *state {
            *state = GateState::Open;
        }
    }
}

impl Gate {
    pub fn cancel(&self) {
        let mut state = lock(&self.0);
        if let GateState::Watching(socket) = std::mem::replace(&mut *state, GateState::Cancelled) {
            let _ = socket.shutdown(Shutdown::Both);
        }
        drop(state);
        self.1.notify_waiters();
    }
    pub async fn cancelled(&self) {
        let mut notified = std::pin::pin!(self.1.notified());
        notified.as_mut().enable();
        if self.is_open() {
            notified.await;
        }
    }
    pub fn watch(&self, socket: &TcpStream) -> io::Result<SocketWatch<'_>> {
        let mut state = lock(&self.0);
        match &*state {
            GateState::Open => {
                *state = GateState::Watching(socket.try_clone()?);
                Ok(SocketWatch(self))
            }
            GateState::Watching(_) => Err(io::ErrorKind::AlreadyExists.into()),
            GateState::Cancelled => Err(cancelled()),
        }
    }
    pub fn is_open(&self) -> bool {
        !matches!(*lock(&self.0), GateState::Cancelled)
    }
}

fn cancelled() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "connection attempt cancelled",
    )
}

static LOOKUPS: Mutex<Vec<(String, usize)>> = Mutex::new(Vec::new());
static NEXT: AtomicUsize = AtomicUsize::new(0);

pub struct Resolved {
    host: String,
    addresses: Vec<SocketAddr>,
    token: usize,
    underlay: UnderlayId,
}
pub struct Proof {
    host: String,
    ip: IpAddr,
    token: usize,
    underlay: UnderlayId,
}
impl Resolved {
    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.addresses.iter().copied()
    }
    pub fn take_attempt(&mut self, address: SocketAddr) -> Option<Proof> {
        let at = self.addresses.iter().position(|a| *a == address)?;
        self.addresses.swap_remove(at);
        Some(Proof {
            host: self.host.clone(),
            ip: address.ip(),
            token: self.token,
            underlay: self.underlay.clone(),
        })
    }
}
impl Proof {
    fn current(&self, lookups: &[(String, usize)], underlay_current: bool) -> bool {
        underlay_current
            && lookups
                .iter()
                .any(|(host, token)| host == &self.host && *token == self.token)
    }
    pub fn accept(self) {
        let lookups = lock(&LOOKUPS);
        if self.current(&lookups, self.underlay.is_current()) {
            ermine_core::lookups::working(&self.host, self.ip);
        }
    }
}

pub fn resolve_gated(
    host: &str,
    port: u16,
    deadline: Instant,
    gate: &Gate,
) -> io::Result<Resolved> {
    ermine_core::rt::block_on(async {
        tokio::select! {
            biased;
            () = gate.cancelled() => Err(cancelled()),
            found = resolve(host, port, deadline) => found,
        }
    })?
}

/// Ends early when the gate is cancelled or the underlay moves.
pub fn connect_gated(
    addrs: &[SocketAddr],
    attempt: Duration,
    deadline: Instant,
    gate: &Gate,
) -> io::Result<(TcpStream, SocketAddr)> {
    let path = underlay_id();
    let left = remaining(deadline)?;
    ermine_core::rt::block_on(async {
        let (stream, addr) = tokio::select! {
            biased;
            () = gate.cancelled() => return Err(cancelled()),
            () = path.retired() => return Err(io::ErrorKind::Interrupted.into()),
            dialed = ermine_core::http2::within(left, "connection", ermine_core::rt::connect_any(addrs, attempt)) => dialed?,
        };
        let stream = stream.into_std()?;
        stream.set_nonblocking(false)?;
        Ok((stream, addr))
    })?
}

pub async fn resolve(host: &str, port: u16, deadline: Instant) -> io::Result<Resolved> {
    remaining(deadline)?;
    if host.is_empty() || host.len() > 253 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid control or DERP hostname",
        ));
    }
    let underlay = underlay_id();
    let token = NEXT.fetch_add(1, Ordering::Relaxed);
    {
        let mut lookups = lock(&LOOKUPS);
        lookups.retain(|(name, _)| !name.eq_ignore_ascii_case(host));
        if lookups.len() == 16 {
            lookups.remove(0);
        }
        lookups.push((host.into(), token));
    }
    let mut addresses = ermine_core::resolve::lookup(host, port, deadline).await?;
    addresses.truncate(16);
    remaining(deadline)?;
    if !underlay.is_current() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "the underlay moved",
        ));
    }
    Ok(Resolved {
        host: host.into(),
        addresses,
        token,
        underlay,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn kind(found: io::Result<io::Result<Resolved>>) -> Option<io::ErrorKind> {
        found.and_then(|found| found).err().map(|e| e.kind())
    }

    #[test]
    fn a_cancelled_gate_and_the_deadline_precede_literal_resolution() {
        let later = Instant::now() + Duration::from_secs(1);
        let gate = Gate::default();
        gate.cancel();
        assert_eq!(
            resolve_gated("127.0.0.1", 443, later, &gate)
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::ConnectionAborted)
        );
        let open = Gate::default();
        assert!(resolve_gated("127.0.0.1", 443, later, &open).is_ok());
        assert_eq!(
            kind(ermine_core::rt::block_on(resolve(
                "127.0.0.1",
                443,
                Instant::now()
            ))),
            Some(io::ErrorKind::TimedOut)
        );
    }

    #[test]
    fn a_cancelled_or_late_dial_connects_to_nothing() -> io::Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addrs = [listener.local_addr()?];
        let (wait, later) = (Duration::from_secs(5), Duration::from_secs(10));
        let dial = |gate: &Gate, deadline| {
            connect_gated(&addrs, wait, deadline, gate)
                .err()
                .map(|e| e.kind())
        };
        let (open, closed) = (Gate::default(), Gate::default());
        closed.cancel();
        assert_eq!(
            dial(&closed, Instant::now() + later),
            Some(io::ErrorKind::ConnectionAborted)
        );
        assert_eq!(dial(&open, Instant::now()), Some(io::ErrorKind::TimedOut));
        assert!(listener.accept().is_err());
        assert_eq!(dial(&open, Instant::now() + later), None);
        Ok(())
    }

    #[test]
    fn invalid_hostnames_never_enter_the_resolver() {
        let deadline = Instant::now() + Duration::from_secs(1);
        for name in [String::new(), "a".repeat(254)] {
            assert_eq!(
                kind(ermine_core::rt::block_on(resolve(&name, 443, deadline))),
                Some(io::ErrorKind::InvalidInput)
            );
        }
    }

    #[test]
    fn a_proof_is_issued_once_and_only_matches_its_lookup_and_underlay() {
        let addr = SocketAddr::from(([192, 0, 2, 1], 443));
        let token = 0;
        let id = underlay_id();
        let mut resolved = Resolved {
            host: "control.test".into(),
            addresses: vec![addr],
            token,
            underlay: id,
        };
        let proof = resolved.take_attempt(addr).unwrap();
        assert!(resolved.take_attempt(addr).is_none());
        let mut lookups = vec![("control.test".into(), token)];
        assert!(proof.current(&lookups, true));
        assert!(!proof.current(&lookups, false));
        lookups[0].1 += 1;
        assert!(!proof.current(&lookups, true));
    }
}
