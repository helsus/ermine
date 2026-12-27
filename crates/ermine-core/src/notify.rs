//! systemd readiness (`Type=notify`): datagrams to `$NOTIFY_SOCKET`, a no-op without it.
use std::io;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::atomic::{AtomicBool, Ordering};

static READY: AtomicBool = AtomicBool::new(false);

fn address(socket: &std::ffi::OsStr) -> io::Result<SocketAddr> {
    use std::os::unix::ffi::OsStrExt;
    match socket.as_bytes().strip_prefix(b"@") {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some(name) => <SocketAddr as std::os::linux::net::SocketAddrExt>::from_abstract_name(name),
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        Some(_) => Err(io::ErrorKind::Unsupported.into()),
        None => SocketAddr::from_pathname(socket),
    }
}

pub fn send(state: &str) {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let sent = address(&socket)
        .and_then(|to| UnixDatagram::unbound()?.send_to_addr(state.as_bytes(), &to));
    if let Err(error) = sent {
        tracing::debug!("sd_notify: {error}");
    }
}

pub fn ready(status: &str) {
    if !READY.swap(true, Ordering::Relaxed) {
        send(&format!("READY=1\nSTATUS={status}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_abstract_names_parse() -> io::Result<()> {
        let path = address(std::ffi::OsStr::new("/run/systemd/notify"))?;
        assert_eq!(
            path.as_pathname(),
            Some(std::path::Path::new("/run/systemd/notify"))
        );
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            let abs = address(std::ffi::OsStr::new("@/org/x"))?;
            assert_eq!(abs.as_abstract_name(), Some(&b"/org/x"[..]));
        }
        Ok(())
    }

    #[test]
    fn a_datagram_reaches_the_socket() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("notify")?;
        let path = dir.join("notify");
        let _ = std::fs::remove_file(&path);
        let listener = UnixDatagram::bind(&path)?;
        let to = address(path.as_os_str())?;
        UnixDatagram::unbound()?.send_to_addr(b"READY=1", &to)?;
        let mut buf = [0; 16];
        let n = listener.recv(&mut buf)?;
        assert_eq!(&buf[..n], b"READY=1");
        Ok(())
    }
}
