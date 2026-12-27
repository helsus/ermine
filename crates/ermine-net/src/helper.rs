//! Typed network queries. Kernel operations run only in the helper.
use crate::netlink::{self, IfName, RouteEntry, Rule};
use ermine_core::helper;
use ermine_core::wire;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static COLLECTOR: Mutex<()> = Mutex::new(());

pub const DOMAIN: u8 = 4;
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) enum Request {
    Links,
    Addresses,
    Routes(u8),
    Rules(u8),
    Name(u32),
    Index(String),
    Monitor(bool),
}
pub(crate) fn query<T: DeserializeOwned>(request: &Request) -> io::Result<T> {
    let mut stream = helper::connect(DOMAIN)?;
    stream.set_read_timeout(Some(Duration::from_secs(6)))?;
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    helper::write(&mut stream, &wire::encode(request))?;
    let result: Result<T, String> = wire::decode(&helper::read(&mut stream)?)?;
    result.map_err(io::Error::other)
}
pub(crate) fn monitor(links: bool) -> io::Result<netlink::Monitor> {
    let mut stream = helper::connect(DOMAIN)?;
    stream.set_nonblocking(true)?;
    // SEQPACKET tells the reader when the helper's end is gone. A datagram pair doesn't.
    let (output, input) = helper::seqpacket_pair()?;
    helper::write(&mut stream, &wire::encode(&Request::Monitor(links)))?;
    helper::send_fd(&stream, DOMAIN, output.as_fd())?;
    Ok(netlink::Monitor::proxy(input, stream))
}
pub(crate) const MONITOR_READY: &[u8] = b"ermine-monitor-ready";

// One queued notification to a proxy monitor's reader; false once the reader is gone. A
// repeat of known link flags or addresses stays here: it would only wake the reader.
fn forward(
    socket: &impl AsFd,
    output: &UnixDatagram,
    bytes: &mut [u8],
    seen: &mut netlink::LinkSet,
) -> io::Result<bool> {
    use rustix::io::Errno;
    let datagram = match rustix::net::recv(socket, &mut *bytes, rustix::net::RecvFlags::DONTWAIT) {
        Ok((len, _)) => &bytes[..len],
        Err(Errno::AGAIN | Errno::INTR) => return Ok(true),
        Err(Errno::NOBUFS) => &netlink::OVERRUN[..],
        Err(error) => return Err(error.into()),
    };
    if netlink::repeats_only(datagram, seen) {
        return Ok(true);
    }
    Ok(output.send(datagram).is_ok())
}

fn reply<T: Serialize>(stream: &mut UnixStream, result: io::Result<T>) -> io::Result<()> {
    helper::write(stream, &wire::encode(&result.map_err(|e| e.to_string())))
}
pub fn serve(mut stream: UnixStream) -> io::Result<()> {
    match wire::decode::<Request>(&helper::read(&mut stream)?)? {
        Request::Links => reply(&mut stream, netlink::links()),
        Request::Addresses => reply(&mut stream, netlink::addresses()),
        Request::Routes(family) => reply::<Vec<RouteEntry>>(&mut stream, netlink::routes(family)),
        Request::Rules(family) => reply::<Vec<Rule>>(&mut stream, netlink::rules(family)),
        Request::Index(name) => reply(&mut stream, netlink::ifindex(&name)),
        Request::Name(index) => {
            reply::<Option<IfName>>(&mut stream, netlink::interface_name(index))
        }
        Request::Monitor(links) => {
            let (_, output) = helper::recv_fd(&stream)?
                .ok_or_else(|| io::Error::other("missing monitor receiver"))?;
            let output = UnixDatagram::from(output);
            let result = (|| {
                let socket = if links {
                    netlink::link_monitor()?
                } else {
                    netlink::monitor()?
                };
                let mut seen = netlink::LinkSet::new();
                output.send(MONITOR_READY)?;
                let mut bytes = [0; 8192];
                loop {
                    use ermine_core::poll::{PollFd, PollFlags, poll};
                    let mut fds = [
                        PollFd::new(&socket, PollFlags::IN),
                        PollFd::new(&stream, PollFlags::IN),
                    ];
                    match poll(&mut fds, None) {
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                        Ok(_) => {}
                    }
                    if !fds[1].revents().is_empty() {
                        return Ok(());
                    }
                    if fds[0].revents().is_empty() {
                        continue;
                    }
                    if !forward(&socket, &output, &mut bytes, &mut seen)? {
                        return Ok(());
                    }
                }
            })();
            if result.is_err() {
                let _ = output.send(b"monitor-failed");
            }
            result
        }
    }
}
// Closing the request cancels the collection; the flag stays in the helper.
pub fn topology(mut stream: UnixStream) -> io::Result<()> {
    use std::io::Read as _;
    let Ok(_collector) = COLLECTOR.try_lock() else {
        return reply::<netlink::Topology>(&mut stream, Err(io::ErrorKind::WouldBlock.into()));
    };
    let (oif, candidates): (u32, Vec<std::net::IpAddr>) =
        match helper::read(&mut stream).and_then(|bytes| wire::decode(&bytes)) {
            Ok(request) => request,
            Err(e) => return reply::<netlink::Topology>(&mut stream, Err(e)),
        };
    let cancel = AtomicBool::new(false);
    let mut input = stream.try_clone()?;
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let _ = input.read(&mut [0]);
            cancel.store(true, Ordering::Relaxed);
        });
        let result = reply(
            &mut stream,
            netlink::topology_via(&cancel, &candidates, oif),
        );
        let _ = stream.shutdown(std::net::Shutdown::Both);
        let _ = watcher.join();
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A notification overflow (ENOBUFS) on the helper's monitor socket reaches the reader as a
    // change; the proxy keeps forwarding.
    #[test]
    fn monitor_proxy_survives_a_notification_overflow() -> Result<(), Box<dyn std::error::Error>> {
        let socket = netlink::socket(libc::NETLINK_ROUTE)?;
        rustix::net::sockopt::set_socket_recv_buffer_size(&socket, 1)?;
        let mut request = [0_u8; 32];
        request[..4].copy_from_slice(&32_u32.to_ne_bytes());
        request[4..6].copy_from_slice(&18_u16.to_ne_bytes());
        request[6..8].copy_from_slice(&1_u16.to_ne_bytes());
        request[20..24].copy_from_slice(&1_u32.to_ne_bytes());
        for _ in 0..64 {
            rustix::io::write(&socket, &request)?;
        }
        let (output, input) = UnixDatagram::pair()?;
        input.set_nonblocking(true)?;
        let mut bytes = [0; 8192];
        let mut links = netlink::LinkSet::default();
        assert!(
            forward(&socket, &output, &mut bytes, &mut links)?,
            "ENOBUFS ended the proxy"
        );
        let mut seen = [0; 64];
        let n = input.recv(&mut seen)?;
        assert_eq!(&seen[..n], netlink::OVERRUN);
        assert!(forward(&socket, &output, &mut bytes, &mut links)?);
        assert!(input.recv(&mut bytes)? > netlink::NLMSG_HDRLEN);
        for _ in 0..64 {
            assert!(forward(&socket, &output, &mut bytes, &mut links)?);
            let _ = input.recv(&mut bytes);
        }
        rustix::io::write(&socket, &request)?;
        let mut held = [0; 8192];
        assert!(forward(&socket, &output, &mut held, &mut links)?);
        assert!(input.recv(&mut bytes).is_err());
        output.send(&netlink::OVERRUN)?;
        assert!(netlink::drain_news(&input, |_| false, &mut bytes, &mut netlink::LinkSet::new()).0);
        output.send(&netlink::OVERRUN)?;
        assert!(netlink::link_changed(&input, 1, &mut bytes));
        output.send(&netlink::OVERRUN)?;
        assert!(netlink::topology_changed(&input, &mut bytes)?);
        output.send(b"monitor-failed")?;
        assert!(netlink::drain_news(&input, |_| false, &mut bytes, &mut netlink::LinkSet::new()).0);
        let socket = netlink::socket(libc::NETLINK_ROUTE)?;
        // Shut down, not only dropped: a test forking meanwhile holds a copy of the fd.
        input.shutdown(std::net::Shutdown::Read)?;
        drop(input);
        rustix::io::write(&socket, &request)?;
        let mut fresh = netlink::LinkSet::default();
        assert!(!forward(&socket, &output, &mut bytes, &mut fresh)?);
        Ok(())
    }
}
