//! Socket helpers the resolver's tests share.

use std::net::SocketAddr;
use std::sync::LazyLock;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use super::net::Net;
use super::{EVENTS, Event};

// A freed port can go to a parallel test at once, so tests ask whether our own
// socket closed, not whether its port binds.

pub(super) fn net(grace: Duration) -> (Net, mpsc::Receiver<Event>) {
    let (tx, rx) = mpsc::channel(EVENTS);
    (Net::new(grace, tx), rx)
}

pub(super) fn udp() -> UdpSocket {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    s.set_nonblocking(true).expect("nonblocking");
    UdpSocket::from_std(s).expect("register")
}

/// Inodes of this process's UDP sockets on `port`. The table can skip or repeat lines, so reread.
pub(super) fn udp_sockets(port: u16) -> Vec<u64> {
    let tables = ["/proc/self/net/udp", "/proc/self/net/udp6"];
    for _ in 0..100 {
        let mut found: Vec<u64> = tables
            .iter()
            .filter_map(|t| std::fs::read_to_string(t).ok())
            .flat_map(|t| t.lines().skip(1).map(str::to_owned).collect::<Vec<_>>())
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let local = fields.get(1)?.rsplit(':').next()?;
                let inode = fields.get(9)?.parse().ok()?;
                (u16::from_str_radix(local, 16).ok()? == port).then_some(inode)
            })
            .filter(|&inode| socket_open(inode))
            .collect();
        found.sort_unstable();
        found.dedup();
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

pub(super) fn socket_inode(socket: &impl std::os::fd::AsRawFd) -> u64 {
    let link =
        std::fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd())).expect("fd link");
    let link = link.to_string_lossy();
    link.strip_prefix("socket:[")
        .and_then(|l| l.strip_suffix(']'))
        .and_then(|n| n.parse().ok())
        .expect("a socket")
}

pub(super) fn socket_open(inode: u64) -> bool {
    let want = format!("socket:[{inode}]");
    std::fs::read_dir("/proc/self/fd")
        .expect("fds")
        .flatten()
        .any(|fd| std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == want.as_str()))
}

pub(super) fn all_closed(inodes: &[u64]) -> bool {
    !inodes.iter().any(|&inode| socket_open(inode))
}

/// A free loopback port below the ephemeral range, different per call and per test process.
pub(super) fn quiet_port() -> SocketAddr {
    static NEXT: LazyLock<std::sync::atomic::AtomicU16> = LazyLock::new(|| {
        let pid = std::process::id().wrapping_mul(2_654_435_761);
        std::sync::atomic::AtomicU16::new(u16::try_from(pid >> 16).unwrap_or(0))
    });
    let range =
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").expect("ephemeral range");
    let low: u16 = range
        .split_whitespace()
        .next()
        .and_then(|p| p.parse().ok())
        .expect("low end");
    assert!(low > 8192, "ephemeral range starts at {low}");
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed) % 4096;
        let addr = SocketAddr::from(([127, 0, 0, 1], low - 1 - n));
        if std::net::UdpSocket::bind(addr).is_ok() && std::net::TcpListener::bind(addr).is_ok() {
            return addr;
        }
    }
}

/// The accepted side first.
pub(super) fn tcp_accepted() -> (TcpStream, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let client =
        std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
    let (peer, _) = listener.accept().expect("accept");
    peer.set_nonblocking(true).expect("nonblocking");
    (TcpStream::from_std(peer).expect("register"), client)
}

pub(super) fn tcp_pair() -> (TcpStream, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let client =
        std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
    let (peer, _) = listener.accept().expect("accept");
    client.set_nonblocking(true).expect("nonblocking");
    peer.set_read_timeout(Some(Duration::from_secs(1)))
        .expect("timeout");
    (TcpStream::from_std(client).expect("register"), peer)
}

#[test]
fn closed_sockets_are_told_apart_from_reused_ports() {
    let first = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let port = first.local_addr().expect("addr").port();
    let held = udp_sockets(port);
    assert_eq!(held, [socket_inode(&first)]);
    assert!(!all_closed(&held));
    drop(first);
    assert!(all_closed(&held));
    let addr = quiet_port();
    let _second = std::net::UdpSocket::bind(addr).expect("quiet port binds");
}
