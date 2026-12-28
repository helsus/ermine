//! The sockets of the underlay: dual-stack UDP and TCP, `SO_MARK`, packet info and rebinding.
#![allow(unsafe_code)]
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::small::invalid;
use rustix::net::{self, AddressFamily, SocketFlags, SocketType, sockopt};

// Set when policy routing exists: control and DERP connections carry `instance::mark`.
static MARK_CONNECTIONS: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Dual,
    V4,
}

pub fn open(listen: u16) -> io::Result<(UdpSocket, Family)> {
    let (socket, family) = match open_dual(listen) {
        Ok(socket) => (socket, Family::Dual),
        Err(error) => {
            tracing::warn!("IPv6 underlay unavailable ({error}); using IPv4 only");
            (
                UdpSocket::bind((Ipv4Addr::UNSPECIFIED, listen))?,
                Family::V4,
            )
        }
    };
    // Needs CAP_NET_ADMIN; only exit-node routing depends on it.
    let _ = set_mark(socket.as_fd());
    bind_selected(socket.as_fd())?;
    Ok((socket, family))
}

fn open_dual(listen: u16) -> io::Result<UdpSocket> {
    let socket = net::socket_with(
        AddressFamily::INET6,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    sockopt::set_ipv6_v6only(&socket, false)?;
    net::bind(
        &socket,
        &SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, listen, 0, 0),
    )?;
    Ok(UdpSocket::from(socket))
}

/// Lets `open_connected` sockets join this port. Set after bind: another daemon binding the
/// port without the option still fails, and the kernel limits sharing to our uid.
pub fn share_port(socket: &UdpSocket) -> io::Result<()> {
    sockopt::set_socket_reuseport(socket, true).map_err(Into::into)
}

fn for_family(family: Family, addr: SocketAddr) -> SocketAddr {
    match (family, addr) {
        (Family::Dual, SocketAddr::V4(a)) => {
            SocketAddr::V6(SocketAddrV6::new(a.ip().to_ipv6_mapped(), a.port(), 0, 0))
        }
        _ => addr,
    }
}

fn new_marked_target(family: Family) -> io::Result<(UdpSocket, SocketTarget)> {
    let domain = match family {
        Family::Dual => AddressFamily::INET6,
        Family::V4 => AddressFamily::INET,
    };
    let socket = net::socket_with(domain, SocketType::DGRAM, SocketFlags::CLOEXEC, None)?;
    if family == Family::Dual {
        sockopt::set_ipv6_v6only(&socket, false)?;
    }
    let marked = set_mark(socket.as_fd());
    let target = crate::selection::with_snapshot(|snapshot| {
        SocketTarget::for_socket(snapshot, marked.is_ok())
    });
    if !target.bind.is_empty() {
        bind_device(socket.as_fd(), &target.bind)?;
    }
    Ok((UdpSocket::from(socket), target))
}

pub fn open_connected(
    port: u16,
    family: Family,
    addr: SocketAddr,
) -> io::Result<(UdpSocket, SocketTarget)> {
    let addr = normalize(addr);
    let family = if addr.is_ipv4() { Family::V4 } else { family };
    let (socket, target) = new_marked_target(family)?;
    share_port(&socket)?;
    let any: SocketAddr = match family {
        Family::Dual => SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, port, 0, 0).into(),
        Family::V4 => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into(),
    };
    net::bind(&socket, &any)?;
    socket.connect(for_family(family, addr))?;
    Ok((socket, target))
}

#[inline]
pub fn source_for(family: Family, addr: SocketAddr) -> Option<IpAddr> {
    let socket = new_marked_target(family).ok()?.0;
    socket.connect(for_family(family, addr)).ok()?;
    Some(socket.local_addr().ok()?.ip().to_canonical())
}

/// Whether the kernel has a route to ADDR.
pub fn routable(addr: SocketAddr) -> bool {
    let family = if addr.is_ipv4() {
        Family::V4
    } else {
        Family::Dual
    };
    crate::settings::underlay_allows(addr.is_ipv6()) && source_for(family, addr).is_some()
}

pub fn tcp_connect(addr: SocketAddr) -> io::Result<TcpStream> {
    connecting(addr, false)
}

pub fn tcp_connect_marked(addr: SocketAddr) -> io::Result<TcpStream> {
    match connecting(addr, true) {
        Err(e) if unmarked_fallback(&e) => connecting(addr, false),
        other => other,
    }
}

pub fn tcp_connect_policy(addr: SocketAddr) -> io::Result<TcpStream> {
    if dial_order(&[addr]).is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no address of an allowed family",
        ));
    }
    connecting(addr, MARK_CONNECTIONS.load(Ordering::Relaxed) || binds())
}

// Marking needs CAP_NET_ADMIN; without it the plain route serves, unless the underlay
// is restricted or an exit node would capture the connection.
fn unmarked_fallback(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EPERM)
        && !crate::settings::underlay_restricted()
        && !crate::settings::exit_node()
}

fn connecting(addr: SocketAddr, marked: bool) -> io::Result<TcpStream> {
    let family = if addr.is_ipv4() {
        AddressFamily::INET
    } else {
        AddressFamily::INET6
    };
    let socket = net::socket_with(
        family,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    if marked {
        if crate::settings::underlay_blocked() {
            return Err(blocked());
        }
        mark(&socket)?;
    }
    match net::connect(&socket, &addr) {
        Ok(()) | Err(rustix::io::Errno::INPROGRESS) => Ok(TcpStream::from(socket)),
        Err(e) => Err(e.into()),
    }
}

fn set_opt(fd: BorrowedFd<'_>, level: i32, name: i32, value: &[u8]) -> io::Result<()> {
    let len = libc::socklen_t::try_from(value.len())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: setsockopt reads `len` live bytes.
    let rc = unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, value.as_ptr().cast(), len) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Policy routing keeps sockets with this mark out of tunnels.
fn set_mark(fd: BorrowedFd<'_>) -> io::Result<()> {
    set_int(
        fd,
        libc::SOL_SOCKET,
        libc::SO_MARK,
        crate::instance::mark().cast_signed(),
    )
}
pub fn set_int(fd: BorrowedFd<'_>, level: i32, name: i32, value: i32) -> io::Result<()> {
    set_opt(fd, level, name, &value.to_ne_bytes())
}

pub fn enable_pktinfo(fd: BorrowedFd<'_>, v6: bool) -> io::Result<()> {
    set_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
    if v6 {
        set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arrival {
    pub ifindex: u32,
    /// Our address that the sender used.
    pub local: IpAddr,
}

/// The link an accepted TCP connection came in on.
pub fn accepted_ingress(fd: BorrowedFd<'_>) -> Option<u32> {
    // The kernel keeps the SYN's link for the pktinfo of these options.
    const IP_PKTOPTIONS: i32 = 9;
    const IPV6_2292PKTOPTIONS: i32 = 6;
    let v6 = get_int(fd, libc::SOL_SOCKET, libc::SO_DOMAIN).ok()? == libc::AF_INET6;
    enable_pktinfo(fd, v6).ok()?;
    let (level, name) = if v6 {
        (libc::IPPROTO_IPV6, IPV6_2292PKTOPTIONS)
    } else {
        (libc::IPPROTO_IP, IP_PKTOPTIONS)
    };
    let mut control = [0; 128];
    let len = get_raw(fd, level, name, &mut control).ok()?;
    arrival_of(control.get(..len)?).map(|a| a.ifindex)
}

#[allow(clippy::useless_conversion)] // msg_controllen is u32 on musl
pub fn recv_with_arrival(
    fd: BorrowedFd<'_>,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<Arrival>)> {
    // Room for one in_pktinfo and one in6_pktinfo, 8-aligned like the name.
    let mut control = [0u64; 16];
    let mut from = [0u64; 16];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: all-zero is a valid msghdr.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = from.as_mut_ptr().cast();
    msg.msg_namelen = 128;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = 128;
    // SAFETY: msg points at live buffers of the sizes it states for the whole call.
    let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let sender = sockaddr(&bytes(from), msg.msg_namelen as usize)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    let filled = usize::try_from(msg.msg_controllen).unwrap_or(0).min(128);
    Ok((
        n.unsigned_abs(),
        sender,
        arrival_of(&bytes(control)[..filled]),
    ))
}

/// Sends from `local`, for a socket bound to the wildcard address.
#[allow(clippy::useless_conversion)] // msg_controllen is u32 on musl
pub fn send_from(
    fd: BorrowedFd<'_>,
    data: &[u8],
    to: SocketAddr,
    local: IpAddr,
) -> io::Result<usize> {
    const WORD: usize = size_of::<usize>();
    const HEADER: usize = WORD + 8;
    let mut control = [0u8; HEADER + 20];
    let (level, kind, len) = match local {
        IpAddr::V4(ip) => {
            control[HEADER + 4..HEADER + 8].copy_from_slice(&ip.octets());
            (libc::IPPROTO_IP, libc::IP_PKTINFO, HEADER + 12)
        }
        IpAddr::V6(ip) => {
            control[HEADER..HEADER + 16].copy_from_slice(&ip.octets());
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, HEADER + 20)
        }
    };
    control[..WORD].copy_from_slice(&len.to_ne_bytes());
    control[WORD..WORD + 4].copy_from_slice(&level.to_ne_bytes());
    control[WORD + 4..HEADER].copy_from_slice(&kind.to_ne_bytes());
    let to = net::SocketAddrAny::from(to);
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: all-zero is a valid msghdr.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = to.as_ptr().cast_mut().cast();
    msg.msg_namelen = to.addr_len();
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = len.try_into().map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: msg points at live buffers of the sizes it states, which sendmsg only reads.
    let n = unsafe { libc::sendmsg(fd.as_raw_fd(), &raw const msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n.unsigned_abs())
}

fn bytes(words: [u64; 16]) -> [u8; 128] {
    let mut out = [0; 128];
    for (to, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *to = word.to_ne_bytes();
    }
    out
}

fn int(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(*data.get(at..)?.first_chunk()?))
}

fn arrival_of(mut control: &[u8]) -> Option<Arrival> {
    const WORD: usize = size_of::<usize>();
    const HEADER: usize = WORD + 8;
    loop {
        let len = usize::from_ne_bytes(*control.first_chunk()?);
        let (level, kind) = (int(control, WORD)?, int(control, WORD + 4)?);
        let data = control.get(HEADER..len)?;
        let found = match (level.cast_signed(), kind.cast_signed()) {
            (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                let local: [u8; 4] = *data.get(4..)?.first_chunk()?;
                Some((int(data, 0)?, IpAddr::from(local)))
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                let local: [u8; 16] = *data.first_chunk()?;
                Some((int(data, 16)?, IpAddr::from(local).to_canonical()))
            }
            _ => None,
        };
        if let Some((ifindex, local)) = found.filter(|(index, _)| *index != 0) {
            return Some(Arrival { ifindex, local });
        }
        control = control.get(len.next_multiple_of(WORD)..)?;
    }
}

fn sockaddr(s: &[u8; 128], len: usize) -> Option<SocketAddr> {
    let port = u16::from_be_bytes([s[2], s[3]]);
    match i32::from(u16::from_ne_bytes([s[0], s[1]])) {
        libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
            let ip: [u8; 4] = *s[4..].first_chunk()?;
            Some(SocketAddrV4::new(ip.into(), port).into())
        }
        libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
            let ip: [u8; 16] = *s[8..].first_chunk()?;
            Some(SocketAddrV6::new(ip.into(), port, int(s, 4)?, int(s, 24)?).into())
        }
        _ => None,
    }
}

fn get_raw(fd: BorrowedFd<'_>, level: i32, name: i32, value: &mut [u8]) -> io::Result<usize> {
    let mut len = libc::socklen_t::try_from(value.len())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: value and len are live, initialized, writable storage of the supplied size.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            name,
            value.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(len).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// `struct ipt_getinfo` or `ip6t_getinfo`; the table name goes in at the front.
pub fn table_info(fd: BorrowedFd<'_>, v6: bool, info: &mut [u8; 84]) -> io::Result<()> {
    const SO_GET_INFO: i32 = 64;
    let level = if v6 {
        libc::IPPROTO_IPV6
    } else {
        libc::IPPROTO_IP
    };
    get_opt(fd, level, SO_GET_INFO, info)
}

// Private: some options (TCP_ZEROCOPY_RECEIVE) take pointers in `value`.
fn get_opt(fd: BorrowedFd<'_>, level: i32, name: i32, value: &mut [u8]) -> io::Result<()> {
    if get_raw(fd, level, name, value)? == value.len() {
        Ok(())
    } else {
        Err(invalid("short socket option"))
    }
}

pub fn get_int(fd: BorrowedFd<'_>, level: i32, name: i32) -> io::Result<i32> {
    let mut bytes = [0; 4];
    get_opt(fd, level, name, &mut bytes)?;
    Ok(i32::from_ne_bytes(bytes))
}

#[inline]
pub fn family_of(socket: &UdpSocket) -> Family {
    if socket.local_addr().is_ok_and(|a| a.is_ipv6()) {
        Family::Dual
    } else {
        Family::V4
    }
}

pub fn normalize(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::V4(SocketAddrV4::new(ip, a.port())),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Marks a socket so its traffic bypasses policy routing. Without that (no `CAP_NET_ADMIN`) the
/// rules miss it, so it binds to the selected underlay interface instead.
pub fn mark(socket: &impl AsFd) -> io::Result<()> {
    mark_fd(socket.as_fd())
}
#[inline(never)]
fn mark_fd(fd: BorrowedFd<'_>) -> io::Result<()> {
    let marked = set_mark(fd);
    let target = crate::selection::with_snapshot(|snapshot| {
        let target = snapshot.binding();
        if target.is_empty() && marked.is_err() {
            snapshot.restricted_target().to_owned()
        } else {
            target.to_owned()
        }
    });
    if target.is_empty() {
        marked
    } else {
        bind_device(fd, &target)
    }
}

pub fn binds() -> bool {
    crate::selection::with_snapshot(|snapshot| !snapshot.binding().is_empty())
}

pub fn blocked() -> io::Error {
    io::Error::new(
        io::ErrorKind::NetworkUnreachable,
        "no permitted underlay interface is usable",
    )
}

fn bind_selected(fd: BorrowedFd<'_>) -> io::Result<()> {
    let device = crate::selection::with_snapshot(|snapshot| snapshot.binding().to_owned());
    if !device.is_empty() {
        bind_device(fd, &device)?;
    }
    Ok(())
}

pub fn bind_device(fd: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    set_opt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, name.as_bytes())
}

// Linux 4.9 requires CAP_NET_RAW even to clear an already empty binding.
fn ensure_device(fd: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    let mut device = [0_u8; libc::IFNAMSIZ];
    let len = match get_raw(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, &mut device) {
        Ok(len) => len,
        // Bound to a link that was removed: only a new binding ends that.
        Err(e) if e.raw_os_error() == Some(libc::ENODEV) => return bind_device(fd, name),
        Err(e) => return Err(e),
    };
    let actual = device.get(..len).ok_or(io::ErrorKind::InvalidData)?;
    if actual.strip_suffix(&[0]).unwrap_or(actual) == name.as_bytes() {
        Ok(())
    } else {
        bind_device(fd, name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocketTarget {
    version: u32,
    bind: String,
}
impl SocketTarget {
    pub fn version(&self) -> u32 {
        self.version
    }
    pub fn is_current(&self) -> bool {
        self.version != u32::MAX && self.version == crate::selection::socket_version()
    }
    // Denied marking keeps the restriction; an exit client falls back to loopback.
    fn for_socket(snapshot: &crate::selection::Snapshot, marked: bool) -> Self {
        let mut bind = snapshot.binding();
        if !marked && bind.is_empty() {
            bind = snapshot.restricted_target();
            if bind.is_empty() && crate::settings::exit_node() {
                bind = "lo";
            }
        }
        Self {
            version: snapshot.socket_version,
            bind: bind.to_owned(),
        }
    }
}

pub struct ManagedSocket {
    socket: UdpSocket,
    marked: bool,
    bound: std::sync::atomic::AtomicU32,
    rebinding: std::sync::Mutex<()>,
}
impl ManagedSocket {
    pub fn new(socket: UdpSocket) -> Self {
        let marked = get_int(socket.as_fd(), libc::SOL_SOCKET, libc::SO_MARK)
            .is_ok_and(|mark| mark.cast_unsigned() == crate::instance::mark());
        Self {
            socket,
            marked,
            bound: std::sync::atomic::AtomicU32::new(0),
            rebinding: std::sync::Mutex::new(()),
        }
    }
    #[inline]
    pub fn current(&self) -> bool {
        let version = crate::selection::socket_version_relaxed();
        version != u32::MAX && self.bound.load(Ordering::Relaxed) == version
    }
    #[inline]
    pub fn follow(&self) -> io::Result<()> {
        if self.current() {
            return Ok(());
        }
        self.rebind()
    }
    #[cold]
    fn rebind(&self) -> io::Result<()> {
        let _guard = crate::small::lock(&self.rebinding);
        if self.current() {
            return Ok(());
        }
        self.bound.store(0, Ordering::Release);
        let target = crate::selection::with_snapshot(|snapshot| {
            snapshot
                .active()
                .then(|| SocketTarget::for_socket(snapshot, self.marked))
        })
        .ok_or(io::ErrorKind::NotConnected)?;
        self.bind_target(&target, || ensure_device(self.socket.as_fd(), &target.bind))
    }
    fn bind_target(
        &self,
        target: &SocketTarget,
        bind: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.bound.store(0, Ordering::Release);
        bind()?;
        if !target.is_current() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.bound.store(target.version, Ordering::Release);
        Ok(())
    }
    #[inline]
    pub fn send<R>(&self, send: impl FnOnce(&UdpSocket) -> R) -> io::Result<R> {
        if !self.current() {
            self.rebind()?;
            if !self.current() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        Ok(send(&self.socket))
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn steering() -> SocketTarget {
    crate::selection::with_snapshot(|snapshot| SocketTarget::for_socket(snapshot, true))
}

pub fn mark_connections() {
    MARK_CONNECTIONS.store(true, Ordering::Relaxed);
}

const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

pub fn dial_stagger(attempt: Duration) -> Duration {
    if crate::settings::underlay_family().preferred_v6().is_some() {
        ATTEMPT_DELAY
    } else {
        attempt
    }
}

pub fn dial_order(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    crate::selection::with_snapshot(|snapshot| {
        order(addrs, snapshot.family, |v6| snapshot.allows(v6))
    })
}

fn order(
    addrs: &[SocketAddr],
    family: crate::settings::UnderlayFamily,
    allows: impl Fn(bool) -> bool,
) -> Vec<SocketAddr> {
    let allowed: Vec<SocketAddr> = addrs
        .iter()
        .copied()
        .filter(|a| allows(normalize(*a).is_ipv6()))
        .collect();
    let Some(v6) = family.preferred_v6() else {
        return allowed;
    };
    let (first, second): (Vec<_>, Vec<_>) = allowed
        .into_iter()
        .partition(|a| normalize(*a).is_ipv6() == v6);
    crate::small::interleave(first, second)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    fn lo_index() -> u32 {
        std::fs::read_to_string("/sys/class/net/lo/ifindex")
            .expect("lo")
            .trim()
            .parse()
            .expect("index")
    }

    #[test]
    fn a_loopback_datagram_reports_the_loopback_link() {
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind");
        server.set_nonblocking(true).expect("nonblocking");
        enable_pktinfo(server.as_fd(), false).expect("pktinfo");
        let to = server.local_addr().expect("addr");
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind");
        client.send_to(b"hi", to).expect("send");
        let mut buf = [0; 16];
        let (n, from, arrival) = loop {
            match recv_with_arrival(server.as_fd(), &mut buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                r => break r.expect("recv"),
            }
        };
        assert_eq!(&buf[..n], b"hi");
        assert_eq!(from, client.local_addr().expect("addr"));
        let local = IpAddr::from([127, 0, 0, 1]);
        let ifindex = lo_index();
        assert_eq!(arrival, Some(Arrival { ifindex, local }));
        assert_eq!(
            recv_with_arrival(server.as_fd(), &mut buf)
                .expect_err("empty")
                .kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn a_dual_stack_socket_reports_the_link_of_ipv4() {
        let Ok((server, Family::Dual)) = open(0) else {
            return;
        };
        server.set_nonblocking(true).expect("nonblocking");
        enable_pktinfo(server.as_fd(), true).expect("pktinfo");
        let port = server.local_addr().expect("addr").port();
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind");
        client.send_to(b"v4", ("127.0.0.1", port)).expect("send");
        let mut buf = [0; 16];
        let (_, from, arrival) = loop {
            match recv_with_arrival(server.as_fd(), &mut buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                r => break r.expect("recv"),
            }
        };
        assert_eq!(normalize(from).ip(), IpAddr::from([127, 0, 0, 1]));
        let local = IpAddr::from([127, 0, 0, 1]);
        let ifindex = lo_index();
        assert_eq!(arrival, Some(Arrival { ifindex, local }));
    }
    use super::*;

    #[test]
    fn failed_or_superseded_socket_binds_never_acknowledge() -> io::Result<()> {
        let _lock = crate::settings::TEST_LOCK.lock();
        let fd = std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null")?);
        let socket = ManagedSocket::new(UdpSocket::from(fd));
        let target = steering();
        assert!(
            socket
                .bind_target(&target, || Err(io::ErrorKind::PermissionDenied.into()))
                .is_err()
        );
        assert!(!socket.current());
        socket.bind_target(&target, || Ok(()))?;
        assert!(socket.current());
        assert_eq!(socket.send(|_| 7)?, 7);
        let stale = SocketTarget {
            version: target.version.saturating_sub(1),
            ..target.clone()
        };
        assert!(socket.bind_target(&stale, || Ok(())).is_err());
        assert!(!socket.current());
        socket.bind_target(&target, || Ok(()))?;
        assert!(socket.current());
        Ok(())
    }

    #[test]
    fn dials_interleave_families_with_the_preferred_first() {
        use crate::settings::UnderlayFamily;
        let a = |s: &str| {
            s.parse::<SocketAddr>()
                .unwrap_or(SocketAddr::from(([0; 4], 0)))
        };
        let given = [
            a("192.0.2.1:443"),
            a("192.0.2.2:443"),
            a("[2001:db8::1]:443"),
            a("[::ffff:192.0.2.3]:443"),
        ];
        let six = UnderlayFamily::PreferIpv6;
        assert_eq!(
            order(&given, six, |v6| six.allows(v6)),
            [given[2], given[0], given[1], given[3]]
        );
        let four = UnderlayFamily::PreferIpv4;
        assert_eq!(
            order(&given, four, |v6| four.allows(v6)),
            [given[0], given[2], given[1], given[3]]
        );
        assert_eq!(order(&given, UnderlayFamily::Any, |_| true), given);
        let only = UnderlayFamily::Ipv6;
        assert_eq!(order(&given, only, |v6| only.allows(v6)), [given[2]]);
    }
    #[test]
    fn fixed_socket_options_validate_the_returned_size() -> io::Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        assert_eq!(
            get_int(socket.as_fd(), libc::SOL_SOCKET, libc::SO_TYPE)?,
            libc::SOCK_DGRAM
        );
        let error =
            get_opt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_TYPE, &mut [0; 8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(get_int(socket.as_fd(), libc::SOL_SOCKET, -1).is_err());
        Ok(())
    }

    #[test]
    fn an_accepted_connection_tells_its_link() -> io::Result<()> {
        let lo = std::fs::read_to_string("/sys/class/net/lo/ifindex")?;
        let lo = lo.trim().parse().ok();
        for (bind, to) in [
            ("127.0.0.1:0", "127.0.0.1"),
            ("[::1]:0", "::1"),
            ("[::]:0", "127.0.0.1"),
        ] {
            let Ok(listener) = std::net::TcpListener::bind(bind) else {
                continue;
            };
            let port = listener.local_addr()?.port();
            let _client = TcpStream::connect((to, port))?;
            let (stream, _) = listener.accept()?;
            let got = accepted_ingress(stream.as_fd());
            // qemu-user does not know the options.
            if got.is_some() || cfg!(target_arch = "x86_64") {
                assert_eq!(got, lo, "{bind}");
            }
        }
        Ok(())
    }

    // None where getsockopt cannot read it (qemu-user).
    fn bound(fd: BorrowedFd<'_>) -> Option<String> {
        let mut name = [0u8; 16];
        let mut len = 16;
        // SAFETY: name and len are live, writable storage of the supplied size.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        if rc != 0 {
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EINVAL)
            );
            return None;
        }
        // The kernel gives length 0 or a NUL-terminated name; qemu answers as for an int.
        let name = name.get(..len as usize)?;
        match name.split_last() {
            None => Some(String::new()),
            Some((0, name)) => String::from_utf8(name.to_vec()).ok(),
            Some(_) => None,
        }
    }

    fn assert_bound(fd: BorrowedFd<'_>, device: &str) {
        if let Some(name) = bound(fd) {
            assert_eq!(name, device);
        }
    }

    #[test]
    fn a_blocked_underlay_keeps_sockets_off_every_link() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{
            selection::{set_bind, set_selection},
            settings::Selection,
        };
        let _lock = crate::settings::TEST_LOCK.lock();
        set_bind(true);
        set_selection(Selection {
            listed: vec!["wan9".to_owned()],
            blocked: true,
            ..Selection::default()
        });
        let (socket, _) = open(0)?;
        let error = connecting("192.0.2.1:443".parse()?, true).map(drop);
        set_selection(Selection::default());
        let unbound = open(0)?.0;
        set_bind(false);
        assert_bound(socket.as_fd(), "lo");
        assert_eq!(
            error.map_err(|e| e.kind()),
            Err(io::ErrorKind::NetworkUnreachable)
        );
        assert_bound(unbound.as_fd(), "");
        Ok(())
    }

    #[test]
    fn dns_tcp_follows_routing_while_underlay_sockets_bind()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::{
            selection::{set_bind, set_selection},
            settings::{Selected, Selection},
        };
        let _lock = crate::settings::TEST_LOCK.lock();
        set_bind(true);
        set_selection(Selection {
            selected: Some(Selected {
                ifindex: 1,
                name: "lo".to_owned(),
                position: 0,
                usable: true,
                v4: true,
                v6: true,
            }),
            ..Selection::default()
        });
        let underlay = open(0)?.0;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let forwarded = tcp_connect(listener.local_addr()?);
        let marked = connecting(listener.local_addr()?, true);
        set_selection(Selection::default());
        set_bind(false);
        assert_bound(underlay.as_fd(), "lo");
        assert_bound(forwarded?.as_fd(), "");
        assert_bound(marked?.as_fd(), "lo");
        Ok(())
    }

    // In a user namespace, to add and remove a link.
    #[test]
    fn a_socket_bound_to_a_removed_link_binds_again() -> io::Result<()> {
        const CHILD: &str = "ERMINE_GONE_LINK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            return crate::testing::in_user_namespace(
                "underlay::tests::a_socket_bound_to_a_removed_link_binds_again",
                CHILD,
                "1",
                "removed link test",
            );
        }
        let ip = |args: &[&str]| {
            let done = std::process::Command::new("ip").args(args).status();
            done.is_ok_and(|s| s.success())
        };
        if !ip(&["link", "add", "ergone0", "type", "dummy"]) || !ip(&["link", "set", "lo", "up"]) {
            eprintln!("skipping removed link test: no dummy links");
            return Ok(());
        }
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        bind_device(socket.as_fd(), "ergone0")?;
        assert!(ip(&["link", "del", "ergone0"]));
        // The kernel keeps the index of the removed link and names no device.
        ensure_device(socket.as_fd(), "lo")?;
        assert_eq!(bound(socket.as_fd()).as_deref(), Some("lo"));
        Ok(())
    }

    #[test]
    fn dual_socket_reaches_both_families() -> Result<(), Box<dyn std::error::Error>> {
        let _lock = crate::settings::TEST_LOCK.lock();
        let (socket, family) = open(0)?;
        let port = socket.local_addr()?.port();
        assert_ne!(port, 0);
        let v4 = UdpSocket::bind("127.0.0.1:0")?;
        v4.send_to(b"four", ("127.0.0.1", port))?;
        let mut buf = [0; 8];
        socket.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
        let (n, from) = socket.recv_from(&mut buf)?;
        assert_eq!(
            (&buf[..n], normalize(from)),
            (&b"four"[..], v4.local_addr()?)
        );
        if family == Family::Dual
            && let Ok(v6) = UdpSocket::bind("[::1]:0")
        {
            v6.send_to(b"six", ("::1", port))?;
            let (n, from) = socket.recv_from(&mut buf)?;
            assert_eq!((&buf[..n], from), (&b"six"[..], v6.local_addr()?));
        }
        Ok(())
    }
    #[test]
    fn normalize_unmaps_only_v4_mapped() -> Result<(), Box<dyn std::error::Error>> {
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:5".parse()?;
        assert_eq!(normalize(mapped), "10.0.0.1:5".parse()?);
        let compat: SocketAddr = "[::10.0.0.1]:5".parse()?;
        assert_eq!(normalize(compat), compat);
        Ok(())
    }
}
