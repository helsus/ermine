//! Linux TUN setup with virtio checksum and segmentation offloads.
pub mod alias;
pub mod exit_nat;
pub mod offload;
pub mod refuse;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;

/// Packets the kernel dropped at the device's full queue, from `/proc/net/dev`. Drops of a qdisc
/// are not in it.
pub fn parse_tx_dropped(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (dev, counters) = line.split_once(':')?;
        (dev.trim() == name)
            .then(|| counters.split_ascii_whitespace().nth(11)?.parse().ok())
            .flatten()
    })
}
fn ifreq(name: &str) -> io::Result<libc::ifreq> {
    if name.len() >= libc::IFNAMSIZ || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN interface name",
        ));
    }
    // SAFETY: zero is valid for the Linux plain-data ifreq.
    #[allow(unsafe_code)]
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = libc::c_char::from_ne_bytes([src]);
    }
    Ok(request)
}
pub fn name(tun: &impl AsFd) -> io::Result<String> {
    let mut request = ifreq("")?;
    ioctl(tun, Request::Name(&mut request))?;
    let bytes: Vec<u8> = request
        .ifr_name
        .iter()
        .map(|c| c.to_ne_bytes()[0])
        .take_while(|&b| b != 0)
        .collect();
    String::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn control_socket() -> io::Result<OwnedFd> {
    Ok(rustix::net::socket_with(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::DGRAM,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )?)
}

/// The device's `tx_queue_len` in this network namespace (a sysfs mount can belong to another).
#[allow(unsafe_code)]
pub fn tx_queue_len(name: &str) -> Option<u32> {
    let mut request = ifreq(name).ok()?;
    let control = control_socket().ok()?;
    ioctl(&control, Request::QueueLen(&mut request)).ok()?;
    // SAFETY: SIOCGIFTXQLEN stores the length in the union's int member.
    let len = unsafe { request.ifr_ifru.ifru_ifindex };
    u32::try_from(len).ok()
}

#[repr(C)]
struct SsetInfo {
    cmd: u32,
    reserved: u32,
    mask: u64,
    count: u32,
}

/// Active state of each named ethtool feature; `None` where the device lacks it.
pub fn features(name: &str, wanted: &[&str]) -> io::Result<Vec<Option<bool>>> {
    const ETHTOOL_GSTRINGS: u32 = 0x1b;
    const ETHTOOL_GSSET_INFO: u32 = 0x37;
    const ETHTOOL_GFEATURES: u32 = 0x3a;
    const ETH_SS_FEATURES: u32 = 4;
    const ETH_GSTRING_LEN: usize = 32;
    let control = control_socket()?;
    let call = |data: *mut libc::c_char| {
        let mut request = ifreq(name)?;
        request.ifr_ifru.ifru_data = data;
        ioctl(&control, Request::Ethtool(&mut request))
    };
    let mut info = SsetInfo {
        cmd: ETHTOOL_GSSET_INFO,
        reserved: 0,
        mask: 1 << ETH_SS_FEATURES,
        count: 0,
    };
    call(std::ptr::from_mut(&mut info).cast())?;
    if info.mask == 0 {
        return Ok(vec![None; wanted.len()]);
    }
    let count = info.count as usize;
    // A kernel constant, a few hundred; a bound keeps the sizes below in range.
    if count > 4096 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let mut strings = vec![0u32; 3 + count * ETH_GSTRING_LEN / 4];
    strings[..3].copy_from_slice(&[ETHTOOL_GSTRINGS, ETH_SS_FEATURES, info.count]);
    call(strings.as_mut_ptr().cast())?;
    let names: Vec<u8> = strings[3..].iter().flat_map(|w| w.to_ne_bytes()).collect();
    let blocks = count.div_ceil(32);
    let mut state = vec![0u32; 2 + 4 * blocks];
    state[..2].copy_from_slice(&[ETHTOOL_GFEATURES, u32::try_from(blocks).unwrap_or(0)]);
    call(state.as_mut_ptr().cast())?;
    Ok(wanted
        .iter()
        .map(|want| {
            let index = names
                .as_chunks::<ETH_GSTRING_LEN>()
                .0
                .iter()
                .position(|n| n.split(|b| *b == 0).next() == Some(want.as_bytes()))?;
            Some(state[2 + 4 * (index / 32) + 2] & (1 << (index % 32)) != 0)
        })
        .collect())
}

const _: () = assert!(size_of::<libc::c_ulong>() == size_of::<usize>());

enum Request<'a> {
    Attach(&'a mut libc::ifreq),
    Name(&'a mut libc::ifreq),
    HeaderSize(&'a libc::c_int),
    Offload(libc::c_ulong),
    Mtu(&'a libc::ifreq),
    QueueLen(&'a mut libc::ifreq),
    Ethtool(&'a mut libc::ifreq),
}

#[allow(unsafe_code, clippy::unnecessary_cast, clippy::cast_possible_wrap)]
fn ioctl(fd: &impl AsFd, request: Request<'_>) -> io::Result<()> {
    // Linux ioctl's third argument is one machine word, a pointer or scalar.
    let (command, arg) = match request {
        Request::Attach(value) => (libc::TUNSETIFF, std::ptr::from_mut(value) as libc::c_ulong),
        Request::Name(value) => (libc::TUNGETIFF, std::ptr::from_mut(value) as libc::c_ulong),
        Request::HeaderSize(value) => (
            libc::TUNSETVNETHDRSZ,
            std::ptr::from_ref(value) as libc::c_ulong,
        ),
        Request::Offload(value) => (libc::TUNSETOFFLOAD, value),
        Request::Mtu(value) => (
            libc::SIOCSIFMTU as libc::Ioctl,
            std::ptr::from_ref(value) as libc::c_ulong,
        ),
        Request::QueueLen(value) => (
            libc::SIOCGIFTXQLEN as libc::Ioctl,
            std::ptr::from_mut(value) as libc::c_ulong,
        ),
        Request::Ethtool(value) => (
            libc::SIOCETHTOOL as libc::Ioctl,
            std::ptr::from_mut(value) as libc::c_ulong,
        ),
    };
    // SAFETY: each request pairs its opcode with a live argument of the required type.
    let rc = unsafe { libc::ioctl(fd.as_fd().as_raw_fd(), command, arg) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn create(name: &str, mtu: u16, offload: bool) -> io::Result<File> {
    create_with(name, mtu, offload, false)
}
// Each loop's clone holds the lease; the last one to close releases it.
pub struct ExitQueue {
    file: File,
    lease: Option<std::sync::Arc<ExitLease>>,
}
struct ExitLease {
    id: ermine_core::helper::ExitLeaseId,
    #[cfg(test)]
    on_release: Option<Box<dyn FnOnce() + Send + Sync>>,
}
impl ExitLease {
    fn receive(self, receive: impl FnOnce() -> io::Result<File>) -> io::Result<ExitQueue> {
        Ok(ExitQueue {
            file: receive()?,
            lease: Some(std::sync::Arc::new(self)),
        })
    }
}
impl Drop for ExitLease {
    fn drop(&mut self) {
        #[cfg(test)]
        if let Some(release) = self.on_release.take() {
            release();
            return;
        }
        if !ermine_core::helper::tun_accepting() {
            return;
        }
        if let Err(error) = release_exit(&self.id) {
            tracing::warn!("exit TUN release: {error}; retaining recovery ownership");
            ermine_core::helper::lost();
        }
    }
}
impl From<File> for ExitQueue {
    fn from(file: File) -> Self {
        Self { file, lease: None }
    }
}
impl std::ops::Deref for ExitQueue {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}
impl std::ops::DerefMut for ExitQueue {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.file
    }
}
impl AsFd for ExitQueue {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.file.as_fd()
    }
}
impl ExitQueue {
    pub fn name(&self) -> io::Result<String> {
        name(&self.file)
    }
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            lease: self.lease.clone(),
        })
    }
}
fn release_exit(id: &ermine_core::helper::ExitLeaseId) -> io::Result<()> {
    use ermine_core::{helper, wire};
    let mut stream = helper::connect(helper::TUN_RELEASE)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    helper::write(&mut stream, &wire::encode(id))?;
    let reply: Result<helper::ExitLeaseId, String> = wire::decode(&helper::read(&mut stream)?)?;
    let acknowledged = reply.map_err(io::Error::other)?;
    if &acknowledged != id {
        return Err(io::ErrorKind::InvalidData.into());
    }
    helper::release_exit_tun(id).map(drop)
}
pub fn create_exit(name: &str, mtu: u16, offload: bool) -> io::Result<ExitQueue> {
    use ermine_core::{helper, wire};
    static NEXT: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
    if !helper::remote() {
        return create(name, mtu, offload).map(Into::into);
    }
    let attachment = {
        let mut next = ermine_core::small::lock(&NEXT);
        *next = next
            .checked_add(1)
            .ok_or_else(|| io::Error::other("exit attachment exhausted"))?;
        helper::ExitAttachmentId::new(*next)?
    };
    let id = helper::ExitLeaseId::new(
        name.into(),
        helper::ExitSessionId::new(u64::from(std::process::id()))?,
        attachment,
    )?;
    let request = helper::exit_tun_request(helper::connect(helper::EXIT_TUN)?, id.clone())?;
    let request = request.send(&wire::encode(&(name, mtu, offload, &id)))?;
    let queue = ExitLease {
        id,
        #[cfg(test)]
        on_release: None,
    }
    .receive(|| request.reply()?.receive())?;
    follow_control(&queue, offload)?;
    Ok(queue)
}
// A queue made after control turned UDP segmentation off must not bring it back.
fn follow_control(file: &File, offload: bool) -> io::Result<()> {
    if offload && crate::control::GLOBAL.get() & crate::control::TUN_UDP_GRO_OFF != 0 {
        set_offload(file, true, false)?;
    }
    Ok(())
}
pub fn create_queue(name: &str, mtu: u16, offload: bool) -> io::Result<File> {
    create_with(name, mtu, offload, true)
}
pub fn in_use(name: &str) -> io::Result<bool> {
    if ermine_core::helper::remote() {
        use ermine_core::helper;
        let mut stream = helper::connect(helper::TUN_PROBE)?;
        helper::write(&mut stream, &ermine_core::wire::encode(name))?;
        return ermine_core::wire::decode(&helper::read(&mut stream)?);
    }
    let device = std::path::Path::new("/sys/class/net").join(name);
    // With no queue, attaching would flap the carrier, and that link event cause a new probe.
    Ok(device.exists()
        && !unattached(&device)
        && matches!(create(name, 1280, false), Err(error) if error.raw_os_error() == Some(libc::EBUSY)))
}
// The kernel drops a TUN's carrier with its last queue. An unreadable carrier (link
// down) or a 1 decides nothing: the attach tells.
fn unattached(device: &std::path::Path) -> bool {
    std::fs::read_to_string(device.join("carrier")).is_ok_and(|carrier| carrier.trim() == "0")
}
fn create_with(name: &str, mtu: u16, offload: bool, multiqueue: bool) -> io::Result<File> {
    let file = if ermine_core::helper::remote() {
        use ermine_core::helper;
        let mut stream = helper::connect(helper::TUN)?;
        stream.set_nonblocking(true)?;
        let token = helper::tun_channel(&stream)?;
        let request = (name, mtu, offload, multiqueue);
        helper::write(&mut stream, &ermine_core::wire::encode(&request))?;
        let result: Result<(), String> =
            ermine_core::wire::decode(&helper::read_tun(&mut stream)?)?;
        if let Err(error) = result {
            helper::forget_tun_channel(token);
            return Err(io::Error::other(error));
        }
        helper::receive_tun(token)?
    } else {
        create_device(name, mtu, offload, multiqueue)?
    };
    follow_control(&file, offload)?;
    Ok(file)
}

// A TUN in this process took USO: the kernel also accepts UDP_L4 frames written to it.
static USO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn uso() -> bool {
    USO.load(std::sync::atomic::Ordering::Relaxed)
}

/// TUNSETOFFLOAD: checksum and TSO when `tcp`, UDP segmentation (USO, Linux 6.2+) when `udp`.
pub fn set_offload(file: &File, tcp: bool, udp: bool) -> io::Result<()> {
    // TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN.
    let tso: libc::c_ulong = if tcp { 0x01 | 0x02 | 0x04 | 0x08 } else { 0 };
    // TUN_F_USO4 | TUN_F_USO6.
    let uso: libc::c_ulong = if udp { 0x20 | 0x40 } else { 0 };
    match ioctl(file, Request::Offload(tso | uso)) {
        Ok(()) => {
            if tcp && udp {
                USO.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(())
        }
        Err(_) => ioctl(file, Request::Offload(tso)),
    }
}

fn create_device(name: &str, mtu: u16, offload: bool, multiqueue: bool) -> io::Result<File> {
    if ermine_core::helper::remote() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if name.is_empty() || name.contains('%') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN interface name",
        ));
    }
    let mut request = ifreq(name)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    let control = control_socket()?;
    request.ifr_ifru.ifru_flags = libc::c_short::try_from(
        libc::IFF_TUN
            | libc::IFF_NO_PI
            | libc::IFF_VNET_HDR
            | if multiqueue { libc::IFF_MULTI_QUEUE } else { 0 },
    )
    .map_err(|_| io::Error::other("invalid TUN flags"))?;
    ioctl(&file, Request::Attach(&mut request))?;
    ioctl(&file, Request::HeaderSize(&10))?;
    set_offload(&file, offload, offload)?;
    request.ifr_ifru.ifru_mtu = i32::from(mtu);
    ioctl(&control, Request::Mtu(&request))?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A carrier flap is a link event, and the exit manager probes on link events.
    #[test]
    fn a_device_without_a_carrier_is_not_probed_by_attaching() -> io::Result<()> {
        let dir = ermine_core::testing::TempDir::new("carrier")?;
        assert!(!unattached(&dir));
        for (carrier, free) in [("0\n", true), ("1\n", false), ("", false)] {
            std::fs::write(dir.join("carrier"), carrier)?;
            assert_eq!(unattached(&dir), free, "{carrier:?}");
        }
        assert!(!unattached(std::path::Path::new("/sys/class/net/lo")));
        assert!(!in_use("lo")?);
        assert!(!in_use("ermine-none")?);
        Ok(())
    }

    #[test]
    fn tx_dropped_is_the_twelfth_counter() -> io::Result<()> {
        let text = "Inter-|   Receive                                                |  Transmit\n \
            face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
            lo: 100 2 0 0 0 0 0 0 100 2 0 0 0 0 0 0\n\
            ermine0: 593269 7617 0 5 0 0 0 0 172572991 136157 0 19327 0 0 0 0\n\
            ermine01:1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n";
        assert_eq!(parse_tx_dropped(text, "ermine0"), Some(19327));
        assert_eq!(parse_tx_dropped(text, "ermine01"), Some(12));
        assert_eq!(parse_tx_dropped(text, "lo"), Some(0));
        assert_eq!(parse_tx_dropped(text, "ermine"), None);
        assert_eq!(parse_tx_dropped("ermine0: 1 2 3", "ermine0"), None);
        let live = std::fs::read_to_string("/proc/net/dev")?;
        assert!(parse_tx_dropped(&live, "lo").is_some());
        Ok(())
    }

    #[test]
    fn reads_ethtool_features() -> io::Result<()> {
        let got = match features("lo", &["loopback", "no-such-feature"]) {
            // qemu-user has no SIOCETHTOOL.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::ENOTTY)) => {
                return Ok(());
            }
            got => got?,
        };
        assert_eq!(got, [Some(true), None]);
        assert!(features("", &["loopback"]).is_err());
        Ok(())
    }

    fn lease_id(name: &str) -> io::Result<ermine_core::helper::ExitLeaseId> {
        use ermine_core::helper;
        helper::ExitLeaseId::new(
            name.into(),
            helper::ExitSessionId::new(1)?,
            helper::ExitAttachmentId::new(1)?,
        )
    }

    fn watched(
        id: ermine_core::helper::ExitLeaseId,
    ) -> (ExitLease, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let released = Arc::new(AtomicBool::new(false));
        let count = Arc::clone(&released);
        let lease = ExitLease {
            id,
            on_release: Some(Box::new(move || count.store(true, Ordering::Relaxed))),
        };
        (lease, released)
    }

    #[test]
    fn failed_exit_delivery_releases_its_attachment() -> io::Result<()> {
        let (lease, released) = watched(lease_id("test")?);
        let error = lease
            .receive(|| Err(io::Error::from_raw_os_error(libc::EMFILE)))
            .err()
            .unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
        assert!(released.load(std::sync::atomic::Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn failed_exit_reply_releases_its_attachment() -> io::Result<()> {
        use ermine_core::{helper, wire};
        let id = lease_id("reply-test")?;
        let (stream, mut peer) = std::os::unix::net::UnixStream::pair()?;
        let request = helper::exit_tun_request(stream, id.clone())?.send(b"request")?;
        let _: Vec<u8> = helper::read(&mut peer)?;
        helper::write(&mut peer, &wire::encode(&Err::<(), _>("EMFILE".to_owned())))?;
        let (lease, released) = watched(id);
        assert!(lease.receive(|| request.reply()?.receive()).is_err());
        assert!(released.load(std::sync::atomic::Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn exit_release_waits_for_every_loop_clone_to_close() -> io::Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let released = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&released);
        let (read, write) = rustix::pipe::pipe()?;
        let queue = ExitQueue {
            file: File::from(read),
            lease: Some(Arc::new(ExitLease {
                id: lease_id("test")?,
                on_release: Some(Box::new(move || {
                    assert_eq!(
                        rustix::io::write(&write, b"x"),
                        Err(rustix::io::Errno::PIPE)
                    );
                    count.fetch_add(1, Ordering::Relaxed);
                })),
            })),
        };
        let reader = queue.try_clone()?;
        let writer = queue.try_clone()?;
        drop(queue);
        drop(reader);
        assert_eq!(released.load(Ordering::Relaxed), 0);
        drop(writer);
        assert_eq!(released.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    fn rejects_invalid_names_before_opening_tun() {
        for name in [
            "a".repeat(libc::IFNAMSIZ),
            "bad\0name".to_owned(),
            String::new(),
            "tun%d".to_owned(),
        ] {
            assert!(
                matches!(create(&name, 1280, true), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
            );
        }
    }

    #[test]
    fn queue_query_rejects_invalid_interface_names() {
        for name in ["", "eth0\0other", "1234567890123456"] {
            assert_eq!(super::tx_queue_len(name), None);
        }
    }
}
