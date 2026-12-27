//! Bounded Linux datagram batches and UDP GSO/GRO.
#![allow(clippy::useless_conversion)] // Linux libc field and flag types differ by ABI.
use crate::cmsg;
use crate::dataplane::{BATCH, SLOT, Stats, histogram};
use ermine_core::underlay::{Family, normalize};
use std::cell::Cell;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
const RX: usize = 16;
// Without UDP GRO each datagram takes a slot: size for one wire packet so a receive fills a batch.
const RX_SMALL: usize = crate::dataplane::BATCH;
const SMALL: usize = crate::dataplane::SLOT;
const LARGE: usize = 65_536;
const CONTROL: usize = 96;

// Kernel ABI: musl's 64-bit sendmmsg loops over sendmsg, and its 32-bit
// recvmmsg probes time64 and translates ancillary timestamps on old kernels.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(clippy::struct_field_names)] // Linux msghdr ABI names.
struct MessageHeader {
    msg_name: *mut libc::c_void,
    msg_namelen: libc::socklen_t,
    msg_iov: *mut libc::iovec,
    msg_iovlen: usize,
    msg_control: *mut libc::c_void,
    msg_controllen: usize,
    msg_flags: libc::c_int,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Message {
    msg_hdr: MessageHeader,
    msg_len: libc::c_uint,
}
impl Message {
    const EMPTY: Self = Self {
        msg_hdr: MessageHeader {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: std::ptr::null_mut(),
            msg_iovlen: 0,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        },
        msg_len: 0,
    };
}
const EMPTY_IOV: libc::iovec = libc::iovec {
    iov_base: std::ptr::null_mut(),
    iov_len: 0,
};
const EMPTY_ADDRESS: libc::sockaddr_in6 = libc::sockaddr_in6 {
    sin6_family: 0,
    sin6_port: 0,
    sin6_flowinfo: 0,
    sin6_addr: libc::in6_addr { s6_addr: [0; 16] },
    sin6_scope_id: 0,
};
const _: () = {
    let word = std::mem::size_of::<usize>();
    assert!(std::mem::size_of::<MessageHeader>() == 7 * word);
    assert!(std::mem::size_of::<Message>() == 8 * word);
    assert!(std::mem::offset_of!(MessageHeader, msg_iovlen) == 3 * word);
    assert!(std::mem::offset_of!(MessageHeader, msg_controllen) == 5 * word);
    assert!(std::mem::offset_of!(MessageHeader, msg_flags) == 6 * word);
};

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Control([u8; CONTROL]);
struct ReceiveSlot {
    bytes: Vec<u8>,
    // AF_INET sockets fill it as sockaddr_in, which shares the family and port offsets.
    address: libc::sockaddr_in6,
    control: Control,
}
pub struct Receiver {
    slots: Vec<ReceiveSlot>,
    messages: Vec<Message>,
    vectors: Vec<libc::iovec>,
    // Leading messages the last receive may have written to.
    used: usize,
    overflow: u32,
    metadata: Vec<Option<(SocketAddr, usize)>>,
    stamps: Vec<u64>,
    size: usize,
    limit: usize,
    direct: bool,
}
impl Receiver {
    pub fn new() -> Self {
        Self::sized(RX, LARGE)
    }
    pub fn without_gro() -> Self {
        Self::sized(RX_SMALL, SMALL)
    }
    pub fn direct() -> Self {
        let mut this = Self::sized(RX_SMALL, 0);
        this.size = SMALL;
        this.direct = true;
        this
    }
    #[inline]
    pub fn is_direct(&self) -> bool {
        self.direct
    }
    fn sized(count: usize, size: usize) -> Self {
        let mut slots: Vec<_> = (0..count)
            .map(|_| ReceiveSlot {
                bytes: vec![0; size],
                address: EMPTY_ADDRESS,
                control: Control([0; CONTROL]),
            })
            .collect();
        let mut vectors = vec![EMPTY_IOV; count];
        // From the buffers' own pointers, so later borrows of the vectors leave them valid.
        let (slot, vector) = (slots.as_mut_ptr(), vectors.as_mut_ptr());
        let messages = (0..count)
            .map(|i| {
                let slot = slot.wrapping_add(i);
                let mut message = Message::EMPTY;
                let h = &mut message.msg_hdr;
                h.msg_name = slot
                    .wrapping_byte_add(std::mem::offset_of!(ReceiveSlot, address))
                    .cast();
                h.msg_namelen = IN6_LEN;
                h.msg_iov = vector.wrapping_add(i);
                h.msg_iovlen = 1;
                h.msg_control = slot
                    .wrapping_byte_add(std::mem::offset_of!(ReceiveSlot, control))
                    .cast();
                h.msg_controllen = CONTROL;
                message
            })
            .collect();
        Self {
            slots,
            messages,
            vectors,
            used: 0,
            overflow: 0,
            metadata: vec![None; count],
            stamps: vec![0; count],
            size,
            limit: count,
            direct: false,
        }
    }
    pub fn limit(mut self, n: usize) -> Self {
        self.limit = n.clamp(1, self.slots.len());
        self
    }
    /// Drops the pages of the payload slots; call with no datagram left to read.
    pub fn release_idle(&mut self) {
        for slot in &mut self.slots {
            crate::pages::release(&mut slot.bytes);
        }
    }
    pub fn receive(&mut self, socket: &UdpSocket, stats: &mut Stats) -> io::Result<usize> {
        if self.direct {
            return Err(io::ErrorKind::Unsupported.into());
        }
        for (vector, slot) in self
            .vectors
            .iter_mut()
            .zip(&mut self.slots)
            .take(self.limit)
        {
            *vector = libc::iovec {
                iov_base: slot.bytes.as_mut_ptr().cast(),
                iov_len: self.size,
            };
        }
        self.receive_vectors(socket, self.limit, stats)
    }
    pub fn receive_into<'a>(
        &mut self,
        socket: &UdpSocket,
        buffers: impl Iterator<Item = &'a mut [u8]>,
        stats: &mut Stats,
    ) -> io::Result<usize> {
        let mut count = 0;
        for (vector, buffer) in self.vectors.iter_mut().zip(buffers).take(self.limit) {
            *vector = libc::iovec {
                iov_base: buffer.as_mut_ptr().cast(),
                iov_len: buffer.len().min(self.size),
            };
            count += 1;
        }
        self.receive_vectors(socket, count, stats)
    }
    #[inline]
    pub fn message_len(&self, i: usize) -> usize {
        self.messages.get(i).map_or(0, |m| m.msg_len as usize)
    }
    #[inline]
    pub fn meta(&self, i: usize) -> Option<(SocketAddr, usize)> {
        self.metadata.get(i).copied().flatten()
    }
    // The caller filled `vectors[..count]`; they and their targets stay untouched until return.
    fn receive_vectors(
        &mut self,
        socket: &UdpSocket,
        count: usize,
        stats: &mut Stats,
    ) -> io::Result<usize> {
        if count == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        for message in &mut self.messages[..self.used] {
            message.msg_hdr.msg_namelen = IN6_LEN;
            message.msg_hdr.msg_controllen = CONTROL;
            message.msg_len = 0;
        }
        stats.udp_recv_calls += 1;
        // SAFETY: the headers point into `slots` and `vectors`, which `sized` allocated and
        // nothing resizes, so the buffers are live and disjoint. The null timeout
        // needs no time_t conversion; cmsg::parse accepts both timestamp ABIs.
        #[allow(unsafe_code)]
        let received = unsafe {
            result(libc::syscall(
                libc::SYS_recvmmsg,
                socket.as_raw_fd(),
                self.messages.as_mut_ptr(),
                u32::try_from(count).unwrap_or(0),
                libc::MSG_DONTWAIT,
                std::ptr::null_mut::<libc::timespec>(),
            ))
        };
        if received
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
        {
            stats.udp_recv_empty += 1;
        }
        // The kernel may stop inside the message after the last one it returns.
        self.used = received.as_ref().map_or(1, |n| (n + 1).min(count));
        let n = received?;
        for i in 0..n {
            self.metadata[i] = self.decode(i, stats);
            if let Some((_, segment)) = self.metadata[i] {
                let len = self.messages[i].msg_len as usize;
                let segments = if segment >= len {
                    1
                } else {
                    len.div_ceil(segment)
                };
                histogram(&mut stats.udp_gro_segments, segments);
            }
        }
        Ok(n)
    }
    /// `SO_RXQ_OVFL` is per socket: set the socket's last value before reading it.
    #[inline]
    pub fn set_overflow(&mut self, last: u32) {
        self.overflow = last;
    }
    #[inline]
    pub fn overflow(&self) -> u32 {
        self.overflow
    }
    #[inline]
    pub fn capacity(&self) -> usize {
        self.limit
    }
    #[inline]
    pub fn stamp(&self, i: usize) -> u64 {
        self.stamps.get(i).copied().unwrap_or(0)
    }
    #[inline]
    pub fn payload(&self, i: usize) -> Option<&[u8]> {
        if self.direct {
            return None;
        }
        self.slots.get(i)?.bytes.get(..self.message_len(i))
    }
    #[inline]
    pub fn packet(&self, i: usize) -> Option<(&[u8], SocketAddr, usize)> {
        let (from, segment) = self.metadata.get(i).copied().flatten()?;
        Some((
            &self.slots[i].bytes[..self.messages[i].msg_len as usize],
            from,
            segment,
        ))
    }
    fn decode(&mut self, i: usize, stats: &mut Stats) -> Option<(SocketAddr, usize)> {
        let msg = self.messages.get(i)?;
        if msg.msg_len == 0 {
            return None;
        }
        let slot = self.slots.get_mut(i)?;
        let control_len = usize::try_from(msg.msg_hdr.msg_controllen).unwrap_or(usize::MAX);
        if msg.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || msg.msg_len as usize > self.size
            || control_len > CONTROL
        {
            stats.udp_truncated += 1;
            return None;
        }
        let Some(meta) = cmsg::parse(&slot.control.0[..control_len]) else {
            stats.malformed += 1;
            return None;
        };
        if let Some(overflow) = meta.overflow {
            stats.udp_kernel_drop += u64::from(overflow.wrapping_sub(self.overflow));
            self.overflow = overflow;
        }
        self.stamps[i] = meta.stamp.unwrap_or(0);
        let a = &slot.address;
        let want = if i32::from(a.sin6_family) == libc::AF_INET {
            IN_LEN
        } else {
            IN6_LEN
        };
        let Some(from) = address_of(a).filter(|_| msg.msg_hdr.msg_namelen == want) else {
            stats.malformed += 1;
            return None;
        };
        let len = msg.msg_len as usize;
        let segment = meta.segment.unwrap_or(len.max(1));
        if meta.segment.is_some() && segment > len {
            stats.malformed += 1;
            return None;
        }
        Some((from, segment))
    }
}

#[derive(Clone, Copy)]
struct Borrowed {
    // Into the arena that the flush gets.
    at: u32,
    len: u32,
}
pub struct Sender {
    bytes: Vec<u8>,
    lengths: [usize; BATCH],
    offsets: [usize; BATCH],
    borrowed: [Option<Borrowed>; BATCH],
    addresses: Vec<libc::sockaddr_in6>,
    family: Family,
    messages: Vec<Message>,
    vectors: Vec<libc::iovec>,
    controls: Vec<Control>,
    counts: [usize; BATCH],
    len: usize,
    cap: usize,
    pub gso: bool,
    flags: &'static crate::control::Flags,
    gso_strikes: u8,
    gso_bad: [Option<(libc::sockaddr_in6, Instant)>; GSO_BAD],
    gso_bad_any: bool,
    gso_retry: Option<Instant>,
    routes: Option<std::sync::Arc<crate::routes::Routes>>,
    // None only while a flush has it out.
    table: Option<crate::routes::Table>,
    generation: usize,
    hot: crate::routes::Hot,
    blocked: u8,
}
#[derive(Clone, Copy)]
pub struct Queued {
    data: Borrowed,
    address: libc::sockaddr_in6,
    prefix: Option<[u8; crate::geneve::HEADER]>,
}
impl Sender {
    pub fn take_borrowed(&mut self, out: &mut Vec<Queued>) -> bool {
        if self.borrowed[..self.len].iter().any(Option::is_none) {
            return false;
        }
        for i in 0..self.len {
            if let Some(data) = self.borrowed[i] {
                let owned =
                    self.offsets[i]..self.offsets[i] + (self.lengths[i] - data.len as usize);
                out.push(Queued {
                    data,
                    address: self.addresses[i],
                    prefix: self.bytes.get(owned).and_then(|p| p.try_into().ok()),
                });
            }
        }
        self.clear();
        true
    }
    pub fn load(&mut self, queued: &[Queued]) -> usize {
        let room = self.cap - self.len;
        for q in queued.iter().take(room) {
            let i = self.len;
            self.offsets[i] = self.bytes.len();
            self.lengths[i] = q.data.len as usize;
            if let Some(prefix) = &q.prefix {
                self.bytes.extend_from_slice(prefix);
                self.lengths[i] += prefix.len();
            }
            self.borrowed[i] = Some(q.data);
            self.addresses[i] = q.address;
            self.len += 1;
        }
        queued.len().saturating_sub(room)
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn release_idle(&mut self) {
        if self.is_empty() {
            self.clear();
            crate::pages::release_spare(&mut self.bytes);
        }
    }
    #[inline]
    pub fn discard(&mut self, stats: &mut Stats) {
        stats.policy_drop += self.len as u64;
        self.clear();
    }
    pub fn new(family: Family) -> Self {
        // Before any send: a kernel without UDP_SEGMENT ignores the cmsg and sends one datagram.
        static PROBE: std::sync::Once = std::sync::Once::new();
        PROBE.call_once(|| {
            if let Ok(socket) = UdpSocket::bind("127.0.0.1:0") {
                probe_gso(&socket);
            }
        });
        Self {
            bytes: Vec::with_capacity(BATCH * SLOT),
            lengths: [0; BATCH],
            offsets: [0; BATCH],
            borrowed: [None; BATCH],
            addresses: vec![EMPTY_ADDRESS; BATCH],
            family,
            messages: vec![Message::EMPTY; BATCH],
            vectors: vec![EMPTY_IOV; 2 * BATCH],
            controls: vec![Control([0; CONTROL]); BATCH],
            counts: [0; BATCH],
            len: 0,
            cap: BATCH,
            gso: true,
            flags: &crate::control::GLOBAL,
            gso_strikes: 0,
            gso_bad: [None; GSO_BAD],
            gso_bad_any: false,
            gso_retry: None,
            routes: None,
            table: None,
            generation: 0,
            hot: crate::routes::Hot::default(),
            blocked: blocked(ermine_core::settings::underlay_family()),
        }
    }
    #[cfg(test)]
    fn with_flags(mut self, flags: &'static crate::control::Flags) -> Self {
        self.flags = flags;
        self
    }
    pub fn abandon(&mut self, stats: &mut Stats) {
        stats.udp_unsent += self.len as u64;
        self.clear();
    }
    pub fn limit(mut self, n: usize) -> Self {
        self.cap = n.clamp(1, BATCH);
        self
    }
    pub fn attach(&mut self, routes: std::sync::Arc<crate::routes::Routes>) {
        self.routes = Some(routes);
        self.refresh();
    }
    pub fn refresh(&mut self) {
        if let Some(routes) = &self.routes {
            let generation = routes.generation();
            if generation != self.generation {
                self.generation = generation;
                self.table = Some(routes.table());
            }
        }
    }
    #[inline]
    pub fn capacity(&self) -> usize {
        self.cap
    }
    #[inline]
    pub fn room(&self) -> usize {
        self.cap - self.len
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn retain(&mut self, mut keep: impl FnMut(usize) -> bool, stats: &mut Stats) {
        let (mut out, mut end) = (0, 0);
        for i in 0..self.len {
            if !keep(i) {
                stats.policy_drop += 1;
                continue;
            }
            let (offset, length) = (self.offsets[i], self.lengths[i]);
            let owned = length - self.borrowed[i].map_or(0, |b| b.len as usize);
            self.bytes.copy_within(offset..offset + owned, end);
            self.offsets[out] = end;
            self.lengths[out] = length;
            self.borrowed[out] = self.borrowed[i];
            self.addresses[out] = self.addresses[i];
            end += owned;
            out += 1;
        }
        self.bytes.truncate(end);
        self.len = out;
    }
    // Never sends: callers flush after releasing the control lock.
    #[inline]
    pub fn queue(&mut self, bytes: &[u8], addr: SocketAddr, stats: &mut Stats) {
        self.enqueue(bytes, addr, stats, None);
    }
    /// Queues `arena[at]` without a copy: the next flush gets the same `arena`.
    #[inline]
    pub fn queue_ref(
        &mut self,
        arena: &[u8],
        at: std::ops::Range<usize>,
        addr: SocketAddr,
        stats: &mut Stats,
    ) {
        let borrowed = Borrowed {
            at: u32::try_from(at.start).unwrap_or(u32::MAX),
            len: u32::try_from(at.len()).unwrap_or(0),
        };
        self.enqueue(&arena[at], addr, stats, Some(borrowed));
    }
    #[inline]
    pub fn has_borrowed(&self) -> bool {
        self.borrowed[..self.len].iter().any(Option::is_some)
    }
    fn enqueue(
        &mut self,
        bytes: &[u8],
        addr: SocketAddr,
        stats: &mut Stats,
        borrow: Option<Borrowed>,
    ) {
        let prefix = crate::geneve::prefix_for(addr, bytes);
        let extra = prefix.map_or(0, |p| p.len());
        if bytes.len() + extra > SLOT {
            stats.udp_unsent += 1;
            stats.malformed += 1;
            return;
        }
        if self.len >= self.cap {
            stats.udp_unsent += 1;
            return;
        }
        let i = self.len;
        if self.blocked != 0 && self.blocked & (1 << u8::from(normalize(addr).is_ipv6())) != 0 {
            stats.policy_drop += 1;
            return;
        }
        // An IPv4-only socket cannot reach IPv6 endpoints; skip them quietly.
        if !sockaddr_into(&mut self.addresses[i], addr, self.family) {
            return;
        }
        self.offsets[i] = self.bytes.len();
        self.lengths[i] = bytes.len() + extra;
        if let Some(p) = prefix {
            self.bytes.extend_from_slice(&p);
        }
        self.borrowed[i] = borrow;
        if borrow.is_none() {
            self.bytes.extend_from_slice(bytes);
        }
        self.len += 1;
    }
    /// Checks expiry before every send; accepted datagrams may complete after, unsent ones drop.
    #[cfg(any(test, feature = "test-support"))]
    pub fn flush(&mut self, socket: &UdpSocket, deadline: Option<Instant>, stats: &mut Stats) {
        self.flush_checked(&[], socket, deadline, stats, || true);
    }

    /// Rechecks policy before every send and backpressure wait; an authorized syscall may complete.
    pub fn flush_checked(
        &mut self,
        arena: &[u8],
        socket: &UdpSocket,
        deadline: Option<Instant>,
        stats: &mut Stats,
        mut authorize: impl FnMut() -> bool,
    ) {
        self.flush_with(
            arena,
            socket,
            deadline,
            stats,
            Some(&mut authorize),
            ermine_core::selection::socket_version_relaxed,
            Instant::now,
            wait_writable_for,
            |socket, messages| Some(sendmmsg(socket, messages)),
        );
    }

    /// Holds authorization only across a nonblocking syscall, never a wait.
    pub fn flush_guarded(
        &mut self,
        socket: &UdpSocket,
        deadline: Option<Instant>,
        stats: &mut Stats,
        mut guarded: impl FnMut(&mut dyn FnMut() -> io::Result<usize>) -> Option<io::Result<usize>>,
    ) {
        self.flush_with(
            &[],
            socket,
            deadline,
            stats,
            None,
            ermine_core::selection::socket_version_relaxed,
            Instant::now,
            wait_writable_for,
            |socket, messages| guarded(&mut || sendmmsg(socket, messages)),
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::too_many_arguments)]
    pub fn flush_injected(
        &mut self,
        socket: &UdpSocket,
        deadline: Option<Instant>,
        stats: &mut Stats,
        mut authorize: impl FnMut() -> bool,
        now: impl FnMut() -> Instant,
        mut wait: impl FnMut(u32),
        mut transmit: impl FnMut(usize) -> io::Result<usize>,
    ) {
        self.flush_with(
            &[],
            socket,
            deadline,
            stats,
            Some(&mut authorize),
            ermine_core::selection::socket_version_relaxed,
            now,
            |_, attempt, _| wait(attempt),
            |_, messages| Some(transmit(messages.len())),
        );
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // Injection keeps retry and expiry tests deterministic.
    fn flush_with(
        &mut self,
        arena: &[u8],
        socket: &UdpSocket,
        deadline: Option<Instant>,
        stats: &mut Stats,
        mut authorize: Option<&mut dyn FnMut() -> bool>,
        mut version: impl FnMut() -> u32,
        mut now: impl FnMut() -> Instant,
        mut wait: impl FnMut(&UdpSocket, u32, bool),
        mut transmit: impl FnMut(&UdpSocket, &mut [Message]) -> Option<io::Result<usize>>,
    ) {
        if self.len == 0 {
            return;
        }
        if authorize.as_mut().is_some_and(|allow| !allow()) {
            self.discard(stats);
            return;
        }
        if deadline.is_some_and(|d| now() >= d) {
            stats.deadline_drop += self.len as u64;
            self.clear();
            return;
        }
        self.expire_gso();
        self.refresh();
        let switches = self.flags.get();
        let mut gso = self.gso
            && self.gso_retry.is_none()
            && KERNEL_GSO.load(Ordering::Relaxed)
            && switches & crate::control::UDP_GSO_OFF == 0;
        let equal_tail = switches & crate::control::NEVER_GSO_EQUAL_TAIL != 0;
        // Moved out for the loop, not cloned: `build` takes `&mut self` beside a borrowed route.
        let lent = self.table.take();
        let table: &[std::sync::Arc<crate::routes::Route>] = lent.as_deref().unwrap_or_default();
        let steering = if table.is_empty() { 0 } else { version() };
        let mut next = 0;
        let mut interrupts = 0;
        let mut retries = 0;
        let mut stuck = None;
        let mut retries_fd = None;
        let mut waited = 0;
        let mut plain_until = 0;
        while next < self.len {
            let route = table.iter().find(|r| {
                !r.failed.load(Ordering::Relaxed) && routed(&self.addresses[next], r, steering)
            });
            let target = route.map_or(socket, |r| &r.socket);
            let count = if gso {
                self.build::<true>(arena, next, table, route, steering, plain_until, equal_tail)
            } else {
                self.build::<false>(arena, next, table, route, steering, 0, false)
            };
            let first_count = if gso { self.counts[0] } else { 1 };
            if deadline.is_some_and(|d| now() >= d) {
                stats.deadline_drop += (self.len - next) as u64;
                break;
            }
            if authorize.as_mut().is_some_and(|allow| !allow())
                || (!table.is_empty() && version() != steering)
            {
                stats.policy_drop += (self.len - next) as u64;
                break;
            }
            let Some(result) = transmit(target, &mut self.messages[..count]) else {
                stats.policy_drop += (self.len - next) as u64;
                break;
            };
            stats.udp_send_calls += 1;
            if let Err(error) = result {
                let backpressure =
                    matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::ENOBUFS));
                let fd = target.as_raw_fd();
                if backpressure && stuck != Some(fd) && retries_fd.replace(fd) != Some(fd) {
                    retries = 0;
                }
                if backpressure && stuck != Some(fd) && retries < 5 && waited < WAIT_CAP_US {
                    retries += 1;
                    stats.udp_retry += 1;
                    if deadline.is_some_and(|d| now() >= d) {
                        stats.deadline_drop += (self.len - next) as u64;
                        break;
                    }
                    if authorize.as_mut().is_some_and(|allow| !allow()) {
                        stats.policy_drop += (self.len - next) as u64;
                        break;
                    }
                    waited += wait_micros(retries - 1);
                    wait(
                        target,
                        retries - 1,
                        error.raw_os_error() == Some(libc::ENOBUFS),
                    );
                    continue;
                }
                if backpressure {
                    let run = if gso {
                        self.counts[..count].iter().sum()
                    } else {
                        count
                    };
                    stats.udp_error(&error, run);
                    stats.udp_backpressure_drop += run as u64;
                    stuck = Some(fd);
                    next += run;
                    continue;
                }
                if error.kind() == io::ErrorKind::Interrupted && interrupts < 4 {
                    interrupts += 1;
                    continue;
                }
                // The failed message is the first one; only a GSO group implicates GSO.
                if first_count > 1 {
                    let failure = gso_failure(error.raw_os_error());
                    if !matches!(failure, GsoFailure::None) {
                        plain_until = next + first_count;
                        stats.gso_fallback += 1;
                        if matches!(failure, GsoFailure::Kernel) {
                            self.gso_strikes += 1;
                            let now = now();
                            self.block_gso(next, now);
                            if self.gso_strikes >= GSO_STRIKES {
                                gso = false;
                                self.gso_retry = Some(now + GSO_RETRY);
                            }
                        }
                        continue;
                    }
                }
                if matches!(
                    error.raw_os_error(),
                    Some(
                        libc::EINVAL
                            | libc::ENETUNREACH
                            | libc::EHOSTUNREACH
                            | libc::EPERM
                            | libc::ECONNREFUSED
                            | libc::EACCES
                            | libc::EADDRNOTAVAIL
                            | libc::EMSGSIZE
                            | libc::ENETDOWN
                            | libc::EHOSTDOWN
                    )
                ) {
                    // Only route errors retire it: a refused port is the peer's state, EMSGSIZE
                    // is per datagram; EINVAL and EPERM (netfilter drops) need three in a row.
                    if let Some(r) = route {
                        match error.raw_os_error() {
                            Some(
                                libc::ENETUNREACH
                                | libc::EHOSTUNREACH
                                | libc::ENETDOWN
                                | libc::EHOSTDOWN
                                | libc::EADDRNOTAVAIL
                                | libc::EACCES,
                            ) => r.failed.store(true, Ordering::Relaxed),
                            Some(libc::EINVAL | libc::EPERM)
                                if r.strikes.fetch_add(1, Ordering::Relaxed) + 1
                                    >= EINVAL_STRIKES =>
                            {
                                r.failed.store(true, Ordering::Relaxed);
                            }
                            _ => (),
                        }
                    }
                    stats.udp_error(&error, first_count);
                    next += first_count;
                    continue;
                }
                stats.udp_error(&error, self.len - next);
                break;
            }
            let sent = result.unwrap_or(0);
            if sent == 0 || sent > count {
                stats.udp_unsent += (self.len - next) as u64;
                break;
            }
            if sent < count {
                stats.udp_partial += 1;
            }
            retries = 0;
            let packets = if gso {
                for segments in &self.counts[..sent] {
                    histogram(&mut stats.udp_gso_segments, *segments);
                }
                if self.counts[..sent].iter().any(|&n| n > 1) {
                    self.gso_strikes = 0;
                }
                self.counts[..sent].iter().sum()
            } else {
                stats.udp_gso_segments[1] += sent as u64;
                sent
            };
            match (route, &self.routes) {
                (Some(r), _) => {
                    r.strikes.store(0, Ordering::Relaxed);
                    r.used
                        .fetch_add(u32::try_from(packets).unwrap_or(0), Ordering::Relaxed);
                }
                (None, Some(routes)) => {
                    if let Some(addr) = address_of(&self.addresses[next]) {
                        self.hot
                            .note(addr, u32::try_from(packets).unwrap_or(0), routes);
                    }
                }
                (None, None) => (),
            }
            next += packets;
            stats.udp_sent += packets as u64;
        }
        self.table = lent;
        self.clear();
    }
    #[allow(clippy::too_many_arguments)]
    fn build<const GSO: bool>(
        &mut self,
        arena: &[u8],
        next: usize,
        table: &[std::sync::Arc<crate::routes::Route>],
        route: Option<&std::sync::Arc<crate::routes::Route>>,
        steering: u32,
        plain_until: usize,
        equal_tail: bool,
    ) -> usize {
        let namelen = match self.family {
            Family::Dual => IN6_LEN,
            Family::V4 => IN_LEN,
        };
        let bytes = self.bytes.as_mut_ptr();
        // Cells: the kernel pointers taken so far stay valid while later entries are written.
        let vectors = Cell::from_mut(&mut self.vectors[..]).as_slice_of_cells();
        let controls = Cell::from_mut(&mut self.controls[..]).as_slice_of_cells();
        let mut count = 0;
        let mut used = 0;
        let mut i = next;
        while i < self.len {
            if i > next
                && !table.is_empty()
                && match route {
                    Some(r) => !routed(&self.addresses[i], r, steering),
                    None => table.iter().any(|r| {
                        !r.failed.load(Ordering::Relaxed) && routed(&self.addresses[i], r, steering)
                    }),
                }
            {
                break;
            }
            let first = i;
            let mut size = self.lengths[i];
            i += 1;
            if GSO
                && first >= plain_until
                && !(self.gso_bad_any && gso_bad(&self.gso_bad, &self.addresses[first]))
            {
                while i < self.len
                    && same(&self.addresses[i], &self.addresses[first])
                    && self.lengths[i] <= self.lengths[first]
                    && size + self.lengths[i] <= 65507
                {
                    size += self.lengths[i];
                    i += 1;
                    if self.lengths[i - 1] != self.lengths[first] {
                        break;
                    }
                }
                // A batch with segments of one size has no short tail: send plain datagrams.
                if equal_tail && i - first > 1 && self.lengths[i - 1] == self.lengths[first] {
                    i = first + 1;
                }
            }
            if GSO {
                self.counts[count] = i - first;
            }
            let start = used;
            for j in first..i {
                let owned = self.lengths[j] - self.borrowed[j].map_or(0, |b| b.len as usize);
                let here = bytes.wrapping_add(self.offsets[j]);
                let run = (used > start && self.borrowed[j - 1].is_none())
                    .then(|| vectors[used - 1].get())
                    .filter(|v| v.iov_base.cast::<u8>().wrapping_add(v.iov_len) == here);
                if let Some(run) = run.filter(|_| owned > 0) {
                    vectors[used - 1].set(libc::iovec {
                        iov_len: run.iov_len + owned,
                        ..run
                    });
                } else if owned > 0 {
                    vectors[used].set(libc::iovec {
                        iov_base: here.cast(),
                        iov_len: owned,
                    });
                    used += 1;
                }
                if let Some(b) = self.borrowed[j] {
                    vectors[used].set(libc::iovec {
                        iov_base: arena[b.at as usize..][..b.len as usize]
                            .as_ptr()
                            .cast_mut()
                            .cast(),
                        iov_len: b.len as usize,
                    });
                    used += 1;
                }
            }
            let mut message = Message::EMPTY;
            let h = &mut message.msg_hdr;
            // A name would make the kernel look the route up again.
            if route.is_none() {
                h.msg_name = (&raw const self.addresses[first]).cast_mut().cast();
                h.msg_namelen = namelen;
            }
            // The whole tail: `msg_iovlen` entries are read through it.
            h.msg_iov = vectors[start..].as_ptr().cast_mut().cast();
            h.msg_iovlen = (used - start) as _;
            if GSO && i - first > 1 {
                let segment = u16::try_from(self.lengths[first]).unwrap_or(0);
                let mut control = Control([0; CONTROL]);
                h.msg_controllen = cmsg::gso(&mut control.0, segment);
                controls[count].set(control);
                h.msg_control = controls[count].as_ptr().cast();
            }
            self.messages[count] = message;
            count += 1;
        }
        count
    }
    fn clear(&mut self) {
        self.bytes.clear();
        self.len = 0;
    }
    fn block_gso(&mut self, i: usize, now: Instant) {
        let entry = Some((self.addresses[i], now + GSO_RETRY));
        let slot = self
            .gso_bad
            .iter()
            .position(Option::is_none)
            .or_else(|| (0..GSO_BAD).min_by_key(|&j| self.gso_bad[j].map(|(_, until)| until)))
            .unwrap_or(0);
        self.gso_bad[slot] = entry;
        self.gso_bad_any = true;
    }
    // Clock read only while a block or global retry is pending.
    fn expire_gso(&mut self) {
        if self.gso_retry.is_none() && !self.gso_bad_any {
            return;
        }
        let now = Instant::now();
        self.gso_bad_any = false;
        for entry in &mut self.gso_bad {
            if entry.is_some_and(|(_, until)| now >= until) {
                *entry = None;
            }
            self.gso_bad_any |= entry.is_some();
        }
        if self.gso_retry.is_some_and(|at| now >= at) {
            self.gso_retry = None;
            self.gso_strikes = 0;
        }
    }
}

#[allow(clippy::cast_possible_truncation)] // 16 and 28 bytes.
const IN_LEN: u32 = std::mem::size_of::<libc::sockaddr_in>() as u32;
#[allow(clippy::cast_possible_truncation)]
const IN6_LEN: u32 = std::mem::size_of::<libc::sockaddr_in6>() as u32;

fn routed(to: &libc::sockaddr_in6, route: &crate::routes::Route, steering: u32) -> bool {
    steering != u32::MAX && route.steering.version() == steering && same(to, &route.key)
}
fn gso_bad(
    bad: &[Option<(libc::sockaddr_in6, Instant)>; GSO_BAD],
    to: &libc::sockaddr_in6,
) -> bool {
    bad.iter().flatten().any(|(b, _)| same(to, b))
}

fn sendmmsg(socket: &UdpSocket, messages: &mut [Message]) -> io::Result<usize> {
    // SAFETY: the batch builder keeps headers, buffers and destinations live.
    #[allow(unsafe_code)]
    unsafe {
        result(libc::syscall(
            libc::SYS_sendmmsg,
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            u32::try_from(messages.len()).unwrap_or(0),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        ))
    }
}

fn same(a: &libc::sockaddr_in6, b: &libc::sockaddr_in6) -> bool {
    a.sin6_port == b.sin6_port
        && a.sin6_flowinfo == b.sin6_flowinfo
        && a.sin6_addr.s6_addr == b.sin6_addr.s6_addr
        && a.sin6_scope_id == b.sin6_scope_id
}

#[inline]
fn address_of(a: &libc::sockaddr_in6) -> Option<SocketAddr> {
    match i32::from(a.sin6_family) {
        libc::AF_INET6 => Some(normalize(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(a.sin6_addr.s6_addr),
            u16::from_be(a.sin6_port),
            0,
            a.sin6_scope_id,
        )))),
        libc::AF_INET => Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(a.sin6_flowinfo.to_ne_bytes()),
            u16::from_be(a.sin6_port),
        ))),
        _ => None,
    }
}

#[inline]
pub fn route_key(addr: SocketAddr, family: Family) -> Option<libc::sockaddr_in6> {
    let mut a = EMPTY_ADDRESS;
    sockaddr_into(&mut a, addr, family).then_some(a)
}

// Bit 0: IPv4 may not leave; bit 1: IPv6.
fn blocked(family: ermine_core::settings::UnderlayFamily) -> u8 {
    u8::from(!family.allows(false)) | (u8::from(!family.allows(true)) << 1)
}

// IPv4 goes out v4-mapped on a dual-stack socket; IPv6 needs one. Writes every field in place: by
// value the 16 address bytes travel one register each.
#[inline]
fn sockaddr_into(a: &mut libc::sockaddr_in6, addr: SocketAddr, family: Family) -> bool {
    match (family, addr) {
        (Family::Dual, SocketAddr::V4(v4)) => {
            a.sin6_family = libc::sa_family_t::try_from(libc::AF_INET6).unwrap_or(10);
            a.sin6_flowinfo = 0;
            a.sin6_addr.s6_addr = v4.ip().to_ipv6_mapped().octets();
            a.sin6_scope_id = 0;
        }
        (Family::Dual, SocketAddr::V6(v6)) => {
            a.sin6_family = libc::sa_family_t::try_from(libc::AF_INET6).unwrap_or(10);
            a.sin6_flowinfo = 0;
            a.sin6_addr.s6_addr = v6.ip().octets();
            a.sin6_scope_id = v6.scope_id();
        }
        (Family::V4, addr) => {
            let SocketAddr::V4(v4) = normalize(addr) else {
                return false;
            };
            a.sin6_family = libc::sa_family_t::try_from(libc::AF_INET).unwrap_or(2);
            a.sin6_flowinfo = u32::from_ne_bytes(v4.ip().octets());
            a.sin6_addr.s6_addr = [0; 16];
            a.sin6_scope_id = 0;
        }
    }
    a.sin6_port = addr.port().to_be();
    true
}

fn mem_total_kib(meminfo: &str) -> Option<u64> {
    meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
}

pub fn default_socket_buffer() -> i32 {
    const SMALL: i32 = 1 << 20;
    const LARGE: i32 = 4 << 20;
    if cfg!(target_pointer_width = "32") {
        return SMALL;
    }
    let total_kib = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| mem_total_kib(&s));
    if total_kib.is_some_and(|kib| kib < 512 * 1024) {
        SMALL
    } else {
        LARGE
    }
}

// Large-page kernels charge whole pages per skb; scale the request to match.
fn page_scaled(requested: i32) -> i32 {
    const CAP: i32 = 64 << 20;
    let page = rustix::param::page_size();
    let scale = i32::try_from(page / 4096).unwrap_or(1).clamp(1, 16);
    if scale == 1 {
        return requested;
    }
    let scaled = requested.saturating_mul(scale).min(CAP).max(requested);
    tracing::info!(page, requested, scaled, "socket buffer scaled");
    scaled
}

const EINVAL_STRIKES: u8 = 3;
const GSO_STRIKES: u8 = 3;
const GSO_BAD: usize = 8;
const GSO_RETRY: Duration = Duration::from_secs(60);
// Cleared when the kernel lacks UDP_SEGMENT (< 4.18), which silently ignores the cmsg.
static KERNEL_GSO: AtomicBool = AtomicBool::new(true);
pub fn kernel_gso() -> bool {
    KERNEL_GSO.load(Ordering::Relaxed)
}
fn set(socket: &UdpSocket, level: i32, name: i32, value: i32) -> io::Result<()> {
    ermine_core::underlay::set_int(socket.as_fd(), level, name, value)
}
fn get_int(socket: &UdpSocket, level: i32, name: i32) -> io::Result<i32> {
    ermine_core::underlay::get_int(socket.as_fd(), level, name)
}

pub fn set_gro(socket: &UdpSocket, on: bool) -> io::Result<()> {
    set(socket, libc::IPPROTO_UDP, 104, i32::from(on))
}

fn probe_gso(socket: &UdpSocket) {
    if let Err(error) = set(socket, libc::IPPROTO_UDP, 103, 0)
        && matches!(
            error.raw_os_error(),
            Some(libc::ENOPROTOOPT | libc::EINVAL | libc::EOPNOTSUPP)
        )
        && KERNEL_GSO.swap(false, Ordering::Relaxed)
    {
        tracing::info!("UDP_SEGMENT unavailable; sending without UDP GSO");
    }
}
#[derive(Debug, PartialEq)]
enum GsoFailure {
    Group,
    // Maybe no kernel support: resend unsegmented, and disable after repeats.
    Kernel,
    None,
}
fn gso_failure(errno: Option<i32>) -> GsoFailure {
    match errno {
        Some(libc::EINVAL | libc::EMSGSIZE) => GsoFailure::Group,
        Some(libc::EIO | libc::ENOPROTOOPT | libc::EOPNOTSUPP) => GsoFailure::Kernel,
        _ => GsoFailure::None,
    }
}

fn result(n: libc::c_long) -> io::Result<usize> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(usize::try_from(n).unwrap_or(0))
    }
}

// Total retry wait per flush: a trickling socket cannot hold the send thread longer.
const WAIT_CAP_US: i64 = 10_000;

fn wait_micros(attempt: u32) -> i64 {
    100 << attempt.min(4)
}

/// `sleep` is for ENOBUFS: the socket reads writable, so polling would return at once and spin.
pub fn wait_writable_for(fd: &impl std::os::fd::AsFd, attempt: u32, sleep: bool) {
    let timeout = rustix::event::Timespec {
        tv_sec: 0,
        // At most 1.6 ms.
        tv_nsec: (wait_micros(attempt) * 1000).try_into().unwrap_or(0),
    };
    let mut fds = [rustix::event::PollFd::new(
        fd,
        rustix::event::PollFlags::OUT,
    )];
    let fds: &mut [_] = if sleep { &mut [] } else { &mut fds };
    let _ = ermine_core::poll::poll(fds, Some(&timeout));
}

#[derive(Clone, Copy)]
pub struct Features {
    pub timestamps: bool,
    pub offload: crate::dataplane::Offload,
}
impl Default for Features {
    fn default() -> Self {
        Self {
            timestamps: true,
            offload: crate::dataplane::Offload::Auto,
        }
    }
}
#[cfg(any(test, feature = "test-support"))]
pub fn configure(socket: &UdpSocket, requested: i32, stats: &mut Stats) -> io::Result<()> {
    configure_with(socket, requested, stats, Features::default())
}
pub fn configure_with(
    socket: &UdpSocket,
    requested: i32,
    stats: &mut Stats,
    features: Features,
) -> io::Result<()> {
    use crate::dataplane::Offload;
    let requested = page_scaled(requested);
    for (normal, force, out) in [
        (libc::SO_SNDBUF, libc::SO_SNDBUFFORCE, &mut stats.sndbuf),
        (libc::SO_RCVBUF, libc::SO_RCVBUFFORCE, &mut stats.rcvbuf),
    ] {
        if set(socket, libc::SOL_SOCKET, force, requested).is_err() {
            set(socket, libc::SOL_SOCKET, normal, requested)?;
        }
        *out = get_int(socket, libc::SOL_SOCKET, normal)?;
        if *out < requested {
            tracing::info!(
                option = normal,
                requested,
                got = *out,
                "socket buffer short"
            );
        }
    }
    // Best effort: some kernels and emulators lack it; drops are then uncounted.
    stats.rxq_ovfl = set(socket, libc::SOL_SOCKET, libc::SO_RXQ_OVFL, 1).is_ok();
    if !stats.rxq_ovfl {
        tracing::info!("SO_RXQ_OVFL unavailable; kernel receive drops will not be counted");
    }
    // Best effort: without it the receive queue delay is unknown and never shed.
    if features.timestamps {
        let _ = set(socket, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1);
    }
    if features.offload == Offload::Off {
        return Ok(());
    }
    // UDP_SEGMENT size 0 is a no-op where supported; older kernels reject the option.
    probe_gso(socket);
    match set(socket, libc::IPPROTO_UDP, 104, 1) {
        Ok(()) => {
            // Linux 5.0-5.12 accept UDP_GRO but cannot read it back.
            stats.udp_gro = get_int(socket, libc::IPPROTO_UDP, 104)
                .ok()
                .is_none_or(|enabled| enabled == 1);
        }
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOPROTOOPT | libc::EINVAL | libc::EOPNOTSUPP)
            ) => {}
        Err(error) => return Err(error),
    }
    if stats.udp_gro && crate::control::GLOBAL.get() & crate::control::UDP_GRO_OFF != 0 {
        set_gro(socket, false)?;
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub mod tests {
    #![cfg_attr(not(test), allow(dead_code, clippy::wildcard_imports))]
    use super::*;

    #[test]
    fn the_underlay_family_blocks_the_other_family_at_egress()
    -> Result<(), std::net::AddrParseError> {
        use ermine_core::settings::UnderlayFamily;
        let v4: SocketAddr = "192.0.2.1:41641".parse()?;
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:41641".parse()?;
        let v6: SocketAddr = "[2001:db8::1]:41641".parse()?;
        let relay4 = crate::geneve::relay_addr(v4, 7, false);
        let relay6 = crate::geneve::relay_addr(v6, 7, false);
        let all = [v4, mapped, v6, relay4, relay6];
        let sent = |family| {
            let mut tx = Sender::new(Family::Dual);
            tx.blocked = blocked(family);
            let mut stats = Stats::default();
            for addr in all {
                tx.queue(&[1; 32], addr, &mut stats);
            }
            (tx.len(), stats.policy_drop)
        };
        assert_eq!(sent(UnderlayFamily::Any), (5, 0));
        assert_eq!(sent(UnderlayFamily::PreferIpv4), (5, 0));
        assert_eq!(sent(UnderlayFamily::Ipv6), (2, 3));
        assert_eq!(sent(UnderlayFamily::Ipv4), (3, 2));
        Ok(())
    }

    fn three_queued(gso: bool) -> io::Result<(UdpSocket, Sender, Stats)> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let mut tx = Sender::new(Family::V4);
        tx.gso = gso;
        let mut stats = Stats::default();
        for i in 0..3 {
            tx.queue(&[i; 32], socket.local_addr()?, &mut stats);
        }
        Ok((socket, tx, stats))
    }

    #[test]
    fn backpressure_retries_are_bounded_without_clock_progress() -> io::Result<()> {
        for errno in [libc::EAGAIN, libc::ENOBUFS] {
            let (socket, mut tx, mut stats) = three_queued(false)?;
            let now = Instant::now();
            let mut waits = 0;
            tx.flush_injected(
                &socket,
                Some(now + Duration::from_millis(2)),
                &mut stats,
                || true,
                || now,
                |_| waits += 1,
                |_| Err(io::Error::from_raw_os_error(errno)),
            );
            assert_eq!((stats.udp_send_calls, stats.udp_retry, waits), (6, 5, 5));
            assert_eq!((stats.udp_sent, stats.udp_unsent), (0, 3));
            assert!(tx.is_empty());
        }
        Ok(())
    }

    #[test]
    fn underlay_changes_drop_only_the_unsent_suffix() -> Result<(), Box<dyn std::error::Error>> {
        use std::cell::Cell;
        use std::sync::Arc;
        for failure in [
            None,
            Some(libc::EINTR),
            Some(libc::EAGAIN),
            Some(libc::ENOBUFS),
            Some(libc::EMSGSIZE),
            Some(libc::EOPNOTSUPP),
        ] {
            let gso = matches!(failure, Some(libc::EMSGSIZE | libc::EOPNOTSUPP));
            if gso && !kernel_gso() {
                continue;
            }
            let backpressure = matches!(failure, Some(libc::EAGAIN | libc::ENOBUFS));
            for changed in [true, false] {
                let socket = injected_socket()?;
                let addr = "127.0.0.1:9".parse()?;
                let route = injected_route(addr)?;
                let version = Cell::new(route.steering.version());
                let bound = Cell::new(version.get());
                let rebind = || {
                    version.set(version.get() + u32::from(changed));
                    bound.set(version.get());
                };
                let reads = Cell::new(0);
                let mut tx = Sender::new(Family::V4);
                tx.gso = gso;
                tx.table = Some(Arc::from([Arc::clone(&route)]));
                let mut stats = Stats::default();
                for size in [16, 32, 32] {
                    tx.queue(&[0; 32][..size], addr, &mut stats);
                }
                let mut calls = 0;
                let mut waits = 0;
                tx.flush_with(
                    &[],
                    &socket,
                    None,
                    &mut stats,
                    Some(&mut || bound.get() == version.get()),
                    || {
                        reads.set(reads.get() + 1);
                        version.get()
                    },
                    Instant::now,
                    |_, _, _| {
                        waits += 1;
                        rebind();
                    },
                    |target, messages| {
                        let count = messages.len();
                        assert_eq!(target.as_raw_fd(), route.socket.as_raw_fd());
                        calls += 1;
                        Some(match (calls, failure) {
                            (1, _) => {
                                if failure.is_none() {
                                    rebind();
                                }
                                Ok(1)
                            }
                            (2, Some(errno)) => {
                                if !backpressure {
                                    rebind();
                                }
                                Err(io::Error::from_raw_os_error(errno))
                            }
                            _ => Ok(count),
                        })
                    },
                );
                let attempts = if failure.is_none() { 1 } else { 2 };
                assert_eq!(calls, attempts + usize::from(!changed), "{failure:?}");
                assert_eq!(stats.udp_send_calls, calls as u64);
                assert_eq!(waits, usize::from(backpressure));
                assert_eq!(stats.udp_retry, u64::from(backpressure));
                assert_eq!(stats.udp_partial, 1);
                assert_eq!(reads.get(), 1 + calls + usize::from(changed));
                assert_eq!(stats.udp_sent, if changed { 1 } else { 3 });
                assert_eq!(stats.policy_drop, if changed { 2 } else { 0 });
                assert_eq!(stats.gso_fallback, u64::from(gso));
                assert_eq!(
                    u64::from(route.used.load(Ordering::Relaxed)),
                    stats.udp_sent
                );
                assert_eq!(stats.udp_unsent, 0);
                assert!(tx.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn policy_is_checked_after_batch_construction() -> io::Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let mut tx = Sender::new(Family::V4);
        let mut stats = Stats::default();
        tx.queue(&[0; 32], socket.local_addr()?, &mut stats);
        let mut checks = 0;
        tx.flush_injected(
            &socket,
            None,
            &mut stats,
            || {
                checks += 1;
                checks == 1
            },
            Instant::now,
            |_| {},
            |_| {
                panic!("invalid policy reached syscall");
            },
        );
        assert_eq!(stats.policy_drop, 1);
        assert_eq!(checks, 2);
        Ok(())
    }

    #[test]
    fn authorized_syscall_may_complete_after_policy_invalidation() -> io::Result<()> {
        use std::cell::Cell;
        let (socket, mut tx, mut stats) = three_queued(false)?;
        let valid = Cell::new(true);
        tx.flush_injected(
            &socket,
            None,
            &mut stats,
            || valid.get(),
            Instant::now,
            |_| {},
            |count| {
                valid.set(false);
                Ok(count)
            },
        );
        assert_eq!((stats.udp_sent, stats.policy_drop), (3, 0));
        Ok(())
    }

    #[test]
    fn policy_stops_partial_sends_and_retries() -> io::Result<()> {
        use std::cell::Cell;
        for failure in [
            None,
            Some(libc::EAGAIN),
            Some(libc::EINTR),
            Some(libc::EMSGSIZE),
        ] {
            let (socket, mut tx, mut stats) = three_queued(failure == Some(libc::EMSGSIZE))?;
            let valid = Cell::new(true);
            let mut calls = 0;
            tx.flush_injected(
                &socket,
                None,
                &mut stats,
                || valid.get(),
                Instant::now,
                |_| {},
                |count| {
                    calls += 1;
                    if calls == 1 {
                        valid.set(false);
                        failure.map_or(Ok(1), |errno| Err(io::Error::from_raw_os_error(errno)))
                    } else {
                        Ok(count)
                    }
                },
            );
            assert_eq!(calls, 1, "failure={failure:?}");
            assert_eq!(stats.policy_drop, if failure.is_none() { 2 } else { 3 });
            assert_eq!(stats.udp_sent, u64::from(failure.is_none()));
            assert!(tx.is_empty());
        }
        Ok(())
    }

    #[test]
    fn expiry_stops_partial_sends_and_retries() -> io::Result<()> {
        use std::cell::Cell;
        for failure in [
            None,
            Some(libc::EAGAIN),
            Some(libc::EINTR),
            Some(libc::EMSGSIZE),
        ] {
            let (socket, mut tx, mut stats) = three_queued(failure == Some(libc::EMSGSIZE))?;
            let start = Instant::now();
            let deadline = start + Duration::from_millis(1);
            let clock = Cell::new(start);
            let mut calls = 0;
            tx.flush_with(
                &[],
                &socket,
                Some(deadline),
                &mut stats,
                None,
                ermine_core::selection::socket_version,
                || clock.get(),
                |_, _, _| clock.set(deadline),
                |_, messages| {
                    let count = messages.len();
                    calls += 1;
                    if calls == 1 {
                        if failure != Some(libc::EAGAIN) {
                            clock.set(deadline);
                        }
                        Some(
                            failure.map_or(Ok(1), |errno| Err(io::Error::from_raw_os_error(errno))),
                        )
                    } else {
                        Some(Ok(count))
                    }
                },
            );
            assert_eq!(calls, 1, "failure={failure:?}");
            assert_eq!(stats.deadline_drop, if failure.is_none() { 2 } else { 3 });
            assert_eq!(stats.udp_sent, u64::from(failure.is_none()));
            assert!(tx.is_empty());
        }
        Ok(())
    }

    #[test]
    fn authorized_syscall_may_complete_after_expiry() -> io::Result<()> {
        use std::cell::Cell;
        let (socket, mut tx, mut stats) = three_queued(false)?;
        let start = Instant::now();
        let deadline = start + Duration::from_millis(1);
        let clock = Cell::new(start);
        tx.flush_with(
            &[],
            &socket,
            Some(deadline),
            &mut stats,
            None,
            ermine_core::selection::socket_version,
            || clock.get(),
            |_, _, _| {},
            |_, messages| {
                let count = messages.len();
                clock.set(deadline);
                Some(Ok(count))
            },
        );
        assert_eq!((stats.udp_sent, stats.deadline_drop), (3, 0));
        Ok(())
    }

    #[test]
    fn direct_receiver_rejects_owned_receive() -> io::Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        socket.send_to(b"packet", socket.local_addr()?)?;
        let error = Receiver::direct()
            .receive(&socket, &mut Stats::default())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        Ok(())
    }

    #[test]
    fn direct_batch_preserves_lengths_sources_and_timestamps()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut pairs = vec![(
            UdpSocket::bind("127.0.0.1:0")?,
            UdpSocket::bind("127.0.0.1:0")?,
        )];
        if let (Ok(a), Ok(b)) = (UdpSocket::bind("[::1]:0"), UdpSocket::bind("[::1]:0")) {
            pairs.push((a, b));
        }
        for (a, b) in pairs {
            let family = ermine_core::underlay::family_of(&a);
            let mut tx = Sender::new(family).limit(3);
            tx.gso = false;
            let mut stats = Stats::default();
            configure_with(
                &b,
                1 << 20,
                &mut stats,
                Features {
                    timestamps: true,
                    offload: crate::dataplane::Offload::Off,
                },
            )?;
            let before = crate::sojourn::wall_ns();
            for (value, len) in [(1, 1), (2, 127), (3, SLOT)] {
                tx.queue(&vec![value; len], b.local_addr()?, &mut stats);
            }
            tx.flush(&a, None, &mut stats);
            assert_eq!((stats.udp_sent, stats.udp_send_calls), (3, 1));
            let mut rx = Receiver::direct().limit(3);
            let mut buffers = [[0; SLOT]; 3];
            assert_eq!(
                rx.receive_into(&b, buffers.iter_mut().map(|b| &mut b[..]), &mut stats)?,
                3
            );
            let after = crate::sojourn::wall_ns();
            for (i, len) in [1, 127, SLOT].into_iter().enumerate() {
                assert_eq!(rx.message_len(i), len);
                assert_eq!(rx.meta(i), Some((a.local_addr()?, len)));
                assert!(buffers[i][..len].iter().all(|&b| usize::from(b) == i + 1));
                // Timestamps are optional on emulators and unsupported kernels.
                if rx.stamp(i) != 0 {
                    assert!((before..=after).contains(&rx.stamp(i)));
                }
            }
            assert_eq!(stats.udp_truncated + stats.malformed + stats.udp_unsent, 0);
        }
        Ok(())
    }

    #[test]
    fn retain_compacts_kept_datagrams() -> Result<(), Box<dyn std::error::Error>> {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0")?;
        receiver.set_read_timeout(Some(Duration::from_secs(10)))?;
        let to = receiver.local_addr()?;
        let (mut sender, mut stats) = (Sender::new(Family::V4), Stats::default());
        for (byte, len) in [(1, 10), (2, 20), (3, 30)] {
            sender.queue(&vec![byte; len], to, &mut stats);
        }
        sender.retain(|i| i != 1, &mut stats);
        assert_eq!((sender.len(), stats.policy_drop), (2, 1));
        sender.flush(&socket, None, &mut stats);
        let mut buffer = [0; 64];
        for (byte, len) in [(1, 10), (3, 30)] {
            assert_eq!(receiver.recv(&mut buffer)?, len);
            assert_eq!(buffer[..len], vec![byte; len][..]);
        }
        Ok(())
    }
    // qemu-user drops SO_TIMESTAMPNS control messages; real kernels deliver them.
    pub fn timestamps_delivered() -> bool {
        let probe = || -> Result<bool, Box<dyn std::error::Error>> {
            let a = UdpSocket::bind("127.0.0.1:0")?;
            let b = UdpSocket::bind("127.0.0.1:0")?;
            configure(&b, 65_536, &mut Stats::default())?;
            a.send_to(&[1; 8], b.local_addr()?)?;
            let mut rx = Receiver::new();
            for _ in 0..100 {
                if rx.receive(&b, &mut Stats::default()).unwrap_or(0) > 0 {
                    return Ok(rx.stamp(0) != 0);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(false)
        };
        let delivered = probe().unwrap_or(false);
        if !delivered {
            eprintln!("no SO_TIMESTAMPNS on received packets (emulator?); skipping");
        }
        delivered
    }
    #[test]
    fn receive_carries_kernel_timestamp() -> Result<(), Box<dyn std::error::Error>> {
        if !timestamps_delivered() {
            return Ok(());
        }
        let a = UdpSocket::bind("127.0.0.1:0")?;
        let b = UdpSocket::bind("127.0.0.1:0")?;
        let mut stats = Stats::default();
        configure(&b, 1_048_576, &mut stats)?;
        let before = crate::sojourn::wall_ns();
        a.send_to(&[1; 100], b.local_addr()?)?;
        let mut rx = Receiver::new();
        let mut n = 0;
        for _ in 0..100 {
            n = rx.receive(&b, &mut stats).unwrap_or(0);
            if n > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let after = crate::sojourn::wall_ns();
        assert_eq!(n, 1);
        assert!((before..=after).contains(&rx.stamp(0)));
        Ok(())
    }
    #[test]
    fn batch_limits_cap_sender_and_receiver() -> Result<(), Box<dyn std::error::Error>> {
        let mut stats = Stats::default();
        let mut tx = Sender::new(Family::V4).limit(32);
        for _ in 0..40 {
            tx.queue(&[1; 10], SocketAddr::from(([127, 0, 0, 1], 9)), &mut stats);
        }
        assert_eq!((tx.len(), tx.room(), stats.udp_unsent), (32, 0, 8));
        assert_eq!(Sender::new(Family::V4).limit(1000).room(), BATCH);
        assert_eq!(Receiver::without_gro().limit(32).capacity(), 32);
        assert_eq!(Receiver::new().limit(48).capacity(), RX);
        assert_eq!(Receiver::new().limit(4).capacity(), 4);
        let a = UdpSocket::bind("127.0.0.1:0")?;
        let b = UdpSocket::bind("127.0.0.1:0")?;
        configure(&b, 1_048_576, &mut stats)?;
        for _ in 0..40 {
            a.send_to(&[1; 100], b.local_addr()?)?;
        }
        let mut rx = Receiver::without_gro().limit(32);
        let mut got = 0;
        for _ in 0..100 {
            let n = rx.receive(&b, &mut stats).unwrap_or(0);
            assert!(n <= 32);
            got += n;
            if got == 40 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(got, 40);
        Ok(())
    }
    #[test]
    fn offload_and_timestamp_features() -> Result<(), Box<dyn std::error::Error>> {
        use crate::dataplane::Offload;
        let a = UdpSocket::bind("127.0.0.1:0")?;
        let b = UdpSocket::bind("127.0.0.1:0")?;
        let mut off = Stats::default();
        let features = Features {
            timestamps: false,
            offload: Offload::Off,
        };
        configure_with(&b, 1_048_576, &mut off, features)?;
        assert!(!off.udp_gro);
        a.send_to(&[1; 100], b.local_addr()?)?;
        let mut rx = Receiver::without_gro();
        let mut n = 0;
        for _ in 0..100 {
            n = rx.receive(&b, &mut off).unwrap_or(0);
            if n > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!((n, rx.stamp(0)), (1, 0));
        Ok(())
    }
    #[test]
    fn dual_stack_sender_and_receiver() -> Result<(), Box<dyn std::error::Error>> {
        let (a, family) = ermine_core::underlay::open(0)?;
        let (b, _) = ermine_core::underlay::open(0)?;
        let port = b.local_addr()?.port();
        let mut targets = vec![SocketAddr::from(([127, 0, 0, 1], port))];
        if family == Family::Dual && UdpSocket::bind("[::1]:0").is_ok() {
            targets.push(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
        }
        let mut stats = Stats::default();
        configure(&b, 1_048_576, &mut stats)?;
        for gso in [false, true] {
            let mut tx = Sender::new(family);
            tx.gso = gso;
            for target in &targets {
                for i in 0..8 {
                    tx.queue(&[i; 100], *target, &mut stats);
                }
            }
            tx.flush(&a, None, &mut stats);
            let mut rx = Receiver::new();
            let mut seen = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(10);
            while seen.len() < 8 * targets.len() && Instant::now() < deadline {
                let Ok(n) = rx.receive(&b, &mut stats) else {
                    continue;
                };
                for i in 0..n {
                    let (bytes, from, segment) = rx.packet(i).ok_or("packet")?;
                    assert_eq!(from.port(), a.local_addr()?.port());
                    assert_eq!(from.is_ipv4(), from.ip() == Ipv4Addr::LOCALHOST);
                    for part in bytes.chunks(segment) {
                        seen.push((from.is_ipv4(), part[0]));
                    }
                }
            }
            assert_eq!(seen.len(), 8 * targets.len());
        }
        let mut v4 = Sender::new(Family::V4);
        let errors = stats.udp_error;
        v4.queue(&[1], SocketAddr::from((Ipv6Addr::LOCALHOST, 1)), &mut stats);
        assert!(v4.is_empty());
        assert_eq!(stats.udp_error, errors);
        v4.queue(&[1], "[::ffff:127.0.0.1]:1".parse()?, &mut stats);
        assert!(!v4.is_empty());
        Ok(())
    }
    #[test]
    fn control_switch_turns_udp_gso_off_between_flushes() -> io::Result<()> {
        use crate::control::{Flags, UDP_GSO_OFF};
        static FLAGS: Flags = Flags::new();
        let a = UdpSocket::bind("127.0.0.1:0")?;
        let b = UdpSocket::bind("127.0.0.1:0")?;
        let mut tx = Sender::new(Family::V4).with_flags(&FLAGS);
        let mut stats = Stats::default();
        let send = |tx: &mut Sender, stats: &mut Stats| -> io::Result<()> {
            for i in 0..8 {
                tx.queue(&[i; 100], b.local_addr()?, stats);
            }
            tx.flush(&a, None, stats);
            Ok(())
        };
        send(&mut tx, &mut stats)?;
        if kernel_gso() {
            assert_eq!(stats.udp_gso_segments[4], 1, "{:?}", stats.udp_gso_segments);
        }
        stats = Stats::default();
        FLAGS.set(UDP_GSO_OFF);
        send(&mut tx, &mut stats)?;
        assert_eq!(stats.udp_sent, 8);
        assert_eq!(
            (stats.udp_gso_segments[1], stats.udp_gso_segments[4]),
            (8, 0)
        );
        stats = Stats::default();
        FLAGS.set(0);
        send(&mut tx, &mut stats)?;
        assert_eq!(stats.udp_gso_segments[1] == 8, !kernel_gso());
        Ok(())
    }
    #[test]
    fn control_switch_never_sends_equal_length_gso_batches() -> io::Result<()> {
        use crate::control::{Flags, NEVER_GSO_EQUAL_TAIL};
        static FLAGS: Flags = Flags::new();
        FLAGS.set(NEVER_GSO_EQUAL_TAIL);
        let a = UdpSocket::bind("127.0.0.1:0")?;
        let b = UdpSocket::bind("127.0.0.1:0")?;
        let mut tx = Sender::new(Family::V4).with_flags(&FLAGS);
        let mut stats = Stats::default();
        let mut send = |sizes: &[usize], stats: &mut Stats| -> io::Result<()> {
            for &size in sizes {
                tx.queue(&vec![7; size], b.local_addr()?, stats);
            }
            tx.flush(&a, None, stats);
            Ok(())
        };
        send(&[100; 8], &mut stats)?;
        assert_eq!((stats.udp_sent, stats.udp_gso_segments[1]), (8, 8));
        stats = Stats::default();
        send(&[100, 100, 100, 100, 100, 100, 100, 40], &mut stats)?;
        assert_eq!(stats.udp_sent, 8);
        assert_eq!(stats.udp_gso_segments[4] == 1, kernel_gso());
        Ok(())
    }
    #[test]
    fn udp_gro_switch_follows_the_option() -> io::Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let mut stats = Stats::default();
        configure(&socket, 1_048_576, &mut stats)?;
        if stats.udp_gro {
            set_gro(&socket, false)?;
            assert_eq!(get_int(&socket, libc::IPPROTO_UDP, 104)?, 0);
            set_gro(&socket, true)?;
            assert_eq!(get_int(&socket, libc::IPPROTO_UDP, 104)?, 1);
        }
        Ok(())
    }
    #[test]
    fn loopback_gso_and_plain_batches() -> io::Result<()> {
        for gso in [false, true] {
            let a = UdpSocket::bind("127.0.0.1:0")?;
            let b = UdpSocket::bind("127.0.0.1:0")?;
            b.set_read_timeout(Some(Duration::from_secs(10)))?;
            let mut tx = Sender::new(Family::V4);
            tx.gso = gso;
            let mut stats = Stats::default();
            for i in 0..20 {
                tx.queue(&[i; 100], b.local_addr()?, &mut stats);
            }
            tx.queue(&[20; 9], b.local_addr()?, &mut stats);
            tx.flush(&a, None, &mut stats);
            assert_eq!(stats.udp_sent, 21);
            let mut buf = [0; 128];
            for i in 0..21 {
                let n = b.recv(&mut buf)?;
                assert_eq!(buf[..n], vec![i; if i == 20 { 9 } else { 100 }]);
            }
        }
        Ok(())
    }
    #[test]
    fn borrowed_datagrams_send_in_place_with_owned_and_geneve() -> io::Result<()> {
        let (a, family) = ermine_core::underlay::open(0)?;
        let (b, _) = ermine_core::underlay::open(0)?;
        b.set_read_timeout(Some(Duration::from_secs(10)))?;
        let target = SocketAddr::from(([127, 0, 0, 1], b.local_addr()?.port()));
        let relay = crate::geneve::relay_addr(target, 9, false);
        let payloads: Vec<Vec<u8>> = (0..12).map(|i| vec![i; 100]).collect();
        let arena = payloads.concat();
        for gso in [false, true] {
            let mut tx = Sender::new(family);
            tx.gso = gso;
            let mut stats = Stats::default();
            let queue_ref = |tx: &mut Sender, i: usize, to, stats: &mut Stats| {
                tx.queue_ref(&arena, i * 100..i * 100 + 100, to, stats);
            };
            queue_ref(&mut tx, 0, target, &mut stats);
            tx.queue(&payloads[1], target, &mut stats);
            queue_ref(&mut tx, 2, target, &mut stats);
            queue_ref(&mut tx, 2, target, &mut stats);
            tx.queue(&payloads[3], target, &mut stats);
            tx.queue(&payloads[4], target, &mut stats);
            queue_ref(&mut tx, 5, relay, &mut stats);
            assert!(tx.has_borrowed());
            tx.flush_checked(&arena, &a, None, &mut stats, || true);
            assert!(tx.is_empty() && !tx.has_borrowed());
            assert_eq!(stats.udp_sent, 7);
            let mut buf = [0; 256];
            for expect in [0, 1, 2, 2, 3, 4] {
                let n = b.recv(&mut buf)?;
                assert_eq!(buf[..n], payloads[expect][..], "gso={gso}");
            }
            let n = b.recv(&mut buf)?;
            let header = crate::geneve::HEADER;
            assert_eq!(n, header + 100);
            assert_eq!(buf[header..n], payloads[5][..]);
            assert_eq!(crate::geneve::parse(&buf[..n]).map(|p| p.0), Some(9));
        }
        Ok(())
    }
    #[test]
    fn retain_keeps_borrowed_datagrams_aligned() -> io::Result<()> {
        let (a, family) = ermine_core::underlay::open(0)?;
        let (b, _) = ermine_core::underlay::open(0)?;
        b.set_read_timeout(Some(Duration::from_secs(10)))?;
        let target = SocketAddr::from(([127, 0, 0, 1], b.local_addr()?.port()));
        let payloads: Vec<Vec<u8>> = (0..4).map(|i| vec![i; 50]).collect();
        let arena = payloads.concat();
        let mut tx = Sender::new(family);
        let mut stats = Stats::default();
        tx.queue(&payloads[0], target, &mut stats);
        tx.queue_ref(&arena, 50..100, target, &mut stats);
        tx.queue(&payloads[2], target, &mut stats);
        tx.queue_ref(&arena, 150..200, target, &mut stats);
        tx.retain(|i| i % 2 == 1, &mut stats);
        tx.flush_checked(&arena, &a, None, &mut stats, || true);
        let mut buf = [0; 64];
        for expect in [1, 3] {
            let n = b.recv(&mut buf)?;
            assert_eq!(buf[..n], payloads[expect][..]);
        }
        assert_eq!(stats.policy_drop, 2);
        Ok(())
    }
    #[test]
    fn gso_probe_matches_the_kernel_version() -> io::Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        configure(&socket, 65536, &mut Stats::default())?;
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
        let mut parts = release.split(['.', '-']).map(str::parse::<u32>);
        let version = (parts.next(), parts.next());
        let (Some(Ok(major)), Some(Ok(minor))) = version else {
            panic!("kernel release {release}");
        };
        assert_eq!(
            KERNEL_GSO.load(Ordering::Relaxed),
            (major, minor) >= (4, 18)
        );
        Ok(())
    }
    #[test]
    fn gso_errors_fall_back_per_group_or_after_repeats() {
        assert_eq!(gso_failure(Some(libc::EMSGSIZE)), GsoFailure::Group);
        assert_eq!(gso_failure(Some(libc::EINVAL)), GsoFailure::Group);
        assert_eq!(gso_failure(Some(libc::EIO)), GsoFailure::Kernel);
        assert_eq!(gso_failure(Some(libc::ENETUNREACH)), GsoFailure::None);
    }
    #[test]
    fn gso_failure_is_per_destination_bounded_and_expires() -> Result<(), Box<dyn std::error::Error>>
    {
        let blocked =
            |tx: &Sender, i: usize| tx.gso_bad_any && gso_bad(&tx.gso_bad, &tx.addresses[i]);
        let mut tx = Sender::new(Family::V4);
        let mut stats = Stats::default();
        tx.queue(&[0; 100], "127.0.0.1:9".parse()?, &mut stats);
        tx.queue(&[0; 100], "127.0.0.2:9".parse()?, &mut stats);
        let now = Instant::now();
        assert!(!tx.gso_bad_any);
        tx.block_gso(0, now + Duration::from_secs(1));
        assert!(tx.gso_bad_any);
        assert!(blocked(&tx, 0));
        assert!(!blocked(&tx, 1));
        for i in 0..20 {
            tx.block_gso(1, now + Duration::from_secs(i));
        }
        assert!(tx.gso_bad.iter().flatten().count() <= GSO_BAD);
        for entry in &mut tx.gso_bad {
            *entry = entry.map(|(address, _)| (address, now));
        }
        tx.gso_retry = Some(now);
        tx.expire_gso();
        assert!(!tx.gso_bad_any);
        assert!(!blocked(&tx, 0) && !blocked(&tx, 1));
        assert!(tx.gso_retry.is_none());
        Ok(())
    }

    pub fn injected_socket() -> io::Result<UdpSocket> {
        Ok(UdpSocket::from(std::os::fd::OwnedFd::from(
            std::fs::File::open("/dev/null")?,
        )))
    }

    pub fn injected_route(
        addr: SocketAddr,
    ) -> Result<std::sync::Arc<crate::routes::Route>, Box<dyn std::error::Error>> {
        Ok(std::sync::Arc::new(crate::routes::Route::new(
            addr,
            route_key(addr, Family::V4).ok_or("route key")?,
            injected_socket()?,
            ermine_core::underlay::steering(),
        )))
    }

    #[test]
    #[allow(clippy::unnecessary_cast)] // msg_iovlen differs across libc targets.
    fn plain_builder_keeps_borrowed_geneve_and_partial_retry_suffixes()
    -> Result<(), Box<dyn std::error::Error>> {
        let socket = injected_socket()?;
        let target = "127.0.0.1:9".parse()?;
        let relay = crate::geneve::relay_addr(target, 9, false);
        let borrowed = [1; 20];
        let tunneled = [2; 30];
        let arena = [&borrowed[..], &tunneled[..]].concat();
        for family in [Family::V4, Family::Dual] {
            let mut tx = Sender::new(family);
            tx.gso = false;
            tx.counts.fill(usize::MAX);
            let mut stats = Stats::default();
            tx.queue(&[0; 10], target, &mut stats);
            tx.queue_ref(&arena, 0..20, target, &mut stats);
            tx.queue_ref(&arena, 20..50, relay, &mut stats);
            tx.queue(&[3; 40], target, &mut stats);
            let mut geneve =
                tx.bytes[tx.offsets[2]..tx.offsets[2] + crate::geneve::HEADER].to_vec();
            geneve.extend_from_slice(&tunneled);
            let expected = [vec![0; 10], borrowed.to_vec(), geneve, vec![3; 40]];
            let mut calls = 0;
            let mut waits = 0;
            tx.flush_with(
                &arena,
                &socket,
                None,
                &mut stats,
                None,
                || 0,
                Instant::now,
                |_, _, _| waits += 1,
                |_, messages| {
                    let count = messages.len();
                    let next = match calls {
                        0 => 0,
                        1..=3 => 1,
                        _ => 2,
                    };
                    for (message, expected) in messages.iter().zip(&expected[next..]) {
                        let h = &message.msg_hdr;
                        assert_eq!(h.msg_controllen, 0);
                        assert!(!h.msg_name.is_null());
                        let mut bytes = Vec::new();
                        // SAFETY: the message owns initialized iovecs into the queued buffers.
                        #[allow(unsafe_code)]
                        let vectors =
                            unsafe { std::slice::from_raw_parts(h.msg_iov, h.msg_iovlen as usize) };
                        for vector in vectors {
                            // SAFETY: every vector stays live through this transmit call.
                            #[allow(unsafe_code)]
                            bytes.extend_from_slice(unsafe {
                                std::slice::from_raw_parts(
                                    vector.iov_base.cast::<u8>(),
                                    vector.iov_len,
                                )
                            });
                        }
                        assert_eq!(&bytes, expected);
                    }
                    assert_eq!(count, expected.len() - next);
                    calls += 1;
                    Some(match calls {
                        1 => Ok(1),
                        2 => Err(io::Error::from_raw_os_error(libc::EAGAIN)),
                        3 => Err(io::Error::from_raw_os_error(libc::EINTR)),
                        4 => Err(io::Error::from_raw_os_error(libc::EPERM)),
                        _ => Ok(count),
                    })
                },
            );
            assert_eq!((calls, waits, stats.udp_partial), (5, 1, 1));
            assert_eq!(
                (stats.udp_sent, stats.udp_unsent, stats.udp_error),
                (3, 1, 1)
            );
            assert_eq!(stats.udp_gso_segments[1], 3);
            assert_eq!(tx.counts, [usize::MAX; BATCH]);
        }
        Ok(())
    }

    fn two_groups(tx: &mut Sender, stats: &mut Stats) -> Result<(), std::net::AddrParseError> {
        for to in ["127.0.0.1:9", "127.0.0.2:9"] {
            for _ in 0..4 {
                tx.queue(&[0; 100], to.parse()?, stats);
            }
        }
        Ok(())
    }

    #[test]
    fn cooldown_applies_to_the_rest_of_the_same_flush() -> Result<(), Box<dyn std::error::Error>> {
        if !kernel_gso() {
            return Ok(());
        }
        let socket = injected_socket()?;
        let mut tx = Sender::new(Family::V4);
        tx.gso_strikes = GSO_STRIKES - 1;
        let mut stats = Stats::default();
        two_groups(&mut tx, &mut stats)?;
        let mut calls = Vec::new();
        tx.flush_injected(
            &socket,
            None,
            &mut stats,
            || true,
            Instant::now,
            |_| {},
            |count| {
                calls.push(count);
                if calls.len() == 1 {
                    Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
                } else {
                    Ok(count)
                }
            },
        );
        assert!(tx.gso_retry.is_some());
        assert_eq!(calls, [2, 8]);
        assert_eq!((stats.udp_sent, stats.udp_gso_segments[1]), (8, 8));
        Ok(())
    }

    #[test]
    fn configured_off_survives_cooldown_expiry() -> Result<(), Box<dyn std::error::Error>> {
        let socket = injected_socket()?;
        let mut tx = Sender::new(Family::V4);
        tx.gso = false;
        tx.gso_retry = Some(Instant::now());
        let mut stats = Stats::default();
        two_groups(&mut tx, &mut stats)?;
        tx.flush_injected(&socket, None, &mut stats, || true, Instant::now, |_| {}, Ok);
        assert!(tx.gso_retry.is_none() && !tx.gso);
        assert_eq!(stats.udp_gso_segments[1], 8);
        Ok(())
    }

    #[test]
    fn partial_gso_sends_count_only_the_accepted_datagrams()
    -> Result<(), Box<dyn std::error::Error>> {
        if !kernel_gso() {
            return Ok(());
        }
        let socket = injected_socket()?;
        let mut tx = Sender::new(Family::V4);
        let mut stats = Stats::default();
        two_groups(&mut tx, &mut stats)?;
        let mut calls = Vec::new();
        tx.flush_injected(
            &socket,
            None,
            &mut stats,
            || true,
            Instant::now,
            |_| {},
            |count| {
                calls.push(count);
                match calls.len() {
                    1 => Ok(1),
                    2 => Err(io::Error::from_raw_os_error(libc::EMSGSIZE)),
                    3 => Ok(2),
                    _ => Ok(count),
                }
            },
        );
        assert_eq!(calls, [2, 1, 4, 2]);
        assert_eq!(
            (stats.udp_sent, stats.udp_unsent, stats.udp_partial),
            (8, 0, 2)
        );
        assert_eq!(stats.gso_fallback, 1);
        assert!(tx.is_empty());
        Ok(())
    }

    #[test]
    fn zero_and_overlong_replies_fail_closed() -> io::Result<()> {
        for reply in [0, 99] {
            let socket = injected_socket()?;
            let mut tx = Sender::new(Family::V4);
            let mut stats = Stats::default();
            for i in 0..3 {
                tx.queue(
                    &[i; 32],
                    "127.0.0.1:9".parse().map_err(io::Error::other)?,
                    &mut stats,
                );
            }
            tx.flush_injected(
                &socket,
                None,
                &mut stats,
                || true,
                Instant::now,
                |_| {},
                |_| Ok(reply),
            );
            assert_eq!(
                (stats.udp_sent, stats.udp_unsent, stats.udp_send_calls),
                (0, 3, 1)
            );
            assert!(tx.is_empty());
        }
        Ok(())
    }

    #[test]
    fn partial_send_never_repeats_successful_prefix() -> io::Result<()> {
        let a = UdpSocket::bind("127.0.0.1:0")?;
        let b = UdpSocket::bind("127.0.0.1:0")?;
        b.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut tx = Sender::new(Family::V4);
        let mut stats = Stats::default();
        for n in 0..2 {
            tx.queue(&[n; 100], b.local_addr()?, &mut stats);
        }
        tx.queue(&[9; 100], SocketAddr::from(([127, 0, 0, 1], 0)), &mut stats);
        tx.queue(&[3; 100], b.local_addr()?, &mut stats);
        let gso = tx.gso && KERNEL_GSO.load(Ordering::Relaxed);
        tx.flush(&a, None, &mut stats);
        assert_eq!(stats.udp_sent, 3);
        assert_eq!(stats.udp_unsent, 1);
        assert_eq!(stats.udp_error, 1);
        assert_eq!(stats.gso_fallback, 0);
        assert_eq!(tx.gso && tx.gso_retry.is_none() && kernel_gso(), gso);
        let mut out = [0; 100];
        for n in [0, 1, 3] {
            assert_eq!(b.recv(&mut out)?, 100);
            assert_eq!(out, [n; 100]);
        }
        b.set_read_timeout(Some(Duration::from_millis(20)))?;
        assert!(b.recv(&mut out).is_err());
        Ok(())
    }

    #[test]
    fn receive_truncation_and_gro() -> io::Result<()> {
        let a = UdpSocket::bind("127.0.0.1:0")?;
        let b = UdpSocket::bind("127.0.0.1:0")?;
        let mut stats = Stats::default();
        configure(&b, 65536, &mut stats)?;
        let mut tx = Sender::new(Family::V4);
        for i in 0..3 {
            tx.queue(&[i; 100], b.local_addr()?, &mut stats);
        }
        tx.flush(&a, None, &mut stats);
        let mut rx = Receiver::new();
        let n = rx.receive(&b, &mut stats)?;
        let mut packets = 0;
        for i in 0..n {
            if let Some((b, _, size)) = rx.packet(i) {
                packets += b.len().div_ceil(size);
            }
        }
        assert_eq!(packets, 3);
        rx.messages[0].msg_hdr.msg_flags |= libc::MSG_TRUNC;
        assert!(rx.decode(0, &mut stats).is_none());
        assert_eq!(stats.udp_truncated, 1);
        Ok(())
    }
    #[test]
    fn a_receive_leaves_nothing_for_the_next_socket() -> io::Result<()> {
        let mut stats = Stats::default();
        let mut rx = Receiver::without_gro();
        let (a, b) = (
            UdpSocket::bind("127.0.0.1:0")?,
            UdpSocket::bind("127.0.0.1:0")?,
        );
        for _ in 0..3 {
            a.send_to(&[1; 100], b.local_addr()?)?;
        }
        assert_eq!(rx.receive(&b, &mut stats)?, 3);
        assert!(rx.receive(&b, &mut stats).is_err());
        // A longer address when the host has IPv6.
        let host = if UdpSocket::bind("[::1]:0").is_ok() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let (a, b) = (UdpSocket::bind(host)?, UdpSocket::bind(host)?);
        a.send_to(&[2; 50], b.local_addr()?)?;
        assert_eq!(rx.receive(&b, &mut stats)?, 1);
        assert_eq!(rx.meta(0), Some((a.local_addr()?, 50)));
        assert_eq!((rx.message_len(0), rx.message_len(1)), (50, 0));
        assert_eq!(stats.malformed + stats.udp_truncated, 0);
        Ok(())
    }
    #[test]
    fn full_gso_group_and_sixteen_receive_slots() -> io::Result<()> {
        for gso in [false, true] {
            let a = UdpSocket::bind("127.0.0.1:0")?;
            let b = UdpSocket::bind("127.0.0.1:0")?;
            let mut stats = Stats::default();
            configure(&b, 1_048_576, &mut stats)?;
            let mut tx = Sender::new(Family::V4);
            tx.gso = gso;
            for i in 0..64 {
                tx.queue(&[i; 1000], b.local_addr()?, &mut stats);
            }
            tx.flush(&a, None, &mut stats);
            assert_eq!(stats.udp_sent, 64);
            let mut rx = Receiver::new();
            let mut received = 0;
            while received < 64 {
                let n = rx.receive(&b, &mut stats)?;
                assert!(n > 0);
                if !gso {
                    assert_eq!(n, RX);
                }
                for i in 0..n {
                    let (bytes, _, segment) =
                        rx.packet(i).ok_or_else(|| io::Error::other("packet"))?;
                    for packet in bytes.chunks(segment) {
                        assert_eq!(packet, [received; 1000]);
                        received += 1;
                    }
                }
            }
            if gso && tx.gso && stats.udp_gro {
                assert_eq!(stats.udp_gso_segments[7], 1);
                assert_eq!(stats.udp_gro_segments[7], 1);
            }
            assert_eq!(
                stats.udp_kernel_drop + stats.udp_truncated + stats.udp_unsent,
                0
            );
        }
        Ok(())
    }

    fn route_errors(errnos: &[i32]) -> Result<(bool, usize), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        let socket = injected_socket()?;
        let addr = "127.0.0.1:9".parse()?;
        let route = injected_route(addr)?;
        let mut tx = Sender::new(Family::V4);
        tx.gso = false;
        tx.table = Some(Arc::from([Arc::clone(&route)]));
        let mut stats = Stats::default();
        for _ in errnos {
            tx.queue(&[0; 32], addr, &mut stats);
        }
        let mut calls = 0;
        tx.flush_injected(
            &socket,
            None,
            &mut stats,
            || true,
            Instant::now,
            |_| {},
            |count| {
                calls += 1;
                match errnos[calls - 1] {
                    0 => Ok(count),
                    errno => Err(io::Error::from_raw_os_error(errno)),
                }
            },
        );
        Ok((route.failed.load(Ordering::Relaxed), calls))
    }

    #[test]
    fn per_datagram_errors_do_not_retire_a_route() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(route_errors(&[libc::EMSGSIZE, 0])?, (false, 2));
        assert_eq!(route_errors(&[libc::EMSGSIZE; 5])?, (false, 5));
        assert!(route_errors(&[libc::EINVAL, libc::EINVAL, libc::EINVAL])?.0);
        assert!(!route_errors(&[libc::EINVAL, 0, libc::EINVAL])?.0);
        assert!(!route_errors(&[libc::EINVAL, libc::EINVAL, 0, libc::EINVAL])?.0);
        for errno in [
            libc::ENETUNREACH,
            libc::EHOSTUNREACH,
            libc::ENETDOWN,
            libc::EHOSTDOWN,
            libc::EADDRNOTAVAIL,
            libc::EACCES,
        ] {
            assert_eq!(route_errors(&[errno, 0])?, (true, 2), "{errno}");
        }
        // Netfilter drops and a full conntrack table give per-datagram EPERM.
        assert!(route_errors(&[libc::EPERM; 3])?.0);
        assert!(!route_errors(&[libc::EPERM, 0, libc::EPERM])?.0);
        assert_eq!(route_errors(&[libc::EPERM, 0])?, (false, 2));
        assert_eq!(route_errors(&[libc::ECONNREFUSED, 0])?, (false, 2));
        Ok(())
    }

    #[test]
    fn load_reports_what_did_not_fit() -> Result<(), Box<dyn std::error::Error>> {
        let bytes = [7_u8; 32];
        let mut tx = Sender::new(Family::V4);
        let mut stats = Stats::default();
        tx.queue_ref(&bytes, 0..32, "127.0.0.1:9".parse()?, &mut stats);
        let mut one = Vec::new();
        assert!(tx.take_borrowed(&mut one));
        let many = vec![one[0]; tx.cap + 1];
        assert_eq!(tx.load(&many), 1);
        assert_eq!(tx.len, tx.cap);
        Ok(())
    }

    #[test]
    fn relayed_datagrams_move_to_another_sender() -> Result<(), Box<dyn std::error::Error>> {
        let (a, family) = ermine_core::underlay::open(0)?;
        let (b, _) = ermine_core::underlay::open(0)?;
        b.set_read_timeout(Some(Duration::from_secs(10)))?;
        let target = SocketAddr::from(([127, 0, 0, 1], b.local_addr()?.port()));
        let relay = crate::geneve::relay_addr(target, 9, false);
        let payloads: Vec<Vec<u8>> = (0..4).map(|i| vec![i; 60]).collect();
        let arena = payloads.concat();
        for gso in [false, true] {
            let mut tx = Sender::new(family);
            let mut stats = Stats::default();
            for (i, to) in [relay, target, relay, relay].into_iter().enumerate() {
                tx.queue_ref(&arena, i * 60..i * 60 + 60, to, &mut stats);
            }
            let mut out = Vec::new();
            assert!(tx.take_borrowed(&mut out));
            assert!(tx.is_empty() && tx.bytes.is_empty());
            let mut stage = Sender::new(family);
            stage.gso = gso;
            assert_eq!(stage.load(&out), 0);
            stage.flush_checked(&arena, &a, None, &mut stats, || true);
            assert_eq!(stats.udp_sent, 4);
            let header = crate::geneve::HEADER;
            let mut buf = [0; 256];
            for (payload, relayed) in payloads.iter().zip([true, false, true, true]) {
                let n = b.recv(&mut buf)?;
                let skip = if relayed { header } else { 0 };
                assert_eq!(buf[skip..n], payload[..], "gso={gso}");
                let vni = crate::geneve::parse(&buf[..n]).map(|p| p.0);
                assert_eq!(vni, relayed.then_some(9), "gso={gso}");
            }
        }
        let mut tx = Sender::new(family);
        let mut stats = Stats::default();
        tx.queue_ref(&arena, 0..60, relay, &mut stats);
        tx.queue(&payloads[1], target, &mut stats);
        assert!(!tx.take_borrowed(&mut Vec::new()));
        assert_eq!(tx.len(), 2);
        Ok(())
    }

    #[test]
    fn backpressure_waits_double_within_the_budget() -> io::Result<()> {
        for errno in [libc::EAGAIN, libc::ENOBUFS] {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            let mut tx = Sender::new(Family::V4);
            tx.gso = false;
            let mut stats = Stats::default();
            tx.queue(&[1; 32], socket.local_addr()?, &mut stats);
            let now = Instant::now();
            let mut waits = Vec::new();
            tx.flush_with(
                &[],
                &socket,
                None,
                &mut stats,
                None,
                || 0,
                || now,
                |_, attempt, sleep| waits.push((attempt, sleep)),
                |_, _| Some(Err(io::Error::from_raw_os_error(errno))),
            );
            let sleep = errno == libc::ENOBUFS;
            assert_eq!(
                waits,
                [(0, sleep), (1, sleep), (2, sleep), (3, sleep), (4, sleep)]
            );
            assert_eq!(wait_micros(4), 1600);
            assert_eq!(wait_micros(0), 100);
        }
        Ok(())
    }

    #[test]
    fn sleeping_waits_even_on_a_writable_socket() -> io::Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let start = Instant::now();
        wait_writable_for(&socket, 0, true);
        assert!(start.elapsed() >= Duration::from_micros(100));
        Ok(())
    }

    #[test]
    fn a_stuck_route_drops_only_its_own_run() -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        let socket = injected_socket()?;
        let addr = "127.0.0.1:9".parse()?;
        let route = injected_route(addr)?;
        let mut tx = Sender::new(Family::V4);
        tx.gso = false;
        tx.table = Some(Arc::from([Arc::clone(&route)]));
        let mut stats = Stats::default();
        for _ in 0..4 {
            tx.queue(&[0; 32], addr, &mut stats);
        }
        let other = "127.0.0.1:10".parse()?;
        for _ in 0..4 {
            tx.queue(&[0; 32], other, &mut stats);
        }
        let stuck = route.socket.as_raw_fd();
        tx.flush_with(
            &[],
            &socket,
            None,
            &mut stats,
            None,
            || route.steering.version(),
            Instant::now,
            |_, _, _| {},
            |target, messages| {
                let count = messages.len();
                Some(if target.as_raw_fd() == stuck {
                    Err(io::Error::from_raw_os_error(libc::EAGAIN))
                } else {
                    Ok(count)
                })
            },
        );
        assert_eq!(stats.udp_sent, 4);
        assert_eq!(stats.udp_backpressure_drop, 4);
        assert!(tx.is_empty());
        Ok(())
    }

    type Routed = (Sender, Vec<std::sync::Arc<crate::routes::Route>>);

    fn routed_sender(n: u16, per: usize) -> Result<Routed, Box<dyn std::error::Error>> {
        use std::sync::Arc;
        let mut routes = Vec::new();
        for i in 0..n {
            let addr: SocketAddr = format!("127.0.0.1:{}", 9 + i).parse()?;
            routes.push(injected_route(addr)?);
        }
        let mut tx = Sender::new(Family::V4);
        tx.gso = false;
        tx.table = Some(Arc::from(routes.clone()));
        let mut stats = Stats::default();
        for route in &routes {
            for _ in 0..per {
                tx.queue(&[0; 32], route.addr, &mut stats);
            }
        }
        Ok((tx, routes))
    }

    #[test]
    fn a_dropped_run_does_not_spend_the_next_targets_retries()
    -> Result<(), Box<dyn std::error::Error>> {
        let socket = injected_socket()?;
        let (mut tx, routes) = routed_sender(2, 2)?;
        let (stuck, flaky) = (routes[0].socket.as_raw_fd(), routes[1].socket.as_raw_fd());
        let mut stats = Stats::default();
        let mut flaky_calls = 0;
        tx.flush_with(
            &[],
            &socket,
            None,
            &mut stats,
            None,
            || routes[0].steering.version(),
            Instant::now,
            |_, _, _| {},
            |target, messages| {
                let count = messages.len();
                Some(if target.as_raw_fd() == stuck {
                    Err(io::Error::from_raw_os_error(libc::EAGAIN))
                } else {
                    assert_eq!(target.as_raw_fd(), flaky);
                    flaky_calls += 1;
                    if flaky_calls == 1 {
                        Err(io::Error::from_raw_os_error(libc::EAGAIN))
                    } else {
                        Ok(count)
                    }
                })
            },
        );
        assert_eq!((stats.udp_sent, stats.udp_backpressure_drop), (2, 2));
        Ok(())
    }

    #[test]
    fn waiting_per_flush_is_capped() -> Result<(), Box<dyn std::error::Error>> {
        let socket = injected_socket()?;
        let (mut tx, routes) = routed_sender(8, 2)?;
        let mut stats = Stats::default();
        let mut micros = 0;
        tx.flush_with(
            &[],
            &socket,
            None,
            &mut stats,
            None,
            || routes[0].steering.version(),
            Instant::now,
            |_, attempt, _| micros += wait_micros(attempt),
            |_, _| Some(Err(io::Error::from_raw_os_error(libc::EAGAIN))),
        );
        assert_eq!(stats.udp_backpressure_drop, 16);
        assert!((6000..=10_000 + 1600).contains(&micros), "{micros}");
        Ok(())
    }
}
