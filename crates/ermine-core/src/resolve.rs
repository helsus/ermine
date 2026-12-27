//! Underlay name resolution. With an exit node or the tunnel as main's default, unmarked resolver
//! traffic enters the tunnel, so A and AAAA queries go over marked UDP.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Prefix of an original line in the resolv.conf of `--accept-dns`.
pub const KEPT: &str = "#orig ";
const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SERVERS: usize = 3;
const MAX_ADDRESSES: usize = 16;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// Blocks: for threads, never runtime tasks, which await `lookup`.
#[cold]
pub fn resolve(host: &str, port: u16) -> io::Result<std::vec::IntoIter<SocketAddr>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    crate::rt::block_on(lookup(host, port, deadline))?.map(Vec::into_iter)
}

/// Fails with `Interrupted` once the underlay path it began on is retired.
#[cold]
pub async fn lookup(host: &str, port: u16, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
    let path = crate::selection::underlay_id();
    let interrupted = || io::Error::from(io::ErrorKind::Interrupted);
    if !path.is_current() {
        return Err(interrupted());
    }
    let ips = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![ip]
    } else {
        let chain = crate::lookups::lookup(host, system, servers, deadline);
        tokio::select! {
            biased;
            () = path.retired() => return Err(interrupted()),
            found = tokio::time::timeout_at(deadline.into(), chain) => {
                found.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??
            }
        }
    };
    if !path.is_current() {
        return Err(interrupted());
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// `lookup` for a connection with the socket mark `mark`: through the exit that carries it, if any.
pub async fn lookup_for(
    host: &str,
    port: u16,
    mark: u32,
    deadline: Instant,
) -> io::Result<Vec<SocketAddr>> {
    if mark == 0 && !crate::settings::exit_node() {
        return lookup(host, port, deadline).await;
    }
    let servers = crate::lookups::exit_servers().into_iter();
    let servers: Vec<_> = servers.map(|ip| SocketAddr::new(ip, 53)).collect();
    let left = crate::helper::remaining(deadline)?.min(TIMEOUT);
    let ips = query(host, &servers, left, Some(mark))
        .await
        .inspect_err(|e| tracing::warn!("dns: {host} through the exit: {e}"))?;
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

fn system(host: &str) -> io::Result<Vec<IpAddr>> {
    if !crate::settings::underlay_pinned() {
        crate::settings::refresh_name_servers();
    }
    system_with(
        host,
        crate::settings::marked_lookups(),
        crate::settings::underlay_restricted(),
        marked,
        |host| {
            Ok((host, 0)
                .to_socket_addrs()?
                .map(|a| a.ip())
                .collect::<Vec<_>>())
        },
    )
}

// Under an underlay restriction libc never runs: its queries would ignore the restriction.
fn system_with(
    host: &str,
    marked_needed: bool,
    restricted: bool,
    marked: impl FnOnce(&str) -> io::Result<Vec<IpAddr>>,
    libc: impl FnOnce(&str) -> io::Result<Vec<IpAddr>>,
) -> io::Result<Vec<IpAddr>> {
    if marked_needed || restricted {
        match marked(host) {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => tracing::warn!("dns: no addresses for {host} over the underlay"),
            Err(e) => tracing::warn!("dns: {host} over the underlay: {e}"),
        }
        if restricted {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no answer over the restricted underlay",
            ));
        }
    }
    libc(host)
}

// The resolv.conf servers over marked UDP, or the WAN ones while pinned or steered: a local
// proxy is unreachable from a socket bound to the WAN.
fn marked(host: &str) -> io::Result<Vec<IpAddr>> {
    let mut servers =
        std::fs::read_to_string(RESOLV_CONF).map_or_default(|text| nameservers(&text));
    if crate::settings::underlay_pinned() || crate::settings::underlay_steer() != 0 {
        let wan = crate::settings::name_servers();
        if !wan.is_empty() {
            servers = wan.into_iter().map(|ip| SocketAddr::new(ip, 53)).collect();
        }
    }
    let family = crate::settings::underlay_family();
    servers.retain(|s| family.allows(s.is_ipv6()));
    crate::rt::block_on(query(host, &servers, TIMEOUT, None))?
}

fn servers(host: String, ips: Vec<IpAddr>, deadline: Instant) -> crate::lookups::StepLookup {
    Box::pin(async move {
        let servers: Vec<_> = ips.iter().map(|&ip| SocketAddr::new(ip, 53)).collect();
        let left = crate::helper::remaining(deadline)?;
        query(&host, &servers, left, None).await
    })
}

// Those the host had before `--accept-dns`: Ermine itself cannot answer over the underlay.
fn nameservers(text: &str) -> Vec<SocketAddr> {
    let kept: Vec<_> = text.lines().filter_map(|l| l.strip_prefix(KEPT)).collect();
    let lines = if kept.is_empty() {
        text.lines().collect()
    } else {
        kept
    };
    let servers = lines.into_iter().filter_map(nameserver);
    servers.take(MAX_SERVERS).collect()
}

/// The server a line of resolv.conf names, with the link of a zone such as `fe80::1%eth0`.
pub fn nameserver(line: &str) -> Option<SocketAddr> {
    let mut words = line.split_whitespace();
    (words.next()? == "nameserver").then_some(())?;
    let word = words.next()?;
    let (ip, zone) = word.split_once('%').unwrap_or((word, ""));
    let mut server = SocketAddr::new(ip.parse().ok()?, 53);
    if let SocketAddr::V6(v6) = &mut server
        && !zone.is_empty()
    {
        let index = || std::fs::read_to_string(format!("/sys/class/net/{zone}/ifindex")).ok();
        let index = zone.parse().ok().or_else(|| index()?.trim().parse().ok());
        v6.set_scope_id(index?);
    }
    Some(server)
}

// A and AAAA from every server at once; the first answer per type wins. `exit` is the socket mark of
// an exit's policy, or 0 where the tunnel has the default route.
#[allow(clippy::too_many_lines)] // Bind, send, then collect.
async fn query(
    host: &str,
    servers: &[SocketAddr],
    timeout: Duration,
    exit: Option<u32>,
) -> io::Result<Vec<IpAddr>> {
    if servers.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no nameservers"));
    }
    if exit.is_none() && crate::settings::underlay_blocked() {
        return Err(crate::underlay::blocked());
    }
    let mut ids = [0u8; 4];
    ermine_crypto::random::fill(&mut ids).map_err(|_| io::Error::other("no randomness"))?;
    let ids = [
        u16::from_be_bytes([ids[0], ids[1]]),
        u16::from_be_bytes([ids[2], ids[3]]),
    ];
    let mut sockets = Vec::with_capacity(2);
    let mut socket_error = None;
    for v4 in [true, false] {
        if !servers.iter().any(|s| s.is_ipv4() == v4) {
            continue;
        }
        let bind: SocketAddr = if v4 {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = match UdpSocket::bind(bind) {
            Ok(socket) => socket,
            Err(error) => {
                socket_error = Some(error);
                continue;
            }
        };
        // Best effort only where nothing restricts the path: an unbound socket would not be.
        match exit {
            Some(0) => (),
            Some(mark) => crate::underlay::set_int(
                socket.as_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                mark.cast_signed(),
            )?,
            None => crate::underlay::mark(&socket)?,
        }
        socket.set_nonblocking(true)?;
        sockets.push((v4, socket));
    }
    let mut queries = [[0u8; 512]; 2];
    let mut lens = [0; 2];
    let mut reached = [0u64; 2];
    let mut sent = false;
    let mut send_error = None;
    for (slot, kind) in [TYPE_A, TYPE_AAAA].into_iter().enumerate() {
        lens[slot] = encode_query(&mut queries[slot], ids[slot], host, kind)?;
        for (j, server) in servers.iter().enumerate() {
            if let Some((_, socket)) = sockets.iter().find(|(v4, _)| *v4 == server.is_ipv4()) {
                match socket.send_to(&queries[slot][..lens[slot]], server) {
                    Ok(_) => {
                        sent = true;
                        reached[slot] |= server_bit(j);
                    }
                    Err(e) => send_error = Some(e),
                }
            }
        }
    }
    let queries = [&queries[0][..lens[0]], &queries[1][..lens[1]]];
    if !sent {
        return Err(send_error
            .or(socket_error)
            .unwrap_or_else(|| io::ErrorKind::NotConnected.into()));
    }
    let sockets = sockets
        .into_iter()
        .map(|(_, socket)| tokio::net::UdpSocket::from_std(socket))
        .collect::<io::Result<Vec<_>>>()?;
    let mut tracker = Tracker {
        reached,
        ..Tracker::default()
    };
    let mut buf = [0u8; 512];
    let mut found = Vec::new();
    let collect = async {
        while !tracker.answered.iter().all(|a| *a) {
            std::future::poll_fn(|cx| {
                let mut ready = std::task::Poll::Pending;
                for socket in &sockets {
                    if let std::task::Poll::Ready(result) = socket.poll_recv_ready(cx) {
                        ready = std::task::Poll::Ready(result);
                    }
                }
                ready
            })
            .await?;
            for socket in &sockets {
                drain_answers(
                    |buf| socket.try_recv_from(buf),
                    &mut buf,
                    servers,
                    &queries,
                    &mut tracker,
                    &mut found,
                );
            }
        }
        Ok::<(), io::Error>(())
    };
    if let Ok(Err(error)) = tokio::time::timeout(timeout, collect).await {
        return Err(error);
    }
    crate::small::sort_by_key(&mut found, IpAddr::is_ipv6);
    found.dedup();
    found.truncate(MAX_ADDRESSES);
    Ok(found)
}

fn server_bit(j: usize) -> u64 {
    u32::try_from(j)
        .ok()
        .and_then(|j| 1u64.checked_shl(j))
        .unwrap_or(0)
}

#[derive(Default)]
struct Tracker {
    reached: [u64; 2],
    negative: [u64; 2],
    positive: u64,
    answered: [bool; 2],
}

// A type is done on its first addresses, or once every server it reached denied it.
fn drain_answers(
    mut recv: impl FnMut(&mut [u8]) -> io::Result<(usize, SocketAddr)>,
    buf: &mut [u8],
    servers: &[SocketAddr],
    queries: &[&[u8]; 2],
    t: &mut Tracker,
    found: &mut Vec<IpAddr>,
) {
    for _ in 0..64 {
        let Ok((n, from)) = recv(buf) else { break };
        let Some(j) = servers.iter().position(|s| *s == from) else {
            continue;
        };
        for (slot, sent) in queries.iter().enumerate() {
            if t.answered[slot] {
                continue;
            }
            match answer(sent, &buf[..n]) {
                Answer::Addresses(ips) => {
                    t.positive |= server_bit(j);
                    t.answered[slot] = true;
                    found.extend(ips);
                }
                Answer::Negative => {
                    t.negative[slot] |= server_bit(j);
                    let reached = t.reached[slot];
                    t.answered[slot] = reached != 0 && t.negative[slot] & reached == reached;
                }
                Answer::Ignore => (),
            }
        }
        // A server with addresses that denies the other type ends it: a dead server must not hold
        // up a single-family name. Another server's denial proves nothing about this one's data.
        for slot in 0..2 {
            t.answered[slot] |= t.negative[slot] & t.positive != 0;
        }
    }
}

fn encode_query(buf: &mut [u8; 512], id: u16, host: &str, kind: u16) -> io::Result<usize> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, "invalid host name");
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return Err(bad());
    }
    buf[..12].copy_from_slice(&[0, 0, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    buf[..2].copy_from_slice(&id.to_be_bytes());
    let mut at = 12;
    for label in host.split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|n| (1..64).contains(n));
        let len = len.ok_or_else(bad)?;
        buf[at] = len;
        buf[at + 1..at + 1 + label.len()].copy_from_slice(label.as_bytes());
        at += 1 + label.len();
    }
    buf[at] = 0;
    buf[at + 1..at + 3].copy_from_slice(&kind.to_be_bytes());
    buf[at + 3..at + 5].copy_from_slice(&1u16.to_be_bytes());
    Ok(at + 5)
}

/// Looks `want` up while it returns a name, handing each answer to `found`; waits grow from
/// `every.min()` to `every.max()` after a success. With none wanted it waits for `wanted`.
pub async fn follow(
    want: impl Fn() -> Option<(String, u16)>,
    found: impl Fn(&(String, u16), Vec<SocketAddr>),
    wanted: &crate::rt::Signal,
    every: crate::backoff::Backoff,
) {
    let mut ok = every;
    let mut failed =
        crate::backoff::Backoff::new(every.min(), every.min().saturating_mul(4).min(every.max()));
    loop {
        let Some(name) = want() else {
            ok.reset();
            failed.reset();
            wanted.signaled().await;
            continue;
        };
        let timeout = every.min().saturating_mul(6);
        let delay = match lookup(&name.0, name.1, Instant::now() + timeout).await {
            Ok(addrs) => {
                found(&name, addrs);
                failed.reset();
                ok.step()
            }
            Err(_) => failed.step(),
        };
        tokio::time::sleep(delay).await;
    }
}

pub fn be16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]))
}

pub fn name_end(p: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..128 {
        let n = *p.get(at)?;
        at += 1;
        if n == 0 {
            return Some(at);
        }
        if n & 0xc0 == 0xc0 {
            let target = (usize::from(n & 63) << 8) | usize::from(*p.get(at)?);
            return (target < p.len()).then_some(at + 1);
        }
        if n > 63 {
            return None;
        }
        at += usize::from(n);
    }
    None
}

enum Answer {
    Addresses(Vec<IpAddr>),
    Negative,
    Ignore,
}

// Ignores an answer to another question (the name in any case), and a truncated one without
// addresses.
fn answer(sent: &[u8], msg: &[u8]) -> Answer {
    parse_answer(sent, msg).unwrap_or(Answer::Ignore)
}

fn parse_answer(sent: &[u8], msg: &[u8]) -> Option<Answer> {
    let word = |at: usize| be16(msg, at);
    if word(0)? != be16(sent, 0)? || msg.get(2)? & 0x80 == 0 || word(4)? != 1 {
        return None;
    }
    let mut at = name_end(msg, 12)? + 4;
    if !msg.get(12..at)?.eq_ignore_ascii_case(sent.get(12..at)?) {
        return None;
    }
    let rcode = msg.get(3)? & 0x0f;
    if rcode == 3 {
        return Some(Answer::Negative);
    }
    if rcode != 0 {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..word(6)? {
        at = name_end(msg, at)?;
        let (kind, class, len) = (word(at)?, word(at + 2)?, usize::from(word(at + 8)?));
        let data = msg.get(at + 10..at + 10 + len)?;
        at += 10 + len;
        match (kind, class, data.len()) {
            (TYPE_A, 1, 4) => out.push(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            (TYPE_AAAA, 1, 16) => out.push(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => (),
        }
    }
    let truncated = msg.get(2)? & 2 != 0;
    Some(match (out.is_empty(), truncated) {
        (false, _) => Answer::Addresses(out),
        (true, false) => Answer::Negative,
        (true, true) => Answer::Ignore,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[test]
    fn follow_waits_while_nothing_is_wanted() -> std::io::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let answers = std::sync::Mutex::new(Vec::new());
        let allowed = AtomicUsize::new(2);
        let count = || answers.lock().map_or(usize::MAX, |a| a.len());
        let want =
            || (count() < allowed.load(Ordering::Acquire)).then(|| ("localhost".to_owned(), 443));
        let found = |name: &(String, u16), addrs: Vec<SocketAddr>| {
            assert_eq!(name.0, "localhost");
            if let Ok(mut a) = answers.lock() {
                a.push(addrs);
            }
        };
        let wanted = crate::rt::Signal::new();
        let every =
            crate::backoff::Backoff::new(Duration::from_millis(5), Duration::from_millis(20));
        let until = |n: usize| async move {
            while count() < n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let driver = async {
            until(2).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(count(), 2);
            allowed.store(4, Ordering::Release);
            wanted.waker().wake();
            until(4).await;
        };
        crate::rt::block_on(async {
            tokio::select! {
                () = follow(want, found, &wanted, every) => {}
                done = tokio::time::timeout(Duration::from_secs(60), driver) => {
                    assert!(done.is_ok());
                }
            }
        })?;
        let answers = answers.into_inner().unwrap_or_default();
        assert_eq!(answers.len(), 4);
        assert!(
            answers
                .iter()
                .flatten()
                .all(|a| a.port() == 443 && a.ip().is_loopback())
        );
        Ok(())
    }

    #[test]
    fn malformed_names_are_rejected() {
        assert_eq!(name_end(&[3, b'w', b'w', b'w', 0], 0), Some(5));
        assert_eq!(name_end(&[0xc0, 0], 0), Some(2));
        assert_eq!(name_end(&[0x40, 0], 0), None);
        assert_eq!(name_end(&[0x80, 0], 0), None);
        assert_eq!(name_end(&[0xc0, 9], 0), None);
        let mut sent = [0u8; 512];
        let n = encode_query(&mut sent, 0x1234, "a", TYPE_A).expect("query");
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        msg.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        msg.extend_from_slice(&[0x40, 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        assert!(matches!(answer(&sent[..n], &msg), Answer::Ignore));
    }

    #[test]
    fn rejected_answers_have_a_drain_budget() {
        let mut reads = 0;
        let foreign = SocketAddr::from(([127, 0, 0, 1], 1));
        let mut found = Vec::new();
        let mut tracker = Tracker {
            reached: [1; 2],
            ..Tracker::default()
        };
        drain_answers(
            |_| {
                reads += 1;
                if reads > 192 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Ok((0, foreign))
            },
            &mut [0; 512],
            &[],
            &[&[], &[]],
            &mut tracker,
            &mut found,
        );
        assert_eq!(reads, 64);
        assert_eq!(tracker.answered, [false; 2]);
        assert_eq!(found, [] as [IpAddr; 0]);
    }

    #[test]
    fn a_restricted_underlay_never_falls_back_to_libc() {
        let unused = |_: &str| -> io::Result<Vec<IpAddr>> { panic!("libc ran") };
        let none = |_: &str| -> io::Result<Vec<IpAddr>> { Err(io::ErrorKind::NotFound.into()) };
        let found = |_: &str| -> io::Result<Vec<IpAddr>> { Ok(vec![IpAddr::from([192, 0, 2, 7])]) };
        assert!(system_with("control.example", false, true, none, unused).is_err());
        assert!(system_with("control.example", true, true, none, unused).is_err());
        assert_eq!(
            system_with("control.example", false, true, found, unused).ok(),
            Some(vec![IpAddr::from([192, 0, 2, 7])])
        );
        assert!(system_with("control.example", true, false, none, found).is_ok());
        let marked_unused = |_: &str| -> io::Result<Vec<IpAddr>> { panic!("marked ran") };
        assert!(system_with("control.example", false, false, marked_unused, found).is_ok());
    }

    #[test]
    fn resolv_conf_servers() {
        let text = "# x\nsearch lan\nnameserver 192.168.1.1\nnameserver fe80::1%lo\n\
                    nameserver ::1\nnameserver 10.0.0.1\nnameserver bad\n";
        let servers = nameservers(text);
        assert_eq!(servers.len(), 3);
        assert_eq!(servers[0], "192.168.1.1:53".parse().unwrap());
        assert_eq!(servers[1].ip(), "fe80::1".parse::<IpAddr>().unwrap());
        assert_eq!(
            nameserver("nameserver fe80::1%lo"),
            "[fe80::1%1]:53".parse().ok()
        );
    }

    #[test]
    fn the_underlay_asks_the_servers_from_before_accept_dns() {
        let text = "nameserver 100.100.100.100\n#orig # x\n#orig nameserver 192.0.2.1\n";
        assert_eq!(nameservers(text), ["192.0.2.1:53".parse().unwrap()]);
    }

    #[test]
    fn lookup_against_local_server() -> Result<()> {
        let server = UdpSocket::bind("127.0.0.1:0")?;
        let addr = server.local_addr()?;
        let worker = std::thread::spawn(move || -> Option<()> {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, from) = server.recv_from(&mut buf).ok()?;
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                let aaaa = u16::from_be_bytes([reply[n - 4], reply[n - 3]]) == TYPE_AAAA;
                if aaaa {
                    reply[3] = 3;
                } else {
                    reply[7] = 2;
                    reply.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 3, 1, b'x', 0]);
                    reply.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7,
                    ]);
                }
                server.send_to(&reply, from).ok()?;
            }
            Some(())
        });
        let ips = crate::rt::block_on(query(
            "control.example",
            &[addr],
            Duration::from_secs(10),
            Some(0),
        ))??;
        assert_eq!(ips, vec![IpAddr::from([192, 0, 2, 7])]);
        assert_eq!(worker.join().ok().flatten(), Some(()));
        Ok(())
    }

    const EXIT_INNER: &str = "ERMINE_EXIT_LOOKUP_NETNS_TEST";

    #[test]
    fn a_lookup_for_an_exit_carries_its_mark() -> Result<()> {
        if std::env::var_os(EXIT_INNER).is_none() {
            crate::testing::in_user_namespace(
                "resolve::tests::a_lookup_for_an_exit_carries_its_mark",
                EXIT_INNER,
                "1",
                "exit lookup namespace test",
            )?;
            return Ok(());
        }
        // Only packets with mark 7 leave.
        for line in [
            "link set lo up",
            "rule add pref 100 lookup local",
            "rule del pref 0",
            "rule add pref 10 not fwmark 7 unreachable",
        ] {
            let status = std::process::Command::new("ip")
                .args(line.split(' '))
                .status();
            if !status.is_ok_and(|s| s.success()) {
                eprintln!("skipping exit lookup test: ip {line}");
                return Ok(());
            }
        }
        let server = UdpSocket::bind("127.0.0.1:53")?;
        crate::underlay::set_int(server.as_fd(), libc::SOL_SOCKET, libc::SO_MARK, 7)?;
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = server.recv_from(&mut buf) {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                reply[7] = 1;
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
                let _ = server.send_to(&reply, from);
            }
        });
        crate::lookups::configure(
            &std::env::temp_dir().join("ermine-no-such-state"),
            crate::lookups::Options {
                bootstrap_dns: vec![Ipv4Addr::LOCALHOST.into()],
                no_fallback: true,
                ..crate::lookups::Options::default()
            },
        );
        let ask = |mark| {
            let deadline = Instant::now() + Duration::from_secs(10);
            crate::rt::block_on(lookup_for("doh.example", 443, mark, deadline))
        };
        assert_eq!(ask(7)??, ["192.0.2.7:443".parse()?]);
        assert!(ask(8)?.is_err());
        // With an exit node but no mark: not over the underlay either.
        let underlay = format!(
            "rule add pref 9 fwmark {} unreachable",
            crate::instance::mark()
        );
        for line in ["rule del pref 10", underlay.as_str()] {
            let status = std::process::Command::new("ip")
                .args(line.split(' '))
                .status()?;
            assert!(status.success(), "{line}");
        }
        crate::settings::set_policy(true, true, true);
        assert_eq!(ask(0)??, ["192.0.2.7:443".parse()?]);
        Ok(())
    }

    #[test]
    fn unsendable_servers_fail_without_the_timeout() {
        let start = Instant::now();
        let servers = ["255.255.255.255:53".parse().unwrap()];
        let error = crate::rt::block_on(query(
            "control.example",
            &servers,
            Duration::from_secs(30),
            Some(0),
        ))
        .and_then(|found| found);
        let code = error.err().and_then(|e| e.raw_os_error());
        assert!(
            matches!(code, Some(libc::EACCES | libc::ENETUNREACH)),
            "{code:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn queries_and_answers_parse() -> Result<()> {
        let mut buf = [0u8; 512];
        let n = encode_query(&mut buf, 0x1234, "a.bc.", TYPE_AAAA)?;
        assert_eq!(
            &buf[..n],
            &[
                0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 2, b'b', b'c', 0, 0, 28, 0, 1
            ]
        );
        let mut reply = buf[..n].to_vec();
        let sent = reply.clone();
        assert!(encode_query(&mut buf, 1, "a..b", TYPE_A).is_err());
        assert!(encode_query(&mut buf, 1, &"x".repeat(64), TYPE_A).is_err());
        reply[2] |= 0x80;
        reply[7] = 1;
        reply.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 1, 0, 16]);
        reply.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        assert!(
            matches!(answer(&sent, &reply), Answer::Addresses(a) if a == ["2001:db8::1".parse::<IpAddr>()?])
        );
        let mut other_id = reply.clone();
        other_id[1] = 0x35;
        assert!(matches!(answer(&sent, &other_id), Answer::Ignore));
        assert!(matches!(
            answer(&sent, &reply[..reply.len() - 1]),
            Answer::Ignore
        ));
        Ok(())
    }

    fn reply(sent: &[u8], rcode: u8, tc: bool, addrs: &[[u8; 4]]) -> Vec<u8> {
        let mut r = sent.to_vec();
        r[2] = 0x80 | (u8::from(tc) << 1);
        r[3] = 0x80 | rcode;
        r[7] = u8::try_from(addrs.len()).expect("count");
        for a in addrs {
            r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(a);
        }
        r
    }

    fn query_for(host: &str, id: u16, kind: u16) -> Vec<u8> {
        let mut buf = [0u8; 512];
        let n = encode_query(&mut buf, id, host, kind).expect("query");
        buf[..n].to_vec()
    }

    #[test]
    fn an_answer_to_another_question_is_ignored() {
        let sent = query_for("Host.Example", 7, TYPE_A);
        let good = reply(&sent, 0, false, &[[192, 0, 2, 1]]);
        assert!(matches!(answer(&sent, &good), Answer::Addresses(_)));
        let lower = query_for("host.example", 7, TYPE_A);
        assert!(matches!(
            answer(&sent, &reply(&lower, 0, false, &[[1, 1, 1, 1]])),
            Answer::Addresses(_)
        ));
        for (host, kind) in [("other.example", TYPE_A), ("host.example", TYPE_AAAA)] {
            let other = query_for(host, 7, kind);
            for rcode in [0, 3] {
                assert!(matches!(
                    answer(&sent, &reply(&other, rcode, false, &[])),
                    Answer::Ignore
                ));
            }
        }
        let mut no_question = good.clone();
        no_question[5] = 0;
        assert!(matches!(answer(&sent, &no_question), Answer::Ignore));
        let mut query = good.clone();
        query[2] &= !0x80;
        assert!(matches!(answer(&sent, &query), Answer::Ignore));
        for rcode in [1, 2, 4, 5] {
            assert!(matches!(
                answer(&sent, &reply(&sent, rcode, false, &[])),
                Answer::Ignore
            ));
        }
    }

    #[test]
    fn truncated_empty_answers_do_not_count() {
        let sent = query_for("host.example", 7, TYPE_A);
        assert!(matches!(
            answer(&sent, &reply(&sent, 0, true, &[])),
            Answer::Ignore
        ));
        assert!(matches!(
            answer(&sent, &reply(&sent, 0, true, &[[1, 1, 1, 1]])),
            Answer::Addresses(_)
        ));
        assert!(matches!(
            answer(&sent, &reply(&sent, 0, false, &[])),
            Answer::Negative
        ));
        assert!(matches!(
            answer(&sent, &reply(&sent, 3, false, &[])),
            Answer::Negative
        ));
    }

    fn drain(sent: &[Vec<u8>; 2], packets: Vec<(usize, Vec<u8>)>) -> ([bool; 2], Vec<IpAddr>) {
        let servers: [SocketAddr; 2] = [
            "192.0.2.1:53".parse().expect("addr"),
            "192.0.2.2:53".parse().expect("addr"),
        ];
        let mut packets = packets.into_iter();
        let mut tracker = Tracker {
            reached: [3; 2],
            ..Tracker::default()
        };
        let mut found = Vec::new();
        drain_answers(
            |buf| {
                let (j, p) = packets.next().ok_or(io::ErrorKind::WouldBlock)?;
                buf[..p.len()].copy_from_slice(&p);
                Ok((p.len(), servers[j]))
            },
            &mut [0; 512],
            &servers,
            &[&sent[0], &sent[1]],
            &mut tracker,
            &mut found,
        );
        (tracker.answered, found)
    }

    fn reply6(sent: &[u8], ip: [u8; 16]) -> Vec<u8> {
        let mut r = reply(sent, 0, false, &[]);
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        r.extend_from_slice(&ip);
        r
    }

    #[test]
    fn a_type_stays_open_until_an_answer_or_every_servers_denial() {
        let sent = [
            query_for("host.example", 1, TYPE_A),
            query_for("host.example", 2, TYPE_AAAA),
        ];
        let v4 = [192, 0, 2, 9];
        let v6 = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let nx = |t: usize| reply(&sent[t], 3, false, &[]);
        let nodata = || reply(&sent[1], 0, false, &[]);
        let a = || reply(&sent[0], 0, false, &[v4]);
        let aaaa = || reply6(&sent[1], v6);
        let (v4, v6) = (IpAddr::from(v4), IpAddr::from(v6));
        let denied = || vec![(0, nx(0)), (0, nx(1))];
        let after_denial = |more: Vec<(usize, Vec<u8>)>| [denied(), more].concat();
        for (case, packets, answered, found) in [
            ("one NXDOMAIN", vec![(0, nx(0))], [false, false], vec![]),
            (
                "an answer after NXDOMAIN",
                vec![(0, nx(0)), (1, a())],
                [true, false],
                vec![v4],
            ),
            (
                "a v4-only name, one server dead",
                vec![(0, a()), (0, nodata())],
                [true, true],
                vec![v4],
            ),
            (
                "the same, no data first",
                vec![(0, nodata()), (0, a())],
                [true, true],
                vec![v4],
            ),
            (
                "A open after another server's denial",
                after_denial(vec![(1, aaaa())]),
                [false, true],
                vec![v6],
            ),
            (
                "AAAA open after another server's denial",
                after_denial(vec![(1, a())]),
                [true, false],
                vec![v4],
            ),
            (
                "both after the denial",
                after_denial(vec![(1, aaaa()), (1, a())]),
                [true, true],
                vec![v4, v6],
            ),
            (
                "every server denies",
                after_denial(vec![(1, nx(0)), (1, nx(1))]),
                [true, true],
                vec![],
            ),
        ] {
            let (done, mut ips) = drain(&sent, packets);
            ips.sort();
            assert_eq!((done, ips), (answered, found), "{case}");
        }
    }

    #[test]
    fn all_servers_negative_ends_without_the_timeout() -> Result<()> {
        let server = UdpSocket::bind("127.0.0.1:0")?;
        let addr = server.local_addr()?;
        let worker = std::thread::spawn(move || -> Option<()> {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, from) = server.recv_from(&mut buf).ok()?;
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                reply[3] = 3;
                server.send_to(&reply, from).ok()?;
            }
            Some(())
        });
        let start = Instant::now();
        let ips = crate::rt::block_on(query(
            "control.example",
            &[addr],
            Duration::from_secs(30),
            Some(0),
        ))??;
        assert!(ips.is_empty() && start.elapsed() < Duration::from_secs(10));
        assert_eq!(worker.join().ok().flatten(), Some(()));
        Ok(())
    }
}
