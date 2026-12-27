//! The exits' kernel state, in the network helper.
use super::{
    AF_INET, AF_INET6, Attach, BorrowedFd, Config, Duration, ExitWatch, Flow, Host, Instant, Keep,
    MAX_EXITS, MAX_N, NatWatch, Ndmc, Op, Peer, RouteKind, Runner, apply, exit_hosts, keep_v4,
    keep_v6, link_state, local_address, netlink, opkgtun_devices, parse_mapping, ports, steers,
    validate_links,
};
use ermine_core::helper;
use ermine_core::wire;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

pub const DOMAIN: u8 = 6;
const REPLY: u8 = 0;
const NOTE: u8 = 1;
#[derive(serde::Serialize, serde::Deserialize)]
enum Request {
    Own(u32),
    Keep(Keep),
    Link(u32, bool),
    Forget(Vec<Flow>),
}

fn forgettable(flows: &[Flow]) -> bool {
    flows.len() <= ermine_net::conntrack::MAX_FLOWS
        && flows.iter().all(ermine_net::conntrack::valid)
}

struct Bucket {
    tokens: u32,
    at: Instant,
}
impl Bucket {
    const RATE: u32 = 64;
    fn new(now: Instant) -> Self {
        Self {
            tokens: Self::RATE,
            at: now,
        }
    }
    fn take(&mut self, n: usize, now: Instant) -> bool {
        let ms = now.duration_since(self.at).as_millis();
        let gained = u32::try_from(ms * u128::from(Self::RATE) / 1000).unwrap_or(Self::RATE);
        if gained > 0 {
            self.tokens = self.tokens.saturating_add(gained).min(Self::RATE);
            self.at = now;
        }
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        let enough = self.tokens >= n;
        if enough {
            self.tokens -= n;
        }
        enough
    }
}
pub(super) struct Remote<'a> {
    stream: UnixStream,
    mtu: u16,
    offload: bool,
    attach: Attach<'a>,
    contact: &'a dyn Fn(i64) -> Option<Duration>,
    notes: u8,
    closed: bool,
}
impl<'a> Remote<'a> {
    pub(super) fn new(
        config: &Config,
        mtu: u16,
        offload: bool,
        queue: u32,
        attach: Attach<'a>,
        contact: &'a dyn Fn(i64) -> Option<Duration>,
    ) -> io::Result<Self> {
        let mut stream = helper::connect(DOMAIN)?;
        let owned = std::fs::read_to_string(&config.mapping).map_or_default(|text| {
            parse_mapping(&text)
                .into_iter()
                .map(|m| m.n)
                // Not ours: another process has it open.
                .filter(|n| !crate::in_use(&format!("opkgtun{n}")))
                .collect::<Vec<_>>()
        });
        helper::write(&mut stream, &wire::encode(&(queue, owned)))?;
        Ok(Self {
            stream,
            mtu,
            offload,
            attach,
            contact,
            notes: 0,
            closed: false,
        })
    }
    fn call<T: DeserializeOwned>(&mut self, request: &Request) -> Result<T, String> {
        (|| -> io::Result<T> {
            helper::write(&mut self.stream, &wire::encode(request))?;
            loop {
                if let Some(reply) = read_frame(&mut self.stream, &mut self.notes)? {
                    let result: Result<T, String> = wire::decode(&reply)?;
                    return result.map_err(io::Error::other);
                }
            }
        })()
        .map_err(|e| e.to_string())
    }
}

fn read_frame(stream: &mut UnixStream, notes: &mut u8) -> io::Result<Option<Vec<u8>>> {
    let mut frame = helper::read(stream)?;
    match frame.first() {
        Some(&REPLY) => {
            frame.remove(0);
            Ok(Some(frame))
        }
        Some(&NOTE) => {
            *notes |= frame.get(1).copied().unwrap_or(u8::MAX);
            Ok(None)
        }
        _ => Err(wire::malformed()),
    }
}
impl Host for Remote<'_> {
    fn devices(&mut self) -> Vec<u32> {
        opkgtun_devices()
    }
    fn open(&mut self, peer: &Peer, n: u32) -> Result<u32, String> {
        self.call::<()>(&Request::Own(n))?;
        let device = format!("opkgtun{n}");
        let tun = ermine_io::tun::create_exit(&device, self.mtu, self.offload)
            .map_err(|e| e.to_string())?;
        let ifindex = netlink::ifindex(&device).map_err(|e| e.to_string())?;
        ermine_net::routing::add_exit_tunnel(ifindex);
        if (self.attach)(peer.id, ports(n), local_address(n), tun) {
            Ok(ifindex)
        } else {
            Err("waiting for the first network map".into())
        }
    }
    fn tables(&mut self) -> Result<Vec<u32>, String> {
        let routes = netlink::routes(AF_INET).map_err(|e| e.to_string())?;
        let rules = netlink::rules(AF_INET).map_err(|e| e.to_string())?;
        let routes6 = netlink::routes(AF_INET6).unwrap_or_default();
        let rules6 = netlink::rules(AF_INET6).unwrap_or_default();
        Ok(routes
            .iter()
            .chain(&routes6)
            .filter(|r| !(r.is(RouteKind::Unreachable) && r.metric == u32::MAX))
            .map(|r| r.table)
            .chain(rules.iter().chain(&rules6).map(|r| r.table))
            .collect())
    }
    fn keep(&mut self, mut want: Keep, owned: &[u32]) -> Result<bool, String> {
        for &n in owned {
            self.call::<()>(&Request::Own(n))?;
        }
        want.hosts = exit_hosts(&want.specs);
        self.call(&Request::Keep(want))
    }
    fn fds(&self) -> Vec<BorrowedFd<'_>> {
        if self.closed {
            Vec::new()
        } else {
            vec![self.stream.as_fd()]
        }
    }
    // A note can arrive ahead of a reply, with nothing left to poll for.
    fn next(&self) -> Option<Instant> {
        (self.notes != 0).then(Instant::now)
    }
    fn notes(&mut self) -> u8 {
        use ermine_core::poll::{PollFd, PollFlags, Timespec, poll};
        while !self.closed {
            let mut fds = [PollFd::new(&self.stream, PollFlags::IN)];
            if !matches!(poll(&mut fds, Some(&Timespec::default())), Ok(n) if n > 0) {
                break;
            }
            if !matches!(read_frame(&mut self.stream, &mut self.notes), Ok(None)) {
                self.closed = true;
            }
        }
        std::mem::take(&mut self.notes)
    }
    fn contact(&mut self, id: i64) -> Option<Duration> {
        (self.contact)(id)
    }
    fn set_link(&mut self, index: u32, up: bool) -> Result<(), String> {
        self.call(&Request::Link(index, up))
    }
    fn forget(&mut self, flows: &[Flow]) -> Result<bool, String> {
        self.call(&Request::Forget(flows.to_vec()))
    }
}
fn respond<T: Serialize>(stream: &mut UnixStream, value: &Result<T, String>) -> io::Result<()> {
    let mut frame = vec![REPLY];
    frame.extend(wire::encode(value));
    helper::write(stream, &frame)
}

fn next_request(
    stream: &mut UnixStream,
    watch: &mut ExitWatch,
    nat: &mut NatWatch,
    nat6: &mut NatWatch,
    restore: &mut dyn FnMut(&mut NatWatch, &mut NatWatch),
) -> io::Result<Option<Vec<u8>>> {
    use ermine_core::poll::{PollFd, PollFlags, poll, until};
    loop {
        let readable = {
            let spec = watch.next().map(until);
            let watched = watch.fds();
            let mut fds = vec![PollFd::new(&*stream, PollFlags::IN)];
            fds.extend(
                watched
                    .iter()
                    .map(|f| PollFd::from_borrowed_fd(*f, PollFlags::IN)),
            );
            match poll(&mut fds, spec.as_ref()) {
                Ok(_) => !fds[0].revents().is_empty(),
                Err(rustix::io::Errno::INTR) => false,
                Err(e) => return Err(e.into()),
            }
        };
        let notes = watch.drain(nat, nat6, Instant::now());
        if notes != 0 {
            helper::write(stream, &[NOTE, notes])?;
        }
        if readable {
            return Ok(helper::read(stream).ok());
        }
        if watch.restore_due().is_some_and(|at| Instant::now() >= at) {
            restore(nat, nat6);
            (watch.wiped, watch.restored) = (false, Some(Instant::now()));
        }
    }
}

fn keep(
    want: &Keep,
    owned: &[u32],
    queue: u32,
    nat: &mut NatWatch,
    nat6: &mut NatWatch,
) -> Result<bool, String> {
    validate_links(&want.specs, link_state)?;
    let steers = steers(&want.policies, &want.specs);
    let v4 = keep_v4(want, &steers, owned, queue, nat);
    let v6 = keep_v6(want, &steers, owned, nat6);
    v4.and(v6).map(|()| nat6.available)
}

pub fn serve(mut stream: UnixStream) -> io::Result<()> {
    if helper::remote() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let (queue, mut owned): (u32, Vec<u32>) = wire::decode(&helper::read(&mut stream)?)?;
    if queue > 10000 || owned.iter().any(|n| !(1..=MAX_N).contains(n)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for &n in &owned {
        ermine_net::cleanup::exit(n)?;
    }
    let mut nat = NatWatch::new(false);
    let mut nat6 = NatWatch::new(true);
    let mut watch = ExitWatch::new();
    let mut forgets = Bucket::new(Instant::now());
    let mut kept: Option<Keep> = None;
    loop {
        // The pass after the burst reports a failure.
        let mut restore = |nat: &mut NatWatch, nat6: &mut NatWatch| {
            if let Some(want) = &kept {
                let _ = keep(want, &owned, queue, nat, nat6);
            }
        };
        let request = next_request(&mut stream, &mut watch, &mut nat, &mut nat6, &mut restore)?;
        let Some(bytes) = request else {
            break;
        };
        match wire::decode::<Request>(&bytes)? {
            Request::Own(n) => {
                if !(1..=MAX_N).contains(&n) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                ermine_net::cleanup::exit(n)?;
                if !owned.contains(&n) {
                    owned.push(n);
                }
                respond(&mut stream, &Ok(()))?;
            }
            Request::Keep(want) => {
                let specs = &want.specs;
                if specs.len() > MAX_EXITS || specs.iter().any(|s| !owned.contains(&s.n)) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                watch.watch(specs, &want.policies, &owned);
                if want.exit_dns.iter().any(|e| {
                    !specs.iter().any(|s| s.n == e.n && s.up)
                        || e.port != crate::kdns::plan::port(ermine_core::instance::slot(), e.n)
                }) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let result = keep(&want, &owned, queue, &mut nat, &mut nat6);
                respond(&mut stream, &result)?;
                kept = Some(want);
                watch.wiped = false;
            }
            Request::Link(index, up) => {
                if !owned
                    .iter()
                    .any(|n| netlink::ifindex(&format!("opkgtun{n}")).ok() == Some(index))
                {
                    respond::<()>(&mut stream, &Err("exit link disappeared".into()))?;
                    continue;
                }
                respond(
                    &mut stream,
                    &apply(&[if up {
                        Op::LinkUp { ifindex: index }
                    } else {
                        Op::LinkDown { ifindex: index }
                    }]),
                )?;
            }
            Request::Forget(flows) => {
                if !forgettable(&flows) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let result = if forgets.take(flows.len(), Instant::now()) {
                    ermine_net::conntrack::forget(&flows).map_err(|e| e.to_string())
                } else {
                    Err("conntrack deletes rate limited".to_owned())
                };
                respond(&mut stream, &result)?;
            }
        }
    }
    // The ledger keeps the routing until an empty Keep or the recovery after the parent stops.
    Ok(())
}

/// Returns the clean exits. A kernel cleanup error fails the call, an ndm one only its exit.
pub fn recover(owned: &[u32]) -> Result<Vec<u32>, String> {
    if helper::remote() {
        return Err("network recovery requires helper role".into());
    }
    if owned.is_empty() {
        return Ok(Vec::new());
    }
    let empty = Keep::default();
    // Clean up IPv6 even if IPv4 fails.
    let v4 = keep_v4(&empty, &[], owned, 0, &mut NatWatch::new(false));
    let v6 = keep_v6(&empty, &[], owned, &mut NatWatch::new(true));
    v4.and(v6)?;
    let mut ndm = super::super::detect().map(Ndmc);
    // Links stay: a closed TUN has no carrier, so ndm fails over.
    Ok(recover_ndm(
        owned,
        ndm.as_mut().map(|r| r as &mut dyn Runner),
    ))
}

fn recover_ndm(owned: &[u32], ndm: Option<&mut dyn Runner>) -> Vec<u32> {
    let Some(ndm) = ndm else {
        if !owned.is_empty() {
            tracing::warn!("exit cleanup: ndmc unavailable; retried on the next start");
        }
        return Vec::new();
    };
    let mut clean = Vec::new();
    let mut proxy = None;
    for &n in owned {
        let iface = format!("OpkgTun{n}");
        let slot = ermine_core::instance::slot();
        let result = crate::kdns::backend::remove(ndm, slot, n, &mut proxy);
        match result {
            Ok(()) => clean.push(n),
            Err(e) => tracing::warn!(
                "exit cleanup: {iface}: {}; retried on the next start",
                crate::first_line(&e)
            ),
        }
    }
    clean
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exits::{NAT_PACE, NOTE_KERNEL};
    use ermine_core::wire::malformed;

    struct Ndm {
        interfaces: Vec<(u32, bool)>,
        profile: bool,
        refuse: Option<&'static str>,
        log: Vec<String>,
    }
    impl Ndm {
        fn config(&self) -> String {
            format!("{:?} {}", self.interfaces, self.profile)
        }
    }
    impl Runner for Ndm {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, command: &str) -> Result<String, String> {
            self.log.push(command.to_owned());
            if self.refuse == Some(command) {
                return Err("ndm busy".into());
            }
            if command == "show running-config" {
                return Ok(if self.profile {
                    "dns-proxy\n    filter profile ermine1 dns53 upstream 100.100.100.100:1101\n    filter assign host profile 02:00:00:00:00:01 ermine1\n!\n".into()
                } else {
                    String::new()
                });
            }
            if command == "no dns-proxy filter profile ermine1" {
                self.profile = false;
                return Ok(String::new());
            }
            let n = |rest: &str| rest.parse::<u32>().ok();
            if let Some(i) = command
                .strip_prefix("show rc interface OpkgTun")
                .and_then(n)
            {
                return match self.interfaces.iter().find(|(n, _)| *n == i) {
                    Some(_) => Ok(format!("interface OpkgTun{i}\n!\n")),
                    None => Err(format!(
                        "Network::Interface::Base error[6553609]: unable to find OpkgTun{i} in \"Network::Interface::Base\"."
                    )),
                };
            }
            let down = command
                .strip_prefix("interface OpkgTun")
                .and_then(|r| r.strip_suffix(" down"))
                .and_then(n);
            match down.and_then(|i| self.interfaces.iter_mut().find(|(n, _)| *n == i)) {
                Some(entry) => {
                    entry.1 = false;
                    Ok(String::new())
                }
                None => Err(format!("unable to find {command}")),
            }
        }
    }
    #[test]
    fn a_forget_request_round_trips_and_is_validated() -> io::Result<()> {
        use super::super::tests::flow;
        let flows = vec![
            flow(53),
            Flow {
                proto: 1,
                a: 0x7701,
                b: 0,
                ..flow(0)
            },
            Flow {
                src: std::net::IpAddr::from([0x20; 16]),
                dst: std::net::IpAddr::from([0xfd; 16]),
                ..flow(53)
            },
        ];
        let bytes = wire::encode(&Request::Forget(flows.clone()));
        let Request::Forget(back) = wire::decode::<Request>(&bytes)? else {
            return Err(malformed());
        };
        assert_eq!(back, flows);
        assert!(wire::decode::<Request>(&bytes[..bytes.len() - 1]).is_err());
        assert!(forgettable(&flows) && forgettable(&[]));
        assert!(forgettable(&vec![flow(1); 16]));
        assert!(!forgettable(&vec![flow(1); 17]));
        for bad in [
            Flow {
                proto: 47,
                ..flow(1)
            },
            Flow {
                proto: 0,
                ..flow(1)
            },
            Flow {
                proto: 1,
                b: 0x0800,
                ..flow(1)
            },
        ] {
            assert!(!forgettable(&[flow(1), bad]), "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn news_from_the_helper_waits_beside_the_reply() -> io::Result<()> {
        let (mut daemon, mut helper_side) = UnixStream::pair()?;
        helper::write(&mut helper_side, &[NOTE, super::super::NOTE_POLICY])?;
        respond(&mut helper_side, &Ok(true))?;
        helper::write(&mut helper_side, &[NOTE, super::super::NOTE_KERNEL])?;
        helper::write(&mut helper_side, &[7])?;
        let mut notes = 0;
        assert_eq!(read_frame(&mut daemon, &mut notes)?, None);
        let reply = read_frame(&mut daemon, &mut notes)?.ok_or_else(malformed)?;
        assert_eq!(wire::decode::<Result<bool, String>>(&reply)?, Ok(true));
        assert_eq!(read_frame(&mut daemon, &mut notes)?, None);
        assert_eq!(notes, super::super::NOTE_POLICY | super::super::NOTE_KERNEL);
        assert!(read_frame(&mut daemon, &mut notes).is_err());
        Ok(())
    }

    // Each restore asks for the next request, which ends the wait.
    #[test]
    fn lost_nat_rules_come_back_ahead_of_the_burst() -> io::Result<()> {
        let (mut daemon, mut helper_side) = UnixStream::pair()?;
        let mut watch = ExitWatch::with(None, None);
        let (mut nat, mut nat6) = (NatWatch::new(false), NatWatch::new(true));
        assert_eq!(watch.nat_lost(true), NOTE_KERNEL);
        assert!(watch.restore_due().is_none(), "no exit is open");
        watch.watch(&[super::super::tests::spec(3, true)], &[], &[3]);
        assert_eq!(watch.nat_lost(false), 0);
        assert!(watch.restore_due().is_none(), "nothing is lost");

        let mut last: Option<Instant> = None;
        for _ in 0..2 {
            assert_eq!(watch.nat_lost(true), NOTE_KERNEL);
            let mut restored = None;
            let mut restore = |_: &mut NatWatch, _: &mut NatWatch| {
                restored = Some(Instant::now());
                let _ = helper::write(&mut daemon, b"request");
            };
            next_request(
                &mut helper_side,
                &mut watch,
                &mut nat,
                &mut nat6,
                &mut restore,
            )?;
            let at = restored.ok_or("not restored").map_err(io::Error::other)?;
            assert!(watch.restore_due().is_none());
            // The second one is late, not lost.
            assert!(last.is_none_or(|last| at >= last + NAT_PACE));
            last = Some(at);
        }

        watch.nat_lost(true);
        watch.restored = None;
        helper::write(&mut daemon, b"request")?;
        let mut restore = |_: &mut NatWatch, _: &mut NatWatch| panic!("ahead of a request");
        next_request(
            &mut helper_side,
            &mut watch,
            &mut nat,
            &mut nat6,
            &mut restore,
        )?;
        assert!(watch.restore_due().is_some());
        Ok(())
    }

    #[test]
    fn conntrack_deletes_are_rate_limited() {
        let start = Instant::now();
        let mut bucket = Bucket::new(start);
        for _ in 0..4 {
            assert!(bucket.take(16, start));
        }
        assert!(!bucket.take(1, start));
        assert!(!bucket.take(16, start + Duration::from_millis(100)));
        assert!(bucket.take(16, start + Duration::from_millis(350)));
        let later = start + Duration::from_secs(60);
        for _ in 0..4 {
            assert!(bucket.take(16, later));
        }
        assert!(!bucket.take(16, later));
        assert!(bucket.take(0, later));
    }

    fn recover_and_retire(ndm: Option<&mut dyn Runner>) -> Result<(), String> {
        use ermine_net::cleanup;
        let owned = cleanup::exits();
        for n in recover_ndm(&owned, ndm) {
            cleanup::exit_removed(n).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    #[test]
    fn exit_cleanup_goes_past_a_missing_interface_and_a_refusal()
    -> Result<(), Box<dyn std::error::Error>> {
        use ermine_net::cleanup;
        if crate::tests::child(
            "ERMINE_EXIT_RECOVERY_CHILD",
            "exits::remote::tests::exit_cleanup_goes_past_a_missing_interface_and_a_refusal",
        )
        .is_some()
        {
            return Ok(());
        }
        let dir = ermine_core::testing::TempDir::new("exit-recovery")?;
        cleanup::open(&dir.join("ledger"), "opkgtun0")?;
        for n in [1, 2, 3] {
            cleanup::exit(n)?;
        }
        recover_and_retire(None)?;
        assert_eq!(cleanup::exits(), [1, 2, 3]);
        let mut ndm = Ndm {
            interfaces: vec![(1, true), (2, true)],
            profile: true,
            refuse: Some("no dns-proxy filter profile ermine1"),
            log: Vec::new(),
        };
        recover_and_retire(Some(&mut ndm))?;
        assert_eq!(cleanup::exits(), [1]);
        assert!(ndm.profile);
        ndm.refuse = None;
        recover_and_retire(Some(&mut ndm))?;
        assert_eq!(cleanup::exits(), [] as [u32; 0]);
        assert!(!ndm.profile);
        assert_eq!(ndm.interfaces, [(1, true), (2, true)]);
        assert!(!ndm.log.iter().any(|c| c.starts_with("interface ")));
        let mut empty = Ndm {
            interfaces: Vec::new(),
            profile: false,
            refuse: None,
            log: Vec::new(),
        };
        let before = empty.config();
        cleanup::exit(3)?;
        recover_and_retire(Some(&mut empty))?;
        assert_eq!(empty.config(), before);
        assert_eq!(cleanup::exits(), [] as [u32; 0]);
        Ok(())
    }
}
