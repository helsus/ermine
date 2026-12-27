//! Main-side routing cache and helper-owned routing lifetime.
use super::policy;
use super::{
    Duration, FIREWALL_REAPPLIED, Guard, Options, Ordering, cancelled, firewall,
    firewall_reapplied, io, tunnel_table,
};
use ermine_core::helper;
use ermine_core::poll::{PollFd, PollFlags, Wake, poll, timespec};
use ermine_core::wire;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

pub const DOMAIN: u8 = 5;
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Update {
    paths: Vec<policy::WirePath>,
    tunnels: Vec<u32>,
    steer: u32,
    revision: u32,
    cgnat_drop_off: bool,
    own: Option<Vec<ipnet::IpNet>>,
    exit_ready: bool,
    control: Vec<(std::net::IpAddr, u16)>,
    lan_ifaces: Option<Vec<String>>,
    lan_segments: Option<Vec<String>>,
}
impl Update {
    fn get(snapshot: &ermine_core::selection::Snapshot) -> Self {
        let ready = super::policy::exit_ready();
        let paths = policy::paths();
        Self {
            paths,
            tunnels: policy::tunnels(),
            steer: snapshot.steer(),
            revision: snapshot.revision(),
            cgnat_drop_off: super::CGNAT_DROP_OFF.load(Ordering::Relaxed),
            own: super::held(&super::OWN),
            // A map revokes readiness before it changes the path snapshot.
            exit_ready: ready && super::policy::exit_ready(),
            control: super::held(&super::STARTUP_CONTROL)
                .into_iter()
                .map(|a| (a.ip(), a.port()))
                .collect(),
            lan_ifaces: super::held(&super::LAN_IFACES),
            lan_segments: super::held(&super::LAN_SEGMENTS),
        }
    }
    fn apply(self) {
        if !self.exit_ready {
            super::policy::note_exit_ready(false);
        }
        policy::install_paths(self.paths, self.tunnels);
        if ermine_core::selection::set_remote(self.steer, self.revision) {
            super::kick();
        }
        super::set_cgnat_drop_disabled(self.cgnat_drop_off);
        super::set_own(self.own);
        super::policy::note_exit_ready(self.exit_ready);
        super::set_startup_control(
            self.control
                .into_iter()
                .map(|(ip, port)| std::net::SocketAddr::new(ip, port))
                .collect(),
        );
        super::set_lan_lists(self.lan_ifaces, self.lan_segments);
    }
}
pub(super) fn spawn(options: &Options, iface: &str, listen: u16) -> io::Result<Guard> {
    let mut stream = helper::connect(DOMAIN)?;
    let request = (
        options,
        iface,
        listen,
        ermine_core::settings::routes_in_main(),
        ermine_core::settings::relay_server_port(),
        // Sockets bind to the selection until the helper's first rules steer by it.
        ermine_core::settings::underlay_steer(),
    );
    helper::write(&mut stream, &wire::encode(&request))?;
    let result: Result<(bool, bool), String> = wire::decode(&helper::read(&mut stream)?)?;
    let (v4, v6) = result.map_err(io::Error::other)?;
    super::adopt_policy(v4, v6, options.uses_exit_node());
    super::set_guarded(options.uses_exit_node());
    let (cancel, stop) = firewall::cancel_pair()?;
    if let Some((host, port)) = &options.startup_control {
        if let Ok(ip) = host.parse() {
            super::set_startup_control(vec![std::net::SocketAddr::new(ip, *port)]);
        } else {
            super::set_startup_host(Some((host.clone(), *port)));
        }
    }
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    let channel = stream.try_clone()?;
    let worker = std::thread::Builder::new()
        .name("er-routing-ipc".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            bridge(&mut stream, &stop, PATH_REFRESH);
            super::READY.store(false, Ordering::Release);
            firewall::note_rules_missing(false);
            ermine_core::selection::policy_lost();
            // A stop closes this session before the guard drops.
            if !cancelled(&stop, Duration::ZERO) && !helper::stopping() {
                helper::lost();
            }
        })?;
    Ok(Guard {
        cancel: Some(cancel),
        worker: Some(worker),
        channel: Some(channel),
    })
}
// Both sides send on change. The main side also sends the ages of exit paths this often while
// it has any, well inside the time a path counts as answering.
const PATH_REFRESH: Duration = Duration::from_secs(60);
// Two pins, the firewall's reapply count, flags, the applied mark, confirmed, the revision.
const STATUS_LEN: usize = 22;
type Status = [u8; STATUS_LEN];

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Stop,
    Wake,
    Readable,
    Timeout,
}

fn wait(
    stop: Option<&OwnedFd>,
    stream: &UnixStream,
    wake: Option<&Wake>,
    timeout: Option<Duration>,
) -> Event {
    let spec = timeout.map(timespec);
    let mut fds = [
        PollFd::new(stream, PollFlags::IN),
        PollFd::new(stream, PollFlags::IN),
        PollFd::new(stream, PollFlags::IN),
    ];
    let mut used = 1;
    let stop_at = stop.map(|fd| {
        fds[used] = PollFd::new(fd, PollFlags::IN);
        used += 1;
        used - 1
    });
    let wake_at = wake.map(|w| {
        fds[used] = PollFd::new(w.fd(), PollFlags::IN);
        used += 1;
        used - 1
    });
    let ready =
        |at: Option<usize>, fds: &[PollFd<'_>]| at.is_some_and(|i| !fds[i].revents().is_empty());
    match poll(&mut fds[..used], spec.as_ref()) {
        Ok(0) | Err(rustix::io::Errno::INTR) => Event::Timeout,
        Err(_) => Event::Stop,
        Ok(_) if ready(stop_at, &fds) => Event::Stop,
        // Readable first: our wakes must not starve the peer's status.
        Ok(_) if !fds[0].revents().is_empty() => Event::Readable,
        Ok(_) if ready(wake_at, &fds) => Event::Wake,
        Ok(_) => Event::Timeout,
    }
}

fn bridge(stream: &mut UnixStream, stop: &OwnedFd, refresh: Duration) {
    let kick = super::KICK.get();
    let mut sent: Option<Vec<u8>> = None;
    let mut due = Instant::now();
    let mut event = Event::Wake;
    loop {
        match event {
            Event::Stop => return,
            Event::Readable => {
                let mut status = [0; STATUS_LEN];
                if stream.read_exact(&mut status).is_err() {
                    return;
                }
                let Ok(table) = helper::read(stream) else {
                    return;
                };
                mirror(&status);
                if !table.is_empty()
                    && let Ok(table) = wire::decode(&table)
                {
                    ermine_core::source::publish(table);
                }
            }
            Event::Wake | Event::Timeout => due = Instant::now(),
        }
        // Also after a status: frequent ones must not hold the ages back.
        if Instant::now() >= due {
            if let Some(kick) = kick {
                kick.drain();
            }
            let update = wire::encode(&Update::get(&ermine_core::selection::snapshot()));
            if sent.as_ref() != Some(&update) {
                if helper::write(stream, &update).is_err() {
                    return;
                }
                sent = Some(update);
            }
            due = Instant::now() + refresh;
        }
        let left =
            (!policy::paths().is_empty()).then(|| due.saturating_duration_since(Instant::now()));
        event = wait(Some(stop), stream, kick, left);
    }
}

fn mirror(bytes: &Status) {
    let word = |at: usize| {
        let mut w = [0; 4];
        w.copy_from_slice(&bytes[at..at + 4]);
        u32::from_le_bytes(w)
    };
    let pins = [word(0), word(4)];
    FIREWALL_REAPPLIED.store(word(8), Ordering::Relaxed);
    super::READY.store(bytes[12] & 1 != 0, Ordering::Release);
    super::set_guarded(bytes[12] & 2 != 0);
    firewall::note_ipv6_unfiltered(bytes[12] & 4 != 0);
    firewall::note_rules_missing(bytes[12] & 8 != 0);
    super::note_sysctls_unfit(bytes[12] & 16 != 0);
    let snapshot = ermine_core::selection::snapshot();
    // The helper confirmed the rules for our current selection.
    if bytes[17] != 0 && word(13) == snapshot.steer() && word(18) == snapshot.revision() {
        ermine_core::selection::commit_routes(&snapshot, pins);
    } else {
        ermine_core::selection::observe_pins(pins);
    }
}

fn status() -> Status {
    let mut bytes = [0; STATUS_LEN];
    let (pins, applied, confirmed, revision) = ermine_core::selection::with_snapshot(|s| {
        (s.pins(), s.applied(), s.confirmed(), s.remote_revision())
    });
    for (chunk, value) in bytes
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(pins.into_iter().chain([firewall_reapplied()]))
    {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    bytes[12] = u8::from(super::ready())
        | (u8::from(super::GUARDED.load(Ordering::Acquire)) << 1)
        | (u8::from(firewall::ipv6_unfiltered()) << 2)
        | (u8::from(firewall::rules_missing()) << 3)
        | (u8::from(super::sysctls_unfit()) << 4);
    bytes[13..17].copy_from_slice(&applied.to_le_bytes());
    bytes[17] = u8::from(confirmed);
    bytes[18..22].copy_from_slice(&revision.unwrap_or_default().to_le_bytes());
    bytes
}

static SOURCES: Mutex<Option<ermine_core::source::Table>> = Mutex::new(None);

pub(super) fn offer(table: ermine_core::source::Table) {
    if super::replace(&mut *ermine_core::small::lock(&SOURCES), Some(table))
        && let Some(wake) = STATUS.get()
    {
        wake.wake();
    }
}

#[cfg(test)]
pub(super) fn offered() -> Option<ermine_core::source::Table> {
    ermine_core::small::lock(&SOURCES).clone()
}

static STATUS: OnceLock<Wake> = OnceLock::new();
static PUBLISHED: Mutex<Option<Status>> = Mutex::new(None);

pub(super) fn publish() {
    let Some(wake) = STATUS.get() else {
        return;
    };
    let status = Some(status());
    if super::replace(&mut *ermine_core::small::lock(&PUBLISHED), status) {
        wake.wake();
    }
}

// Options, interface, listen port, routes in main, relay port, underlay steer.
type Spawn = (Options, String, u16, bool, Option<u16>, u32);

pub fn serve(mut stream: UnixStream) -> io::Result<()> {
    let bytes = helper::read(&mut stream)?;
    let (mut options, iface, listen, main, relay, steer): Spawn = wire::decode(&bytes)?;
    if iface.is_empty() || iface.len() > 15 || iface.contains(['/', '\0', '\n']) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    ermine_core::settings::install(ermine_core::settings::Startup {
        routes_in_main: main,
        relay_server_port: relay,
        ..Default::default()
    });
    ermine_core::selection::set_family(options.underlay_family);
    ermine_core::selection::set_steer(steer);
    // The main process resolves with its configured bootstrap DNS and cache.
    options.startup_control = None;
    let guard = super::spawn(options, iface, listen);
    let result = guard
        .as_ref()
        .map(|_| {
            (
                tunnel_table(true) != ermine_core::settings::TABLE_MAIN,
                tunnel_table(false) != ermine_core::settings::TABLE_MAIN,
            )
        })
        .map_err(ToString::to_string);
    let _cleanup = helper::SessionCleanup;
    helper::write(&mut stream, &wire::encode(&result))?;
    guard
        .as_ref()
        .map_err(|e| io::Error::new(e.kind(), e.to_string()))?;
    if STATUS.get().is_none() {
        let _ = STATUS.set(Wake::new()?);
    }
    let wake = STATUS.get();
    let mut sent: Option<Status> = None;
    let mut sent_table = None;
    loop {
        match wait(None, &stream, wake, None) {
            Event::Stop => break,
            Event::Readable => {
                let Ok(bytes) = helper::read(&mut stream) else {
                    break;
                };
                wire::decode::<Update>(&bytes)?.apply();
            }
            Event::Wake | Event::Timeout => {
                if let Some(wake) = wake {
                    wake.drain();
                }
            }
        }
        let now = status();
        let table = ermine_core::small::lock(&SOURCES).clone();
        if sent != Some(now) || sent_table != table {
            let mut body = if sent_table == table {
                Vec::new()
            } else {
                table.as_ref().map_or_default(wire::encode)
            };
            // Too big for a frame: the main side keeps its last table, the session goes on.
            if body.len() > helper::MAX_FRAME {
                tracing::warn!("source table of {} bytes not sent", body.len());
                body.clear();
            }
            if stream.write_all(&now).is_err() || helper::write(&mut stream, &body).is_err() {
                break;
            }
            sent = Some(now);
            sent_table = table;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_rules_travel_with_the_status() {
        firewall::note_rules_missing(true);
        let bytes = status();
        firewall::note_rules_missing(false);
        mirror(&bytes);
        assert!(firewall::rules_missing());
        mirror(&status());
        firewall::note_rules_missing(false);
        assert_eq!(status()[12] & 8, 0);
    }

    #[test]
    fn routing_updates_round_trip_strictly() -> io::Result<()> {
        let mut update = Update::get(&ermine_core::selection::snapshot());
        update.steer = 0x1234_5678;
        update.revision = 42;
        update.cgnat_drop_off = true;
        update.exit_ready = true;
        update.control = vec![("2001:db8::7".parse().map_err(io::Error::other)?, 8443)];
        update.own = Some(vec!["100.64.0.7/32".parse().map_err(io::Error::other)?]);
        update.lan_ifaces = Some(vec!["br0".to_owned()]);
        update.lan_segments = Some(vec!["br0".to_owned(), "br1".to_owned()]);
        update.paths = vec![([7; 32], vec![(update.control[0].0, 17)], 18)];
        update.tunnels = vec![7, 9];
        let bytes = wire::encode(&update);
        let decoded: Update = wire::decode(&bytes)?;
        assert_eq!(wire::encode(&decoded), bytes);
        // Values, not only bytes: a skipped field would round-trip too.
        assert!(decoded.cgnat_drop_off && decoded.exit_ready);
        assert_eq!((decoded.control, decoded.own), (update.control, update.own));
        for end in 0..bytes.len() {
            assert!(wire::decode::<Update>(&bytes[..end]).is_err());
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(wire::decode::<Update>(&extra).is_err());
        Ok(())
    }

    #[test]
    fn the_bridge_pushes_and_mirrors() -> io::Result<()> {
        let (mut main, mut helper_end) = UnixStream::pair()?;
        let (cancel, stop) = super::super::firewall::cancel_pair()?;
        let worker = std::thread::spawn(move || bridge(&mut main, &stop, PATH_REFRESH));
        helper_end.set_read_timeout(Some(Duration::from_secs(10)))?;
        wire::decode::<Update>(&helper::read(&mut helper_end)?)?;
        let mut status = [0; STATUS_LEN];
        status[8..12].copy_from_slice(&0x5eed_0001_u32.to_le_bytes());
        helper_end.write_all(&status)?;
        let table = ermine_core::source::Table {
            nets: vec![(
                "192.168.77.0/24".parse().map_err(io::Error::other)?,
                ermine_core::source::Class::Wan,
            )],
            ..Default::default()
        };
        helper::write(&mut helper_end, &wire::encode(&table))?;
        let start = std::time::Instant::now();
        while firewall_reapplied() != 0x5eed_0001 {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "status not mirrored"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        while ermine_core::source::admit("192.168.77.7".parse().map_err(io::Error::other)?, None) {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "table not applied"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(cancel);
        let start = std::time::Instant::now();
        worker
            .join()
            .map_err(|_| io::Error::other("bridge panicked"))?;
        assert!(start.elapsed() < Duration::from_secs(5));
        // A lost helper ends the bridge without a stop.
        let (mut main, helper_end) = UnixStream::pair()?;
        let (_cancel, stop) = super::super::firewall::cancel_pair()?;
        let worker = std::thread::spawn(move || bridge(&mut main, &stop, PATH_REFRESH));
        drop(helper_end);
        worker
            .join()
            .map_err(|_| io::Error::other("bridge panicked"))?;
        Ok(())
    }

    #[test]
    fn status_frames_do_not_hold_back_the_path_ages() -> io::Result<()> {
        const REFRESH: Duration = Duration::from_millis(200);
        let key = ermine_crypto::keys::NodePublicKey::random();
        // The same address each time: only its age changes, which wakes nothing.
        let answered = || {
            let at = (crate::testing::ip("192.168.1.2"), Instant::now());
            policy::note_exit_path(key, vec![at]);
        };
        answered();
        let (mut main, mut helper_end) = UnixStream::pair()?;
        let (cancel, stop) = super::super::firewall::cancel_pair()?;
        let start = Instant::now();
        let worker = std::thread::spawn(move || bridge(&mut main, &stop, REFRESH));
        helper_end.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut updates = helper_end.try_clone()?;
        let reader = std::thread::spawn(move || {
            (0..3).try_for_each(|_| helper::read(&mut updates).map(drop))
        });
        while !reader.is_finished() {
            answered();
            helper_end.write_all(&[0; STATUS_LEN])?;
            helper::write(&mut helper_end, &[])?;
            std::thread::sleep(Duration::from_millis(20));
        }
        reader
            .join()
            .map_err(|_| io::Error::other("reader panicked"))??;
        assert!(start.elapsed() >= 2 * REFRESH, "the bridge spins");
        drop(cancel);
        worker
            .join()
            .map_err(|_| io::Error::other("bridge panicked"))
    }

    #[test]
    fn a_status_confirms_only_the_current_revision() {
        use ermine_core::selection::{set_family, set_steer, snapshot};
        set_steer(7);
        let old = snapshot();
        set_family(ermine_core::settings::UnderlayFamily::Ipv4);
        let now = snapshot();
        assert_eq!(old.steer(), now.steer());
        let confirms = |confirmed: u8, revision: u32| {
            let mut bytes = [0; STATUS_LEN];
            bytes[13..17].copy_from_slice(&7_u32.to_le_bytes());
            bytes[17] = confirmed;
            bytes[18..].copy_from_slice(&revision.to_le_bytes());
            mirror(&bytes);
            snapshot().confirmed()
        };
        assert!(!confirms(1, old.revision()));
        assert!(!confirms(0, now.revision()));
        assert!(confirms(1, now.revision()));
    }

    #[test]
    fn only_a_session_lost_outside_a_stop_is_reported() -> io::Result<()> {
        use std::sync::atomic::AtomicBool;
        static PEER: Mutex<Option<UnixStream>> = Mutex::new(None);
        static LOST: AtomicBool = AtomicBool::new(false);
        let test = "routing::remote::tests::only_a_session_lost_outside_a_stop_is_reported";
        let Some(mode) = std::env::var_os("ERMINE_ROUTING_LOST_CHILD") else {
            for mode in ["stop", "crash"] {
                ermine_core::testing::run_child(test, "ERMINE_ROUTING_LOST_CHILD", mode)?;
            }
            return Ok(());
        };
        helper::install(|_| {
            let (stream, mut peer) = UnixStream::pair()?;
            helper::write(&mut peer, &wire::encode(&Ok::<_, String>((false, false))))?;
            *ermine_core::small::lock(&PEER) = Some(peer);
            Ok(stream)
        })?;
        helper::loss_handler(|| LOST.store(true, Ordering::Release));
        let guard = spawn(&Options::default(), "lo", 0)?;
        if mode == "stop" {
            helper::set_stopping();
        }
        drop(ermine_core::small::lock(&PEER).take());
        assert!(ermine_core::testing::within(
            Duration::from_secs(10),
            || guard
                .worker
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished)
        ));
        assert_eq!(LOST.load(Ordering::Acquire), mode == "crash");
        Ok(())
    }

    #[test]
    fn routing_updates_preserve_helper_peer_routes() -> io::Result<()> {
        let update = Update::get(&ermine_core::selection::snapshot());
        let update: Update = wire::decode(&wire::encode(&update))?;
        let ifindex = u32::MAX - 200;
        let prefix = "100.64.0.7/32".parse().map_err(io::Error::other)?;
        super::super::peer_routes().set(ifindex, [prefix]);
        update.apply();
        let mut peers = super::super::peer_routes();
        let retained = peers.routes(ifindex);
        peers.set(ifindex, []);
        assert_eq!(retained, [prefix]);
        Ok(())
    }

    // Local values only: OWN is process-wide, and other tests change it.
    #[test]
    fn the_own_addresses_are_hosts_and_adopted_once() -> io::Result<()> {
        let net = |s: &str| s.parse::<ipnet::IpNet>().map_err(io::Error::other);
        let want = vec![net("100.64.0.7/32")?, net("fd7a:115c:a1e0::7/128")?];
        let given = [
            net("fd7a:115c:a1e0::7/48")?,
            net("100.64.0.7/10")?,
            net("100.64.0.7/32")?,
        ];
        assert_eq!(super::super::host_prefixes(&given), want);
        let mut desired = firewall::Desired::new("ermine0", 41641, &Options::default());
        assert!(super::super::adopt_own(&mut desired, Some(want.clone())));
        assert_eq!(desired.own, want);
        assert!(!super::super::adopt_own(&mut desired, Some(want)));
        assert!(!super::super::adopt_own(&mut desired, None));
        Ok(())
    }
}
