//! Process isolation for kernel sends that can't be cancelled.
use super::{EngineError, Installed, Op, Ops, Result, io_error};
use ermine_core::helper;
use ermine_core::poll::{PollFd, PollFlags, poll};
use ermine_core::small::invalid;
use ermine_core::wire;
use std::io;
use std::net::Shutdown;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

const MUTATION_BATCH: usize = 64;
type Ready = std::result::Result<(Option<u32>, bool), String>;

fn init_message(interface: &str, path: Option<&Path>, queue: u32, recover: bool) -> Vec<u8> {
    let tables = |v4| ermine_core::settings::tunnel_table(v4) != ermine_core::settings::TABLE_MAIN;
    wire::encode(&(
        interface,
        path.map(|path| path.as_os_str().as_bytes()),
        queue,
        ermine_core::settings::routes_in_main(),
        tables(true),
        tables(false),
        recover,
    ))
}
type Init = (String, Option<Vec<u8>>, u32, bool, bool, bool, bool);

pub(super) struct Worker {
    stream: Mutex<UnixStream>,
    stop: UnixStream,
}

pub(super) struct Owner {
    pub(super) worker: Arc<Worker>,
}

impl Owner {
    pub(super) fn spawn(
        interface: &str,
        path: Option<&Path>,
        queue: u32,
        recover: bool,
    ) -> io::Result<Self> {
        let recovery = init_message(interface, path, 0, true);
        ermine_core::small::lock(&ermine_core::helper::RECOVERY).push(recovery);
        let stream = ermine_core::helper::connect(ermine_core::helper::ENGINE)?;
        let stop = stream.try_clone()?;
        let owner = Self {
            worker: Arc::new(Worker {
                stream: Mutex::new(stream),
                stop,
            }),
        };
        helper::write(
            &mut *super::io::lock(&owner.worker.stream),
            &init_message(interface, path, queue, recover),
        )?;
        Ok(owner)
    }

    pub(super) fn ready(&self, mailbox: &mut super::Mailbox) -> Result<(Option<u32>, bool)> {
        if mailbox
            .shutdown_requested()
            .map_err(|e| io_error("shutdown read", e))?
        {
            return Err(EngineError::Shutdown);
        }
        self.ready_signal(&mailbox.signal)
    }

    fn ready_signal(&self, signal: &std::os::fd::OwnedFd) -> Result<(Option<u32>, bool)> {
        loop {
            let mut fds = [
                PollFd::new(&self.worker.stop, PollFlags::IN),
                PollFd::new(signal, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(io_error("helper poll", e.into())),
                Ok(_) => (),
            }
            if !fds[1].revents().is_empty() {
                return Err(EngineError::Shutdown);
            }
            if !fds[0].revents().is_empty() {
                let bytes = helper::read(&mut *super::io::lock(&self.worker.stream))
                    .map_err(|e| io_error("helper startup", e))?;
                let reply: Ready = wire::decode(&bytes).map_err(|e| io_error("helper reply", e))?;
                return reply.map_err(|e| io_error("helper startup", io::Error::other(e)));
            }
        }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.worker.close();
    }
}

impl Worker {
    pub(super) fn close(&self) {
        let _ = self.stop.shutdown(Shutdown::Both);
    }

    pub(super) fn apply(&self, ops: &[Op]) -> io::Result<()> {
        let mut stream = super::io::lock(&self.stream);
        for chunk in ops.chunks(MUTATION_BATCH) {
            for &op in chunk {
                session_index(op)?;
            }
            helper::write(&mut *stream, &wire::encode(chunk))?;
            let bytes = helper::read(&mut *stream)?;
            let reply: std::result::Result<(), String> = wire::decode(&bytes)?;
            reply.map_err(io::Error::other)?;
        }
        Ok(())
    }
}

fn session_index(op: Op) -> io::Result<u32> {
    match op {
        Op::AddAddress { ifindex, .. }
        | Op::DelAddress { ifindex, .. }
        | Op::RouteReplace { ifindex, .. }
        | Op::RouteDelete { ifindex, .. }
        | Op::LinkUp { ifindex }
        | Op::LinkTxQueueLen { ifindex, .. } => Ok(ifindex),
        _ => Err(invalid("unsupported engine operation")),
    }
}

trait Kernel {
    fn gone(&self) -> bool {
        false
    }
    /// Those of `ops` whose object is there and not ours to claim.
    fn present(&mut self, ops: &[Op]) -> io::Result<Ops>;
    fn queue(&self) -> Option<u32>;
    fn apply(&mut self, ops: &[Op], accepted: &mut Vec<Op>) -> Result<()>;
    fn before_cleanup(&self) {}
}

struct RealKernel {
    interface: String,
    ifindex: u32,
    _keep: std::os::fd::OwnedFd,
    never: std::os::fd::OwnedFd,
}

impl Kernel for RealKernel {
    // ndm reinstalls a static address it sees vanish: it lets go of the IPv6 one first.
    #[cfg(feature = "keenetic")]
    fn before_cleanup(&self) {
        ermine_keenetic::helper::release_ipv6(Some(&self.interface));
    }
    fn gone(&self) -> bool {
        ermine_net::netlink::links()
            .is_ok_and(|links| links.iter().all(|link| link.0 != self.ifindex))
    }
    fn present(&mut self, ops: &[Op]) -> io::Result<Ops> {
        use ermine_net::netlink as nl;
        let (mut addresses, mut routes) = (None, [None, None]);
        let mut out = Ops::new();
        for &op in ops {
            let there = match op {
                // Always sent: the send reclaims these addresses on EEXIST.
                Op::AddAddress { prefix, .. }
                    if match prefix.addr() {
                        std::net::IpAddr::V4(ip) => ip.octets() == [100, 100, 100, 100],
                        std::net::IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
                    } =>
                {
                    false
                }
                Op::AddAddress { prefix, ifindex } => {
                    let held = match &mut addresses {
                        Some(held) => held,
                        none => none.insert(nl::addresses()?),
                    };
                    held.contains(&(ifindex, prefix))
                }
                Op::RouteReplace { prefix, .. }
                    if prefix.prefix_len() > 0 && ermine_core::settings::routes_in_main()
                        || ermine_core::settings::tunnel_table(prefix.addr().is_ipv4())
                            == ermine_core::settings::TABLE_MAIN =>
                {
                    let v4 = prefix.addr().is_ipv4();
                    let held = match &mut routes[usize::from(v4)] {
                        Some(held) => held,
                        none => {
                            none.insert(nl::routes(if v4 { nl::AF_INET } else { nl::AF_INET6 })?)
                        }
                    };
                    held.iter().any(|r| {
                        r.table == ermine_core::settings::TABLE_MAIN && r.prefix == prefix.trunc()
                    })
                }
                _ => false,
            };
            if there {
                out.push(op);
            }
        }
        Ok(out)
    }
    fn queue(&self) -> Option<u32> {
        ermine_io::tun::tx_queue_len(&self.interface)
    }
    fn apply(&mut self, ops: &[Op], accepted: &mut Vec<Op>) -> Result<()> {
        super::netlink_apply(ops, &self.never, accepted)
    }
}

struct Session<K> {
    installed: Installed,
    ifindex: u32,
    kernel: K,
}

impl<K: Kernel> Session<K> {
    fn apply(&mut self, ops: &[Op]) -> Result<()> {
        for &op in ops {
            if session_index(op).is_ok_and(|index| index != self.ifindex) {
                return Err(io_error(
                    "helper interface",
                    io::ErrorKind::InvalidInput.into(),
                ));
            }
        }
        let mut filtered: Ops = ops
            .iter()
            .copied()
            .filter(|op| !matches!(op, Op::LinkTxQueueLen { .. }))
            .collect();
        let present =
            (self.kernel.present(&filtered)).map_err(|e| io_error("netlink ownership", e))?;
        filtered.retain(|op| !present.contains(op));
        // The routing thread reads these to restore lost routes; locked across the change.
        let mut peers = ermine_net::routing::peer_routes();
        let applied = super::io::apply_ops_with(&filtered, &mut self.installed, |ops, accepted| {
            self.kernel.apply(ops, accepted)
        });
        peers.set(self.ifindex, self.installed.routes.iter().copied());
        drop(peers);
        applied?;
        for op in ops {
            if let Op::LinkTxQueueLen { len, .. } = *op {
                self.queue(len)?;
            }
        }
        Ok(())
    }

    fn queue(&mut self, wanted: u32) -> Result<()> {
        if wanted == 0 {
            return Ok(());
        }
        let Some(live) = self.kernel.queue() else {
            return Err(io_error("TUN queue", io::ErrorKind::NotFound.into()));
        };
        if live == wanted {
            return Ok(());
        }
        let previous = self.installed.queue;
        let original = previous.map_or(live, |q| q.0);
        self.installed.queue = Some((original, wanted));
        if let Err(error) = self.installed.persist_checked() {
            self.installed.queue = previous;
            return Err(io_error("queue intent", error));
        }
        self.kernel.apply(
            &[Op::LinkTxQueueLen {
                ifindex: self.ifindex,
                len: wanted,
            }],
            &mut Vec::new(),
        )
    }

    fn cleanup(&mut self) -> Result<()> {
        // Before any return: a gone device's index may come back as another one.
        ermine_net::routing::peer_routes().set(self.ifindex, []);
        let held = &mut self.installed;
        let pending = !held.addresses.is_empty() || !held.routes.is_empty() || held.queue.is_some();
        if pending && self.kernel.gone() {
            held.addresses.clear();
            held.routes.clear();
            held.queue = None;
            return held
                .persist_checked()
                .map_err(|e| io_error("device removed", e));
        }
        let ops = self.installed.teardown(self.ifindex);
        if ops
            .iter()
            .any(|op| matches!(op, Op::DelAddress { prefix, .. } if prefix.addr().is_ipv6()))
        {
            self.kernel.before_cleanup();
        }
        let mut first = None;
        for chunk in ops.chunks(MUTATION_BATCH) {
            if let Err(error) =
                super::io::apply_ops_with(chunk, &mut self.installed, |ops, accepted| {
                    self.kernel.apply(ops, accepted)
                })
            {
                first.get_or_insert(error);
            }
        }
        if let Some((original, set)) = self.installed.queue {
            let live = self.kernel.queue();
            let result = if live == Some(set) || live == Some(original) {
                self.kernel.apply(
                    &[Op::LinkTxQueueLen {
                        ifindex: self.ifindex,
                        len: original,
                    }],
                    &mut Vec::new(),
                )
            } else if live.is_none() {
                Err(io_error(
                    "queue restoration",
                    io::ErrorKind::NotFound.into(),
                ))
            } else {
                Ok(())
            };
            match result {
                Ok(()) => {
                    self.installed.queue = None;
                    self.installed
                        .persist_checked()
                        .map_err(|e| io_error("queue restored", e))?;
                }
                Err(error) => {
                    first.get_or_insert(error);
                }
            }
        }
        if !self.installed.teardown(self.ifindex).is_empty() {
            first.get_or_insert_with(|| {
                io_error(
                    "netlink cleanup",
                    io::Error::other("unacknowledged deletes remain in ledger"),
                )
            });
        }
        first.map_or(Ok(()), Err)
    }
}

fn disconnected(stream: &UnixStream) -> bool {
    use rustix::net::{RecvFlags, recv};
    matches!(
        recv(
            stream,
            &mut [0_u8; 1],
            RecvFlags::PEEK | RecvFlags::DONTWAIT
        ),
        Ok((0, _))
    )
}

fn serve_commands<K: Kernel>(
    stream: &mut UnixStream,
    session: &mut Session<K>,
    wanted: u32,
) -> io::Result<()> {
    let ready = session
        .cleanup()
        .and_then(|()| {
            let original = session.kernel.queue();
            let set = match session.queue(wanted) {
                Ok(()) => true,
                Err(
                    error @ EngineError::Io {
                        operation: "queue intent",
                        ..
                    },
                ) => return Err(error),
                Err(error) => {
                    tracing::warn!("tun-queue {wanted}: {error}");
                    false
                }
            };
            Ok((original, set))
        })
        .map_err(|e| e.to_string());
    let proceed = ready.is_ok();
    let startup = helper::write(stream, &wire::encode(&ready));
    if proceed && startup.is_ok() {
        while let Ok(bytes) = helper::read(stream) {
            let ops: Ops = wire::decode(&bytes)?;
            if ops.len() > MUTATION_BATCH {
                break;
            }
            for &op in &ops {
                session_index(op)?;
            }
            if disconnected(stream) {
                break;
            }
            let result = session.apply(&ops).map_err(|error| error.to_string());
            if helper::write(stream, &wire::encode(&result)).is_err() {
                break;
            }
        }
    }
    Ok(())
}

fn serve<K: Kernel>(
    stream: &mut UnixStream,
    session: &mut Session<K>,
    wanted: u32,
) -> io::Result<()> {
    let result = serve_commands(stream, session, wanted);
    helper::wait_quiesced();
    if let Err(error) = session.cleanup() {
        tracing::warn!("netlink cleanup: {error}");
    }
    result
}

pub fn helper_session(mut stream: UnixStream) -> io::Result<()> {
    let (interface, path, queue, main, v4, v6, recover) =
        wire::decode::<Init>(&helper::read(&mut stream)?)?;
    if queue > 10000 {
        return Err(invalid("invalid helper queue"));
    }
    let path = path
        .map(std::ffi::OsString::from_vec)
        .map(std::path::PathBuf::from);
    if interface.is_empty() || interface.len() > 15 || interface.contains(['/', '\n', '\0']) {
        return Err(invalid("invalid helper interface"));
    }
    ermine_core::settings::install(ermine_core::settings::Startup {
        routes_in_main: main,
        ..Default::default()
    });
    ermine_core::settings::set_policy(v4, v6, ermine_core::settings::exit_node());
    let namespace = ermine_core::runtime_dir::Namespace::current()?;
    let path = path
        .map(|path| ermine_core::runtime_dir::namespaced(&path, &namespace))
        .transpose()?;
    let _lock = path.as_deref().map(super::acquire).transpose()?;
    // A recovering session must clean up even with nobody left to answer.
    if !recover && disconnected(&stream) {
        return Ok(());
    }
    let ifindex = ermine_net::netlink::ifindex(&interface)?;
    let mut installed = Installed::default();
    if let Some(path) = path {
        if recover {
            installed = super::read_ledger(&path, &interface);
        }
        installed.store = Some((path, interface.clone()));
        installed.persist_checked()?;
    }
    let (keep, never) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let kernel = RealKernel {
        interface,
        ifindex,
        _keep: keep,
        never,
    };
    let mut session = Session {
        installed,
        ifindex,
        kernel,
    };
    serve(&mut stream, &mut session, queue)
}

pub struct Fixture {
    _owner: Owner,
}
pub fn fixture(interface: &str, path: &Path) -> io::Result<Fixture> {
    let (mut mailbox, _publisher) = super::Mailbox::new()?;
    let owner = Owner::spawn(interface, Some(path), 32, true)?;
    owner.ready(&mut mailbox).map_err(io::Error::other)?;
    let index = ermine_net::netlink::ifindex(interface)?;
    owner.worker.apply(&[
        Op::LinkUp { ifindex: index },
        Op::AddAddress {
            prefix: "100.64.250.1/32".parse().map_err(io::Error::other)?,
            ifindex: index,
        },
        Op::RouteReplace {
            prefix: "10.254.250.0/24".parse().map_err(io::Error::other)?,
            ifindex: index,
        },
    ])?;
    Ok(Fixture { _owner: owner })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::{Child, Stdio};
    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;
    const INDEX: u32 = 7;

    // (original, done, recorded, set calls)
    type Settled = (Option<u32>, bool, Option<(u32, u32)>, Vec<u32>);
    fn settle_fake(
        recorded: Option<(u32, u32)>,
        live: Option<u32>,
        wanted: u32,
        works: bool,
    ) -> Settled {
        struct Fake {
            live: Option<u32>,
            works: bool,
            calls: Vec<u32>,
        }
        impl Kernel for Fake {
            fn present(&mut self, _: &[Op]) -> io::Result<Ops> {
                Ok(Ops::new())
            }
            fn queue(&self) -> Option<u32> {
                self.live
            }
            fn apply(&mut self, ops: &[Op], _: &mut Vec<Op>) -> Result<()> {
                for op in ops {
                    if let Op::LinkTxQueueLen { len, .. } = *op {
                        self.calls.push(len);
                        if !self.works {
                            return Err(EngineError::Shutdown);
                        }
                        self.live = Some(len);
                    }
                }
                Ok(())
            }
        }
        let was = recorded
            .filter(|q| live == Some(q.0) || live == Some(q.1))
            .map(|q| q.0)
            .or(live);
        let mut session = Session {
            installed: Installed {
                queue: recorded,
                ..Installed::default()
            },
            ifindex: 7,
            kernel: Fake {
                live,
                works,
                calls: Vec::new(),
            },
        };
        let done = session
            .cleanup()
            .and_then(|()| session.queue(wanted))
            .is_ok();
        let recorded = session.installed.queue;
        (was, done, recorded, session.kernel.calls)
    }
    #[test]
    fn queue_change_is_recorded_with_its_original() {
        assert_eq!(
            settle_fake(None, Some(150), 16, true),
            (Some(150), true, Some((150, 16)), vec![16])
        );
        // Nothing to change: nothing recorded or sent.
        assert_eq!(
            settle_fake(None, Some(16), 16, true),
            (Some(16), true, None, vec![])
        );
        assert_eq!(
            settle_fake(None, Some(150), 0, true),
            (Some(150), true, None, vec![])
        );
        // A failed send may still have been accepted: keep the restore intent.
        assert_eq!(
            settle_fake(None, Some(150), 16, false),
            (Some(150), false, Some((150, 16)), vec![16])
        );
    }
    #[test]
    fn crashed_run_queue_is_undone_before_the_new_change() {
        // The device still shows the crashed run's 16. The true original is 150.
        assert_eq!(
            settle_fake(Some((150, 16)), Some(16), 16, true),
            (Some(150), true, Some((150, 16)), vec![150, 16])
        );
        // A different wanted length goes through the original first.
        assert_eq!(
            settle_fake(Some((150, 16)), Some(16), 32, true),
            (Some(150), true, Some((150, 32)), vec![150, 32])
        );
        // A wanted 0, the kernel's own value, still returns the device to its original.
        assert_eq!(
            settle_fake(Some((150, 16)), Some(16), 0, true),
            (Some(150), true, None, vec![150])
        );
        // Someone else changed it since: it is theirs now, the record is dropped.
        assert_eq!(
            settle_fake(Some((150, 16)), Some(500), 0, true),
            (Some(500), true, None, vec![])
        );
        // Confirm restoration with an ACK even when the value already matches.
        assert_eq!(
            settle_fake(Some((150, 16)), Some(150), 0, true),
            (Some(150), true, None, vec![150])
        );
        // The undo fails: the original stays recorded for the exit restore.
        assert_eq!(
            settle_fake(Some((150, 16)), Some(16), 16, false),
            (Some(150), false, Some((150, 16)), vec![150])
        );
    }

    #[test]
    fn ndm_lets_go_of_the_ipv6_address_before_cleanup_deletes_it() {
        #[derive(Default)]
        struct Log(std::cell::RefCell<Vec<String>>);
        impl Kernel for Log {
            fn present(&mut self, _: &[Op]) -> io::Result<Ops> {
                Ok(Ops::new())
            }
            fn queue(&self) -> Option<u32> {
                None
            }
            fn apply(&mut self, ops: &[Op], accepted: &mut Vec<Op>) -> Result<()> {
                self.0.borrow_mut().push(format!("apply {}", ops.len()));
                accepted.extend_from_slice(ops);
                Ok(())
            }
            fn before_cleanup(&self) {
                self.0.borrow_mut().push("release".into());
            }
        }
        for (address, want) in [
            ("fd7a:115c:a1e0::1/128", vec!["release", "apply 1"]),
            ("100.64.0.1/32", vec!["apply 1"]),
        ] {
            let mut installed = Installed::default();
            installed.created(Op::AddAddress {
                prefix: address.parse().unwrap(),
                ifindex: 7,
            });
            let mut session = Session {
                installed,
                ifindex: 7,
                kernel: Log::default(),
            };
            session.cleanup().unwrap();
            assert_eq!(*session.kernel.0.borrow(), want);
        }
    }
    const HELPER: &str = "netlink_worker::tests::helper_process";

    struct Spawned {
        owner: Owner,
        child: Child,
    }
    impl std::ops::Deref for Spawned {
        type Target = Owner;
        fn deref(&self) -> &Owner {
            &self.owner
        }
    }

    struct Fixture(ermine_core::testing::TempDir);
    impl Fixture {
        fn new() -> io::Result<Self> {
            let f = Self(ermine_core::testing::TempDir::new("worker")?);
            f.kernel().write_state(&[], 777)?;
            Ok(f)
        }
        fn path(&self) -> PathBuf {
            self.0.join("t0.ledger")
        }
        fn kernel(&self) -> FakeKernel {
            FakeKernel(self.0.to_path_buf())
        }
        fn spawn(&self, queue: u32) -> io::Result<Spawned> {
            let mut command = ermine_core::testing::self_command()?;
            command
                .args(["--exact", HELPER, "--nocapture"])
                .env("ERMINE_TEST_NETLINK", &*self.0);
            let (mut stream, child_stream) = UnixStream::pair()?;
            let child = command
                .stdin(Stdio::from(std::os::fd::OwnedFd::from(child_stream)))
                .stdout(Stdio::null())
                .spawn()?;
            helper::write(&mut stream, &wire::encode(&queue))?;
            let worker = Arc::new(Worker {
                stop: stream.try_clone()?,
                stream: Mutex::new(stream),
            });
            Ok(Spawned {
                owner: Owner { worker },
                child,
            })
        }
        fn ready(owner: &Owner) -> io::Result<Option<u32>> {
            let bytes = helper::read(&mut *super::super::io::lock(&owner.worker.stream))?;
            let result: Ready = wire::decode(&bytes)?;
            result.map(|ready| ready.0).map_err(io::Error::other)
        }
        fn gate(&self, stage: &str) -> io::Result<()> {
            std::fs::write(self.0.join("gate"), stage)
        }
        fn wait(&self, name: &str) -> io::Result<()> {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !self.0.join(name).exists() {
                if Instant::now() >= deadline {
                    return Err(io::Error::other(format!("missing {name}")));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Ok(())
        }
        fn released(&self) -> io::Result<()> {
            std::fs::write(self.0.join("release"), [])
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.released();
            // A helper still exiting can write `exited` while the directory is removed.
            let deadline = Instant::now() + Duration::from_secs(5);
            while std::fs::remove_dir_all(&*self.0).is_err()
                && self.0.exists()
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    struct FakeKernel(PathBuf);
    impl FakeKernel {
        fn load(&self) -> io::Result<(Vec<Op>, u32)> {
            wire::decode(&std::fs::read(self.0.join("kernel"))?)
        }
        fn write_state(&self, ops: &[Op], queue: u32) -> io::Result<()> {
            let tmp = self.0.join("kernel.tmp");
            std::fs::write(&tmp, wire::encode(&(ops.to_vec(), queue)))?;
            std::fs::rename(tmp, self.0.join("kernel"))
        }
        fn pause(&self, op: Op, phase: &str) -> io::Result<()> {
            let kind = match op {
                Op::AddAddress { .. } => "add",
                Op::DelAddress { .. } => "delete",
                Op::RouteReplace { .. } => "route",
                Op::RouteDelete { .. } => "unroute",
                Op::LinkTxQueueLen { len: 777, .. } => "restore",
                Op::LinkTxQueueLen { .. } => "queue",
                _ => "up",
            };
            let gate = std::fs::read_to_string(self.0.join("gate")).unwrap_or_default();
            if gate != format!("{kind}-{phase}") {
                return Ok(());
            }
            std::fs::write(self.0.join("entered"), [])?;
            let deadline = Instant::now() + Duration::from_secs(10);
            while !self.0.join("release").exists() {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Ok(())
        }
    }
    impl Kernel for FakeKernel {
        fn gone(&self) -> bool {
            self.0.join("gone").exists()
        }
        fn present(&mut self, ops: &[Op]) -> io::Result<Ops> {
            let held = self.load()?.0;
            let add = |op: &&Op| matches!(op, Op::AddAddress { .. } | Op::RouteReplace { .. });
            let there = ops.iter().filter(add).filter(|op| held.contains(op));
            Ok(there.copied().collect())
        }
        fn queue(&self) -> Option<u32> {
            if self.gone() {
                return None;
            }
            self.load().ok().map(|s| s.1)
        }
        fn apply(&mut self, ops: &[Op], accepted: &mut Vec<Op>) -> Result<()> {
            for &op in ops {
                if self.gone() {
                    return Err(io_error("device gone", io::ErrorKind::NotFound.into()));
                }
                self.pause(op, "before")
                    .map_err(|e| io_error("test pause", e))?;
                let (mut state, mut queue) = self.load().map_err(|e| io_error("test state", e))?;
                match op {
                    Op::AddAddress { .. } | Op::RouteReplace { .. } => {
                        if !state.contains(&op) {
                            state.push(op);
                        }
                    }
                    Op::DelAddress { prefix, ifindex } => {
                        state.retain(|entry| *entry != Op::AddAddress { prefix, ifindex });
                    }
                    Op::RouteDelete { prefix, ifindex } => {
                        state.retain(|entry| *entry != Op::RouteReplace { prefix, ifindex });
                    }
                    Op::LinkTxQueueLen { len, .. } => queue = len,
                    _ => (),
                }
                if self.0.join("fail-delete").exists() && op.is_delete()
                    || self.0.join("fail-restore").exists()
                        && matches!(op, Op::LinkTxQueueLen { len: 777, .. })
                {
                    return Err(io_error(
                        "injected rejection",
                        io::ErrorKind::PermissionDenied.into(),
                    ));
                }
                self.write_state(&state, queue)
                    .map_err(|e| io_error("test state", e))?;
                self.pause(op, "after")
                    .map_err(|e| io_error("test pause", e))?;
                accepted.push(op);
            }
            Ok(())
        }
    }

    #[test]
    fn helper_process() -> TestResult {
        let Some(dir) = std::env::var_os("ERMINE_TEST_NETLINK") else {
            return Ok(());
        };
        let dir = PathBuf::from(dir);
        let mut stream = UnixStream::from(rustix::io::dup(std::io::stdin())?);
        let wanted: u32 = wire::decode(&helper::read(&mut stream)?)?;
        std::fs::write(dir.join(format!("started-{}", std::process::id())), [])?;
        let path = dir.join("t0.ledger");
        let _lock = super::super::acquire(&path)?;
        if disconnected(&stream) {
            return Ok(());
        }
        let installed = Installed {
            store: Some((path.clone(), "t0".into())),
            ..super::super::read_ledger(&path, "t0")
        };
        let mut session = Session {
            installed,
            ifindex: INDEX,
            kernel: FakeKernel(dir.clone()),
        };
        serve(&mut stream, &mut session, wanted)?;
        std::fs::write(dir.join("exited"), [])?;
        Ok(())
    }

    fn add() -> io::Result<Op> {
        Ok(Op::AddAddress {
            prefix: "100.100.100.100/32".parse().map_err(io::Error::other)?,
            ifindex: INDEX,
        })
    }

    #[test]
    fn disconnect_returns_promptly_and_cleans_late_acceptance() -> TestResult {
        let fixture = Fixture::new()?;
        let owner = fixture.spawn(32)?;
        assert_eq!(Fixture::ready(&owner)?, Some(777));
        fixture.gate("add-after")?;
        let worker = Arc::clone(&owner.worker);
        let op = add()?;
        let request = std::thread::spawn(move || worker.apply(&[op]));
        fixture.wait("entered")?;
        let text = std::fs::read_to_string(fixture.path())?;
        assert!(text.contains("addr 100.100.100.100/32") && text.contains("qlen 777 32"));
        let now = Instant::now();
        drop(owner);
        assert!(now.elapsed() < Duration::from_secs(5));
        assert!(request.join().map_err(|_| "request panicked")?.is_err());
        assert!(fixture.path().exists());
        fixture.released()?;
        fixture.wait("exited")?;
        assert_eq!(fixture.kernel().load()?, (vec![], 777));
        assert!(!fixture.path().exists());
        Ok(())
    }

    #[test]
    fn dropping_a_command_interrupts_and_joins_its_ipc_wait() -> TestResult {
        let fixture = Fixture::new()?;
        let owner = fixture.spawn(0)?;
        Fixture::ready(&owner)?;
        fixture.gate("add-before")?;
        let worker = Arc::clone(&owner.worker);
        let op = add()?;
        let mut run = super::super::CommandRun::spawn(move || {
            worker.apply(&[op]).map_err(|e| io_error("test apply", e))
        })?;
        run.stop = Some(Arc::clone(&owner.worker));
        let done = Arc::clone(&run.done);
        fixture.wait("entered")?;
        let now = Instant::now();
        drop(run);
        assert!(done.load(std::sync::atomic::Ordering::Acquire));
        assert!(now.elapsed() < Duration::from_secs(5));
        fixture.released()?;
        drop(owner);
        fixture.wait("exited")?;
        Ok(())
    }

    #[test]
    fn crash_at_each_intent_acceptance_delete_and_restore_boundary() -> TestResult {
        for stage in [
            "add-before",
            "add-after",
            "route-before",
            "route-after",
            "unroute-after",
            "delete-after",
            "restore-after",
            "queue-before",
            "queue-after",
        ] {
            let fixture = Fixture::new()?;
            if stage.starts_with("queue-") {
                fixture.gate(stage)?;
            }
            let mut owner = fixture.spawn(32)?;
            let adding = stage.starts_with("add-") || stage.starts_with("route-");
            let target = if stage.starts_with("route-") || stage.starts_with("unroute-") {
                Op::RouteReplace {
                    prefix: "10.123.45.0/24".parse()?,
                    ifindex: INDEX,
                }
            } else {
                add()?
            };
            let request = if stage.starts_with("queue-") {
                None
            } else {
                Fixture::ready(&owner)?;
                if !adding {
                    owner.worker.apply(&[target])?;
                }
                fixture.gate(stage)?;
                if adding {
                    let worker = Arc::clone(&owner.worker);
                    let op = target;
                    Some(std::thread::spawn(move || worker.apply(&[op])))
                } else {
                    owner.worker.close();
                    None
                }
            };
            fixture.wait("entered")?;
            assert!(fixture.path().exists(), "{stage}");
            owner.child.kill()?;
            owner.child.wait()?;
            drop(owner);
            if let Some(request) = request {
                let _ = request.join().map_err(|_| "request panicked")?;
            }
            std::fs::remove_file(fixture.0.join("gate"))?;
            let recovered = fixture.spawn(0)?;
            Fixture::ready(&recovered)?;
            assert_eq!(fixture.kernel().load()?, (vec![], 777), "{stage}");
            assert!(!fixture.path().exists(), "{stage}");
            drop(recovered);
        }
        Ok(())
    }

    #[test]
    fn startup_waiting_for_an_old_helper_is_cancellable() -> TestResult {
        let fixture = Fixture::new()?;
        let lock = super::super::acquire(&fixture.path())?;
        let owner = fixture.spawn(32)?;
        let pid = owner.child.id();
        fixture.wait(&format!("started-{pid}"))?;
        let (signal, writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        rustix::io::write(&writer, &[1])?;
        let now = Instant::now();
        assert!(matches!(
            owner.ready_signal(&signal),
            Err(EngineError::Shutdown)
        ));
        drop(owner);
        assert!(now.elapsed() < Duration::from_secs(5));
        drop(lock);
        assert_eq!(fixture.kernel().load()?, (vec![], 777));
        Ok(())
    }

    #[test]
    fn rejected_cleanup_stays_durable_until_next_start() -> TestResult {
        let fixture = Fixture::new()?;
        let owner = fixture.spawn(32)?;
        Fixture::ready(&owner)?;
        owner.worker.apply(&[add()?])?;
        std::fs::write(fixture.0.join("fail-delete"), [])?;
        std::fs::write(fixture.0.join("fail-restore"), [])?;
        drop(owner);
        fixture.wait("exited")?;
        let text = std::fs::read_to_string(fixture.path())?;
        assert!(text.contains("addr ") && text.contains("qlen 777 32"));
        std::fs::remove_file(fixture.0.join("fail-delete"))?;
        std::fs::remove_file(fixture.0.join("fail-restore"))?;
        let recovered = fixture.spawn(0)?;
        Fixture::ready(&recovered)?;
        assert_eq!(fixture.kernel().load()?, (vec![], 777));
        assert!(!fixture.path().exists());
        drop(recovered);
        Ok(())
    }

    #[test]
    fn existing_objects_are_preserved_and_malformed_ipc_still_cleans() -> TestResult {
        let fixture = Fixture::new()?;
        let foreign = Op::AddAddress {
            prefix: "100.64.0.1/32".parse()?,
            ifindex: INDEX,
        };
        fixture.kernel().write_state(&[foreign], 777)?;
        let owner = fixture.spawn(32)?;
        Fixture::ready(&owner)?;
        owner.worker.apply(&[foreign, add()?])?;
        let text = std::fs::read_to_string(fixture.path())?;
        assert!(!text.contains("addr 100.64.0.1/32"));
        helper::write(
            &mut *super::super::io::lock(&owner.worker.stream),
            &[wire::VERSION, 1, 99],
        )?;
        drop(owner);
        let deadline = Instant::now() + Duration::from_secs(5);
        while fixture.path().exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(fixture.kernel().load()?, (vec![foreign], 777));
        assert!(!fixture.path().exists());
        Ok(())
    }

    #[test]
    fn failed_intent_write_prevents_kernel_mutation() -> TestResult {
        let fixture = Fixture::new()?;
        let blocked = fixture.0.join("blocked");
        std::fs::write(&blocked, [])?;
        let mut session = Session {
            installed: Installed {
                store: Some((blocked.join("t0.ledger"), "t0".into())),
                ..Installed::default()
            },
            ifindex: INDEX,
            kernel: fixture.kernel(),
        };
        assert!(session.apply(&[add()?]).is_err());
        assert_eq!(fixture.kernel().load()?, (vec![], 777));
        Ok(())
    }

    #[test]
    fn a_removed_device_leaves_no_peer_routes_to_restore() -> TestResult {
        // Its own index: the registry is process-wide and the other tests use INDEX.
        const ALONE: u32 = 70;
        let fixture = Fixture::new()?;
        let mut session = Session {
            installed: Installed::default(),
            ifindex: ALONE,
            kernel: fixture.kernel(),
        };
        let prefix: ipnet::IpNet = "100.64.0.9/32".parse().map_err(io::Error::other)?;
        session.apply(&[Op::RouteReplace {
            prefix,
            ifindex: ALONE,
        }])?;
        assert_eq!(
            ermine_net::routing::peer_routes().routes(ALONE),
            vec![prefix]
        );
        std::fs::write(fixture.0.join("gone"), [])?;
        session.cleanup()?;
        assert_eq!(ermine_net::routing::peer_routes().routes(ALONE), vec![]);
        Ok(())
    }

    #[test]
    fn acknowledged_device_removal_retires_its_ledger() -> TestResult {
        let fixture = Fixture::new()?;
        let owner = fixture.spawn(32)?;
        Fixture::ready(&owner)?;
        owner.worker.apply(&[add()?])?;
        std::fs::write(fixture.0.join("gone"), [])?;
        drop(owner);
        fixture.wait("exited")?;
        assert!(
            !fixture.path().exists(),
            "device removal left an unrecoverable queue intent"
        );
        Ok(())
    }

    #[test]
    fn large_commands_are_submitted_without_an_ipc_route_limit() -> TestResult {
        let fixture = Fixture::new()?;
        let owner = fixture.spawn(0)?;
        Fixture::ready(&owner)?;
        owner
            .worker
            .apply(&vec![Op::LinkUp { ifindex: INDEX }; 8193])?;
        drop(owner);
        fixture.wait("exited")?;
        Ok(())
    }

    #[test]
    fn non_utf8_ledger_paths_roundtrip_without_loss() -> TestResult {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let path = PathBuf::from(std::ffi::OsString::from_vec(
            b"/tmp/ermine-\xff.ledger".to_vec(),
        ));
        let message = init_message("t0", Some(&path), 32, true);
        let (_, encoded, _, _, _, _, _) = wire::decode::<Init>(&message)?;
        assert_eq!(encoded.as_deref(), Some(path.as_os_str().as_bytes()));
        Ok(())
    }
}
