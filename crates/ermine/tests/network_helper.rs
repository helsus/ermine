//! Descriptor lifetime and namespace tests with real processes, without a TUN.
use rustix::fs::{FlockOperation, flock};
use rustix::process::{Pid, Signal, kill_process};
use std::fs::File;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
struct Run {
    directory: PathBuf,
    log: PathBuf,
    child: Child,
}
impl Run {
    fn start(mode: &str, namespace: bool, directory: PathBuf) -> Result<Self> {
        Self::start_binary(
            Path::new(env!("CARGO_BIN_EXE_ermine")),
            mode,
            namespace,
            directory,
            None,
        )
    }
    fn start_binary(
        binary: &Path,
        mode: &str,
        namespace: bool,
        directory: PathBuf,
        runtime: Option<&Path>,
    ) -> Result<Self> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
        let mut command = if namespace {
            let mut command = Command::new("unshare");
            command.args(["-Urn", "--"]).arg(binary);
            command
        } else {
            Command::new(binary)
        };
        let log = directory.join(format!("log-{mode}"));
        let child = command
            .args(["--network-fixture", mode, "lo"])
            .arg(&directory)
            .env("RUNTIME_DIRECTORY", runtime.unwrap_or(&directory))
            .stdout(Stdio::null())
            .stderr(Stdio::from(File::create(&log)?))
            .spawn()?;
        Ok(Self {
            directory,
            log,
            child,
        })
    }
    fn wait_file(&mut self, name: &str) -> Result {
        let until = Instant::now() + Duration::from_secs(30);
        while !self.directory.join(name).exists() {
            if let Some(status) = self.child.try_wait()? {
                return Err(format!(
                    "fixture exited early: {status}; {}; {}",
                    self.directory.display(),
                    std::fs::read_to_string(&self.log).unwrap_or_default()
                )
                .into());
            }
            if Instant::now() >= until {
                return Err(format!("missing {name}; {}", self.directory.display()).into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }
    fn helper(&self) -> Result<Pid> {
        let id: i32 = std::fs::read_to_string(self.directory.join("helper.pid"))?.parse()?;
        Pid::from_raw(id).ok_or_else(|| "invalid helper PID".into())
    }
    fn exit(&mut self) -> Result<Duration> {
        let start = Instant::now();
        loop {
            if self.child.try_wait()?.is_some() {
                return Ok(start.elapsed());
            }
            if start.elapsed() > Duration::from_secs(10) {
                return Err("main did not exit in 10 s".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn terminate(&mut self) -> Result {
        kill_process(
            Pid::from_raw(i32::try_from(self.child.id())?).ok_or("invalid PID")?,
            Signal::TERM,
        )?;
        self.exit()?;
        Ok(())
    }
}
impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn directory(name: &str) -> PathBuf {
    // The ledger requires tmpfs.
    PathBuf::from(format!(
        "/dev/shm/ermine-helper-test-{}-{name}",
        std::process::id()
    ))
}
// Helpers outlive main and may still write their ledgers.
fn remove(directory: &Path) -> Result {
    let until = Instant::now() + Duration::from_secs(5);
    while let Err(error) = std::fs::remove_dir_all(directory) {
        if error.kind() != io::ErrorKind::DirectoryNotEmpty || Instant::now() >= until {
            return Err(error.into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}
fn unclaimed(path: &Path) -> io::Result<bool> {
    let file = File::open(path)?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(false),
        Err(error) => Err(error.into()),
    }
}
fn settle(what: &str, mut done: impl FnMut() -> Result<bool>) -> Result {
    let mut failed = None;
    let held = ermine_core::testing::within(Duration::from_secs(5), || {
        done().unwrap_or_else(|error| failed.replace(error).is_none())
    });
    match failed {
        Some(error) => Err(error),
        None if held => Ok(()),
        None => Err(what.into()),
    }
}
fn released(path: &Path) -> Result {
    settle(
        "helper retained descriptor after parent reparenting",
        || Ok(unclaimed(path)?),
    )
}
fn release(mut run: Run) -> Result {
    std::fs::write(run.directory.join("release"), [])?;
    run.exit()?;
    released(&run.directory.join("object"))?;
    std::fs::remove_dir_all(&run.directory)?;
    Ok(())
}
// Reruns `test` under `unshare -Urn` with `marker` set. False in that child.
fn in_namespace(test: &str, marker: &str) -> Result<bool> {
    if std::env::var_os(marker).is_some() {
        return Ok(false);
    }
    let output = Command::new("unshare")
        .args(["-Urn", "--"])
        .arg(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture"])
        .env(marker, "1")
        .output()?;
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(true)
}
#[test]
fn terminal_broker_notification_completes_recovery_while_parent_is_alive() -> Result {
    let directory = directory("terminal-broker");
    let mut run = Run::start("lock-terminal", false, directory.clone())?;
    run.wait_file("handed-over")?;
    assert!(run.child.try_wait()?.is_none());
    assert!(!unclaimed(&directory.join("object"))?);
    release(run)
}

#[test]
fn helper_first_replacement_retains_every_received_file() -> Result {
    let directory = directory("replacement");
    let mut run = Run::start("lock-handover", false, directory.clone())?;
    run.wait_file("ready")?;
    let helper = run.helper()?;
    // Terminal signals go to the group of the daemon only.
    assert_eq!(rustix::process::getpgid(Some(helper))?, helper);
    kill_process(helper, Signal::KILL)?;
    run.wait_file("handed-over")?;
    assert!(
        !unclaimed(&directory.join("object"))?,
        "replacement did not retain the descriptor before main closed its copies"
    );
    release(run)
}
// After a package upgrade, the replacement helper still runs the original image.
#[test]
fn replacement_starts_after_the_binary_file_is_replaced() -> Result {
    let directory = directory("upgraded");
    let binary = Path::new(env!("CARGO_BIN_EXE_ermine"))
        .with_file_name(format!("ermine-upgraded-{}", std::process::id()));
    std::fs::copy(env!("CARGO_BIN_EXE_ermine"), &binary)?;
    let outcome = (|| -> Result {
        let mut run = Run::start_binary(&binary, "lock-handover", false, directory.clone(), None)?;
        run.wait_file("ready")?;
        std::fs::remove_file(&binary)?;
        std::fs::write(&binary, "not this build")?;
        let first = run.helper()?;
        let comm =
            |pid: Pid| std::fs::read_to_string(format!("/proc/{}/comm", pid.as_raw_nonzero()));
        assert_eq!(comm(first)?.trim_end(), "ermine-upgraded", "{first:?}");
        kill_process(first, Signal::KILL)?;
        run.wait_file("handed-over")?;
        let log = std::fs::read_to_string(directory.join("log-lock-handover"))?;
        assert!(!log.contains("replacement helper:"), "{log}");
        assert!(
            !unclaimed(&directory.join("object"))?,
            "no replacement helper retained the descriptor"
        );
        release(run)
    })();
    let _ = std::fs::remove_file(&binary);
    outcome
}
#[test]
fn replacement_handover_handles_more_than_256_descriptors() -> Result {
    let directory = directory("many-files");
    let mut run = Run::start("lock-many", false, directory.clone())?;
    run.wait_file("ready")?;
    kill_process(run.helper()?, Signal::KILL)?;
    run.wait_file("handed-over")?;
    for index in 0..300 {
        assert!(
            !unclaimed(&directory.join(format!("object-{index}")))?,
            "large handover lost object {index}"
        );
    }
    std::fs::write(directory.join("release"), [])?;
    run.exit()?;
    for index in 0..300 {
        released(&directory.join(format!("object-{index}")))?;
    }
    std::fs::remove_dir_all(directory)?;
    Ok(())
}
#[test]
fn replacement_keeps_scm_rights_queued_before_main_receives_them() -> Result {
    let directory = directory("pending-rights");
    let mut run = Run::start("lock-pending", false, directory.clone())?;
    run.wait_file("ready")?;
    kill_process(run.helper()?, Signal::KILL)?;
    run.wait_file("handed-over")?;
    assert!(
        !unclaimed(&directory.join("object"))?,
        "helper death discarded the last reference queued in SCM_RIGHTS"
    );
    release(run)
}

#[test]
fn ipc_eof_keeps_files_until_parent_reparenting() -> Result {
    let directory = directory("eof");
    let mut run = Run::start("lock-eof", false, directory.clone())?;
    run.wait_file("ready")?;
    std::fs::write(directory.join("eof"), [])?;
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        !unclaimed(&directory.join("object"))?,
        "EOF closed the helper's last reference while main was alive"
    );
    release(run)
}
#[test]
fn replacement_spawn_failure_is_bounded() -> Result {
    let directory = directory("spawn-failure");
    let mut run = Run::start("lock-spawn-fail", false, directory.clone())?;
    run.wait_file("ready")?;
    kill_process(run.helper()?, Signal::KILL)?;
    run.exit()?;
    assert!(unclaimed(&directory.join("object"))?);
    std::fs::remove_dir_all(directory)?;
    Ok(())
}
#[test]
fn same_interface_and_directory_are_independent_across_network_namespaces() -> Result {
    let directory = directory("namespaces");
    let mut first = Run::start("lo", true, directory.clone())?;
    first.wait_file("ready")?;
    std::fs::remove_file(directory.join("ready"))?;
    let mut second = Run::start("lo", true, directory.clone())?;
    second.wait_file("ready")?;
    second.terminate()?;
    first.terminate()?;
    settle("namespace helper did not finish cleanup", || {
        Ok(!std::fs::read_dir(&directory)?
            .filter_map(std::result::Result::ok)
            .any(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with("lo.ledger.")
                    && !name.contains("helper")
                    && !name.ends_with("lock")
            }))
    })?;
    remove(&directory)
}

#[test]
fn one_interface_of_a_namespace_has_one_main_process() -> Result {
    let runtime = directory("same-a");
    let mut first = Run::start("lock", false, runtime.clone())?;
    first.wait_file("ready")?;
    let mut second = Run::start_binary(
        Path::new(env!("CARGO_BIN_EXE_ermine")),
        "lock",
        false,
        directory("same-b"),
        Some(&runtime),
    )?;
    second.wait_file("main.pid")?;
    std::thread::sleep(Duration::from_millis(150));
    let admitted = second.directory.join("ready").exists();
    second.terminate()?;
    first.terminate()?;
    remove(&second.directory)?;
    remove(&runtime)?;
    assert!(
        !admitted,
        "two main processes acquired the same namespace/interface lease"
    );
    Ok(())
}

fn namespace_queue_len() -> std::result::Result<String, Box<dyn std::error::Error>> {
    let output = Command::new("ip")
        .args(["-o", "link", "show", "lo"])
        .output()?;
    let text = String::from_utf8(output.stdout)?;
    let mut words = text.split_whitespace().skip_while(|word| *word != "qlen");
    Ok(words.nth(1).ok_or("no qlen")?.to_owned())
}

#[test]
fn helper_crash_recovers_real_namespace_routes_addresses_and_queue() -> Result {
    use ermine_net::netlink as nl;
    if in_namespace(
        "helper_crash_recovers_real_namespace_routes_addresses_and_queue",
        "ERMINE_NAMESPACE_RECOVERY_CHILD",
    )? {
        return Ok(());
    }
    let index = nl::ifindex("lo")?;
    let (_keep, cancel) = ermine_net::firewall::cancel_pair()?;
    nl::apply(
        &[nl::Op::LinkUp { ifindex: index }],
        &cancel,
        Duration::from_secs(1),
    )?;
    let topology = || nl::topology(&std::sync::atomic::AtomicBool::new(false), &[]);
    let before = topology()?;
    // sysfs still shows the host namespace, so ask the kernel through ip.
    let queue = namespace_queue_len()?;
    let directory = directory("real-recovery");
    let mut run = Run::start("lo", false, directory.clone())?;
    run.wait_file("ready")?;
    assert_ne!(topology()?, before);
    assert_ne!(
        namespace_queue_len()?,
        queue,
        "fixture did not set the queue"
    );
    kill_process(run.helper()?, Signal::KILL)?;
    run.exit()?;
    settle("replacement left kernel state behind", || {
        Ok(topology()? == before && namespace_queue_len()? == queue)
    })?;
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

#[test]
fn a_refused_add_is_not_claimed_for_cleanup() -> Result {
    use ermine_net::netlink::{self as nl, Op};
    if in_namespace(
        "a_refused_add_is_not_claimed_for_cleanup",
        "ERMINE_REFUSED_ADD_CHILD",
    )? {
        return Ok(());
    }
    let index = nl::ifindex("lo")?;
    let prefix = "192.0.2.71/32".parse()?;
    let ours = "192.0.2.72/32".parse()?;
    let (_keep, cancel) = ermine_net::firewall::cancel_pair()?;
    let foreign = Op::AddAddress {
        prefix,
        ifindex: index,
    };
    nl::apply(&[foreign], &cancel, Duration::from_secs(1))?;
    let directory = directory("refused-add");
    std::fs::create_dir(&directory)?;
    ermine_net::cleanup::open(&directory.join("lo.ledger"), "lo")?;
    let mut accepted = Vec::new();
    let add = Op::AddAddress {
        prefix: ours,
        ifindex: index,
    };
    nl::apply_created(
        &[foreign, add],
        &cancel,
        Duration::from_secs(1),
        &mut accepted,
    )?;
    assert_eq!(accepted, [add]);
    ermine_net::cleanup::recover(false)?;
    let addresses = nl::addresses()?;
    std::fs::remove_dir_all(directory)?;
    assert!(
        addresses.contains(&(index, prefix)),
        "deleted another actor's address"
    );
    assert!(
        !addresses.contains(&(index, ours)),
        "left our own address behind"
    );
    Ok(())
}

#[cfg(feature = "keenetic")]
#[test]
fn ndm_requests_reach_their_session() -> Result {
    use ermine_core::helper;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    let (broker, peer) = helper::seqpacket_pair()?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_ermine"))
        .arg("--network-helper")
        .arg(std::process::id().to_string())
        .arg(
            ermine_core::procstat::start_time("self")
                .ok_or("missing parent start time")?
                .to_string(),
        )
        .stdin(Stdio::from(peer))
        .stderr(Stdio::null())
        .spawn()?;
    let (mut request, session) = UnixStream::pair()?;
    helper::send_fd(&broker, ermine_keenetic::helper::DOMAIN, session.as_fd())?;
    drop(session);
    request.set_read_timeout(Some(Duration::from_secs(5)))?;
    helper::write(
        &mut request,
        &ermine_core::wire::encode(&"show ip name-server".to_owned()),
    )?;
    let reply = helper::read(&mut request);
    let _ = child.kill();
    let _ = child.wait();
    // Without ndmc, a request still gets a typed answer.
    let _: std::result::Result<String, String> = ermine_core::wire::decode(&reply?)?;
    Ok(())
}
