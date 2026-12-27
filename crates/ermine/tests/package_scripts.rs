//! deploy/ postinst, prerm and S99ermine under a scratch root, with a stand-in daemon.
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("pkg-scripts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["bin", "opt/sbin", "opt/bin", "opt/etc/init.d", "tmp"] {
            std::fs::create_dir_all(dir.join(sub))?;
        }
        let root = Self(dir);
        let deploy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy");
        root.install(&deploy.join("S99ermine"), "opt/etc/init.d/S99ermine")?;
        root.install(&deploy.join("opkg/postinst"), "postinst")?;
        root.install(&deploy.join("opkg/prerm"), "prerm")?;
        let fake = format!(
            "#!/bin/sh\ncase \"$1\" in\n--detach) shift; {real} --detach \"$@\"; rc=$?; echo \"detach $rc\" >>{root}/trace; exit $rc ;;\n\
             --version) echo \"ermine $(cat {root}/version)\" ;;\nup) echo \"$ERMINE_LOG $*\" >>{root}/tmp/mode; exec sleep 600 ;;\nesac\n",
            real = env!("CARGO_BIN_EXE_ermine"),
            root = root.0.display(),
        );
        root.write("opt/sbin/ermine", &fake)?;
        root.write("version", "1\n")?;
        // Keeps the host's syslog out of it.
        root.write(
            "opt/bin/logger",
            &format!(
                "#!/bin/sh\necho \"$*\" >>{}/tmp/syslog.txt\n",
                root.0.display()
            ),
        )?;
        // The scripts' seconds pass ten times as fast.
        root.write(
            "opt/bin/sleep",
            "#!/bin/sh\ncase \"$1\" in *.*) exec /bin/sleep \"$1\" ;; esac\n\
             exec /bin/sleep \"$(($1 / 10)).$(($1 % 10))\"\n",
        )?;
        // On KeeneticOS, /bin/sh is a wrapper that knows only `-c` and a script.
        root.write(
            "bin/sh",
            "#!/bin/sh\ncase \"$1\" in\n-c) ;;\n-*) echo \"Invalid option $1\" >&2; exit 245 ;;\nesac\nexec /bin/sh \"$@\"\n",
        )?;
        root.conf("")?;
        Ok(root)
    }

    fn conf(&self, extra: &str) -> Result {
        let sock = self.0.join("devlog");
        self.write(
            "opt/etc/ermine.conf",
            &format!("DEVLOG={}\nENABLED=yes\n{extra}\n", sock.display()),
        )
    }

    fn rooted(&self, text: &str) -> String {
        let root = self.0.display();
        text.replace("/opt/", &format!("{root}/opt/"))
            .replace("/tmp/ermine", &format!("{root}/tmp/ermine"))
            // Not in a `#!` line.
            .replace("/bin/sh ", &format!("{root}/bin/sh "))
    }

    fn install(&self, from: &Path, to: &str) -> Result {
        self.write(to, &self.rooted(&std::fs::read_to_string(from)?))
    }

    fn real_sleep(&self) -> Result {
        Ok(std::fs::remove_file(self.0.join("opt/bin/sleep"))?)
    }

    // `up` runs the shell code in `up`.
    fn daemon(&self, up: &str) -> Result {
        self.write(
            "opt/sbin/ermine",
            &format!(
                "#!/bin/sh\ncase \"$1\" in\n--version) echo \"ermine 1\" ;;\nup) {up} ;;\nesac\n"
            ),
        )
    }

    fn write(&self, to: &str, text: &str) -> Result {
        let path = self.0.join(to);
        std::fs::write(&path, text)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    fn init(&self, action: &str) -> Result<String> {
        let out = Command::new(self.0.join("opt/etc/init.d/S99ermine"))
            .arg(action)
            .output()?;
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    }

    /// Runs postinst in a session whose whole process group dies when it returns.
    fn postinst(&self) -> Result<String> {
        let path = std::env::var("PATH")?;
        let child = Command::new(self.0.join("postinst"))
            .arg("configure")
            .env("PATH", format!("{}/opt/bin:{path}", self.0.display()))
            .stdout(std::process::Stdio::piped())
            .process_group(0)
            .spawn()?;
        let group = rustix::process::Pid::from_raw(i32::try_from(child.id())?).ok_or("pid")?;
        let out = child.wait_with_output()?;
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        Ok(String::from_utf8(out.stdout)?)
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.0.join(path)).unwrap_or_default()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = self.init("stop");
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Cross targets run under qemu-user: a shell cannot exec the binary.
fn runnable() -> Result<bool> {
    let probe = Command::new("/bin/sh")
        .args(["-c", "exec \"$0\" --version", env!("CARGO_BIN_EXE_ermine")])
        .output()?;
    if !probe.status.success() {
        eprintln!("skipped, sh cannot run ermine: {probe:?}");
    }
    Ok(probe.status.success())
}

fn within(secs: u64, done: impl FnMut() -> bool) -> bool {
    ermine_core::testing::within(Duration::from_secs(secs), done)
}

#[test]
fn reinstall_starts_it_again() -> Result {
    if !runnable()? {
        return Ok(());
    }
    let root = Root::new("reinstall")?;
    root.init("start")?;
    assert_eq!(root.init("check")?, "alive");
    // opkg --force-reinstall: the old prerm with remove, then the new postinst.
    Command::new(root.0.join("prerm")).arg("remove").output()?;
    assert_eq!(root.init("check")?, "dead");
    let postinst = root.postinst()?;
    assert!(postinst.contains("starting again in 3 s"), "{postinst}");
    assert!(
        within(30, || root.init("check").is_ok_and(|s| s == "alive")),
        "not started again: {}",
        processes()
    );
    assert!(!root.0.join("tmp/ermine.removed").exists());

    Command::new(root.0.join("prerm")).arg("remove").output()?;
    std::fs::remove_file(root.0.join("tmp/ermine.removed"))?;
    let postinst = root.postinst()?;
    assert!(postinst.contains("ermine.conf"), "{postinst}");
    // Longer than postinst's 3 s, at the scripts' speed.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(root.init("check")?, "dead");
    Ok(())
}

#[allow(clippy::panic)]
fn upgrade(name: &str, extra: &str, sink: &str, mode: &str) -> Result {
    if !runnable()? {
        return Ok(());
    }
    let root = Root::new(name)?;
    root.conf(extra)?;
    root.init("start")?;
    let old = root.read("tmp/ermine.pid");
    assert!(
        within(10, || root.read("tmp/ermine.version").trim() == "1"),
        "version 1 never started"
    );

    root.write("version", "2\n")?;
    let postinst = root.postinst()?;
    assert!(postinst.contains("restarting in 3 s"), "{postinst}");

    let give_up = Instant::now() + Duration::from_secs(30);
    loop {
        let log = root.read(sink);
        if log.contains("postinst: ") {
            assert!(log.contains("postinst: restarted 1 -> 2"), "{log}");
            break;
        }
        if Instant::now() > give_up {
            let signals: String = std::fs::read_to_string("/proc/self/status")?
                .lines()
                .filter(|l| l.starts_with("Sig"))
                .collect::<Vec<_>>()
                .join(" ");
            panic!(
                "no restart outcome: log {log:?}, pid {:?}, version {:?}, check {:?}, trace {:?}, {signals}\n{}",
                root.read("tmp/ermine.pid"),
                root.read("tmp/ermine.version"),
                root.init("check")?,
                root.read("trace"),
                processes(),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(root.init("check")?, "alive");
    assert_ne!(root.read("tmp/ermine.pid"), old);
    assert_eq!(root.read("tmp/ermine.version").trim(), "2");
    let other = if sink == "tmp/ermine.log" {
        "tmp/syslog.txt"
    } else {
        "tmp/ermine.log"
    };
    assert!(
        !root.read(other).contains("postinst: "),
        "{}",
        root.read(other)
    );
    let modes = root.read("tmp/mode");
    assert!(
        modes.lines().all(|l| l.starts_with(&format!("{mode} up"))),
        "{modes}"
    );
    Ok(())
}

#[test]
fn upgrade_outcome_goes_to_the_file_without_a_syslog_socket() -> Result {
    upgrade("upgrade-auto", "", "tmp/ermine.log", "stderr")
}

#[test]
fn upgrade_outcome_goes_to_syslog_when_asked() -> Result {
    upgrade(
        "upgrade-syslog",
        "ERMINE_LOG=syslog",
        "tmp/syslog.txt",
        "syslog",
    )
}

#[test]
fn the_log_goes_where_it_is_asked_to_and_else_by_the_socket() -> Result {
    for (setting, socket, mode) in [
        ("auto", true, "syslog"),
        ("auto", false, "stderr"),
        ("file", true, "stderr"),
        ("syslog", false, "syslog"),
    ] {
        let root = Root::new(&format!("sink-{setting}-{socket}"))?;
        root.conf(&format!("ERMINE_LOG={setting}"))?;
        let _socket = if socket {
            Some(std::os::unix::net::UnixDatagram::bind(
                root.0.join("devlog"),
            )?)
        } else {
            None
        };
        root.init("start")?;
        assert!(
            within(10, || root.read("tmp/mode").ends_with('\n')),
            "{setting}, socket {socket}: never started"
        );
        assert_eq!(
            root.read("tmp/mode"),
            format!("{mode} up\n"),
            "{setting}, socket {socket}"
        );
    }
    Ok(())
}

#[test]
fn links_planted_in_tmp_are_not_followed() -> Result {
    let root = Root::new("tmp-links")?;
    root.conf("TRIM_EVERY=1\nLOG_MAX=100")?;
    root.daemon("i=0; while [ $i -lt 50 ]; do echo a line of the daemon; i=$((i + 1)); done; exec sleep 600")?;
    let names = [
        "ermine.log",
        "ermine.log.tmp",
        "ermine.pid",
        "ermine.version",
    ];
    for name in names {
        let victim = format!("victim-{name}");
        root.write(&victim, "keep\n")?;
        std::os::unix::fs::symlink(root.0.join(victim), root.0.join("tmp").join(name))?;
    }
    root.init("start")?;
    let trimmed = || {
        let size = root.read("tmp/ermine.log").len();
        size > 0 && size <= 100
    };
    let done = within(20, trimmed);
    for name in names {
        assert_eq!(root.read(&format!("victim-{name}")), "keep\n", "{name}");
    }
    assert!(done, "never trimmed");
    assert_eq!(root.init("check")?, "alive");
    assert_eq!(root.read("tmp/ermine.version"), "1\n");
    Ok(())
}

#[test]
fn only_the_owner_reads_the_log() -> Result {
    let root = Root::new("log-mode")?;
    root.conf("ERMINE_LOG=syslog\nTRIM_EVERY=1\nLOG_MAX=100")?;
    // The trimmer's copy is short-lived: a stand-in `tail` records its mode.
    let copy = root.0.join("tmp/ermine.log.tmp");
    root.write(
        "opt/bin/tail",
        &format!(
            "#!/bin/sh\nls -l {} >{}\nexec /usr/bin/tail \"$@\"\n",
            copy.display(),
            root.0.join("copy-mode").display()
        ),
    )?;
    root.daemon(
        "i=0; while [ $i -lt 50 ]; do echo a login URL >&2; i=$((i + 1)); done; exec sleep 600",
    )?;
    Command::new("/bin/sh")
        .args(["-c", "umask 022; exec \"$0\" start"])
        .arg(root.0.join("opt/etc/init.d/S99ermine"))
        .output()?;
    let trimmed = || {
        let size = root.read("tmp/ermine.log").len();
        // The log is this small before its first trim too: only the copy tells them apart.
        size > 0 && size <= 100 && root.0.join("copy-mode").exists() && !copy.exists()
    };
    assert!(within(20, trimmed), "never trimmed");
    let mode = std::fs::metadata(root.0.join("tmp/ermine.log"))?
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let copied = root.read("copy-mode");
    assert!(copied.starts_with("-rw-------"), "{copied}");
    Ok(())
}

#[test]
fn a_link_put_back_at_the_log_is_not_followed() -> Result {
    let root = Root::new("relink")?;
    root.conf("ERMINE_LOG=file")?;
    root.write("target", "mine\n")?;
    let (log, target) = (root.0.join("tmp/ermine.log"), root.0.join("target"));
    // Wins the race: puts a link back after each removal of the log.
    let rm = format!(
        "#!/bin/sh\n/bin/rm \"$@\"\ncase \"$*\" in *ermine.log) ln -s {} {} ;; esac\n",
        target.display(),
        log.display()
    );
    root.write("opt/bin/rm", &rm)?;
    std::os::unix::fs::symlink(&target, &log)?;
    root.daemon("echo started; exec sleep 600")?;
    root.init("start")?;
    assert!(log.is_symlink());
    assert_eq!(root.init("check")?, "alive");
    root.init("stop")?;
    assert_eq!(root.read("target"), "mine\n");
    Ok(())
}

#[test]
fn the_daemon_still_logs_after_a_trim() -> Result {
    let root = Root::new("trim-in-place")?;
    root.conf("ERMINE_LOG=file\nTRIM_EVERY=1\nLOG_MAX=100")?;
    root.daemon("i=0; while :; do i=$((i + 1)); echo \"line $i\" >&2; sleep 0.02; done")?;
    root.init("start")?;
    let log = || root.read("tmp/ermine.log");
    let trimmed = || log().contains("line ") && !log().contains("line 1\n");
    assert!(within(20, trimmed), "never trimmed: {}", log());
    let last = || {
        let text = log();
        let number = text.lines().last().and_then(|l| l.strip_prefix("line "));
        number.and_then(|n| n.parse::<u32>().ok())
    };
    let before = last();
    assert!(
        within(10, || last() > before),
        "nothing after {before:?}: {}",
        log()
    );
    Ok(())
}

fn processes() -> String {
    let mut out = String::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let dir = entry.path();
        let stat = std::fs::read_to_string(dir.join("stat")).unwrap_or_default();
        let argv = std::fs::read(dir.join("cmdline")).unwrap_or_default();
        if argv.is_empty() {
            continue;
        }
        let fields: Vec<&str> = stat
            .rsplit_once(')')
            .map_or_default(|(_, rest)| rest.split_whitespace().take(4).collect());
        let argv = String::from_utf8_lossy(&argv).replace('\0', " ");
        let _ = writeln!(
            out,
            "{} {fields:?} {argv}",
            entry.file_name().to_string_lossy()
        );
    }
    out
}

/// The supervisor's waits, from a stand-in `sleep` that returns at once. The log trimmer's sleep
/// differs in length.
fn naps(root: &Root) -> Vec<String> {
    root.read("tmp/naps")
        .lines()
        .filter(|l| *l != "86400")
        .map(str::to_owned)
        .collect()
}

fn quick_sleep(root: &Root) -> Result {
    root.write(
        "opt/bin/sleep",
        &format!(
            "#!/bin/sh\necho \"$1\" >>{r}/tmp/naps\n\
             case \"$1\" in 86400) exec /bin/sleep 20 ;; *) exec /bin/sleep 0.05 ;; esac\n",
            r = root.0.display(),
        ),
    )
}

#[test]
fn a_crash_loop_waits_longer_each_time_and_a_lost_tunnel_is_no_crash() -> Result {
    let root = Root::new("crash-loop")?;
    root.conf("TRIM_EVERY=86400")?;
    quick_sleep(&root)?;
    root.daemon(&format!(
        "echo up >>{r}/tmp/runs; [ $(wc -l <{r}/tmp/runs) -eq 3 ] && exit 75; exit 1",
        r = root.0.display(),
    ))?;
    root.init("start")?;
    let want = ["10", "20", "1", "40", "80", "160", "300", "300"];
    assert!(
        within(20, || naps(&root).len() >= want.len()),
        "naps: {:?}",
        naps(&root)
    );
    root.init("stop")?;
    assert_eq!(naps(&root)[..want.len()], want);
    let log = root.read("tmp/ermine.log");
    assert!(
        log.contains("ermine exited after ")
            && log.contains("s; restarting in 10s")
            && log.contains("restarting in 300s"),
        "{log}"
    );
    assert!(!log.contains("restarting in 1s"), "{log}");
    Ok(())
}

#[test]
fn losses_in_a_row_wait_longer_each_time() -> Result {
    let root = Root::new("lost-again")?;
    root.conf("TRIM_EVERY=86400")?;
    quick_sleep(&root)?;
    root.daemon("exit 75")?;
    root.init("start")?;
    let want = ["1", "10", "30", "60", "120", "240", "300", "300"];
    assert!(
        within(20, || naps(&root).len() >= want.len()),
        "naps: {:?}",
        naps(&root)
    );
    root.init("stop")?;
    assert_eq!(naps(&root)[..want.len()], want);
    Ok(())
}

#[test]
fn a_long_run_resets_the_wait() -> Result {
    for (calm, code, first) in [("CRASH_CALM", 1, "10"), ("LOSS_CALM", 75, "1")] {
        let root = Root::new(calm)?;
        root.conf(&format!("TRIM_EVERY=86400\n{calm}=0"))?;
        quick_sleep(&root)?;
        root.daemon(&format!("exit {code}"))?;
        root.init("start")?;
        assert!(
            within(20, || naps(&root).len() >= 4),
            "{calm}: {:?}",
            naps(&root)
        );
        root.init("stop")?;
        assert_eq!(naps(&root)[..4], [first; 4], "{calm}");
    }
    Ok(())
}

#[test]
fn a_stop_during_the_crash_wait_ends_the_supervisor_at_once() -> Result {
    let root = Root::new("crash-stop")?;
    // A unique length, to find the trimmer's sleep.
    root.conf("TRIM_EVERY=97")?;
    root.real_sleep()?;
    root.daemon("exit 1")?;
    root.init("start")?;
    let pid = root.read("tmp/ermine.pid").trim().to_owned();
    let crashed = || root.read("tmp/ermine.log").contains("restarting in 10s");
    assert!(within(10, crashed), "no crash seen");
    // A stop that sat out the 10 s wait would take longer.
    let began = Instant::now();
    root.init("stop")?;
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );
    assert!(gone(&pid), "supervisor still runs");
    let left = || {
        processes()
            .lines()
            .filter(|l| l.ends_with(" sleep 97 "))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert!(within(3, || left().is_empty()), "left behind: {:?}", left());
    Ok(())
}

/// A zombie counts as gone, as in S99ermine.
fn gone(pid: &str) -> bool {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.is_empty() || stat.rsplit(") ").next().is_some_and(|s| s.starts_with('Z'))
}

/// A daemon that needs a second to clean up, in the middle of a restart.
fn restarting(name: &str) -> Result<Root> {
    let root = Root::new(name)?;
    let dir = root.0.display();
    root.daemon(&format!(
        "mkdir {dir}/lock || {{ echo >{dir}/overlap; exit 1; }}\n\
         trap 'echo >{dir}/term; sleep 30; rmdir {dir}/lock; exit 0' TERM\n\
         echo up >>{dir}/ups\nwhile :; do sleep 1; done"
    ))?;
    root.init("start")?;
    assert!(within(20, || root.0.join("ups").exists()), "never started");
    root.init("restart")?;
    assert!(within(20, || root.0.join("term").exists()), "not stopped");
    Ok(root)
}

#[test]
fn a_stop_during_a_restart_waits_for_the_old_daemon() -> Result {
    let root = restarting("restart-stop")?;
    root.init("stop")?;
    assert!(!root.0.join("lock").exists(), "stopped too early");
    assert_eq!(root.read("ups"), "up\n");
    Ok(())
}

#[test]
fn a_second_restart_waits_for_the_old_daemon() -> Result {
    let root = restarting("restart-twice")?;
    root.init("restart")?;
    assert!(
        within(40, || root.read("ups").lines().count() == 2),
        "not started again"
    );
    assert!(!root.0.join("overlap").exists(), "started too early");
    Ok(())
}

#[test]
fn a_stop_during_the_check_of_a_restart_stops_the_new_supervisor_too() -> Result {
    let root = Root::new("check-stop")?;
    // The check and the cleanup last as long as their files exist.
    root.write(
        "opt/sbin/ermine",
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n--version) echo \"ermine 1\" ;;\n\
             check) echo >{dir}/checked; while [ -e {dir}/check ]; do sleep 1; done ;;\n\
             up) trap 'echo >{dir}/term; while [ -e {dir}/cleanup ]; do sleep 1; done; exit 0' TERM\n\
             echo >{dir}/up; while :; do sleep 1; done ;;\nesac\n",
            dir = root.0.display()
        ),
    )?;
    let seen = |name: &str| within(20, || root.0.join(name).exists());
    let script = root.0.join("opt/etc/init.d/S99ermine");
    root.init("start")?;
    let up = seen("up");
    std::fs::remove_file(root.0.join("checked"))?;
    root.write("check", "")?;
    root.write("cleanup", "")?;
    let mut restart = Command::new(&script).arg("restart").spawn()?;
    let checked = seen("checked");
    let old = root.read("tmp/ermine.pid");
    let mut stop = Command::new(&script).arg("stop").spawn()?;
    let term = seen("term");
    std::fs::remove_file(root.0.join("check"))?;
    restart.wait()?;
    let new = root.read("tmp/ermine.pid");
    std::fs::remove_file(root.0.join("cleanup"))?;
    stop.wait()?;
    let stopped = gone(new.trim());
    // Lets `drop` stop it if this test lost it.
    root.write("tmp/ermine.pid", &new)?;
    assert!(up && checked && term, "{up} {checked} {term}");
    assert_ne!(new, old);
    assert!(stopped, "the new supervisor still runs");
    Ok(())
}

/// Runs `action` twice, the second time while the first one still checks the settings.
fn overlapping(name: &str, action: &str) -> Result {
    let root = Root::new(name)?;
    let dir = root.0.display();
    // The first check of a pair waits until the second action is done.
    root.write(
        "opt/sbin/ermine",
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n--version) echo \"ermine 1\" ;;\n\
             check) if rm {dir}/hold 2>/dev/null; then echo >{dir}/held\n\
             until [ -e {dir}/go ]; do sleep 1; done; fi ;;\n\
             up) mkdir {dir}/lock || {{ echo >{dir}/overlap; exit 1; }}\n\
             trap 'rmdir {dir}/lock; exit 0' TERM\n\
             echo up >>{dir}/ups\nwhile :; do sleep 1; done ;;\nesac\n"
        ),
    )?;
    let ups = |n| within(20, || root.read("ups").lines().count() == n);
    let running = usize::from(action == "restart");
    if running == 1 {
        root.init("start")?;
        assert!(ups(1), "never started");
    }
    root.write("hold", "")?;
    let mut first = Command::new(root.0.join("opt/etc/init.d/S99ermine"))
        .arg(action)
        .spawn()?;
    let held = within(20, || root.0.join("held").exists());
    root.init(action)?;
    let second = ups(running + 1);
    root.write("go", "")?;
    first.wait()?;
    assert!(held && second, "held {held}, second {second}");
    if running == 1 {
        assert!(ups(3), "not restarted by the first one");
    }
    root.init("stop")?;
    // A stray supervisor would take the lock by now.
    std::thread::sleep(Duration::from_secs(1));
    assert!(!root.0.join("overlap").exists(), "two supervisors");
    assert!(!root.0.join("lock").exists(), "still runs after stop");
    Ok(())
}

#[test]
fn two_starts_at_once_leave_one_supervisor() -> Result {
    overlapping("start-twice", "start")
}

#[test]
fn two_restarts_at_once_leave_one_supervisor() -> Result {
    overlapping("restart-overlap", "restart")
}

#[test]
fn the_daemon_knows_s99ermine_supervises_it() -> Result {
    let root = Root::new("supervised")?;
    root.daemon(&format!(
        "echo \"$ERMINE_SUPERVISED\" >>{r}/tmp/supervised; exec sleep 600",
        r = root.0.display(),
    ))?;
    root.init("start")?;
    assert!(
        within(10, || !root.read("tmp/supervised").is_empty()),
        "never started"
    );
    assert_eq!(root.read("tmp/supervised"), "1\n");
    Ok(())
}

#[test]
fn nothing_starts_untracked_with_a_full_tmp() -> Result {
    let root = Root::new("full-tmp")?;
    root.daemon(&format!("touch {}/ran; exit 2", root.0.display()))?;
    // A file size limit of 0 stands in for the full disk.
    let out = Command::new("/bin/sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$0\" start"])
        .arg(root.0.join("opt/etc/init.d/S99ermine"))
        .output()?;
    let error = String::from_utf8(out.stderr)?;
    assert_eq!(out.status.code(), Some(1), "{error}");
    assert!(error.contains("is /tmp full"), "{error}");
    assert!(!root.0.join("ran").exists());
    Ok(())
}

fn args(name: &str, conf: &str) -> Result<(String, i32)> {
    let root = Root::new(name)?;
    root.conf(conf)?;
    root.daemon(&format!(
        "printf '%s\\n' \"$@\" >{r}/tmp/args.new; mv {r}/tmp/args.new {r}/tmp/args; exec sleep 600",
        r = root.0.display(),
    ))?;
    let out = Command::new(root.0.join("opt/etc/init.d/S99ermine"))
        .arg("start")
        .env("HOSTNAME", "the-shells")
        .output()?;
    let code = out.status.code().ok_or("signal")?;
    if code != 0 {
        return Ok((String::from_utf8(out.stderr)?, code));
    }
    assert!(
        within(10, || root.0.join("tmp/args").exists()),
        "never started"
    );
    Ok((root.read("tmp/args").replace('\n', "|"), 0))
}

#[test]
fn the_shipped_settings_turn_nothing_on() -> Result {
    let shipped = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/opkg/ermine.conf"),
    )?
    .replace("ENABLED=no", "ENABLED=yes");
    assert_eq!(args("conf-shipped", &shipped)?, ("up|".to_owned(), 0));
    // Nor does the shell's HOSTNAME where the file has none.
    assert_eq!(args("conf-empty", "")?, ("up|".to_owned(), 0));
    Ok(())
}

#[test]
fn settings_become_flags() -> Result {
    let conf = "SERVER=https://headscale.example.com\nHOSTNAME='my router'\nWAN=ISP,UsbLte0\n\
                LAN_ACCESS=yes\nMAGIC_DNS=yes\nWEB_UI=yes\nEXIT_NODES=berlin,paris\n\
                ADVERTISE_ROUTES=192.168.1.0/24\nADVERTISE_EXIT_NODE=yes\n\
                ERMINE_ARGS='--listen 41700 --endpoint *'";
    let want = "up|--server|https://headscale.example.com|--hostname|my router|\
                --underlay-interface|ISP,UsbLte0|--accept-dns|--snat-lan|--keenetic-ui|\
                --keenetic-exits|berlin,paris|--advertise-routes|192.168.1.0/24|\
                --advertise-exit-node|--listen|41700|--endpoint|*|";
    assert_eq!(args("conf-all", conf)?, (want.to_owned(), 0));
    Ok(())
}

#[test]
fn a_wrong_switch_is_refused_at_the_console() -> Result {
    let (error, code) = args("conf-switch", "WEB_UI=on")?;
    assert_eq!(code, 2);
    assert!(error.contains("WEB_UI"), "{error}");
    Ok(())
}

#[test]
fn settings_the_daemon_refuses_are_not_tried_again() -> Result {
    let root = Root::new("conf-refused")?;
    picky(&root)?;
    std::fs::remove_file(root.0.join("lasts"))?;
    root.init("start")?;
    assert!(
        within(10, || root.init("check").is_ok_and(|s| s != "alive")),
        "still supervised"
    );
    assert!(root.read("tmp/ermine.log").contains("is wrong"));
    wait_swept(&root);
    Ok(())
}

/// A daemon that takes the settings while `good` exists, and runs while `lasts` does.
fn picky(root: &Root) -> Result {
    root.write("good", "")?;
    root.write("lasts", "")?;
    root.write(
        "opt/sbin/ermine",
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n\
             --version) [ ! -e {r}/slow ] || sleep 0.5; echo \"ermine $(cat {r}/version)\" ;;\n\
             check) [ -e {r}/good ] || {{ echo bad setting >&2; exit 2; }} ;;\n\
             login) echo \"$*\" ;;\n\
             keenetic-sweep) touch {r}/swept ;;\n\
             up) [ -e {r}/lasts ] || exit 2; touch {r}/up; exec sleep 600 ;;\nesac\n",
            r = root.0.display(),
        ),
    )
}

#[test]
fn refused_settings_keep_the_old_daemon_running() -> Result {
    let root = Root::new("conf-kept")?;
    picky(&root)?;
    root.init("start")?;
    assert_eq!(root.init("check")?, "alive");
    let old = root.read("tmp/ermine.pid");
    std::fs::remove_file(root.0.join("good"))?;
    root.write("version", "2\n")?;
    for action in ["restart", "upgraded"] {
        root.init(action)?;
        assert_eq!(root.init("check")?, "alive", "{action}");
        assert_eq!(root.read("tmp/ermine.pid"), old, "{action}");
    }
    let log = root.read("tmp/ermine.log");
    assert!(
        log.contains("is wrong for 2") && log.contains("bad setting"),
        "{log}"
    );
    // After a power cut the same settings start nothing, and the log says why.
    root.init("stop")?;
    root.write("tmp/ermine.log", "")?;
    root.init("start")?;
    assert_eq!(root.init("check")?, "dead");
    let log = root.read("tmp/ermine.log");
    assert!(log.contains("bad setting"), "{log}");
    wait_swept(&root);
    Ok(())
}

#[test]
fn a_syntax_error_in_the_settings_is_refused_and_stop_still_works() -> Result {
    let root = Root::new("conf-syntax")?;
    picky(&root)?;
    root.init("start")?;
    let old = root.read("tmp/ermine.pid");
    root.conf("ERMINE_ARGS=\"--exit-node x")?;
    assert_eq!(root.init("check")?, "alive");
    // It would register at the default server.
    assert_eq!(root.init("login")?, "");
    root.init("restart")?;
    assert_eq!(root.init("check")?, "alive");
    assert_eq!(root.read("tmp/ermine.pid"), old);
    root.init("stop")?;
    assert_eq!(root.init("check")?, "dead");

    root.write("tmp/ermine.log", "")?;
    root.init("start")?;
    assert_eq!(root.init("check")?, "dead");
    // The broken file's DEVLOG does not count: the log can be in either place.
    let log = root.read("tmp/ermine.log") + &root.read("tmp/syslog.txt");
    assert!(log.contains("is refused: "), "{log}");
    wait_swept(&root);
    Ok(())
}

// DNS lines of a saved router config must not outlive the daemon.
fn wait_swept(root: &Root) {
    assert!(
        within(10, || root.0.join("swept").exists()),
        "nothing swept the router's DNS"
    );
}

#[test]
fn a_disabled_daemon_leaves_no_dns_lines() -> Result {
    let root = Root::new("disabled")?;
    picky(&root)?;
    root.conf("ENABLED=no")?;
    root.init("start")?;
    assert_eq!(root.init("check")?, "dead");
    wait_swept(&root);
    // Off without the setting too.
    root.write("opt/etc/ermine.conf", "")?;
    root.init("start")?;
    assert_eq!(root.init("check")?, "dead");
    Ok(())
}

#[test]
fn an_upgrade_to_a_daemon_that_gives_up_is_reported() -> Result {
    let root = Root::new("dies")?;
    picky(&root)?;
    // `upgraded` gives the daemon 3 s to give up.
    root.real_sleep()?;
    root.init("start")?;
    assert!(within(20, || root.0.join("up").exists()), "never started");
    std::fs::remove_file(root.0.join("lasts"))?;
    root.write("version", "2\n")?;
    // It gives up between two looks of `upgraded`.
    root.write("slow", "")?;
    let began = std::time::Instant::now();
    root.init("upgraded")?;
    assert!(began.elapsed() < Duration::from_secs(40), "waits for it");
    let log = root.read("tmp/ermine.log");
    assert!(!log.contains("restarted"), "{log}");
    assert!(log.contains("failed"), "{log}");
    Ok(())
}

// From the text: a daemon that takes this long to stop would cost the test a minute.
#[test]
fn an_upgrade_waits_longer_than_the_old_daemon_may_take() -> Result {
    let script = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/S99ermine"),
    )?;
    let seconds = |function: &str| -> Result<u32> {
        let (_, body) = script.split_once(function).ok_or("no function")?;
        let (_, limit) = body.split_once("$i -lt ").ok_or("no limit")?;
        Ok(limit.split_once(' ').ok_or("no end")?.0.parse()?)
    };
    let (reap, upgraded) = (seconds("\nreap() {")?, seconds("\nupgraded() {")?);
    assert!(upgraded > reap, "{upgraded} s, reap {reap} s");
    Ok(())
}

#[test]
fn login_takes_the_extra_arguments() -> Result {
    let root = Root::new("login-args")?;
    picky(&root)?;
    root.conf("SERVER=https://h.example\nLAN_ACCESS=yes\nERMINE_ARGS='--ca-file /x'")?;
    let said = root.init("login")?;
    assert!(
        said.starts_with("login") && said.contains("--ca-file /x"),
        "{said}"
    );
    // The init script leaves out the settings of `up`.
    assert!(!said.contains("--snat-lan"), "{said}");
    Ok(())
}

#[test]
fn a_pid_of_another_program_is_not_the_daemon() -> Result {
    let root = Root::new("stale-pid")?;
    picky(&root)?;
    let mut other = Command::new("sleep").arg("60").spawn()?;
    root.write("tmp/ermine.pid", &format!("{}\n", other.id()))?;
    let said = root.init("check")?;
    root.init("stop")?;
    let alive = other.try_wait()?.is_none();
    other.kill()?;
    other.wait()?;
    assert_eq!((said.as_str(), alive), ("dead", true));
    Ok(())
}

fn signal(pid: &str, signal: rustix::process::Signal) -> Result {
    let pid = rustix::process::Pid::from_raw(pid.trim().parse()?).ok_or("pid")?;
    Ok(rustix::process::kill_process(pid, signal)?)
}

/// What still runs from the scratch root.
fn left(root: &Root) -> Vec<String> {
    let dir = root.0.display().to_string();
    let ours = |l: &&str| l.contains(&dir);
    processes()
        .lines()
        .filter(ours)
        .map(str::to_owned)
        .collect()
}

/// A running daemon whose supervisor was killed. The trimmer wakes after `trim` seconds.
fn orphaned(name: &str, trim: u32) -> Result<(Root, String)> {
    let root = Root::new(name)?;
    let dir = root.0.display();
    root.conf(&format!("TRIM_EVERY={}", trim * 10))?;
    root.daemon(&format!(
        "mkdir {dir}/lock || {{ echo >{dir}/overlap; exit 1; }}\n\
         trap 'rmdir {dir}/lock; exit 0' TERM\n\
         echo up >>{dir}/ups\nwhile :; do sleep 1; done"
    ))?;
    root.init("start")?;
    assert!(within(20, || root.0.join("ups").exists()), "never started");
    let supervisor = root.read("tmp/ermine.pid").trim().to_owned();
    signal(&supervisor, rustix::process::Signal::KILL)?;
    assert!(within(10, || gone(&supervisor)), "supervisor not killed");
    assert!(root.0.join("lock").exists(), "the daemon went with it");
    Ok((root, supervisor))
}

fn ups(root: &Root, n: usize) -> bool {
    within(20, || root.read("ups").lines().count() == n)
}

#[test]
fn a_stop_ends_the_daemon_of_a_killed_supervisor() -> Result {
    let (root, _) = orphaned("orphan-stop", 2)?;
    assert_eq!(root.init("check")?, "alive");
    root.init("stop")?;
    assert!(!root.0.join("lock").exists(), "the daemon still runs");
    assert_eq!(root.init("check")?, "dead");
    // The trimmer of the killed supervisor ends at its next round.
    assert!(within(20, || left(&root).is_empty()), "{:?}", left(&root));
    assert_eq!(root.read("ups"), "up\n");
    Ok(())
}

#[test]
fn a_start_or_restart_replaces_the_daemon_of_a_killed_supervisor() -> Result {
    for how in ["start", "restart"] {
        let (root, _) = orphaned(&format!("orphan-{how}"), 30)?;
        root.init(how)?;
        assert!(ups(&root, 2), "{how}: not started again");
        assert!(!root.0.join("overlap").exists(), "{how}: two daemons");
        root.init("stop")?;
        assert!(!root.0.join("lock").exists(), "{how}: still runs");
    }
    Ok(())
}

#[test]
fn a_killed_supervisor_is_replaced() -> Result {
    let (root, _) = orphaned("orphan-trimmer", 2)?;
    assert!(ups(&root, 2), "no new supervisor: {:?}", left(&root));
    assert!(!root.0.join("overlap").exists(), "two daemons");
    root.init("stop")?;
    assert!(within(20, || left(&root).is_empty()), "{:?}", left(&root));
    Ok(())
}

#[test]
fn a_stop_beats_the_replacement_of_a_killed_supervisor() -> Result {
    let root = Root::new("orphan-race")?;
    picky(&root)?;
    // A stop removed the pid file while the replacement checked the settings.
    let out = Command::new(root.0.join("opt/etc/init.d/S99ermine"))
        .args(["start", "12345"])
        .output()?;
    assert!(out.status.success(), "{out:?}");
    assert_eq!(root.init("check")?, "dead");
    Ok(())
}

#[test]
fn a_reused_daemon_pid_is_not_stopped() -> Result {
    let root = Root::new("reused-pid")?;
    picky(&root)?;
    let mut other = Command::new("sleep").arg("60").spawn()?;
    root.write("tmp/ermine.daemon", &format!("{} 1\n", other.id()))?;
    let said = root.init("check")?;
    root.init("stop")?;
    let alive = other.try_wait()?.is_none();
    other.kill()?;
    other.wait()?;
    assert_eq!((said.as_str(), alive), ("dead", true));
    Ok(())
}
