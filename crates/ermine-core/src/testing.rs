//! Test helpers shared across crates.
use std::process::Command;

/// This test binary again. Under QEMU without binfmt a MIPS binary cannot exec itself, so
/// `ERMINE_TEST_RUNNER` (for example `qemu-mipsel -L /usr/mipsel-linux-gnu`) runs it.
pub fn self_command() -> std::io::Result<Command> {
    let exe = std::env::current_exe()?;
    let runner = std::env::var("ERMINE_TEST_RUNNER").unwrap_or_default();
    let mut words = runner.split_whitespace();
    Ok(match words.next() {
        Some(program) => {
            let mut command = Command::new(program);
            command.args(words).arg(exe);
            command
        }
        None => Command::new(exe),
    })
}

/// Runs `test` alone in a child with `marker` set to `value` and asserts it passed.
pub fn run_child(test: &str, marker: &str, value: &str) -> std::io::Result<()> {
    let output = self_command()?
        .args(["--exact", test, "--nocapture"])
        .env(marker, value)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    // libtest also succeeds when no test has the name.
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test}: {stdout} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// False inside the child. In the parent, runs `test` in a child with `marker` set and returns
/// true once it passed.
pub fn rerun_in_child(test: &str, marker: &str) -> std::io::Result<bool> {
    if std::env::var_os(marker).is_some() {
        return Ok(false);
    }
    run_child(test, marker, "1")?;
    Ok(true)
}

/// Runs `test` alone under `unshare -rn` with `marker` set to `value`. Fails when the test
/// failed (libtest exits 101; unshare itself fails with 1) and skips on any other outcome.
pub fn in_user_namespace(test: &str, marker: &str, value: &str, what: &str) -> std::io::Result<()> {
    let status = Command::new("unshare")
        .arg("-rn")
        .arg(std::env::current_exe()?)
        .args(["--exact", test, "--test-threads=1", "--quiet"])
        .env(marker, value)
        .status();
    match status {
        Ok(status) if status.success() => Ok(()),
        Ok(status) if status.code() == Some(101) => {
            Err(std::io::Error::other(format!("{what} failed")))
        }
        other => {
            eprintln!("skipping {what}: {other:?}");
            Ok(())
        }
    }
}

/// Polls `done` until it holds, or false after `limit`.
pub fn within(limit: std::time::Duration, mut done: impl FnMut() -> bool) -> bool {
    let give_up = std::time::Instant::now() + limit;
    while !done() {
        if std::time::Instant::now() >= give_up {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    true
}

#[allow(clippy::expect_used)]
pub fn block_on<F: std::future::Future>(future: F) -> F::Output {
    crate::rt::block_on(future).expect("runtime")
}

/// Runs `client` against a server that sends `data`, whose first byte sizes the pipe.
#[allow(clippy::expect_used)]
pub fn fuzz_client<F: Future>(data: &[u8], client: impl FnOnce(tokio::io::DuplexStream) -> F) {
    use tokio::io::AsyncWriteExt as _;
    let Some((&first, wire)) = data.split_first() else {
        return;
    };
    // Without I/O, which would cost an epoll for each input.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build();
    runtime.expect("runtime").block_on(async {
        let (ours, theirs) = tokio::io::duplex(usize::from(first) + 1);
        let (mut drain, mut server) = tokio::io::split(theirs);
        let send = async {
            let _ = server.write_all(wire).await;
            let _ = server.shutdown().await;
        };
        let mut sink = tokio::io::sink();
        let _ = tokio::join!(send, tokio::io::copy(&mut drain, &mut sink), client(ours));
    });
}

#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::expect_used)]
pub fn block_paused<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("runtime")
        .block_on(future)
}

/// A fresh directory under the temp dir, removed on drop.
pub struct TempDir(std::path::PathBuf);

impl TempDir {
    /// Creates `ermine-<name>-<pid>-<n>`, mode 0700, unique within the process.
    pub fn new(name: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("ermine-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl std::ops::Deref for TempDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TempDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[should_panic(expected = "0 passed")]
    fn a_child_that_runs_no_test_fails() {
        super::run_child("tests::renamed", "ERMINE_NO_CHILD", "1").unwrap();
    }
}
