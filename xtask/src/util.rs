//! Helpers shared by the tasks.
use std::env;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;

pub(crate) type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

macro_rules! bail {
    ($($arg:tt)*) => { return Err(format!($($arg)*).into()) };
}
macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => { if $cond {} else { $crate::util::bail!($($arg)*) } };
}
/// Waits up to SECONDS for a condition, else fails.
macro_rules! wait {
    ($seconds:expr, $cond:expr, $($arg:tt)*) => {
        $crate::util::ensure!($crate::util::eventually($seconds, || $cond), $($arg)*)
    };
}
macro_rules! cmd {
    ($program:expr $(, $arg:expr)* $(,)?) => {{
        #[allow(unused_mut)]
        let mut command = std::process::Command::new($program);
        $(command.arg($arg);)*
        command
    }};
}
pub(crate) use {bail, cmd, ensure, wait};

pub(crate) fn root() -> &'static Path {
    let xtask = Path::new(env!("CARGO_MANIFEST_DIR"));
    xtask.parent().unwrap_or(xtask)
}

/// The variable, or an empty string.
pub(crate) fn var(name: &str) -> String {
    env::var(name).unwrap_or_default()
}

pub(crate) fn var_or(name: &str, default: &str) -> String {
    Some(var(name))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

pub(crate) fn need(name: &str) -> Result<String> {
    let value = var(name);
    ensure!(!value.is_empty(), "{name} is not set");
    Ok(value)
}

pub(crate) fn number<T: std::str::FromStr>(name: &str, default: T) -> Result<T> {
    let value = var(name);
    if value.is_empty() {
        return Ok(default);
    }
    value
        .parse()
        .map_err(|_| format!("{name}: not a number: {value}").into())
}

pub(crate) fn target_dir() -> PathBuf {
    env::var_os("CARGO_TARGET_DIR").map_or_else(|| root().join("target"), PathBuf::from)
}

pub(crate) fn cache_dir() -> PathBuf {
    let home = var_or("XDG_CACHE_HOME", &format!("{}/.cache", var("HOME")));
    Path::new(&home).join("ermine-bench")
}

pub(crate) fn nightly() -> Result<String> {
    Ok(format!("+{}", need("ERMINE_NIGHTLY")?))
}

/// Cargo without the variables of `cargo run`, which break `cargo +nightly`.
pub(crate) fn cargo() -> Command {
    let mut command = Command::new("cargo");
    for (name, _) in env::vars_os() {
        let text = name.to_string_lossy();
        if text.starts_with("CARGO_PKG_")
            || text.starts_with("CARGO_MANIFEST_")
            || matches!(&*text, "CARGO" | "RUSTUP_TOOLCHAIN" | "LD_LIBRARY_PATH")
        {
            command.env_remove(&name);
        }
    }
    command.current_dir(root());
    command
}

pub(crate) fn sh(line: &str) -> Command {
    cmd!("sh", "-ec", line)
}

pub(crate) trait Run {
    /// Runs with inherited output.
    fn run(&mut self) -> Result;
    /// Runs and returns stdout.
    fn text(&mut self) -> Result<String>;
    /// Runs with the output discarded; true if it succeeds.
    fn ok(&mut self) -> bool;
}

impl Run for Command {
    fn run(&mut self) -> Result {
        let status = self.status().map_err(|e| format!("{self:?}: {e}"))?;
        ensure!(status.success(), "{self:?}: {status}");
        Ok(())
    }

    fn text(&mut self) -> Result<String> {
        let out = self.output().map_err(|e| format!("{self:?}: {e}"))?;
        let Output { status, stderr, .. } = &out;
        ensure!(
            status.success(),
            "{self:?}: {status}\n{}",
            String::from_utf8_lossy(stderr).trim()
        );
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn ok(&mut self) -> bool {
        self.stdout(Stdio::null()).stderr(Stdio::null());
        self.status().is_ok_and(|s| s.success())
    }
}

pub(crate) fn which(program: &str) -> bool {
    env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|d| d.join(program).is_file())
}

pub(crate) fn pause(seconds: f64) {
    sleep(Duration::from_secs_f64(seconds));
}

static STOPPED: LazyLock<Arc<AtomicBool>> = LazyLock::new(Arc::default);

/// From now on Ctrl-C and SIGTERM only make `stopped` true.
pub(crate) fn catch_signals() -> Result {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    for signal in [SIGHUP, SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&STOPPED))?;
    }
    Ok(())
}

pub(crate) fn stopped() -> bool {
    STOPPED.load(Ordering::Relaxed)
}

/// Polls until the condition holds, the time is over, or a signal came.
pub(crate) fn eventually(seconds: u64, mut condition: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(seconds);
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= end || stopped() {
            return false;
        }
        pause(0.2);
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A private directory, removed on drop.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> Result<Self> {
        Self::under(&env::temp_dir(), name)
    }

    pub(crate) fn under(parent: &Path, name: &str) -> Result<Self> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = parent.join(format!("ermine-{name}.{}{now}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(dir))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The text of a file, or an empty string.
pub(crate) fn read(path: impl AsRef<Path>) -> String {
    fs::read(path).map_or_else(
        |_| String::new(),
        |b| String::from_utf8_lossy(&b).into_owned(),
    )
}

pub(crate) fn append(path: &Path, text: &str) -> Result {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    Ok(file.write_all(text.as_bytes())?)
}

pub(crate) fn write_private(path: &Path, text: &str) -> Result {
    let mut options = fs::OpenOptions::new();
    let mut file = options
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    Ok(file.write_all(text.as_bytes())?)
}

pub(crate) fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or_default(|n| n.to_string_lossy().into_owned())
}

/// Group `group` of the first match; a bad pattern matches nothing.
pub(crate) fn group(pattern: &str, text: &str, group: usize) -> Option<String> {
    let found = Regex::new(pattern).ok()?.captures(text)?;
    Some(found.get(group)?.as_str().to_owned())
}

/// The first group of the first match.
pub(crate) fn find(pattern: &str, text: &str) -> Option<String> {
    group(pattern, text, 1)
}

pub(crate) fn matches(pattern: &str, text: &str) -> bool {
    group(pattern, text, 0).is_some()
}

pub(crate) fn sha256(data: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, data))
}

pub(crate) fn fetch_pinned(url: &str, hash: &str, out: &Path) -> Result {
    let good = |path: &Path| fs::read(path).is_ok_and(|data| sha256(&data) == hash);
    if good(out) {
        return Ok(());
    }
    if let Some(dir) = out.parent() {
        fs::create_dir_all(dir)?;
    }
    let part = out.with_extension("part");
    cmd!(
        "curl",
        "-fsSL",
        "--retry",
        "3",
        "--connect-timeout",
        "20",
        "-m",
        "300",
        "-o",
        &part,
        url
    )
    .run()?;
    let got = sha256(&fs::read(&part)?);
    ensure!(got == hash, "{url} has sha256 {got}, not {hash}");
    Ok(fs::rename(&part, out)?)
}
