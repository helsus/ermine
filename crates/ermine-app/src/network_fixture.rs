//! Acceptance fixture without a control server, for disposable namespaces.
use ermine_core::helper;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub(crate) const DOMAIN: u8 = 8;
const MANY: usize = 300;
const RELAY_PORT: u16 = 54321;
pub(crate) fn serve(mut stream: std::os::unix::net::UnixStream) -> io::Result<()> {
    let bytes: Vec<u8> = ermine_core::wire::decode(&helper::read(&mut stream)?)?;
    let path = std::path::PathBuf::from(std::ffi::OsString::from_vec(bytes));
    ermine_core::runtime_dir::validate(&path, true, "ledger")?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
    ermine_core::helper::retain_tun(&file)?;
    helper::send_fd(&stream, helper::TUN, file.as_fd())
}
fn path_message(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    ermine_core::wire::encode(path.as_os_str().as_bytes())
}

pub(crate) fn run(mode: &str, interface: &str, directory: &Path) -> io::Result<()> {
    ermine_core::settings::install(ermine_core::settings::Startup {
        relay_server_port: Some(RELAY_PORT),
        ..Default::default()
    });
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    ermine_core::runtime_dir::validate(directory, true, "ledger")?;
    crate::network_helper::start()?;
    let result = (|| -> io::Result<()> {
        std::fs::write(directory.join("main.pid"), std::process::id().to_string())?;
        std::fs::write(
            directory.join("helper.pid"),
            crate::network_helper::pid()?.to_string(),
        )?;
        let runtime = std::env::var_os("RUNTIME_DIRECTORY").map(std::path::PathBuf::from);
        let runtime = runtime.as_deref().unwrap_or(directory);
        crate::lease(interface, runtime)?;
        let mut pending = None;
        if mode.starts_with("lock") {
            let many = mode == "lock-many";
            for index in 0..if many { MANY } else { 1 } {
                let path = if many {
                    directory.join(format!("object-{index}"))
                } else {
                    directory.join("object")
                };
                let mut stream = helper::connect(DOMAIN)?;
                let token = helper::tun_channel(&stream)?;
                helper::write(&mut stream, &path_message(&path))?;
                if mode != "lock-pending" {
                    helper::receive_tun(token)?;
                    continue;
                }
                let mut byte = [0];
                let until = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    match rustix::net::recv(
                        &stream,
                        &mut byte,
                        rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
                    ) {
                        Ok((1, _)) => break,
                        _ if std::time::Instant::now() < until => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        _ => return Err(io::Error::other("fixture descriptor was not queued")),
                    }
                }
                pending = Some(stream);
            }
        } else if mode != "lo" {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let _engine = if mode == "lo" {
            let ledger = crate::ledger_path(runtime, interface);
            Some(ermine_engine::network_fixture(interface, &ledger)?)
        } else {
            None
        };
        if mode == "lock-spawn-fail" {
            crate::network_helper::FAIL_REPLACEMENT.store(true, Ordering::Release);
        }
        std::fs::write(directory.join("ready"), [])?;
        if mode == "lock-terminal" {
            crate::network_helper::break_broker()?;
        }
        let handover = matches!(
            mode,
            "lock-handover" | "lock-pending" | "lock-many" | "lock-terminal"
        );
        loop {
            if handover && helper::failed() {
                drop(pending.take());
                helper::release_retention();
                std::fs::write(directory.join("handed-over"), [])?;
                while !directory.join("release").exists() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                break;
            }
            if !handover && (!crate::network_helper::continuing() || helper::failed()) {
                break;
            }
            if mode == "lock-eof" && directory.join("eof").exists() {
                helper::release_retention();
                crate::network_helper::close_broker();
                while !directory.join("release").exists() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        crate::network_helper::disconnect();
        Ok(())
    })();
    crate::network_helper::finish();
    result
}
