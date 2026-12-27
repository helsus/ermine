//! ndm requests run beside kernel cleanup, so ndmc cannot delay service exit.
use super::{Ndmc, Runner};
use ermine_core::helper;
use ermine_core::wire;
use std::io;
use std::os::unix::net::UnixStream;

static MAIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
pub fn configure(device: &str) {
    let _ = MAIN.set(device.to_ascii_lowercase());
}
/// A refusal by ndm never holds up the kernel's cleanup or a start. True: lines may be left.
pub fn recover() -> bool {
    recover_dns(ermine_net::cleanup::has_dns(), super::detect())
}
/// What a saved router config brought back after a reboot, which took the ledger.
pub fn sweep() {
    if let Some(path) = super::detect() {
        sweep_with(&mut Ndmc(path), ermine_core::instance::slot());
    }
}
/// The same for every slot but those that run, when no daemon will start. False: try again.
pub fn sweep_idle(running: impl Fn(u8) -> bool) -> bool {
    let Some(path) = super::detect() else {
        return false;
    };
    sweep_slots(&mut super::memo::Memo(&mut Ndmc(path)), running)
}
fn sweep_slots(r: &mut dyn Runner, running: impl Fn(u8) -> bool) -> bool {
    let mut clean = true;
    for slot in (0..ermine_core::instance::SLOTS).filter(|&slot| !running(slot)) {
        clean &= sweep_with(r, slot);
    }
    clean
}
fn sweep_with(r: &mut dyn Runner, slot: u8) -> bool {
    let lines = super::dns::sweep(r, slot)
        .inspect_err(|e| tracing::warn!("leftover ndm name-server lines: {e}"));
    let profiles = super::kdns::backend::sweep(r, slot)
        .inspect_err(|e| tracing::warn!("leftover ndm DNS profiles: {e}"));
    lines.is_ok() && profiles.is_ok()
}
pub fn release_ipv6(device: Option<&str>) {
    if let Some(main) = MAIN
        .get()
        .filter(|main| device.is_none_or(|d| main.eq_ignore_ascii_case(d)))
    {
        super::release_ipv6(main);
    }
}
/// After a reboot, a saved router config can have our lines, with no record of them.
pub fn expect_lines() {
    if let Some(device) = MAIN.get() {
        owe(device, super::detect().is_some());
    }
}
fn owe(device: &str, ndm: bool) {
    if ndm && super::ndm_interface(device).is_some() {
        let _ = ermine_net::cleanup::set_config(true)
            .inspect_err(|e| tracing::warn!("cleanup ledger: {e}"));
    }
}
// After the kernel cleanup: ndm may rebuild netfilter for this.
pub fn stand_down() {
    if let Some(device) = MAIN.get() {
        super::stand_down(device);
    }
}
fn recover_dns(needed: bool, path: Option<std::path::PathBuf>) -> bool {
    needed
        && path.is_none_or(|path| {
            ermine_net::cleanup::dns_removed(|| remove_dns(&mut Ndmc(path)))
                .inspect_err(|e| tracing::warn!("ndm name-server cleanup: {e}"))
                .is_err()
        })
}
// A crash can move this run to another slot: the lines keep the slot that wrote them.
fn ledger_slots() -> Vec<u8> {
    let live: Vec<u8> = ermine_core::instance::others()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    let mut slots = ermine_net::cleanup::slots();
    let own = ermine_core::instance::slot();
    if !slots.contains(&own) {
        slots.push(own);
    }
    slots.retain(|n| !live.contains(n));
    slots
}
pub const DOMAIN: u8 = 9;
pub(super) const DNS_CLEANUP: &str = "ermine dns-cleanup";
pub(super) const TAILNET_FIRST: &str = "ermine tailnet-first";
const TAILNET_MASK_BITS: u8 = 10;
const ADDRESS_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

pub(super) fn tailnet_first_args(command: &str) -> Option<&str> {
    command.strip_prefix(TAILNET_FIRST)?.strip_prefix(' ')
}

pub(super) fn internal(command: &str) -> Option<Result<String, String>> {
    let result = if command == DNS_CLEANUP {
        cleanup_dns()
    } else {
        tailnet_first(tailnet_first_args(command)?)
    };
    Some(result.map(|()| String::new()).map_err(|e| e.to_string()))
}

// ndm adds its address after ermine's, and translates the subnet of the first one.
fn tailnet_first(args: &str) -> io::Result<()> {
    let (device, ip) = args.split_once(' ').ok_or(io::ErrorKind::InvalidInput)?;
    let ip: std::net::Ipv4Addr = ip.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
    if !device.starts_with("opkgtun") || MAIN.get().is_some_and(|main| main != device) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let first = ipnet::Ipv4Net::new(ip, TAILNET_MASK_BITS)
        .map_err(|_| io::ErrorKind::InvalidInput)?
        .into();
    let deadline = std::time::Instant::now() + ADDRESS_WAIT;
    while !ermine_net::netlink::move_behind(device, first)? {
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "{device} has no {first} from ndm"
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Ok(())
}

fn cleanup_dns() -> io::Result<()> {
    ermine_net::cleanup::dns_removed(|| {
        let path = super::detect().ok_or_else(|| io::Error::other("ndmc unavailable"))?;
        remove_dns(&mut Ndmc(path))
    })
}

fn remove_dns(r: &mut dyn Runner) -> io::Result<()> {
    super::dns::cleanup_slots(r, &ledger_slots()).map_err(io::Error::other)
}
pub(super) fn is_ndm(command: &str) -> bool {
    !command.starts_with("ermine ")
}

pub(super) fn run(command: &str) -> Result<String, String> {
    (|| -> io::Result<String> {
        let mut stream = helper::connect(DOMAIN)?;
        helper::write(&mut stream, &wire::encode(command))?;
        let result: Result<String, String> = wire::decode(&helper::read(&mut stream)?)?;
        result.map_err(io::Error::other)
    })()
    .map_err(|e| e.to_string())
}
pub fn serve(mut stream: UnixStream) -> io::Result<()> {
    let command: String = wire::decode(&helper::read(&mut stream)?)?;
    let result = match internal(&command) {
        Some(result) => result,
        None => run_local(&command)?,
    };
    helper::write(&mut stream, &wire::encode(&result))
}
fn nat_device(command: &str) -> Option<&str> {
    let device = command.strip_prefix("no ").unwrap_or(command);
    device
        .strip_prefix("ip nat ")
        .filter(|d| d.starts_with("OpkgTun") && !d.contains(' '))
}

fn run_local(command: &str) -> io::Result<Result<String, String>> {
    let allowed = command.starts_with("show ")
        || command.starts_with("interface OpkgTun")
        || command.starts_with("ip name-server ")
        || command.starts_with("no ip name-server ")
        || command.contains("dns-proxy filter ")
        || command.starts_with("access-list _ERMINE")
        || command.starts_with("no access-list _ERMINE")
        || nat_device(command).is_some();
    if command.len() > 4096 || command.chars().any(char::is_control) || !allowed {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if nat_device(command).is_some_and(|device| {
        MAIN.get()
            .is_some_and(|main| *main != device.to_ascii_lowercase())
    }) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut exit = None;
    if let Some(rest) = command.strip_prefix("interface ") {
        let mut words = rest.split_whitespace();
        let device = words.next().ok_or(io::ErrorKind::InvalidInput)?;
        let creation = MAIN.get().is_none() && words.next().is_none();
        if !creation
            && MAIN
                .get()
                .is_none_or(|main| main != &device.to_ascii_lowercase())
        {
            let n = device
                .strip_prefix("OpkgTun")
                // parse() takes `+1` and `01`, which ndm need not read as 1.
                .filter(|n| !n.starts_with(['+', '0']))
                .and_then(|n| n.parse::<u32>().ok())
                .filter(|n| (1..=super::exits::MAX_N).contains(n))
                .ok_or(io::ErrorKind::InvalidInput)?;
            exit = Some(n);
        }
    }
    if command.contains("dns-proxy filter ") {
        exit = Some(profile_command_exit(command)?);
    }
    let _intent =
        if command.starts_with("ip name-server ") || command.starts_with("no ip name-server ") {
            Some(ermine_net::cleanup::ExternalCommand::dns()?)
        } else if let Some(n) = exit {
            Some(ermine_net::cleanup::ExternalCommand::exit(n)?)
        } else {
            None
        };
    Ok(super::detect()
        .ok_or_else(|| io::Error::other("ndmc unavailable"))
        .and_then(|path| Ndmc(path).run(command).map_err(io::Error::other))
        .map_err(|e| e.to_string()))
}

fn profile_command_exit(command: &str) -> io::Result<u32> {
    use super::kdns::{env, plan::Filter};
    let w: Vec<&str> = command.split_whitespace().collect();
    let no = w.first() == Some(&"no");
    let words = &w[usize::from(no)..];
    let name = match words {
        ["dns-proxy", "filter", "assign", "host", "profile", mac] if no => {
            let mac = env::parse_mac(mac).ok_or(io::ErrorKind::InvalidInput)?;
            let path = super::detect().ok_or_else(|| io::Error::other("ndmc unavailable"))?;
            env::read_proxy(&mut Ndmc(path))
                .map_err(io::Error::other)?
                .hosts
                .into_iter()
                .find_map(|(m, f)| match f {
                    Filter::Profile(p) => (m == mac).then_some(p),
                    Filter::Preset(_) => None,
                })
        }
        ["dns-proxy", "filter", "profile", name, rest @ ..] if !no || rest.is_empty() => {
            Some((*name).to_owned())
        }
        ["dns-proxy", "filter", "assign", "host", "profile", _, name] if !no => {
            Some((*name).to_owned())
        }
        _ => None,
    };
    name.and_then(|n| super::kdns::backend::profile_exit(ermine_core::instance::slot(), &n))
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exit_has_one_spelling() {
        for n in ["01", "+1", "0", "100", "x"] {
            let refused = run_local(&format!("interface OpkgTun{n} up"));
            let kind = refused.map_err(|e| e.kind());
            assert_eq!(kind, Err(io::ErrorKind::InvalidInput), "{n}");
        }
    }

    #[test]
    fn a_start_removes_what_a_saved_config_brought_back() {
        struct Saved {
            servers: String,
            proxy: &'static str,
            writes: Vec<String>,
        }
        impl Runner for Saved {
            fn tunnel_gone(&mut self) -> Result<bool, String> {
                Ok(false)
            }
            fn run(&mut self, cmd: &str) -> Result<String, String> {
                match cmd {
                    "show rc ip name-server" => return Ok(self.servers.clone()),
                    "show running-config" | "show rc dns-proxy" => {
                        return Ok(self.proxy.to_owned());
                    }
                    _ => self.writes.push(cmd.to_owned()),
                }
                Ok(String::new())
            }
        }
        let server = |domain: &str, on: &str| {
            format!(
                "config, name = name-server: \naddress: 100.100.100.100\nport: 1053\ndomain: {domain}\n{on}"
            )
        };
        let servers = [
            server("tail.ts.net", "on: OpkgTun0\n"),
            server("", ""),
            server("manual.example", ""),
        ];
        let proxy = "dns-proxy\n    filter profile ermine2 dns53 address 100.100.100.100 port 1102\n    \
                     filter profile ermine1x2 dns53 address 100.100.100.100 port 1152\n    \
                     filter profile kids dns53 address 192.0.2.1\n\
                     interface ISP\n    no ip name-servers\n!\n";
        let mut ndm = Saved {
            servers: servers.concat(),
            proxy,
            writes: Vec::new(),
        };
        sweep_with(&mut ndm, 0);
        assert_eq!(
            ndm.writes,
            [
                "no ip name-server 100.100.100.100:1053 tail.ts.net on OpkgTun0",
                "no dns-proxy filter profile ermine2",
            ]
        );

        ndm.writes.clear();
        assert!(sweep_slots(&mut ndm, |slot| slot == 0));
        assert_eq!(ndm.writes, ["no dns-proxy filter profile ermine1x2"]);
    }

    #[test]
    fn the_daemon_may_not_change_a_wan() {
        run_local("interface PPPoE0 no ip name-servers").unwrap_err();
        run_local("interface PPPoE0 down").unwrap_err();
    }

    #[test]
    fn a_start_owes_the_lines_of_a_saved_config() {
        if crate::tests::child(
            "ERMINE_SAVED_LINES_CHILD",
            "helper::tests::a_start_owes_the_lines_of_a_saved_config",
        )
        .is_some()
        {
            return;
        }
        let dir = ermine_core::testing::TempDir::new("saved-lines").unwrap();
        ermine_net::cleanup::open(&dir.join("ledger"), "opkgtun0").unwrap();
        owe("opkgtun0", false);
        owe("ermine0", true);
        assert!(!ermine_net::cleanup::config_owed());
        owe("opkgtun0", true);
        assert!(ermine_net::cleanup::config_owed());
    }

    #[test]
    fn a_running_instance_keeps_the_lines_of_its_slot() {
        use ermine_core::instance;
        if crate::tests::child(
            "ERMINE_LIVE_SLOT_CHILD",
            "helper::tests::a_running_instance_keeps_the_lines_of_its_slot",
        )
        .is_some()
        {
            return;
        }
        let dir = ermine_core::testing::TempDir::new("live-slot").unwrap();
        ermine_net::cleanup::open(&dir.join("ledger"), "opkgtun1").unwrap();
        ermine_net::cleanup::dns().unwrap();
        let place = instance::place(&dir, "ns");
        instance::set_runtime(&place);
        let other = instance::acquire(&place, None, Some(0), 0).unwrap();
        other.publish("opkgtun0").unwrap();
        instance::set(1);
        assert_eq!(ledger_slots(), [1]);
        drop(other);
        assert_eq!(ledger_slots(), [0, 1]);
    }

    #[test]
    fn missing_ndm_keeps_owned_cleanup_pending() {
        assert!(recover_dns(true, None));
        assert!(!recover_dns(false, None));
        assert!(!recover_dns(false, Some("unused".into())));
    }
}
