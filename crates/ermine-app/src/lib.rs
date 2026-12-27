#![warn(missing_debug_implementations, unreachable_pub)]

//! A small Linux userspace `WireGuard` client for Tailscale-compatible control servers.
#[cfg(not(target_os = "linux"))]
compile_error!("ermine supports Linux only");

mod cli;
#[cfg(feature = "network-fixture")]
mod network_fixture;
mod network_helper;
mod svc;
mod upgrade;

use ermine_control as control;
use ermine_core::{settings, underlay};
use ermine_disco::netcheck;
use ermine_dns as dns;
use ermine_engine as engine;
#[cfg(feature = "profiling")]
use ermine_engine::profiler;
use ermine_engine::{runtime, status};
use ermine_io::dataplane;
#[cfg(feature = "keenetic")]
use ermine_keenetic as keenetic;
use ermine_localapi as localapi;
use ermine_net::routing;

use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
static LEASE: Mutex<Option<(ermine_core::runtime_dir::Namespace, std::fs::File)>> =
    Mutex::new(None);
static SLOT: Mutex<Option<ermine_core::instance::Lease>> = Mutex::new(None);
fn release_claims() {
    ermine_core::small::lock(&SLOT).take();
    ermine_core::small::lock(&LEASE).take();
}

use crate::control::{ControlConfig, PreparedControl, Reporter};

use crate::cli::{Command, Common};

#[derive(Debug, thiserror::Error)]
enum AppError {
    #[error("auth key must contain 1 to 4096 bytes")]
    InvalidAuthKey,
    #[error("cannot open auth key file: {0}")]
    OpenAuthKey(#[source] std::io::Error),
    #[error("cannot inspect auth key file: {0}")]
    InspectAuthKey(#[source] std::io::Error),
    #[error("cannot read auth key file: {0}")]
    ReadAuthKey(#[source] std::io::Error),
    #[error("auth key file must be a regular file, at most 4096 bytes, and closed to other users")]
    InvalidAuthKeyFile,
    #[error("auth key file exceeds 4096 bytes")]
    AuthKeyFileTooLong,
    #[error(
        "{} belongs to another user: log in as that user, or open the URL that `ermine status` or the service log shows",
        .0.display()
    )]
    ForeignState(PathBuf),
    #[error("failed to prepare control connection: {0}")]
    PrepareControl(#[source] std::io::Error),
    #[error("cannot protect process memory from dumps and tracing: {0}")]
    ProtectMemory(#[source] std::io::Error),
    #[error("cannot initialize runtime: {0}")]
    Runtime(#[source] std::io::Error),
    #[error("control connection failed: {0}")]
    Control(#[source] std::io::Error),
    #[error("cannot bind UDP socket: {0}")]
    Bind(#[source] std::io::Error),
    #[error(
        "--dns-listen {0} takes the port of MagicDNS: name one address, such as the LAN address"
    )]
    DnsListen(std::net::SocketAddr),
    #[error("{0}")]
    #[cfg_attr(not(feature = "keenetic"), allow(dead_code))]
    Keenetic(String),
    #[error(transparent)]
    Engine(#[from] engine::EngineError),
}

impl AppError {
    /// 2: a wrong option, which stops the restarts.
    const fn status(&self) -> i32 {
        if matches!(self, Self::DnsListen(_)) {
            2
        } else {
            1
        }
    }
}

fn control_config(
    common: Common,
    routable_ips: Vec<ipnet::IpNet>,
    reporter: Option<Arc<Reporter>>,
) -> std::result::Result<ControlConfig, AppError> {
    control::root_store(common.ca_file.as_deref()).map_err(AppError::PrepareControl)?;
    let state_path = identity_file(&common).map(Path::to_path_buf);
    let lookups = ermine_core::lookups::Options {
        server: control::server_host(&common.server).map_err(AppError::PrepareControl)?,
        ..common.lookups.clone()
    };
    ermine_core::lookups::configure(&common.state, lookups);
    ermine_disco::portmap::configure(&common.state);
    let auth_key = if let Some(path) = common.auth_key_file {
        Some(read_auth_key(&path)?)
    } else {
        let key = std::env::var("ERMINE_AUTH_KEY").map(zeroize::Zeroizing::new);
        key.ok()
            .map(|key| zeroize::Zeroizing::new(key.trim().to_owned()))
            .filter(|key| !key.is_empty())
    };
    if let Some(key) = &auth_key {
        check_auth_key(key)?;
    }
    let hostname = common.hostname.unwrap_or_else(|| {
        let uname = rustix::system::uname();
        default_hostname(uname.nodename().to_str().unwrap_or_default()).to_owned()
    });
    Ok(ControlConfig {
        state_path,
        server_url: common.server,
        auth_key,
        hostname,
        endpoints: common.endpoint,
        ca_file: common.ca_file,
        routable_ips,
        tags: common.tags,
        reporter,
        tailscaled_state: common.tailscaled_state,
    })
}

/// The first label of the system's name, as in tailscaled.
fn default_hostname(nodename: &str) -> &str {
    match nodename.split('.').next() {
        None | Some("" | "(none)" | "localhost") => "ermine",
        Some(name) => name,
    }
}

/// `ermine login` as root would leave a state file that the service cannot read.
fn check_owner(state: &Path, uid: u32) -> std::result::Result<(), AppError> {
    let foreign = match (std::fs::metadata(state), state.parent()) {
        (Ok(file), _) => file.uid() != uid,
        // Others may write to a directory of root, such as /tmp.
        (Err(_), Some(dir)) => {
            std::fs::metadata(dir).is_ok_and(|dir| dir.uid() != uid && dir.uid() != 0)
        }
        (Err(_), None) => false,
    };
    if foreign {
        return Err(AppError::ForeignState(state.to_owned()));
    }
    Ok(())
}

/// The file that holds the identity; none for `--state mem:`.
fn identity_file(common: &cli::Common) -> Option<&Path> {
    (!common.ephemeral).then_some(&common.state)
}

fn check_auth_key(key: &str) -> std::result::Result<(), AppError> {
    if key.is_empty() || key.len() > 4096 {
        return Err(AppError::InvalidAuthKey);
    }
    Ok(())
}

fn read_auth_key(path: &Path) -> std::result::Result<zeroize::Zeroizing<String>, AppError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(AppError::OpenAuthKey)?;
    let metadata = file.metadata().map_err(AppError::InspectAuthKey)?;
    // systemd grants access to a credential through an ACL, which shows as group read.
    let credential = std::env::var_os("CREDENTIALS_DIRECTORY")
        .is_some_and(|dir| !dir.is_empty() && path.parent() == Some(Path::new(&dir)));
    let others = if credential { 0o037 } else { 0o077 };
    if !metadata.is_file() || metadata.permissions().mode() & others != 0 || metadata.len() > 4096 {
        return Err(AppError::InvalidAuthKeyFile);
    }
    let mut contents = zeroize::Zeroizing::new(Vec::with_capacity(4097));
    file.take(4097)
        .read_to_end(&mut contents)
        .map_err(AppError::ReadAuthKey)?;
    if contents.len() > 4096 {
        return Err(AppError::AuthKeyFileTooLong);
    }
    let key = std::str::from_utf8(&contents).map_err(|error| {
        AppError::ReadAuthKey(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    })?;
    Ok(zeroize::Zeroizing::new(key.trim().to_owned()))
}

struct Daemon {
    config: PreparedControl,
    listen: u16,
    interface: String,
    dataplane: dataplane::Config,
    reporter: Arc<Reporter>,
    endpoints: Vec<std::net::SocketAddr>,
    routing: routing::Options,
    localapi: localapi::Options,
    port_mapping: bool,
    underlay: Option<network_helper::StopGuard<ermine_net::underlay::Guard>>,
}

fn prepare(mut options: cli::Up) -> std::result::Result<Daemon, AppError> {
    check_paths(&options, strict_paths())?;
    check_dns_listen(&options, on_router())?;
    #[cfg(feature = "keenetic")]
    refuse_memory_on_keenetic(&options.common, keenetic::ndm_present)?;
    if options.routing.exit_node_allow_lan && options.routing.exit_node.is_none() {
        tracing::warn!("--exit-node-allow-lan does nothing without --exit-node");
    }
    ermine_core::selection::set_family(options.routing.underlay_family);
    settings::set_pqc(options.pqc);
    settings::set_pqc_require(std::mem::take(&mut options.pqc_require));
    dns::configure(
        options.dns_listen,
        options.accept_dns,
        wants_service(&options),
    );
    let runtime =
        ermine_core::runtime_dir::directory(std::env::var_os("RUNTIME_DIRECTORY").as_deref())
            .map_err(AppError::Runtime)?;
    ermine_core::persist::set_runtime(&runtime);
    if options.common.ephemeral {
        // Never a file: it keys locks and records, which stay in RAM with it.
        options.common.state = runtime.join(&options.common.state);
    }
    let slot = take_slot(&mut options, &runtime)?;
    for claim in slot.claims() {
        network_helper::retain_claim(claim).map_err(AppError::Runtime)?;
    }
    // DoH upstreams use control's roots and --ca-file.
    let tls =
        control::tls_config(options.common.ca_file.as_deref()).map_err(AppError::PrepareControl)?;
    dns::doh::set_tls(&tls);
    #[cfg(not(feature = "keenetic"))]
    let routes_in_main = false;
    #[cfg(feature = "keenetic")]
    let routes_in_main = keenetic_start(&mut options, &slot, &runtime)?;
    #[cfg(not(feature = "keenetic"))]
    {
        network_helper::publish(|| slot.publish(&options.interface)).map_err(AppError::Runtime)?;
        lease(&options.interface, &runtime).map_err(AppError::Runtime)?;
    }
    network_helper::publish(|| {
        *ermine_core::small::lock(&SLOT) = Some(slot);
        Ok(())
    })
    .map_err(AppError::Runtime)?;
    settings::install(settings::Startup {
        relay_server_port: options.relay_port,
        relay_offload_off: options.dataplane.offload == dataplane::Offload::Off,
        routes_in_main,
        #[cfg(feature = "keenetic")]
        refresh_name_servers: Some(keenetic::remember_name_servers),
        #[cfg(not(feature = "keenetic"))]
        refresh_name_servers: None,
    });
    let underlay = select_underlay(&options.routing, &options.interface)?;
    let routable_ips = options.routing.routable_ips();
    if routable_ips.iter().any(|net| net.prefix_len() == 0) {
        dns::serve_exit_clients(&options.interface);
    }
    let features = [
        cfg!(feature = "keenetic").then_some("keenetic"),
        cfg!(feature = "profiling").then_some("profiling"),
    ];
    ermine_core::metrics::start(&features.into_iter().flatten().collect::<Vec<_>>());
    ermine_core::metrics::set_advertised_routes(subnet_count(&routable_ips));
    let reporter = Arc::new(Reporter::default());
    let endpoints = options.common.endpoint.clone();
    let ca_file = options.common.ca_file.clone();
    let ledger = Some(ledger_path(&runtime, &options.interface));
    let config = control_config(options.common, routable_ips, Some(Arc::clone(&reporter)))?;
    Ok(Daemon {
        config: PreparedControl::new(config).map_err(AppError::PrepareControl)?,
        listen: options.listen,
        interface: options.interface,
        dataplane: dataplane_config(
            options.dataplane,
            &options.routing,
            ermine_core::runtime_dir::flash_router(),
            (ledger, ca_file),
        ),
        reporter,
        endpoints,
        routing: options.routing,
        localapi: options.localapi,
        port_mapping: options.port_mapping,
        underlay,
    })
}

// Without exit routes, as in tailscaled.
fn subnet_count(routes: &[ipnet::IpNet]) -> usize {
    routes.iter().filter(|r| r.prefix_len() != 0).count()
}

/// `MagicDNS` on the host is opt-in; Keenetic exit entries resolve through it too.
fn wants_service(up: &cli::Up) -> bool {
    #[cfg(feature = "keenetic")]
    let exits = up.keenetic_exits.is_some();
    #[cfg(not(feature = "keenetic"))]
    let exits = false;
    up.accept_dns || exits
}

fn on_router() -> bool {
    #[cfg(feature = "keenetic")]
    return keenetic::detect().is_some();
    #[cfg(not(feature = "keenetic"))]
    false
}

/// The service address and a wildcard socket cannot share a port. The slot is not known yet:
/// without `--instance`, assume 0, the one with the service.
fn check_dns_listen(up: &cli::Up, router: bool) -> std::result::Result<(), AppError> {
    let port = if router {
        ermine_core::instance::dns_fallback_port_of(0)
    } else {
        53
    };
    match up.dns_listen {
        Some(addr)
            if addr.ip().is_unspecified()
                && addr.port() == port
                && wants_service(up)
                && up.instance.unwrap_or(0) == 0 =>
        {
            Err(AppError::DnsListen(addr))
        }
        _ => Ok(()),
    }
}

#[cfg(feature = "keenetic")]
fn keenetic_start(
    options: &mut cli::Up,
    slot: &ermine_core::instance::Lease,
    runtime: &Path,
) -> std::result::Result<bool, AppError> {
    keenetic::install();
    let flags = [
        ("--keenetic-ui", options.keenetic_ui.is_some()),
        ("--keenetic-exits", options.keenetic_exits.is_some()),
    ];
    for (flag, _) in flags.iter().filter(|f| f.1) {
        keenetic::require(flag).map_err(AppError::Keenetic)?;
    }
    let chosen = (!options.auto.interface).then(|| options.interface.clone());
    // Choose and publish under one lock, or two instances can take the same OpkgTun.
    let choosing = ermine_core::instance::choosing().map_err(AppError::Runtime)?;
    let device = keenetic::main_interface(
        chosen.as_deref(),
        &options.interface,
        &options.common.state,
        options.dataplane.mtu,
    )
    .map_err(AppError::Keenetic)?;
    if options.interface != device || options.auto.interface {
        tracing::info!("interface: {device}");
    }
    options.interface = device;
    network_helper::publish(|| slot.publish(&options.interface)).map_err(AppError::Runtime)?;
    drop(choosing);
    lease(&options.interface, runtime).map_err(AppError::Runtime)?;
    keenetic::bring_up();
    keenetic::set_zone(&mut options.routing, keenetic::managed().is_some());
    keenetic::scope_snat_lan(&mut options.routing);
    keenetic::forwarding::set(
        options.routing.advertise_exit_node,
        &options.routing.advertise_routes,
        !options.routing.no_snat_subnet_routes,
    );
    keenetic::follow_lan(&options.routing);
    let web_ui = keenetic::configure(
        options.keenetic_ui.take(),
        &options.interface,
        options.routing.exit_node.is_some(),
    );
    keenetic::dns::configure(&options.common.state);
    if let Some(names) = options.keenetic_exits.take() {
        keenetic::exits::configure(
            names,
            &options.interface,
            &options.common.state,
            &options.common.server,
        );
    }
    // Before the TUN opens, so a tunnel cannot outrank the WAN yet.
    keenetic::remember_name_servers();
    // Only instance 0 can own main.
    Ok(web_ui && slot.slot() == 0)
}

// Where the slot locks of running instances are.
#[cfg(feature = "keenetic")]
fn running_place() -> Option<PathBuf> {
    ermine_core::runtime_dir::existing(std::env::var_os("RUNTIME_DIRECTORY").as_deref())
        .zip(ermine_core::runtime_dir::Namespace::current().ok())
        .map(|(runtime, ns)| ermine_core::instance::place(&runtime, ns.key()))
}

fn select_underlay(
    routing: &routing::Options,
    tun: &str,
) -> std::result::Result<Option<network_helper::StopGuard<ermine_net::underlay::Guard>>, AppError> {
    ermine_net::underlay::spawn(ermine_net::underlay::Config {
        interfaces: routing.underlay_interface.clone(),
        exclude: routing.underlay_exclude.clone(),
        tun: tun.to_owned(),
    })
    .map(|guard| guard.map(network_helper::StopGuard::new))
    .map_err(AppError::Runtime)
}

fn strict_paths() -> bool {
    #[cfg(test)]
    if tests::STRICT.get() {
        return true;
    }
    ermine_core::runtime_dir::flash_router()
}

// Before any side effect: a refused path must leave no ndm interface, slot or state behind.
fn check_paths(options: &cli::Up, strict: bool) -> std::result::Result<(), AppError> {
    if let Some(path) = options.dataplane.stats_file.as_deref() {
        ermine_core::runtime_dir::validate(path, strict, "stats file")
            .map_err(AppError::Runtime)?;
    }
    Ok(())
}

/// What `up` would refuse in its options and the files they name.
fn check(up: &cli::Up) -> std::result::Result<(), AppError> {
    check_paths(up, strict_paths())?;
    check_dns_listen(up, on_router())?;
    #[cfg(feature = "keenetic")]
    refuse_memory_on_keenetic(&up.common, keenetic::ndm_present)?;
    control::root_store(up.common.ca_file.as_deref()).map_err(AppError::PrepareControl)?;
    let key = up.common.auth_key_file.as_deref().map(read_auth_key);
    key.transpose()?.map_or(Ok(()), |key| check_auth_key(&key))
}

/// ndm keeps the interface across reboots, but each start would register a new node.
#[cfg(feature = "keenetic")]
fn refuse_memory_on_keenetic(
    common: &cli::Common,
    ndm: impl FnOnce() -> bool,
) -> std::result::Result<(), AppError> {
    if common.ephemeral && ndm() {
        return Err(AppError::Keenetic(
            "--state mem: is not supported on Keenetic: ndm keeps the tunnel across reboots".into(),
        ));
    }
    Ok(())
}

/// The kernel names `lo` as the device of IPv6 `throw` and `unreachable` routes: those don't count.
fn devices_in_52(routes: impl Iterator<Item = ermine_net::netlink::RouteEntry>) -> Vec<u32> {
    routes
        .filter(|route| route.table == settings::TABLE && route.is_unicast() && route.oif != 0)
        .map(|route| route.oif)
        .collect()
}

fn take_slot(
    options: &mut cli::Up,
    runtime: &Path,
) -> std::result::Result<ermine_core::instance::Lease, AppError> {
    use ermine_core::instance;
    let state = instance::lock_state(runtime, &options.common.state).map_err(AppError::Runtime)?;
    ermine_core::state::sweep_temps(&options.common.state);
    network_helper::start().map_err(AppError::Runtime)?;
    network_helper::track_recovery(state.file()).map_err(AppError::Runtime)?;
    // tailscaled holds slot 0's numbers: table 52, its rules and 100.100.100.100.
    let rule_into_52 = [ermine_net::netlink::AF_INET, ermine_net::netlink::AF_INET6]
        .into_iter()
        .filter_map(|family| ermine_net::netlink::rules(family).ok())
        .flatten()
        .any(|rule| rule.table == settings::TABLE);
    let memory = instance::memory_path(&options.common.state);
    let routes = [ermine_net::netlink::AF_INET, ermine_net::netlink::AF_INET6]
        .into_iter()
        .filter_map(|family| ermine_net::netlink::routes(family).ok())
        .flatten();
    let devices_in_52 = devices_in_52(routes);
    let namespace = ermine_core::runtime_dir::Namespace::current().map_err(AppError::Runtime)?;
    let place = instance::place(runtime, namespace.key());
    // On Keenetic the TUN is chosen later: the slot lock has the crashed run's name.
    let own: Vec<u32> = std::iter::once(options.interface.clone())
        .chain(instance::published(&place, 0))
        .filter_map(|name| ermine_net::netlink::ifindex(&name).ok())
        .collect();
    let ours = instance::left_by_us(
        instance::remembered(&memory) == Some(0),
        &devices_in_52,
        &own,
    );
    let tailscale0 = ermine_net::netlink::ifindex("tailscale0").is_ok();
    let first = u8::from(instance::tailscaled_present(
        tailscale0,
        rule_into_52 && !ours,
        &place,
    ));
    let mut slot = instance::acquire(&place, Some(&memory), options.instance, first)
        .map_err(AppError::Runtime)?;
    slot.hold(state);
    let n = slot.slot();
    instance::set(n);
    instance::set_runtime(&place);
    if options.auto.interface {
        options.interface = instance::interface_of(n);
    }
    if options.auto.listen {
        options.listen = instance::port_of(n);
    }
    if options.auto.socket {
        // bind() would create a world-readable directory, which directory() refuses.
        let _ = ermine_core::runtime_dir::directory(None);
        options.localapi.socket =
            instance::socket_of(n, &ermine_core::runtime_dir::default_socket());
    }
    if n != 0 || first != 0 {
        tracing::info!(
            "instance {n}{}: table {}, port {}, {}",
            if first != 0 {
                " (tailscaled holds 0)"
            } else {
                ""
            },
            instance::table(),
            options.listen,
            options.localapi.socket.display()
        );
    }
    Ok(slot)
}

fn ledger_path(runtime: &Path, interface: &str) -> PathBuf {
    runtime.join(format!("{interface}.ledger"))
}

fn lease(interface: &str, runtime: &Path) -> std::io::Result<()> {
    let ns = ermine_core::runtime_dir::Namespace::current()?;
    let ledger = ledger_path(runtime, interface);
    let claim = ns.claim(runtime, interface, network_helper::continuing)?;
    network_helper::retain_claim(&claim)?;
    let place = ermine_core::instance::place(runtime, ns.key());
    network_helper::configure(interface, &ledger, &place)?;
    network_helper::publish(|| {
        *ermine_core::small::lock(&LEASE) = Some((ns, claim));
        Ok(())
    })
}

/// `--detach COMMAND [ARGS]`: starts COMMAND in its own session, in /, with /dev/null as stdio. For
/// postinst: Entware may lack setsid.
fn detach(mut args: impl Iterator<Item = std::ffi::OsString>) -> i32 {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;
    let Some(program) = args.next() else {
        eprintln!("usage: ermine --detach COMMAND [ARGS]");
        return 2;
    };
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is a single async-signal-safe syscall.
    #[allow(unsafe_code)]
    unsafe {
        command.pre_exec(|| {
            rustix::process::setsid()?;
            Ok(())
        });
    }
    match command.spawn() {
        Ok(_) => 0,
        Err(error) => {
            eprintln!("detach: {error}");
            1
        }
    }
}

fn helper_process() {
    ermine_core::log::init_from_env();
    if let Err(error) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        tracing::error!("network helper memory protection: {error}");
        std::process::exit(1);
    }
    let result = std::env::args()
        .nth(2)
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| std::io::Error::other("missing helper parent"))
        .and_then(network_helper::main);
    if let Err(error) = result {
        tracing::error!("network helper: {error}");
        std::process::exit(1);
    }
}

// For S99ermine and prerm: without a daemon, saved DNS lines point at nothing.
#[cfg(feature = "keenetic")]
fn keenetic_sweep() -> i32 {
    let place = running_place();
    let running = |slot| {
        (place.as_deref())
            .is_some_and(|place| ermine_core::instance::running(place, slot).is_some())
    };
    i32::from(!ermine_keenetic::helper::sweep_idle(running))
}

pub fn main() {
    ermine_core::log::install();
    #[cfg(feature = "keenetic")]
    keenetic::register();
    match std::env::args_os()
        .nth(1)
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
    {
        Some("--detach") => std::process::exit(detach(std::env::args_os().skip(2))),
        #[cfg(feature = "network-fixture")]
        Some("--network-fixture") => {
            let args: Vec<_> = std::env::args_os().skip(2).collect();
            let result = if args.len() == 3 {
                network_fixture::run(
                    &args[0].to_string_lossy(),
                    &args[1].to_string_lossy(),
                    Path::new(&args[2]),
                )
            } else {
                Err(std::io::Error::other(
                    "usage: --network-fixture lo|lock|lock-terminal|lock-handover|lock-many|lock-pending|lock-eof|lock-spawn-fail INTERFACE DIRECTORY",
                ))
            };
            if let Err(error) = result {
                eprintln!("network fixture: {error}");
                std::process::exit(1);
            }
            return;
        }
        Some(network_helper::ARG) => {
            helper_process();
            return;
        }
        _ => {}
    }

    #[cfg(feature = "keenetic")]
    if std::env::args_os().skip(1).eq(["keenetic-sweep"]) {
        std::process::exit(keenetic_sweep());
    }
    let command = match cli::parse(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(exit) => {
            if exit.code == 0 {
                print!("{}", exit.text);
            } else {
                eprint!("{}", exit.text);
            }
            std::process::exit(exit.code);
        }
    };
    let result = match command {
        Command::Client { socket, tool } => std::process::exit(localapi::command(&socket, &tool)),
        Command::Release(task) => std::process::exit(upgrade::run(task)),
        Command::Check(up) => std::process::exit(match check(&up) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("error: {error}");
                2
            }
        }),
        Command::Login(common) => protect().and_then(|()| {
            check_owner(&common.state, rustix::process::geteuid().as_raw())?;
            let config = PreparedControl::new(control_config(common, Vec::new(), None)?)
                .map_err(AppError::PrepareControl)?;
            control::login(config)
                .map(|()| println!("Registered"))
                .map_err(|error| AppError::Control(std::io::Error::other(error)))
        }),
        Command::Up(options) => {
            ermine_core::log::init(options.log);
            protect().and_then(|()| prepare(options)).and_then(run)
        }
    };
    #[cfg(feature = "profiling")]
    profiler::dump();
    ermine_core::lookups::flush();
    network_helper::finish();
    #[cfg(feature = "keenetic")]
    if keenetic::restart_requested() {
        if let Err(error) = &result {
            tracing::warn!("{error}");
        }
        let supervised = std::env::var_os("ERMINE_SUPERVISED").is_some_and(|v| v == "1");
        tracing::error!("{}", restart_line(supervised));
        std::process::exit(keenetic::RESTART_STATUS);
    }
    if let Err(error) = result {
        tracing::error!("{error}");
        std::process::exit(error.status());
    }
}

// Before the state or auth key is read: no core dumps, no unprivileged tracing, no secrets in swap.
fn protect() -> std::result::Result<(), AppError> {
    #[cfg(feature = "profiling")]
    profiler::start();
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|error| AppError::ProtectMemory(error.into()))?;
    lock_memory();
    Ok(())
}

// Locks pages as they fault in, so RSS does not grow. Under a memlock limit, MCL_FUTURE would fail
// later allocations, so this needs the limit lifted.
fn lock_memory() {
    use rustix::mm::{MlockAllFlags, mlockall};
    use rustix::process::{Resource, Rlimit, setrlimit};
    let unlimited = Rlimit {
        current: None,
        maximum: None,
    };
    if setrlimit(Resource::Memlock, unlimited).is_ok()
        && let Err(error) =
            mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT)
    {
        tracing::warn!("memory lock: {error}");
    }
}

struct ControlWorker {
    cancel: control::Cancellation,
    worker: Option<std::thread::JoinHandle<()>>,
    ended: ermine_core::small::Done,
    ephemeral: bool,
    stopped: std::sync::atomic::AtomicBool,
}

// Enough for ordinary cleanup. A system resolver cannot be cancelled and must not delay the exit.
const CONTROL_STOP_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

impl ControlWorker {
    fn start(config: PreparedControl, mut publisher: runtime::Publisher) -> std::io::Result<Self> {
        let cancel = control::Cancellation::default();
        let worker_cancel = cancel.clone();
        let ended = ermine_core::small::Done::default();
        let end = ended.clone();
        let ephemeral = config.ephemeral();
        let worker = std::thread::Builder::new()
            .name("ermine-control".into())
            .spawn(move || {
                let _end = end.on_drop();
                let result = control::run(
                    config,
                    |snapshot| publisher.publish(snapshot),
                    worker_cancel,
                );
                let _ =
                    publisher.finish(result.map_err(|error| Box::new(error) as runtime::BoxError));
            })?;
        Ok(Self {
            cancel,
            worker: Some(worker),
            ended,
            ephemeral,
            stopped: std::sync::atomic::AtomicBool::default(),
        })
    }
    /// An ephemeral node also logs out.
    fn stop_wait(&self) -> std::time::Duration {
        if self.ephemeral {
            control::LOGOUT_WAIT + CONTROL_STOP_WAIT
        } else {
            CONTROL_STOP_WAIT
        }
    }
    /// Waits once: `Drop` does not wait again.
    fn stop(&self) {
        if self.stopped.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        self.cancel.cancel();
        self.ended.wait(self.stop_wait());
    }
}

impl Drop for ControlWorker {
    fn drop(&mut self) {
        self.stop();
        if let Some(worker) = self.worker.take()
            && worker.is_finished()
        {
            let _ = worker.join();
        }
    }
}

fn run(daemon: Daemon) -> std::result::Result<(), AppError> {
    let Daemon {
        config,
        listen,
        interface,
        dataplane,
        reporter,
        endpoints,
        routing,
        localapi,
        port_mapping,
        underlay,
    } = daemon;
    let resolv = network_helper::StopGuard::new(dns::guard());
    let _underlay = underlay;
    let (socket, family) = underlay::open(listen).map_err(AppError::Bind)?;
    let port = socket.local_addr().map_err(AppError::Bind)?.port();
    tracing::info!("listening on UDP port {port} ({family:?})");
    let hostinfo = Arc::clone(&reporter);
    dns::on_peer_ports(move || hostinfo.poke());
    let mut netcheck = netcheck::Driver::new(reporter, port, family, endpoints);
    if port_mapping {
        netcheck.enable_port_mapping();
    }
    let shared = status::StatusSnapshot::starting();
    let tasks = netcheck.tasks();
    let mut status = shared.lock();
    status.perf = dataplane.describe();
    status.ephemeral = config.ephemeral();
    drop(status);
    if routing.uses_exit_node() {
        routing::mark(&socket).map_err(AppError::Bind)?;
        routing::mark_connections();
    }
    let mut options = routing.clone();
    options.startup_control = options.uses_exit_node().then(|| config.origin());
    // The firewall must allow the bound port, which --listen 0 picks.
    let _routing = routing::spawn(options, interface.clone(), port).map_err(AppError::Runtime)?;
    let (pings, requests) = std::sync::mpsc::sync_channel(8);
    let _svc = svc::spawn(&localapi, Arc::clone(&shared), pings, tasks)
        .inspect_err(|error| tracing::warn!("er-svc: {error}"));
    let local = engine::Local::new(Arc::clone(&shared), requests);
    let (mut mailbox, publisher) = runtime::Mailbox::new().map_err(AppError::Runtime)?;
    #[cfg(feature = "keenetic")]
    keenetic::on_restart(stop_self);
    let status = Arc::clone(&shared);
    mailbox.on_paths(move |snapshot| status.lock().apply_control(snapshot));
    let exit = routing.exit_node.clone();
    mailbox.on_applied(move |snapshot| {
        if !snapshot.addresses.is_empty() {
            let addresses: Vec<String> = snapshot
                .addresses
                .iter()
                .map(|a| a.addr().to_string())
                .collect();
            ermine_core::notify::ready(&format!("Running as {}", addresses.join(", ")));
        }
        dns::apply(&dns::Hosts {
            exit_dns: exit.as_deref().and_then(|exit| snapshot.exit_dns(exit)),
            ..snapshot.dns_hosts()
        });
        #[cfg(feature = "keenetic")]
        keenetic::observe(snapshot);
        shared.lock().apply_control(snapshot);
    });
    let worker = ControlWorker::start(config, publisher).map_err(AppError::Runtime)?;
    let cancel = worker.cancel.clone();
    ermine_net::underlay::on_change(move || cancel.interrupt());
    let cancel = worker.cancel.clone();
    let clock: ermine_core::poll::Hook = Arc::new(move || cancel.retry_now());
    ermine_core::backoff::watch_clock(&clock);
    // The filter runs here, not in the network helper. A /0 route is an exit too.
    let routable = routing.routable_ips();
    let _lans = if routable.iter().any(|net| net.prefix_len() == 0) {
        Some(ermine_net::lans::spawn().map_err(AppError::Runtime)?)
    } else {
        None
    };
    let forwarding = engine::Forwarding {
        local: routable,
        exit_node: routing.exit_node.as_deref().map(engine::ExitNode::parse),
    };
    match engine::run(
        &interface,
        &socket,
        &mut mailbox,
        &dataplane,
        Some(netcheck),
        forwarding,
        Some(local),
        (network_helper::admit, network_helper::begin_stop, || {
            // The logout needs the routes and rules that the helper removes after disconnect.
            if worker.ephemeral {
                worker.stop();
            }
            stop_forwarding(|| drop(resolv));
        }),
    ) {
        Err(engine::EngineError::Shutdown) => Ok(()),
        r => r.map_err(AppError::Engine),
    }
}

#[cfg(feature = "keenetic")]
fn restart_line(supervised: bool) -> String {
    format!(
        "keenetic: ndm lost a tunnel interface; exiting with status {} so that a new start creates it again{}",
        keenetic::RESTART_STATUS,
        if supervised {
            " (S99ermine starts it again)"
        } else {
            ": start ermine again"
        }
    )
}

#[cfg(feature = "keenetic")]
fn stop_self() {
    if let Err(error) =
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)
    {
        tracing::error!("cannot stop for a new start: {error}");
    }
}

fn stop_forwarding(cleanup: impl FnOnce()) {
    cleanup();
    network_helper::disconnect();
}

fn dataplane_config(
    parsed: dataplane::Config,
    routing: &routing::Options,
    flash_router: bool,
    (ledger, ca_file): (Option<std::path::PathBuf>, Option<std::path::PathBuf>),
) -> dataplane::Config {
    dataplane::Config {
        ledger,
        ca_file,
        forwards: cli::forwards(routing, flash_router),
        ..parsed
    }
}

#[cfg(test)]
mod tests {
    std::thread_local! {
        pub(super) static STRICT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[test]
    fn a_blocked_route_does_not_make_the_table_of_a_crashed_run_foreign() {
        const UNICAST: u8 = 1;
        const THROW: u8 = 9;
        let route = |table, rtn, oif| ermine_net::netlink::RouteEntry {
            prefix: "2000::/3".parse().unwrap(),
            table,
            rtn,
            oif,
            metric: 0,
            source: None,
        };
        let table = super::settings::TABLE;
        let routes = [
            route(table, UNICAST, 7),
            route(table, THROW, 1),
            route(254, UNICAST, 3),
        ];
        assert_eq!(super::devices_in_52(routes.into_iter()), [7]);
    }

    #[test]
    fn the_forwarding_role_reaches_the_dataplane_settings() {
        let parsed = || super::dataplane::Config {
            mtu: 1300,
            ..super::dataplane::Config::default()
        };
        let exit = super::routing::Options {
            advertise_exit_node: true,
            ..super::routing::Options::default()
        };
        let plain = super::routing::Options::default();
        let files = || (Some("/tmp/l".into()), Some("/tmp/ca".into()));
        let c = super::dataplane_config(parsed(), &exit, false, files());
        assert!(c.forwards);
        assert_eq!(c.mtu, 1300);
        assert_eq!(c.ledger.as_deref(), Some(std::path::Path::new("/tmp/l")));
        assert_eq!(c.ca_file.as_deref(), Some(std::path::Path::new("/tmp/ca")));
        assert!(!super::dataplane_config(parsed(), &plain, false, files()).forwards);
        assert!(super::dataplane_config(parsed(), &plain, true, files()).forwards);
    }

    #[test]
    fn check_reads_the_files_up_would_need() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = ermine_core::testing::TempDir::new("check")?;
        let file = dir.join("file");
        let check = |flag: &str, file: &std::path::Path| {
            let args = ["check".into(), flag.into(), file.into()];
            match crate::cli::parse(args) {
                Ok(crate::cli::Command::Check(up)) => super::check(&up).is_ok(),
                other => panic!("{other:?}"),
            }
        };
        for flag in ["--auth-key-file", "--ca-file"] {
            assert!(!check(flag, &file), "{flag}");
        }
        std::fs::write(&file, "tskey-test\n")?;
        assert!(!check("--auth-key-file", &file), "others can read it");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        assert!(check("--auth-key-file", &file));
        std::fs::remove_file(file)
    }

    #[test]
    fn the_route_metric_leaves_exit_routes_out() -> Result<()> {
        let options = super::routing::Options {
            advertise_exit_node: true,
            advertise_routes: vec!["192.168.1.0/24".parse()?],
            ..super::routing::Options::default()
        };
        assert_eq!(super::subnet_count(&options.routable_ips()), 1);
        Ok(())
    }

    #[test]
    fn a_wildcard_on_the_magicdns_port_is_refused() -> Result<()> {
        let up = |flags: &[&str]| {
            let args = std::iter::once("check").chain(flags.iter().copied());
            match crate::cli::parse(args.map(Into::into)) {
                Ok(crate::cli::Command::Check(up)) => Ok(up),
                other => Err(format!("{other:?}")),
            }
        };
        for (addr, host, router) in [
            ("0.0.0.0:53", true, false),
            ("[::]:53", true, false),
            ("0.0.0.0:1053", false, true),
            ("192.168.1.1:53", false, false),
            ("0.0.0.0:5353", false, false),
        ] {
            let up = up(&["--accept-dns", "--dns-listen", addr])?;
            let refused = [false, true]
                .map(|r| super::check_dns_listen(&up, r).is_err_and(|error| error.status() == 2));
            assert_eq!(refused, [host, router], "{addr}");
        }
        // `check` must refuse it too, or a restart stops a daemon that cannot start again.
        let port = if super::on_router() { 1053 } else { 53 };
        let wildcard = format!("0.0.0.0:{port}");
        let listen = ["--dns-listen", wildcard.as_str()];
        assert!(super::check(&up(&[&listen[..], &["--accept-dns"]].concat())?).is_err());
        // Only instance 0 with MagicDNS has the service address.
        assert!(super::check(&up(&listen)?).is_ok());
        let second = [&listen[..], &["--accept-dns", "--instance", "1"]].concat();
        assert!(super::check(&up(&second)?).is_ok());
        assert!(super::check(&up(&["--accept-dns"])?).is_ok());
        #[cfg(feature = "keenetic")]
        {
            let exits = up(&["--keenetic-exits", "exit-a", "--dns-listen", "0.0.0.0:1053"])?;
            assert!(super::check_dns_listen(&exits, true).is_err());
        }
        Ok(())
    }

    #[test]
    fn a_flash_path_fails_before_any_side_effect() {
        if ermine_core::runtime_dir::memory_fs(std::path::Path::new("/")).unwrap_or(true) {
            return;
        }
        STRICT.set(true);
        let command = crate::cli::parse(
            [
                "up",
                "--state",
                "/ermine-absent-test/state.json",
                "--stats-file",
                "/ermine-absent-test/x",
            ]
            .map(std::ffi::OsString::from),
        );
        let Ok(crate::cli::Command::Up(options)) = command else {
            panic!("--stats-file")
        };
        let error = super::prepare(options).err().map(|e| e.to_string());
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("requires tmpfs or ramfs")),
            "{error:?}"
        );
        STRICT.set(false);
    }

    use super::*;
    use std::os::unix::fs::symlink;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    #[cfg(feature = "keenetic")]
    #[test]
    fn the_restart_line_names_s99ermine_only_under_it() {
        assert!(restart_line(true).contains("S99ermine starts it again"));
        let manual = restart_line(false);
        assert!(manual.contains("start ermine again"), "{manual}");
        assert!(!manual.contains("S99ermine starts it"), "{manual}");
    }

    #[test]
    fn keenetic_probe_never_retains_a_main_side_tun_queue() -> Result<()> {
        use std::os::fd::AsFd;
        fn transport(domain: u8) -> std::io::Result<std::os::unix::net::UnixStream> {
            let (stream, mut peer) = std::os::unix::net::UnixStream::pair()?;
            std::thread::spawn(move || {
                let _ = ermine_core::helper::read(&mut peer);
                if domain == ermine_core::helper::TUN {
                    let _ = ermine_core::helper::write(
                        &mut peer,
                        &ermine_core::wire::encode(&Ok::<(), String>(())),
                    );
                    if let Ok(file) = std::fs::File::open("/dev/null") {
                        let _ = ermine_core::helper::send_fd(&peer, domain, file.as_fd());
                    }
                } else {
                    let _ =
                        ermine_core::helper::write(&mut peer, &ermine_core::wire::encode(&false));
                }
            });
            Ok(stream)
        }
        if ermine_core::testing::rerun_in_child(
            "tests::keenetic_probe_never_retains_a_main_side_tun_queue",
            "ERMINE_PROBE_CHILD",
        )? {
            return Ok(());
        }
        ermine_core::helper::install(transport)?;
        assert!(!ermine_io::tun::in_use("lo")?);
        assert!(
            ermine_core::helper::retention_snapshot().len() == 0,
            "availability probe retained a queue and would make the selected device busy"
        );
        Ok(())
    }

    #[test]
    fn dropping_routing_guard_cancels_a_stalled_helper_reply() -> Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        static REQUESTED: AtomicBool = AtomicBool::new(false);
        fn transport(_: u8) -> std::io::Result<std::os::unix::net::UnixStream> {
            let (stream, mut peer) = std::os::unix::net::UnixStream::pair()?;
            std::thread::spawn(move || {
                let _ = ermine_core::helper::read(&mut peer);
                let _ = ermine_core::helper::write(
                    &mut peer,
                    &ermine_core::wire::encode(&Ok::<_, String>((true, true))),
                );
                let _ = ermine_core::helper::read(&mut peer);
                REQUESTED.store(true, Ordering::Release);
                std::thread::sleep(std::time::Duration::from_secs(30));
            });
            Ok(stream)
        }
        if ermine_core::testing::rerun_in_child(
            "tests::dropping_routing_guard_cancels_a_stalled_helper_reply",
            "ERMINE_ROUTING_DROP_CHILD",
        )? {
            return Ok(());
        }
        ermine_core::helper::install(transport)?;
        let guard = routing::spawn(routing::Options::default(), "t0".into(), 7)?;
        assert!(ermine_core::testing::within(
            std::time::Duration::from_secs(10),
            || REQUESTED.load(Ordering::Acquire)
        ));
        let start = std::time::Instant::now();
        drop(guard);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "routing guard waited for a helper blocked behind rtnl_lock"
        );
        Ok(())
    }

    #[test]
    fn dropping_monitor_disconnects_its_helper_session() -> Result<()> {
        use std::io::Read as _;
        use std::sync::atomic::{AtomicBool, Ordering};
        static CLOSED: AtomicBool = AtomicBool::new(false);
        fn transport(_: u8) -> std::io::Result<std::os::unix::net::UnixStream> {
            let (stream, mut peer) = std::os::unix::net::UnixStream::pair()?;
            std::thread::spawn(move || {
                let _ = ermine_core::helper::read(&mut peer);
                let _ = ermine_core::helper::recv_fd(&peer);
                let _ = peer.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                if matches!(peer.read(&mut [0]), Ok(0)) {
                    CLOSED.store(true, Ordering::Release);
                }
            });
            Ok(stream)
        }
        if ermine_core::testing::rerun_in_child(
            "tests::dropping_monitor_disconnects_its_helper_session",
            "ERMINE_MONITOR_DROP_CHILD",
        )? {
            return Ok(());
        }
        ermine_core::helper::install(transport)?;
        drop(ermine_net::netlink::monitor()?);
        assert!(
            ermine_core::testing::within(std::time::Duration::from_secs(5), || CLOSED
                .load(Ordering::Acquire)),
            "monitor drop left its helper IPC session open"
        );
        Ok(())
    }

    #[test]
    fn handover_ack_has_one_overall_deadline() -> Result<()> {
        let (mut input, output) = std::os::unix::net::UnixStream::pair()?;
        input.set_read_timeout(Some(std::time::Duration::from_millis(50)))?;
        let writer = std::thread::spawn(move || {
            for byte in [4, 0, 0, 0, b'k', b'e', b'p', b't'] {
                std::thread::sleep(std::time::Duration::from_millis(30));
                if rustix::net::send(&output, &[byte], rustix::net::SendFlags::NOSIGNAL).is_err() {
                    break;
                }
            }
        });
        let start = std::time::Instant::now();
        let result = ermine_core::helper::read_until(
            &mut input,
            start + std::time::Duration::from_millis(50),
        );
        drop(input);
        writer.join().map_err(|_| "writer panicked")?;
        assert!(
            result.is_err(),
            "partial acknowledgement extended the handover deadline"
        );
        Ok(())
    }

    #[test]
    fn monitor_registration_never_waits_on_helper() -> Result<()> {
        use std::os::fd::AsFd;
        fn stalled(_: u8) -> std::io::Result<std::os::unix::net::UnixStream> {
            let (stream, peer) = std::os::unix::net::UnixStream::pair()?;
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(30));
                if let Ok((fd, _keep)) = std::os::unix::net::UnixDatagram::pair() {
                    let _ = ermine_core::helper::send_fd(&peer, 4, fd.as_fd());
                }
            });
            Ok(stream)
        }
        if ermine_core::testing::rerun_in_child(
            "tests::monitor_registration_never_waits_on_helper",
            "ERMINE_MONITOR_CHILD",
        )? {
            return Ok(());
        }
        ermine_core::helper::install(stalled)?;
        let start = std::time::Instant::now();
        let _monitor = ermine_net::netlink::monitor()?;
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "packet thread waited for the helper to register a monitor ({elapsed:?})"
        );
        Ok(())
    }

    #[test]
    fn network_entrypoints_require_the_helper() -> Result<()> {
        use ermine_net::netlink as nl;
        fn denied(_: u8) -> std::io::Result<std::os::unix::net::UnixStream> {
            Err(std::io::Error::other("helper boundary"))
        }
        if ermine_core::testing::rerun_in_child(
            "tests::network_entrypoints_require_the_helper",
            "ERMINE_BOUNDARY_CHILD",
        )? {
            return Ok(());
        }
        ermine_core::helper::install(denied)?;
        for result in [
            nl::links().map(|_| ()),
            nl::addresses().map(|_| ()),
            nl::routes(nl::AF_INET).map(|_| ()),
            nl::rules(nl::AF_INET).map(|_| ()),
            nl::interface_name(1).map(|_| ()),
            nl::ifindex("lo").map(|_| ()),
            nl::monitor().map(|_| ()),
            nl::link_monitor().map(|_| ()),
        ] {
            assert_eq!(
                result.err().map(|e| e.to_string()).as_deref(),
                Some("helper boundary")
            );
        }
        // Netcheck asks the helper for the topology; a direct dump is refused.
        assert_eq!(
            nl::topology(&std::sync::atomic::AtomicBool::new(false), &[])
                .err()
                .map(|error| error.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(
            ermine_io::tun::create("", 1280, false)
                .err()
                .map(|e| e.to_string())
                .as_deref(),
            Some("helper boundary")
        );
        assert_eq!(
            ermine_io::tun::in_use("lo")
                .err()
                .map(|error| error.to_string())
                .as_deref(),
            Some("helper boundary")
        );
        let options = routing::Options::default();
        assert!(routing::spawn(options.clone(), "t0".into(), 7).is_err());
        assert!(
            ermine_net::firewall::backend(&ermine_net::firewall::Desired::new("t0", 7, &options))
                .is_err()
        );
        assert!(ermine_net::firewall::tables::Tables::new(false, &["nat"]).is_none());
        assert_eq!(
            ermine_net::cleanup::recover(false)
                .err()
                .map(|error| error.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        let (_keep, cancel) = ermine_net::firewall::cancel_pair()?;
        assert!(
            nl::apply(
                &[nl::Op::LinkUp { ifindex: 1 }],
                &cancel,
                std::time::Duration::from_secs(1)
            )
            .is_err()
        );
        #[cfg(feature = "keenetic")]
        {
            use keenetic::Runner;
            assert!(
                keenetic::exits::helper_recover(&[]).is_err(),
                "helper recovery entrypoint accepted main role"
            );
            assert_eq!(
                keenetic::Ndmc("/bin/true".into())
                    .run("show running-config")
                    .err()
                    .as_deref(),
                Some("helper boundary")
            );
        }
        Ok(())
    }

    #[test]
    fn auth_key_file_checks_opened_file_and_does_not_block_on_fifo() -> Result<()> {
        let dir = ermine_core::testing::TempDir::new("auth")?;
        let path = dir.join("key");
        std::fs::write(&path, " secret\n")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        assert_eq!(read_auth_key(&path)?.as_str(), "secret");
        let link = dir.join("link");
        symlink(&path, &link)?;
        assert!(read_auth_key(&link).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert!(read_auth_key(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::write(&path, vec![b'x'; 4097])?;
        assert!(read_auth_key(&path).is_err());
        let fifo = dir.join("fifo");
        if !std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()?
            .success()
        {
            return Err("mkfifo failed".into());
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_auth_key(&fifo).is_err());
        });
        assert!(rx.recv_timeout(std::time::Duration::from_secs(10))?);
        Ok(())
    }

    #[test]
    fn the_default_hostname_is_the_first_label() {
        for (nodename, expected) in [
            ("router", "router"),
            ("db1.example.com", "db1"),
            ("localhost.localdomain", "ermine"),
            ("localhost", "ermine"),
            ("(none)", "ermine"),
            ("", "ermine"),
        ] {
            assert_eq!(super::default_hostname(nodename), expected, "{nodename}");
        }
    }

    #[test]
    fn login_leaves_the_state_of_another_user_alone() -> std::io::Result<()> {
        let dir = ermine_core::testing::TempDir::new("login-owner")?;
        let state = dir.join("state.json");
        let uid = rustix::process::geteuid().as_raw();
        assert!(super::check_owner(&state, uid).is_ok(), "no file yet");
        assert!(
            super::check_owner(&state, uid + 1).is_err(),
            "their directory"
        );
        assert!(super::check_owner(Path::new("/no.json"), uid + 1).is_ok());
        std::fs::write(&state, b"")?;
        assert!(super::check_owner(&state, uid).is_ok());
        let refused = super::check_owner(&state, uid + 1).unwrap_err();
        assert!(refused.to_string().contains("belongs to another user"));
        Ok(())
    }

    #[test]
    fn a_node_in_memory_has_no_identity_file() {
        let mut common = super::cli::Common {
            state: "/run/ermine/mem:a".into(),
            ephemeral: true,
            ..super::cli::Common::default()
        };
        assert_eq!(super::identity_file(&common), None);
        common.ephemeral = false;
        assert_eq!(super::identity_file(&common), Some(common.state.as_path()));
    }

    #[cfg(feature = "keenetic")]
    #[test]
    fn state_in_memory_is_refused_on_keenetic() {
        let common = |ephemeral| super::cli::Common {
            ephemeral,
            ..super::cli::Common::default()
        };
        let refused = super::refuse_memory_on_keenetic(&common(true), || true).err();
        assert!(refused.is_some_and(|e| e.to_string().contains("not supported on Keenetic")));
        assert!(super::refuse_memory_on_keenetic(&common(true), || false).is_ok());
        assert!(super::refuse_memory_on_keenetic(&common(false), || true).is_ok());
    }

    #[test]
    fn an_ephemeral_control_worker_gets_time_to_log_out() {
        use std::time::{Duration, Instant};
        let worker = |ephemeral, runs: Duration| {
            let ended = ermine_core::small::Done::default();
            let end = ended.clone();
            let thread = std::thread::spawn(move || {
                let _end = end.on_drop();
                std::thread::sleep(runs);
            });
            super::ControlWorker {
                cancel: super::control::Cancellation::default(),
                worker: Some(thread),
                ended,
                ephemeral,
                stopped: std::sync::atomic::AtomicBool::default(),
            }
        };
        assert_eq!(
            worker(false, Duration::ZERO).stop_wait(),
            super::CONTROL_STOP_WAIT
        );
        let ephemeral = worker(true, 2 * super::CONTROL_STOP_WAIT);
        assert_eq!(
            ephemeral.stop_wait(),
            super::control::LOGOUT_WAIT + super::CONTROL_STOP_WAIT
        );
        let started = Instant::now();
        ephemeral.stop();
        assert!(
            started.elapsed() < super::control::LOGOUT_WAIT,
            "ends early"
        );
        assert!(ephemeral.ended.wait(Duration::ZERO), "cut the logout short");
        let hung = worker(false, Duration::from_secs(60));
        let started = Instant::now();
        hung.stop();
        let waited = started.elapsed();
        assert!(waited >= super::CONTROL_STOP_WAIT, "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        assert!(hung.stopped.load(std::sync::atomic::Ordering::Acquire));
        let hung = worker(true, Duration::from_secs(60));
        hung.stopped
            .store(true, std::sync::atomic::Ordering::Release);
        let started = Instant::now();
        drop(hung);
        let waited = started.elapsed();
        assert!(waited < super::control::LOGOUT_WAIT, "{waited:?}");
    }
}
