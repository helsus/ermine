//! Process-wide knobs, read by crates below the one that decides them. Underlay selection and
//! acknowledgment share one coherent snapshot.
use crate::small::lock;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};

pub const TABLE: u32 = 52;
pub const TABLE_MAIN: u32 = 254;

/// What the command line decided; a forgotten field is a compile error, not a kept default.
#[derive(Clone, Copy, Debug, Default)]
pub struct Startup {
    pub relay_server_port: Option<u16>,
    pub relay_offload_off: bool,
    pub routes_in_main: bool,
    /// Refreshes the WAN name servers before a lookup while the underlay is not pinned.
    pub refresh_name_servers: Option<fn()>,
}

static STARTUP: OnceLock<Startup> = OnceLock::new();

pub fn install(startup: Startup) {
    let _ = STARTUP.set(startup);
}

fn startup() -> Startup {
    STARTUP.get().copied().unwrap_or_default()
}

pub fn relay_server_port() -> Option<u16> {
    startup().relay_server_port
}

pub fn relay_willing() -> bool {
    relay_server_port().is_some()
}

pub fn relay_offload_off() -> bool {
    startup().relay_offload_off
}

pub fn routes_in_main() -> bool {
    startup().routes_in_main
}

static POLICY_V4: AtomicBool = AtomicBool::new(false);
static POLICY_V6: AtomicBool = AtomicBool::new(false);
static EXIT_NODE: AtomicBool = AtomicBool::new(false);

pub fn set_policy(v4: bool, v6: bool, exit: bool) {
    POLICY_V4.store(v4, Relaxed);
    POLICY_V6.store(v6, Relaxed);
    EXIT_NODE.store(exit, Relaxed);
}

pub fn tunnel_table(v4: bool) -> u32 {
    let policy = if v4 { &POLICY_V4 } else { &POLICY_V6 };
    if policy.load(Relaxed) {
        crate::instance::table()
    } else {
        TABLE_MAIN
    }
}

pub fn pinned_tables() -> [u32; 2] {
    crate::selection::with_snapshot(|s| s.pins)
}

pub fn underlay_pinned() -> bool {
    pinned_tables() != [0; 2]
}

pub fn exit_node() -> bool {
    EXIT_NODE.load(Relaxed)
}

pub fn marked_lookups() -> bool {
    EXIT_NODE.load(Relaxed) || underlay_pinned()
}

static WAN_DNS: Mutex<Vec<IpAddr>> = Mutex::new(Vec::new());
pub fn set_name_servers(servers: Vec<IpAddr>) {
    if !servers.is_empty() {
        *lock(&WAN_DNS) = servers;
    }
}

pub fn name_servers() -> Vec<IpAddr> {
    lock(&WAN_DNS).clone()
}

pub fn refresh_name_servers() {
    if let Some(hook) = startup().refresh_name_servers {
        hook();
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Pqc {
    #[default]
    Auto,
    Require,
}

static PQC: OnceLock<Pqc> = OnceLock::new();

pub fn set_pqc(mode: Pqc) {
    let _ = PQC.set(mode);
}

pub fn pqc() -> Pqc {
    PQC.get().copied().unwrap_or_default()
}

static PQC_REQUIRE: OnceLock<Vec<String>> = OnceLock::new();

pub fn set_pqc_require(peers: Vec<String>) {
    let _ = PQC_REQUIRE.set(peers);
}

pub fn pqc_require() -> &'static [String] {
    PQC_REQUIRE.get().map_or(&[], Vec::as_slice)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum UnderlayFamily {
    #[default]
    Any,
    Ipv4,
    Ipv6,
    PreferIpv6,
    PreferIpv4,
}

impl UnderlayFamily {
    pub fn parse(s: &str) -> Option<Self> {
        FAMILIES.iter().find(|n| n.1 == s).map(|n| n.0)
    }

    pub fn as_str(self) -> &'static str {
        FAMILIES.iter().find(|n| n.0 == self).map_or("any", |n| n.1)
    }

    pub fn allows(self, v6: bool) -> bool {
        match self {
            Self::Ipv4 => !v6,
            Self::Ipv6 => v6,
            Self::Any | Self::PreferIpv6 | Self::PreferIpv4 => true,
        }
    }

    pub fn preferred_v6(self) -> Option<bool> {
        match self {
            Self::PreferIpv6 | Self::Ipv6 => Some(true),
            Self::PreferIpv4 | Self::Ipv4 => Some(false),
            Self::Any => None,
        }
    }
}

pub fn underlay_family() -> UnderlayFamily {
    crate::selection::with_snapshot(|s| s.family)
}
const FAMILIES: [(UnderlayFamily, &str); 5] = [
    (UnderlayFamily::Any, "any"),
    (UnderlayFamily::Ipv4, "ipv4"),
    (UnderlayFamily::Ipv6, "ipv6"),
    (UnderlayFamily::PreferIpv6, "prefer-ipv6"),
    (UnderlayFamily::PreferIpv4, "prefer-ipv4"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unused {
    Standby,
    Missing,
    Down,
    NoCarrier,
    NoAddress,
    NoDefault,
    Excluded,
    Tunnel,
    NdmDown,
    Protected,
    NotGlobal,
}

impl Unused {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standby => "standby",
            Self::Missing => "not found",
            Self::Down => "down",
            Self::NoCarrier => "no carrier",
            Self::NoAddress => "no address of an allowed family",
            Self::NoDefault => "no default route",
            Self::Excluded => "excluded",
            Self::Tunnel => "a tunnel of ours",
            Self::NdmDown => "down in ndm",
            Self::Protected => "protected segment",
            Self::NotGlobal => "tunnel without ip global",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selected {
    pub ifindex: u32,
    pub name: String,
    pub position: usize,
    pub usable: bool,
    pub v4: bool,
    pub v6: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    pub listed: Vec<String>,
    pub selected: Option<Selected>,
    pub unused: Vec<(String, Unused)>,
    pub endpoints: Option<Vec<u32>>,
    pub denied: Vec<(u32, String, Unused)>,
    pub blocked: bool,
    /// Other VPNs' links ermine's traffic leaves through because nothing else leads out.
    pub vpn: Vec<u32>,
}

impl Selection {
    pub fn blocked_reason(&self) -> Option<&'static str> {
        match (self.blocked, self.listed.is_empty()) {
            (false, _) => None,
            (true, false) => Some("blocked: none of the listed interfaces is usable"),
            (true, true) => Some("blocked: no usable interface outside the excluded"),
        }
    }
}

#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());
pub const STEER_BLOCKED: u32 = u32::MAX;
#[cfg(test)]
fn underlay_unconfirmed() -> bool {
    crate::selection::with_snapshot(|s| s.steer() != 0 && !s.confirmed())
}
pub fn underlay_selection() -> Option<Selection> {
    crate::selection::with_snapshot(|s| s.view.clone())
}
pub fn underlay_selected() -> Option<Selected> {
    crate::selection::with_snapshot(|s| s.view.as_ref().and_then(|v| v.selected.clone()))
}
pub fn underlay_allows(v6: bool) -> bool {
    crate::selection::with_snapshot(|s| s.allows(v6))
}
pub fn endpoint_allowed(ifindex: u32, v6: bool) -> bool {
    crate::selection::with_snapshot(|s| s.endpoint_allowed(ifindex, v6))
}
#[cfg(test)]
fn underlay_generation() -> u32 {
    crate::selection::with_snapshot(|s| s.generation)
}
pub fn underlay_epoch() -> u32 {
    crate::selection::with_snapshot(|s| s.revision)
}
pub fn underlay_steer() -> u32 {
    crate::selection::with_snapshot(crate::selection::Snapshot::steer)
}
pub fn underlay_restricted() -> bool {
    crate::selection::with_snapshot(|s| s.steer() != 0 || s.family != UnderlayFamily::Any)
}
pub fn underlay_blocked() -> bool {
    crate::selection::with_snapshot(crate::selection::Snapshot::blocked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selection::{address_lost, set_family, set_selection, underlay_id};

    #[test]
    fn startup_reads_as_default_until_installed_once() {
        assert!(!relay_willing());
        install(Startup {
            relay_server_port: Some(3478),
            relay_offload_off: true,
            routes_in_main: true,
            refresh_name_servers: None,
        });
        assert_eq!(relay_server_port(), Some(3478));
        assert!(relay_willing() && relay_offload_off() && routes_in_main());
        install(Startup::default());
        assert_eq!(relay_server_port(), Some(3478));
        refresh_name_servers();
    }

    #[test]
    fn underlay_family_and_selection() {
        // The family and selection are process-wide: socket tests must not see them.
        let _lock = TEST_LOCK.lock();
        for (f, _) in FAMILIES {
            assert_eq!(UnderlayFamily::parse(f.as_str()), Some(f));
        }
        assert_eq!(UnderlayFamily::parse("v6"), None);
        assert!(!UnderlayFamily::Ipv6.allows(false) && UnderlayFamily::Ipv6.allows(true));
        assert!(UnderlayFamily::PreferIpv4.allows(true));
        assert_eq!(UnderlayFamily::PreferIpv4.preferred_v6(), Some(false));
        assert_eq!(underlay_family(), UnderlayFamily::Any);
        set_family(UnderlayFamily::Ipv6);
        assert_eq!(underlay_family(), UnderlayFamily::Ipv6);
        assert!(!underlay_allows(false) && !endpoint_allowed(1, false));
        assert!(underlay_restricted());
        set_family(UnderlayFamily::Any);

        let generation = underlay_generation();
        let initial_path = underlay_id();
        let selected = Selected {
            ifindex: 7,
            name: "eth1".to_owned(),
            position: 1,
            usable: true,
            v4: true,
            v6: false,
        };
        let selection = Selection {
            listed: vec!["eth0".to_owned(), "eth1".to_owned()],
            selected: Some(selected.clone()),
            unused: vec![("eth0".to_owned(), Unused::NoCarrier)],
            endpoints: Some(vec![7]),
            denied: vec![(9, "br1".to_owned(), Unused::Protected)],
            blocked: false,
            vpn: Vec::new(),
        };
        assert!(set_selection(selection.clone()));
        assert!(!set_selection(selection.clone()));
        assert!(underlay_unconfirmed() && crate::underlay::binds());
        assert_eq!(underlay_generation(), generation.wrapping_add(1));
        assert!(!initial_path.is_current());
        let selected_path = underlay_id();
        assert!(crate::selection::commit_for_test());
        assert!(!crate::selection::commit_for_test());
        assert!(!underlay_unconfirmed() && !crate::underlay::binds());
        assert_eq!(underlay_generation(), generation.wrapping_add(1));
        assert!(selected_path.is_current());
        crate::selection::policy_lost();
        assert!(crate::selection::commit_for_test());
        assert_eq!(underlay_generation(), generation.wrapping_add(2));
        assert!(!selected_path.is_current());
        assert_eq!(underlay_steer(), 7);
        assert!(underlay_allows(false) && !underlay_allows(true));
        assert!(endpoint_allowed(7, true) && !endpoint_allowed(8, false));
        assert!(!endpoint_allowed(9, false));
        let mut kept = selection;
        kept.selected = Some(Selected {
            usable: false,
            ..selected
        });
        let epoch = underlay_epoch();
        assert!(set_selection(kept));
        assert_eq!(underlay_epoch(), epoch.wrapping_add(1));
        assert!(underlay_allows(true));
        let blocked = Selection {
            listed: vec!["eth0".to_owned()],
            unused: vec![("eth0".to_owned(), Unused::Missing)],
            endpoints: Some(Vec::new()),
            blocked: true,
            ..Selection::default()
        };
        assert!(set_selection(blocked));
        assert!(underlay_blocked() && underlay_steer() == STEER_BLOCKED);
        assert!(underlay_restricted());
        assert!(set_selection(Selection::default()));
        assert!(!underlay_blocked() && !underlay_restricted());
        assert_eq!(underlay_steer(), 0);
        assert!(endpoint_allowed(8, false));
        let path = underlay_id();
        address_lost();
        assert!(!path.is_current() && underlay_id().is_current());
        assert!(!initial_path.is_current() && !selected_path.is_current());
        assert!(crate::selection::commit_for_test());
        let path = underlay_id();
        crate::helper::set_stopping();
        crate::selection::policy_lost();
        crate::helper::clear_stopping();
        assert!(path.is_current());
    }
}
