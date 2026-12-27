//! Local warnables, set from any thread and rendered with control's own health text.
use crate::small::lock;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Warnable {
    ControlUnreachable,
    DerpHomeDown,
    NetcheckFailed,
    KeyExpiringSoon,
    KeyExpired,
    DnsUpstream,
    RelayAllocation,
    TailnetLock,
    ResolverUnreachable,
    Keenetic,
    RoutesUnapproved,
    RelayGrant,
    ExitNode,
    Ipv6Unfiltered,
    MapLimits,
    RouteConflict,
    FirewallMissing,
    NeedsApproval,
    Sysctls,
    ExitSilent,
}

const COUNT: usize = 20;
const ALL: [Warnable; COUNT] = [
    Warnable::ControlUnreachable,
    Warnable::DerpHomeDown,
    Warnable::NetcheckFailed,
    Warnable::KeyExpiringSoon,
    Warnable::KeyExpired,
    Warnable::DnsUpstream,
    Warnable::RelayAllocation,
    Warnable::TailnetLock,
    Warnable::ResolverUnreachable,
    Warnable::Keenetic,
    Warnable::RoutesUnapproved,
    Warnable::RelayGrant,
    Warnable::ExitNode,
    Warnable::Ipv6Unfiltered,
    Warnable::MapLimits,
    Warnable::RouteConflict,
    Warnable::FirewallMissing,
    Warnable::NeedsApproval,
    Warnable::Sysctls,
    Warnable::ExitSilent,
];

/// Control is silent this long (keepalives come about every minute).
pub const CONTROL_SILENCE: Duration = Duration::from_secs(150);
pub const EXPIRY_WARNING: Duration = Duration::from_hours(120);

impl Warnable {
    const fn bit(self) -> u32 {
        1 << self as u32
    }
    const fn text(self) -> &'static str {
        match self {
            Self::ControlUnreachable => "Unable to reach the coordination server",
            Self::DerpHomeDown => "Not connected to the home DERP relay",
            Self::NetcheckFailed => "Network probes failed; the network may block UDP",
            Self::KeyExpiringSoon => "This node key will expire soon",
            Self::KeyExpired => "This node key has expired; log in again",
            Self::DnsUpstream => "No DNS upstream resolver answered",
            Self::RelayAllocation => "Peer relay allocation failed",
            Self::TailnetLock => "Tailnet Lock has no trusted state; all peers are blocked",
            Self::ResolverUnreachable => "MagicDNS names cannot be resolved by clients",
            Self::Keenetic => "A Keenetic integration is off or failing",
            Self::RoutesUnapproved => "Advertised routes are not approved by control",
            Self::RelayGrant => "No peer is granted the use of this peer relay server",
            Self::ExitNode => "The selected exit node is not usable",
            Self::Ipv6Unfiltered => "IPv6 on the tunnel is not filtered by the firewall",
            Self::MapLimits => "Control sent peers or routes beyond the limits",
            Self::RouteConflict => "Peers claim the same addresses or too many routes",
            Self::FirewallMissing => {
                "Firewall rules are missing and could not be put back; the tunnel may be unfiltered"
            }
            Self::NeedsApproval => "This device is waiting for an admin to approve it",
            Self::Sysctls => {
                "Forwarding or rp_filter sysctls do not fit this node's routes; see the log"
            }
            Self::ExitSilent => "The exit node does not answer",
        }
    }
    /// Seconds a warnable must hold before it shows, so that a flapping one stays hidden.
    const fn grace(self) -> u32 {
        match self {
            Self::DerpHomeDown | Self::NetcheckFailed | Self::TailnetLock => 10,
            Self::DnsUpstream | Self::RelayAllocation => 5,
            Self::ResolverUnreachable => 15,
            _ => 0,
        }
    }
}

pub struct Health {
    bits: AtomicU32,
    since: [AtomicU32; COUNT],
}

impl Health {
    pub const fn new() -> Self {
        Self {
            bits: AtomicU32::new(0),
            since: [const { AtomicU32::new(0) }; COUNT],
        }
    }
    pub fn update(&self, w: Warnable, on: bool, now: u32) {
        if on {
            if self.bits.fetch_or(w.bit(), Relaxed) & w.bit() == 0 {
                self.since[w as usize].store(now, Relaxed);
            }
        } else {
            self.bits.fetch_and(!w.bit(), Relaxed);
        }
    }
    #[cfg(test)]
    pub fn is_set(&self, w: Warnable) -> bool {
        self.bits.load(Relaxed) & w.bit() != 0
    }
    pub fn lines(&self, now: u32, out: &mut Vec<String>) {
        let bits = self.bits.load(Relaxed);
        for w in ALL {
            let held = now.saturating_sub(self.since[w as usize].load(Relaxed));
            if bits & w.bit() != 0 && held >= w.grace() {
                out.push(w.text().to_owned());
            }
        }
    }
}

static GLOBAL: Health = Health::new();
// Seconds of the last control frame; 0 before the first.
static CONTROL_SEEN: AtomicU32 = AtomicU32::new(0);

/// Seconds of this process, from 1: the wall clock can go back.
fn uptime() -> u32 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(Instant::now);
    u32::try_from(start.elapsed().as_secs() + 1).unwrap_or(u32::MAX)
}

pub fn set(w: Warnable, on: bool) {
    GLOBAL.update(w, on, uptime());
}

// Why a warnable holds and what fixes it, shown in place of its fixed text.
static DETAILS: std::sync::Mutex<Vec<(Warnable, String)>> = std::sync::Mutex::new(Vec::new());

pub fn set_detail(w: Warnable, detail: Option<&str>) {
    let mut details = lock(&DETAILS);
    details.retain(|d| d.0 != w);
    if let Some(text) = detail {
        details.push((w, text.to_owned()));
    }
    drop(details);
    set(w, detail.is_some());
}

pub fn report(w: Warnable, detail: Option<&str>) {
    let details = lock(&DETAILS);
    let was = details.iter().find(|d| d.0 == w).map(|d| d.1.as_str());
    if was == detail {
        drop(details);
        return set(w, detail.is_some());
    }
    let was = was.map(str::to_owned);
    drop(details);
    match (detail, was) {
        (Some(text), _) => tracing::warn!("health: {text}"),
        (None, Some(text)) => tracing::info!("health: resolved: {text}"),
        (None, None) => (),
    }
    set_detail(w, detail);
}

pub fn control_seen() {
    CONTROL_SEEN.store(uptime(), Relaxed);
    set(Warnable::ControlUnreachable, false);
}

/// Control answers with a login page: no map frames come, so their silence says nothing.
pub fn control_waits() {
    CONTROL_SEEN.store(0, Relaxed);
    set(Warnable::ControlUnreachable, false);
}

pub fn control_lost() {
    set(Warnable::ControlUnreachable, true);
}

pub fn holds(w: Warnable) -> bool {
    GLOBAL.bits.load(Relaxed) & w.bit() != 0
}

pub fn control_connected() -> bool {
    let seen = CONTROL_SEEN.load(Relaxed);
    seen != 0
        && u64::from(uptime().saturating_sub(seen)) <= CONTROL_SILENCE.as_secs()
        && !holds(Warnable::ControlUnreachable)
}

pub fn key_expiry(expiry: Option<SystemTime>, now: SystemTime) {
    let left = expiry.map(|e| e.duration_since(now));
    set(Warnable::KeyExpired, matches!(left, Some(Err(_))));
    set(
        Warnable::KeyExpiringSoon,
        matches!(left, Some(Ok(d)) if d < EXPIRY_WARNING),
    );
}

pub fn lines(out: &mut Vec<String>) {
    let now = uptime();
    let seen = CONTROL_SEEN.load(Relaxed);
    if seen != 0 && u64::from(now.saturating_sub(seen)) > CONTROL_SILENCE.as_secs() {
        set(Warnable::ControlUnreachable, true);
    }
    let start = out.len();
    GLOBAL.lines(now, out);
    let details = lock(&DETAILS);
    for line in &mut out[start..] {
        if let Some((_, text)) = details.iter().find(|d| d.0.text() == line.as_str()) {
            line.clone_from(text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    #[test]
    fn set_clear_and_grace() {
        let h = Health::new();
        let mut out = Vec::new();
        h.update(Warnable::ControlUnreachable, true, 100);
        h.update(Warnable::DerpHomeDown, true, 100);
        h.lines(103, &mut out);
        assert_eq!(out, [Warnable::ControlUnreachable.text()]);
        out.clear();
        h.lines(110, &mut out);
        assert_eq!(out.len(), 2);
        h.update(Warnable::DerpHomeDown, true, 200);
        out.clear();
        h.lines(201, &mut out);
        assert_eq!(out.len(), 2);
        h.update(Warnable::DerpHomeDown, false, 202);
        assert!(!h.is_set(Warnable::DerpHomeDown));
        out.clear();
        h.lines(300, &mut out);
        assert_eq!(out, [Warnable::ControlUnreachable.text()]);
    }

    #[test]
    fn details_replace_the_text_while_set() {
        let w = Warnable::KeyExpired;
        let shown = || {
            let mut out = Vec::new();
            lines(&mut out);
            out
        };
        set_detail(w, Some("run x"));
        assert_eq!(shown(), ["run x"]);
        set_detail(w, None);
        assert_eq!(shown(), [""; 0]);
        set(w, true);
        assert_eq!(shown(), [w.text()]);
    }

    #[test]
    fn expiry_windows() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        key_expiry(Some(now + Duration::from_secs(3600)), now);
        assert!(GLOBAL.is_set(Warnable::KeyExpiringSoon));
        assert!(!GLOBAL.is_set(Warnable::KeyExpired));
        key_expiry(Some(now - Duration::from_secs(1)), now);
        assert!(GLOBAL.is_set(Warnable::KeyExpired));
        assert!(!GLOBAL.is_set(Warnable::KeyExpiringSoon));
        key_expiry(None, now);
        assert!(!GLOBAL.is_set(Warnable::KeyExpired));
        key_expiry(Some(now + EXPIRY_WARNING * 2), now);
        assert!(!GLOBAL.is_set(Warnable::KeyExpiringSoon));
    }
}
