//! The program that manages this host's network, if there is one.
use crate::firewall::Dirty;
use std::os::fd::AsFd;
use std::sync::OnceLock;

/// Readable after the manager rewrote netfilter tables.
pub trait Rewrites: AsFd + Send {
    fn drain(&self) -> Dirty;
}

pub struct Manager {
    pub name: &'static str,
    /// The prefix of its chains.
    pub chains: &'static str,
    /// Its filter chain that accepts the flows its zones allow.
    pub zones: &'static str,
    /// The mark and table of its policy check, see `netlink::probe`.
    pub probe: (u32, u32),
    /// Priorities of its exits' LAN rules and of the rule that ends them.
    pub exit_lan: (u32, u32),
    pub rewrites: fn() -> Option<Box<dyn Rewrites>>,
}

static MANAGER: OnceLock<Manager> = OnceLock::new();

/// Once, before anything else in this crate runs.
pub fn set(manager: Manager) {
    let _ = MANAGER.set(manager);
}

pub(crate) fn get() -> Option<&'static Manager> {
    MANAGER.get()
}

/// For log lines.
pub(crate) fn name() -> &'static str {
    get().map_or("another program", |manager| manager.name)
}
