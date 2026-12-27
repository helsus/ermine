//! Port mapping on the underlay's gateway: PCP, NAT-PMP and `UPnP` IGD. Feeds netcheck and status.
use ermine_core::small::lock;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

mod client;
mod pcp;
mod pmp;
mod upnp;
pub use client::{Client, Task, Underlay, classify, configure};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Pcp,
    Pmp,
    Upnp,
}
impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pcp => "PCP",
            Self::Pmp => "NAT-PMP",
            Self::Upnp => "UPnP",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub skipped: Option<&'static str>,
    pub upnp: Option<bool>,
    pub pmp: Option<bool>,
    pub pcp: Option<bool>,
    pub mapping: Option<(SocketAddrV4, Protocol)>,
}
impl Report {
    pub fn checked(&self) -> bool {
        self.upnp.is_some() || self.pmp.is_some() || self.pcp.is_some()
    }
    pub fn summary(&self) -> String {
        let seen = [
            (self.upnp, Protocol::Upnp),
            (self.pmp, Protocol::Pmp),
            (self.pcp, Protocol::Pcp),
        ];
        let answered: Vec<_> = seen
            .iter()
            .filter(|(seen, _)| *seen == Some(true))
            .map(|(_, p)| p.name())
            .collect();
        if answered.is_empty() {
            "no gateway answered".into()
        } else {
            answered.join(", ")
        }
    }
}

static REPORT: LazyLock<Mutex<(Report, Option<Instant>, u32)>> = LazyLock::new(Mutex::default);
static GENERATION: AtomicU32 = AtomicU32::new(0);

// Tests that write the shared report, or compare reports across rounds.
#[cfg(test)]
pub(crate) fn test_report_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    lock(&LOCK)
}

pub fn report() -> Report {
    let slot = lock(&REPORT);
    let mut report = slot.0.clone();
    // Never a lapsed grant, nor one from before the underlay moved.
    if slot.1.is_none_or(|at| Instant::now() >= at)
        || slot.2 != ermine_core::settings::underlay_epoch()
    {
        report.mapping = None;
    }
    report
}

pub fn generation() -> u32 {
    GENERATION.load(Ordering::Acquire)
}

fn publish(report: Report, expires: Option<Instant>) {
    let mut slot = lock(&REPORT);
    slot.1 = expires;
    if slot.0 != report {
        slot.0 = report;
        GENERATION.fetch_add(1, Ordering::AcqRel);
    }
}

// Ties the mapping to the current underlay epoch; a new underlay withdraws it.
fn fence(withdraw: bool) {
    let mut slot = lock(&REPORT);
    slot.2 = ermine_core::settings::underlay_epoch();
    if withdraw && slot.0.mapping.take().is_some() {
        GENERATION.fetch_add(1, Ordering::AcqRel);
    }
}

#[doc(hidden)]
pub fn parse_untrusted(data: &[u8]) {
    let _ = pcp::parse(data);
    let _ = pmp::parse(data);
    if let Some(url) = upnp::parse_ssdp(data) {
        let _ = url.join("x/y");
    }
    if let Some((_, body, _)) = upnp::parse_response(data) {
        let text = String::from_utf8_lossy(&body);
        if let Some(location) = upnp::Url::parse("http://192.168.1.1:5000/a/b.xml") {
            let _ = upnp::find_services(&text, &location);
        }
        let _ = upnp::fault(&text);
        let _ = upnp::elements(&text, "NewExternalIPAddress");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summary_names_what_answered_or_says_none_did() {
        let mut report = Report {
            skipped: None,
            upnp: Some(false),
            pmp: Some(false),
            pcp: Some(false),
            mapping: None,
        };
        assert!(report.checked());
        assert_eq!(report.summary(), "no gateway answered");
        report.upnp = Some(true);
        report.pcp = Some(true);
        assert_eq!(report.summary(), "UPnP, PCP");
    }
}
