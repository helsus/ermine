//! Types shared with the DERP, netcheck and engine.
use ermine_core::small::lock;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::SystemTime;

use ipnet::IpNet;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // tailcfg.DERPNode flags.
pub struct DerpNode {
    pub name: String,
    pub host: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub ipv4_dns: bool,
    pub ipv6_dns: bool,
    pub derp_port: u16,
    // 0: STUN disabled (`STUNPort` -1).
    pub stun_port: u16,
    pub stun_only: bool,
    pub cert_name: String,
    pub insecure_for_tests: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DerpRegion {
    pub id: u16,
    pub code: String,
    pub name: String,
    pub avoid: bool,
    pub no_measure_no_home: bool,
    pub nodes: Vec<DerpNode>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DerpMap {
    pub regions: BTreeMap<u16, DerpRegion>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfInfo {
    pub id: i64,
    pub name: String,
    pub dns_name: String,
    pub addresses: Vec<IpNet>,
    pub routes_approved: Vec<IpNet>,
    pub primary_routes: Vec<IpNet>,
    pub tags: Vec<String>,
    pub health: Vec<String>,
    pub key_expiry: Option<SystemTime>,
    pub dns: Option<std::sync::Arc<ermine_dns::config::DnsConfig>>,
    pub relay: RelayCaps,
    pub attrs: NodeAttrs,
    pub stable_id: String,
    pub stable_tailnet_id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct NodeAttrs {
    pub disable_cgnat_drop: bool,
    pub disable_udp_gro: bool,
    pub disable_udp_gso: bool,
    pub disable_tun_udp_gro: bool,
    pub disable_tun_tcp_gro: bool,
    pub never_gso_equal_tail: bool,
    pub force_magicdns_ipv4_only: bool,
    pub magicdns_aaaa: bool,
    pub subdomains: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayCaps {
    pub client: bool,
    pub server: bool,
    pub servers: Vec<ermine_crypto::keys::NodePublicKey>,
    pub allowed: Vec<ermine_crypto::keys::NodePublicKey>,
    pub capable: Vec<ermine_crypto::keys::NodePublicKey>,
}

/// Netcheck result; endpoint types follow tailcfg (1 local, 2 STUN, 3 port mapped, 5 explicit).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalReport {
    pub endpoints: Vec<(SocketAddr, u8)>,
    pub preferred_derp: u16,
    pub derp_latency_us: BTreeMap<String, u32>,
    pub mapping_varies: Option<bool>,
    pub working_ipv6: Option<bool>,
    pub working_udp: Option<bool>,
    pub upnp: Option<bool>,
    pub pmp: Option<bool>,
    pub pcp: Option<bool>,
    pub have_port_map: bool,
}

#[derive(Debug, Default)]
pub struct Reporter {
    report: Mutex<Option<LocalReport>>,
    wake: tokio::sync::Notify,
}
impl Reporter {
    pub fn submit(&self, report: LocalReport) {
        *lock(&self.report) = Some(report);
        self.wake.notify_one();
    }
    /// Wakes the map stream without a report: Hostinfo changed.
    pub fn poke(&self) {
        self.wake.notify_one();
    }
    pub fn take(&self) -> Option<LocalReport> {
        lock(&self.report).take()
    }
    pub(crate) async fn submitted(&self) {
        self.wake.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn reporter_keeps_latest_report_and_signals_once() -> io::Result<()> {
        let reporter = Reporter::default();
        assert!(reporter.take().is_none());
        for port in [1, 2] {
            reporter.submit(LocalReport {
                endpoints: vec![(SocketAddr::from(([192, 0, 2, 1], port)), 2)],
                ..LocalReport::default()
            });
        }
        let quick = std::time::Duration::from_millis(50);
        ermine_core::rt::block_on(async {
            assert!(
                tokio::time::timeout(quick, reporter.submitted())
                    .await
                    .is_ok()
            );
            let report = reporter.take().ok_or(io::ErrorKind::NotFound)?;
            assert_eq!(report.endpoints[0].0.port(), 2);
            assert!(
                tokio::time::timeout(quick, reporter.submitted())
                    .await
                    .is_err()
            );
            assert!(reporter.take().is_none());
            Ok(())
        })?
    }
}
