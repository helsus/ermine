//! Prometheus metrics: tailscaled's user metrics where they exist, and `ermine_*`. Built on
//! request.
use std::borrow::Cow;
use std::fmt::Display;
use std::time::SystemTime;

use ermine_core::metrics::{Exposition, Kind};
use ermine_disco::paths::Path;
use ermine_engine::pq::PqKind;
use ermine_engine::status::{PATHS, PeerStatus, StatusSnapshot};

pub(crate) const MAX_PEERS: usize = 64;

const STATES: [&str; 5] = [
    "Starting",
    "NeedsLogin",
    "NeedsMachineAuth",
    "Running",
    "Stopped",
];

// The drop reasons that tailscaled's user metrics count as errors; there a duplicate is a failed
// handshake.
const INBOUND_ERRORS: [&str; 5] = ["malformed", "replay", "auth", "crypto", "duplicate"];
const OUTBOUND_ERRORS: [&str; 8] = [
    "udp-blocked",
    "udp-enobufs",
    "udp-unreachable",
    "udp-no-address",
    "udp-denied",
    "udp-refused",
    "udp-error",
    "udp-unsent",
];

#[cold]
pub(crate) fn render(status: &StatusSnapshot, out: &mut String) {
    let now = SystemTime::now();
    let state = ermine_control::login_state().unwrap_or(status.backend_state);
    let health = status.health_lines().len();
    render_snapshot(status, state, health, now, out);
    render_process(status, now, out);
}

pub(crate) fn render_snapshot(
    status: &StatusSnapshot,
    state: &str,
    health: usize,
    now: SystemTime,
    out: &mut String,
) {
    let mut m = Exposition::new(out);
    let t = &status.traffic;
    m.family(
        "tailscaled_inbound_bytes_total",
        Kind::Counter,
        "Counts the number of bytes received from other peers",
    );
    for (i, path) in PATHS.iter().enumerate() {
        m.sample(&[("path", path)], t.rx_bytes[i]);
    }
    m.family(
        "tailscaled_outbound_bytes_total",
        Kind::Counter,
        "Counts the number of bytes sent to other peers",
    );
    for (i, path) in PATHS.iter().enumerate() {
        m.sample(&[("path", path)], t.tx_bytes[i]);
    }
    m.family(
        "tailscaled_inbound_packets_total",
        Kind::Counter,
        "Counts the number of packets received from other peers; path udp is direct and peer relay together",
    )
    .sample(&[("path", "udp")], t.udp_rx)
    .sample(&[("path", "derp")], t.derp_rx);
    m.family(
        "tailscaled_outbound_packets_total",
        Kind::Counter,
        "Counts the number of packets sent to other peers; path udp is direct and peer relay together",
    )
    .sample(&[("path", "udp")], t.udp_tx)
    .sample(&[("path", "derp")], t.derp_tx);
    let drops = |names: &[&str]| -> u64 {
        status
            .drops
            .iter()
            .filter(|(n, _)| names.contains(n))
            .map(|(_, c)| c)
            .sum()
    };
    m.family(
        "tailscaled_inbound_dropped_packets_total",
        Kind::Counter,
        "Counts the number of dropped packets received by the node from other peers",
    )
    .sample(&[("reason", "acl")], drops(&["acl"]))
    .sample(&[("reason", "error")], drops(&INBOUND_ERRORS));
    m.family(
        "tailscaled_outbound_dropped_packets_total",
        Kind::Counter,
        "Counts the number of packets dropped while being sent to other peers",
    )
    .sample(&[("reason", "error")], drops(&OUTBOUND_ERRORS));
    m.family(
        "tailscaled_health_messages",
        Kind::Gauge,
        "Number of health messages broken down by type",
    )
    .sample(&[("type", "warning")], health);
    m.family(
        "tailscaled_home_derp_region_id",
        Kind::Gauge,
        "DERP region ID of this node's home relay server",
    )
    .sample(&[], status.derp_home);
    render_routes(&mut m, status);
    render_ermine(&mut m, status, state, now);
}

fn render_routes(m: &mut Exposition<'_>, status: &StatusSnapshot) {
    m.single(
        "tailscaled_advertised_routes",
        Kind::Gauge,
        "Number of advertised network routes (e.g. by a subnet router)",
        ermine_core::metrics::advertised_routes(),
    );
    let s = &status.self_;
    let approved = s
        .allowed_ips
        .iter()
        .filter(|n| n.prefix_len() != 0) // tailscaled leaves out exit routes.
        .filter(|n| n.prefix_len() != n.max_prefix_len() || !s.addresses.contains(&n.addr()))
        .count();
    m.single(
        "tailscaled_approved_routes",
        Kind::Gauge,
        "Number of approved network routes (e.g. by a subnet router)",
        approved,
    );
    m.single(
        "tailscaled_primary_routes",
        Kind::Gauge,
        "Number of network routes for which this node is a primary router",
        s.primary_routes.len(),
    );
}

fn render_ermine(m: &mut Exposition<'_>, status: &StatusSnapshot, state: &str, now: SystemTime) {
    if status.peers.iter().any(|p| p.pq.kind().is_some()) {
        m.family(
            "ermine_peers_post_quantum",
            Kind::Gauge,
            "Peers by how their session is keyed",
        );
        for (label, pq) in [
            ("hybrid", PqKind::Hybrid),
            ("classical", PqKind::Classical),
            ("blocked", PqKind::Blocked),
        ] {
            let peers = status.peers.iter().filter(|p| p.pq.kind() == Some(pq));
            m.sample(&[("state", label)], peers.count());
        }
    }
    m.family(
        "ermine_backend_state",
        Kind::Gauge,
        "1 for the backend state the daemon is in",
    );
    for name in STATES {
        m.sample(&[("state", name)], u8::from(name == state));
    }
    if !STATES.contains(&state) {
        m.sample(&[("state", state)], 1);
    }
    if status.derp_home != 0 {
        let code = super::status::region_code(&status.derp_map, status.derp_home);
        m.family(
            "ermine_derp_home_region",
            Kind::Gauge,
            "The home DERP region's ID, labelled with its code",
        )
        .sample(&[("code", &code)], status.derp_home);
    }
    labelled(
        m,
        "ermine_peers",
        Kind::Gauge,
        "Peers in the network map by current path",
        "path",
        path_counts(&status.peers),
    );
    labelled(
        m,
        "ermine_dropped_packets_total",
        Kind::Counter,
        "Dropped packets by reason since start, both directions",
        "reason",
        status.drops.iter().copied(),
    );
    m.single(
        "ermine_codel_marked_packets_total",
        Kind::Counter,
        "Packets sent with ECN CE set where send CoDel would have dropped them, since start",
        status.codel_marked,
    );
    write_peers(m, status, now);
}

fn path_counts(peers: &[PeerStatus]) -> [(&'static str, usize); 4] {
    let mut counts = [("direct", 0), ("derp", 0), ("peer-relay", 0), ("none", 0)];
    for p in peers {
        let i = match p.path {
            Path::Direct(_) => 0,
            Path::Derp(_) => 1,
            Path::Relay(_) => 2,
            Path::None => 3,
        };
        counts[i].1 += 1;
    }
    counts
}

fn peer_name<'a>(p: &'a PeerStatus, self_suffix: &str) -> Cow<'a, str> {
    let full = p.dns_name.trim_end_matches('.');
    if !self_suffix.is_empty()
        && !crate::status::suffix(full).is_empty()
        && crate::status::suffix(full) != self_suffix
    {
        return Cow::Borrowed(full);
    }
    match full.split('.').next() {
        Some(label) if !label.is_empty() => Cow::Borrowed(label),
        _ if !p.host.is_empty() => Cow::Borrowed(&p.host),
        _ => p
            .addresses
            .first()
            .map_or_default(|addr| Cow::Owned(addr.to_string())),
    }
}

// Unique names, so no series collide: a repeated name gets the first address. Borrowed: a scrape
// allocates only for repeated names.
fn peer_names<'a>(peers: &'a [PeerStatus], self_suffix: &str) -> Vec<Cow<'a, str>> {
    let mut names: Vec<Cow<'a, str>> = peers.iter().map(|p| peer_name(p, self_suffix)).collect();
    let mut seen = std::collections::HashMap::<&str, usize>::with_capacity(names.len());
    for name in &names {
        *seen.entry(name).or_default() += 1;
    }
    let dup: Vec<bool> = names.iter().map(|n| seen[n.as_ref()] > 1).collect();
    for ((name, p), dup) in names.iter_mut().zip(peers).zip(dup) {
        if dup {
            let name = name.to_mut();
            name.push('@');
            if let Some(addr) = p.addresses.first() {
                name.push_str(&addr.to_string());
            } else {
                let key = p.key.to_string();
                let key = key.rsplit(':').next().unwrap_or_default();
                name.push_str(&key[..key.len().min(8)]);
            }
        }
    }
    names
}

fn write_peers(m: &mut Exposition<'_>, status: &StatusSnapshot, now: SystemTime) {
    let peers = &status.peers;
    let names = peer_names(peers, crate::status::suffix(&status.self_.dns_name));
    let mut chosen: Vec<(Cow<'_, str>, &PeerStatus)> = names.into_iter().zip(peers).collect();
    chosen.sort_by(|a, b| {
        let bytes = |p: &PeerStatus| p.tx_bytes.saturating_add(p.rx_bytes);
        bytes(b.1).cmp(&bytes(a.1)).then_with(|| a.0.cmp(&b.0))
    });
    let truncated = chosen.len().saturating_sub(MAX_PEERS);
    chosen.truncate(MAX_PEERS);
    chosen.sort_by(|a, b| a.0.cmp(&b.0));
    m.family(
        "ermine_peer_tx_bytes_total",
        Kind::Counter,
        "Data bytes sent to a peer",
    );
    for (name, p) in &chosen {
        m.sample(&[("peer", name)], p.tx_bytes);
    }
    m.family(
        "ermine_peer_rx_bytes_total",
        Kind::Counter,
        "Data bytes received from a peer",
    );
    for (name, p) in &chosen {
        m.sample(&[("peer", name)], p.rx_bytes);
    }
    m.family(
        "ermine_peer_last_handshake_age_seconds",
        Kind::Gauge,
        "Seconds since the last WireGuard handshake with a peer; absent before the first",
    );
    for (name, p) in &chosen {
        if let Some(age) = p.last_handshake.and_then(|t| now.duration_since(t).ok()) {
            m.sample(&[("peer", name)], age.as_secs());
        }
    }
    m.single(
        "ermine_metrics_peers_truncated",
        Kind::Gauge,
        "Peers left out of the ermine_peer_* series, beyond the busiest 64",
        truncated,
    );
}

fn labelled<L: AsRef<str>, V: Display>(
    m: &mut Exposition<'_>,
    name: &'static str,
    kind: Kind,
    help: &str,
    label: &str,
    rows: impl IntoIterator<Item = (L, V)>,
) {
    m.family(name, kind, help);
    for (value, count) in rows {
        m.sample(&[(label, value.as_ref())], count);
    }
}

// Rows of (key value, reason, count). An empty reason has no label.
fn reasoned(
    m: &mut Exposition<'_>,
    name: &'static str,
    help: &str,
    key: &str,
    rows: impl IntoIterator<Item = (&'static str, &'static str, usize)>,
) {
    m.family(name, Kind::Counter, help);
    for (value, reason, count) in rows {
        if reason.is_empty() {
            m.sample(&[(key, value)], count);
        } else {
            m.sample(&[(key, value), ("reason", reason)], count);
        }
    }
}

fn render_dns(m: &mut Exposition<'_>) {
    reasoned(
        m,
        "ermine_dns_queries_total",
        "DNS queries by how they were answered: local zone, cache, stale cache entry, an upstream's answer, or an error with its reason",
        "result",
        ermine_dns::counters::queries(),
    );
    reasoned(
        m,
        "ermine_dns_upstream_events_total",
        "DNS upstream events: a resolver failed to answer (timeout, failed DoH or DoT exchange, lost race), a second resolver was asked early, a cache entry was refreshed ahead of expiry",
        "event",
        ermine_dns::counters::upstream(),
    );
    reasoned(
        m,
        "ermine_dns_exit_client_queries_total",
        "DNS queries of this exit node's clients: taken, or denied for who asked",
        "result",
        ermine_dns::counters::exit_clients(),
    );
}

fn render_spins(m: &mut Exposition<'_>) {
    let spins = ermine_core::metrics::spin_throttles();
    if spins.is_empty() {
        return;
    }
    labelled(
        m,
        "ermine_spin_throttles_total",
        Kind::Counter,
        "Times a control thread kept waking without blocking and backed off, by thread",
        "thread",
        spins,
    );
}

fn render_process(status: &StatusSnapshot, now: SystemTime, out: &mut String) {
    use ermine_core::health::{self, Warnable};
    let mut m = Exposition::new(out);
    m.family(
        "ermine_build_info",
        Kind::Gauge,
        "Constant 1, labelled with the version, architecture and compiled features",
    )
    .sample(
        &[
            ("version", ermine_crypto::release::version()),
            ("arch", std::env::consts::ARCH),
            ("features", ermine_core::metrics::features()),
        ],
        1,
    );
    if let Some(start) = ermine_core::metrics::started() {
        // From the uptime: a router often sets its clock after the start.
        let up = start.elapsed();
        let unix = now.checked_sub(up).map_or(0, ermine_core::date::unix_secs);
        m.single(
            "ermine_start_time_seconds",
            Kind::Gauge,
            "Start time of the daemon since the Unix epoch",
            unix,
        );
        m.single(
            "ermine_uptime_seconds",
            Kind::Gauge,
            "Seconds since the daemon started",
            up.as_secs(),
        );
    }
    m.single(
        "ermine_control_connected",
        Kind::Gauge,
        "1 while the control server is heard from",
        u8::from(health::control_connected()),
    );
    if status.derp_home != 0 {
        m.single(
            "ermine_derp_home_connected",
            Kind::Gauge,
            "1 while the home DERP region is connected",
            u8::from(!health::holds(Warnable::DerpHomeDown)),
        );
    }
    if let Some(report) = ermine_disco::netcheck::published() {
        let families = [
            (
                "ermine_netcheck_udp",
                "1 if the last netcheck got a UDP answer",
                report.udp,
            ),
            (
                "ermine_netcheck_ipv4",
                "1 if the last netcheck got an IPv4 STUN answer",
                super::status::ipv4_works(&report),
            ),
            (
                "ermine_netcheck_ipv6",
                "1 if the last netcheck got an IPv6 STUN answer",
                report.ipv6,
            ),
        ];
        for (name, help, value) in families {
            if let Some(value) = value {
                m.single(name, Kind::Gauge, help, u8::from(value));
            }
        }
    }
    labelled(
        &mut m,
        "ermine_log_events_total",
        Kind::Counter,
        "Log lines by level since start",
        "level",
        ermine_core::metrics::log_events(),
    );
    render_dns(&mut m);
    render_spins(&mut m);
    let writes = ermine_core::persist::writes();
    if !writes.is_empty() {
        labelled(
            &mut m,
            "ermine_state_writes_total",
            Kind::Counter,
            "Writes of durable files beside the state since start",
            "file",
            writes.iter().map(|w| (&w.file, w.count)),
        );
    }
    #[cfg(feature = "keenetic")]
    render_keenetic(&mut m);
}

#[cfg(feature = "keenetic")]
fn render_keenetic(m: &mut Exposition<'_>) {
    use ermine_keenetic::counters;
    labelled(
        m,
        "ermine_ndm_requests_total",
        Kind::Counter,
        "Commands sent to ndm since start, by class",
        "command",
        counters::ndm_requests(),
    );
    m.single(
        "ermine_helper_rpcs_total",
        Kind::Counter,
        "Requests sent to the network helper since start",
        counters::helper_rpcs(),
    );
    labelled(
        m,
        "ermine_events_total",
        Kind::Counter,
        "Events that woke the ndm worker since start, by source",
        "source",
        counters::events(),
    );
    labelled(
        m,
        "ermine_ndm_job_turns_total",
        Kind::Counter,
        "Turns of the ndm worker's jobs since start",
        "job",
        counters::job_turns(),
    );
    if let Some((up, offered)) = ermine_keenetic::exits::counts() {
        m.single(
            "ermine_keenetic_exits",
            Kind::Gauge,
            "Exit entries for exit nodes the network map offers",
            offered,
        );
        m.single(
            "ermine_keenetic_exits_up",
            Kind::Gauge,
            "Exit entries that are up",
            up,
        );
    }
    if let Some(state) = ermine_keenetic::ui_state() {
        m.family(
            "ermine_keenetic_ui_state",
            Kind::Gauge,
            "1 for the state of the web UI integration",
        );
        for name in ["pending", "ok", "failed"] {
            m.sample(&[("state", name)], u8::from(name == state));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn peer(name: &str, n: u8, bytes: u64) -> PeerStatus {
        PeerStatus {
            path: Path::Derp(900),
            rx_bytes: bytes,
            tx_bytes: 1,
            host: name.into(),
            ..crate::tests::test_peer(n)
        }
    }

    const GOLDEN: &str = r#"# HELP tailscaled_inbound_bytes_total Counts the number of bytes received from other peers
# TYPE tailscaled_inbound_bytes_total counter
tailscaled_inbound_bytes_total{path="direct_ipv4"} 100
tailscaled_inbound_bytes_total{path="direct_ipv6"} 0
tailscaled_inbound_bytes_total{path="derp"} 7
tailscaled_inbound_bytes_total{path="peer_relay_ipv4"} 0
tailscaled_inbound_bytes_total{path="peer_relay_ipv6"} 0
# HELP tailscaled_outbound_bytes_total Counts the number of bytes sent to other peers
# TYPE tailscaled_outbound_bytes_total counter
tailscaled_outbound_bytes_total{path="direct_ipv4"} 200
tailscaled_outbound_bytes_total{path="direct_ipv6"} 0
tailscaled_outbound_bytes_total{path="derp"} 0
tailscaled_outbound_bytes_total{path="peer_relay_ipv4"} 0
tailscaled_outbound_bytes_total{path="peer_relay_ipv6"} 0
# HELP tailscaled_inbound_packets_total Counts the number of packets received from other peers; path udp is direct and peer relay together
# TYPE tailscaled_inbound_packets_total counter
tailscaled_inbound_packets_total{path="udp"} 3
tailscaled_inbound_packets_total{path="derp"} 5
# HELP tailscaled_outbound_packets_total Counts the number of packets sent to other peers; path udp is direct and peer relay together
# TYPE tailscaled_outbound_packets_total counter
tailscaled_outbound_packets_total{path="udp"} 4
tailscaled_outbound_packets_total{path="derp"} 6
# HELP tailscaled_inbound_dropped_packets_total Counts the number of dropped packets received by the node from other peers
# TYPE tailscaled_inbound_dropped_packets_total counter
tailscaled_inbound_dropped_packets_total{reason="acl"} 2
tailscaled_inbound_dropped_packets_total{reason="error"} 12
# HELP tailscaled_outbound_dropped_packets_total Counts the number of packets dropped while being sent to other peers
# TYPE tailscaled_outbound_dropped_packets_total counter
tailscaled_outbound_dropped_packets_total{reason="error"} 1
# HELP tailscaled_health_messages Number of health messages broken down by type
# TYPE tailscaled_health_messages gauge
tailscaled_health_messages{type="warning"} 1
# HELP tailscaled_home_derp_region_id DERP region ID of this node's home relay server
# TYPE tailscaled_home_derp_region_id gauge
tailscaled_home_derp_region_id 900
# HELP tailscaled_advertised_routes Number of advertised network routes (e.g. by a subnet router)
# TYPE tailscaled_advertised_routes gauge
tailscaled_advertised_routes 0
# HELP tailscaled_approved_routes Number of approved network routes (e.g. by a subnet router)
# TYPE tailscaled_approved_routes gauge
tailscaled_approved_routes 1
# HELP tailscaled_primary_routes Number of network routes for which this node is a primary router
# TYPE tailscaled_primary_routes gauge
tailscaled_primary_routes 1
# HELP ermine_backend_state 1 for the backend state the daemon is in
# TYPE ermine_backend_state gauge
ermine_backend_state{state="Starting"} 0
ermine_backend_state{state="NeedsLogin"} 0
ermine_backend_state{state="NeedsMachineAuth"} 0
ermine_backend_state{state="Running"} 1
ermine_backend_state{state="Stopped"} 0
# HELP ermine_derp_home_region The home DERP region's ID, labelled with its code
# TYPE ermine_derp_home_region gauge
ermine_derp_home_region{code="900"} 900
# HELP ermine_peers Peers in the network map by current path
# TYPE ermine_peers gauge
ermine_peers{path="direct"} 1
ermine_peers{path="derp"} 1
ermine_peers{path="peer-relay"} 0
ermine_peers{path="none"} 0
# HELP ermine_dropped_packets_total Dropped packets by reason since start, both directions
# TYPE ermine_dropped_packets_total counter
ermine_dropped_packets_total{reason="acl"} 2
ermine_dropped_packets_total{reason="replay"} 9
ermine_dropped_packets_total{reason="duplicate"} 3
ermine_dropped_packets_total{reason="udp-enobufs"} 1
# HELP ermine_codel_marked_packets_total Packets sent with ECN CE set where send CoDel would have dropped them, since start
# TYPE ermine_codel_marked_packets_total counter
ermine_codel_marked_packets_total 12
# HELP ermine_peer_tx_bytes_total Data bytes sent to a peer
# TYPE ermine_peer_tx_bytes_total counter
ermine_peer_tx_bytes_total{peer="a\"b\\c\nd"} 200
ermine_peer_tx_bytes_total{peer="plain"} 1
# HELP ermine_peer_rx_bytes_total Data bytes received from a peer
# TYPE ermine_peer_rx_bytes_total counter
ermine_peer_rx_bytes_total{peer="a\"b\\c\nd"} 100
ermine_peer_rx_bytes_total{peer="plain"} 7
# HELP ermine_peer_last_handshake_age_seconds Seconds since the last WireGuard handshake with a peer; absent before the first
# TYPE ermine_peer_last_handshake_age_seconds gauge
ermine_peer_last_handshake_age_seconds{peer="a\"b\\c\nd"} 30
# HELP ermine_metrics_peers_truncated Peers left out of the ermine_peer_* series, beyond the busiest 64
# TYPE ermine_metrics_peers_truncated gauge
ermine_metrics_peers_truncated 0
"#;

    #[test]
    fn exposition_matches_the_golden_text() -> Result<()> {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut s = StatusSnapshot {
            backend_state: "Running",
            derp_home: 900,
            drops: vec![
                ("acl", 2),
                ("replay", 9),
                ("duplicate", 3),
                ("udp-enobufs", 1),
            ],
            codel_marked: 12,
            ..StatusSnapshot::default()
        };
        s.traffic.rx_bytes = [100, 0, 7, 0, 0];
        s.traffic.tx_bytes = [200, 0, 0, 0, 0];
        (s.traffic.udp_rx, s.traffic.udp_tx) = (3, 4);
        (s.traffic.derp_rx, s.traffic.derp_tx) = (5, 6);
        s.self_.addresses = vec!["100.64.0.1".parse()?];
        for net in ["100.64.0.1/32", "192.168.1.0/24", "0.0.0.0/0", "::/0"] {
            s.self_.allowed_ips.push(net.parse()?);
        }
        s.self_.primary_routes = vec!["192.168.1.0/24".parse()?];
        let mut odd = peer("a\"b\\c\nd", 2, 100);
        odd.tx_bytes = 200;
        odd.path = Path::Direct("192.0.2.1:41641".parse()?);
        odd.last_handshake = Some(now - Duration::from_secs(30));
        s.peers = vec![peer("plain", 3, 7), odd];
        let mut out = String::new();
        render_snapshot(&s, "Running", 1, now, &mut out);
        assert_eq!(out, GOLDEN);
        Ok(())
    }

    #[test]
    fn uptime_does_not_follow_a_clock_that_is_set_late() -> Result<()> {
        ermine_core::metrics::start(&[]);
        let year = 365 * 86400;
        let now = SystemTime::now() + Duration::from_secs(year);
        let mut out = String::new();
        render_process(&StatusSnapshot::default(), now, &mut out);
        let value = |name: &str| -> Result<u64> {
            let line = out.lines().find_map(|l| l.strip_prefix(name));
            Ok(line.ok_or("missing")?.trim().parse()?)
        };
        assert!(value("ermine_uptime_seconds ")? < 3600);
        let start = value("ermine_start_time_seconds ")?;
        assert!(ermine_core::date::unix_secs(now) - start < 3600);
        Ok(())
    }

    #[test]
    fn peers_beyond_the_cap_are_counted_not_listed() {
        let mut s = StatusSnapshot::default();
        for n in 0..70_u8 {
            s.peers.push(peer(&format!("p{n:02}"), n, u64::from(n)));
        }
        let mut out = String::new();
        render_snapshot(&s, "Starting", 0, SystemTime::now(), &mut out);
        let listed = out
            .lines()
            .filter(|l| l.starts_with("ermine_peer_rx_bytes_total{"))
            .count();
        assert_eq!(listed, MAX_PEERS);
        assert!(
            out.contains("\nermine_metrics_peers_truncated 6\n"),
            "{out}"
        );
        assert!(out.contains("ermine_peer_rx_bytes_total{peer=\"p69\"} 69\n"));
        assert!(out.contains("ermine_peer_rx_bytes_total{peer=\"p06\"} 6\n"));
        assert!(!out.contains("peer=\"p05\""));
        assert!(out.contains("ermine_backend_state{state=\"Starting\"} 1\n"));
    }

    #[test]
    fn shared_in_peers_get_distinct_labels() {
        let mut s = StatusSnapshot::default();
        s.self_.dns_name = "me.a.ts.net.".into();
        for (n, name) in [
            (1, "nas.a.ts.net."),
            (2, "nas.b.ts.net."),
            (3, "pc.a.ts.net."),
        ] {
            let mut p = peer("h", n, 5);
            p.dns_name = name.into();
            s.peers.push(p);
        }
        let mut dup = peer("h", 4, 5);
        dup.dns_name = "pc.a.ts.net.".into();
        s.peers.push(dup);
        let mut out = String::new();
        render_snapshot(&s, "Running", 0, SystemTime::now(), &mut out);
        let rx: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with("ermine_peer_rx_bytes_total{"))
            .collect();
        assert_eq!(rx.len(), 4, "{rx:?}");
        for want in [
            "{peer=\"nas\"}",
            "{peer=\"nas.b.ts.net\"}",
            "{peer=\"pc@100.64.0.3\"}",
            "{peer=\"pc@100.64.0.4\"}",
        ] {
            assert!(rx.iter().any(|l| l.contains(want)), "{want} in {rx:?}");
        }
    }

    #[test]
    fn same_named_peers_without_addresses_stay_distinct() {
        let mut s = StatusSnapshot::default();
        for n in [1, 2] {
            let mut p = peer("same", n, 5);
            p.addresses.clear();
            s.peers.push(p);
        }
        let mut out = String::new();
        render_snapshot(&s, "Running", 0, SystemTime::now(), &mut out);
        assert!(out.contains("peer=\"same@01010101\""), "{out}");
        assert!(out.contains("peer=\"same@02020202\""), "{out}");
    }

    #[test]
    fn every_family_has_help_and_type_before_its_samples() {
        let mut out = String::new();
        render(&StatusSnapshot::default(), &mut out);
        let mut typed = std::collections::HashSet::new();
        let mut helped = std::collections::HashSet::new();
        for line in out.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                helped.insert(rest.split(' ').next().unwrap_or_default().to_owned());
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let name = rest.split(' ').next().unwrap_or_default();
                assert!(helped.contains(name), "{name}");
                assert!(typed.insert(name.to_owned()), "{name} typed twice");
            } else {
                let name = line.split(['{', ' ']).next().unwrap_or_default();
                assert!(typed.contains(name), "{line}");
            }
        }
        assert!(out.contains("ermine_build_info{version=\""));
        #[cfg(feature = "keenetic")]
        for name in [
            "ermine_ndm_requests_total{command=\"show running-config\"}",
            "ermine_helper_rpcs_total ",
            "ermine_events_total{source=\"poke\"}",
        ] {
            assert!(out.contains(name), "{name}");
        }
    }
}
