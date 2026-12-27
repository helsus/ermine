//! ipnstate JSON (status, ping) for the stock tailscale CLI. Written by hand to keep
//! `serde_json::Value` out of the binary.
use std::fmt::{Display, Write as _};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use ermine_core::date;
use ermine_core::json::quote;
use ermine_disco::paths::Path;
use ermine_dns::{Integration, ListenerInfo};
use ermine_engine::pq::PqKind;
use ermine_engine::status::{PeerStatus, PingResult, StatusSnapshot};

pub(super) struct Obj<'a> {
    out: &'a mut String,
    first: bool,
}

impl<'a> Obj<'a> {
    pub(super) fn new(out: &'a mut String) -> Self {
        out.push('{');
        Self { out, first: true }
    }
    #[cold]
    fn key(&mut self, key: &str) -> &mut String {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        quote(self.out, key);
        self.out.push(':');
        self.out
    }
    #[cold]
    pub(super) fn str(&mut self, key: &str, value: &str) -> &mut Self {
        quote(self.key(key), value);
        self
    }
    pub(super) fn raw(&mut self, key: &str, value: impl Display) -> &mut Self {
        let out = self.key(key);
        let _ = write!(out, "{value}");
        self
    }
    #[cold]
    fn strs<T: Display>(&mut self, key: &str, values: &[T]) -> &mut Self {
        array(self.key(key), values, |out, v| shown(out, v));
        self
    }
    #[cold]
    fn time(&mut self, key: &str, t: Option<SystemTime>) -> &mut Self {
        let out = self.key(key);
        out.push('"');
        date::write_rfc3339(out, t);
        out.push('"');
        self
    }
    pub(super) fn end(&mut self) {
        self.out.push('}');
    }
}

fn array<T>(
    out: &mut String,
    items: impl IntoIterator<Item = T>,
    mut each: impl FnMut(&mut String, T),
) {
    out.push('[');
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        each(out, item);
    }
    out.push(']');
}

fn shown(out: &mut String, value: &impl Display) {
    out.push('"');
    let start = out.len();
    let _ = write!(out, "{value}");
    let plain = |b: u8| b != b'"' && b != b'\\' && b >= 0x20;
    if !out.as_bytes()[start..].iter().copied().all(plain) {
        let text = out.split_off(start);
        out.pop();
        quote(out, &text);
        return;
    }
    out.push('"');
}

fn seconds(d: std::time::Duration) -> String {
    format!("{}.{:06}", d.as_secs(), d.subsec_micros())
}

pub(crate) fn suffix(dns_name: &str) -> &str {
    dns_name
        .trim_end_matches('.')
        .split_once('.')
        .map_or("", |(_, rest)| rest)
}

fn path_fields(p: &PeerStatus) -> (String, String) {
    match p.path {
        Path::Direct(addr) => (addr.to_string(), String::new()),
        Path::Relay(addr) => (
            String::new(),
            ermine_disco::relay::geneve::describe(addr).unwrap_or_default(),
        ),
        Path::Derp(_) | Path::None => (String::new(), String::new()),
    }
}

pub(super) fn region_code(map: &ermine_control::DerpMap, id: u16) -> String {
    match map.regions.get(&id) {
        _ if id == 0 => String::new(),
        Some(region) if !region.code.is_empty() => region.code.clone(),
        _ => id.to_string(),
    }
}

/// This device as a peer row, without what only a tunnel has.
fn own_row(status: &StatusSnapshot) -> PeerStatus {
    let s = &status.self_;
    PeerStatus {
        key: s.key.unwrap_or_default(),
        host: s.host.clone(),
        dns_name: s.dns_name.clone(),
        addresses: s.addresses.clone(),
        tags: s.tags.clone(),
        allowed_ips: s.allowed_ips.clone(),
        primary_routes: s.primary_routes.clone(),
        home_derp: Some(status.derp_home),
        ..PeerStatus::default()
    }
}

fn or<'a>(text: &'a str, fallback: &'a str) -> &'a str {
    if text.is_empty() { fallback } else { text }
}

fn peer_api(p: &PeerStatus) -> Vec<String> {
    let (v4, v6) = ermine_dns::peer_ports();
    let url = |a: &_| {
        let ip: IpAddr = ToString::to_string(a).parse().ok()?;
        let port = if ip.is_ipv4() { v4 } else { v6 };
        (port != 0).then(|| format!("http://{}", std::net::SocketAddr::new(ip, port)))
    };
    p.addresses.iter().filter_map(url).collect()
}

/// tailscaled's `Relay` is the home region code, whatever the path.
#[cold]
fn node(
    out: &mut String,
    key: &str,
    p: &PeerStatus,
    me: bool,
    status: &StatusSnapshot,
    directory: &ermine_control::Directory,
) {
    let (cur, peer_relay) = path_fields(p);
    let relay = p
        .home_derp
        .map_or_default(|r| region_code(&status.derp_map, r));
    let info = directory.nodes.get(&p.key);
    let (id, os) = if me {
        (status.self_.id.as_str(), "linux")
    } else {
        (key, "")
    };
    let mut o = Obj::new(out);
    o.str("ID", info.map_or(id, |i| or(&i.stable_id, id)))
        .str("PublicKey", key)
        .str("HostName", &p.host)
        .str("DNSName", &p.dns_name)
        .str("OS", info.map_or(os, |i| or(&i.os, os)))
        .raw("UserID", info.map_or(0, |i| i.user))
        .strs("TailscaleIPs", &p.addresses)
        .strs("AllowedIPs", &p.allowed_ips)
        .raw("Addrs", "[]")
        .str("CurAddr", &cur)
        .str("Relay", &relay)
        .str("PeerRelay", &peer_relay)
        .raw("RxBytes", p.rx_bytes)
        .raw("TxBytes", p.tx_bytes)
        .time("Created", info.and_then(|i| i.created))
        .time("LastWrite", p.last_active)
        .time("LastSeen", info.and_then(|i| i.last_seen))
        .time("LastHandshake", p.last_handshake)
        .raw(
            "Online",
            if me {
                ermine_core::health::control_connected()
            } else {
                info.and_then(|i| i.online).unwrap_or(true)
            },
        )
        .raw("ExitNode", status.exit_node == Some(p.key))
        .raw("ExitNodeOption", p.exit_option)
        .raw("Active", p.active_at(SystemTime::now()))
        .strs("PeerAPIURL", &if me { peer_api(p) } else { Vec::new() })
        .raw("InNetworkMap", true)
        .raw("InMagicSock", !me)
        .raw("InEngine", !me);
    if let Some(protocol) = protocol(p) {
        o.str("Protocol", protocol);
    }
    if let Some(protocol) = last_protocol(p) {
        o.str("LastProtocol", protocol);
    }
    if p.pq.kind().is_some() {
        o.str("PostQuantum", &p.pq.to_string());
    }
    if !p.tags.is_empty() {
        o.strs("Tags", &p.tags);
    }
    if !p.primary_routes.is_empty() {
        o.strs("PrimaryRoutes", &p.primary_routes);
    }
    if let Some(expiry) = info.and_then(|i| i.key_expiry) {
        o.time("KeyExpiry", Some(expiry));
    }
    o.end();
}

#[cold]
pub(super) fn write_status(status: &StatusSnapshot, peers: bool, out: &mut String) {
    let s = &status.self_;
    let suffix = suffix(&s.dns_name);
    let login = ermine_control::auth_url();
    let state = if let Some(held) = ermine_control::login_state() {
        held
    } else if status.backend_state.is_empty() {
        "NoState"
    } else {
        status.backend_state
    };
    let mut o = Obj::new(out);
    o.str("Version", ermine_crypto::release::version())
        .raw("TUN", true)
        .str("BackendState", state)
        .str("AuthURL", login.as_deref().map_or("", String::as_str))
        .strs("TailscaleIPs", &s.addresses);
    if s.key.is_some() {
        o.raw("HaveNodeKey", true);
    }
    let directory = ermine_control::directory();
    let own = own_row(status);
    let key = own.key.to_string();
    node(o.key("Self"), &key, &own, true, status, &directory);
    o.strs("Health", &status.health_lines())
        .str("MagicDNSSuffix", suffix);
    Obj::new(o.key("CurrentTailnet"))
        .str("Name", suffix)
        .str("StableID", &s.tailnet_id)
        .str("MagicDNSSuffix", suffix)
        .raw("MagicDNSEnabled", ermine_dns::report().magic_dns)
        .end();
    if peers {
        let mut map = Obj::new(o.key("Peer"));
        for p in &status.peers {
            let key = p.key.to_string();
            node(map.key(&key), &key, p, false, status, &directory);
        }
        map.end();
    } else {
        o.raw("Peer", "null");
    }
    if !status.perf.is_empty() {
        let mut perf = Obj::new(o.key("ErminePerf"));
        for line in &status.perf {
            let mut item = Obj::new(perf.key(line.name));
            item.str("Value", &line.value).raw("Manual", line.manual);
            if !line.note.is_empty() {
                item.str("Note", &line.note);
            }
            item.end();
        }
        perf.end();
    }
    json_ermine(status, &mut o);
    json_users(status, peers, &directory, &mut o);
    o.end();
}

fn json_users(
    status: &StatusSnapshot,
    peers: bool,
    directory: &ermine_control::Directory,
    o: &mut Obj<'_>,
) {
    let shown = status.peers.iter().map(|p| &p.key).filter(|_| peers);
    let mut ids: Vec<i64> = status
        .self_
        .key
        .iter()
        .chain(shown)
        .filter_map(|k| directory.nodes.get(k))
        .map(|i| i.user)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let mut users = Obj::new(o.key("User"));
    for user in ids.iter().filter_map(|id| directory.users.get(id)) {
        Obj::new(users.key(&user.id.to_string()))
            .raw("ID", user.id)
            .str("LoginName", &user.login_name)
            .str("DisplayName", &user.display_name)
            .str("ProfilePicURL", &user.profile_pic_url)
            .end();
    }
    users.end();
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Who {
    Key(ermine_crypto::keys::NodePublicKey),
    Ip(IpAddr),
}

/// tailscaled's `apitype.WhoIsResponse` for this node or a peer in the published map, which leaves
/// out expired, unauthorized and unsigned peers. False if none matches.
#[cold]
pub(super) fn write_whois(status: &StatusSnapshot, who: &Who, out: &mut String) -> bool {
    let s = &status.self_;
    let me = match who {
        Who::Key(k) => s.key.as_ref() == Some(k),
        Who::Ip(ip) => s.addresses.contains(ip),
    };
    if me && s.key.is_none() {
        return false;
    }
    let own = me.then(|| own_row(status));
    let Some(p) = own.as_ref().or_else(|| {
        status.peers.iter().find(|p| match who {
            Who::Key(k) => p.key == *k,
            Who::Ip(ip) => p.addresses.contains(ip),
        })
    }) else {
        return false;
    };
    let directory = ermine_control::directory();
    let info = directory.nodes.get(&p.key);
    let user = info.map_or(0, |i| i.user);
    let mut o = Obj::new(out);
    let mut node = Obj::new(o.key("Node"));
    node.str("StableID", info.map_or("", |i| i.stable_id.as_str()))
        .str("Name", &p.dns_name)
        .raw("User", user)
        .str("Key", &p.key.to_string());
    if let Some(expiry) = info.and_then(|i| i.key_expiry) {
        node.str("KeyExpiry", &date::rfc3339(Some(expiry)));
    }
    let hosts: Vec<ipnet::IpNet> = p
        .addresses
        .iter()
        .map(|&ip| ipnet::IpNet::from(ip))
        .collect();
    node.strs("Addresses", &hosts)
        .strs("AllowedIPs", &p.allowed_ips)
        .strs("PrimaryRoutes", &p.primary_routes)
        .strs("Tags", &p.tags)
        .str("ComputedName", &p.host);
    Obj::new(node.key("Hostinfo"))
        .str("OS", info.map_or("linux", |i| or(&i.os, "linux")))
        .str("Hostname", &p.host)
        .end();
    node.end();
    let mut profile = Obj::new(o.key("UserProfile"));
    profile.raw("ID", user);
    if let Some(u) = directory.users.get(&user) {
        profile
            .str("LoginName", &u.login_name)
            .str("DisplayName", &u.display_name)
            .str("ProfilePicURL", &u.profile_pic_url);
    }
    profile.end();
    let src = match who {
        Who::Ip(ip) => Some(ip),
        Who::Key(_) => p.addresses.first(),
    };
    let caps = src.map(|&src| directory.peer_caps(src, &s.addresses));
    match caps.filter(|caps| !caps.is_empty()) {
        Some(caps) => {
            let mut map = Obj::new(o.key("CapMap"));
            for (name, values) in &caps {
                map.raw(name, values);
            }
            map.end();
        }
        None => {
            o.raw("CapMap", "null");
        }
    }
    o.end();
    true
}

fn json_ermine(status: &StatusSnapshot, o: &mut Obj<'_>) {
    let all = &status.drops;
    if !all.is_empty() {
        let mut drops = Obj::new(o.key("ErmineDrops"));
        for &(name, count) in all {
            drops.raw(name, count);
        }
        drops.end();
    }
    let directives = ermine_core::log::directives().to_string();
    if directives != "info" {
        o.str("ErmineLog", &directives);
    }
    json_dns(&ermine_dns::report(), o);
    json_lock(status.tka.as_deref(), o);
    o.raw("ErmineInstance", ermine_core::instance::slot());
    json_lookups(&ermine_core::lookups::report(), o);
    json_underlay(
        ermine_core::settings::underlay_family(),
        ermine_core::settings::underlay_selection().as_ref(),
        o,
    );
}

fn json_lock(lock: Option<&ermine_control::LockView>, o: &mut Obj<'_>) {
    let Some(lock) = lock else {
        return;
    };
    let mut l = Obj::new(o.key("ErmineTailnetLock"));
    l.raw("Enabled", true)
        .str("Head", &lock.head)
        .raw("StateID", lock.state_id)
        .raw("NodeKeySigned", lock.signed);
    array(l.key("TrustedKeys"), &lock.keys, |out, (key, votes)| {
        Obj::new(out).str("Key", key).raw("Votes", votes).end();
    });
    l.end();
}

fn write_lock(lock: Option<&ermine_control::LockView>, verbose: bool, out: &mut String) {
    let Some(lock) = lock else {
        return;
    };
    let signed = if lock.signed { "signed" } else { "NOT signed" };
    kv(
        out,
        "lock",
        &format!(
            "head {}, {} trusted keys, this node {signed}",
            lock.head,
            lock.keys.len()
        ),
    );
    if verbose {
        item(out, "state id", &lock.state_id.to_string());
        let keys: Vec<String> = lock
            .keys
            .iter()
            .map(|(key, votes)| format!("{key} votes {votes}"))
            .collect();
        items(out, "keys", &keys);
    }
}

#[cold]
fn json_underlay(
    family: ermine_core::settings::UnderlayFamily,
    selection: Option<&ermine_core::settings::Selection>,
    obj: &mut Obj<'_>,
) {
    if family == ermine_core::settings::UnderlayFamily::Any && selection.is_none() {
        return;
    }
    let mut u = Obj::new(obj.key("ErmineUnderlay"));
    u.str("Family", family.as_str());
    if let Some(sel) = selection {
        u.strs("Listed", &sel.listed);
        match &sel.selected {
            Some(s) => {
                let mut o = Obj::new(u.key("Selected"));
                o.str("Interface", &s.name);
                if !sel.listed.is_empty() {
                    o.raw("Listed", s.position + 1);
                }
                o.raw("Usable", s.usable)
                    .raw("IPv4", s.v4)
                    .raw("IPv6", s.v6)
                    .end();
            }
            None => {
                u.raw("Selected", "null");
            }
        }
        if sel.blocked {
            u.raw("Blocked", true);
        }
        let reasons = |out: &mut String, items: &mut dyn Iterator<Item = (&str, &str)>| {
            array(out, items, |out, (name, why)| {
                Obj::new(out)
                    .str("Interface", name)
                    .str("Reason", why)
                    .end();
            });
        };
        reasons(
            u.key("Unused"),
            &mut sel.unused.iter().map(|(n, w)| (n.as_str(), w.as_str())),
        );
        reasons(
            u.key("NoEndpoints"),
            &mut sel.denied.iter().map(|(_, n, w)| (n.as_str(), w.as_str())),
        );
    }
    u.end();
}

#[cold]
fn write_underlay(
    family: ermine_core::settings::UnderlayFamily,
    selection: Option<&ermine_core::settings::Selection>,
    verbose: bool,
    out: &mut String,
) {
    use ermine_core::settings::UnderlayFamily;
    if family == UnderlayFamily::Any && selection.is_none() {
        return;
    }
    let mut head = match selection.and_then(|s| s.selected.as_ref().map(|sel| (s, sel))) {
        Some((s, sel)) if s.listed.is_empty() => format!("{}, around the excluded", sel.name),
        Some((s, sel)) => format!(
            "{}, listed {} of {}{}",
            sel.name,
            sel.position + 1,
            s.listed.len(),
            if sel.usable { "" } else { ", not usable, kept" }
        ),
        None => selection
            .and_then(ermine_core::settings::Selection::blocked_reason)
            .unwrap_or("any")
            .to_owned(),
    };
    if verbose || family != UnderlayFamily::Any {
        let _ = write!(head, ", family {}", family.as_str());
    }
    kv(out, "underlay", &head);
    let Some(selection) = selection.filter(|_| verbose) else {
        return;
    };
    for (name, why) in &selection.unused {
        item(out, name, why.as_str());
    }
    for (_, name, why) in &selection.denied {
        item(out, name, &format!("no endpoints: {}", why.as_str()));
    }
}

#[cold]
pub(super) fn write_derp_map(map: &ermine_control::DerpMap, out: &mut String) {
    let mut o = Obj::new(out);
    let mut regions = Obj::new(o.key("Regions"));
    for region in map.regions.values() {
        let mut r = Obj::new(regions.key(&region.id.to_string()));
        r.raw("RegionID", region.id)
            .str("RegionCode", &region.code)
            .str("RegionName", &region.name);
        if region.avoid {
            r.raw("Avoid", true);
        }
        if region.no_measure_no_home {
            r.raw("NoMeasureNoHome", true);
        }
        array(r.key("Nodes"), &region.nodes, |nodes, node| {
            // An empty address means DNS; "none" means not in that family.
            let family = |ip: Option<String>, dns: bool| match ip {
                Some(ip) => ip,
                None if dns => String::new(),
                None => "none".to_owned(),
            };
            let mut n = Obj::new(nodes);
            n.str("Name", &node.name)
                .raw("RegionID", region.id)
                .str("HostName", &node.host);
            let v4 = family(node.ipv4.map(|ip| ip.to_string()), node.ipv4_dns);
            let v6 = family(node.ipv6.map(|ip| ip.to_string()), node.ipv6_dns);
            if !v4.is_empty() {
                n.str("IPv4", &v4);
            }
            if !v6.is_empty() {
                n.str("IPv6", &v6);
            }
            if !node.cert_name.is_empty() {
                n.str("CertName", &node.cert_name);
            }
            n.raw(
                "STUNPort",
                if node.stun_port == 0 {
                    -1
                } else {
                    i32::from(node.stun_port)
                },
            )
            .raw("DERPPort", node.derp_port);
            if node.stun_only {
                n.raw("STUNOnly", true);
            }
            if node.insecure_for_tests {
                n.raw("InsecureForTests", true);
            }
            n.end();
        });
        r.end();
    }
    regions.end();
    o.end();
}

// Only an IPv4 STUN answer proves IPv4; working UDP may be IPv6 alone.
pub(super) fn ipv4_works(report: &ermine_disco::netcheck::Published) -> Option<bool> {
    report.global_v4.map(|_| true).or(report.udp.map(|_| false))
}

#[cold]
fn write_netcheck(
    status: &StatusSnapshot,
    report: Option<&ermine_disco::netcheck::Published>,
    now: SystemTime,
    verbose: bool,
    out: &mut String,
) {
    let Some(report) = report else {
        return;
    };
    let port_map = &report.port_map;
    let mapped = port_map
        .mapping
        .map(|(external, protocol)| (external, protocol.name()));
    if !verbose {
        let mut parts: Vec<String> = Vec::new();
        match report.udp {
            Some(true) => parts.push("UDP".into()),
            Some(false) => parts.push("no UDP".into()),
            None => {}
        }
        match (report.global_v4, ipv4_works(report)) {
            (Some(a), _) => parts.push(format!("v4 {a}")),
            (None, Some(false)) => parts.push("v4 no".into()),
            _ => {}
        }
        match (report.global_v6, report.ipv6) {
            (Some(a), _) => parts.push(format!("v6 {a}")),
            (None, Some(true)) => parts.push("v6 yes".into()),
            (None, Some(false)) => parts.push("v6 no".into()),
            (None, None) => {}
        }
        if report.mapping_varies == Some(true) {
            parts.push("mapping varies".into());
        }
        if let Some((external, name)) = mapped {
            parts.push(format!("{name} {}", external.port()));
        }
        if report.via_tcp {
            parts.push("DERP via TCP".into());
        }
        kv(out, "net", &parts.join(", "));
        return;
    }
    let yes = |v: Option<bool>| match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    let global = |a: Option<std::net::SocketAddr>| a.map_or_else(String::new, |a| format!(" {a}"));
    let age = report.at.map_or_else(String::new, |at| ago(now, at));
    kv(out, "net", &age);
    item(out, "udp", yes(report.udp));
    item(
        out,
        "v4",
        &format!("{}{}", yes(ipv4_works(report)), global(report.global_v4)),
    );
    item(
        out,
        "v6",
        &format!("{}{}", yes(report.ipv6), global(report.global_v6)),
    );
    if let Some(varies) = report.mapping_varies {
        item(out, "varies", yes(Some(varies)));
    }
    if let Some(reason) = port_map.skipped {
        item(out, "portmap", &format!("not checked ({reason})"));
    } else if port_map.checked() {
        item(out, "portmap", &port_map.summary());
    }
    if let Some((external, name)) = mapped {
        item(out, "mapped", &format!("{external} {name}"));
    }
    let name = |id: u16| {
        status
            .derp_map
            .regions
            .get(&id)
            .map_or_else(String::new, |r| r.name.clone())
    };
    let home = home_region(status, Some(report));
    let rows: Vec<String> = report
        .latency
        .iter()
        .map(|&(id, rtt)| {
            let micros = rtt.as_micros();
            format!(
                "{} {}.{}ms {}{}",
                region_code(&status.derp_map, id),
                micros / 1000,
                micros / 100 % 10,
                name(id),
                if id == home { " (home)" } else { "" }
            )
        })
        .collect();
    let label = if report.via_tcp { "derp tcp" } else { "derp" };
    items(out, label, &rows);
}

fn home_region(status: &StatusSnapshot, report: Option<&ermine_disco::netcheck::Published>) -> u16 {
    if status.derp_home != 0 {
        status.derp_home
    } else {
        report.map_or(0, |r| r.preferred)
    }
}

fn bytes(n: u64) -> String {
    const UNITS: [&str; 7] = ["B", "K", "M", "G", "T", "P", "E"];
    let n = u128::from(n);
    let (mut unit, mut scale) = (0, 1_u128);
    while unit < UNITS.len() - 1 && n >= scale * 1024 {
        scale *= 1024;
        unit += 1;
    }
    let tenths = n * 10 / scale;
    if tenths >= 100 || tenths % 10 == 0 {
        format!("{}{}", tenths / 10, UNITS[unit])
    } else {
        format!("{}.{}{}", tenths / 10, tenths % 10, UNITS[unit])
    }
}

fn span(s: u64) -> String {
    let (d, h, m) = (s / 86_400, s / 3600 % 24, s / 60 % 60);
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{m}m"),
        3600..86_400 if m == 0 => format!("{h}h"),
        3600..86_400 => format!("{h}h{m}m"),
        _ if h == 0 => format!("{d}d"),
        _ => format!("{d}d{h}h"),
    }
}

fn ago(now: SystemTime, at: SystemTime) -> String {
    let s = now.duration_since(at).map_or(0, |d| d.as_secs());
    format!("{} ago", span(s))
}

fn kv(out: &mut String, label: &str, text: &str) {
    let _ = if text.is_empty() {
        writeln!(out, "{label}")
    } else {
        writeln!(out, "{label:<8} {text}")
    };
}

fn kvs(out: &mut String, label: &str, values: &[String]) {
    for (i, v) in values.iter().enumerate() {
        kv(out, if i == 0 { label } else { "" }, v);
    }
}

fn item(out: &mut String, key: &str, text: &str) {
    let _ = writeln!(out, "  {key:<10} {text}");
}

fn items(out: &mut String, key: &str, values: &[String]) {
    for (i, v) in values.iter().enumerate() {
        item(out, if i == 0 { key } else { "" }, v);
    }
}

fn short_name<'a>(dns: &'a str, host: &'a str) -> &'a str {
    dns.split('.')
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or(host)
}

fn protocol(p: &PeerStatus) -> Option<&'static str> {
    // Keys are dropped 3 x REJECT_AFTER_TIME (540 s) after the last handshake.
    let live = || {
        p.last_handshake
            .and_then(|at| SystemTime::now().duration_since(at).ok())
            .is_some_and(|age| age < Duration::from_secs(540))
    };
    match p.pq.kind() {
        Some(PqKind::Blocked) => None,
        Some(kind) => protocol_name(kind),
        None if live() => p.last_session.map_or(Some("wg-v1"), protocol_name),
        None => None,
    }
}

fn last_protocol(p: &PeerStatus) -> Option<&'static str> {
    protocol(p).or_else(|| p.last_session.and_then(protocol_name))
}

fn protocol_name(kind: PqKind) -> Option<&'static str> {
    match kind {
        PqKind::Hybrid => Some("wg-v1-ts-pqh-v1"),
        PqKind::Classical => Some("wg-v1"),
        PqKind::Blocked => None,
    }
}

/// Data within 45 s is active, as tailscaled.
fn peer_state(p: &PeerStatus, online: bool, now: SystemTime) -> &'static str {
    if p.active_at(now) {
        "active"
    } else if online {
        "idle"
    } else {
        "offline"
    }
}

fn peer_path(
    status: &StatusSnapshot,
    p: &PeerStatus,
    online: bool,
    now: SystemTime,
    verbose: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if p.active_at(now) {
        let (_, peer_relay) = path_fields(p);
        let relay = match p.path {
            Path::Derp(region) => Some(region),
            _ => p.home_derp,
        }
        .map_or_default(|region| region_code(&status.derp_map, region));
        match p.path {
            Path::Direct(addr) if verbose => parts.push(format!("direct {addr}")),
            Path::Direct(addr) => parts.push(format!("direct {}", addr.ip())),
            _ if !peer_relay.is_empty() => parts.push(format!("peer-relay {peer_relay}")),
            _ if !relay.is_empty() => parts.push(format!("relay {relay}")),
            _ => {}
        }
    } else if !online && let Some(at) = p.last_active {
        parts.push(ago(now, at));
    }
    if status.exit_node == Some(p.key) {
        parts.push("exit node".into());
        if status.exit_ipv4_only {
            parts.push("IPv4 only".into());
        }
    } else if p.exit_option {
        parts.push("offers exit".into());
    }
    let pq = p.pq.kind();
    if pq == Some(PqKind::Blocked) || (verbose && pq.is_some()) {
        parts.push(format!("post-quantum {}", p.pq));
    }
    parts.join(", ")
}

fn write_peers(status: &StatusSnapshot, env: &Env, verbose: bool, out: &mut String) {
    let now = env.now;
    if status.peers.is_empty() {
        return;
    }
    let amount = |n: u64| if n == 0 { String::new() } else { bytes(n) };
    let mut rows = vec![["IP", "NAME", "STATE", "PATH", "TX", "RX"].map(String::from)];
    for p in &status.peers {
        let info = env.directory.nodes.get(&p.key);
        let online = info.and_then(|i| i.online).unwrap_or(true);
        rows.push([
            p.addresses
                .first()
                .map_or_else(|| "-".into(), ToString::to_string),
            short_name(&p.dns_name, &p.host).to_owned(),
            peer_state(p, online, now).to_owned(),
            peer_path(status, p, online, now, verbose),
            amount(p.tx_bytes),
            amount(p.rx_bytes),
        ]);
    }
    let mut width = [0; 6];
    for row in &rows {
        for (w, cell) in width.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    out.push('\n');
    for row in &rows {
        let start = out.len();
        for (cell, w) in row.iter().zip(width) {
            let _ = write!(out, "{cell:<w$}  ");
        }
        let end = start + out[start..].trim_end().len();
        out.truncate(end);
        out.push('\n');
    }
}

struct Env {
    now: SystemTime,
    directory: std::sync::Arc<ermine_control::Directory>,
    uptime: Option<std::time::Duration>,
    login: Option<String>,
    // NeedsMachineAuth while control waits for an admin.
    held: Option<&'static str>,
    netcheck: Option<ermine_disco::netcheck::Published>,
    family: ermine_core::settings::UnderlayFamily,
    selection: Option<ermine_core::settings::Selection>,
    dns: ermine_dns::Report,
    lookups: Vec<ermine_core::lookups::Lookup>,
    persist: Vec<ermine_core::persist::Written>,
    log: String,
}

impl Env {
    fn current() -> Self {
        Self {
            now: SystemTime::now(),
            directory: ermine_control::directory(),
            uptime: super::STARTED.get().map(std::time::Instant::elapsed),
            login: ermine_control::auth_url().map(|url| url.as_str().to_owned()),
            held: ermine_control::login_state(),
            netcheck: ermine_disco::netcheck::published(),
            family: ermine_core::settings::underlay_family(),
            selection: ermine_core::settings::underlay_selection(),
            dns: ermine_dns::report(),
            lookups: ermine_core::lookups::report(),
            persist: ermine_core::persist::writes(),
            log: Some(ermine_core::log::directives().to_string())
                .filter(|d| d != "info")
                .unwrap_or_default(),
        }
    }
}

#[cold]
pub(super) fn write_text(status: &StatusSnapshot, verbose: bool, out: &mut String) {
    render(status, &Env::current(), verbose, out);
}

fn render(status: &StatusSnapshot, env: &Env, verbose: bool, out: &mut String) {
    let state = if env.login.is_some() {
        "NeedsLogin"
    } else if let Some(held) = env.held {
        held
    } else if status.backend_state.is_empty() {
        "NoState"
    } else {
        status.backend_state
    };
    let _ = write!(out, "ermine {}  {state}", ermine_crypto::release::version());
    let s = &status.self_;
    let name = short_name(&s.dns_name, &s.host);
    let ip = s.addresses.first().map(ToString::to_string);
    let id: Vec<&str> = Some(name)
        .filter(|n| !n.is_empty())
        .into_iter()
        .chain(ip.as_deref())
        .collect();
    if !id.is_empty() {
        let _ = write!(out, "  {}", id.join(" "));
    }
    let home = home_region(status, env.netcheck.as_ref());
    if home != 0 {
        let _ = write!(out, "  DERP {}", region_code(&status.derp_map, home));
    }
    if let Some(up) = env.uptime {
        let _ = write!(out, "  up {}", span(up.as_secs()));
    }
    out.push('\n');
    if let Some(url) = &env.login {
        kv(out, "login", url);
    }
    if status.ephemeral {
        kv(
            out,
            "identity",
            "in memory, ephemeral: leaves the tailnet on stop",
        );
    }
    write_peers(status, env, verbose, out);
    out.push('\n');
    let health = status.health_lines();
    if health.is_empty() {
        kv(out, "health", "ok");
    } else {
        kvs(out, "health", &health);
    }
    write_lock(status.tka.as_deref(), verbose, out);
    write_netcheck(status, env.netcheck.as_ref(), env.now, verbose, out);
    write_instance(verbose, out);
    write_underlay(env.family, env.selection.as_ref(), verbose, out);
    #[cfg(feature = "keenetic")]
    let (notes, state) = (
        ermine_keenetic::dns::status(),
        ermine_keenetic::dns::lan_state(),
    );
    #[cfg(not(feature = "keenetic"))]
    let (notes, state): (Vec<String>, Option<String>) = (Vec::new(), None);
    write_dns(&env.dns, &notes, state.as_deref(), verbose, out);
    write_lookups(&env.lookups, env.now, verbose, out);
    if verbose {
        write_persist(&env.persist, env.now, out);
    }
    #[cfg(feature = "keenetic")]
    ermine_keenetic::write_status(verbose, out);
    write_perf(&status.perf, verbose, out);
    write_drops(status, &env.log, out);
}

fn write_perf(perf: &[ermine_engine::status::PerfLine], verbose: bool, out: &mut String) {
    if perf.is_empty() {
        return;
    }
    let value = |l: &ermine_engine::status::PerfLine| match l.name {
        "socket-buffer" => l.value.parse().map_or_else(|_| l.value.clone(), bytes),
        _ => l.value.clone(),
    };
    if verbose {
        kv(out, "perf", "");
        let width = perf.iter().map(|l| l.name.len()).max().unwrap_or(0);
        let values: Vec<String> = perf.iter().map(value).collect();
        let vwidth = values.iter().map(String::len).max().unwrap_or(0);
        for (l, v) in perf.iter().zip(&values) {
            let how = if l.manual { "set" } else { "auto" };
            let note = if l.note.is_empty() { "" } else { " " };
            let _ = writeln!(
                out,
                "  {:<width$}  {v:<vwidth$}  {how}{note}{}",
                l.name, l.note
            );
        }
        return;
    }
    let set: Vec<String> = perf
        .iter()
        .filter(|l| l.manual && l.note.is_empty())
        .map(|l| format!("{} {}", l.name, value(l)))
        .collect();
    let mut text = if set.is_empty() {
        "auto".to_owned()
    } else {
        format!("auto (set: {})", set.join(", "))
    };
    for l in perf.iter().filter(|l| !l.note.is_empty()) {
        let _ = write!(text, "; {} {} {}", l.name, value(l), l.note);
    }
    kv(out, "perf", &text);
}

fn write_instance(verbose: bool, out: &mut String) {
    use ermine_core::instance;
    let n = instance::slot();
    let others = instance::others();
    let others: Vec<String> = others
        .iter()
        .map(|(n, tun)| format!("{n} ({tun})"))
        .collect();
    if !verbose {
        if n != 0 || !others.is_empty() {
            let also = if others.is_empty() {
                String::new()
            } else {
                format!(", others {}", others.join(", "))
            };
            kv(out, "instance", &format!("{n}{also}"));
        }
        return;
    }
    kv(out, "instance", &n.to_string());
    item(out, "table", &instance::table().to_string());
    item(
        out,
        "rules",
        &format!("{}-{}", instance::pref(5210), instance::pref(5270)),
    );
    item(out, "chains", &format!("{}-*", instance::chain_prefix()));
    item(out, "nft", instance::nft_table());
    if !instance::holds_service() {
        item(
            out,
            "magicdns",
            "tailnet address, with --accept-dns or on a router; instance 0 holds 100.100.100.100",
        );
    }
    if !others.is_empty() {
        item(out, "others", &others.join(", "));
    }
}

fn write_drops(status: &StatusSnapshot, log: &str, out: &mut String) {
    let dropped: Vec<String> = status
        .drops
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    if !dropped.is_empty() {
        kv(out, "drops", &dropped.join(", "));
    }
    if status.codel_marked > 0 {
        kv(
            out,
            "marked",
            &format!("send-codel {}", status.codel_marked),
        );
    }
    if !log.is_empty() {
        kv(out, "log", log);
    }
}

fn bind_state(lis: &ListenerInfo) -> String {
    let err = std::io::Error::from_raw_os_error(lis.errno);
    match lis.bound {
        Some(bound) if bound == lis.want => "bound".to_owned(),
        Some(bound) => format!("bound {bound}, port {}: {err}", lis.want.port()),
        None if lis.errno == 0 || lis.errno == libc::EADDRNOTAVAIL => {
            "waiting for address".to_owned()
        }
        None => format!("not bound: {err}"),
    }
}

/// The resolver, unless `MagicDNS` is off. Verbose shows the router's `notes`, compact its `state`.
#[cold]
fn write_dns(
    rep: &ermine_dns::Report,
    notes: &[String],
    state: Option<&str>,
    verbose: bool,
    out: &mut String,
) {
    if rep.listeners.is_empty() {
        return;
    }
    if verbose {
        kv(out, "dns", "");
        for lis in &rep.listeners {
            let proto = if lis.tcp { "tcp" } else { "udp" };
            item(out, proto, &format!("{} {}", lis.want, bind_state(lis)));
        }
        item(
            out,
            "zone",
            if rep.zone_ready { "ready" } else { "not ready" },
        );
        match &rep.router {
            Integration::Off => {}
            Integration::Active(doms) => item(out, "ndm", &doms.join(" ")),
            Integration::Failed(why) => item(out, "ndm", &format!("failed: {why}")),
        }
        items(out, "keenetic", notes);
        return;
    }
    let mut addrs: Vec<String> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    for lis in &rep.listeners {
        let addr = if lis.want.port() == 53 {
            lis.want.ip().to_string()
        } else {
            lis.want.to_string()
        };
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
        if lis.bound != Some(lis.want) {
            let proto = if lis.tcp { "tcp" } else { "udp" };
            problems.push(format!("{proto} {} {}", lis.want, bind_state(lis)));
        }
    }
    if !rep.zone_ready {
        problems.push("zone not ready".into());
    }
    let mut text = addrs.join(" ");
    if problems.is_empty() {
        text.push_str(" ready");
    } else {
        let _ = write!(text, ": {}", problems.join(", "));
    }
    match &rep.router {
        Integration::Off => {}
        Integration::Active(doms) if doms.len() > 3 => {
            let _ = write!(text, "; ndm: {} +{}", doms[..3].join(" "), doms.len() - 3);
        }
        Integration::Active(doms) => {
            let _ = write!(text, "; ndm: {}", doms.join(" "));
        }
        Integration::Failed(why) => {
            let _ = write!(text, "; ndm failed: {why}");
        }
    }
    if let Some(state) = state {
        let _ = write!(text, "; {state}");
    }
    kv(out, "dns", &text);
}

#[cold]
fn write_lookups(
    lookups: &[ermine_core::lookups::Lookup],
    now: SystemTime,
    verbose: bool,
    out: &mut String,
) {
    if !verbose {
        let failed: Vec<String> = lookups
            .iter()
            .filter(|l| l.step.is_none())
            .map(|l| format!("{}: {}", l.name, l.summary()))
            .collect();
        kvs(out, "lookups", &failed);
        return;
    }
    if lookups.is_empty() {
        return;
    }
    kv(out, "lookups", "");
    let width = lookups.iter().map(|l| l.name.len()).max().unwrap_or(0);
    for l in lookups {
        let _ = writeln!(
            out,
            "  {:<width$}  {}, {}",
            l.name,
            l.summary(),
            ago(now, l.at)
        );
    }
}

/// Files written to disk since start, except a new state file. None is the goal on flash.
#[cold]
fn write_persist(writes: &[ermine_core::persist::Written], now: SystemTime, out: &mut String) {
    let lines: Vec<String> = writes
        .iter()
        .map(|w| format!("{} {}x, last {}", w.file, w.count, ago(now, w.last)))
        .collect();
    if lines.is_empty() {
        kv(out, "persist", "no writes");
    } else {
        kvs(out, "persist", &lines);
    }
}

#[cold]
fn json_lookups(lookups: &[ermine_core::lookups::Lookup], obj: &mut Obj<'_>) {
    if lookups.is_empty() {
        return;
    }
    array(obj.key("ErmineLookups"), lookups, |out, l| {
        let mut item = Obj::new(out);
        item.str("Name", &l.name)
            .str(
                "Step",
                l.step.map_or("", ermine_core::lookups::Step::as_str),
            )
            .str("At", &date::rfc3339(Some(l.at)));
        array(item.key("Failed"), &l.failed, |out, (step, why)| {
            Obj::new(out)
                .str("Step", step.as_str())
                .str("Reason", why)
                .end();
        });
        item.end();
    });
}

#[cold]
fn json_dns(rep: &ermine_dns::Report, obj: &mut Obj<'_>) {
    if rep.listeners.is_empty() {
        return;
    }
    let mut dns = Obj::new(obj.key("ErmineDNS"));
    dns.raw("ZoneReady", rep.zone_ready);
    array(dns.key("Listeners"), &rep.listeners, |out, l| {
        let bound = l.bound.map_or_default(|b| b.to_string());
        Obj::new(out)
            .str("Proto", if l.tcp { "tcp" } else { "udp" })
            .str("Want", &l.want.to_string())
            .str("Bound", &bound)
            .raw("Errno", l.errno)
            .end();
    });
    #[cfg(feature = "keenetic")]
    {
        let mut kn = Obj::new(dns.key("Keenetic"));
        kn.strs("Lines", &ermine_keenetic::dns::status());
        array(
            kn.key("Exits"),
            ermine_keenetic::exits::dns_rows(),
            |out, row| {
                Obj::new(out)
                    .raw("N", row.n)
                    .raw("Port", row.port)
                    .str("Backend", row.backend)
                    .str("Reason", &row.reason)
                    .str("Path", row.path)
                    .end();
            },
        );
        match &rep.router {
            Integration::Off => kn.str("State", "off"),
            Integration::Active(domains) => kn.str("State", "active").strs("Domains", domains),
            Integration::Failed(why) => kn.str("State", "failed").str("Reason", why),
        };
        kn.end();
    }
    dns.end();
}

#[cold]
pub(super) fn write_ping(target: IpAddr, result: &PingResult, out: &mut String) {
    let derp = match (&result.derp_code, result.derp_region) {
        (code, Some(_)) if !code.is_empty() => code.clone(),
        (_, region) => region.map_or_default(|r| r.to_string()),
    };
    Obj::new(out)
        .str("IP", &target.to_string())
        .str("NodeIP", &result.ip.unwrap_or(target).to_string())
        .str("NodeName", &result.node_name)
        .str("Err", result.err.as_deref().unwrap_or_default())
        .raw(
            "LatencySeconds",
            seconds(result.latency.unwrap_or_default()),
        )
        .str(
            "Endpoint",
            &result.endpoint.map_or_default(|e| e.to_string()),
        )
        .str(
            "PeerRelay",
            result.peer_relay.as_deref().unwrap_or_default(),
        )
        .raw("DERPRegionID", result.derp_region.unwrap_or(0))
        .str("DERPRegionCode", &derp)
        .end();
}

pub(super) fn field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = json;
    let value = loop {
        let at = rest.find('"')?;
        rest = &rest[at + 1..];
        if let Some(tail) = rest.strip_prefix(key).and_then(|t| t.strip_prefix("\":")) {
            break tail;
        }
    };
    if let Some(s) = value.strip_prefix('"') {
        let mut escaped = false;
        let end = s.find(|c| {
            let quote = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            quote
        })?;
        return Some(&s[..end]);
    }
    value.split([',', '}']).next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn env(now: SystemTime) -> Env {
        Env {
            now,
            directory: std::sync::Arc::default(),
            uptime: None,
            login: None,
            held: None,
            netcheck: None,
            family: ermine_core::settings::UnderlayFamily::Any,
            selection: None,
            dns: ermine_dns::Report::default(),
            lookups: Vec::new(),
            persist: Vec::new(),
            log: String::new(),
        }
    }

    fn sample(now: SystemTime) -> Result<(StatusSnapshot, Env), Box<dyn std::error::Error>> {
        use ermine_control::shared::DerpRegion;
        let region = |id: u16, code: &str, name: &str| DerpRegion {
            id,
            code: code.into(),
            name: name.into(),
            ..DerpRegion::default()
        };
        let mut s = StatusSnapshot {
            backend_state: "Running",
            derp_home: 4,
            derp_map: std::sync::Arc::new(ermine_control::DerpMap {
                regions: [
                    (4, region(4, "fra", "Frankfurt")),
                    (9, region(9, "waw", "Warsaw")),
                ]
                .into(),
            }),
            drops: vec![("acl", 0), ("codel", 14)],
            perf: vec![
                ermine_engine::status::PerfLine {
                    name: "workers",
                    value: "1".into(),
                    manual: false,
                    note: String::new(),
                },
                ermine_engine::status::PerfLine {
                    name: "mtu",
                    value: "1400".into(),
                    manual: true,
                    note: String::new(),
                },
            ],
            ..StatusSnapshot::default()
        };
        s.self_.host = "lodge".into();
        s.self_.dns_name = "lodge.tail1234.ts.net.".into();
        s.self_.addresses = vec!["100.64.0.5".parse()?];
        let peer = |n: u8, name: &str| PeerStatus {
            host: name.into(),
            dns_name: format!("{name}.tail1234.ts.net."),
            home_derp: Some(4),
            ..crate::tests::test_peer(n)
        };
        let mut host = peer(1, "host");
        host.path = Path::Direct("203.0.113.7:41641".parse()?);
        (host.tx_bytes, host.rx_bytes) = (1_288_490_189, 356_515_840);
        host.last_active = Some(now);
        let mut attic = peer(2, "attic");
        attic.exit_option = true;
        (attic.tx_bytes, attic.rx_bytes) = (12 << 20, 80 << 20);
        attic.last_active = now.checked_sub(Duration::from_secs(600));
        let mut phone = peer(9, "phone");
        phone.last_active = now.checked_sub(Duration::from_mins(3 * 60 + 2));
        s.exit_node = Some(attic.key);
        let mut env = sample_env(now)?;
        let offline = ermine_control::NodeInfo {
            online: Some(false),
            ..Default::default()
        };
        let mut directory = ermine_control::Directory::default();
        directory.nodes.insert(phone.key, offline.into());
        env.directory = directory.into();
        s.peers = vec![host, attic, phone];
        Ok((s, env))
    }

    fn sample_env(now: SystemTime) -> Result<Env, Box<dyn std::error::Error>> {
        let listener = |tcp| ermine_dns::ListenerInfo {
            want: "100.100.100.100:53"
                .parse()
                .unwrap_or(std::net::SocketAddr::from(([0; 4], 0))),
            tcp,
            bound: "100.100.100.100:53".parse().ok(),
            errno: 0,
        };
        let netcheck = ermine_disco::netcheck::Published {
            at: now.checked_sub(Duration::from_secs(12)),
            udp: Some(true),
            ipv6: Some(false),
            global_v4: Some("203.0.113.7:41641".parse()?),
            mapping_varies: Some(false),
            latency: vec![
                (4, Duration::from_micros(12_340)),
                (9, Duration::from_micros(30_100)),
            ],
            port_map: ermine_disco::portmap::Report {
                upnp: Some(true),
                pmp: Some(false),
                pcp: Some(false),
                mapping: Some((
                    "203.0.113.7:41641".parse()?,
                    ermine_disco::portmap::Protocol::Upnp,
                )),
                ..Default::default()
            },
            ..Default::default()
        };
        Ok(Env {
            uptime: Some(Duration::from_mins(2 * 1440 + 4 * 60 + 5)),
            netcheck: Some(netcheck),
            dns: ermine_dns::Report {
                listeners: vec![listener(false), listener(true)],
                zone_ready: true,
                magic_dns: true,
                router: Integration::Active(vec!["tail1234.ts.net".into()]),
            },
            ..env(now)
        })
    }

    #[test]
    fn compact_status_is_a_line_per_area() -> Result<(), Box<dyn std::error::Error>> {
        let now = SystemTime::now();
        let (s, env) = sample(now)?;
        let mut out = String::new();
        render(&s, &env, false, &mut out);
        let want = format!(
            "ermine {}  Running  lodge 100.64.0.5  DERP fra  up 2d4h\n\
             \n\
             IP          NAME   STATE    PATH                TX    RX\n\
             100.64.0.1  host   active   direct 203.0.113.7  1.2G  340M\n\
             100.64.0.2  attic  idle     exit node           12M   80M\n\
             100.64.0.9  phone  offline  3h2m ago\n\
             \n\
             health   ok\n\
             net      UDP, v4 203.0.113.7:41641, v6 no, UPnP 41641\n\
             dns      100.100.100.100 ready; ndm: tail1234.ts.net\n\
             perf     auto (set: mtu 1400)\n\
             drops    codel 14\n",
            ermine_crypto::release::version()
        );
        assert_eq!(out, want, "\n{out}");
        Ok(())
    }

    #[test]
    fn verbose_status_lists_every_detail() -> Result<(), Box<dyn std::error::Error>> {
        let now = SystemTime::now();
        let (s, env) = sample(now)?;
        let mut out = String::new();
        render(&s, &env, true, &mut out);
        let want = format!(
            "ermine {}  Running  lodge 100.64.0.5  DERP fra  up 2d4h\n\
             \n\
             IP          NAME   STATE    PATH                      TX    RX\n\
             100.64.0.1  host   active   direct 203.0.113.7:41641  1.2G  340M\n\
             100.64.0.2  attic  idle     exit node                 12M   80M\n\
             100.64.0.9  phone  offline  3h2m ago\n\
             \n\
             health   ok\n\
             net      12s ago\n\
             \x20 udp        yes\n\
             \x20 v4         yes 203.0.113.7:41641\n\
             \x20 v6         no\n\
             \x20 varies     no\n\
             \x20 portmap    UPnP\n\
             \x20 mapped     203.0.113.7:41641 UPnP\n\
             \x20 derp       fra 12.3ms Frankfurt (home)\n\
             \x20            waw 30.1ms Warsaw\n\
             instance 0\n\
             \x20 table      52\n\
             \x20 rules      5210-5270\n\
             \x20 chains     ERMINE-*\n\
             \x20 nft        ermine\n\
             dns\n\
             \x20 udp        100.100.100.100:53 bound\n\
             \x20 tcp        100.100.100.100:53 bound\n\
             \x20 zone       ready\n\
             \x20 ndm        tail1234.ts.net\n\
             persist  no writes\n\
             perf\n\
             \x20 workers  1     auto\n\
             \x20 mtu      1400  set\n\
             drops    codel 14\n",
            ermine_crypto::release::version()
        );
        assert_eq!(out, want, "\n{out}");
        Ok(())
    }

    #[test]
    fn an_ephemeral_node_says_so() -> Result<(), Box<dyn std::error::Error>> {
        let now = SystemTime::now();
        let (mut s, env) = sample(now)?;
        let line = "identity in memory, ephemeral: leaves the tailnet on stop\n";
        for ephemeral in [false, true] {
            s.ephemeral = ephemeral;
            let mut out = String::new();
            render(&s, &env, false, &mut out);
            assert_eq!(out.contains(line), ephemeral, "{out}");
        }
        Ok(())
    }

    #[test]
    fn compact_status_shows_problems() -> Result<(), Box<dyn std::error::Error>> {
        let now = SystemTime::now();
        let (mut s, mut env) = sample(now)?;
        s.peers.clear();
        s.control_health = vec!["Subnet routes are not approved".into()];
        env.login = Some("https://login.example/a/123".into());
        env.dns.listeners[1].bound = None;
        env.dns.listeners[1].errno = libc::EADDRINUSE;
        env.lookups = vec![ermine_core::lookups::Lookup::new(
            "derp.example",
            None,
            now,
            vec![(ermine_core::lookups::Step::System, "timed out".into())],
        )];
        env.log = "info,ermine_engine::drops=debug".into();
        let mut out = String::new();
        render(&s, &env, false, &mut out);
        let err = std::io::Error::from_raw_os_error(libc::EADDRINUSE);
        let want = format!(
            "ermine {}  NeedsLogin  lodge 100.64.0.5  DERP fra  up 2d4h\n\
             login    https://login.example/a/123\n\
             \n\
             health   Subnet routes are not approved\n\
             net      UDP, v4 203.0.113.7:41641, v6 no, UPnP 41641\n\
             dns      100.100.100.100: tcp 100.100.100.100:53 not bound: {err}; ndm: tail1234.ts.net\n\
             lookups  derp.example: no address (system: timed out)\n\
             perf     auto (set: mtu 1400)\n\
             drops    codel 14\n\
             log      info,ermine_engine::drops=debug\n",
            ermine_crypto::release::version()
        );
        assert_eq!(out, want, "\n{out}");
        Ok(())
    }

    #[test]
    fn human_units() {
        let b = [0, 512, 1024, 1536, 10 << 20, 1_288_490_189, u64::MAX].map(bytes);
        assert_eq!(
            b,
            ["0B", "512B", "1K", "1.5K", "10M", "1.2G", "15E"].map(String::from)
        );
        let t = [0, 59, 60, 3599, 3600, 3660, 86_400, 2 * 86_400 + 4 * 3600].map(span);
        assert_eq!(
            t,
            ["0s", "59s", "1m", "59m", "1h", "1h1m", "1d", "2d4h"].map(String::from)
        );
    }

    #[test]
    fn ipv4_needs_an_ipv4_answer() -> Result<(), std::net::AddrParseError> {
        use ermine_disco::netcheck::Published;
        let v6_only = Published {
            udp: Some(true),
            ipv6: Some(true),
            global_v6: Some("[2001:db8::1]:41641".parse()?),
            ..Published::default()
        };
        assert_eq!(ipv4_works(&v6_only), Some(false));
        let v4 = Published {
            global_v4: Some("192.0.2.1:41641".parse()?),
            ..v6_only.clone()
        };
        assert_eq!(ipv4_works(&v4), Some(true));
        assert_eq!(ipv4_works(&Published::default()), None);
        Ok(())
    }

    #[test]
    fn last_protocol_outlives_the_session() -> Result<(), Box<dyn std::error::Error>> {
        let now = SystemTime::now();
        let mut p = PeerStatus {
            last_handshake: Some(now),
            ..PeerStatus::new(
                "nodekey:0101010101010101010101010101010101010101010101010101010101010101"
                    .parse()?,
            )
        };
        let both = |p: &PeerStatus| (protocol(p), last_protocol(p));
        assert_eq!(both(&p), (Some("wg-v1"), Some("wg-v1")));
        p.last_handshake = now.checked_sub(Duration::from_secs(541));
        assert_eq!(both(&p), (None, None));
        p.last_session = Some(PqKind::Hybrid);
        let hybrid = Some("wg-v1-ts-pqh-v1");
        assert_eq!(both(&p), (None, hybrid));
        p.last_handshake = Some(now);
        assert_eq!(both(&p), (hybrid, hybrid));
        Ok(())
    }

    #[test]
    fn peer_states_read_as_tailscale_status() -> Result<(), Box<dyn std::error::Error>> {
        let key = "nodekey:0101010101010101010101010101010101010101010101010101010101010101";
        let now = SystemTime::now();
        let mut s = StatusSnapshot {
            backend_state: "Running",
            derp_map: std::sync::Arc::new(ermine_control::DerpMap {
                regions: [(
                    900,
                    ermine_control::shared::DerpRegion {
                        id: 900,
                        code: "waw".into(),
                        ..Default::default()
                    },
                )]
                .into(),
            }),
            ..StatusSnapshot::default()
        };
        s.peers.push(PeerStatus {
            addresses: vec!["100.64.0.2".parse()?],
            path: Path::Derp(900),
            last_handshake: Some(now),
            host: "peer".into(),
            home_derp: Some(900),
            ..PeerStatus::new(key.parse()?)
        });
        let state_of = |s: &StatusSnapshot, online| {
            let p = &s.peers[0];
            (
                peer_state(p, online, now),
                peer_path(s, p, online, now, true),
            )
        };
        let state = |s: &StatusSnapshot| state_of(s, true);
        let json = |s: &StatusSnapshot, field: &str| -> Result<_, Box<dyn std::error::Error>> {
            let mut out = String::new();
            write_status(s, true, &mut out);
            let v: serde_json::Value = serde_json::from_str(&out)?;
            Ok(v["Peer"][key][field].clone())
        };
        let is = |want: (&'static str, &str)| (want.0, want.1.to_owned());
        assert_eq!(state(&s), is(("idle", "")));
        assert_eq!(json(&s, "Active")?, false);
        assert_eq!(json(&s, "Protocol")?, "wg-v1");
        s.peers[0].last_handshake = now.checked_sub(Duration::from_secs(541));
        assert_eq!(json(&s, "Protocol")?, serde_json::Value::Null);
        s.peers[0].last_handshake = Some(now);
        assert_eq!(state_of(&s, false), is(("offline", "")));
        (s.peers[0].tx_bytes, s.peers[0].rx_bytes) = (7, 9);
        s.peers[0].last_active = now.checked_sub(Duration::from_secs(46));
        assert_eq!(state(&s), is(("idle", "")));
        assert_eq!(json(&s, "Active")?, false);
        let mut out = String::new();
        render(&s, &env(now), false, &mut out);
        assert!(
            out.contains("\n100.64.0.2  peer  idle         7B  9B\n"),
            "{out}"
        );
        assert!(!out.contains("relay"), "{out}");
        assert_eq!(state_of(&s, false), is(("offline", "46s ago")));
        s.peers[0].last_active = Some(now);
        assert_eq!(state(&s), is(("active", "relay waw")));
        assert_eq!(json(&s, "Active")?, true);
        s.peers[0].path = Path::None;
        assert_eq!(state(&s), is(("active", "relay waw")));
        s.peers[0].path = Path::Direct("192.0.2.1:41641".parse()?);
        assert_eq!(state(&s), is(("active", "direct 192.0.2.1:41641")));
        assert_eq!(
            peer_path(&s, &s.peers[0], true, now, false),
            "direct 192.0.2.1"
        );
        s.peers[0].exit_option = true;
        assert_eq!(
            state(&s),
            is(("active", "direct 192.0.2.1:41641, offers exit"))
        );
        s.exit_node = Some(s.peers[0].key);
        assert_eq!(
            state(&s),
            is(("active", "direct 192.0.2.1:41641, exit node"))
        );
        s.peers[0].last_active = None;
        assert_eq!(state(&s), is(("idle", "exit node")));
        s.exit_ipv4_only = true;
        assert_eq!(state(&s), is(("idle", "exit node, IPv4 only")));
        Ok(())
    }

    #[test]
    fn self_is_online_while_control_is_connected() -> Result<(), Box<dyn std::error::Error>> {
        let online = || -> serde_json::Result<serde_json::Value> {
            let mut out = String::new();
            write_status(&StatusSnapshot::default(), false, &mut out);
            Ok(serde_json::from_str::<serde_json::Value>(&out)?["Self"]["Online"].take())
        };
        assert_eq!(online()?, false);
        ermine_core::health::control_seen();
        assert_eq!(online()?, true);
        ermine_core::health::control_lost();
        assert_eq!(online()?, false);
        Ok(())
    }

    #[test]
    fn control_details_fill_ids_users_and_presence() -> Result<(), Box<dyn std::error::Error>> {
        use ermine_crypto::keys::NodePrivateKey;
        // Control details are process-wide: a key no other test uses.
        let key = "nodekey:0303030303030303030303030303030303030303030303030303030303030303";
        let me = NodePrivateKey::random();
        let public = me.public_key();
        let map = serde_json::json!({
            "Node":{"ID":1,"StableID":"nSelf","Key":public,"MachineAuthorized":true,
                "Addresses":["100.64.0.1/32"],"User":5},
            "Peers":[{"ID":2,"StableID":"nPeer","Key":key,"MachineAuthorized":true,
                "Addresses":["100.64.0.2/32"],"User":6,"Online":false,
                "Created":"2020-01-02T03:04:05Z","KeyExpiry":"2030-01-01T00:00:00Z",
                "Hostinfo":{"OS":"windows"}}],
            "PacketFilter":[{"SrcIPs":["100.64.0.2"],"CapGrant":[{"Dsts":["100.64.0.1/32"],
                "CapMap":{"example.com/cap/app":[{"role":"admin"}],"example.com/cap/flag":null}}]}],
            "UserProfiles":[{"ID":5,"LoginName":"me@example.com"},
                {"ID":6,"LoginName":"them@example.com","DisplayName":"Them"},
                {"ID":9,"LoginName":"other@example.com"}]
        });
        let _ = ermine_control::netmap::Netmap::for_process()
            .apply(&serde_json::to_vec(&map)?, public)?;
        let mut s = StatusSnapshot::default();
        s.self_.key = Some(public);
        s.peers.push(PeerStatus::new(key.parse()?));
        let mut out = String::new();
        write_status(&s, true, &mut out);
        let v: serde_json::Value = serde_json::from_str(&out)?;
        assert_eq!(v["HaveNodeKey"], true);
        assert_eq!(
            (&v["Self"]["ID"], &v["Self"]["UserID"]),
            (&"nSelf".into(), &5.into())
        );
        let p = &v["Peer"][key];
        assert_eq!(
            (&p["ID"], &p["UserID"], &p["OS"]),
            (&"nPeer".into(), &6.into(), &"windows".into())
        );
        assert_eq!(
            (&p["Online"], &p["Created"]),
            (&false.into(), &"2020-01-02T03:04:05Z".into())
        );
        assert_eq!(p["KeyExpiry"], "2030-01-01T00:00:00Z");
        let mut text = String::new();
        write_text(&s, false, &mut text);
        assert!(text.contains("  offline"), "{text}");
        let users: Vec<&String> = v["User"].as_object().ok_or("users")?.keys().collect();
        assert_eq!(users, ["5", "6"]);
        assert_eq!(v["User"]["6"]["DisplayName"], "Them");

        // Tests whois here too: the directory is process-wide.
        s.peers[0].addresses = vec!["100.64.0.2".parse()?];
        s.peers[0].dns_name = "them.example.ts.net.".into();
        s.self_.addresses = vec!["100.64.0.1".parse()?];
        let whois = |who: &Who| {
            let mut out = String::new();
            write_whois(&s, who, &mut out)
                .then(|| serde_json::from_str::<serde_json::Value>(&out))
                .transpose()
        };
        let v = whois(&Who::Key(key.parse()?))?.ok_or("peer by key")?;
        assert_eq!(v["Node"]["Key"], key);
        assert_eq!(v["Node"]["StableID"], "nPeer");
        assert_eq!(v["Node"]["Name"], "them.example.ts.net.");
        assert_eq!(v["Node"]["Addresses"], serde_json::json!(["100.64.0.2/32"]));
        assert_eq!(v["Node"]["Hostinfo"]["OS"], "windows");
        assert_eq!(v["UserProfile"]["LoginName"], "them@example.com");
        let caps = serde_json::json!(
            {"example.com/cap/app":[{"role":"admin"}],"example.com/cap/flag":null});
        assert_eq!(v["CapMap"], caps);
        let v = whois(&Who::Ip("100.64.0.2".parse()?))?.ok_or("peer by address")?;
        assert_eq!(v["CapMap"], caps);
        assert_eq!(v["Node"]["StableID"], "nPeer");
        let v = whois(&Who::Key(public))?.ok_or("self")?;
        assert_eq!(v["CapMap"], serde_json::Value::Null);
        assert_eq!(v["UserProfile"]["LoginName"], "me@example.com");
        assert!(whois(&Who::Ip("100.64.0.1".parse()?))?.is_some());
        let stranger = NodePrivateKey::random().public_key();
        assert!(whois(&Who::Key(stranger))?.is_none());
        assert!(whois(&Who::Ip("100.64.0.3".parse()?))?.is_none());
        Ok(())
    }

    #[test]
    fn status_shape() -> Result<(), Box<dyn std::error::Error>> {
        let key = "nodekey:0101010101010101010101010101010101010101010101010101010101010101";
        let mut s = StatusSnapshot {
            backend_state: "Running",
            ..StatusSnapshot::default()
        };
        s.self_.dns_name = "me.example.ts.net.".into();
        s.self_.tailnet_id = "TnABC123CNTRL".into();
        s.self_.id = "nKKF1m2jEB11CNTRL".into();
        s.self_.host = "a\"b".into();
        s.self_.addresses = vec!["100.64.0.1".parse()?];
        s.peers.push(PeerStatus {
            addresses: vec!["100.64.0.2".parse()?],
            path: Path::Direct("192.0.2.1:41641".parse()?),
            rx_bytes: 5,
            tx_bytes: 6,
            last_handshake: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(951_782_400 + 3661)),
            host: "peer".into(),
            dns_name: "peer.example.ts.net.".into(),
            allowed_ips: vec!["100.64.0.2/32".parse()?, "10.1.0.0/24".parse()?],
            primary_routes: vec!["10.1.0.0/24".parse()?],
            ..PeerStatus::new(key.parse()?)
        });
        let mut out = String::new();
        write_status(&s, true, &mut out);
        let v: serde_json::Value = serde_json::from_str(&out)?;
        assert_eq!(v["BackendState"], "Running");
        assert_eq!(v["MagicDNSSuffix"], "example.ts.net");
        assert_eq!(v["CurrentTailnet"]["StableID"], "TnABC123CNTRL");
        assert_eq!(v["TailscaleIPs"][0], "100.64.0.1");
        assert_eq!(v["Self"]["HostName"], "a\"b");
        assert_eq!(v["Self"]["ID"], "nKKF1m2jEB11CNTRL");
        assert_eq!(v["Self"]["PublicKey"].as_str().map(str::len), Some(72));
        let p = &v["Peer"][key];
        assert_eq!(p["ID"], key);
        assert_eq!(p["CurAddr"], "192.0.2.1:41641");
        assert_eq!(p["LastHandshake"], "2000-02-29T01:01:01Z");
        assert_eq!(p["RxBytes"], 5);
        assert_eq!(
            p["AllowedIPs"],
            serde_json::json!(["100.64.0.2/32", "10.1.0.0/24"])
        );
        assert_eq!(p["PrimaryRoutes"], serde_json::json!(["10.1.0.0/24"]));
        assert!(v["Self"]["PrimaryRoutes"].is_null());
        out.clear();
        write_status(&s, false, &mut out);
        let v: serde_json::Value = serde_json::from_str(&out)?;
        assert!(v["Peer"].is_null());
        assert_eq!(date::rfc3339(Some(UNIX_EPOCH)), "1970-01-01T00:00:00Z");
        assert_eq!(date::rfc3339(None), date::ZERO_TIME);
        assert_eq!(field(&out, "BackendState"), Some("Running"));
        assert_eq!(field(&out, "TUN"), Some("true"));
        assert_eq!(field(r#"{"error":"a\"b\\"}"#, "error"), Some(r#"a\"b\\"#));
        Ok(())
    }

    #[test]
    fn relay_codes_tags_exit_and_the_derp_map() -> Result<(), Box<dyn std::error::Error>> {
        use ermine_control::shared::{DerpNode, DerpRegion};
        let (direct, via_derp) = (
            "nodekey:0101010101010101010101010101010101010101010101010101010101010101",
            "nodekey:0202020202020202020202020202020202020202020202020202020202020202",
        );
        let region = |id: u16, code: &str, name: &str| DerpRegion {
            id,
            code: code.into(),
            name: name.into(),
            nodes: vec![DerpNode {
                name: format!("{id}a"),
                host: format!("{code}.example.com"),
                ipv4: Some(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                derp_port: 443,
                stun_port: 3478,
                cert_name: "sha256-raw:00".into(),
                ..DerpNode::default()
            }],
            ..DerpRegion::default()
        };
        let mut s = StatusSnapshot {
            backend_state: "Running",
            derp_home: 901,
            derp_map: std::sync::Arc::new(ermine_control::DerpMap {
                regions: [
                    (900, region(900, "exa", "Example")),
                    (901, region(901, "own", "Own")),
                ]
                .into(),
            }),
            ..StatusSnapshot::default()
        };
        s.self_.tags = vec!["tag:server".into()];
        let peer = |key: &str, path, home| -> Result<PeerStatus, Box<dyn std::error::Error>> {
            Ok(PeerStatus {
                path,
                host: key[8..10].into(),
                tags: vec!["tag:router".into()],
                home_derp: Some(home),
                exit_option: true,
                ..PeerStatus::new(key.parse()?)
            })
        };
        s.peers
            .push(peer(direct, Path::Direct("192.0.2.1:41641".parse()?), 900)?);
        s.peers.push(peer(via_derp, Path::Derp(900), 900)?);
        s.exit_node = Some(direct.parse()?);
        let mut out = String::new();
        write_status(&s, true, &mut out);
        let v: serde_json::Value = serde_json::from_str(&out)?;
        assert_eq!(v["Self"]["Relay"], "own");
        assert_eq!(v["Self"]["Tags"][0], "tag:server");
        assert_eq!(v["Peer"][direct]["Relay"], "exa");
        assert_eq!(v["Peer"][direct]["CurAddr"], "192.0.2.1:41641");
        assert_eq!(v["Peer"][direct]["ExitNode"], true);
        assert_eq!(v["Peer"][via_derp]["ExitNode"], false);
        assert_eq!(v["Peer"][via_derp]["ExitNodeOption"], true);
        assert_eq!(v["Peer"][via_derp]["Tags"][0], "tag:router");
        out.clear();
        render(&s, &env(SystemTime::now()), false, &mut out);
        assert!(!out.contains("relay") && !out.contains("direct"), "{out}");
        assert!(out.contains(" idle   exit node\n"), "{out}");
        assert!(out.contains(" idle   offers exit\n"), "{out}");
        assert!(out.contains("  DERP own\n"), "{out}");
        out.clear();
        write_derp_map(&s.derp_map, &mut out);
        let m: serde_json::Value = serde_json::from_str(&out)?;
        let own = &m["Regions"]["901"];
        assert_eq!(
            (own["RegionCode"].as_str(), own["RegionName"].as_str()),
            (Some("own"), Some("Own"))
        );
        let node = &own["Nodes"][0];
        assert_eq!(node["IPv4"], "192.0.2.9");
        assert_eq!(node["IPv6"], "none");
        assert_eq!(node["CertName"], "sha256-raw:00");
        assert_eq!(
            (node["STUNPort"].as_i64(), node["DERPPort"].as_i64()),
            (Some(3478), Some(443))
        );
        Ok(())
    }

    #[test]
    fn lookups_show_the_answering_step_and_why() -> Result<(), Box<dyn std::error::Error>> {
        use ermine_core::lookups::{Lookup, Step};
        let now = UNIX_EPOCH + std::time::Duration::from_hours(500_000);
        let lookups = [
            Lookup::new(
                "controlplane.tailscale.com",
                Some(Step::Cache),
                now - std::time::Duration::from_secs(150),
                vec![(Step::System, "network is unreachable".into())],
            ),
            Lookup::new(
                "derp.example",
                None,
                now,
                vec![(Step::System, "timed out".into())],
            ),
        ];
        let mut out = String::new();
        write_lookups(&lookups, now, true, &mut out);
        assert_eq!(
            out,
            "lookups\n\
             \x20 controlplane.tailscale.com  cache (system: network is unreachable), 2m ago\n\
             \x20 derp.example                no address (system: timed out), 0s ago\n"
        );
        out.clear();
        write_lookups(&lookups, now, false, &mut out);
        assert_eq!(
            out,
            "lookups  derp.example: no address (system: timed out)\n"
        );
        out.clear();
        write_lookups(&lookups[..1], now, false, &mut out);
        assert_eq!(out, "");
        let mut o = Obj::new(&mut out);
        json_lookups(&lookups, &mut o);
        o.end();
        let v: serde_json::Value = serde_json::from_str(&out)?;
        let first = &v["ErmineLookups"][0];
        assert_eq!(first["Step"], "cache");
        assert_eq!(first["At"], "2027-01-15T07:57:30Z");
        assert_eq!(first["Failed"][0]["Reason"], "network is unreachable");
        assert_eq!(v["ErmineLookups"][1]["Step"], "");
        Ok(())
    }

    #[test]
    fn drop_counters_show_by_reason() -> Result<(), Box<dyn std::error::Error>> {
        let s = StatusSnapshot {
            backend_state: "Running",
            drops: vec![("acl", 5), ("source", 0), ("deadline", 2)],
            codel_marked: 7,
            ..StatusSnapshot::default()
        };
        let mut out = String::new();
        write_status(&s, false, &mut out);
        let v: serde_json::Value = serde_json::from_str(&out)?;
        assert_eq!(v["ErmineDrops"]["acl"], 5);
        assert_eq!(v["ErmineDrops"]["source"], 0);
        out.clear();
        render(&s, &env(SystemTime::now()), false, &mut out);
        assert!(
            out.contains("\ndrops    acl 5, deadline 2\nmarked   send-codel 7\n"),
            "{out}"
        );
        out.clear();
        let none = StatusSnapshot {
            drops: vec![("acl", 0)],
            codel_marked: 0,
            ..s
        };
        render(&none, &env(SystemTime::now()), false, &mut out);
        assert!(!out.contains("drops"), "{out}");
        assert!(!out.contains("marked"), "{out}");
        Ok(())
    }

    #[test]
    fn performance_settings_show_value_and_origin() -> Result<(), Box<dyn std::error::Error>> {
        let s = StatusSnapshot {
            backend_state: "Running",
            perf: vec![
                ermine_engine::status::PerfLine {
                    name: "mtu",
                    value: "48".into(),
                    manual: true,
                    note: String::new(),
                },
                ermine_engine::status::PerfLine {
                    name: "spin",
                    value: "0us".into(),
                    manual: false,
                    note: String::new(),
                },
                ermine_engine::status::PerfLine {
                    name: "socket-buffer",
                    value: "4194304".into(),
                    manual: false,
                    note: String::new(),
                },
                ermine_engine::status::PerfLine {
                    name: "tun-queue",
                    value: "kernel 500".into(),
                    manual: false,
                    note: "(wanted 16)".into(),
                },
            ],
            ..StatusSnapshot::default()
        };
        let (mut json, mut text) = (String::new(), String::new());
        write_status(&s, false, &mut json);
        write_perf(&s.perf, true, &mut text);
        let v: serde_json::Value = serde_json::from_str(&json)?;
        assert_eq!(v["ErminePerf"]["mtu"]["Value"], "48");
        assert_eq!(v["ErminePerf"]["mtu"]["Manual"], true);
        assert_eq!(v["ErminePerf"]["spin"]["Manual"], false);
        assert_eq!(v["ErminePerf"]["tun-queue"]["Note"], "(wanted 16)");
        assert!(v["ErminePerf"]["spin"]["Note"].is_null());
        assert_eq!(
            text,
            "perf\n\
             \x20 mtu            48          set\n\
             \x20 spin           0us         auto\n\
             \x20 socket-buffer  4M          auto\n\
             \x20 tun-queue      kernel 500  auto (wanted 16)\n"
        );
        text.clear();
        write_perf(&s.perf, false, &mut text);
        assert_eq!(
            text,
            "perf     auto (set: mtu 48); tun-queue kernel 500 (wanted 16)\n"
        );
        text.clear();
        write_perf(&s.perf[1..3], false, &mut text);
        assert_eq!(text, "perf     auto\n");
        Ok(())
    }
    #[test]
    fn control_health_is_listed() {
        let s = StatusSnapshot {
            backend_state: "Running",
            control_health: vec![
                "Subnet routes are not approved".into(),
                r#"ndmc -c "ip policy" failed\tC:\x"#.into(),
            ],
            ..StatusSnapshot::default()
        };
        let (mut json, mut text) = (String::new(), String::new());
        write_status(&s, false, &mut json);
        render(&s, &env(SystemTime::now()), false, &mut text);
        assert!(json.contains(r#""Health":["Subnet routes are not approved""#));
        let v: serde_json::Value = serde_json::from_str(&json).expect(&json);
        assert_eq!(v["Health"][1], r#"ndmc -c "ip policy" failed\tC:\x"#);
        assert!(
            text.contains(
                "\nhealth   Subnet routes are not approved\n         ndmc -c \"ip policy\""
            ),
            "{text}"
        );
    }

    #[test]
    fn tailnet_lock_shows_head_and_trusted_keys() -> Result<(), Box<dyn std::error::Error>> {
        let lock = ermine_control::LockView {
            head: "HEADTEXT".to_owned(),
            state_id: 77,
            keys: vec![("tlpub:aa".to_owned(), 1), ("tlpub:bb".to_owned(), 2)],
            signed: true,
        };
        let mut json = String::new();
        let mut o = Obj::new(&mut json);
        json_lock(Some(&lock), &mut o);
        o.end();
        let v: serde_json::Value = serde_json::from_str(&json)?;
        let l = &v["ErmineTailnetLock"];
        assert_eq!(
            (l["Head"].as_str(), l["StateID"].as_u64()),
            (Some("HEADTEXT"), Some(77))
        );
        assert_eq!(l["TrustedKeys"][1]["Key"], "tlpub:bb");
        assert_eq!(l["TrustedKeys"][1]["Votes"], 2);
        assert_eq!(l["NodeKeySigned"], true);
        let mut text = String::new();
        write_lock(Some(&lock), true, &mut text);
        assert_eq!(
            text,
            "lock     head HEADTEXT, 2 trusted keys, this node signed\n  state id   77\n  keys       tlpub:aa votes 1\n             tlpub:bb votes 2\n"
        );
        let mut none = String::new();
        write_lock(None, true, &mut none);
        assert_eq!(none, "");
        Ok(())
    }

    #[test]
    fn the_underlay_selection_shows_why_others_are_unused() -> Result<(), Box<dyn std::error::Error>>
    {
        use ermine_core::settings::{Selected, Selection, UnderlayFamily, Unused};
        let sel = Selection {
            listed: vec!["ppp0".to_owned(), "eth3".to_owned()],
            selected: Some(Selected {
                ifindex: 11,
                name: "eth3".to_owned(),
                position: 1,
                usable: true,
                v4: true,
                v6: false,
            }),
            unused: vec![("ppp0".to_owned(), Unused::Missing)],
            endpoints: Some(vec![11]),
            denied: vec![(9, "br1".to_owned(), Unused::Protected)],
            blocked: false,
            vpn: Vec::new(),
        };
        let mut obj = String::new();
        let mut o = Obj::new(&mut obj);
        json_underlay(UnderlayFamily::PreferIpv4, Some(&sel), &mut o);
        o.end();
        let v: serde_json::Value = serde_json::from_str(&obj)?;
        let u = &v["ErmineUnderlay"];
        assert_eq!(u["Family"], "prefer-ipv4");
        assert_eq!(u["Selected"]["Interface"], "eth3");
        assert_eq!(u["Selected"]["Listed"], 2);
        assert_eq!(u["Selected"]["IPv6"], false);
        assert_eq!(u["Unused"][0]["Reason"], "not found");
        assert_eq!(u["NoEndpoints"][0]["Interface"], "br1");
        let mut text = String::new();
        write_underlay(UnderlayFamily::PreferIpv4, Some(&sel), true, &mut text);
        assert_eq!(
            text,
            "underlay eth3, listed 2 of 2, family prefer-ipv4\n\
             \x20 ppp0       not found\n\
             \x20 br1        no endpoints: protected segment\n"
        );
        text.clear();
        write_underlay(UnderlayFamily::Any, Some(&sel), false, &mut text);
        assert_eq!(text, "underlay eth3, listed 2 of 2\n");
        let blocked = Selection {
            selected: None,
            endpoints: Some(Vec::new()),
            blocked: true,
            ..sel
        };
        text.clear();
        write_underlay(UnderlayFamily::Any, Some(&blocked), true, &mut text);
        assert!(text.starts_with(
            "underlay blocked: none of the listed interfaces is usable, family any\n"
        ));
        let mut obj = String::new();
        let mut o = Obj::new(&mut obj);
        json_underlay(UnderlayFamily::Any, Some(&blocked), &mut o);
        o.end();
        let v: serde_json::Value = serde_json::from_str(&obj)?;
        assert_eq!(v["ErmineUnderlay"]["Blocked"], true);
        text.clear();
        write_underlay(UnderlayFamily::Any, None, true, &mut text);
        let mut obj = String::new();
        let mut o = Obj::new(&mut obj);
        json_underlay(UnderlayFamily::Any, None, &mut o);
        o.end();
        assert_eq!((text.as_str(), obj.as_str()), ("", "{}"));
        Ok(())
    }
}
