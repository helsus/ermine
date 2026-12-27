//! What ndm keeps for the tunnel: each ndm netfilter rewrite removes ermine's own chains for a
//! moment, but not ndm's.

use super::Runner;
use ipnet::{IpNet, Ipv4Net};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

// `ip nat` translates the interface's subnet, so the tunnel holds the whole tailnet range.
pub(super) const SUBNET_MASK: &str = "255.192.0.0";
pub(super) const HOST_MASK: &str = "255.255.255.255";

#[derive(Clone, Debug)]
pub struct Forwarding {
    pub exit: bool,
    pub advertised: Vec<IpNet>,
    /// False keeps the tailnet source of the routes' traffic.
    pub snat: bool,
    pub lan: Vec<IpNet>,
}

static FORWARDING: OnceLock<Forwarding> = OnceLock::new();
static LAN: Mutex<Vec<IpNet>> = Mutex::new(Vec::new());
// Only ndm's refusal tells: the `acl` component is USB folder permissions.
#[cfg(not(test))]
static NO_LISTS: AtomicBool = AtomicBool::new(false);
#[cfg(test)]
thread_local! {
    static NO_LISTS: AtomicBool = const { AtomicBool::new(false) };
}

fn set_no_lists() {
    #[cfg(not(test))]
    NO_LISTS.store(true, Ordering::Relaxed);
    #[cfg(test)]
    NO_LISTS.with(|f| f.store(true, Ordering::Relaxed));
}

pub(super) fn no_lists() -> bool {
    #[cfg(not(test))]
    return NO_LISTS.load(Ordering::Relaxed);
    #[cfg(test)]
    NO_LISTS.with(|f| f.load(Ordering::Relaxed))
}

pub fn set(exit: bool, advertised: &[IpNet], snat: bool) {
    let _ = FORWARDING.set(Forwarding {
        exit,
        advertised: advertised.to_vec(),
        snat,
        lan: Vec::new(),
    });
}

pub(super) fn set_lan(nets: &[IpNet]) -> bool {
    let mut held = ermine_core::small::lock(&LAN);
    let changed = *held != nets;
    if changed {
        *held = nets.to_vec();
    }
    changed
}

// Only slot 0: a second connected tailnet range would take the first one's routes.
fn snat(f: &Forwarding, slot: u8) -> bool {
    slot == 0 && (f.exit || f.snat && f.advertised.iter().any(|n| matches!(n, IpNet::V4(_))))
}

pub(super) fn mask() -> &'static str {
    let slot = ermine_core::instance::slot();
    if FORWARDING.get().is_some_and(|f| snat(f, slot)) {
        SUBNET_MASK
    } else {
        HOST_MASK
    }
}

const NAME: &str = "_ERMINE";

fn prefix(slot: u8) -> String {
    format!("{NAME}{slot}_")
}

// ndm renders a permit as an accept in INPUT and FORWARD; its zone rules accept the WAN only. An
// exit's deny keeps the tunnel from sending the tailnet back into itself.
fn rules(v4: Ipv4Addr, f: &Forwarding) -> Vec<String> {
    let hosts = [v4, ermine_dns::SERVICE_V4].map(|ip| Ipv4Net::new_assert(ip, 32));
    let routes = f.advertised.iter().filter_map(|n| match n {
        IpNet::V4(n) => Some(n.trunc()),
        IpNet::V6(_) => None,
    });
    let mut out: Vec<String> = hosts
        .into_iter()
        .chain(routes)
        .map(|n| format!("permit ip 0.0.0.0 0.0.0.0 {} {}", n.addr(), n.netmask()))
        .collect();
    out.push(if f.exit {
        format!(
            "deny ip 0.0.0.0 0.0.0.0 {} {SUBNET_MASK}",
            ermine_net::firewall::TAILNET_V4.addr()
        )
    } else {
        "deny ip 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0".to_owned()
    });
    out
}

// Accepts the masqueraded LAN sources into the tunnel under `isolate-private`. The deny of
// loopback, never forwarded, marks the list's end.
fn out_rules(f: &Forwarding) -> Option<Vec<String>> {
    let mut out: Vec<String> = f
        .lan
        .iter()
        .filter_map(|n| match n {
            IpNet::V4(n) => Some(n.trunc()),
            IpNet::V6(_) => None,
        })
        .map(|n| format!("permit ip {} {} 0.0.0.0 0.0.0.0", n.addr(), n.netmask()))
        .collect();
    if out.is_empty() {
        return None;
    }
    out.push(format!(
        "deny ip 127.0.0.1 {HOST_MASK} 127.0.0.1 {HOST_MASK}"
    ));
    Some(out)
}

// New contents get a new name: ndm only appends, and binding both lists leaves no gap.
fn name(slot: u8, rules: &[String]) -> String {
    let hash = rules
        .iter()
        .flat_map(|r| r.bytes())
        .fold(0x811c_9dc5u32, |h, b| {
            (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
        });
    format!("{}{hash:08x}", prefix(slot))
}

// No hash starts with `o`, so the names differ.
fn out_name(slot: u8, rules: &[String]) -> String {
    name(slot, rules).replacen(&prefix(slot), &format!("{}o", prefix(slot)), 1)
}

fn direction(name: &str) -> &'static str {
    if name.rsplit('_').next().is_some_and(|h| h.starts_with('o')) {
        "out"
    } else {
        "in"
    }
}

// Names in `show rc access-list <name>`, and whether each has its closing deny. Without a name, ndm
// logs errors.
fn lists(rc: &str) -> Vec<(&str, bool)> {
    let mut out: Vec<(&str, bool)> = Vec::new();
    for b in rc.split("acl:").skip(1) {
        let Some(name) = b.lines().next().map(str::trim) else {
            continue;
        };
        let deny = b.contains("action: deny");
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some(seen) => seen.1 |= deny,
            None => out.push((name, deny)),
        }
    }
    out
}

fn config_lists(config: &str) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut open = false;
    for line in super::clean(config).lines() {
        if let Some(name) = line.strip_prefix("access-list ") {
            out.push((name.trim().to_owned(), false));
            open = true;
        } else if !line.starts_with(' ') {
            open = false;
        } else if open
            && line.trim_start().starts_with("deny ")
            && let Some(last) = out.last_mut()
        {
            last.1 = true;
        }
    }
    out
}

// This slot's lists in ndm and whether each is complete, on tmpfs. Before each change this gets a
// superset, after it the exact lists.
mod ledger {
    #[cfg(not(test))]
    fn path(slot: u8, kind: &str) -> Option<std::path::PathBuf> {
        ermine_core::runtime_dir::directory(std::env::var_os("RUNTIME_DIRECTORY").as_deref())
            .ok()
            .map(|d| d.join(format!("ndm-{kind}-{slot}")))
    }
    #[cfg(test)]
    fn path(slot: u8, kind: &str) -> Option<std::path::PathBuf> {
        thread_local!(static DIR: Option<ermine_core::testing::TempDir> =
            ermine_core::testing::TempDir::new("ledger").ok());
        DIR.with(|d| d.as_ref().map(|d| d.join(format!("ndm-{kind}-{slot}"))))
    }

    fn read(slot: u8, kind: &str) -> Option<String> {
        std::fs::read_to_string(path(slot, kind)?).ok()
    }

    #[cfg(test)]
    thread_local!(pub(super) static FULL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

    fn write(slot: u8, kind: &str, text: &str) -> bool {
        #[cfg(test)]
        if FULL.get() {
            return false;
        }
        path(slot, kind)
            .is_some_and(|p| ermine_core::persist::write_runtime(&p, text.as_bytes()).is_ok())
    }

    fn clear(slot: u8, kind: &str) {
        if let Some(path) = path(slot, kind) {
            let _ = std::fs::remove_file(path);
        }
    }

    pub(super) fn nat(slot: u8) -> Option<(String, bool)> {
        let text = read(slot, "nat")?;
        let mut lines = text.lines();
        let id = lines.next()?;
        let key = lines.next()?;
        let ours = lines.next() != Some(USERS);
        (!id.is_empty() && id == boot()).then(|| (key.to_owned(), ours))
    }

    const USERS: &str = "user";

    pub(super) fn set_nat(slot: u8, key: &str, ours: bool) {
        let mark = if ours { "" } else { USERS };
        write(slot, "nat", &format!("{}\n{key}\n{mark}\n", boot()));
    }

    pub(super) fn clear_nat(slot: u8) {
        clear(slot, "nat");
    }

    fn boot() -> String {
        if cfg!(test) {
            "test".to_owned()
        } else {
            crate::boot_id()
        }
    }

    pub(super) fn load(slot: u8) -> Option<Vec<(String, bool)>> {
        parse(&read(slot, "acl")?, &boot())
    }

    pub(super) fn parse(text: &str, boot: &str) -> Option<Vec<(String, bool)>> {
        let mut lines = text.lines();
        if boot.is_empty() || lines.next()? != boot {
            return None;
        }
        Some(
            lines
                .filter_map(|l| l.split_once(' '))
                .map(|(name, done)| (name.to_owned(), done == "1"))
                .collect(),
        )
    }

    pub(super) fn save(slot: u8, lists: &[(String, bool)]) {
        let text: String = std::iter::once(boot())
            .chain(
                lists
                    .iter()
                    .map(|(name, done)| format!("{name} {}", u8::from(*done))),
            )
            .map(|l| l + "\n")
            .collect();
        // A stale one would hide a list for good; without one the running config is read.
        if !write(slot, "acl", &text) {
            clear(slot, "acl");
        }
    }
}

// This slot's lists: the ledger's, each wanted complete one read again by name, else one sweep of
// the running config.
fn present(
    r: &mut dyn Runner,
    slot: u8,
    want: &[(&str, &[String])],
) -> Result<Vec<(String, bool)>, String> {
    let prefix = prefix(slot);
    let Some(mut held) = ledger::load(slot) else {
        let mut found = config_lists(&r.run("show running-config")?);
        found.retain(|(name, _)| name.starts_with(&prefix));
        return Ok(found);
    };
    for entry in &mut held {
        if entry.1 && want.iter().any(|(name, _)| *name == entry.0) {
            let text = rc(r, &format!("access-list {}", entry.0))?;
            entry.1 = lists(&text).contains(&(entry.0.as_str(), true));
        }
    }
    Ok(held)
}

fn pending(present: &[(String, bool)], want: &[(&str, &[String])]) -> Vec<(String, bool)> {
    let mut out = present.to_vec();
    for &(name, _) in want {
        if !out.iter().any(|(n, _)| n == name) {
            out.push((name.to_owned(), false));
        }
    }
    out
}

fn bound(rc: &str) -> impl Iterator<Item = &str> {
    rc.lines()
        .filter_map(|l| l.trim().strip_prefix("acl:"))
        .map(str::trim)
}

// ndm logs an error for unbinding what is not bound.
fn drop_list(out: &mut Vec<String>, on_iface: &str, iface: &str, name: &str) {
    if bound(on_iface).any(|b| b == name) {
        out.push(format!(
            "interface {iface} no ip access-group {name} {}",
            direction(name)
        ));
    }
    out.push(format!("no access-list {name}"));
}

fn list_commands(
    present: &[(String, bool)],
    on_iface: &str,
    iface: &str,
    slot: u8,
    want: &[(&str, &[String])],
) -> Vec<String> {
    let prefix = prefix(slot);
    let mut out = Vec::new();
    for &(name, rules) in want {
        let mut rebuilt = false;
        if !present.iter().any(|(n, done)| n == name && *done) {
            if present.iter().any(|(n, _)| n == name) {
                drop_list(&mut out, on_iface, iface, name);
                rebuilt = true;
            }
            out.extend(rules.iter().map(|r| format!("access-list {name} {r}")));
        }
        if rebuilt || !bound(on_iface).any(|b| b == name) {
            out.push(format!(
                "interface {iface} ip access-group {name} {}",
                direction(name)
            ));
        }
    }
    for (old, _) in present {
        if old.starts_with(&prefix) && !want.iter().any(|(name, _)| name == old) {
            drop_list(&mut out, on_iface, iface, old);
        }
    }
    // A crashed instance's list still denies traffic.
    for old in bound(on_iface) {
        if old.starts_with(NAME) && !old.starts_with(&prefix) {
            drop_list(&mut out, on_iface, iface, old);
        }
    }
    out
}

fn rc(r: &mut dyn Runner, what: &str) -> Result<String, String> {
    match r.run(&format!("show rc {what}")) {
        Ok(text) => Ok(super::clean(&text)),
        Err(e)
            if e.contains("unable to find")
                || e.contains("access list found")
                || super::no_such_command(&e) =>
        {
            Ok(String::new())
        }
        Err(e) => Err(e),
    }
}

fn group(r: &mut dyn Runner, iface: &str) -> Result<String, String> {
    rc(r, &format!("interface {iface} ip access-group"))
}

fn has_nat(rc: &str, iface: &str) -> bool {
    rc.lines()
        .filter_map(|l| l.trim().strip_prefix("interface:"))
        .any(|i| i.trim() == iface)
}

fn run_all(r: &mut dyn Runner, commands: Vec<String>) -> Result<(), String> {
    for c in commands {
        if c.contains(" no ip access-group ") {
            let _ = r.run(&c);
        } else if let Some(name) = c.strip_prefix("no access-list ") {
            // ndm refuses a list that it does not have.
            if let Err(e) = r.run(&c)
                && (super::no_such_command(&e)
                    || !lists(&rc(r, &format!("access-list {name}"))?).is_empty())
            {
                return Err(e);
            }
        } else {
            r.run(&c)?;
        }
    }
    Ok(())
}

// "{iface} {v4} {mask} {ifindex}"; an unreadable ifindex is 0 and matches any.
fn same_key(held: &str, want: &str) -> bool {
    match (held.rsplit_once(' '), want.rsplit_once(' ')) {
        (Some((ha, hi)), Some((wa, wi))) => ha == wa && (hi == wi || hi == "0" || wi == "0"),
        _ => held == want,
    }
}

// ndm reads the subnet from the first address once, when `ip nat` is set: a new key sets it again.
// `ours`: ermine set it; the user's is never removed.
fn nat_commands(
    present: bool,
    want: Option<&str>,
    held: Option<&str>,
    ours: bool,
    iface: &str,
) -> Vec<String> {
    let Some(want) = want else {
        return if present && ours {
            vec![format!("no ip nat {iface}")]
        } else {
            Vec::new()
        };
    };
    if present && held.is_some_and(|h| same_key(h, want)) {
        return Vec::new();
    }
    let v4 = want.split(' ').nth(1).unwrap_or_default();
    let mut out = vec![format!(
        "{} {} {v4}",
        super::helper::TAILNET_FIRST,
        iface.to_ascii_lowercase()
    )];
    if present {
        out.push(format!("no ip nat {iface}"));
    }
    out.push(format!("ip nat {iface}"));
    out
}

#[cfg(test)]
thread_local! {
    static TEST_IFINDEX: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

fn ifindex(iface: &str) -> String {
    #[cfg(test)]
    {
        let _ = iface;
        TEST_IFINDEX.with(std::cell::Cell::get).to_string()
    }
    #[cfg(not(test))]
    std::fs::read_to_string(format!(
        "/sys/class/net/{}/ifindex",
        iface.to_ascii_lowercase()
    ))
    .map_or_else(|_| "0".to_owned(), |s| s.trim().to_owned())
}

fn reconcile(
    r: &mut dyn Runner,
    iface: &str,
    v4: Ipv4Addr,
    f: &Forwarding,
    slot: u8,
    acl: bool,
) -> Result<(), String> {
    // A failed `ip nat` must not keep the filter on an old node address.
    let nat = reconcile_nat(r, iface, v4, f, slot);
    let lists: Vec<(String, Vec<String>)> = if acl {
        let rules = rules(v4, f);
        let into = out_rules(f).map(|rules| (out_name(slot, &rules), rules));
        std::iter::once((name(slot, &rules), rules))
            .chain(into)
            .collect()
    } else {
        Vec::new()
    };
    let want: Vec<(&str, &[String])> = lists
        .iter()
        .map(|(name, rules)| (name.as_str(), rules.as_slice()))
        .collect();
    let on_iface = group(r, iface)?;
    let held = present(r, slot, &want)?;
    let commands = list_commands(&held, &on_iface, iface, slot, &want);
    ledger::save(slot, &pending(&held, &want));
    let done: Vec<(String, bool)> = want.iter().map(|(n, _)| ((*n).to_owned(), true)).collect();
    let lists = match run_all(r, commands).inspect(|()| ledger::save(slot, &done)) {
        Err(e) if super::no_such_command(&e) => {
            set_no_lists();
            tracing::warn!(
                "keenetic: no access lists in ndm, ermine's chains filter {iface} alone"
            );
            Ok(())
        }
        other => other,
    };
    nat.and(lists)
}

fn reconcile_nat(
    r: &mut dyn Runner,
    iface: &str,
    v4: Ipv4Addr,
    f: &Forwarding,
    slot: u8,
) -> Result<(), String> {
    let want = snat(f, slot).then(|| format!("{iface} {v4} {SUBNET_MASK} {}", ifindex(iface)));
    let (held, was_ours) = ledger::nat(slot).unzip();
    let was_ours = was_ours.unwrap_or(false);
    if want.is_none() && !was_ours {
        ledger::clear_nat(slot);
        return Ok(());
    }
    let nat = has_nat(&rc(r, "ip nat")?, iface);
    let commands = nat_commands(nat, want.as_deref(), held.as_deref(), was_ours, iface);
    let ours = !nat || was_ours;
    for c in &commands {
        r.run(c)?;
    }
    let Some(key) = &want else {
        ledger::clear_nat(slot);
        return Ok(());
    };
    // Without commands, still store an ifindex that is now readable.
    if !commands.is_empty() || held.as_ref().is_some_and(|held| key != held) && !key.ends_with(" 0")
    {
        ledger::set_nat(slot, key, ours);
    }
    Ok(())
}

pub(super) fn apply(r: &mut dyn Runner, iface: &str, v4: Ipv4Addr) -> Result<(), String> {
    FORWARDING.get().map_or(Ok(()), |f| {
        let f = Forwarding {
            lan: ermine_core::small::lock(&LAN).clone(),
            ..f.clone()
        };
        reconcile(r, iface, v4, &f, ermine_core::instance::slot(), !no_lists())
    })
}

pub(super) fn remove(r: &mut dyn Runner, iface: &str) -> Result<(), String> {
    let slot = ermine_core::instance::slot();
    if ledger::nat(slot).is_some_and(|(_, ours)| ours) && has_nat(&rc(r, "ip nat")?, iface) {
        r.run(&format!("no ip nat {iface}"))?;
    }
    ledger::clear_nat(slot);
    let on_iface = group(r, iface)?;
    let held = present(r, slot, &[])?;
    let commands = list_commands(&held, &on_iface, iface, slot, &[]);
    run_all(r, commands).inspect(|()| ledger::save(slot, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 6);

    fn set_test_ifindex(n: u32) {
        TEST_IFINDEX.with(|c| c.set(n));
    }

    #[derive(Default)]
    struct Fake {
        nat: String,
        lists: String,
        group: String,
        ran: Vec<String>,
        reads: Vec<String>,
    }
    impl Runner for Fake {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            if cmd.starts_with("show ") {
                self.reads.push(cmd.to_owned());
            }
            Ok(match cmd {
                "show rc ip nat" => self.nat.clone(),
                "show rc access-list" => panic!("the unnamed read logs ndm errors"),
                "show running-config" => self.lists.clone(),
                c if c.starts_with("show rc access-list ") => {
                    let name = &c["show rc access-list ".len()..];
                    match config_lists(&self.lists)
                        .into_iter()
                        .find(|(n, _)| n == name)
                    {
                        Some((n, deny)) => acl(&n, deny),
                        None => return Err(format!("no \"{name}\" access list found")),
                    }
                }
                c if c.starts_with("show rc interface") => self.group.clone(),
                _ => {
                    self.ran.push(cmd.to_owned());
                    String::new()
                }
            })
        }
    }

    fn routes() -> Forwarding {
        Forwarding {
            exit: false,
            advertised: vec![
                "192.168.1.7/24".parse().unwrap(),
                "fd00::/64".parse().unwrap(),
            ],
            snat: true,
            lan: Vec::new(),
        }
    }
    fn exit() -> Forwarding {
        Forwarding {
            exit: true,
            advertised: Vec::new(),
            snat: true,
            lan: Vec::new(),
        }
    }
    fn group(name: &str, direction: &str) -> String {
        format!("config, name = access-group:\n acl: {name}\n direction: {direction}\n")
    }
    fn cfg(name: &str, deny: bool) -> String {
        let end = if deny {
            "    deny ip 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0\n"
        } else {
            ""
        };
        format!(
            "access-list {name}\n    permit ip 0.0.0.0 0.0.0.0 10.0.0.1 255.255.255.255\n{end}!\n"
        )
    }
    fn held(lists: &[(&str, bool)]) -> Vec<(String, bool)> {
        lists.iter().map(|&(n, d)| (n.to_owned(), d)).collect()
    }
    fn acl(name: &str, deny: bool) -> String {
        let end = if deny { "action: deny\n" } else { "" };
        format!("config, name = access-list:\n acl: {name}\n action: permit\n {end}")
    }

    #[test]
    fn a_crashed_slots_list_on_this_interface_goes_and_others_stay() {
        let mut ndm = Fake {
            lists: cfg("_ERMINE0_aa", true) + &cfg("_ERMINE2_bb", true),
            group: "config, name = access-group:\n acl: _ERMINE0_aa\n direction: in\n".to_owned(),
            ..Fake::default()
        };
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 1, false).unwrap();
        assert_eq!(
            ndm.ran,
            [
                "interface OpkgTun0 no ip access-group _ERMINE0_aa in",
                "no access-list _ERMINE0_aa"
            ]
        );
    }

    #[test]
    fn snat_comes_after_the_tailnet_address_is_first() {
        let mut ndm = Fake {
            nat: "config, name = nat:\n interface: Home\n".to_owned(),
            ..Fake::default()
        };
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        assert_eq!(
            ndm.ran,
            [
                "ermine tailnet-first opkgtun0 100.64.0.6",
                "ip nat OpkgTun0"
            ]
        );
    }

    #[test]
    fn ip_nat_without_a_ledger_is_set_once() {
        let mut ndm = Fake {
            nat: "config, name = nat:\n interface: OpkgTun0\n".to_owned(),
            ..Fake::default()
        };
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        assert_eq!(
            ndm.ran[1..],
            [
                "no ip nat OpkgTun0".to_owned(),
                "ip nat OpkgTun0".to_owned()
            ]
        );
        ndm.ran.clear();
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        assert_eq!(ndm.ran, [""; 0]);
    }

    #[test]
    fn a_recreated_tunnel_or_a_new_first_address_sets_ip_nat_again() {
        set_test_ifindex(4);
        let mut ndm = Fake::default();
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        ndm.nat = "config, name = nat:\n interface: OpkgTun0\n".to_owned();
        for (ifindex, last) in [(9, 6), (9, 7)] {
            set_test_ifindex(ifindex);
            let address = Ipv4Addr::new(100, 64, 0, last);
            ndm.ran.clear();
            reconcile(&mut ndm, "OpkgTun0", address, &exit(), 0, false).unwrap();
            assert_eq!(
                ndm.ran,
                [
                    format!("ermine tailnet-first opkgtun0 {address}").as_str(),
                    "no ip nat OpkgTun0",
                    "ip nat OpkgTun0"
                ]
            );
            ndm.ran.clear();
            reconcile(&mut ndm, "OpkgTun0", address, &exit(), 0, false).unwrap();
            assert_eq!(ndm.ran, [""; 0]);
        }
    }

    #[test]
    fn an_unreadable_ifindex_does_not_toggle_ip_nat() {
        set_test_ifindex(5);
        let mut ndm = Fake::default();
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        ndm.nat = "config, name = nat:\n interface: OpkgTun0\n".to_owned();
        ndm.ran.clear();
        for n in [0, 5, 0] {
            set_test_ifindex(n);
            reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
            assert_eq!(ndm.ran, [""; 0], "ifindex {n}");
        }
    }

    #[test]
    fn a_readable_ifindex_replaces_an_unreadable_one_in_the_ledger() {
        set_test_ifindex(0);
        let mut ndm = Fake::default();
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        ndm.nat = "config, name = nat:\n interface: OpkgTun0\n".to_owned();
        ndm.ran.clear();
        set_test_ifindex(5);
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        assert_eq!(ndm.ran, [""; 0]);

        set_test_ifindex(9);
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        assert!(
            ndm.ran.iter().any(|c| c == "ip nat OpkgTun0"),
            "{:?}",
            ndm.ran
        );
    }

    #[test]
    fn a_retry_after_a_failure_changes_nothing() {
        struct Once(Fake, bool);
        impl Runner for Once {
            fn tunnel_gone(&mut self) -> Result<bool, String> {
                Ok(false)
            }
            fn run(&mut self, cmd: &str) -> Result<String, String> {
                if cmd.starts_with("interface ") && std::mem::take(&mut self.1) {
                    return Err("busy".to_owned());
                }
                self.0.run(cmd)
            }
        }
        let mut ndm = Once(Fake::default(), false);
        reconcile(&mut ndm, "OpkgTun0", V4, &routes(), 0, true).unwrap();
        ndm.0.nat = "config, name = nat:\n interface: OpkgTun0\n".to_owned();
        ndm.0.group = group(&name(0, &rules(V4, &routes())), "in");
        ndm.0.ran.clear();
        ndm.1 = true;
        let other = Forwarding {
            advertised: vec!["10.0.0.0/8".parse().unwrap()],
            ..routes()
        };
        assert!(reconcile(&mut ndm, "OpkgTun0", V4, &other, 0, true).is_err());
        ndm.0.ran.clear();
        reconcile(&mut ndm, "OpkgTun0", V4, &other, 0, true).unwrap();
        assert!(!ndm.0.ran.iter().any(|c| c.contains("ip nat")));
        assert!(!ndm.0.ran.iter().any(|c| c.contains("tailnet-first")));
    }

    #[test]
    fn removal_forgets_the_snat() {
        let mut ndm = Fake::default();
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        remove(&mut ndm, "OpkgTun0").unwrap();
        ndm.nat = "config, name = nat:\n interface: OpkgTun0\n".to_owned();
        ndm.ran.clear();
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        assert_eq!(ndm.ran.last().map(String::as_str), Some("ip nat OpkgTun0"));
    }

    #[test]
    fn a_firmware_without_access_lists_keeps_its_snat() {
        let mut fake = Fake::default();
        let mut ndm = crate::Script(|cmd| {
            if cmd.starts_with("access-list ") {
                return Err("no such command: access-list".to_owned());
            }
            fake.run(cmd)
        });
        reconcile(&mut ndm, "OpkgTun0", V4, &routes(), 0, true).unwrap();
        assert!(no_lists());
        assert!(fake.ran.iter().any(|c| c == "ip nat OpkgTun0"));
    }

    #[test]
    fn an_exit_node_binds_its_list_too() {
        let f = Forwarding {
            exit: true,
            advertised: vec!["192.168.3.0/24".parse().unwrap()],
            snat: true,
            lan: Vec::new(),
        };
        let mut ndm = Fake::default();
        reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, true).unwrap();
        let name = name(0, &rules(V4, &f));
        assert!(ndm.ran.contains(&format!(
            "access-list {name} permit ip 0.0.0.0 0.0.0.0 192.168.3.0 255.255.255.0"
        )));
        assert_eq!(
            ndm.ran.last(),
            Some(&format!("interface OpkgTun0 ip access-group {name} in"))
        );
    }

    #[test]
    fn other_slots_keep_ermines_nat_and_a_host_address() {
        assert!(!snat(&exit(), 1));
        let mut ndm = Fake::default();
        reconcile(&mut ndm, "OpkgTun1", V4, &exit(), 1, false).unwrap();
        assert_eq!(ndm.ran, [""; 0]);
    }

    #[test]
    fn only_ipv4_routes_with_snat_and_an_exit_need_ip_nat() {
        let f = Forwarding {
            snat: false,
            ..routes()
        };
        assert!(!snat(&f, 0));
        let mut ndm = Fake {
            nat: "interface: OpkgTun0\n".to_owned(),
            ..Fake::default()
        };
        reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, false).unwrap();
        assert_eq!(ndm.ran, [""; 0]);
        ledger::set_nat(0, "OpkgTun0 100.64.0.6 255.192.0.0 0", true);
        reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, false).unwrap();
        assert_eq!(ndm.ran, ["no ip nat OpkgTun0"]);
        assert_eq!(ledger::nat(0), None);
        assert!(snat(&Forwarding { exit: true, ..f }, 0));
        // Only IPv6 is forwarded.
        let f = Forwarding {
            advertised: vec!["fd00::/64".parse().unwrap()],
            ..routes()
        };
        assert!(!snat(&f, 0) && snat(&routes(), 0));
    }

    #[test]
    fn the_users_ip_nat_is_never_removed() {
        let there = "config, name = nat:\n interface: OpkgTun0\n";
        let mut ndm = Fake {
            nat: there.to_owned(),
            ..Fake::default()
        };
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        assert_eq!(ndm.ran.last().map(String::as_str), Some("ip nat OpkgTun0"));
        assert_eq!(ledger::nat(0).map(|(_, ours)| ours), Some(false));
        let other = Ipv4Addr::new(100, 64, 0, 7);
        reconcile(&mut ndm, "OpkgTun0", other, &exit(), 0, false).unwrap();
        assert_eq!(ledger::nat(0).map(|(_, ours)| ours), Some(false));
        ndm.ran.clear();
        remove(&mut ndm, "OpkgTun0").unwrap();
        assert_eq!(ndm.ran, [""; 0]);
        assert_eq!(ledger::nat(0), None);
        let mut ndm = Fake::default();
        reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, false).unwrap();
        assert_eq!(ledger::nat(0).map(|(_, ours)| ours), Some(true));
        ndm.nat = there.to_owned();
        ndm.ran.clear();
        remove(&mut ndm, "OpkgTun0").unwrap();
        assert_eq!(ndm.ran, ["no ip nat OpkgTun0"]);
    }

    #[test]
    fn a_failed_ip_nat_does_not_hold_back_the_lists() {
        let mut fake = Fake::default();
        let mut ndm = crate::Script(|cmd| {
            if cmd.contains("tailnet-first") {
                return Err("opkgtun0 has no 100.64.0.6/10 from ndm".to_owned());
            }
            fake.run(cmd)
        });
        let result = reconcile(&mut ndm, "OpkgTun0", V4, &exit(), 0, true);
        assert!(result.is_err_and(|e| e.contains("from ndm")));
        let bound = format!(
            "interface OpkgTun0 ip access-group {} in",
            name(0, &rules(V4, &exit()))
        );
        assert!(fake.ran.contains(&bound), "{:?}", fake.ran);
        assert!(!fake.ran.iter().any(|c| c.contains("ip nat")));
    }

    #[test]
    fn a_list_permits_what_is_ours_and_denies_the_rest_or_the_tailnet() {
        let all = "deny ip 0.0.0.0 0.0.0.0 0.0.0.0 0.0.0.0";
        let tailnet = "deny ip 0.0.0.0 0.0.0.0 100.64.0.0 255.192.0.0";
        for (exit, end) in [(false, all), (true, tailnet)] {
            let f = Forwarding { exit, ..routes() };
            assert_eq!(
                rules(V4, &f),
                [
                    "permit ip 0.0.0.0 0.0.0.0 100.64.0.6 255.255.255.255",
                    "permit ip 0.0.0.0 0.0.0.0 100.100.100.100 255.255.255.255",
                    "permit ip 0.0.0.0 0.0.0.0 192.168.1.0 255.255.255.0",
                    end,
                ]
            );
        }
        assert_eq!(rules(V4, &exit()).last().map(String::as_str), Some(tailnet));
    }

    #[test]
    fn a_new_list_is_bound_before_the_old_one_goes() {
        let rules = rules(V4, &routes());
        let new = name(0, &rules);
        let on = group("_ERMINE0_dead", "in");
        let ran = list_commands(
            &held(&[("_ERMINE0_dead", true)]),
            &on,
            "OpkgTun0",
            0,
            &[(&new, &rules)],
        );
        let bind = format!("interface OpkgTun0 ip access-group {new} in");
        let at = |c: &str| ran.iter().position(|r| r == c).unwrap();
        assert!(at(&bind) < at("interface OpkgTun0 no ip access-group _ERMINE0_dead in"));
        assert!(
            ran.last()
                .is_some_and(|c| c == "no access-list _ERMINE0_dead")
        );
        assert!(!ran.iter().any(|c| c.contains("_WEBADMIN")));
    }

    #[test]
    fn a_list_is_built_and_bound_only_as_needed() {
        let rules = rules(V4, &routes());
        let new = name(0, &rules);
        let bind = format!("interface OpkgTun0 ip access-group {new} in");
        let unbind = format!("interface OpkgTun0 no ip access-group {new} in");
        let run = |done: bool, on: &str| {
            let present = held(&[(&new, done)]);
            list_commands(&present, on, "OpkgTun0", 0, &[(&new, &rules)])
        };
        let on = group(&new, "in");
        assert_eq!(run(true, &on), [""; 0]);
        assert_eq!(run(true, ""), std::slice::from_ref(&bind));
        let mut rebuilt = vec![format!("no access-list {new}")];
        rebuilt.extend(rules.iter().map(|r| format!("access-list {new} {r}")));
        rebuilt.push(bind);
        assert_eq!(run(false, ""), rebuilt);
        // Removing the list removed its binding, so bind it again.
        rebuilt.insert(0, unbind);
        assert_eq!(run(false, &on), rebuilt);
    }

    #[test]
    fn masqueraded_sources_get_an_out_list() {
        let f = Forwarding {
            lan: vec![
                "192.168.1.1/24".parse().unwrap(),
                "fd00::/64".parse().unwrap(),
            ],
            ..exit()
        };
        let out = out_rules(&f).unwrap();
        assert_eq!(
            out,
            [
                "permit ip 192.168.1.0 255.255.255.0 0.0.0.0 0.0.0.0",
                "deny ip 127.0.0.1 255.255.255.255 127.0.0.1 255.255.255.255",
            ]
        );
        assert_eq!(out_rules(&exit()), None);
        let more = Forwarding {
            lan: vec![
                "192.168.1.0/24".parse().unwrap(),
                "10.9.0.0/16".parse().unwrap(),
            ],
            ..exit()
        };
        let more = out_rules(&more).unwrap();
        assert_ne!(out_name(0, &more), out_name(0, &out));
        let mut ndm = Fake::default();
        reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, true).unwrap();
        let into = out_name(0, &out);
        assert!(into.starts_with("_ERMINE0_o") && direction(&into) == "out");
        assert_eq!(direction(&name(0, &out)), "in");
        assert!(ndm.ran.contains(&format!("access-list {into} {}", out[0])));
        assert!(
            ndm.ran
                .contains(&format!("interface OpkgTun0 ip access-group {into} out"))
        );
        assert_eq!(
            list_commands(
                &held(&[(&into, true)]),
                &group(&into, "out"),
                "OpkgTun0",
                0,
                &[]
            ),
            [
                format!("interface OpkgTun0 no ip access-group {into} out"),
                format!("no access-list {into}"),
            ]
        );
    }

    #[test]
    fn removal_takes_our_lists_and_unbinds_only_bound_ones() {
        let rc = held(&[
            ("_ERMINE0_aa", true),
            ("_ERMINE0_bb", false),
            ("_ERMINE1_cc", true),
        ]);
        // ndm logs an error for each unbind of an unbound list.
        assert_eq!(
            list_commands(&rc, &group("_ERMINE0_aa", "in"), "OpkgTun0", 0, &[]),
            [
                "interface OpkgTun0 no ip access-group _ERMINE0_aa in",
                "no access-list _ERMINE0_aa",
                "no access-list _ERMINE0_bb",
            ]
        );
    }

    #[test]
    fn removal_clears_nat_and_lists() {
        let ours = format!("{}aa", prefix(ermine_core::instance::slot()));
        let mut ndm = Fake {
            nat: "config, name = nat:\n interface: OpkgTun0\n".to_owned(),
            lists: cfg(&ours, true),
            group: group(&ours, "in"),
            ..Fake::default()
        };
        ledger::set_nat(
            ermine_core::instance::slot(),
            "OpkgTun0 100.64.0.6 255.192.0.0 0",
            true,
        );
        remove(&mut ndm, "OpkgTun0").unwrap();
        assert_eq!(ndm.ran.len(), 3);
        assert_eq!(ndm.ran[0], "no ip nat OpkgTun0");
    }

    // ndm prints the list, then a block per rule naming it again.
    #[test]
    fn a_list_named_in_each_rule_block_is_removed_once() {
        let name = format!("{}663cba0c", prefix(ermine_core::instance::slot()));
        let rule = |action: &str| {
            format!(
                "           config, name = access-list: \n                  acl: {name}\n                index: 49ee3a45\n               action: {action}\n             protocol: ip\n\n"
            )
        };
        let mut lists = format!(
            "           config, name = access-list: \n                  acl: {name}\n\n               config, name = permit: \n                   action: permit\n\n"
        );
        lists.push_str(&rule("permit"));
        lists.push_str(&rule("permit"));
        lists.push_str(&rule("deny"));
        assert_eq!(super::lists(&lists), [(name.as_str(), true)]);
        let mut ndm = Fake {
            lists: cfg(&name, true),
            group: group(&name, "in"),
            ..Fake::default()
        };
        remove(&mut ndm, "OpkgTun0").unwrap();
        assert_eq!(
            ndm.ran,
            [
                format!("interface OpkgTun0 no ip access-group {name} in"),
                format!("no access-list {name}")
            ]
        );
    }

    #[test]
    fn the_sweep_reads_lists_from_the_running_config() {
        let config = "access-list _WEBADMIN_GigabitEthernet1\n!\naccess-list _ERMINE0_aa\n    permit ip 0.0.0.0 0.0.0.0 100.64.0.48 255.255.255.255\n    deny ip 0.0.0.0 0.0.0.0 100.64.0.0 255.192.0.0\n!\naccess-list _ERMINE0_bb\n    permit ip 0.0.0.0 0.0.0.0 10.0.0.1 255.255.255.255\ninterface OpkgTun0\n    ip access-group _ERMINE0_aa in\n    deny x\n";
        assert_eq!(
            config_lists(config),
            held(&[
                ("_WEBADMIN_GigabitEthernet1", false),
                ("_ERMINE0_aa", true),
                ("_ERMINE0_bb", false)
            ])
        );
    }

    #[test]
    fn a_ledger_of_another_boot_is_not_used() {
        let text = "boot-a\n_ERMINE0_aa 1\n_ERMINE0_bb 0\n";
        assert_eq!(
            ledger::parse(text, "boot-a"),
            Some(held(&[("_ERMINE0_aa", true), ("_ERMINE0_bb", false)]))
        );
        assert_eq!(ledger::parse(text, "boot-b"), None);
        assert_eq!(ledger::parse(text, ""), None);
    }

    #[test]
    fn restarts_read_only_their_own_lists_by_name() {
        let f = routes();
        let name = name(0, &rules(V4, &f));
        let mut ndm = Fake {
            lists: cfg("_ERMINE0_old", true) + &cfg("_WEBADMIN_GigabitEthernet1", false),
            ..Fake::default()
        };
        reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, true).unwrap();
        assert!(ndm.reads.contains(&"show running-config".to_owned()));
        assert!(ndm.ran.contains(&"no access-list _ERMINE0_old".to_owned()));
        assert!(!ndm.ran.iter().any(|c| c.contains("_WEBADMIN")));

        let mut ndm = Fake {
            lists: cfg(&name, true),
            group: group(&name, "in"),
            ..Fake::default()
        };
        reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, true).unwrap();
        assert_eq!(
            ndm.reads,
            [
                "show rc ip nat".to_owned(),
                "show rc interface OpkgTun0 ip access-group".to_owned(),
                format!("show rc access-list {name}"),
            ]
        );
        assert!(!ndm.ran.iter().any(|c| c.contains("ip access-group")));
        assert!(!ndm.ran.iter().any(|c| c.starts_with("access-list ")));

        remove(&mut ndm, "OpkgTun0").unwrap();
        assert!(!ndm.reads.iter().any(|c| c == "show running-config"));
        assert_eq!(ndm.ran.last(), Some(&format!("no access-list {name}")));
        assert_eq!(ledger::load(0), Some(Vec::new()));
    }

    #[test]
    fn a_list_made_while_the_ledger_cannot_be_written_is_removed_later() {
        let nets = ["10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"];
        let steps = nets.map(|net| {
            let f = Forwarding {
                advertised: vec![net.parse().unwrap()],
                ..routes()
            };
            let name = name(0, &rules(V4, &f));
            (f, name)
        });
        let mut before = String::new();
        for (i, (f, name)) in steps.iter().enumerate() {
            let mut ndm = Fake {
                lists: cfg(&before, true),
                group: group(&before, "in"),
                ..Fake::default()
            };
            ledger::FULL.set(i == 1);
            reconcile(&mut ndm, "OpkgTun0", V4, f, 0, true).unwrap();
            if i > 0 {
                assert_eq!(ndm.ran.last(), Some(&format!("no access-list {before}")));
            }
            before.clone_from(name);
        }
        assert_eq!(ledger::load(0), Some(held(&[(&before, true)])));
    }

    #[test]
    fn a_list_the_web_ui_deleted_is_built_again() {
        let f = routes();
        let rules = rules(V4, &f);
        let name = name(0, &rules);
        ledger::save(0, &held(&[(&name, true)]));
        let mut ndm = Fake::default();
        reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, true).unwrap();
        assert!(
            ndm.ran
                .contains(&format!("access-list {name} {}", rules[0]))
        );
        assert_eq!(ledger::load(0), Some(held(&[(&name, true)])));
    }

    #[test]
    fn a_failed_run_leaves_a_ledger_of_all_it_may_have_made() {
        let f = routes();
        let name = name(0, &rules(V4, &f));
        let mut fake = Fake {
            lists: cfg("_ERMINE0_old", true),
            ..Fake::default()
        };
        let mut ndm = crate::Script(|cmd| {
            if cmd.starts_with("access-list ") && cmd.contains(" deny ") {
                return Err("timed out".to_owned());
            }
            fake.run(cmd)
        });
        assert!(reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, true).is_err());
        assert_eq!(
            ledger::load(0),
            Some(held(&[("_ERMINE0_old", true), (&name, false)]))
        );
    }

    // ndm refuses to remove a missing list: reading it back decides.
    fn strict(mut fake: Fake) -> crate::Script<impl FnMut(&str) -> Result<String, String>> {
        crate::Script(move |cmd| {
            if cmd.starts_with("no access-list ") {
                return Err("unable to remove".to_owned());
            }
            fake.run(cmd)
        })
    }

    #[test]
    fn a_ledger_entry_ndm_no_longer_has_is_dropped() {
        let f = routes();
        let name = name(0, &rules(V4, &f));
        ledger::save(0, &held(&[("_ERMINE0_old", true)]));
        let mut ndm = strict(Fake::default());
        reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, true).unwrap();
        assert_eq!(ledger::load(0), Some(held(&[(&name, true)])));
    }

    #[test]
    fn a_refused_removal_of_a_list_that_exists_still_fails() {
        let f = routes();
        ledger::save(0, &held(&[("_ERMINE0_old", true)]));
        let mut ndm = strict(Fake {
            lists: cfg("_ERMINE0_old", true),
            ..Fake::default()
        });
        assert!(reconcile(&mut ndm, "OpkgTun0", V4, &f, 0, true).is_err());
    }
}
