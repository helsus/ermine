//! Write-ahead intents for helper-owned kernel state. Storage is volatile.
use crate::firewall::Desired;
use crate::netlink::{self, IfName, Op};
use ermine_core::{helper::MAX_FRAME, persist, wire};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

static SERIAL: Mutex<()> = Mutex::new(());
static STATE: Mutex<Option<State>> = Mutex::new(None);
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Intents {
    ops: Vec<Op>,
    links: Vec<(u32, IfName)>,
    sysctls: Vec<(String, String, u8)>,
    firewall: Vec<(String, Desired)>,
    exits: Vec<u32>,
    dns: bool,
    // The manager may hold our config on the main interface: in its own file beside the ledger.
    #[serde(skip)]
    config: bool,
    // The manager's NAT marks of a failed pass, IPv4 then IPv6: their rules may be gone.
    marks: [Vec<u32>; 2],
    // Instance slots that wrote here: name-server lines and chain names follow from the slot.
    slots: Vec<u8>,
}
impl Intents {
    fn base_empty(&self) -> bool {
        self.ops.is_empty()
            && self.links.is_empty()
            && self.sysctls.is_empty()
            && self.firewall.is_empty()
            && self.exits.is_empty()
            && !self.dns
            && self.marks.iter().all(Vec::is_empty)
    }
}
const HEADER: &str = "ermine-ledger 5\n";
struct State {
    path: PathBuf,
    interface: String,
    intents: Intents,
    _lock: File,
    _namespace: ermine_core::runtime_dir::Namespace,
}
pub(crate) fn serial() -> MutexGuard<'static, ()> {
    ermine_core::small::lock(&SERIAL)
}
fn state() -> MutexGuard<'static, Option<State>> {
    ermine_core::small::lock(&STATE)
}
impl State {
    fn write(&self) -> io::Result<()> {
        let bytes = (!self.intents.base_empty()).then(|| {
            let mut bytes = format!("{HEADER}iface {}\n", self.interface).into_bytes();
            bytes.extend_from_slice(&wire::encode(&self.intents));
            bytes
        });
        store(&self.path, bytes.as_deref())
    }
}
fn config_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".ndm");
    PathBuf::from(name)
}
fn store(path: &Path, bytes: Option<&[u8]>) -> io::Result<()> {
    let Some(bytes) = bytes else {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        };
    };
    persist::write_ledger(path, bytes)
}

pub fn open(path: &Path, interface: &str) -> io::Result<()> {
    let namespace = ermine_core::runtime_dir::Namespace::current()?;
    let path = ermine_core::runtime_dir::namespaced(path, &namespace)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock = ermine_core::runtime_dir::lock_while(Path::new(&lock_name), || true)?;
    let mut intents = Intents::default();
    match persist::read_owned(&path, MAX_FRAME) {
        Ok(bytes) => intents = decode(&bytes, interface)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    match persist::read_owned(&config_path(&path), MAX_FRAME) {
        Ok(bytes) if bytes == interface.as_bytes() => intents.config = true,
        Ok(_) => {
            return Err(io::Error::other(format!(
                "{} belongs to another interface",
                config_path(&path).display()
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let loaded = State {
        path,
        interface: interface.to_owned(),
        intents,
        _lock: lock,
        _namespace: namespace,
    };
    if loaded.intents.base_empty() {
        loaded.write()?;
    }
    *state() = Some(loaded);
    Ok(())
}
fn decode(bytes: &[u8], interface: &str) -> io::Result<Intents> {
    let body = bytes
        .strip_prefix(format!("{HEADER}iface {interface}\n").as_bytes())
        .ok_or_else(|| io::Error::other("invalid helper ledger"))?;
    wire::decode(body)
}
pub(crate) fn inverse(op: Op) -> Option<Op> {
    Some(match op {
        Op::AddAddress { prefix, ifindex } => Op::DelAddress { prefix, ifindex },
        Op::RouteReplace { prefix, ifindex } => Op::RouteDeleteTable {
            prefix,
            ifindex,
            table: netlink::tunnel_table(prefix),
        },
        Op::RouteReplaceTable {
            prefix,
            ifindex,
            table,
        }
        | Op::RouteReplaceFrom {
            prefix,
            ifindex,
            table,
            ..
        }
        | Op::RouteReplaceVia {
            prefix,
            ifindex,
            table,
            ..
        } => Op::RouteDeleteTable {
            prefix,
            ifindex,
            table,
        },
        Op::SpecialAdd(s) => Op::SpecialDelete(s),
        Op::RuleAdd(r) => Op::RuleDel(r),
        _ => return None,
    })
}
fn update(change: impl FnOnce(&mut Intents)) -> io::Result<()> {
    let mut held = state();
    let Some(state) = held.as_mut() else {
        return Ok(());
    };
    let before = state.intents.clone();
    change(&mut state.intents);
    if state.intents == before {
        return Ok(());
    }
    if let Err(error) = state.write() {
        state.intents = before;
        return Err(error);
    }
    Ok(())
}
pub(crate) fn prepare(ops: &[Op]) -> io::Result<Vec<Op>> {
    let mut fresh = Vec::new();
    let mut links = Vec::new();
    let mut gone = Vec::new();
    if state().is_some() {
        for op in ops.iter().copied().filter_map(inverse) {
            if let Some(index) = device_index(op)
                && !links.iter().any(|(seen, _)| *seen == index)
            {
                let name = netlink::interface_name(index)?.ok_or(io::ErrorKind::NotFound)?;
                links.push((index, name));
            }
        }
    }
    // A new link: look up the recorded ones again. What was on a gone or renamed link is not ours
    // to undo, but the tunnel's records stay.
    if let Some(state) = state().as_ref()
        && links.iter().any(|link| !state.intents.links.contains(link))
    {
        for &(index, name) in &state.intents.links {
            if netlink::interface_name(index)? == Some(name) {
                continue;
            }
            if name.bytes() != state.interface.as_bytes() {
                gone.push(index);
            } else if links.iter().any(|link| link.0 == index) {
                return Err(io::Error::other("cleanup interface identity changed"));
            }
        }
    }
    update(|intents| {
        intents
            .ops
            .retain(|op| device_index(*op).is_none_or(|index| !gone.contains(&index)));
        intents.links.retain(|link| !gone.contains(&link.0));
        crate::adopt(&mut intents.links, links);
        for &op in ops {
            if let Some(undo) = inverse(op)
                && !intents.ops.contains(&undo)
            {
                intents.ops.push(undo);
                fresh.push(undo);
            }
        }
    })?;
    Ok(fresh)
}
pub(crate) fn accepted(ops: &[Op]) -> io::Result<()> {
    update(|intents| {
        intents.ops.retain(|undo| {
            !ops.iter().any(|op| {
                let normalized = match *op {
                    Op::RouteDelete { prefix, ifindex } => Op::RouteDeleteTable {
                        prefix,
                        ifindex,
                        table: netlink::tunnel_table(prefix),
                    },
                    other => other,
                };
                *undo == normalized
            })
        });
        intents.links.retain(|(index, _)| {
            intents
                .ops
                .iter()
                .any(|op| device_index(*op) == Some(*index))
        });
    })
}
pub(crate) fn sysctl(path: &str, old: &str, new: u8) -> io::Result<()> {
    update(|intents| {
        if let Some(entry) = intents.sysctls.iter_mut().find(|e| e.0 == path) {
            entry.2 = new;
        } else {
            intents.sysctls.push((path.into(), old.into(), new));
        }
    })
}
fn note_slot(intents: &mut Intents) {
    crate::adopt(&mut intents.slots, [ermine_core::instance::slot()]);
}
pub(crate) fn firewall(name: &str, desired: &Desired) -> io::Result<()> {
    let desired = firewall_intent(desired)?;
    update(|intents| {
        note_slot(intents);
        crate::adopt(&mut intents.firewall, [(name.to_owned(), desired)]);
    })
}
// Only what the ledger writes: an entry that differs in a runtime field alone is a duplicate.
fn firewall_intent(desired: &Desired) -> io::Result<Desired> {
    wire::decode(&wire::encode(desired))
}
pub(crate) fn sysctl_restored(path: &str) -> io::Result<()> {
    update(|intents| intents.sysctls.retain(|entry| entry.0 != path))
}
pub(crate) fn firewalls() -> Vec<(String, Desired)> {
    state()
        .as_ref()
        .map_or_default(|s| s.intents.firewall.clone())
}
pub(crate) fn firewall_removed(name: &str, desired: &Desired) -> io::Result<()> {
    let desired = firewall_intent(desired)?;
    update(|intents| {
        intents
            .firewall
            .retain(|(backend, d)| backend != name || d != &desired);
    })
}

pub fn exit(n: u32) -> io::Result<()> {
    if !(1..=99).contains(&n) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    update(|intents| {
        crate::adopt(&mut intents.exits, [n]);
    })
}
pub fn dns() -> io::Result<()> {
    update(|intents| {
        intents.dns = true;
        note_slot(intents);
    })
}
pub fn slots() -> Vec<u8> {
    state().as_ref().map_or_default(|s| s.intents.slots.clone())
}
pub struct ExternalCommand {
    _serial: MutexGuard<'static, ()>,
}
impl ExternalCommand {
    fn record(f: impl FnOnce() -> io::Result<()>) -> io::Result<Self> {
        let serial = serial();
        f()?;
        Ok(Self { _serial: serial })
    }
    pub fn dns() -> io::Result<Self> {
        Self::record(dns)
    }
    pub fn exit(n: u32) -> io::Result<Self> {
        Self::record(|| exit(n))
    }
}
fn external_removed(
    pending: impl FnOnce(&Intents) -> bool,
    inverse: impl FnOnce() -> io::Result<()>,
    retire: impl FnOnce(&mut Intents),
) -> io::Result<()> {
    let _serial = serial();
    if !state().as_ref().is_some_and(|s| pending(&s.intents)) {
        return Ok(());
    }
    inverse()?;
    update(retire)
}
pub fn dns_removed(verify: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    external_removed(|i| i.dns, verify, |i| i.dns = false)
}
pub fn set_marks(v6: bool, marks: &[u32]) -> io::Result<()> {
    // Marks are debt: without a ledger they cannot be recorded.
    if state().is_none() {
        return Err(io::Error::other("cleanup ledger unavailable"));
    }
    update(|intents| marks.clone_into(&mut intents.marks[usize::from(v6)]))
}
pub fn marks(v6: bool) -> Vec<u32> {
    state()
        .as_ref()
        .map_or_default(|s| s.intents.marks[usize::from(v6)].clone())
}
pub fn has_dns() -> bool {
    state().as_ref().is_some_and(|s| s.intents.dns)
}
pub fn exits() -> Vec<u32> {
    state().as_ref().map_or_default(|s| s.intents.exits.clone())
}
pub fn exit_removed(n: u32) -> io::Result<()> {
    external_removed(
        |i| i.exits.contains(&n),
        || Ok(()),
        |i| i.exits.retain(|&e| e != n),
    )
}
pub fn config_owed() -> bool {
    state().as_ref().is_none_or(|s| s.intents.config)
}
pub fn set_config(on: bool) -> io::Result<()> {
    let mut held = state();
    let Some(s) = held.as_mut().filter(|s| s.intents.config != on) else {
        return Ok(());
    };
    store(&config_path(&s.path), on.then_some(s.interface.as_bytes()))?;
    s.intents.config = on;
    Ok(())
}
/// `keep_dns`: ndm name-server cleanup failed; its intent stays for the next recovery.
pub fn recover(keep_dns: bool) -> io::Result<()> {
    if ermine_core::helper::remote() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let intents = match state().as_ref() {
        Some(s) => s.intents.clone(),
        None => return Ok(()),
    };
    let mut results = vec![(|| {
        let (ops, retired) = recovery_ops(&intents, netlink::interface_name)?;
        accepted(&retired)?;
        let (_keep, never) = crate::firewall::cancel_pair()?;
        netlink::apply(&ops, &never, std::time::Duration::from_secs(5)).map_err(io::Error::other)
    })()];
    for (path, old, set) in intents.sysctls {
        results.push((|| {
            if !valid_sysctl(&path) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            match std::fs::read_to_string(&path) {
                Ok(live) if live.trim().as_bytes() == [set] => std::fs::write(&path, old)?,
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => (),
            }
            sysctl_restored(&path)
        })());
    }
    // A crash can move this run to another slot: chain names follow the writer's.
    let own = ermine_core::instance::slot();
    let live = ermine_core::instance::others();
    let dead: Vec<u8> = intents
        .slots
        .iter()
        .copied()
        .filter(|s| *s != own && !live.iter().any(|(n, _)| n == s))
        .collect();
    for (backend, desired) in intents.firewall {
        results.push((|| {
            for &slot in &dead {
                ermine_core::instance::set(slot);
                let removed = crate::firewall::cleanup(&backend, &desired);
                ermine_core::instance::set(own);
                removed?;
            }
            crate::firewall::cleanup(&backend, &desired)?;
            firewall_removed(&backend, &desired)
        })());
    }
    results.push(update(|intents| {
        intents.dns &= keep_dns;
        if !intents.dns && intents.firewall.is_empty() {
            intents.slots.clear();
        }
    }));
    // ndm exits and NAT marks stay until their own cleanup retires them.
    results.into_iter().collect()
}
fn recovery_ops(
    intents: &Intents,
    mut name: impl FnMut(u32) -> io::Result<Option<IfName>>,
) -> io::Result<(Vec<Op>, Vec<Op>)> {
    let mut apply = Vec::new();
    let mut retired = Vec::new();
    for &op in &intents.ops {
        if let Some(index) = device_index(op) {
            let original = intents
                .links
                .iter()
                .find(|link| link.0 == index)
                .ok_or_else(|| io::Error::other("missing cleanup interface identity"))?;
            if name(index)? != Some(original.1) {
                retired.push(op);
                continue;
            }
        }
        apply.push(op);
    }
    Ok((apply, retired))
}
fn device_index(op: Op) -> Option<u32> {
    match op {
        Op::DelAddress { ifindex, .. } | Op::RouteDeleteTable { ifindex, .. } => Some(ifindex),
        _ => None,
    }
}
fn valid_sysctl(path: &str) -> bool {
    path.starts_with("/proc/sys/net/")
        && !path.contains("..")
        && matches!(
            path.rsplit('/').next(),
            Some("ip_forward" | "rp_filter" | "forwarding" | "accept_ra")
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transactions_skip_noops_and_roll_back_every_failed_write()
    -> Result<(), Box<dyn std::error::Error>> {
        type Change = Box<dyn Fn(&mut Intents)>;
        if ermine_core::testing::rerun_in_child(
            "cleanup::tests::transactions_skip_noops_and_roll_back_every_failed_write",
            "ERMINE_LEDGER_TRANSACTION_CHILD",
        )? {
            return Ok(());
        }
        let directory = ermine_core::testing::TempDir::new("transaction")?;
        let path = directory.join("lo.ledger");
        open(&path, "lo")?;
        let saved = state().as_ref().ok_or("no ledger")?.path.clone();
        update(|_| ())?;
        assert!(!saved.exists());
        dns()?;
        exit(9)?;
        let before = state().as_ref().ok_or("no ledger")?.intents.clone();
        let bytes = std::fs::read(&saved)?;
        // Gone for a while: no write can succeed.
        let away = directory.with_extension("away");
        std::fs::rename(&directory, &away)?;
        dns()?;
        let name = IfName::new(b"lo").ok_or("name")?;
        let op = Op::DelAddress {
            prefix: "192.0.2.1/32".parse()?,
            ifindex: 1,
        };
        let desired = crate::firewall::tests::desired();
        let mutations: Vec<Change> = vec![
            Box::new(move |i| i.ops.push(op)),
            Box::new(move |i| i.links.push((1, name))),
            Box::new(|i| {
                i.sysctls
                    .push(("/proc/sys/net/ipv4/ip_forward".into(), "0".into(), b'1'));
            }),
            Box::new(move |i| i.firewall.push(("iptables".into(), desired.clone()))),
            Box::new(|i| i.exits.push(5)),
            Box::new(|i| i.dns = false),
            Box::new(|i| i.marks[0].push(7)),
            Box::new(|i| i.marks[1].push(8)),
        ];
        for mutate in &mutations {
            assert!(update(mutate).is_err());
            assert!(state().as_ref().ok_or("no ledger")?.intents == before);
        }
        std::fs::rename(&away, &directory)?;
        assert_eq!(std::fs::read(&saved)?, bytes);
        for mutate in mutations {
            update(mutate)?;
        }
        let final_bytes = wire::encode(&state().as_ref().ok_or("no ledger")?.intents);
        *state() = None;
        open(&path, "lo")?;
        assert_eq!(
            wire::encode(&state().as_ref().ok_or("no ledger")?.intents),
            final_bytes
        );
        *state() = None;
        Ok(())
    }

    #[test]
    fn runtime_firewall_changes_share_one_cleanup_intent() -> Result<(), Box<dyn std::error::Error>>
    {
        if ermine_core::testing::rerun_in_child(
            "cleanup::tests::runtime_firewall_changes_share_one_cleanup_intent",
            "ERMINE_FIREWALL_LEDGER_CHILD",
        )? {
            return Ok(());
        }
        let directory = ermine_core::testing::TempDir::new("firewall")?;
        let path = directory.join("lo.ledger");
        open(&path, "lo")?;
        let mut desired = crate::firewall::tests::desired();
        let normalized = desired.clone();
        for i in 1..=3 {
            desired.startup = Some(crate::firewall::Startup {
                lan: vec![format!("192.168.{i}.0/24").parse()?],
                control_sources: vec![format!("2001:db8::{i}/128").parse()?],
                control: vec![format!("192.0.2.{i}:443").parse()?],
                bypasses: vec![(format!("192.168.{i}.1/32").parse()?, "wan0".into(), i, i)],
                ..Default::default()
            });
            desired.others = vec![format!("tun{i}")];
            desired.managed = i != 1;
            desired.guard_only = i != 1;
            firewall("iptables", &desired)?;
        }
        assert_eq!(firewalls(), [("iptables".to_owned(), normalized.clone())]);
        let saved = state().as_ref().ok_or("no journal")?.path.clone();
        let bytes = std::fs::read(&saved)?;
        firewall("iptables", &desired)?;
        assert_eq!(std::fs::read(&saved)?, bytes);
        *state() = None;
        open(&path, "lo")?;
        assert_eq!(firewalls(), [("iptables".to_owned(), normalized)]);
        firewall_removed("iptables", &desired)?;
        assert_eq!(firewalls(), []);
        *state() = None;
        Ok(())
    }

    #[test]
    fn a_copied_underlay_default_has_a_cleanup_inverse() {
        let prefix: ipnet::IpNet = "0.0.0.0/0".parse().unwrap_or_default();
        let copied = Op::RouteReplaceVia {
            prefix,
            ifindex: 3,
            gateway: Some(std::net::IpAddr::from([192, 168, 50, 1])),
            table: 5281,
        };
        assert_eq!(
            inverse(copied),
            Some(Op::RouteDeleteTable {
                prefix,
                ifindex: 3,
                table: 5281
            })
        );
    }

    #[test]
    fn records_of_a_link_that_is_gone_or_renamed_are_dropped()
    -> Result<(), Box<dyn std::error::Error>> {
        const CHILD: &str = "ERMINE_LEDGER_LINKS_CHILD";
        let ip = |line: &str| -> io::Result<()> {
            let out = std::process::Command::new("ip")
                .args(line.split(' '))
                .output()?;
            if out.status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("ip {line}: {out:?}")))
            }
        };
        if std::env::var_os(CHILD).is_none() {
            if ip("-V").is_err() {
                eprintln!("skipping ledger links: no ip");
                return Ok(());
            }
            return Ok(ermine_core::testing::in_user_namespace(
                "cleanup::tests::records_of_a_link_that_is_gone_or_renamed_are_dropped",
                CHILD,
                "1",
                "ledger links",
            )?);
        }
        let directory = ermine_core::testing::TempDir::new("links")?;
        open(&directory.join("tun0.ledger"), "tun0")?;
        let on = |name: &str| -> io::Result<Op> {
            Ok(Op::RouteReplaceVia {
                prefix: ipnet::Ipv4Net::default().into(),
                ifindex: netlink::ifindex(name)?,
                gateway: None,
                table: 5280,
            })
        };
        let held = |names: &[&str]| -> io::Result<()> {
            let (mut ops, mut links) = (Vec::new(), Vec::new());
            for name in names {
                ops.extend(inverse(on(name)?));
                links.push((
                    netlink::ifindex(name)?,
                    IfName::new(name.as_bytes()).ok_or(io::ErrorKind::InvalidInput)?,
                ));
            }
            let held = state();
            let intents = &held.as_ref().ok_or(io::ErrorKind::NotFound)?.intents;
            assert_eq!((&intents.ops, &intents.links), (&ops, &links));
            Ok(())
        };
        ip("link add tun0 index 50 type dummy")?;
        ip("link add ppp0 index 60 type dummy")?;
        prepare(&[on("tun0")?, on("ppp0")?])?;
        held(&["tun0", "ppp0"])?;
        ip("link del ppp0")?;
        ip("link add ppp0 index 61 type dummy")?;
        prepare(&[on("ppp0")?])?;
        held(&["tun0", "ppp0"])?;
        ip("link set ppp0 name lte0")?;
        prepare(&[on("lte0")?])?;
        held(&["tun0", "lte0"])?;
        // The tunnel's records are never dropped.
        ip("link set tun0 name tun1")?;
        assert!(prepare(&[on("tun1")?]).is_err());
        ip("link set lte0 name ppp0")?;
        prepare(&[on("ppp0")?])?;
        ip("link set tun1 name tun0")?;
        held(&["tun0", "ppp0"])?;
        *state() = None;
        Ok(())
    }

    #[test]
    fn recovery_never_deletes_from_a_reused_interface_index() -> io::Result<()> {
        let op = Op::RouteDeleteTable {
            prefix: "10.123.45.0/24".parse().map_err(io::Error::other)?,
            ifindex: 7,
            table: 52,
        };
        let original = IfName::new(b"tun0").ok_or(io::ErrorKind::InvalidInput)?;
        let foreign = IfName::new(b"wan0").ok_or(io::ErrorKind::InvalidInput)?;
        let intents = Intents {
            ops: vec![op],
            links: vec![(7, original)],
            ..Default::default()
        };
        let (apply, retired) = recovery_ops(&intents, |_| Ok(Some(foreign)))?;
        assert!(
            apply.is_empty(),
            "recovery would delete a foreign interface's state"
        );
        assert_eq!(retired, [op]);
        assert_eq!(recovery_ops(&intents, |_| Ok(Some(original)))?.0, [op]);
        assert!(recovery_ops(&intents, |_| Err(io::ErrorKind::Interrupted.into())).is_err());
        Ok(())
    }
    #[test]
    fn intents_round_trip_with_slots() -> io::Result<()> {
        let intents = Intents {
            firewall: vec![("iptables".to_owned(), crate::firewall::tests::desired())],
            exits: vec![5],
            dns: true,
            marks: [vec![1], vec![]],
            slots: vec![0, 1],
            ..Default::default()
        };
        let again: Intents = wire::decode(&wire::encode(&intents))?;
        assert!(again == intents);
        Ok(())
    }
    #[test]
    fn helper_intents_survive_restart_and_retire_only_on_ack()
    -> Result<(), Box<dyn std::error::Error>> {
        if ermine_core::testing::rerun_in_child(
            "cleanup::tests::helper_intents_survive_restart_and_retire_only_on_ack",
            "ERMINE_HELPER_LEDGER_CHILD",
        )? {
            return Ok(());
        }
        let directory = ermine_core::testing::TempDir::new("intents")?;
        let path = directory.join("lo.ledger");
        open(&path, "lo")?;
        let add = Op::RouteReplaceTable {
            prefix: "10.123.45.0/24".parse()?,
            ifindex: 1,
            table: 52,
        };
        prepare(&[add])?;
        sysctl("/proc/sys/net/ipv4/ip_forward", "0", b'1')?;
        exit(5)?;
        dns()?;
        set_marks(true, &[0x5300_0001])?;
        set_config(true)?;
        let saved = state().as_ref().ok_or("no journal")?.path.clone();
        assert!(std::fs::read(&saved)?.starts_with(b"ermine-ledger 5\niface lo\n"));
        *state() = None;
        open(&path, "lo")?;
        assert_eq!(
            state().as_ref().ok_or("no journal")?.intents.ops,
            [inverse(add).ok_or("inverse")?]
        );
        assert!(has_dns());
        assert!(config_owed());
        set_config(false)?;
        assert!(!config_owed() && !config_path(&saved).exists());
        assert_eq!(exits(), [5]);
        assert_eq!((marks(false), marks(true)), (vec![], vec![0x5300_0001]));
        set_marks(true, &[])?;
        assert_eq!(marks(true), [] as [u32; 0]);
        accepted(&[])?;
        assert_eq!(state().as_ref().ok_or("no journal")?.intents.ops.len(), 1);
        accepted(&[inverse(add).ok_or("inverse")?])?;
        assert_eq!(
            state().as_ref().ok_or("no journal")?.intents.ops,
            [] as [Op; 0]
        );
        *state() = None;
        let good = std::fs::read(&saved)?;
        std::fs::write(&saved, &good[..good.len() - 1])?;
        assert!(open(&path, "lo").is_err());
        let mut other = good.clone();
        other[HEADER.len() + "iface lo\n".len()] ^= 1;
        std::fs::write(&saved, &other)?;
        assert!(open(&path, "lo").is_err());
        std::fs::remove_file(&saved)?;
        open(&path, "lo")?;
        assert!(!has_dns());
        assert_eq!(exits(), [] as [u32; 0]);
        dns()?;
        exit(6)?;
        recover(true)?;
        assert!(has_dns());
        assert_eq!(exits(), [6]);
        exit_removed(6)?;
        assert_eq!(exits(), [] as [u32; 0]);
        *state() = None;
        open(&path, "lo")?;
        assert!(has_dns());
        recover(false)?;
        assert!(!has_dns());
        assert!(!saved.exists());
        *state() = None;
        Ok(())
    }

    #[test]
    fn recovery_restores_only_sysctls_that_still_hold_our_value()
    -> Result<(), Box<dyn std::error::Error>> {
        const CHILD: &str = "ERMINE_SYSCTL_RECOVERY_CHILD";
        const FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
        const RP_FILTER: &str = "/proc/sys/net/ipv4/conf/all/rp_filter";
        if std::env::var_os(CHILD).is_none() {
            return Ok(ermine_core::testing::in_user_namespace(
                "cleanup::tests::recovery_restores_only_sysctls_that_still_hold_our_value",
                CHILD,
                "1",
                "sysctl recovery",
            )?);
        }
        match std::fs::write(FORWARD, "1") {
            // Containers mount /proc/sys read-only.
            Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => return Ok(()),
            other => other?,
        }
        let directory = ermine_core::testing::TempDir::new("sysctls")?;
        open(&directory.join("lo.ledger"), "lo")?;
        sysctl(FORWARD, "0", b'1')?;
        sysctl(RP_FILTER, "1", b'0')?;
        // An admin's change after ours.
        std::fs::write(RP_FILTER, "2")?;
        recover(false)?;
        assert_eq!(std::fs::read_to_string(FORWARD)?.trim(), "0");
        assert_eq!(std::fs::read_to_string(RP_FILTER)?.trim(), "2");
        *state() = None;
        Ok(())
    }

    #[test]
    fn the_ledger_keeps_its_interface_and_the_first_sysctl_value()
    -> Result<(), Box<dyn std::error::Error>> {
        const FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
        if ermine_core::testing::rerun_in_child(
            "cleanup::tests::the_ledger_keeps_its_interface_and_the_first_sysctl_value",
            "ERMINE_LEDGER_OWNER_CHILD",
        )? {
            return Ok(());
        }
        let directory = ermine_core::testing::TempDir::new("owner")?;
        let path = directory.join("ledger");
        open(&path, "lo")?;
        let saved = state().as_ref().ok_or("no ledger")?.path.clone();
        sysctl(FORWARD, "0", 1)?;
        sysctl(FORWARD, "1", 2)?;
        let sysctls = || state().as_ref().map(|s| s.intents.sysctls.clone());
        assert_eq!(sysctls(), Some(vec![(FORWARD.to_owned(), "0".into(), 2)]));
        *state() = None;
        assert!(open(&path, "tun9").is_err());
        open(&path, "lo")?;
        sysctl_restored(FORWARD)?;
        set_config(true)?;
        *state() = None;
        assert!(!saved.exists() && config_path(&saved).exists());
        assert!(open(&path, "tun9").is_err());
        // A damaged ledger names a file that isn't one of our sysctls.
        open(&path, "lo")?;
        let other = directory.join("other");
        std::fs::write(&other, "1")?;
        sysctl(other.to_str().ok_or("path")?, "0", b'1')?;
        assert!(recover(false).is_err());
        assert_eq!(std::fs::read_to_string(&other)?, "1");
        *state() = None;
        Ok(())
    }

    #[test]
    fn a_full_disk_keeps_the_intents_in_memory() -> Result<(), Box<dyn std::error::Error>> {
        const CHILD: &str = "ERMINE_FULL_LEDGER_CHILD";
        let Some(dir) = std::env::var_os(CHILD) else {
            let dir = ermine_core::testing::TempDir::new("full-ledger")?;
            let status = std::process::Command::new("unshare")
                .args(["-rm", "sh", "-c"])
                .arg("mount -t tmpfs -o size=16k,mode=700 tmpfs \"$0\" || exit 77; exec \"$@\"")
                .arg(&*dir)
                .arg(std::env::current_exe()?)
                .args([
                    "--exact",
                    "cleanup::tests::a_full_disk_keeps_the_intents_in_memory",
                ])
                .env(CHILD, &*dir)
                .status();
            match status {
                Ok(s) if s.success() => (),
                Ok(s) if s.code() == Some(101) => return Err("child failed".into()),
                other => eprintln!("skipping: {other:?}"),
            }
            return Ok(());
        };
        let dir = std::path::PathBuf::from(dir);
        let path = dir.join("lo.ledger");
        open(&path, "lo")?;
        exit(5)?;
        let fill = dir.join("fill");
        assert!(
            std::fs::write(&fill, vec![0; 1 << 18]).is_err(),
            "room is left"
        );
        exit(6)?;
        assert_eq!(exits(), [5, 6]);
        std::fs::remove_file(&fill)?;
        exit(7)?;
        *state() = None;
        open(&path, "lo")?;
        assert_eq!(exits(), [5, 6, 7]);
        *state() = None;
        Ok(())
    }
}
