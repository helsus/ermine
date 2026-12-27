//! iptables-restore backend: ERMINE-* chains jumped from the built-in chains,
//! as tailscaled's ts-* chains; works with legacy and nft-backed iptables.
use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ermine_core::poll::{PollFd, PollFlags, Timespec, poll, timespec};

use super::{
    Backend, Chain, Desired, Dirty, FORWARD_MARK, Family, MARK_MASK, Match, Verdict, chains,
};

// xtables lock wait, where supported, and the bound on any one command.
const LOCK_WAIT: &str = "5";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const REMOVE_TIMEOUT: Duration = Duration::from_secs(15);
// Removal rounds that may fail without a rewrite: after them the table is stuck, not raced.
const REMOVE_ROUNDS: u32 = 6;
// Longest pause between removal rounds; outlasts an ndm rewrite burst (0.4-1.2 s).
const REMOVE_PAUSE_MAX: Duration = Duration::from_millis(1600);
const OUTPUT_MAX: usize = 8 << 20;
// iptables before 1.6.2 has no restore lock, so a commit loses to ndm rewriting the table.
const TRIES: u32 = 6;

// Checks a commit; counts that are off mean a rewrite. False: the counts hold, but this iptables
// prints rules its own way.
fn check_listing(
    mut present: impl FnMut(bool) -> io::Result<bool>,
    mut pause: impl FnMut(u32),
) -> io::Result<bool> {
    for attempt in 1..=TRIES {
        if present(true)? {
            return Ok(true);
        }
        if !present(false)? {
            return Err(super::raced_error());
        }
        if attempt < TRIES {
            pause(attempt);
        }
    }
    Ok(false)
}

// A jump goes in over a few tries, as a concurrent rewrite fails one. None can once the
// rewrite took our chain: that ends the tries, and the apply, at once.
fn hook_chain(
    mut tried: impl FnMut() -> bool,
    mut chain_gone: impl FnMut() -> bool,
    mut pause: impl FnMut(u32),
    most: u32,
) -> io::Result<bool> {
    for attempt in 0..most {
        pause(attempt);
        if tried() {
            return Ok(true);
        }
        if chain_gone() {
            return Err(super::raced_error());
        }
    }
    Ok(false)
}

// The finished tables of an apply, each with its size then. If the size moved since, a rewrite took
// our rules there.
#[derive(Default)]
struct Done(Vec<(Family, &'static str, (u32, u32))>);
impl Done {
    fn note(&mut self, family: Family, table: &'static str, size: Option<(u32, u32)>) {
        self.0.retain(|(f, t, _)| (*f, *t) != (family, table));
        if let Some(size) = size {
            self.0.push((family, table, size));
        }
    }
    fn moved(
        &self,
        read: impl Fn(Family, &str) -> Option<(u32, u32)>,
    ) -> Vec<(Family, &'static str)> {
        self.0
            .iter()
            .filter(|(family, table, was)| read(*family, table).is_some_and(|now| now != *was))
            .map(|(family, table, _)| (*family, *table))
            .collect()
    }
}

// Lists and commits until a commit moved the count by ours alone. Out of tries: a failed commit is
// the inner `Err`, a landed one a race.
// Legacy iptables has no lock: an ndm commit of the same count in between is overwritten unseen.
fn repair_tries(
    mut script: impl FnMut() -> io::Result<Option<String>>,
    mut commit: impl FnMut(&str) -> io::Result<bool>,
    most: u32,
    mut pause: impl FnMut(u32),
) -> io::Result<Result<Option<bool>, String>> {
    let (mut attempt, mut wrote) = (0, false);
    loop {
        let Some(script) = script()? else {
            return Ok(Ok(None));
        };
        if script.is_empty() {
            return Ok(Ok(Some(wrote)));
        }
        if attempt >= most {
            tracing::debug!("firewall: the table kept moving by more than our commits");
            return Err(super::raced_error());
        }
        let failed = match commit(&script) {
            Ok(true) => return Ok(Ok(Some(true))),
            Ok(false) => {
                wrote = true;
                None
            }
            Err(e) if e.kind() == io::ErrorKind::Other => Some(e.to_string()),
            Err(e) => return Err(e),
        };
        attempt += 1;
        match failed {
            Some(failed) if attempt >= most => return Ok(Err(failed)),
            Some(failed) => {
                tracing::debug!("firewall: {failed}; listing again");
                pause(attempt);
            }
            None => {
                tracing::debug!("firewall: the table moved by more than our commit; listing again");
                pause(attempt);
            }
        }
    }
}

// The entries a restore script adds to the table `text` lists: two for a new chain, its head
// and its end; a chain that is there is emptied first.
fn entries_delta(script: &str, text: &str) -> i64 {
    script.lines().fold(0, |n, line| match line.as_bytes() {
        [b':', ..] => {
            let name = line[1..].split(' ').next().unwrap_or_default();
            let declared = format!(":{name} ");
            if text.lines().any(|l| l.starts_with(&declared)) {
                let rule = format!("-A {name} ");
                let rules = text.lines().filter(|l| l.starts_with(&rule)).count();
                n - i64::try_from(rules).unwrap_or(i64::MAX)
            } else {
                n + 2
            }
        }
        [b'-', b'A' | b'I', ..] => n + 1,
        [b'-', b'D', ..] => n - 1,
        _ => n,
    })
}

// Whether a table's entry count moved by our commit alone. The count shows another commit that
// landed around ours, but not one of the same count that ours overwrote.
fn commit_alone(before: Option<(u32, u32)>, after: Option<(u32, u32)>, delta: i64) -> bool {
    match (before, after) {
        (Some((was, _)), Some((now, _))) => i64::from(now) == i64::from(was) + delta,
        _ => true,
    }
}

fn table_section<'a>(text: &'a str, table: &str) -> &'a str {
    let head = format!("*{table}\n");
    let start = if text.starts_with(&head) {
        Some(0)
    } else {
        text.find(&format!("\n{head}")).map(|at| at + 1)
    };
    start.map_or("", |start| {
        let rest = &text[start..];
        rest.find("\nCOMMIT").map_or(rest, |end| &rest[..=end])
    })
}

// iptables ran and found no such chain (exit 1). A lock timeout (exit 4), another timeout or a
// failed spawn say nothing about the chain.
fn no_chain(listed: &io::Result<(i32, Vec<u8>)>) -> bool {
    matches!(listed, Ok((1, _)))
}

fn pause(attempt: u32) {
    if attempt > 0 {
        std::thread::sleep(Duration::from_millis(25 << attempt));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ipv6 {
    Off,
    Filter,
    FilterNat,
}

pub(super) struct Iptables {
    v6: Ipv6,
    wait: &'static [&'static str],
    restore_wait: &'static [&'static str],
    save: bool,
    // Compare rule contents, not just counts; off if this iptables prints them differently.
    strict: bool,
    until: Option<Instant>,
    // In ndm's zone: table sizes, read during an apply. Unset before the first apply.
    sizes: Option<[Option<super::tables::Tables>; 2]>,
    // The caller reads the tables every 50 ms and comes again: one retry, no long pauses.
    hurry: bool,
}

pub(crate) fn legacy_in_use() -> bool {
    ["/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"]
        .iter()
        .any(|p| std::fs::read_to_string(p).is_ok_and(|s| !s.trim().is_empty()))
}

fn tools(family: Family) -> (&'static str, &'static str, &'static str) {
    match family {
        Family::V4 => ("iptables", "iptables-restore", "iptables-save"),
        Family::V6 => ("ip6tables", "ip6tables-restore", "ip6tables-save"),
    }
}

pub fn restore_wait() -> &'static [&'static str] {
    static WAIT: std::sync::OnceLock<&'static [&'static str]> = std::sync::OnceLock::new();
    restore_wait_in(&WAIT, || version("iptables"))
}
// Doesn't remember a failed probe, such as a busy exec or a missing tool.
fn restore_wait_in(
    cache: &std::sync::OnceLock<&'static [&'static str]>,
    probe: impl FnOnce() -> Option<(u32, u32, u32)>,
) -> &'static [&'static str] {
    if let Some(wait) = cache.get() {
        return wait;
    }
    let Some(v) = probe() else {
        return &[];
    };
    cache.get_or_init(|| {
        if v >= (1, 6, 2) {
            &["-w", LOCK_WAIT]
        } else {
            &[]
        }
    })
}

#[cold]
fn version_text(program: &str) -> Option<String> {
    let (code, out) = run(&[program, "-V"], None, true, None, soon()).ok()?;
    (code == 0).then(|| String::from_utf8_lossy(&out).into_owned())
}

/// Whether `iptables` writes `nf_tables`: it cannot change legacy tables then.
#[cold]
pub(crate) fn nft_variant() -> bool {
    version_text("iptables").is_some_and(|text| text.contains("nf_tables"))
}

fn version(program: &str) -> Option<(u32, u32, u32)> {
    let text = version_text(program)?;
    let v = text.split_whitespace().find_map(|w| w.strip_prefix('v'))?;
    let mut parts = v.split('.').map(|p| p.parse::<u32>().ok());
    Some((
        parts.next()??,
        parts.next()??,
        parts.next().flatten().unwrap_or(0),
    ))
}

fn soon() -> Instant {
    Instant::now() + COMMAND_TIMEOUT
}

fn in_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}

fn readable(fd: BorrowedFd<'_>) -> bool {
    let mut fds = [PollFd::new(&fd, PollFlags::IN)];
    poll(&mut fds, Some(&Timespec::default())).is_ok_and(|n| n > 0)
}

// Bounded stdout, nonblocking pipes; cancel or error kills and reaps the child.
#[cold]
pub fn run(
    argv: &[&str],
    input: Option<&[u8]>,
    capture: bool,
    cancel: Option<BorrowedFd<'_>>,
    deadline: Instant,
) -> io::Result<(i32, Vec<u8>)> {
    let mut child = spawn(argv, input.is_some(), capture)?;
    let result = communicate(&mut child, input.unwrap_or_default(), cancel, deadline);
    if result.is_err() {
        let _ = child.kill();
        while matches!(child.wait(), Err(e) if e.kind() == io::ErrorKind::Interrupted) {}
    }
    result
}

fn spawn(argv: &[&str], input: bool, capture: bool) -> io::Result<Child> {
    let pipe = |on: bool| if on { Stdio::piped() } else { Stdio::null() };
    command(argv)?
        .stdin(pipe(input))
        .stdout(pipe(capture))
        .stderr(pipe(capture))
        .spawn()
}
fn command(argv: &[&str]) -> io::Result<Command> {
    let (program, arguments) = argv
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty argument list"))?;
    let mut command = Command::new(super::resolved(program));
    // xtables children die with the helper instead of holding the lock.
    ermine_core::helper::die_with_parent(&mut command);
    command
        .env("LC_ALL", "C")
        // Also runs in the daemon itself, for ndmc and the tables of exits.
        .env_remove("ERMINE_AUTH_KEY")
        .args(arguments);
    Ok(command)
}

fn communicate(
    child: &mut Child,
    mut input: &[u8],
    cancel: Option<BorrowedFd<'_>>,
    deadline: Instant,
) -> io::Result<(i32, Vec<u8>)> {
    let mut writer = child.stdin.take();
    let mut readers = [
        child.stdout.take().map(OwnedFd::from),
        child.stderr.take().map(OwnedFd::from),
    ]
    .map(|fd| fd.map(std::fs::File::from));
    if let Some(writer) = &writer {
        rustix::io::ioctl_fionbio(writer, true)?;
    }
    for reader in readers.iter().flatten() {
        rustix::io::ioctl_fionbio(reader, true)?;
    }
    let mut output = [Vec::new(), Vec::new()];
    let mut total = 0;
    let mut buf = [0u8; 4096];
    let mut status = None;
    loop {
        let stopped = cancel.is_some_and(readable);
        let left = deadline.saturating_duration_since(Instant::now());
        if stopped || left.is_zero() {
            let (kind, what) = if stopped {
                (io::ErrorKind::Interrupted, "command cancelled")
            } else {
                (io::ErrorKind::TimedOut, "command timed out")
            };
            return Err(io::Error::new(kind, what));
        }
        match child.try_wait() {
            Ok(done) => status = done,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e) => return Err(e),
        }
        if let Some(pipe) = &mut writer {
            match pipe.write(input) {
                Ok(n) => input = &input[n..],
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => input = &[],
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        if input.is_empty() {
            writer = None;
        }
        // Bound each turn, even if a child keeps refilling stdout.
        let mut drained = true;
        for (reader, out) in readers.iter_mut().zip(&mut output) {
            drained &= drain(reader, out, &mut total, &mut buf)?;
        }
        if let Some(status) = status.filter(|_| drained) {
            let [mut out, error] = output;
            if !status.success() {
                out.extend_from_slice(&error);
            }
            return Ok((status.code().unwrap_or(-1), out));
        }
        if !drained {
            continue;
        }
        let mut fds = Vec::with_capacity(4);
        for reader in readers.iter().flatten() {
            fds.push(PollFd::new(reader, PollFlags::IN));
        }
        if let Some(writer) = &writer {
            fds.push(PollFd::new(writer, PollFlags::OUT));
        }
        if let Some(cancel) = &cancel {
            fds.push(PollFd::new(cancel, PollFlags::IN));
        }
        let spec = timespec(left.min(Duration::from_millis(10)));
        match poll(&mut fds, Some(&spec)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => (),
            Err(e) => return Err(e.into()),
        }
    }
}

fn drain(
    reader: &mut Option<std::fs::File>,
    out: &mut Vec<u8>,
    total: &mut usize,
    buf: &mut [u8],
) -> io::Result<bool> {
    for _ in 0..16 {
        let Some(pipe) = reader else { return Ok(true) };
        match pipe.read(buf) {
            Ok(0) => {
                *reader = None;
                return Ok(true);
            }
            // Truncated evidence would verify the wrong rules.
            Ok(n) if n > OUTPUT_MAX - *total => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "command output exceeds limit",
                ));
            }
            Ok(n) => {
                *total += n;
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(true),
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

fn chain_name(chain: &Chain<'_>) -> String {
    own_chain(chain.builtin)
}

fn own_chain(builtin: &str) -> String {
    format!("{}-{builtin}", ermine_core::instance::chain_prefix())
}

// iptables has no use for an empty prerouting nat chain.
fn used<'a>(d: &'a Desired, family: Family, table: &str) -> Vec<Chain<'a>> {
    chains(d, family)
        .into_iter()
        .filter(|c| c.table == table && !c.rules.is_empty())
        .collect()
}

fn ct_addr(net: ipnet::IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() {
        net.addr().to_string()
    } else {
        net.to_string()
    }
}

fn rule_line(name: &str, rule: &super::Rule<'_>) -> String {
    let mut out = format!("-A {name}");
    let mut tracked = false;
    for m in &rule.matches {
        let not = |eq: bool| if eq { "" } else { " !" };
        // One conntrack match a rule: each is a call per packet.
        let mut ct = || {
            if std::mem::replace(&mut tracked, true) {
                ""
            } else {
                " -m conntrack"
            }
        };
        let _ = match *m {
            Match::Iif(eq, n) => write!(out, "{} -i {n}", not(eq)),
            Match::Oif(eq, n) => write!(out, "{} -o {n}", not(eq)),
            Match::Saddr(n) if n.prefix_len() == 0 => Ok(()),
            Match::Saddr(n) => write!(out, " -s {n}"),
            Match::Daddr(n) if n.prefix_len() == 0 => Ok(()),
            Match::Daddr(n) => write!(out, " -d {n}"),
            Match::UdpDport(p) => write!(out, " -p udp -m udp --dport {p}"),
            Match::UdpPorts(src, dst) => write!(out, " -p udp -m udp --sport {src} --dport {dst}"),
            Match::TcpDport(p) => write!(out, " -p tcp -m tcp --dport {p}"),
            Match::Icmpv6Type(kind) => write!(out, " -p ipv6-icmp -m icmp6 --icmpv6-type {kind}"),
            Match::Bypass => write!(
                out,
                " -m mark --mark {:#x}/{MARK_MASK:#x}",
                crate::routing::FWMARK
            ),
            // iptables-save leaves out a full mask.
            Match::PolicyMark(value, u32::MAX) => write!(out, " -m mark --mark {value:#x}"),
            Match::PolicyMark(value, mask) => write!(out, " -m mark --mark {value:#x}/{mask:#x}"),
            Match::Established => write!(out, "{} --ctstate RELATED,ESTABLISHED", ct()),
            Match::EstablishedReply => {
                write!(out, "{} --ctstate RELATED,ESTABLISHED --ctdir REPLY", ct())
            }
            // iptables-save prints a host prefix bare.
            Match::ReplyDaddr(n) => write!(out, "{} --ctrepldst {}", ct(), ct_addr(n)),
            Match::ReplyDaddrNot(n) => write!(out, "{} ! --ctrepldst {}", ct(), ct_addr(n)),
            Match::OrigDaddr(n) => write!(out, "{} --ctorigdst {}", ct(), ct_addr(n)),
            Match::Marked => write!(out, " -m mark --mark {FORWARD_MARK:#x}/{MARK_MASK:#x}"),
            Match::IcmpRelated(proto) => write!(
                out,
                " -p {}{} --ctstate RELATED --ctdir REPLY",
                if proto == 58 { "ipv6-icmp" } else { "icmp" },
                ct()
            ),
        };
    }
    out.push_str(match rule.verdict {
        Verdict::Accept => " -j ACCEPT",
        Verdict::Drop => " -j DROP",
        Verdict::Return => " -j RETURN",
        Verdict::Masquerade => " -j MASQUERADE",
        Verdict::Mark => {
            let _ = write!(out, " -j MARK --set-xmark {FORWARD_MARK:#x}/{MARK_MASK:#x}");
            return out;
        }
    });
    out
}

#[cold]
pub(super) fn script(d: &Desired, family: Family, table: &str, fail_closed: bool) -> String {
    let chains = used(d, family, table);
    let mut out = format!("*{table}\n");
    for chain in &chains {
        let _ = writeln!(out, ":{} - [0:0]", chain_name(chain));
    }
    for chain in &chains {
        let name = chain_name(chain);
        if fail_closed && d.startup.is_none() {
            if chain.name == "forward" {
                let _ = writeln!(out, "-A {name} -i {} -j DROP", d.iface);
            }
            continue;
        }
        for rule in &chain.rules {
            let _ = writeln!(out, "{}", rule_line(&name, rule));
        }
    }
    out.push_str("COMMIT\n");
    out
}

#[cfg(test)]
pub(super) fn hooks(d: &Desired, family: Family, table: &str) -> String {
    let mut out = used(d, family, table)
        .iter()
        .fold(String::new(), |mut out, c| {
            let _ = writeln!(out, "-A {} -j {}", c.builtin, chain_name(c));
            out
        });
    if table == "filter" {
        for line in tail_lines(d, family, true) {
            let _ = writeln!(out, "{line}");
        }
    }
    out
}

// Marks the accepts as ours: an always-true mark match, as Keenetic has no comment match.
const OWNED: [&str; 4] = ["-m", "mark", "--mark", "0x0/0x0"];

// Our accepts in ndm's FORWARD, which ends in policy DROP: the arguments after the chain. Appended,
// so the user's ACLs run first.
// `nat`: the family has a nat table to masquerade the LAN.
fn tail_args(d: &Desired, family: Family, nat: bool) -> Vec<Vec<String>> {
    let accept = |dst: Option<String>, target: &str| {
        let mut args = vec!["-i".to_owned(), d.iface.clone()];
        if let Some(dst) = dst {
            args.extend(["-d".to_owned(), dst]);
        }
        args.extend(
            [
                "-m",
                "mark",
                "--mark",
                &format!("{FORWARD_MARK:#x}/{MARK_MASK:#x}"),
            ]
            .map(str::to_owned),
        );
        args.extend(OWNED.into_iter().chain(["-j", target]).map(str::to_owned));
        args
    };
    let mut out: Vec<_> = (d.advertised.iter())
        // A /0 would accept everything marked, and never read back: iptables lists no `-d` for it.
        .filter(|n| family.contains(n) && n.prefix_len() > 0)
        .map(|n| accept(Some(n.trunc().to_string()), "ACCEPT"))
        .collect();
    // ndm asks its zones about IPv4 itself, but about IPv6 only from its own LAN prefix.
    if d.exit_node && family == Family::V6 {
        out.push(accept(None, zones()));
    }
    let lan = d
        .lan_ifaces
        .as_deref()
        .filter(|_| d.masquerade(family) && nat && !d.guard_only);
    out.extend(lan.unwrap_or_default().iter().map(|device| {
        ["-i", device, "-o", &d.iface]
            .into_iter()
            .chain(OWNED)
            .chain(["-j", "ACCEPT"])
            .map(str::to_owned)
            .collect()
    }));
    out
}

fn zones() -> &'static str {
    crate::manager::get().map_or("ACCEPT", |manager| manager.zones)
}

// `want` for the filter table in `text`: its zone chain may be missing for a moment, and there are
// no zones without any chain of ndm.
fn zoned(text: &str, want: &[String]) -> Vec<String> {
    let Some(manager) = crate::manager::get() else {
        return want.to_vec();
    };
    let jump = format!(" -j {}", manager.zones);
    let has = text.lines().any(|line| {
        (line.strip_prefix(':').or_else(|| line.strip_prefix("-N ")))
            .is_some_and(|name| name.split_whitespace().next() == Some(manager.zones))
    });
    let ours = text.contains(manager.chains);
    want.iter()
        .filter_map(|line| match line.strip_suffix(jump.as_str()) {
            Some(_) if !has && ours => None,
            Some(rule) if !has => Some(format!("{rule} -j ACCEPT")),
            _ => Some(line.clone()),
        })
        .collect()
}

// Our accepts for `iface` in a FORWARD listing, as listed: those tagged with `OWNED`.
fn listed_tails<'a>(text: &'a str, iface: &str) -> Vec<&'a str> {
    text.lines()
        .filter(|line| {
            line.strip_prefix("-A FORWARD ")
                .is_some_and(|args| is_tail(args, iface))
        })
        .collect()
}

fn unread_tails(text: &str, iface: &str) -> usize {
    let tag = OWNED.join(" ");
    let named = text
        .lines()
        .filter(|line| line.starts_with("-A FORWARD ") && line.contains(&tag))
        .filter(|line| line.split_whitespace().any(|word| word == iface))
        .count();
    named.saturating_sub(listed_tails(text, iface).len())
}

fn is_tail(args: &str, iface: &str) -> bool {
    let Some(mut have) = tokens(args) else {
        return false;
    };
    let named = |name: &str| have.iter().filter(|t| t.1 == name).count();
    let (to, from) = (named("-d"), named("-s"));
    if to + from > 1 {
        return false;
    }
    let lan = named("-i") == 1
        && have
            .iter()
            .any(|&(negated, option, value)| !negated && option == "-i" && value != iface);
    have.retain(|&(negated, option, _)| {
        negated || !(matches!(option, "-d" | "-s") || lan && option == "-i")
    });
    let mark = format!("{FORWARD_MARK:#x}/{MARK_MASK:#x}");
    let accept = (false, "-j", "ACCEPT");
    let tag = [(false, "-m", "mark"), (false, "--mark", OWNED[3])];
    let from_tunnel = [
        (false, "--mark", mark.as_str()),
        (false, "-i", iface),
        (false, "-m", "mark"),
        accept,
    ];
    let into_tunnel = [(false, "-o", iface), accept];
    let shape = |want: &[(bool, &str, &str)]| {
        let mut want = want.to_vec();
        want.extend(tag);
        ermine_core::small::sort(&mut want);
        have == want
    };
    if lan {
        return to + from == 0 && shape(&into_tunnel);
    }
    let mut zoned = from_tunnel;
    zoned[3].2 = zones();
    from == 0 && shape(&from_tunnel)
        || to + from == 0 && shape(&zoned)
        || from == 1 && shape(&into_tunnel)
}

// The lines of one commit that leaves exactly `want` as FORWARD's last accepts of ours: every
// listed copy deleted as listed, then `want` appended after ndm's chains. Empty when in sync.
fn tail_sync(text: &str, iface: &str, want: &[String], strict: bool) -> String {
    fn key<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<TokenList<'a>> {
        let mut key: Vec<_> = lines.map(tokens).collect();
        key.sort();
        key
    }
    let ours = listed_tails(text, iface);
    let want = &zoned(text, want);
    let same = if strict {
        key(ours.iter().copied()) == key(want.iter().map(String::as_str))
    } else {
        let devices = |lines: &mut dyn Iterator<Item = &str>| {
            let mut all: Vec<String> = lines
                .flat_map(|l| tokens(l).unwrap_or_default())
                .filter(|t| matches!(t.1, "-i" | "-o" | "-j"))
                .map(|t| format!("{} {}", t.1, t.2))
                .collect();
            all.sort();
            all
        };
        ours.len() == want.len()
            && devices(&mut ours.iter().copied()) == devices(&mut want.iter().map(String::as_str))
    };
    // ndm's chains appended after ours would decide first.
    let theirs = crate::manager::get().map(|m| format!(" -j {}", m.chains));
    let behind = theirs.is_some_and(|theirs| {
        text.lines()
            .skip_while(|line| !ours.contains(line))
            .filter(|line| !ours.contains(line))
            .any(|line| line.starts_with("-A FORWARD ") && line.contains(&theirs))
    });
    if same && !behind {
        return String::new();
    }
    let mut lines = String::new();
    for line in ours {
        let _ = writeln!(lines, "-D{}", &line[2..]);
    }
    for line in want {
        let _ = writeln!(lines, "{line}");
    }
    lines
}

type TokenList<'a> = Option<Vec<(bool, &'a str, &'a str)>>;

// Options sorted with their argument and negation: `-s a -d b` is not `-s b -d a`.
fn tokens(line: &str) -> Option<Vec<(bool, &str, &str)>> {
    let mut tokens = Vec::new();
    let mut words = line.split_whitespace();
    while let Some(mut option) = words.next() {
        let mut negated = option == "!";
        if negated {
            option = words.next()?;
        }
        let mut value = words.next().filter(|_| option.starts_with('-'))?;
        if value == "!" && !negated {
            negated = true;
            value = words.next()?;
        }
        tokens.push((negated, option, value));
    }
    ermine_core::small::sort(&mut tokens);
    Some(tokens)
}

// Whether our jump is in the leading run of ermine jumps: instances must not fight for rule 1.
fn head_matches(text: &str, builtin: &str, chain: &str) -> bool {
    let jump = format!("-A {builtin} -j {chain}");
    let lead = format!("-A {builtin} -j ERMINE");
    let tail = format!("-{builtin}");
    text.lines()
        .filter(|line| line.starts_with("-A "))
        .take_while(|line| {
            line.strip_prefix(&lead)
                .is_some_and(|rest| rest.ends_with(&tail) && !rest.contains(' '))
        })
        .any(|line| line == jump)
}

// Jumps that must come first: the startup guard's, and with `--snat-subnet-routes=false` in ndm's
// zone the one whose accept for the routes must precede ndm's masquerade.
fn leads(d: &Desired, table: &str, builtin: &str) -> bool {
    match (table, builtin) {
        ("filter", "INPUT") => false,
        ("filter", _) => d.startup.is_some(),
        ("nat", "POSTROUTING") => d.managed && !d.snat_routes,
        _ => false,
    }
}

fn has_jump(text: &str, chain: &Chain<'_>) -> bool {
    let jump = format!("-A {} -j {}", chain.builtin, chain_name(chain));
    text.lines().any(|l| l.trim_end() == jump)
}

fn rules_match(text: &str, chain: &Chain<'_>, strict: bool) -> bool {
    let name = chain_name(chain);
    let prefix = format!("-A {name} ");
    let have: Vec<&str> = text.lines().filter(|l| l.starts_with(&prefix)).collect();
    have.len() == chain.rules.len()
        && (!strict
            || have.iter().zip(&chain.rules).all(|(h, r)| {
                tokens(h).is_some_and(|have| Some(have) == tokens(&rule_line(&name, r)))
            }))
}

fn saved_fault(text: &str, chains: &[Chain<'_>], strict: bool) -> Option<String> {
    chains.iter().find_map(|chain| {
        let name = chain_name(chain);
        let declared = format!(":{name} ");
        if !has_jump(text, chain) {
            Some(if text.lines().any(|l| l.starts_with(&declared)) {
                format!("jump from {} to {name} missing", chain.builtin)
            } else {
                format!("chain {name} missing")
            })
        } else if !rules_match(text, chain, strict) {
            Some(format!("{name} rules differ"))
        } else {
            None
        }
    })
}

// One commit restoring what a rewrite took: the jumps, the forward tail and, when all of them
// are gone, our chains. Empty with nothing to do, `None` when our chains changed otherwise.
fn repair_script(
    text: &str,
    chains: &[Chain<'_>],
    table: &str,
    leads: impl Fn(&str) -> bool,
    tail: &str,
) -> Option<String> {
    let declared = |chain: &Chain<'_>| {
        let prefix = format!(":{} ", chain_name(chain));
        text.lines().any(|l| l.starts_with(&prefix))
    };
    if !chains.iter().any(declared) {
        return Some(replace_script(text, chains, table, leads, tail));
    }
    if !chains
        .iter()
        .all(|c| declared(c) && rules_match(text, c, true))
    {
        return None;
    }
    let mut lines = jump_lines(text, chains, leads, |copies| copies > 0);
    lines.push_str(tail);
    Some(if lines.is_empty() {
        lines
    } else {
        format!("*{table}\n{lines}COMMIT\n")
    })
}

// `kept`: how many copies of a jump may stay.
fn jump_lines(
    text: &str,
    chains: &[Chain<'_>],
    leads: impl Fn(&str) -> bool,
    kept: fn(usize) -> bool,
) -> String {
    let mut lines = String::new();
    for chain in chains {
        let name = chain_name(chain);
        let listing = builtin_rules(text, chain.builtin);
        let jump = format!("-A {} -j {name}", chain.builtin);
        let copies = listing.lines().filter(|l| l.trim_end() == jump).count();
        if kept(copies) && (!leads(chain.builtin) || head_matches(&listing, chain.builtin, &name)) {
            continue;
        }
        for _ in 0..copies {
            let _ = writeln!(lines, "-D {} -j {name}", chain.builtin);
        }
        let _ = writeln!(lines, "-I {} 1 -j {name}", chain.builtin);
    }
    lines
}

// One commit that leaves a table as an apply wants it: our chains emptied or made and filled,
// one jump to each, first where it leads, and the forward tail. Nothing between opens the tunnel.
fn replace_script(
    text: &str,
    chains: &[Chain<'_>],
    table: &str,
    leads: impl Fn(&str) -> bool,
    tail: &str,
) -> String {
    let mut lines = String::new();
    for chain in chains {
        let _ = writeln!(lines, ":{} - [0:0]", chain_name(chain));
    }
    for chain in chains {
        for rule in &chain.rules {
            let _ = writeln!(lines, "{}", rule_line(&chain_name(chain), rule));
        }
    }
    lines.push_str(&jump_lines(text, chains, leads, |copies| copies == 1));
    lines.push_str(tail);
    format!("*{table}\n{lines}COMMIT\n")
}

fn builtin_rules(text: &str, builtin: &str) -> String {
    let prefix = format!("-A {builtin} ");
    text.lines()
        .filter(|l| l.starts_with(&prefix))
        .flat_map(|l| [l, "\n"])
        .collect()
}

fn saved_form(listing: &str) -> String {
    let mut out = String::with_capacity(listing.len());
    for line in listing.lines() {
        match line.strip_prefix("-N ") {
            Some(chain) => {
                let _ = writeln!(out, ":{chain} - [0:0]");
            }
            None => {
                let _ = writeln!(out, "{line}");
            }
        }
    }
    out
}

fn saved_table_fault(
    d: &Desired,
    family: Family,
    table: &str,
    text: &str,
    (nat, strict): (bool, bool),
) -> Option<String> {
    let chains = used(d, family, table);
    if let Some(c) = chains
        .iter()
        .filter(|c| leads(d, table, c.builtin))
        .find(|c| {
            let listing = builtin_rules(text, c.builtin);
            !head_matches(&listing, c.builtin, &chain_name(c))
        })
    {
        return Some(format!(
            "jump to {} not first in {}",
            chain_name(c),
            c.builtin
        ));
    }
    if chains.is_empty() {
        let name = own_chain("POSTROUTING");
        let jump = format!("-A POSTROUTING -j {name}");
        return text
            .lines()
            .any(|l| l.trim_end() == jump)
            .then(|| format!("stale jump to {name}"));
    }
    let want = tail_lines(d, family, nat);
    let tails_held =
        table != "filter" || !d.managed || tail_sync(text, &d.iface, &want, strict).is_empty();
    saved_fault(text, &chains, strict).or_else(|| {
        (!tails_held).then(|| {
            format!(
                "our FORWARD accepts not after {}'s chains",
                crate::manager::name()
            )
        })
    })
}

fn tail_lines(d: &Desired, family: Family, nat: bool) -> Vec<String> {
    if !d.managed {
        return Vec::new();
    }
    tail_args(d, family, nat)
        .iter()
        .map(|args| format!("-A FORWARD {}", args.join(" ")))
        .collect()
}

impl Iptables {
    #[cfg(test)]
    pub(super) fn without_save(self) -> Self {
        Self {
            save: false,
            ..self
        }
    }

    #[cold]
    pub(super) fn probe() -> io::Result<Self> {
        let missing = || {
            io::Error::new(
                io::ErrorKind::NotFound,
                "neither nf_tables nor iptables-restore is available",
            )
        };
        let v = version("iptables").ok_or_else(missing)?;
        if !in_path("iptables-restore") {
            return Err(missing());
        }
        let wait: &'static [&'static str] = if v >= (1, 6, 0) {
            &["-w", LOCK_WAIT]
        } else if v >= (1, 4, 20) {
            &["-w"]
        } else {
            &[]
        };
        let restore_wait = restore_wait();
        // Only absent tools count: a --version that fails once must not end IPv6 filtering.
        let v6 = if in_path("ip6tables") && in_path("ip6tables-restore") {
            Ipv6::FilterNat
        } else {
            if std::path::Path::new("/proc/net/if_inet6").exists() {
                tracing::warn!("firewall: no ip6tables, so IPv6 on the tunnel is not filtered");
            }
            Ipv6::Off
        };
        Ok(Self {
            v6,
            wait,
            restore_wait,
            save: in_path("iptables-save") && in_path("ip6tables-save"),
            strict: true,
            until: None,
            sizes: None,
            hurry: false,
        })
    }

    fn tries(&self) -> u32 {
        if self.hurry { 2 } else { TRIES }
    }

    // Out of tries: in a hurry the caller looks again at once, which is a race, no failure.
    // On the way out a rewrite is in the way, and the removal tries again.
    fn spent(&self, what: String) -> io::Error {
        if self.hurry {
            tracing::debug!("firewall: {what}; the tables are read again");
            super::raced_error()
        } else if self.until.is_some() {
            busy(what)
        } else {
            io::Error::other(what)
        }
    }

    fn command(&self, family: Family, args: &[&str]) -> bool {
        let mut line = vec![tools(family).0];
        line.extend_from_slice(self.wait);
        line.extend_from_slice(args);
        run(&line, None, false, None, self.deadline()).is_ok_and(|(code, _)| code == 0)
    }

    fn list(&self, family: Family, table: &str, chain: Option<&str>) -> io::Result<(i32, Vec<u8>)> {
        let mut args = vec![tools(family).0, "-t", table, "-S"];
        // None: the whole table.
        args.extend(chain);
        args.extend_from_slice(self.wait);
        run(&args, None, true, None, self.deadline())
    }

    fn listing(&self, family: Family, table: &str, builtin: Option<&str>) -> Option<String> {
        match self.list(family, table, builtin) {
            Ok((0, out)) => Some(String::from_utf8_lossy(&out).into_owned()),
            _ => None,
        }
    }

    fn sync_tails(
        &self,
        family: Family,
        iface: &str,
        want: &[String],
        cancel: Option<&OwnedFd>,
    ) -> io::Result<bool> {
        let mut committed = false;
        let tries = self.tries();
        for attempt in 0..=tries {
            pause(attempt);
            if self.until.is_some_and(|until| Instant::now() >= until) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
            }
            let Some(text) = self.listing(family, "filter", None) else {
                continue;
            };
            let lines = tail_sync(&text, iface, want, self.strict);
            if lines.is_empty() {
                return Ok(committed);
            }
            // What we wrote must read back as ours, or each try would add a copy it cannot see.
            if committed && unread_tails(&text, iface) > 0 {
                return Err(io::Error::other(format!(
                    "the {} forward accepts read back differently than written",
                    family.name()
                )));
            }
            if attempt == tries {
                break;
            }
            // A rewrite took a rule we delete: the commit fails whole, and we list again.
            match self.restore_once(family, &format!("*filter\n{lines}COMMIT\n"), cancel) {
                Ok(()) => committed = true,
                Err(e) if e.kind() != io::ErrorKind::Other => return Err(e),
                Err(_) => {}
            }
        }
        Err(self.spent(format!("cannot set the {} forward accepts", family.name())))
    }

    #[cold]
    fn restore(&self, family: Family, script: &str, cancel: &OwnedFd) -> io::Result<()> {
        let mut attempt = 0;
        loop {
            match self.restore_once(family, script, Some(cancel)) {
                Err(e) if e.kind() == io::ErrorKind::Other => {
                    attempt += 1;
                    if attempt >= self.tries() {
                        return Err(self.spent(e.to_string()));
                    }
                }
                other => return other,
            }
            pause(attempt);
        }
    }

    #[cold]
    fn restore_once(
        &self,
        family: Family,
        script: &str,
        cancel: Option<&OwnedFd>,
    ) -> io::Result<()> {
        let program = tools(family).1;
        let mut argv = vec![program, "--noflush"];
        argv.extend_from_slice(self.restore_wait);
        let fd = cancel.map(std::os::fd::AsFd::as_fd);
        match run(&argv, Some(script.as_bytes()), false, fd, self.deadline())?.0 {
            0 => Ok(()),
            code => Err(io::Error::other(format!("{program} exited with {code}"))),
        }
    }

    #[cold]
    fn apply_table(
        &self,
        d: &Desired,
        family: Family,
        table: &'static str,
        cancel: &OwnedFd,
        done: &mut Done,
    ) -> io::Result<()> {
        let chains = used(d, family, table);
        if chains.is_empty() {
            self.drop_chain(family, table, "POSTROUTING");
            return self.verify_removed(family, table, &[own_chain("POSTROUTING")]);
        }
        // Drop first, so a failed replace leaves the tunnel closed.
        self.restore(family, &script(d, family, table, table == "filter"), cancel)?;
        for chain in &chains {
            let name = chain_name(chain);
            self.mend(d, done, cancel)?;
            // One copy, from one listing and one commit: a check that fails for a lock
            // timeout must not insert a second.
            let tried = || {
                self.listing(family, table, Some(chain.builtin))
                    .is_some_and(|text| {
                        let lead = |builtin: &str| leads(d, table, builtin);
                        let lines =
                            jump_lines(&text, std::slice::from_ref(chain), lead, |n| n == 1);
                        let script = format!("*{table}\n{lines}COMMIT\n");
                        lines.is_empty() || self.restore_once(family, &script, Some(cancel)).is_ok()
                    })
            };
            let gone = || no_chain(&self.list(family, table, Some(&name)));
            let hooked = hook_chain(tried, gone, pause, self.tries())?;
            if !hooked {
                return Err(self.spent(format!("cannot hook {name}")));
            }
        }
        if table == "filter" {
            self.restore(family, &script(d, family, table, false), cancel)?;
        }
        done.note(family, table, self.size(family, table));
        Ok(())
    }

    fn size(&self, family: Family, table: &str) -> Option<(u32, u32)> {
        self.sizes.as_ref()?[usize::from(family == Family::V6)]
            .as_ref()?
            .size(table)
    }

    // Restores finished tables that a rewrite took: the check at the end may be a second away.
    fn mend(&self, d: &Desired, done: &mut Done, cancel: &OwnedFd) -> io::Result<()> {
        if !self.strict {
            return Ok(());
        }
        for (family, table) in done.moved(|family, table| self.size(family, table)) {
            tracing::debug!(
                "firewall: {} {table} rewritten during the apply; repairing",
                family.name()
            );
            let one = Dirty::table(family, table);
            if self.write_family(d, family, one, false, cancel)?.is_none() {
                return Err(super::raced_error());
            }
            done.note(family, table, self.size(family, table));
        }
        Ok(())
    }

    fn nat(&self, family: Family) -> bool {
        family == Family::V4 || self.v6 == Ipv6::FilterNat
    }

    fn families(&self) -> impl Iterator<Item = Family> + use<> {
        super::families(self.v6 != Ipv6::Off)
    }

    fn deadline(&self) -> Instant {
        self.until.map_or(soon(), |until| until.min(soon()))
    }

    // nat before filter, so LAN accepts never precede the masquerade.
    fn write_order(&self, d: &Desired, family: Family, tables: Dirty) -> Vec<&'static str> {
        ["nat", "filter"]
            .into_iter()
            .filter(|table| {
                tables.has(family, table)
                    && (*table == "filter" || self.nat(family))
                    && !used(d, family, table).is_empty()
            })
            .collect()
    }

    // A family's tables from one listing in one restore: all with `whole`, else what a rewrite
    // took. `None`: our chains changed otherwise.
    #[cold]
    fn write_family(
        &self,
        d: &Desired,
        family: Family,
        tables: Dirty,
        whole: bool,
        cancel: &OwnedFd,
    ) -> io::Result<Option<Dirty>> {
        let tables = self.write_order(d, family, tables);
        if tables.is_empty() {
            return Ok(Some(Dirty::default()));
        }
        let program = tools(family).2;
        let want = tail_lines(d, family, self.nat(family));
        let parts = std::cell::RefCell::new(Vec::new());
        let wrote = std::cell::Cell::new(Dirty::default());
        let script = || {
            let (code, out) = run(&[program], None, true, None, soon())?;
            if code != 0 {
                return Err(io::Error::other(format!("{program} exited with {code}")));
            }
            let text = String::from_utf8_lossy(&out);
            let mut parts = parts.borrow_mut();
            parts.clear();
            let mut all = String::new();
            for &table in &tables {
                let text = table_section(&text, table);
                let chains = used(d, family, table);
                let tail = if table == "filter" && d.managed {
                    tail_sync(text, &d.iface, &want, true)
                } else {
                    String::new()
                };
                let lead = |builtin: &str| leads(d, table, builtin);
                let part = if whole {
                    replace_script(text, &chains, table, lead, &tail)
                } else if let Some(part) = repair_script(text, &chains, table, lead, &tail) {
                    part
                } else {
                    return Ok(None);
                };
                if !part.is_empty() {
                    parts.push((table, entries_delta(&part, text)));
                    all.push_str(&part);
                }
            }
            Ok(Some(all))
        };
        // Built from that listing, so a retry lists again. The kernel refuses a commit only
        // when the entry count moved after iptables-restore itself read the table.
        let commit = |script: &str| {
            let parts = parts.borrow();
            let before: Vec<_> = parts.iter().map(|(t, _)| self.size(family, t)).collect();
            self.restore_once(family, script, Some(cancel))?;
            Ok(parts
                .iter()
                .zip(before)
                .fold(true, |alone, ((table, delta), before)| {
                    wrote.set(wrote.get() | Dirty::table(family, table));
                    alone & commit_alone(before, self.size(family, table), *delta)
                }))
        };
        Ok(repair_tries(script, commit, self.tries(), pause)?
            .map_err(|failed| self.spent(format!("{}: {failed}", family.name())))?
            .map(|_| wrote.get()))
    }

    // A family in one listing and one restore; false when that cannot be done and the
    // apply goes in steps, the tunnel's drop first.
    fn whole_family(
        &self,
        d: &Desired,
        family: Family,
        cancel: &OwnedFd,
        done: &mut Done,
    ) -> io::Result<bool> {
        if !self.save {
            return Ok(false);
        }
        if self.nat(family) && used(d, family, "nat").is_empty() {
            self.apply_table(d, family, "nat", cancel, done)?;
        }
        match self.write_family(d, family, Dirty::ALL, true, cancel) {
            Ok(Some(_)) => {
                for table in ["filter", "nat"] {
                    done.note(family, table, self.size(family, table));
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Other => {
                tracing::debug!("firewall: {e}; applying {} in steps", family.name());
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    // Only when the kernel says so: anything else was a race and is retried.
    fn ipv6_table_missing(&self, table: &str) -> bool {
        ipv6_listing(table, self.wait).is_ok_and(|listing| listing.is_none())
    }

    #[cold]
    fn table_present(&self, d: &Desired, family: Family, table: &str) -> io::Result<bool> {
        let fault = self.table_fault(d, family, table)?;
        if let Some(fault) = &fault {
            tracing::debug!("firewall: {family:?} {table} not as wanted: {fault}");
        }
        Ok(fault.is_none())
    }

    fn table_fault(&self, d: &Desired, family: Family, table: &str) -> io::Result<Option<String>> {
        let mut argv = if self.save {
            vec![tools(family).2, "-t", table]
        } else {
            vec![tools(family).0, "-t", table, "-S"]
        };
        if !self.save {
            argv.extend_from_slice(self.wait);
        }
        let (code, out) = run(&argv, None, true, None, soon())?;
        if code != 0 {
            return Ok(Some(format!("{} exited with {code}", argv[0])));
        }
        let text = String::from_utf8_lossy(&out);
        let text = if self.save {
            text
        } else {
            saved_form(&text).into()
        };
        let how = (self.nat(family), self.strict);
        Ok(saved_table_fault(d, family, table, &text, how))
    }
}

/// Whether IPv6 failures count: the startup guard has to hold IPv6 where the kernel has it.
fn needs_v6(d: &Desired, kernel: bool) -> bool {
    d.startup.is_some() && kernel
}

impl Backend for Iptables {
    fn name(&self) -> &'static str {
        "iptables"
    }

    #[cold]
    fn apply(&mut self, d: &Desired, cancel: &OwnedFd) -> io::Result<()> {
        d.check()?;
        let needs_v6 = needs_v6(d, std::path::Path::new("/proc/net/if_inet6").exists());
        if needs_v6 && self.v6 == Ipv6::Off {
            return Err(io::Error::other("exit startup needs IPv6 egress filtering"));
        }
        if d.managed && self.save && self.sizes.is_none() {
            let names = ["filter", "nat"];
            self.sizes = Some([false, true].map(|v6| super::tables::Tables::new(v6, &names)));
        }
        let done = &mut Done::default();
        for family in self.families() {
            self.mend(d, done, cancel)?;
            if self.whole_family(d, family, cancel, done)? {
                continue;
            }
            match self.apply_table(d, family, "filter", cancel, done) {
                // A kernel without IPv6 netfilter: run IPv4-only.
                Err(error)
                    if !needs_v6
                        && family == Family::V6
                        && error.kind() == io::ErrorKind::Other
                        && self.ipv6_table_missing("filter") =>
                {
                    tracing::warn!("firewall: no IPv6 filtering, IPv4 only: {error}");
                    self.v6 = Ipv6::Off;
                    continue;
                }
                // Anything else stays an error, so the caller retries and IPv6 stays filtered.
                Err(error) => {
                    if family == Family::V6 && error.kind() == io::ErrorKind::Other {
                        super::note_ipv6_unfiltered(true);
                    }
                    return Err(error);
                }
                Ok(()) => (),
            }
            if self.nat(family) {
                match self.apply_table(d, family, "nat", cancel, done) {
                    Err(error)
                        if family == Family::V6
                            && error.kind() == io::ErrorKind::Other
                            && self.ipv6_table_missing("nat") =>
                    {
                        tracing::warn!("firewall: no IPv6 NAT: {error}");
                        self.v6 = Ipv6::Filter;
                    }
                    other => other?,
                }
            }
            // After nat: an accepted LAN flow is never first seen untranslated.
            if d.managed {
                self.mend(d, done, cancel)?;
                let want = tail_lines(d, family, self.nat(family));
                if self.sync_tails(family, &d.iface, &want, Some(cancel))? {
                    done.note(family, "filter", self.size(family, "filter"));
                }
            }
        }
        self.mend(d, done, cancel)?;
        super::note_ipv6_unfiltered(
            self.v6 == Ipv6::Off && std::path::Path::new("/proc/net/if_inet6").exists(),
        );
        if self.strict
            && !check_listing(
                |strict| {
                    self.strict = strict;
                    let present = self.present(d);
                    self.strict = true;
                    present
                },
                pause,
            )?
        {
            self.strict = false;
            tracing::info!("firewall: rule listing differs from ours; checking rule counts only");
        }
        Ok(())
    }

    fn hurry(&mut self, on: bool) {
        self.hurry = on;
    }

    #[cold]
    fn present(&mut self, d: &Desired) -> io::Result<bool> {
        for family in self.families() {
            for table in ["filter", "nat"] {
                if table == "nat" && !self.nat(family) {
                    continue;
                }
                if !self.table_present(d, family, table)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    // The full apply closes the tunnel while it replaces our chains; a rewrite only took jumps.
    #[cold]
    fn repair(&mut self, d: &Desired, dirty: Dirty, cancel: &OwnedFd) -> io::Result<Option<Dirty>> {
        d.check()?;
        // Also under the startup guard: the chains written back hold its rules, and `leads` puts
        // its jumps first.
        if !self.save || !self.strict {
            return Ok(None);
        }
        let mut wrote = Dirty::default();
        for family in self.families() {
            match self.write_family(d, family, dirty, false, cancel)? {
                None => return Ok(None),
                Some(tables) => wrote |= tables,
            }
        }
        Ok(Some(wrote))
    }

    #[cold]
    fn remove(&mut self, d: &Desired) -> io::Result<()> {
        let until = Instant::now() + REMOVE_TIMEOUT;
        self.hurry = false;
        self.until = Some(until);
        let result = self.remove_until(d, until);
        self.until = None;
        result
    }
}

impl Iptables {
    #[cold]
    fn remove_until(&self, d: &Desired, until: Instant) -> io::Result<()> {
        let tables = self
            .families()
            .flat_map(|family| [(family, "filter"), (family, "nat")])
            .collect();
        retry_each(
            tables,
            until,
            |&(family, table)| self.remove_table(d, family, table, until),
            std::thread::sleep,
            Instant::now,
        )
    }

    #[cold]
    fn remove_table(
        &self,
        d: &Desired,
        family: Family,
        table: &str,
        until: Instant,
    ) -> io::Result<()> {
        let chains = used(d, family, table);
        for chain in &chains {
            if Instant::now() >= until {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
            }
            self.drop_chain(family, table, chain.builtin);
        }
        // The ledger's copy has no managed or sources: delete whatever is ours.
        let tails = if table == "filter" {
            self.sync_tails(family, &d.iface, &[], None).map(drop)
        } else {
            Ok(())
        };
        let names = if chains.is_empty() {
            self.drop_chain(family, table, "POSTROUTING");
            vec![own_chain("POSTROUTING")]
        } else {
            chains.iter().map(chain_name).collect()
        };
        self.verify_removed(family, table, &names)?;
        tails
    }

    fn verify_removed(&self, family: Family, table: &str, names: &[String]) -> io::Result<()> {
        let mut args = vec![tools(family).0, "-t", table, "-S"];
        args.extend_from_slice(self.wait);
        let (code, bytes) = run(&args, None, true, None, self.deadline())?;
        cleanup_result(family, table, code, &String::from_utf8_lossy(&bytes), names)
    }

    #[cold]
    fn drop_chain(&self, family: Family, table: &str, builtin: &str) {
        let name = own_chain(builtin);
        for _ in 0..64 {
            if !self.command(family, &["-t", table, "-D", builtin, "-j", &name]) {
                break;
            }
        }
        self.command(family, &["-t", table, "-F", &name]);
        self.command(family, &["-t", table, "-X", &name]);
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Busy(String);

fn busy(what: String) -> io::Error {
    io::Error::other(Busy(what))
}

fn is_busy(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Busy>)
}

// Every item once, then again only the failed ones, while time is left: a slow
// item cannot use up the time the others need. `now` is the clock.
fn retry_each<T: std::fmt::Debug>(
    mut left: Vec<T>,
    until: Instant,
    mut once: impl FnMut(&T) -> io::Result<()>,
    mut sleep: impl FnMut(Duration),
    mut now: impl FnMut() -> Instant,
) -> io::Result<()> {
    let mut pause = Duration::from_millis(50);
    let mut stuck = 0;
    loop {
        let mut failed: Option<io::Error> = None;
        left.retain(|item| match once(item) {
            Ok(()) => false,
            Err(e) => {
                tracing::debug!("firewall cleanup of {item:?}: {e}");
                // Prefer to report a failure that is no rewrite.
                if failed
                    .as_ref()
                    .is_none_or(|kept| is_busy(kept) && !is_busy(&e))
                {
                    failed = Some(e);
                }
                true
            }
        });
        let Some(error) = failed else {
            return Ok(());
        };
        stuck += u32::from(!is_busy(&error));
        if stuck >= REMOVE_ROUNDS || now() + pause >= until {
            tracing::warn!("firewall cleanup left {left:?}: {error}");
            return Err(error);
        }
        sleep(pause);
        pause = (pause * 2).min(REMOVE_PAUSE_MAX);
    }
}

fn cleanup_confirmed(family: Family, table: &str, code: i32, text: &str, names: &[String]) -> bool {
    if code == 0 {
        return removed(text, names);
    }
    family == Family::V6 && table == "nat" && ipv6_table_unavailable(text)
}

// Rules still listed, or a lock timeout (exit 4), mean a rewrite: retry. Any other listing failure
// is final.
fn cleanup_result(
    family: Family,
    table: &str,
    code: i32,
    text: &str,
    names: &[String],
) -> io::Result<()> {
    if cleanup_confirmed(family, table, code, text, names) {
        return Ok(());
    }
    let what = "firewall cleanup not confirmed".to_owned();
    Err(if matches!(code, 0 | 4) {
        busy(what)
    } else {
        io::Error::other(what)
    })
}

fn ipv6_table_unavailable(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    error.contains("table does not exist")
        || error.contains("address family not supported")
        || (error.contains("modprobe:")
            && error.contains("ip6table_")
            && error.contains("not found"))
}

pub fn ipv6_nat_listing() -> io::Result<Option<String>> {
    ipv6_listing("nat", &["-w"])
}

fn ipv6_listing(table: &str, wait: &[&str]) -> io::Result<Option<String>> {
    let mut args = vec!["ip6tables", "-t", table, "-S"];
    args.extend_from_slice(wait);
    let (code, bytes) = run(&args, None, true, None, soon())?;
    ipv6_nat_result(code, &String::from_utf8_lossy(&bytes))
}

fn ipv6_nat_result(code: i32, text: &str) -> io::Result<Option<String>> {
    if code == 0 {
        Ok(Some(text.to_owned()))
    } else if ipv6_table_unavailable(text) {
        Ok(None)
    } else {
        Err(io::Error::other(format!("ip6tables: {text}")))
    }
}

fn removed(listing: &str, names: &[String]) -> bool {
    !listing.lines().any(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        names.iter().any(|name| {
            words.get(1).is_some_and(|word| *word == name)
                || words
                    .windows(2)
                    .any(|pair| matches!(pair[0], "-j" | "-g") && pair[1] == name)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_startup_guard_needs_ipv6_only_where_the_kernel_has_it() {
        let mut d = crate::firewall::tests::desired_for_tail();
        assert!(!needs_v6(&d, true));
        d.startup = Some(super::super::Startup::default());
        assert!(needs_v6(&d, true));
        assert!(!needs_v6(&d, false));
    }

    fn forward_tail(d: &Desired, family: Family, nat: bool) -> bool {
        !tail_lines(d, family, nat).is_empty()
    }

    #[test]
    fn only_a_forwarding_ndm_zone_gets_the_forward_accept() {
        use Family::{V4, V6};
        let mut d = crate::firewall::tests::desired_for_tail();
        let tails = |d: &Desired| (forward_tail(d, V4, true), forward_tail(d, V6, true));
        assert_eq!(tails(&d), (false, false));
        d.managed = true;
        assert_eq!(tails(&d), (false, false));
        d.advertised = vec!["10.0.0.0/24".parse().unwrap()];
        assert_eq!(tails(&d), (true, false));
        d.advertised = vec!["2001:db8::/64".parse().unwrap()];
        assert_eq!(tails(&d), (false, true));
        d.advertised = vec!["192.168.77.7/24".parse().unwrap()];
        d.exit_node = true;
        assert_eq!(tails(&d), (true, true));
        d.advertised.clear();
        assert_eq!(tails(&d), (false, true));
        d.managed = false;
        assert_eq!(tails(&d), (false, false));
    }

    #[test]
    fn private_segments_get_an_accept_into_the_tunnel() {
        use Family::{V4, V6};
        let mut d = crate::firewall::tests::desired_for_tail();
        d.managed = true;
        d.masquerade_v4 = true;
        d.masquerade_v6 = true;
        d.exit_client = true;
        d.lan_ifaces = Some(vec!["br0".to_owned(), "br2".to_owned()]);
        let lines = |device: &str| {
            format!("-A FORWARD -i {device} -o opkgtun0 -m mark --mark 0x0/0x0 -j ACCEPT")
        };
        for family in [V4, V6] {
            assert_eq!(tail_lines(&d, family, true), [lines("br0"), lines("br2")]);
        }
        assert!(!forward_tail(&d, V6, false));
        d.guard_only = true;
        assert!(!forward_tail(&d, V4, true));
        d.guard_only = false;
        // Sources do not scope ndm's segments: the masquerade takes any.
        d.exit_sources = vec!["10.1.0.0/16".parse().unwrap()];
        d.lan_sources = Some(vec!["192.168.1.0/24".parse().unwrap()]);
        assert_eq!(tail_lines(&d, V4, true), [lines("br0"), lines("br2")]);
        d.lan_ifaces = Some(Vec::new());
        assert!(!forward_tail(&d, V4, true));
        d.lan_ifaces = Some(vec!["br0".to_owned()]);
        d.masquerade_v4 = false;
        assert!(!forward_tail(&d, V4, true));
        assert!(forward_tail(&d, V6, true));
        d.managed = false;
        assert!(!forward_tail(&d, V6, true));
    }

    #[test]
    fn listed_tails_are_only_the_ones_we_tagged() {
        let tag = "-m mark --mark 0x0/0x0 -j ACCEPT";
        let marked = "-m mark --mark 0x40000/0xff0000";
        let listing = format!(
            "-P FORWARD DROP\n\
            -A FORWARD -j ERMINE-FORWARD\n\
            -A FORWARD -j _NDM_SL_FORWARD\n\
            -A FORWARD -i br0 -o br0 -j ACCEPT\n\
            -A FORWARD -d 192.168.1.0/24 -i opkgtun0 {marked} {tag}\n\
            -A FORWARD -s 192.168.1.0/24 -o opkgtun0 {tag}\n\
            -A FORWARD -i opkgtun0 {marked} -j ACCEPT\n\
            -A FORWARD -s 192.168.1.0/24 -o opkgtun0 -j ACCEPT\n\
            -A FORWARD -i opkgtun0 -j ACCEPT\n\
            -A FORWARD -o opkgtun0 {tag}\n\
            -A FORWARD ! -s 10.0.0.0/8 -o opkgtun0 {tag}\n\
            -A FORWARD -s 10.0.0.0/8 -d 10.1.0.0/16 -o opkgtun0 {tag}\n\
            -A FORWARD -s 192.168.1.0/24 -o opkgtun1 {tag}\n\
            -A FORWARD -i br0 -o opkgtun0 {tag}\n\
            -A FORWARD -i br0 -o opkgtun0 -j ACCEPT\n\
            -A FORWARD ! -i br0 -o opkgtun0 {tag}\n\
            -A FORWARD -s 192.168.1.0/24 -i br0 -o opkgtun0 {tag}\n\
            -A FORWARD -i br0 -o opkgtun1 {tag}\n"
        );
        let ours = [
            format!("-A FORWARD -d 192.168.1.0/24 -i opkgtun0 {marked} {tag}"),
            format!("-A FORWARD -s 192.168.1.0/24 -o opkgtun0 {tag}"),
            format!("-A FORWARD -i br0 -o opkgtun0 {tag}"),
        ];
        assert_eq!(listed_tails(&listing, "opkgtun0"), ours);
        let mut d = crate::firewall::tests::desired_for_tail();
        d.managed = true;
        d.exit_node = true;
        d.masquerade_v4 = true;
        d.masquerade_v6 = true;
        d.advertised = vec!["192.168.77.0/24".parse().unwrap()];
        d.lan_ifaces = Some(vec!["br0".to_owned()]);
        for family in [Family::V4, Family::V6] {
            let lines = tail_lines(&d, family, true);
            assert_eq!(lines.len(), 2);
            assert_ne!(lines, Vec::<String>::new());
            assert_eq!(listed_tails(&lines.join("\n"), "opkgtun0"), lines);
        }
    }

    #[test]
    fn the_routes_accept_leads_ndms_masquerade() {
        let mut d = crate::firewall::tests::desired_for_tail();
        d.managed = true;
        assert!(!leads(&d, "nat", "POSTROUTING"));
        d.snat_routes = false;
        assert!(leads(&d, "nat", "POSTROUTING"));
        assert!(!leads(&d, "filter", "INPUT"));
        d.managed = false;
        assert!(!leads(&d, "nat", "POSTROUTING"));
    }

    #[test]
    fn unread_tails_count_tagged_lines_that_do_not_parse_as_ours() {
        let tag = "-m mark --mark 0x0/0x0 -j ACCEPT";
        let ours = format!("-A FORWARD -s 192.168.1.0/24 -o xt0 {tag}\n");
        assert_eq!(unread_tails(&ours, "xt0"), 0);
        let odd = format!("{ours}-A FORWARD -s 192.168.1.0/24 -o xt0 -p all {tag}\n");
        assert_eq!(unread_tails(&odd, "xt0"), 1);
        let other = format!("-A FORWARD -s 192.168.1.0/24 -o xt1 -p all {tag}\n");
        assert_eq!(unread_tails(&other, "xt0"), 0);
    }

    #[test]
    fn tail_sync_leaves_exactly_the_wanted_accepts() {
        crate::testing::manage();
        let tag = "-m mark --mark 0x0/0x0 -j ACCEPT";
        let want = [
            format!("-A FORWARD -o xt0 -s 192.168.1.0/24 {tag}"),
            format!("-A FORWARD -i xt0 -d 10.1.0.0/16 -m mark --mark 0x40000/0xff0000 {tag}"),
        ];
        let ndm = "-A FORWARD -j ERMINE-FORWARD\n-A FORWARD -j _NDM_SL_FORWARD\n";
        let listed = format!(
            "{ndm}-A FORWARD -d 10.1.0.0/16 -i xt0 -m mark --mark 0x40000/0xff0000 {tag}\n\
             -A FORWARD -s 192.168.1.0/24 -o xt0 {tag}\n"
        );
        assert_eq!(tail_sync(&listed, "xt0", &want, true), "");
        assert_eq!(
            tail_sync(ndm, "xt0", &want, true),
            format!("{}\n{}\n", want[0], want[1])
        );
        let stale = format!(
            "{listed}-A FORWARD -s 192.168.2.0/24 -o xt0 {tag}\n-A FORWARD -s 192.168.1.0/24 -o xt0 {tag}\n"
        );
        let sync = tail_sync(&stale, "xt0", &want, true);
        assert_eq!(sync.matches("-D FORWARD ").count(), 4, "{sync}");
        assert!(sync.contains(&format!("-D FORWARD -s 192.168.2.0/24 -o xt0 {tag}\n")));
        assert!(sync.ends_with(&format!("{}\n{}\n", want[0], want[1])));
        let behind = format!("{listed}-A FORWARD -j _NDM_ACL_IN\n");
        assert_eq!(
            tail_sync(&behind, "xt0", &want, true)
                .matches("-D ")
                .count(),
            2
        );
        // A user's own untagged accept is never deleted, even when it is what we want.
        let user = format!("{ndm}-A FORWARD -s 192.168.1.0/24 -o xt0 -j ACCEPT\n");
        let sync = tail_sync(&user, "xt0", &want[..1], true);
        assert_eq!(sync, format!("{}\n", want[0]));
        let gone = tail_sync(&stale, "xt0", &[], true);
        assert_eq!(gone.lines().count(), 4);
        assert!(gone.lines().all(|l| l.starts_with("-D FORWARD ")));
        // Counts only, as for our chains, when this iptables prints rules differently.
        let other = format!(
            "{ndm}-A FORWARD -s 192.168.9.0/24 -o xt0 {tag}\n\
             -A FORWARD -d 10.2.0.0/16 -i xt0 -m mark --mark 0x40000/0xff0000 {tag}\n"
        );
        assert_ne!(tail_sync(&other, "xt0", &want, true), "");
        assert_eq!(tail_sync(&other, "xt0", &want, false), "");
        let swapped = |device: &str| format!("{ndm}-A FORWARD -i {device} -o xt0 {tag}\n");
        let br2 = [format!("-A FORWARD -i br2 -o xt0 {tag}")];
        assert_ne!(tail_sync(&swapped("br0"), "xt0", &br2, false), "");
        assert_eq!(tail_sync(&swapped("br2"), "xt0", &br2, false), "");
        let old = format!("{ndm}-A FORWARD -s 192.168.1.0/24 -o xt0 {tag}\n");
        let device = [format!("-A FORWARD -i br0 -o xt0 {tag}")];
        assert_eq!(
            tail_sync(&old, "xt0", &device, true),
            format!("-D FORWARD -s 192.168.1.0/24 -o xt0 {tag}\n{}\n", device[0])
        );
    }

    #[test]
    fn exit_ipv6_asks_the_zones_of_the_router() {
        crate::testing::manage();
        let mut d = crate::firewall::tests::desired_for_tail();
        d.managed = true;
        d.exit_node = true;
        let want = tail_lines(&d, Family::V6, true);
        let rule = "-A FORWARD -i opkgtun0 -m mark --mark 0x40000/0xff0000 -m mark --mark 0x0/0x0";
        let jump = format!("{rule} -j _NDM_SL_FORWARD\n");
        let sync = |text: &str| tail_sync(text, "opkgtun0", &want, true);
        for ndm in [
            ":_NDM_SL_FORWARD - [0:0]\n-A FORWARD -j _NDM_ACL_OUT\n",
            "-N _NDM_SL_FORWARD\n-A FORWARD -j _NDM_ACL_OUT\n",
        ] {
            assert_eq!(sync(ndm), jump);
            assert_eq!(sync(&format!("{ndm}{jump}")), "");
            assert_eq!(
                sync(&format!("{ndm}{rule} -j ACCEPT\n")),
                format!("-D FORWARD{} -j ACCEPT\n{jump}", &rule[10..])
            );
        }
        // A rewrite took the chain: closed, not open. Without any chain of ndm there are no zones.
        assert_eq!(sync("-A FORWARD -j _NDM_ACL_OUT\n"), "");
        assert_eq!(sync("-P FORWARD ACCEPT\n"), format!("{rule} -j ACCEPT\n"));
    }

    #[test]
    fn exit_traffic_may_leave_through_any_link() {
        let mut d = crate::firewall::tests::desired_for_tail();
        d.managed = true;
        d.exit_node = true;
        for family in [Family::V4, Family::V6] {
            let script = script(&d, family, "filter", false);
            let from_tunnel: Vec<_> = script
                .lines()
                .filter(|l| l.starts_with("-A ERMINE-FORWARD -i opkgtun0"))
                .collect();
            assert!(
                from_tunnel
                    .iter()
                    .any(|l| l.ends_with("-i opkgtun0 -j MARK --set-xmark 0x40000/0xff0000")),
                "{from_tunnel:#?}"
            );
            assert!(
                !from_tunnel.iter().any(|l| l.contains(" -o ")),
                "{from_tunnel:#?}"
            );
        }
    }

    #[test]
    fn the_ipv4_forward_accept_names_each_route() {
        let mut d = crate::firewall::tests::desired_for_tail();
        d.managed = true;
        d.exit_node = true;
        d.advertised = vec![
            "192.168.77.7/24".parse().unwrap(),
            "192.168.0.2/32".parse().unwrap(),
            "fd00::/64".parse().unwrap(),
        ];
        let mark = "-m mark --mark 0x40000/0xff0000 -m mark --mark 0x0/0x0 -j ACCEPT";
        assert_eq!(
            tail_lines(&d, Family::V4, true),
            [
                format!("-A FORWARD -i opkgtun0 -d 192.168.77.0/24 {mark}"),
                format!("-A FORWARD -i opkgtun0 -d 192.168.0.2/32 {mark}"),
            ]
        );
        let zone = mark.replace("ACCEPT", zones());
        assert_eq!(
            tail_lines(&d, Family::V6, true),
            [
                format!("-A FORWARD -i opkgtun0 -d fd00::/64 {mark}"),
                format!("-A FORWARD -i opkgtun0 {zone}"),
            ]
        );
        // iptables -S puts -d first: the repair still sees it as present.
        let listed = format!("-A FORWARD -d 192.168.77.0/24 -i opkgtun0 {mark}");
        assert_eq!(
            tokens(&listed),
            tokens(&tail_lines(&d, Family::V4, true)[0])
        );
        // A default route would accept every marked packet into any segment.
        d.advertised = vec!["0.0.0.0/0".parse().unwrap()];
        assert_eq!(tail_lines(&d, Family::V4, true), Vec::<String>::new());
    }

    #[test]
    fn unavailable_ipv6_nat_is_clean_even_before_apply() -> io::Result<()> {
        let names = vec![own_chain("POSTROUTING")];
        for error in [
            "ip6tables: can't initialize ip6tables table `nat': Table does not exist (do you need to insmod?)",
            "modprobe: FATAL: Module ip6table_nat not found in directory /lib/modules/4.9",
        ] {
            let (code, out) = run(
                &["sh", "-c", "printf '%s' \"$1\" >&2; exit 3", "sh", error],
                None,
                true,
                None,
                soon(),
            )?;
            let text = String::from_utf8_lossy(&out);
            assert!(cleanup_confirmed(Family::V6, "nat", code, &text, &names));
            assert_eq!(ipv6_nat_result(code, &text)?, None);
            assert!(!cleanup_confirmed(Family::V4, "nat", code, &text, &names));
            assert!(!cleanup_confirmed(
                Family::V6,
                "filter",
                code,
                &text,
                &names
            ));
        }
        for error in [
            "",
            "Permission denied (you must be root)",
            "xtables lock: Resource temporarily unavailable",
            "modprobe: ERROR: could not insert ip6table_nat: Operation not permitted",
        ] {
            assert!(!cleanup_confirmed(Family::V6, "nat", 1, error, &names));
            assert!(ipv6_nat_result(1, error).is_err());
        }
        assert_eq!(
            ipv6_nat_result(0, "-P PREROUTING ACCEPT")?,
            Some("-P PREROUTING ACCEPT".into())
        );
        Ok(())
    }

    #[test]
    fn cleanup_requires_absence_of_chains_and_every_jump() {
        let names = vec!["ERMINE-OUTPUT".into()];
        assert!(removed("-P OUTPUT ACCEPT\n-N FOREIGN\n", &names));
        for text in [
            "-N ERMINE-OUTPUT\n",
            "-A OUTPUT -j ERMINE-OUTPUT\n",
            "-A FOREIGN -g ERMINE-OUTPUT\n",
            "-A ERMINE-OUTPUT -j DROP\n",
        ] {
            assert!(!removed(text, &names));
        }
        assert!(removed("-N ERMINE-OUTPUT-OTHER\n", &names));
    }

    #[test]
    fn a_guard_must_precede_existing_accepts() {
        assert!(!head_matches(
            "-P OUTPUT ACCEPT\n-A OUTPUT -j ACCEPT\n-A OUTPUT -j ERMINE-OUTPUT\n",
            "OUTPUT",
            "ERMINE-OUTPUT"
        ));
        assert!(head_matches(
            "-P OUTPUT ACCEPT\n-A OUTPUT -j ERMINE-OUTPUT\n-A OUTPUT -j ACCEPT\n",
            "OUTPUT",
            "ERMINE-OUTPUT"
        ));
        let two = "-A OUTPUT -j ERMINE1-OUTPUT\n-A OUTPUT -j ERMINE-OUTPUT\n-A OUTPUT -j ACCEPT\n";
        assert!(head_matches(two, "OUTPUT", "ERMINE-OUTPUT"));
        assert!(head_matches(two, "OUTPUT", "ERMINE1-OUTPUT"));
        let mut d = super::super::tests::desired();
        d.startup = Some(super::super::Startup::default());
        let chains = used(&d, Family::V4, "filter");
        let output: Vec<_> = (chains.into_iter())
            .filter(|c| c.builtin == "OUTPUT")
            .collect();
        let lines = |text: &str| jump_lines(text, &output, |b| leads(&d, "filter", b), |n| n == 1);
        let late = "-A OUTPUT -j ERMINE-OUTPUT\n-A OUTPUT -j ACCEPT\n-A OUTPUT -j ERMINE-OUTPUT\n";
        assert_eq!(
            lines(late),
            "-D OUTPUT -j ERMINE-OUTPUT\n-D OUTPUT -j ERMINE-OUTPUT\n\
             -I OUTPUT 1 -j ERMINE-OUTPUT\n"
        );
        assert_eq!(lines(two), "");
    }

    #[test]
    fn the_initial_restore_keeps_both_startup_drops() {
        let mut desired = super::super::tests::desired();
        desired.startup = Some(super::super::Startup::default());
        for family in [Family::V4, Family::V6] {
            let text = script(&desired, family, "filter", true);
            assert!(text.contains("-A ERMINE-OUTPUT -j DROP\n"), "{text}");
            assert!(text.contains("-A ERMINE-FORWARD -j DROP\n"), "{text}");
            assert!(text.contains("--mark 0x80000/0xff0000 -j RETURN"), "{text}");
        }
    }

    #[test]
    fn startup_keeps_dhcp_and_unicast_ipv6_neighbor_discovery() {
        let mut desired = super::super::tests::desired();
        desired.startup = Some(super::super::Startup::default());
        let v4 = script(&desired, Family::V4, "filter", false);
        assert!(v4.contains("-A ERMINE-OUTPUT -p udp -m udp --sport 68 --dport 67 -j RETURN"));
        assert!(!v4.contains("ipv6-icmp"));
        let v6 = script(&desired, Family::V6, "filter", false);
        assert!(v6.contains("--sport 546 --dport 547 -j RETURN"));
        for kind in 133..=136 {
            assert!(v6.contains(&format!(
                "-A ERMINE-OUTPUT -p ipv6-icmp -m icmp6 --icmpv6-type {kind} -j RETURN"
            )));
        }
        assert!(!v6.contains("-A ERMINE-FORWARD -p ipv6-icmp"));
    }

    // ndm's rewrite after our ACL write can take the chains while this check retries.
    #[test]
    fn a_rewrite_during_the_check_ends_it_at_once() {
        use super::{TRIES, check_listing};
        let mut pauses = 0;
        let mut lists = Vec::new();
        let gone = check_listing(
            |strict| {
                lists.push(strict);
                Ok(false)
            },
            |_| pauses += 1,
        );
        assert!(gone.is_err_and(|e| crate::firewall::is_raced(&e)));
        assert_eq!((lists, pauses), (vec![true, false], 0));
        let mut strict = [false, true].into_iter();
        let mut pauses = 0;
        let same = check_listing(
            |exact| Ok(!exact || strict.next().unwrap_or(true)),
            |_| pauses += 1,
        );
        assert_eq!((same.ok(), pauses), (Some(true), 1));
        let mut pauses = 0;
        let format = check_listing(|exact| Ok(!exact), |_| pauses += 1);
        assert_eq!((format.ok(), pauses), (Some(false), TRIES - 1));
    }

    #[test]
    fn a_jump_to_a_chain_a_rewrite_took_ends_the_tries_at_once() {
        use super::{TRIES, hook_chain};
        let (mut tries, mut pauses) = (0, 0);
        let gone = hook_chain(
            || {
                tries += 1;
                false
            },
            || true,
            |attempt| pauses += u32::from(attempt > 0),
            TRIES,
        );
        assert!(gone.is_err_and(|e| crate::firewall::is_raced(&e)));
        assert_eq!((tries, pauses), (1, 0));
        let mut tries = 0;
        let held = hook_chain(
            || {
                tries += 1;
                tries == 3
            },
            || false,
            |_| (),
            TRIES,
        );
        assert_eq!((held.ok(), tries), (Some(true), 3));
        let mut tries = 0;
        let never = hook_chain(
            || {
                tries += 1;
                false
            },
            || false,
            |_| (),
            TRIES,
        );
        assert_eq!((never.ok(), tries), (Some(false), TRIES));
        let mut tries = 0;
        let hurried = hook_chain(
            || {
                tries += 1;
                false
            },
            || false,
            |_| (),
            2,
        );
        assert_eq!((hurried.ok(), tries), (Some(false), 2));
    }

    // ndm can take the IPv4 tables while the apply is at IPv6.
    #[test]
    fn an_apply_sees_a_finished_table_a_rewrite_moved() {
        use super::Done;
        let mut done = Done::default();
        let sizes = std::cell::RefCell::new(vec![
            (Family::V4, "filter", (900, 30)),
            (Family::V4, "nat", (400, 9)),
        ]);
        let read = |family, table: &str| {
            let sizes = sizes.borrow();
            sizes
                .iter()
                .find(|(f, t, _)| (*f, *t) == (family, table))
                .map(|s| s.2)
        };
        assert_eq!(done.moved(read), [], "nothing finished yet");
        done.note(Family::V4, "filter", read(Family::V4, "filter"));
        done.note(Family::V4, "nat", read(Family::V4, "nat"));
        done.note(Family::V6, "filter", read(Family::V6, "filter"));
        assert_eq!(done.moved(read), []);
        sizes.borrow_mut()[0].2 = (500, 12);
        assert_eq!(done.moved(read), [(Family::V4, "filter")]);
        done.note(Family::V4, "filter", read(Family::V4, "filter"));
        assert_eq!(done.moved(read), []);
        assert_eq!(done.0.len(), 2);
    }

    #[test]
    fn removal_tries_every_table_then_retries_only_the_raced_ones() {
        let mut tries = Vec::new();
        let mut slept = Duration::ZERO;
        let mut v4_filter_fails = 2;
        let result = retry_each(
            vec!["v4 filter", "v4 nat", "v6 filter", "v6 nat"],
            Instant::now() + Duration::from_secs(15),
            |&t| {
                tries.push(t);
                if t == "v4 filter" && v4_filter_fails > 0 {
                    v4_filter_fails -= 1;
                    return Err(io::Error::other("raced"));
                }
                Ok(())
            },
            |d| slept += d,
            Instant::now,
        );
        assert!(result.is_ok());
        assert_eq!(
            tries,
            [
                "v4 filter",
                "v4 nat",
                "v6 filter",
                "v6 nat",
                "v4 filter",
                "v4 filter"
            ]
        );
        assert_eq!(slept, Duration::from_millis(150));
        // A removal failing without a rewrite stops after REMOVE_ROUNDS; the rest are done.
        let (mut rounds, mut done) = (0, Vec::new());
        let result = retry_each(
            vec!["stuck", "v6 filter"],
            Instant::now() + Duration::from_secs(15),
            |&t| {
                if t == "stuck" {
                    rounds += 1;
                    return Err(io::Error::other("stuck"));
                }
                done.push(t);
                Ok(())
            },
            |_| {},
            Instant::now,
        );
        assert!(result.is_err());
        assert_eq!(rounds, REMOVE_ROUNDS);
        assert_eq!(done, ["v6 filter"]);
        let mut rounds = 0;
        let result = retry_each(
            vec!["raced", "stuck"],
            Instant::now() + Duration::from_secs(15),
            |&t| {
                if t == "raced" {
                    return Err(busy("raced".to_owned()));
                }
                rounds += 1;
                Err(io::Error::other("stuck"))
            },
            |_| {},
            Instant::now,
        );
        assert!(result.is_err_and(|e| !is_busy(&e)));
        assert_eq!(rounds, REMOVE_ROUNDS);
    }

    // Failures without a rewrite end it after REMOVE_ROUNDS. Only the pauses move the clock.
    #[test]
    fn removal_outlasts_a_rewrite_storm_and_stops_at_the_deadline() {
        use std::cell::Cell;
        let start = Instant::now();
        let clock = Cell::new(start);
        let until = start + REMOVE_TIMEOUT;
        let storm = |ends: Duration, hard: bool| {
            clock.set(start);
            let (mut rounds, mut longest) = (0u32, Duration::ZERO);
            let result = retry_each(
                vec!["v4 filter"],
                until,
                |_| {
                    rounds += 1;
                    if clock.get() - start >= ends {
                        Ok(())
                    } else if hard && rounds % 2 == 0 {
                        Err(io::Error::other("no iptables"))
                    } else {
                        Err(busy("firewall cleanup not confirmed".to_owned()))
                    }
                },
                |d| {
                    longest = longest.max(d);
                    clock.set(clock.get() + d);
                },
                || clock.get(),
            );
            (result, rounds, longest)
        };
        let (result, rounds, longest) = storm(Duration::from_secs(10), false);
        assert!(result.is_ok(), "{result:?}");
        assert!((REMOVE_ROUNDS + 1..=16).contains(&rounds), "{rounds}");
        assert_eq!(longest, REMOVE_PAUSE_MAX);
        let (result, rounds, _) = storm(Duration::from_secs(60), false);
        assert!(result.as_ref().is_err_and(is_busy), "{result:?}");
        assert!(rounds <= 16, "{rounds}");
        assert!(clock.get() < until);
        let (result, rounds, _) = storm(Duration::from_secs(60), true);
        assert!(result.as_ref().is_err_and(|e| !is_busy(e)), "{result:?}");
        assert_eq!(rounds, 2 * REMOVE_ROUNDS);
    }

    fn bare() -> super::Iptables {
        super::Iptables {
            v6: super::Ipv6::Off,
            wait: &[],
            restore_wait: &[],
            save: true,
            strict: true,
            until: None,
            sizes: None,
            hurry: false,
        }
    }

    #[test]
    fn the_nat_table_is_written_before_filter() {
        let d = crate::firewall::tests::desired();
        assert_eq!(
            bare().write_order(&d, Family::V4, crate::firewall::Dirty::ALL),
            ["nat", "filter"]
        );
    }

    #[test]
    fn removal_counts_spent_tries_and_unconfirmed_cleanup_as_rewrites() {
        let mut fw = super::Iptables {
            save: false,
            strict: false,
            ..bare()
        };
        assert!(!is_busy(&fw.spent("cannot".to_owned())));
        fw.until = Some(Instant::now());
        let spent = fw.spent("cannot".to_owned());
        assert!(is_busy(&spent) && spent.kind() == io::ErrorKind::Other);
        assert_eq!(spent.to_string(), "cannot");
    }

    #[test]
    fn an_unconfirmed_cleanup_is_a_rewrite_only_when_the_rules_were_listed() {
        let names = vec![own_chain("FORWARD")];
        let left = format!("-A FORWARD -j {}", names[0]);
        let check =
            |family, table, code, text: &str| cleanup_result(family, table, code, text, &names);
        assert!(check(Family::V4, "filter", 0, "-P FORWARD ACCEPT").is_ok());
        assert!(check(Family::V4, "filter", 0, &left).is_err_and(|e| is_busy(&e)));
        assert!(check(Family::V4, "filter", 4, "xtables lock").is_err_and(|e| is_busy(&e)));
        for (code, text) in [
            (3, "Permission denied (you must be root)"),
            (
                3,
                "can't initialize iptables table `nat': Table does not exist",
            ),
            (1, ""),
        ] {
            assert!(check(Family::V4, "nat", code, text).is_err_and(|e| !is_busy(&e)));
        }
        let gone = "ip6tables: can't initialize ip6tables table `nat': Table does not exist";
        assert!(check(Family::V6, "nat", 3, gone).is_ok());
    }

    #[test]
    fn only_a_listing_that_ran_says_the_chain_is_gone() {
        use super::no_chain;
        assert!(no_chain(&Ok((1, Vec::new()))));
        assert!(!no_chain(&Ok((0, Vec::new()))));
        assert!(!no_chain(&Ok((4, Vec::new()))));
        assert!(!no_chain(&Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out"
        ))));
    }

    #[test]
    fn a_removal_past_its_deadline_stops_the_tail_sync() {
        let fw = super::Iptables {
            until: Some(Instant::now()),
            ..bare()
        };
        let result = fw.sync_tails(Family::V4, "xt0", &[], None);
        assert!(result.is_err_and(|e| e.kind() == io::ErrorKind::TimedOut));
    }

    // A restore that fails twice counts as a race: the 50 ms reads after our ndm write retry it.
    #[test]
    fn in_a_hurry_a_spent_retry_is_a_race() {
        let mut fw = bare();
        assert_eq!(fw.tries(), super::TRIES);
        let failed = fw.spent("cannot hook ERMINE-INPUT".to_owned());
        assert!(!crate::firewall::is_raced(&failed));
        assert_eq!(failed.to_string(), "cannot hook ERMINE-INPUT");
        crate::firewall::Backend::hurry(&mut fw, true);
        assert_eq!(fw.tries(), 2);
        assert!(crate::firewall::is_raced(
            &fw.spent("cannot hook".to_owned())
        ));
    }

    #[test]
    fn a_repair_beside_another_commit_lists_once_more() {
        use super::repair_tries;
        let run = |scripts: &[&str], commits: &[Result<bool, &str>], most| {
            let mut scripts = scripts.iter();
            let mut commits = commits.iter();
            let (mut lists, mut pauses) = (0, 0);
            let done = repair_tries(
                || {
                    lists += 1;
                    Ok(Some((*scripts.next().expect("a listing")).to_owned()))
                },
                |_| match commits.next().expect("a commit") {
                    Ok(alone) => Ok(*alone),
                    Err(e) => Err(std::io::Error::other(*e)),
                },
                most,
                |_| pauses += 1,
            );
            (done, lists, pauses)
        };
        let ok = |(done, lists, _): (io::Result<_>, i32, i32)| (done.unwrap(), lists);
        assert_eq!(ok(run(&["x"], &[Ok(true)], 2)), (Ok(Some(true)), 1));
        assert_eq!(ok(run(&[""], &[], 2)), (Ok(Some(false)), 1));
        assert_eq!(
            ok(run(&["x", "x", ""], &[Err("busy"), Ok(false)], 2)),
            (Ok(Some(true)), 3)
        );
        // Out of tries with something left: every commit landed, so it is a race.
        let (done, lists, pauses) = run(&["x", "x", "x"], &[Ok(false), Ok(false)], 2);
        assert!(done.is_err_and(|e| crate::firewall::is_raced(&e)));
        assert_eq!((lists, pauses), (3, 2));
        assert_eq!(
            ok(run(&["x", "x"], &[Err("busy"), Err("busy")], 2)),
            (Err("busy".to_owned()), 2)
        );
    }

    #[test]
    fn a_failed_version_probe_is_tried_again() {
        let cache = std::sync::OnceLock::new();
        assert_eq!(restore_wait_in(&cache, || None), <[&str; 0]>::default());
        assert_eq!(
            restore_wait_in(&cache, || Some((1, 8, 7))),
            ["-w", LOCK_WAIT]
        );
        assert_eq!(
            restore_wait_in(&cache, || panic!("read once")),
            ["-w", LOCK_WAIT]
        );
        let old = std::sync::OnceLock::new();
        assert_eq!(
            restore_wait_in(&old, || Some((1, 4, 21))),
            <[&str; 0]>::default()
        );
    }

    #[test]
    fn tools_do_not_get_the_auth_key() -> io::Result<()> {
        let key = std::ffi::OsStr::new("ERMINE_AUTH_KEY");
        assert!(command(&["true"])?.get_envs().any(|e| e == (key, None)));
        Ok(())
    }

    #[test]
    fn spawn_rejects_empty_argv() {
        assert_eq!(
            spawn(&[], false, false).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn capture_rejects_truncated_evidence() {
        let result = run(
            &[
                "sh",
                "-c",
                "head -c 8388607 /dev/zero; sleep 0.05; printf xx",
            ],
            None,
            true,
            None,
            soon(),
        );
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
    }

    #[test]
    fn blocked_stdin_obeys_deadline() {
        let start = Instant::now();
        let error = run(
            &["sleep", "30"],
            Some(&vec![0; 1 << 20]),
            false,
            None,
            start + Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn blocked_stdin_cancellation_kills_and_reaps() -> io::Result<()> {
        let dir = ermine_core::testing::TempDir::new("iptables-child")?;
        let path = dir.join("pid");
        let (cancel, cancelled) = super::super::cancel_pair()?;
        let (result, elapsed) = std::thread::scope(|scope| {
            // Cancel only once the child has published its pid: emulators start slowly.
            let waiter = scope.spawn(|| {
                let give_up = Instant::now() + Duration::from_secs(5);
                while !path.exists() && Instant::now() < give_up {
                    std::thread::sleep(Duration::from_millis(10));
                }
                drop(cancel);
                Instant::now()
            });
            let result = run(
                &[
                    "sh",
                    "-c",
                    "echo $$ > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec sleep 30",
                    "sh",
                    path.to_str().unwrap(),
                ],
                Some(&vec![0; 1 << 20]),
                false,
                Some(std::os::fd::AsFd::as_fd(&cancelled)),
                soon(),
            );
            let end = Instant::now();
            (result, end - waiter.join().unwrap())
        });
        let pid = std::fs::read_to_string(&path)?
            .trim()
            .parse::<i32>()
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert!(elapsed < Duration::from_secs(5));
        assert_eq!(
            rustix::process::waitpid(
                rustix::process::Pid::from_raw(pid),
                rustix::process::WaitOptions::NOHANG
            )
            .err(),
            Some(rustix::io::Errno::CHILD)
        );
        Ok(())
    }

    #[test]
    fn input_and_output_make_progress_together() -> io::Result<()> {
        let input = vec![42; 1 << 20];
        let (code, out) = run(&["cat"], Some(&input), true, None, soon())?;
        assert_eq!(code, 0);
        assert_eq!(out, input);
        Ok(())
    }

    #[test]
    fn repair_restores_only_what_a_rewrite_took() {
        let mut d = super::super::tests::desired();
        d.exit_node = true;
        d.managed = true;
        let chains = used(&d, Family::V6, "filter");
        let tail = tail_lines(&d, Family::V6, true);
        let sync = |text: &str| tail_sync(text, &d.iface, &tail, true);
        let rules = script(&d, Family::V6, "filter", false);
        let jumps: String = hooks(&d, Family::V6, "filter")
            .lines()
            .filter(|l| !tail.iter().any(|t| t == l))
            .fold(String::new(), |mut out, l| {
                let _ = writeln!(out, "{l}");
                out
            });
        let bare = rules.replace("COMMIT\n", "");

        let whole = format!("{bare}{jumps}{}\n", tail[0]);
        assert_eq!(
            repair_script(&whole, &chains, "filter", |_| false, &sync(&whole)).as_deref(),
            Some("")
        );

        let repair = repair_script(&bare, &chains, "filter", |_| false, &sync(&bare)).unwrap();
        assert!(repair.starts_with("*filter\n") && repair.ends_with("COMMIT\n"));
        assert_eq!(repair.matches("-I ").count(), chains.len());
        assert!(repair.contains(&tail[0]));
        assert!(!repair.contains(":ERMINE") && !repair.contains("-j DROP"));

        let first = jumps.lines().next().unwrap();
        let some = format!("{bare}{first}\n{}\n", tail[0]);
        let repair = repair_script(&some, &chains, "filter", |_| false, &sync(&some)).unwrap();
        assert_eq!(repair.matches("-I ").count(), chains.len() - 1);
        assert!(!repair.contains("FORWARD -i"));

        let twice = format!("{bare}{}\n{}\n", tail[0], tail[0]);
        let repair = repair_script(&twice, &chains, "filter", |_| false, &sync(&twice)).unwrap();
        assert_eq!(repair.matches("-D FORWARD").count(), 2);
        assert_eq!(repair.matches(&tail[0]).count(), 1);
        assert_eq!(repair.matches("COMMIT").count(), 1);

        let changed = bare.replacen("-j DROP", "-j ACCEPT", 1);
        assert_eq!(
            repair_script(&changed, &chains, "filter", |_| false, ""),
            None
        );
        let gone = bare.replace(":ERMINE-INPUT", ":OTHER");
        assert_eq!(repair_script(&gone, &chains, "filter", |_| false, ""), None);

        let empty = "*filter\nCOMMIT\n";
        let repair = repair_script(empty, &chains, "filter", |_| false, &sync(empty)).unwrap();
        for line in rules.lines().filter(|l| l.starts_with([':', '-'])) {
            assert!(repair.contains(line), "{line}");
        }
        assert_eq!(repair.matches("-I ").count(), chains.len());
        assert!(repair.contains(&tail[0]));
        assert_eq!(repair.matches("COMMIT").count(), 1);
    }

    // Both exit defaults are in, so the guard has let go. A full apply would close the tunnel.
    #[test]
    fn a_steady_exit_node_rewrite_gets_a_narrow_repair() {
        let mut d = super::super::tests::desired();
        d.exit_node = true;
        d.managed = true;
        d.startup = Some(super::super::Startup {
            installed: [true, true],
            ..Default::default()
        });
        for family in [Family::V4, Family::V6] {
            let chains = used(&d, family, "filter");
            let bare = script(&d, family, "filter", false).replace("COMMIT\n", "");
            let lead = |b: &str| leads(&d, "filter", b);
            let repair = repair_script(&bare, &chains, "filter", lead, "").unwrap();
            assert_eq!(repair.matches("-I ").count(), chains.len(), "{repair}");
            assert!(!repair.contains(":ERMINE") && !repair.contains("-j DROP"));
        }
    }

    #[test]
    fn a_rewrite_under_the_startup_guard_gets_the_guard_back_in_one_commit() {
        let mut d = super::super::tests::desired();
        d.exit_node = true;
        d.managed = true;
        d.startup = Some(super::super::Startup::default());
        for family in [Family::V4, Family::V6] {
            let chains = used(&d, family, "filter");
            let whole = script(&d, family, "filter", false);
            let lead = |b: &str| leads(&d, "filter", b);
            let taken = "*filter\n:INPUT ACCEPT [0:0]\n-A FORWARD -j ACCEPT\n-A OUTPUT -j ACCEPT\n";
            let repair = repair_script(taken, &chains, "filter", lead, "").unwrap();
            let rules = whole.replace("COMMIT\n", "");
            assert!(repair.starts_with(&rules), "{repair}");
            assert!(repair.contains("-j DROP"), "the guard's drops");
            for chain in &chains {
                let jump = format!("-I {} 1 -j {}\n", chain.builtin, chain_name(chain));
                assert!(repair.contains(&jump), "{repair}");
            }
            assert_eq!(repair.matches("COMMIT").count(), 1);
            let behind = format!(
                "{rules}-A FORWARD -j ACCEPT\n{}",
                hooks(&d, family, "filter")
            );
            let repair = repair_script(&behind, &chains, "filter", lead, "").unwrap();
            assert!(
                repair.contains("-D FORWARD -j ERMINE-FORWARD\n-I FORWARD 1 -j"),
                "{repair}"
            );
        }
    }

    #[test]
    fn a_commit_that_moved_the_count_by_more_than_ours_is_seen() {
        use super::{commit_alone, entries_delta};
        let wiped = "*filter\n:ERMINE-INPUT - [0:0]\n:ERMINE-FORWARD - [0:0]\n\
                     -A ERMINE-INPUT -j DROP\n-A ERMINE-FORWARD -i xt0 -j DROP\n\
                     -I INPUT 1 -j ERMINE-INPUT\n-I FORWARD 1 -j ERMINE-FORWARD\nCOMMIT\n";
        assert_eq!(entries_delta(wiped, ""), 8);
        let hoist = "*filter\n-D FORWARD -j ERMINE-FORWARD\n-D FORWARD -j ERMINE-FORWARD\n\
                     -I FORWARD 1 -j ERMINE-FORWARD\nCOMMIT\n";
        assert_eq!(entries_delta(hoist, ""), -1);
        let there = ":ERMINE-INPUT - [0:0]\n-A ERMINE-INPUT -j ACCEPT\n-A ERMINE-INPUT -j DROP\n\
                     -A ERMINE-INPUT -j DROP\n";
        assert_eq!(entries_delta(wiped, there), 8 - 2 - 3);
        let wiped = entries_delta(wiped, "");
        assert!(commit_alone(Some((120, 9000)), Some((128, 9900)), wiped));
        assert!(!commit_alone(Some((120, 9000)), Some((129, 9990)), wiped));
        assert!(!commit_alone(Some((120, 9000)), Some((121, 9090)), wiped));
        assert!(commit_alone(None, None, wiped));
        assert!(commit_alone(Some((120, 9000)), None, wiped));
    }

    // ndm may rewrite during an apply: a family goes in with one restore of one listing, nat first.
    #[test]
    fn an_apply_writes_a_table_in_one_commit() {
        let mut d = super::super::tests::desired();
        d.exit_node = true;
        d.managed = true;
        d.startup = Some(super::super::Startup::default());
        let chains = used(&d, Family::V4, "filter");
        let lead = |b: &str| leads(&d, "filter", b);
        let rules = script(&d, Family::V4, "filter", false).replace("COMMIT\n", "");
        let taken = "*filter\n:INPUT ACCEPT [0:0]\n-A FORWARD -j ACCEPT\n-A OUTPUT -j ACCEPT\n";
        let whole = replace_script(taken, &chains, "filter", lead, "");
        assert_eq!(
            Some(&whole),
            repair_script(taken, &chains, "filter", lead, "").as_ref()
        );
        let held = format!("{rules}{}", hooks(&d, Family::V4, "filter"));
        assert_eq!(
            replace_script(&held, &chains, "filter", lead, ""),
            format!("{rules}COMMIT\n")
        );
        let stale = "*filter\n:ERMINE-FORWARD - [0:0]\n-A ERMINE-FORWARD -j ACCEPT\n\
                     -A INPUT -j ERMINE-INPUT\n-A INPUT -j ERMINE-INPUT\n\
                     -A FORWARD -j ACCEPT\n-A FORWARD -j ERMINE-FORWARD\n\
                     -A OUTPUT -j ERMINE-OUTPUT\n";
        let whole = replace_script(
            stale,
            &chains,
            "filter",
            lead,
            "-A FORWARD -i xt0 -j ACCEPT\n",
        );
        assert!(whole.starts_with(&rules), "{whole}");
        let after = &whole[rules.len()..];
        assert_eq!(
            after,
            "-D INPUT -j ERMINE-INPUT\n-D INPUT -j ERMINE-INPUT\n-I INPUT 1 -j ERMINE-INPUT\n\
             -D FORWARD -j ERMINE-FORWARD\n-I FORWARD 1 -j ERMINE-FORWARD\n\
             -A FORWARD -i xt0 -j ACCEPT\nCOMMIT\n"
        );
        assert_eq!(whole.matches("COMMIT").count(), 1);
    }

    // The listing of every table, cut to one: mangle has its own FORWARD.
    #[test]
    fn a_table_is_read_from_a_save_of_all_tables() {
        use super::table_section;
        let all = "# Generated\n*mangle\n:FORWARD ACCEPT [0:0]\n-A FORWARD -j MARK\nCOMMIT\n\
                   # Completed\n*filter\n:FORWARD DROP [0:0]\n-A FORWARD -j ERMINE-FORWARD\n\
                   COMMIT\n*nat\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n";
        assert_eq!(
            table_section(all, "filter"),
            "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -j ERMINE-FORWARD\n"
        );
        assert_eq!(
            table_section(all, "nat"),
            "*nat\n:POSTROUTING ACCEPT [0:0]\n"
        );
        assert_eq!(table_section(all, "raw"), "");
        assert_eq!(table_section(&all[12..], "mangle").lines().count(), 3);
    }

    // One more `iptables -S` per chain would wait for the xtables lock.
    #[test]
    fn a_check_reads_the_leading_jumps_from_the_save() {
        let mut d = super::super::tests::desired();
        d.exit_node = true;
        d.managed = true;
        d.startup = Some(super::super::Startup::default());
        let rules = script(&d, Family::V4, "filter", false).replace("COMMIT\n", "");
        let jumps = hooks(&d, Family::V4, "filter");
        let how = (true, true);
        let held = format!("{rules}{jumps}");
        assert_eq!(
            saved_table_fault(&d, Family::V4, "filter", &held, how),
            None
        );
        let behind = format!("{rules}-A FORWARD -j ACCEPT\n{jumps}");
        assert_eq!(
            saved_table_fault(&d, Family::V4, "filter", &behind, how).as_deref(),
            Some("jump to ERMINE-FORWARD not first in FORWARD")
        );
        assert!(saved_table_fault(&d, Family::V4, "filter", &rules, how).is_some());
    }

    fn saved_matches(text: &str, chains: &[Chain<'_>], strict: bool) -> bool {
        saved_fault(text, chains, strict).is_none()
    }

    #[test]
    fn a_failed_check_names_what_it_found() {
        let d = super::super::tests::desired();
        let chains = used(&d, Family::V4, "filter");
        let rules = script(&d, Family::V4, "filter", false).replace("COMMIT\n", "");
        let jumps = hooks(&d, Family::V4, "filter");
        let whole = format!("{rules}{jumps}");
        assert_eq!(saved_fault(&whole, &chains, true), None);
        let gone = rules.replace(":ERMINE-INPUT - [0:0]\n", "");
        assert_eq!(
            saved_fault(&gone, &chains, true).as_deref(),
            Some("chain ERMINE-INPUT missing")
        );
        assert_eq!(
            saved_fault(&rules, &chains, true).as_deref(),
            Some("jump from INPUT to ERMINE-INPUT missing")
        );
        let changed = whole.replacen("-j DROP", "-j ACCEPT", 1);
        assert!(
            saved_fault(&changed, &chains, true).is_some_and(|f| f.ends_with("rules differ")),
            "{changed}"
        );
    }

    #[test]
    fn a_repair_puts_a_leading_jump_back_first() {
        let mut d = super::super::tests::desired();
        d.exit_node = true;
        d.managed = true;
        d.snat_routes = false;
        assert!(leads(&d, "nat", "POSTROUTING"));
        let chains = used(&d, Family::V4, "nat");
        let name = chain_name(&chains[0]);
        let bare = script(&d, Family::V4, "nat", false).replace("COMMIT\n", "");
        let lead = |b: &str| leads(&d, "nat", b);
        let first =
            format!("{bare}-A POSTROUTING -j {name}\n-A POSTROUTING -o eth3 -j MASQUERADE\n");
        assert_eq!(
            repair_script(&first, &chains, "nat", lead, "").as_deref(),
            Some("")
        );
        let behind =
            format!("{bare}-A POSTROUTING -o eth3 -j MASQUERADE\n-A POSTROUTING -j {name}\n");
        let repair = repair_script(&behind, &chains, "nat", lead, "").unwrap();
        assert_eq!(
            repair,
            format!("*nat\n-D POSTROUTING -j {name}\n-I POSTROUTING 1 -j {name}\nCOMMIT\n")
        );
    }

    #[test]
    fn restore_scripts_snapshot() {
        let mut d = super::super::tests::desired();
        d.exit_node = true;
        d.exit_client = true;
        d.exit_sources = vec![
            "192.168.1.0/24".parse().unwrap(),
            "fd00:1::/64".parse().unwrap(),
        ];
        assert_eq!(
            script(&d, Family::V4, "filter", false),
            "*filter\n:ERMINE-INPUT - [0:0]\n:ERMINE-FORWARD - [0:0]\n:ERMINE-OUTPUT - [0:0]\n\
             -A ERMINE-INPUT -i lo -s 100.64.0.0/10 -j ACCEPT\n\
             -A ERMINE-INPUT -i lo -j RETURN\n\
             -A ERMINE-INPUT -i ermine0 -j ACCEPT\n\
             -A ERMINE-INPUT ! -i ermine0 -p udp -m udp --dport 41641 -j ACCEPT\n\
             -A ERMINE-INPUT ! -i ermine0 -s 100.115.92.0/23 -j RETURN\n\
             -A ERMINE-INPUT ! -i ermine0 -s 100.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN\n\
             -A ERMINE-INPUT ! -i ermine0 -s 100.64.0.0/10 -j DROP\n\
             -A ERMINE-FORWARD -i ermine0 -j MARK --set-xmark 0x40000/0xff0000\n\
             -A ERMINE-FORWARD -m mark --mark 0x40000/0xff0000 -j ACCEPT\n\
             -A ERMINE-FORWARD -o ermine0 -s 100.64.0.0/10 -j DROP\n\
             -A ERMINE-FORWARD -o ermine0 -j ACCEPT\n\
             -A ERMINE-FORWARD -i ermine0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
             -A ERMINE-FORWARD -i ermine0 -j DROP\n\
             -A ERMINE-OUTPUT -j RETURN\nCOMMIT\n"
        );
        assert_eq!(
            script(&d, Family::V4, "filter", true),
            "*filter\n:ERMINE-INPUT - [0:0]\n:ERMINE-FORWARD - [0:0]\n:ERMINE-OUTPUT - [0:0]\n\
             -A ERMINE-FORWARD -i ermine0 -j DROP\nCOMMIT\n"
        );
        assert_eq!(
            script(&d, Family::V6, "nat", false),
            "*nat\n:ERMINE-POSTROUTING - [0:0]\n\
             -A ERMINE-POSTROUTING -m mark --mark 0x40000/0xff0000 -j MASQUERADE\n\
             -A ERMINE-POSTROUTING -o ermine0 -d fd7a:115c:a1e0::/48 -j RETURN\n\
             -A ERMINE-POSTROUTING -o ermine0 -s fd7a:115c:a1e0::/48 -j RETURN\n\
             -A ERMINE-POSTROUTING -o ermine0 -s fd00:1::/64 -j MASQUERADE\nCOMMIT\n"
        );
    }

    #[test]
    fn commands_capture_and_are_killed_on_cancel() -> io::Result<()> {
        let (code, out) = run(&["cat"], Some(b"*filter\n"), true, None, soon())?;
        assert_eq!((code, out.as_slice()), (0, &b"*filter\n"[..]));
        assert_eq!(run(&["false"], None, false, None, soon())?.0, 1);
        let start = Instant::now();
        let late = start + Duration::from_millis(50);
        let error = run(&["sleep", "30"], None, false, None, late).err();
        assert_eq!(error.map(|e| e.kind()), Some(io::ErrorKind::TimedOut));
        assert!(start.elapsed() < Duration::from_secs(10));
        let (cancel, cancelled) = super::super::cancel_pair()?;
        drop(cancel);
        let start = Instant::now();
        let fd = std::os::fd::AsFd::as_fd(&cancelled);
        let error = run(&["sleep", "30"], None, true, Some(fd), soon()).err();
        assert_eq!(error.map(|e| e.kind()), Some(io::ErrorKind::Interrupted));
        assert!(start.elapsed() < Duration::from_secs(10));
        Ok(())
    }

    #[test]
    fn a_mark_with_a_full_mask_is_written_as_saved() {
        let mut d = super::super::tests::desired();
        let host = "192.168.1.2/32".parse().unwrap();
        d.startup = Some(super::super::Startup {
            bypasses: vec![(host, "br-lan".into(), 0xa0, u32::MAX)],
            ..Default::default()
        });
        let text = script(&d, Family::V4, "filter", false);
        assert!(text.contains(" -m mark --mark 0xa0 "), "{text}");
    }

    #[test]
    fn saved_rules_with_own_conntrack_addresses_match() {
        let mut d = super::super::tests::desired();
        d.managed = true;
        d.own = vec![
            "100.64.0.7/32".parse().unwrap(),
            "fd7a:115c:a1e0::7/128".parse().unwrap(),
        ];
        for (family, bare, other) in [
            (Family::V4, "100.64.0.7", "100.64.0.0/10"),
            (Family::V6, "fd7a:115c:a1e0::7", "fd7a:115c:a1e0::/48"),
        ] {
            let chains = used(&d, family, "filter");
            let text = script(&d, family, "filter", false);
            assert!(text.contains(&format!(" -m conntrack --ctrepldst {bare} -j DROP")));
            assert!(text.contains(&format!(
                " -m conntrack --ctrepldst {other} --ctorigdst {bare} -j DROP"
            )));
            assert!(text.contains(&format!(" -m conntrack ! --ctrepldst {other} -j RETURN")));
            assert!(!text.contains(&format!("{bare}/")));
            if family == Family::V4 {
                assert!(text.contains(
                    " -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN"
                ));
            }
            let mut save = String::from("*filter\n");
            for (builtin, chain) in [
                ("INPUT", "ERMINE-INPUT"),
                ("FORWARD", "ERMINE-FORWARD"),
                ("OUTPUT", "ERMINE-OUTPUT"),
            ] {
                let _ = writeln!(save, "-A {builtin} -j {chain}");
            }
            // iptables-save puts the direction last and the original destination first.
            let merged = format!("--ctdir REPLY --ctrepldst {bare}");
            let saved = format!("--ctrepldst {bare} --ctdir REPLY");
            let pair = format!("--ctrepldst {other} --ctorigdst {bare}");
            let saved_pair = format!("--ctorigdst {bare} --ctrepldst {other}");
            assert!(text.contains(&merged) && text.contains(&pair), "{text}");
            for line in text.lines().filter(|l| l.starts_with("-A ")) {
                save.push_str(&line.replace(&merged, &saved).replace(&pair, &saved_pair));
                save.push('\n');
            }
            save.push_str("COMMIT\n");
            assert!(saved_matches(&save, &chains, true), "{save}");
            // Two separate conntrack matches are not the merged one.
            let old = save.replace(
                &saved,
                &format!("--ctdir REPLY -m conntrack --ctrepldst {bare}"),
            );
            assert!(!saved_matches(&old, &chains, true), "{old}");
        }
    }

    // iptables-save orders options its own way.
    #[test]
    fn saved_rules_are_compared_by_contents() {
        let d = super::super::tests::desired();
        let chains = used(&d, Family::V4, "filter");
        let save = "*filter\n:INPUT DROP [0:0]\n:ERMINE-INPUT - [0:0]\n:ERMINE-FORWARD - [0:0]\n:ERMINE-OUTPUT - [0:0]\n\
            -A INPUT -j ERMINE-INPUT\n-A FORWARD -j ERMINE-FORWARD\n-A OUTPUT -j ERMINE-OUTPUT\n\
            -A ERMINE-INPUT -i lo -s 100.64.0.0/10 -j ACCEPT\n\
            -A ERMINE-INPUT -i lo -j RETURN\n\
            -A ERMINE-INPUT -i ermine0 -j ACCEPT\n\
            -A ERMINE-INPUT ! -i ermine0 -p udp -m udp --dport 41641 -j ACCEPT\n\
            -A ERMINE-INPUT -s 100.115.92.0/23 ! -i ermine0 -j RETURN\n\
            -A ERMINE-INPUT -s 100.64.0.0/10 ! -i ermine0 -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN\n\
            -A ERMINE-INPUT -s 100.64.0.0/10 ! -i ermine0 -j DROP\n\
            -A ERMINE-FORWARD -d 192.168.1.0/24 -i ermine0 -j MARK --set-xmark 0x40000/0xff0000\n\
            -A ERMINE-FORWARD -m mark --mark 0x40000/0xff0000 -j ACCEPT\n\
            -A ERMINE-FORWARD -s 100.64.0.0/10 -o ermine0 -j DROP\n\
            -A ERMINE-FORWARD -o ermine0 -j ACCEPT\n\
            -A ERMINE-FORWARD -i ermine0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
            -A ERMINE-FORWARD -i ermine0 -j DROP\n\
            -A ERMINE-OUTPUT -j RETURN\nCOMMIT\n";
        assert!(saved_matches(save, &chains, true));
        assert!(!saved_matches(
            &save.replace("41641", "41642"),
            &chains,
            true
        ));
        assert!(saved_matches(
            &save.replace("41641", "41642"),
            &chains,
            false
        ));
        assert!(!saved_matches(
            &save.replace("-A INPUT -j ERMINE-INPUT\n", ""),
            &chains,
            false
        ));
        let staged = save
            .lines()
            .filter(|l| !l.starts_with("-A ERMINE-FORWARD") || l.ends_with("-i ermine0 -j DROP"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!saved_matches(&staged, &chains, false));
    }
}
