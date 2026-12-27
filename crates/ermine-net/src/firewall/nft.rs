//! `nf_tables` over nfnetlink: our own `ermine` tables, plus regular chains
//! jumped from every other filter input/forward and nat postrouting base
//! chain, as tailscaled hooks its ts-* chains. Each change is one atomic batch.
use std::io;
use std::ops::Range;
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use ipnet::IpNet;

use super::{Backend, Chain, Desired, FORWARD_MARK, Family, MARK_MASK, Match, Verdict, chains};
use crate::netlink::{
    self, NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_REQUEST, attr, attrs, finish, nest,
    nf_header,
};

const SUBSYS: u16 = 10; // NFNL_SUBSYS_NFTABLES
const BATCH_BEGIN: u16 = 16;
const BATCH_END: u16 = 17;
const NEWTABLE: u16 = SUBSYS << 8;
const GETTABLE: u16 = (SUBSYS << 8) | 1;
const DELTABLE: u16 = (SUBSYS << 8) | 2;
const NEWCHAIN: u16 = (SUBSYS << 8) | 3;
const GETCHAIN: u16 = (SUBSYS << 8) | 4;
const DELCHAIN: u16 = (SUBSYS << 8) | 5;
const NEWRULE: u16 = (SUBSYS << 8) | 6;
const GETRULE: u16 = (SUBSYS << 8) | 7;
const DELRULE: u16 = (SUBSYS << 8) | 8;
const GETGEN: u16 = (SUBSYS << 8) | 16;
const NFPROTO_UNSPEC: u8 = 0;
const NFPROTO_INET: u8 = 1;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;
const FAMILY: &str = "ermine";
const TIMEOUT: Duration = Duration::from_secs(5);

const TABLE_NAME: u16 = 1;
const TABLE_FLAGS: u16 = 2;
const TABLE_OWNER: u64 = 2;
const CHAIN_TABLE: u16 = 1;
const CHAIN_NAME: u16 = 3;
const CHAIN_HOOK: u16 = 4;
const CHAIN_POLICY: u16 = 5;
const CHAIN_TYPE: u16 = 7;
const HOOK_NUM: u16 = 1;
const HOOK_PRIORITY: u16 = 2;
const RULE_TABLE: u16 = 1;
const RULE_CHAIN: u16 = 2;
const RULE_HANDLE: u16 = 3;
const RULE_EXPRESSIONS: u16 = 4;
const LIST_ELEM: u16 = 1;
const EXPR_NAME: u16 = 1;
const EXPR_DATA: u16 = 2;
const DATA_VALUE: u16 = 1;
const DATA_VERDICT: u16 = 2;
const VERDICT_CODE: u16 = 1;
const VERDICT_CHAIN: u16 = 2;
const REG_VERDICT: u32 = 0;
const REG_1: u32 = 1;
const META_MARK: u32 = 3;
const META_IIFNAME: u32 = 6;
const META_OIFNAME: u32 = 7;
const META_NFPROTO: u32 = 15;
const META_L4PROTO: u32 = 16;
const CMP_EQ: u32 = 0;
const CMP_NEQ: u32 = 1;
const BASE_NETWORK: u32 = 1;
const BASE_TRANSPORT: u32 = 2;
const CT_STATE: u32 = 0;
const CT_DIRECTION: u32 = 1;
const CT_DST: u32 = 9;
const CT_DIR_ORIGINAL: u8 = 0;
const CT_DIR_REPLY: u8 = 1;
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;
const NFT_JUMP: i32 = -3;
const NFT_RETURN: i32 = -5;
const HOOK_INPUT: u32 = 1;
const HOOK_FORWARD: u32 = 2;
const HOOK_OUTPUT: u32 = 3;
const HOOK_POSTROUTING: u32 = 4;
const CT_ESTABLISHED_RELATED: u32 = 2 | 4;
const CT_RELATED: u32 = 4;

#[derive(Debug)]
pub(super) struct Nft {
    socket: OwnedFd,
    seq: u32,
    v6: bool,
    nat: [bool; 2],
}

#[derive(Debug)]
struct ChainInfo {
    family: u8,
    table: String,
    name: String,
    hook: Option<u32>,
    kind: String,
}

#[derive(Debug)]
struct RuleInfo {
    family: u8,
    table: String,
    chain: String,
    handle: u64,
    jump: Option<String>,
}

#[derive(Debug)]
struct Hook<'a> {
    family: u8,
    table: &'a str,
    chain: &'a str,
    model: &'static str,
}

fn table() -> &'static str {
    ermine_core::instance::nft_table()
}
fn probe_table() -> String {
    format!("{}-probe", table())
}
fn ours(model: &str) -> String {
    format!("{}-{model}", table())
}
// Our regular chains in foreign tables: `ermine-*` for slot 0, `ermine1-*` for slot 1.
fn owned(name: &str) -> bool {
    name.strip_prefix(table())
        .is_some_and(|rest| rest.starts_with('-'))
}

struct Batch {
    out: Vec<u8>,
    first: u32,
    seq: u32,
    last: usize,
}

impl Batch {
    fn new(first: u32) -> Self {
        let mut out = Vec::with_capacity(8192);
        let start = nf_header(
            &mut out,
            BATCH_BEGIN,
            NLM_F_REQUEST,
            first,
            NFPROTO_UNSPEC,
            SUBSYS,
        );
        finish(&mut out, start);
        Self {
            out,
            first,
            seq: first,
            last: 0,
        }
    }

    fn msg(&mut self, kind: u16, flags: u16, family: u8, body: &mut dyn FnMut(&mut Vec<u8>)) {
        self.seq = self.seq.wrapping_add(1);
        let start = nf_header(
            &mut self.out,
            kind,
            NLM_F_REQUEST | flags,
            self.seq,
            family,
            0,
        );
        body(&mut self.out);
        finish(&mut self.out, start);
        self.last = start;
    }

    fn table(&mut self, kind: u16, family: u8, name: &str) {
        let flags = if kind == NEWTABLE { NLM_F_CREATE } else { 0 };
        self.msg(kind, flags, family, &mut |o| {
            strz(o, TABLE_NAME, name);
            if kind == NEWTABLE {
                be32(o, TABLE_FLAGS, 0);
            }
        });
    }

    fn chain(&mut self, family: u8, table: &str, name: &str, hook: Option<&Chain<'_>>) {
        self.msg(NEWCHAIN, NLM_F_CREATE, family, &mut |o| {
            strz(o, CHAIN_TABLE, table);
            strz(o, CHAIN_NAME, name);
            if let Some(chain) = hook {
                nest(o, CHAIN_HOOK, &mut |o| {
                    be32(o, HOOK_NUM, chain.hook);
                    be32(o, HOOK_PRIORITY, chain.priority.cast_unsigned());
                });
                be32(o, CHAIN_POLICY, NF_ACCEPT);
                strz(o, CHAIN_TYPE, chain.table);
            }
        });
    }

    fn del_chain(&mut self, family: u8, table: &str, name: &str) {
        self.msg(DELCHAIN, 0, family, &mut |o| {
            strz(o, CHAIN_TABLE, table);
            strz(o, CHAIN_NAME, name);
        });
    }

    fn rule(
        &mut self,
        family: u8,
        table: &str,
        chain: &str,
        prepend: bool,
        exprs: &mut dyn FnMut(&mut Vec<u8>),
    ) {
        let flags = if prepend {
            NLM_F_CREATE
        } else {
            NLM_F_CREATE | NLM_F_APPEND
        };
        self.msg(NEWRULE, flags, family, &mut |o| {
            strz(o, RULE_TABLE, table);
            strz(o, RULE_CHAIN, chain);
            nest(o, RULE_EXPRESSIONS, exprs);
        });
    }

    fn del_rules(&mut self, family: u8, table: &str, chain: &str, handle: Option<u64>) {
        self.msg(DELRULE, 0, family, &mut |o| {
            strz(o, RULE_TABLE, table);
            strz(o, RULE_CHAIN, chain);
            if let Some(handle) = handle {
                attr(o, RULE_HANDLE, &handle.to_be_bytes());
            }
        });
    }

    // One acknowledgement for the batch: one per message overflows the receive buffer. Errors
    // always come, that of the commit under the first sequence number.
    fn done(mut self) -> (Vec<u8>, Range<u32>) {
        if self.seq != self.first {
            let flags = &mut self.out[self.last + 6..][..2];
            let acked = u16::from_ne_bytes([flags[0], flags[1]]) | NLM_F_ACK;
            flags.copy_from_slice(&acked.to_ne_bytes());
        }
        let last = self.seq;
        let start = nf_header(
            &mut self.out,
            BATCH_END,
            NLM_F_REQUEST,
            last.wrapping_add(1),
            NFPROTO_UNSPEC,
            SUBSYS,
        );
        finish(&mut self.out, start);
        (self.out, self.first..last.wrapping_add(1))
    }
}

fn proto(family: Family) -> u8 {
    match family {
        Family::V4 => NFPROTO_IPV4,
        Family::V6 => NFPROTO_IPV6,
    }
}

fn own_chains(d: &Desired, family: Family, nat: bool) -> Vec<Chain<'_>> {
    chains(d, family)
        .into_iter()
        .filter(|c| nat || c.table != "nat")
        .collect()
}

fn own(b: &mut Batch, d: &Desired, family: Family, nat: bool, table: &str, marker: Option<&str>) {
    let p = proto(family);
    b.table(NEWTABLE, p, table);
    b.table(DELTABLE, p, table);
    b.table(NEWTABLE, p, table);
    for chain in own_chains(d, family, nat) {
        b.chain(p, table, chain.name, Some(&chain));
        for rule in &chain.rules {
            b.rule(p, table, chain.name, false, &mut |o| {
                rule_exprs(o, rule, None);
            });
        }
    }
    if let Some(marker) = marker {
        b.chain(p, table, marker, None);
    }
}

impl Nft {
    fn open() -> io::Result<Self> {
        Ok(Self {
            socket: netlink::socket(libc::NETLINK_NETFILTER)?,
            seq: 1,
            v6: false,
            nat: [false; 2],
        })
    }

    pub(super) fn recovery() -> io::Result<Self> {
        let mut nft = Self::open()?;
        nft.v6 = nft.dump(GETTABLE)?.iter().any(|b| {
            b.first() == Some(&NFPROTO_IPV6)
                && b.get(4..).and_then(|a| find_attr(a, TABLE_NAME)).map(text) == Some(table())
        });
        Ok(nft)
    }
    fn exchange(
        &mut self,
        out: &[u8],
        seqs: Range<u32>,
        cancel: Option<&OwnedFd>,
    ) -> io::Result<()> {
        let never;
        let cancel = if let Some(cancel) = cancel {
            cancel
        } else {
            never = super::cancel_pair()?;
            &never.1
        };
        netlink::exchange(&self.socket, out, seqs, cancel.as_fd(), TIMEOUT).map_err(|error| {
            match error {
                netlink::Error::Io(error) | netlink::Error::Op { source: error, .. } => error,
                other => io::Error::other(other.to_string()),
            }
        })
    }

    fn next_seq(&mut self, count: u32) -> u32 {
        if self.seq > u32::MAX / 2 {
            self.seq = 1;
        }
        let seq = self.seq;
        self.seq += count;
        seq
    }

    fn dump(&mut self, kind: u16) -> io::Result<Vec<Vec<u8>>> {
        let seq = self.next_seq(1);
        let replies = netlink::dump_on(&self.socket, kind, &[NFPROTO_UNSPEC, 0, 0, 0], seq)?;
        // A dump answers with the NEW message, one below its GET.
        let want = kind - 1;
        Ok(replies
            .into_iter()
            .filter(|(k, _)| *k == want)
            .map(|(_, body)| body)
            .collect())
    }

    fn chains(&mut self) -> io::Result<Vec<ChainInfo>> {
        // Only the owner may change such a table, as firewalld's: one refusal undoes the batch.
        static WARNED: std::sync::Once = std::sync::Once::new();
        let owned: Vec<(u8, String)> = self
            .dump(GETTABLE)?
            .iter()
            .filter_map(|b| owned_table(b))
            .collect();
        if let Some((_, name)) = owned.first() {
            WARNED.call_once(|| {
                tracing::warn!(
                    "firewall: only its owner may change table {name}; allow the tunnel there"
                );
            });
        }
        Ok(self
            .dump(GETCHAIN)?
            .iter()
            .filter_map(|b| parse_chain(b))
            .filter(|c| {
                !(owned.iter()).any(|(family, name)| *family == c.family && *name == c.table)
            })
            .collect())
    }

    fn rules(&mut self) -> io::Result<Vec<RuleInfo>> {
        Ok(self
            .dump(GETRULE)?
            .iter()
            .filter_map(|b| parse_rule(b))
            .collect())
    }

    #[cold]
    fn try_batch(&mut self, d: &Desired, family: Family, nat: bool) -> io::Result<()> {
        let seq = self.next_seq(1 << 16);
        let mut b = Batch::new(seq);
        let probe = probe_table();
        own(&mut b, d, family, nat, &probe, None);
        b.table(DELTABLE, proto(family), &probe);
        let (out, seqs) = b.done();
        self.exchange(&out, seqs, None)
    }

    #[cold]
    fn try_family(&mut self, d: &Desired, family: Family) -> io::Result<bool> {
        // The rules after the startup guard need NAT too.
        let d = &Desired {
            guard_only: false,
            ..d.clone()
        };
        let nat = d
            .masquerade(family)
            .then(|| self.try_batch(d, family, true));
        if matches!(nat, Some(Ok(()))) {
            return Ok(true);
        }
        self.try_batch(d, family, false)?;
        // `probe` handles IPv4.
        if let Some(Err(error)) = nat
            && family == Family::V6
        {
            tracing::warn!("firewall: no IPv6 NAT in nf_tables: {error}");
        }
        Ok(false)
    }

    fn hooks<'a>(&self, d: &Desired, chains: &'a [ChainInfo]) -> Vec<Hook<'a>> {
        if d.own_scope {
            return Vec::new();
        }
        chains
            .iter()
            .filter(|c| !c.table.starts_with(FAMILY))
            .filter_map(|c| {
                let nat = match c.family {
                    NFPROTO_IPV4 => self.nat[0] && d.masquerade_v4,
                    NFPROTO_IPV6 if self.v6 => self.nat[1] && d.masquerade_v6,
                    NFPROTO_INET => {
                        (self.nat[0] && d.masquerade_v4)
                            || (self.v6 && self.nat[1] && d.masquerade_v6)
                    }
                    _ => return None,
                };
                let model = match (c.hook?, c.kind.as_str()) {
                    (HOOK_INPUT, "filter") => "input",
                    (HOOK_FORWARD, "filter") => "forward",
                    (HOOK_OUTPUT, "filter") => "output",
                    (HOOK_POSTROUTING, "nat") if nat => "postrouting",
                    _ => return None,
                };
                Some(Hook {
                    family: c.family,
                    table: &c.table,
                    chain: &c.name,
                    model,
                })
            })
            .collect()
    }

    // Rules of our regular chain `model` in a foreign table of `family`;
    // inet tables get both families, each behind an nfproto check.
    fn foreign_rules<'a>(
        &self,
        d: &'a Desired,
        family: u8,
        model: &str,
    ) -> Vec<(Option<u8>, super::Rule<'a>)> {
        let mut out = Vec::new();
        for (f, nat) in super::families(self.v6).zip(self.nat) {
            let p = proto(f);
            if family != p && family != NFPROTO_INET {
                continue;
            }
            let guard = (family == NFPROTO_INET).then_some(p);
            for chain in own_chains(d, f, nat) {
                if chain.name == model {
                    out.extend(chain.rules.into_iter().map(|r| (guard, r)));
                }
            }
        }
        out
    }

    fn marker(&self, d: &Desired) -> String {
        let mut b = Batch::new(1);
        for (family, nat) in super::families(self.v6).zip(self.nat) {
            own(&mut b, d, family, nat, table(), None);
        }
        let (out, _) = b.done();
        format!("{}-{:016x}", table(), ermine_core::small::fnv1a(&out))
    }

    #[cold]
    fn install(
        &self,
        d: &Desired,
        seq: u32,
        chains: &[ChainInfo],
        rules: &[RuleInfo],
    ) -> (Vec<u8>, Range<u32>) {
        let mut b = Batch::new(seq);
        let marker = self.marker(d);
        let hooks = self.hooks(d, chains);
        Self::unhook(&mut b, chains, rules, |c| {
            !hooks
                .iter()
                .any(|h| h.family == c.family && h.table == c.table && ours(h.model) == c.name)
        });
        for (family, nat) in super::families(self.v6).zip(self.nat) {
            let marker = (family == Family::V4).then_some(marker.as_str());
            own(&mut b, d, family, nat, table(), marker);
        }
        let mut made: Vec<(u8, &str, &str)> = Vec::new();
        for h in &hooks {
            if made.contains(&(h.family, h.table, h.model)) {
                continue;
            }
            made.push((h.family, h.table, h.model));
            let name = ours(h.model);
            b.chain(h.family, h.table, &name, None);
            b.del_rules(h.family, h.table, &name, None);
            for (guard, rule) in self.foreign_rules(d, h.family, h.model) {
                b.rule(h.family, h.table, &name, false, &mut |o| {
                    rule_exprs(o, &rule, guard);
                });
            }
        }
        for h in &hooks {
            let name = ours(h.model);
            b.rule(h.family, h.table, h.chain, true, &mut |o| {
                jump_or_verdict(o, NFT_JUMP.cast_unsigned(), Some(&name));
            });
        }
        b.done()
    }

    fn unhook(
        b: &mut Batch,
        chains: &[ChainInfo],
        rules: &[RuleInfo],
        drop_chain: impl Fn(&ChainInfo) -> bool,
    ) {
        for r in rules.iter().filter(|r| !r.table.starts_with(FAMILY)) {
            // `chains` leaves out tables that only their owner may change.
            let open = (chains.iter()).any(|c| c.family == r.family && c.table == r.table);
            if open && r.jump.as_deref().is_some_and(owned) {
                b.del_rules(r.family, &r.table, &r.chain, Some(r.handle));
            }
        }
        for c in chains.iter().filter(|c| !c.table.starts_with(FAMILY)) {
            if owned(&c.name) && c.hook.is_none() && drop_chain(c) {
                b.del_rules(c.family, &c.table, &c.name, None);
                b.del_chain(c.family, &c.table, &c.name);
            }
        }
    }

    // iptables-nft keeps its rules in ip/ip6 tables with upper-case base chains. False with
    // another input or forward chain: a drop there needs our accept, which iptables cannot add.
    fn iptables_nft(chains: &[ChainInfo]) -> bool {
        let iptables = |c: &ChainInfo| {
            matches!(c.family, NFPROTO_IPV4 | NFPROTO_IPV6)
                && matches!(
                    c.table.as_str(),
                    "filter" | "nat" | "mangle" | "raw" | "security"
                )
                && c.hook.is_some()
                && c.name.bytes().all(|b| b.is_ascii_uppercase())
        };
        let native = |c: &ChainInfo| {
            matches!(c.family, NFPROTO_IPV4 | NFPROTO_IPV6 | NFPROTO_INET)
                && matches!(c.hook, Some(HOOK_INPUT | HOOK_FORWARD))
                && c.kind == "filter"
                && !c.table.starts_with(FAMILY)
                && !iptables(c)
        };
        chains.iter().any(iptables) && !chains.iter().any(native)
    }

    #[cold]
    pub(super) fn probe(d: &Desired, forced: bool) -> io::Result<Self> {
        let mut nft = Self::open()?;
        let seq = nft.next_seq(1);
        let mut out = Vec::new();
        let start = nf_header(
            &mut out,
            GETGEN,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            NFPROTO_UNSPEC,
            0,
        );
        finish(&mut out, start);
        nft.exchange(&out, seq..seq + 1, None)?;
        if !forced && !d.own_scope && Self::iptables_nft(&nft.chains()?) {
            return Err(iptables_manages());
        }
        nft.nat[0] = nft.try_family(d, Family::V4)?;
        match nft.try_family(d, Family::V6) {
            Ok(nat) => (nft.v6, nft.nat[1]) = (true, nat),
            Err(e) => tracing::warn!("firewall: nf_tables without IPv6 ({e}); IPv4 only"),
        }
        let ipv6 = std::path::Path::new("/proc/net/if_inet6").exists();
        super::note_ipv6_unfiltered(ipv6 && !nft.v6);
        if d.masquerade_v4 && !nft.nat[0] && !forced {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no IPv4 NAT in nf_tables",
            ));
        }
        Ok(nft)
    }
}

fn iptables_manages() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "iptables-nft manages the firewall",
    )
}

impl Backend for Nft {
    fn name(&self) -> &'static str {
        "nft"
    }

    #[cold]
    fn apply(&mut self, d: &Desired, cancel: &OwnedFd) -> io::Result<()> {
        d.check()?;
        if d.startup.is_some() && !self.v6 && std::path::Path::new("/proc/net/if_inet6").exists() {
            return Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT));
        }
        let chains = self.chains()?;
        // iptables-nft made its tables after the probe: `apply_with` falls back to iptables if it
        // is there. Not under the startup guard with our rules in those tables: iptables cannot
        // list them, and the guard must hold throughout.
        let hooked = |c: &ChainInfo| !c.table.starts_with(FAMILY) && owned(&c.name);
        if super::forced().is_empty()
            && !d.own_scope
            && Self::iptables_nft(&chains)
            && !(d.startup.is_some() && chains.iter().any(hooked))
            && super::iptables_backend().is_ok()
        {
            return Err(iptables_manages());
        }
        let rules = self.rules()?;
        let seq = self.next_seq(1 << 16);
        let (out, seqs) = self.install(d, seq, &chains, &rules);
        self.exchange(&out, seqs, Some(cancel))
    }

    #[cold]
    fn present(&mut self, d: &Desired) -> io::Result<bool> {
        let chains = self.chains()?;
        let rules = self.rules()?;
        let count = |family: u8, table: &str, chain: &str| {
            rules
                .iter()
                .filter(|r| r.family == family && r.table == table && r.chain == chain)
                .count()
        };
        let marker = self.marker(d);
        for (family, nat) in super::families(self.v6).zip(self.nat) {
            let p = proto(family);
            let want = own_chains(d, family, nat);
            let have = chains
                .iter()
                .filter(|c| c.family == p && c.table == table());
            let extra = usize::from(family == Family::V4);
            if have.clone().count() != want.len() + extra
                || (extra == 1 && !have.clone().any(|c| c.name == marker))
                || want
                    .iter()
                    .any(|c| count(p, table(), c.name) != c.rules.len())
            {
                return Ok(false);
            }
        }
        for h in self.hooks(d, &chains) {
            let name = ours(h.model);
            let exists = chains
                .iter()
                .any(|c| c.family == h.family && c.table == h.table && c.name == name);
            let jumped = rules.iter().any(|r| {
                r.family == h.family
                    && r.table == h.table
                    && r.chain == h.chain
                    && r.jump.as_deref() == Some(name.as_str())
            });
            if !exists
                || !jumped
                || count(h.family, h.table, &name) != self.foreign_rules(d, h.family, h.model).len()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    #[cold]
    fn remove(&mut self, _d: &Desired) -> io::Result<()> {
        let chains = self.chains()?;
        let rules = self.rules()?;
        let seq = self.next_seq(1 << 16);
        let mut b = Batch::new(seq);
        Self::unhook(&mut b, &chains, &rules, |_| true);
        let mut families: Vec<u8> = super::families(self.v6).map(proto).collect();
        families.extend(
            chains
                .iter()
                .filter(|c| c.table == table())
                .map(|c| c.family),
        );
        for family in ermine_core::small::sorted_dedup(families) {
            b.table(NEWTABLE, family, table());
            b.table(DELTABLE, family, table());
        }
        let (out, seqs) = b.done();
        self.exchange(&out, seqs, None)
    }
}

fn strz(out: &mut Vec<u8>, kind: u16, s: &str) {
    let mut data = Vec::with_capacity(s.len() + 1);
    data.extend_from_slice(s.as_bytes());
    data.push(0);
    attr(out, kind, &data);
}

fn be32(out: &mut Vec<u8>, kind: u16, value: u32) {
    attr(out, kind, &value.to_be_bytes());
}

fn expr(out: &mut Vec<u8>, name: &str, body: &mut dyn FnMut(&mut Vec<u8>)) {
    nest(out, LIST_ELEM, &mut |o| {
        strz(o, EXPR_NAME, name);
        nest(o, EXPR_DATA, body);
    });
}

fn meta(out: &mut Vec<u8>, key: u32) {
    expr(out, "meta", &mut |o| {
        be32(o, 2, key); // NFTA_META_KEY
        be32(o, 1, REG_1); // NFTA_META_DREG
    });
}

fn cmp(out: &mut Vec<u8>, op: u32, data: &[u8]) {
    expr(out, "cmp", &mut |o| {
        be32(o, 1, REG_1); // NFTA_CMP_SREG
        be32(o, 2, op); // NFTA_CMP_OP
        nest(o, 3, &mut |o| attr(o, DATA_VALUE, data)); // NFTA_CMP_DATA
    });
}

fn payload(out: &mut Vec<u8>, base: u32, offset: u32, len: u32) {
    expr(out, "payload", &mut |o| {
        be32(o, 1, REG_1); // NFTA_PAYLOAD_DREG
        be32(o, 2, base);
        be32(o, 3, offset);
        be32(o, 4, len);
    });
}

fn bitwise(out: &mut Vec<u8>, mask: &[u8], xor: Option<&[u8]>) {
    let len = u32::try_from(mask.len()).unwrap_or(u32::MAX);
    let zeros = [0u8; 16];
    let xor = xor.unwrap_or(&zeros[..mask.len().min(16)]);
    expr(out, "bitwise", &mut |o| {
        be32(o, 1, REG_1); // NFTA_BITWISE_SREG
        be32(o, 2, REG_1); // NFTA_BITWISE_DREG
        be32(o, 3, len);
        nest(o, 4, &mut |o| attr(o, DATA_VALUE, mask)); // NFTA_BITWISE_MASK
        nest(o, 5, &mut |o| attr(o, DATA_VALUE, xor)); // NFTA_BITWISE_XOR
    });
}

fn verdict(out: &mut Vec<u8>, code: u32) {
    jump_or_verdict(out, code, None);
}

fn jump_or_verdict(out: &mut Vec<u8>, code: u32, chain: Option<&str>) {
    expr(out, "immediate", &mut |o| {
        be32(o, 1, REG_VERDICT); // NFTA_IMMEDIATE_DREG
        nest(o, 2, &mut |o| {
            nest(o, DATA_VERDICT, &mut |o| {
                be32(o, VERDICT_CODE, code);
                if let Some(chain) = chain {
                    strz(o, VERDICT_CHAIN, chain);
                }
            });
        });
    });
}

fn set_mark(out: &mut Vec<u8>) {
    meta(out, META_MARK);
    bitwise(
        out,
        &(!MARK_MASK).to_ne_bytes(),
        Some(&FORWARD_MARK.to_ne_bytes()),
    );
    expr(out, "meta", &mut |o| {
        be32(o, 2, META_MARK); // NFTA_META_KEY
        be32(o, 3, REG_1); // NFTA_META_SREG
    });
}

fn ifname(name: &str) -> [u8; 16] {
    let mut buf = [0; 16];
    let n = name.len().min(15);
    buf[..n].copy_from_slice(&name.as_bytes()[..n]);
    buf
}

#[cold]
fn address(out: &mut Vec<u8>, op: u32, net: IpNet, v4_offset: u32, v6_offset: u32) {
    if net.prefix_len() == 0 {
        return;
    }
    let (offset, len) = if net.addr().is_ipv4() {
        (v4_offset, 4)
    } else {
        (v6_offset, 16)
    };
    payload(out, BASE_NETWORK, offset, len);
    compare_prefix(out, op, net);
}

fn compare_prefix(out: &mut Vec<u8>, op: u32, net: IpNet) {
    let (bytes, mask, full) = match net {
        IpNet::V4(n) => (
            n.network().octets().to_vec(),
            n.netmask().octets().to_vec(),
            32,
        ),
        IpNet::V6(n) => (
            n.network().octets().to_vec(),
            n.netmask().octets().to_vec(),
            128,
        ),
    };
    if net.prefix_len() < full {
        bitwise(out, &mask, None);
    }
    cmp(out, op, &bytes);
}

fn ct_state(out: &mut Vec<u8>, bits: u32) {
    expr(out, "ct", &mut |o| {
        be32(o, 2, CT_STATE); // NFTA_CT_KEY
        be32(o, 1, REG_1); // NFTA_CT_DREG
    });
    bitwise(out, &bits.to_ne_bytes(), None);
    cmp(out, CMP_NEQ, &0u32.to_ne_bytes());
}

fn ct_reply(out: &mut Vec<u8>) {
    expr(out, "ct", &mut |o| {
        be32(o, 2, CT_DIRECTION); // NFTA_CT_KEY
        be32(o, 1, REG_1); // NFTA_CT_DREG
    });
    cmp(out, CMP_EQ, &[CT_DIR_REPLY]);
}

#[cold]
fn encode_match(out: &mut Vec<u8>, m: Match<'_>) {
    let op = |eq: bool| if eq { CMP_EQ } else { CMP_NEQ };
    match m {
        Match::Iif(eq, name) | Match::Oif(eq, name) => {
            let key = if matches!(m, Match::Iif(..)) {
                META_IIFNAME
            } else {
                META_OIFNAME
            };
            meta(out, key);
            // As nft encodes a wildcard: compare the prefix only.
            match name.strip_suffix('+') {
                Some(prefix) => cmp(out, op(eq), prefix.as_bytes()),
                None => cmp(out, op(eq), &ifname(name)),
            }
        }
        Match::Saddr(net) => address(out, CMP_EQ, net, 12, 8),
        Match::Daddr(net) => address(out, CMP_EQ, net, 16, 24),
        Match::UdpDport(port) | Match::TcpDport(port) => {
            meta(out, META_L4PROTO);
            let proto = if matches!(m, Match::TcpDport(_)) {
                6
            } else {
                17
            };
            cmp(out, CMP_EQ, &[proto]);
            payload(out, BASE_TRANSPORT, 2, 2);
            cmp(out, CMP_EQ, &port.to_be_bytes());
        }
        Match::UdpPorts(src, dst) => {
            encode_match(out, Match::UdpDport(dst));
            payload(out, BASE_TRANSPORT, 0, 2);
            cmp(out, CMP_EQ, &src.to_be_bytes());
        }
        Match::Icmpv6Type(kind) => {
            meta(out, META_L4PROTO);
            cmp(out, CMP_EQ, &[58]);
            payload(out, BASE_TRANSPORT, 0, 1);
            cmp(out, CMP_EQ, &[kind]);
        }
        Match::Established => {
            ct_state(out, CT_ESTABLISHED_RELATED);
        }
        Match::EstablishedReply => {
            ct_state(out, CT_ESTABLISHED_RELATED);
            ct_reply(out);
        }
        Match::ReplyDaddr(net) | Match::ReplyDaddrNot(net) => {
            expr(out, "ct", &mut |o| {
                be32(o, 2, CT_DST); // NFTA_CT_KEY
                be32(o, 1, REG_1); // NFTA_CT_DREG
                attr(o, 3, &[CT_DIR_REPLY]); // NFTA_CT_DIRECTION
            });
            compare_prefix(out, op(matches!(m, Match::ReplyDaddr(_))), net);
        }
        Match::OrigDaddr(net) => {
            expr(out, "ct", &mut |o| {
                be32(o, 2, CT_DST); // NFTA_CT_KEY
                be32(o, 1, REG_1); // NFTA_CT_DREG
                attr(o, 3, &[CT_DIR_ORIGINAL]); // NFTA_CT_DIRECTION
            });
            compare_prefix(out, CMP_EQ, net);
        }
        Match::Marked => match_mark(out, FORWARD_MARK, MARK_MASK),
        Match::IcmpRelated(proto) => {
            meta(out, META_L4PROTO);
            cmp(out, CMP_EQ, &[proto]);
            ct_state(out, CT_RELATED);
            ct_reply(out);
        }
        Match::Bypass => match_mark(out, crate::routing::FWMARK, MARK_MASK),
        Match::PolicyMark(value, mask) => match_mark(out, value, mask),
    }
}

fn match_mark(out: &mut Vec<u8>, value: u32, mask: u32) {
    meta(out, META_MARK);
    bitwise(out, &mask.to_ne_bytes(), None);
    cmp(out, CMP_EQ, &value.to_ne_bytes());
}

fn rule_exprs(out: &mut Vec<u8>, rule: &super::Rule<'_>, guard: Option<u8>) {
    if let Some(proto) = guard {
        meta(out, META_NFPROTO);
        cmp(out, CMP_EQ, &[proto]);
    }
    for m in &rule.matches {
        encode_match(out, *m);
    }
    match rule.verdict {
        Verdict::Accept => verdict(out, NF_ACCEPT),
        Verdict::Drop => verdict(out, NF_DROP),
        Verdict::Return => verdict(out, NFT_RETURN.cast_unsigned()),
        Verdict::Masquerade => expr(out, "masq", &mut |_| ()),
        Verdict::Mark => set_mark(out),
    }
}

fn text(data: &[u8]) -> &str {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    std::str::from_utf8(&data[..end]).unwrap_or_default()
}

fn be(data: &[u8]) -> u64 {
    data.iter()
        .take(8)
        .fold(0, |acc, &b| (acc << 8) | u64::from(b))
}

fn owned_table(body: &[u8]) -> Option<(u8, String)> {
    let (family, body) = (*body.first()?, body.get(4..)?);
    let name = text(find_attr(body, TABLE_NAME)?);
    (be(find_attr(body, TABLE_FLAGS)?) & TABLE_OWNER != 0).then(|| (family, name.to_owned()))
}

fn parse_chain(body: &[u8]) -> Option<ChainInfo> {
    let mut chain = ChainInfo {
        family: *body.first()?,
        table: String::new(),
        name: String::new(),
        hook: None,
        kind: String::new(),
    };
    for (kind, data) in attrs(body.get(4..)?) {
        match kind {
            CHAIN_TABLE => text(data).clone_into(&mut chain.table),
            CHAIN_NAME => text(data).clone_into(&mut chain.name),
            CHAIN_HOOK => {
                chain.hook = find_attr(data, HOOK_NUM).map(|v| u32::try_from(be(v)).unwrap_or(0));
            }
            CHAIN_TYPE => text(data).clone_into(&mut chain.kind),
            _ => (),
        }
    }
    Some(chain)
}

fn parse_rule(body: &[u8]) -> Option<RuleInfo> {
    let mut rule = RuleInfo {
        family: *body.first()?,
        table: String::new(),
        chain: String::new(),
        handle: 0,
        jump: None,
    };
    for (kind, data) in attrs(body.get(4..)?) {
        match kind {
            RULE_TABLE => text(data).clone_into(&mut rule.table),
            RULE_CHAIN => text(data).clone_into(&mut rule.chain),
            RULE_HANDLE => rule.handle = be(data),
            RULE_EXPRESSIONS => {
                rule.jump = attrs(data).find_map(|(_, elem)| {
                    (text(find_attr(elem, EXPR_NAME)?) == "immediate").then_some(())?;
                    let data = find_attr(find_attr(elem, EXPR_DATA)?, 2)?; // NFTA_IMMEDIATE_DATA
                    let verdict = find_attr(data, DATA_VERDICT)?;
                    let code = u32::try_from(be(find_attr(verdict, VERDICT_CODE)?)).ok()?;
                    (code == NFT_JUMP.cast_unsigned()).then_some(())?;
                    Some(text(find_attr(verdict, VERDICT_CHAIN)?).to_owned())
                });
            }
            _ => (),
        }
    }
    Some(rule)
}

fn find_attr(b: &[u8], kind: u16) -> Option<&[u8]> {
    attrs(b).find(|(ty, _)| *ty == kind).map(|(_, data)| data)
}

#[cfg(test)]
mod tests {
    use super::*;

    // `udp dport 41641 accept`, the layout libnftnl sends (keys before registers aside).
    #[cfg(target_endian = "little")]
    #[test]
    fn udp_dport_rule_encodes_to_golden_bytes() {
        let mut out = Vec::new();
        encode_match(&mut out, Match::UdpDport(41641));
        verdict(&mut out, NF_ACCEPT);
        #[rustfmt::skip]
        let golden: &[u8] = &[
            // meta load l4proto => reg 1
            36, 0, 1, 0x80, 9, 0, 1, 0, b'm', b'e', b't', b'a', 0, 0, 0, 0,
            20, 0, 2, 0x80, 8, 0, 2, 0, 0, 0, 0, 16, 8, 0, 1, 0, 0, 0, 0, 1,
            // cmp eq reg 1 0x11
            44, 0, 1, 0x80, 8, 0, 1, 0, b'c', b'm', b'p', 0,
            32, 0, 2, 0x80, 8, 0, 1, 0, 0, 0, 0, 1, 8, 0, 2, 0, 0, 0, 0, 0,
            12, 0, 3, 0x80, 5, 0, 1, 0, 17, 0, 0, 0,
            // payload load 2b @ transport header + 2 => reg 1
            52, 0, 1, 0x80, 12, 0, 1, 0, b'p', b'a', b'y', b'l', b'o', b'a', b'd', 0,
            36, 0, 2, 0x80, 8, 0, 1, 0, 0, 0, 0, 1, 8, 0, 2, 0, 0, 0, 0, 2,
            8, 0, 3, 0, 0, 0, 0, 2, 8, 0, 4, 0, 0, 0, 0, 2,
            // cmp eq reg 1 0xa2a9 (41641)
            44, 0, 1, 0x80, 8, 0, 1, 0, b'c', b'm', b'p', 0,
            32, 0, 2, 0x80, 8, 0, 1, 0, 0, 0, 0, 1, 8, 0, 2, 0, 0, 0, 0, 0,
            12, 0, 3, 0x80, 6, 0, 1, 0, 0xa2, 0xa9, 0, 0,
            // immediate reg 0 accept
            48, 0, 1, 0x80, 14, 0, 1, 0, b'i', b'm', b'm', b'e', b'd', b'i', b'a', b't', b'e', 0, 0, 0,
            28, 0, 2, 0x80, 8, 0, 1, 0, 0, 0, 0, 0,
            16, 0, 2, 0x80, 12, 0, 2, 0x80, 8, 0, 1, 0, 0, 0, 0, 1,
        ];
        assert_eq!(out, golden);
    }

    // The expressions of a rule: keys, operators, offsets and compared bytes.
    fn listed(encode: impl FnOnce(&mut Vec<u8>)) -> Vec<String> {
        let mut out = Vec::new();
        encode(&mut out);
        attrs(&out)
            .map(|(_, expr)| {
                let name = find_attr(expr, EXPR_NAME).map_or_default(text);
                let body = find_attr(expr, EXPR_DATA).unwrap_or_default();
                let number = |kind| find_attr(body, kind).map_or(0, be);
                let bytes = |kind| {
                    let data = find_attr(body, kind).unwrap_or_default();
                    find_attr(data, DATA_VALUE).unwrap_or_default()
                };
                match name {
                    "meta" if number(1) == 0 => format!("meta set {}", number(2)),
                    "meta" | "ct" => format!("{name} {}", number(2)),
                    "cmp" => format!("cmp {} {:?}", number(2), bytes(3)),
                    "payload" => format!("payload {} {} {}", number(2), number(3), number(4)),
                    "bitwise" => format!("bitwise {:?} {:?}", bytes(4), bytes(5)),
                    _ => name.to_owned(),
                }
            })
            .collect()
    }

    #[test]
    fn replies_ports_family_guard_and_mark_are_encoded_whole() {
        assert_eq!(
            listed(|o| encode_match(o, Match::EstablishedReply)),
            [
                "ct 0",
                &format!("bitwise {:?} [0, 0, 0, 0]", 6u32.to_ne_bytes()),
                "cmp 1 [0, 0, 0, 0]",
                "ct 1",
                "cmp 0 [1]",
            ]
        );
        // DHCP's client and server port.
        assert_eq!(
            listed(|o| encode_match(o, Match::UdpPorts(68, 67))),
            [
                "meta 16",
                "cmp 0 [17]",
                "payload 2 2 2",
                "cmp 0 [0, 67]",
                "payload 2 0 2",
                "cmp 0 [0, 68]",
            ]
        );
        let drop = super::super::rule(Vec::new(), Verdict::Drop);
        assert_eq!(
            listed(|o| rule_exprs(o, &drop, Some(NFPROTO_IPV6))),
            ["meta 15", "cmp 0 [10]", "immediate"]
        );
        // The mark bits of others stay.
        assert_eq!(
            listed(set_mark),
            [
                "meta 3",
                &format!(
                    "bitwise {:?} {:?}",
                    0xff00_ffff_u32.to_ne_bytes(),
                    0x0004_0000_u32.to_ne_bytes()
                ),
                "meta set 3",
            ]
        );
    }

    fn messages(out: &[u8]) -> Vec<(u16, u16, u8, String)> {
        let mut found = Vec::new();
        let mut at = 0;
        while at < out.len() {
            let len = netlink::read_u32(out, at).map_or(0, |n| n as usize);
            assert!(len >= netlink::NLMSG_HDRLEN + 4 && len.is_multiple_of(4));
            let m = &out[at..at + len];
            let body = &m[netlink::NLMSG_HDRLEN..];
            let name = find_attr(&body[4..], CHAIN_NAME).map_or_default(text);
            found.push((
                u16::from_ne_bytes([m[4], m[5]]),
                u16::from_ne_bytes([m[6], m[7]]),
                body[0],
                name.to_owned(),
            ));
            at += len;
        }
        assert_eq!(at, out.len());
        found
    }

    #[test]
    fn install_hooks_foreign_base_chains() -> io::Result<()> {
        let d = super::super::tests::desired();
        // `install` only encodes; any fd works where NETLINK_NETFILTER is
        // unavailable (qemu-user, sandboxes).
        let socket = OwnedFd::from(std::fs::File::open("/dev/null")?);
        let nft = Nft {
            socket,
            seq: 1,
            v6: true,
            nat: [true, false],
        };
        let chain = |family, table: &str, name: &str, hook, kind: &str| ChainInfo {
            family,
            table: table.into(),
            name: name.into(),
            hook,
            kind: kind.into(),
        };
        let chains = [
            chain(NFPROTO_INET, "fw", "forward", Some(HOOK_FORWARD), "filter"),
            chain(NFPROTO_INET, "fw", "srcnat", Some(HOOK_POSTROUTING), "nat"),
            chain(NFPROTO_INET, "fw", "ermine-forward", None, ""),
            chain(NFPROTO_INET, "fw", "ermine-stale", None, ""),
            chain(NFPROTO_IPV4, "ermine", "input", Some(HOOK_INPUT), "filter"),
        ];
        let rules = [RuleInfo {
            family: NFPROTO_INET,
            table: "fw".into(),
            chain: "forward".into(),
            handle: 7,
            jump: Some("ermine-forward".into()),
        }];
        let (out, seqs) = nft.install(&d, 100, &chains, &rules);
        let found = messages(&out);
        assert_eq!(found.first().map(|m| m.0), Some(BATCH_BEGIN));
        assert_eq!(found.last().map(|m| m.0), Some(BATCH_END));
        assert_eq!(seqs, 100..101 + u32::try_from(found.len() - 2).unwrap_or(0));
        assert_eq!(found[1].0, DELRULE);
        assert!(
            found
                .iter()
                .any(|m| m.0 == DELCHAIN && m.3 == "ermine-stale")
        );
        assert!(
            !found
                .iter()
                .any(|m| m.0 == DELCHAIN && m.3 == "ermine-forward")
        );
        let made: Vec<_> = found
            .iter()
            .filter(|m| m.0 == NEWCHAIN && m.2 == NFPROTO_INET)
            .map(|m| m.3.as_str())
            .collect();
        assert_eq!(made, ["ermine-forward", "ermine-postrouting"]);
        // Jumps are prepended (no NLM_F_APPEND), after everything else.
        let tail = &found[found.len() - 3..found.len() - 1];
        assert!(
            tail.iter()
                .all(|m| m.0 == NEWRULE && m.1 & NLM_F_APPEND == 0)
        );
        let v4 = nft.foreign_rules(&d, NFPROTO_INET, "postrouting");
        assert!(!v4.is_empty() && v4.iter().all(|(g, _)| *g == Some(NFPROTO_IPV4)));
        let both = nft.foreign_rules(&d, NFPROTO_INET, "forward");
        assert!(both.iter().any(|(g, _)| *g == Some(NFPROTO_IPV6)));
        assert!(
            nft.foreign_rules(&d, NFPROTO_IPV4, "forward")
                .iter()
                .all(|(g, _)| g.is_none())
        );
        let mut other = d.clone();
        other.listen_port += 1;
        assert_ne!(nft.marker(&d), nft.marker(&other));
        Ok(())
    }

    #[test]
    fn own_scope_leaves_foreign_tables_and_drops_old_hooks() -> io::Result<()> {
        let mut d = super::super::tests::desired();
        d.own_scope = true;
        let socket = OwnedFd::from(std::fs::File::open("/dev/null")?);
        let nft = Nft {
            socket,
            seq: 1,
            v6: true,
            nat: [true, true],
        };
        let chain = |name: &str, hook| ChainInfo {
            family: NFPROTO_INET,
            table: "guard".into(),
            name: name.into(),
            hook,
            kind: "filter".into(),
        };
        let chains = [
            chain("input", Some(HOOK_INPUT)),
            chain("forward", Some(HOOK_FORWARD)),
            chain("ermine-forward", None),
        ];
        let rules = [RuleInfo {
            family: NFPROTO_INET,
            table: "guard".into(),
            chain: "forward".into(),
            handle: 7,
            jump: Some("ermine-forward".into()),
        }];
        assert!(nft.hooks(&d, &chains).is_empty());
        let found = messages(&nft.install(&d, 100, &[], &rules).0);
        assert!(!found.iter().any(|m| m.2 == NFPROTO_INET));
        let found = messages(&nft.install(&d, 100, &chains, &rules).0);
        assert!(
            found
                .iter()
                .filter(|m| m.2 == NFPROTO_INET)
                .all(|m| m.0 == DELRULE || m.0 == DELCHAIN)
        );
        assert!(found.iter().any(|m| m.0 == DELRULE && m.2 == NFPROTO_INET));
        assert!(
            found
                .iter()
                .any(|m| m.0 == DELCHAIN && m.3 == "ermine-forward")
        );
        assert!(
            found
                .iter()
                .any(|m| m.0 == NEWCHAIN && m.3 == "postrouting")
        );
        Ok(())
    }

    #[test]
    fn missing_ipv6_nat_is_logged() -> io::Result<()> {
        ermine_core::log::init(ermine_core::log::Target::Stderr);
        let mut d = super::super::tests::desired();
        assert!(d.masquerade_v6);
        let (socket, kernel) = std::os::unix::net::UnixDatagram::pair()?;
        let mut nft = Nft {
            socket: socket.into(),
            seq: 1,
            v6: false,
            nat: [false; 2],
        };
        let answer = |seq: u32, errno: i32| {
            let mut out = Vec::new();
            let start = nf_header(&mut out, 2, 0, seq, 0, 0); // NLMSG_ERROR
            out.truncate(start + netlink::NLMSG_HDRLEN);
            out.extend_from_slice(&(-errno).to_ne_bytes());
            finish(&mut out, start);
            kernel.send(&out)
        };
        // The batch with NAT is refused, the one without is taken.
        answer(1, libc::EOPNOTSUPP)?;
        d.guard_only = false;
        let mut plain = Batch::new(1 + (1 << 16));
        own(&mut plain, &d, Family::V6, false, &probe_table(), None);
        plain.table(DELTABLE, NFPROTO_IPV6, &probe_table());
        answer(plain.done().1.end - 1, 0)?;
        d.guard_only = true;
        assert!(!nft.try_family(&d, Family::V6)?);
        assert!(ermine_core::log::recent().contains("no IPv6 NAT in nf_tables"));
        Ok(())
    }

    #[test]
    fn dumps_parse_chains_and_jumps() {
        let mut body = vec![NFPROTO_INET, 0, 0, 0];
        strz(&mut body, CHAIN_TABLE, "fw");
        strz(&mut body, CHAIN_NAME, "input");
        nest(&mut body, CHAIN_HOOK, &mut |o| {
            be32(o, HOOK_NUM, HOOK_INPUT);
            be32(o, HOOK_PRIORITY, 0);
        });
        strz(&mut body, CHAIN_TYPE, "filter");
        let chain = parse_chain(&body);
        assert_eq!(
            chain
                .as_ref()
                .map(|c| (c.family, c.table.as_str(), c.hook, c.kind.as_str())),
            Some((NFPROTO_INET, "fw", Some(HOOK_INPUT), "filter"))
        );
        let mut body = vec![NFPROTO_INET, 0, 0, 0];
        strz(&mut body, RULE_TABLE, "fw");
        strz(&mut body, RULE_CHAIN, "input");
        attr(&mut body, RULE_HANDLE, &9u64.to_be_bytes());
        nest(&mut body, RULE_EXPRESSIONS, &mut |o| {
            encode_match(o, Match::UdpDport(1));
            jump_or_verdict(o, NFT_JUMP.cast_unsigned(), Some("ermine-input"));
        });
        let rule = parse_rule(&body);
        assert_eq!(
            rule.as_ref().map(|r| (r.handle, r.jump.as_deref())),
            Some((9, Some("ermine-input")))
        );
    }
}
