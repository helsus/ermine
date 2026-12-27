//! Query routing and the upstream transaction table.
use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::cache::{Cache, Hit, Key};
use super::upstreams::Scores;
use super::zone::{Verdict, Zone};
use crate::config::{DnsConfig, ExitRoot, ExitScope, Https, Transport, Upstream};
use crate::counters::{self, Count};
use crate::msg::{self, IN, NOTIMP, NXDOMAIN, Name, Query, REFUSED, Reply, SERVFAIL};
use ermine_core::health::{self, Warnable};

pub(super) const SLOTS: usize = 64;
const WAITERS: usize = 16;
/// A full table gives up its oldest query once it is this old.
const EVICT_AFTER: Duration = Duration::from_secs(2);
const QUERY_MAX: usize = 512;
pub(super) const TRY_TIMEOUT: Duration = Duration::from_millis(1700);
const TCP_TIMEOUT: Duration = Duration::from_secs(3);
/// A `DoH` try with nothing behind it waits for the transport's own timeout.
const DOH_TIMEOUT: Duration = Duration::from_secs(4);
const DOH_HEAD_START: Duration = Duration::from_millis(500);
/// A client with a stale answer in the cache waits this long for a fresh one (RFC 8767).
const STALE_WAIT: Duration = Duration::from_millis(1800);
const MAX_UPSTREAMS: usize = 4;
// Absolute bound on one query, retries and fallbacks included.
const LIFETIME: Duration = Duration::from_secs(9);
pub(super) const REPLY_MAX: usize = 4096;
/// For TCP clients and upstreams.
pub(super) const TCP_REPLY_MAX: usize = 16 * 1024;

/// The address in more than half of `held`, unless it is `newcomer` or the host's own.
pub(super) fn hog(newcomer: IpAddr, mut held: Vec<IpAddr>) -> Option<IpAddr> {
    held.sort_unstable();
    let ip = *held.get(held.len() / 2)?;
    let count = held.iter().filter(|&&h| h == ip).count();
    let hog = count * 2 > held.len() && ip != newcomer && !ermine_core::source::is_host(ip);
    hog.then_some(ip)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Udp(u8),
    Tcp(u32),
    /// An exit node client, over the peer API.
    Peer(u32),
}

// The cache tag of exit node clients; exit scopes use their unprivileged ports.
const PEER_VIEW: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub kind: Kind,
}

pub trait Io {
    fn upstream(&mut self, slot: usize, to: SocketAddr, mark: u32, data: &[u8]);
    fn release(&mut self, slot: usize);
    fn reply(&mut self, to: &Client, data: &[u8]);
    /// Result arrives through `Resolver::tcp_done`. False: could not start.
    fn tcp_start(&mut self, slot: usize, id: u16, to: SocketAddr, mark: u32, query: &[u8]) -> bool;
    /// Result arrives through `Resolver::https_done`. False: cannot be sent now.
    fn https(&mut self, slot: usize, target: u8, id: u16, to: &Arc<Https>, query: &[u8]) -> bool;
}

struct Slot {
    mark: u32,
    key: Option<Box<[u8]>>,
    clients: Vec<Waiter>,
    out_id: u16,
    deadline: Instant,
    expires: Instant,
    hosts: Vec<Upstream>,
    next: u8,
    cur: u8,
    asked: u8,
    failed: u8,
    resent: u8,
    scored: u8,
    sent: [Option<Instant>; MAX_UPSTREAMS],
    // The first upstream error reply (question only when large), kept for the end.
    bad: Vec<u8>,
    fallback: Vec<u8>,
    query: Vec<u8>,
    // When the clients get the stale cached answer instead; the query goes on without them.
    stale_at: Option<Instant>,
    staled: bool,
    silent: bool,
}

enum Reuse {
    Done,
    Miss,
    Stale,
    Prefetch,
}

struct Waiter {
    client: Client,
    id: u16,
    limit: usize,
    name: Box<[u8]>,
}
impl Slot {
    // A target silent for a whole try has failed this query.
    fn timeouts(&mut self, scores: &mut Scores, now: Instant) {
        for k in 0..self.hosts.len() {
            let bit = 1u8 << k;
            if self.asked & bit != 0
                && (self.failed | self.scored) & bit == 0
                && self.sent[k].is_some_and(|t| t + TRY_TIMEOUT <= now)
            {
                self.scored |= bit;
                scores.fail(&self.hosts[k], self.mark, now, Count::Timeout);
                self.note_failed(k, Count::Timeout);
            }
        }
    }
    fn note_failed(&self, k: usize, reason: Count) {
        let qtype = msg::parse_query(&self.query).map_or(0, |q| q.qtype);
        let why = match reason {
            Count::Timeout => format!("no answer within {} ms", TRY_TIMEOUT.as_millis()),
            _ => "DoH exchange failed".to_owned(),
        };
        let exit = if self.mark == 0 {
            String::new()
        } else {
            format!(", exit mark {:#x}", self.mark)
        };
        tracing::warn!(
            "dns: upstream {} failed: {why} (query type {qtype}{exit})",
            target_label(&self.hosts[k])
        );
    }
    fn rtt(&self, k: usize, now: Instant) -> Option<Duration> {
        let at = self.sent[k].filter(|_| self.resent & (1 << k) == 0)?;
        Some(now.saturating_duration_since(at))
    }
}
impl Waiter {
    fn new(client: Client, q: &Query, packet: &[u8]) -> Self {
        Self {
            client,
            id: q.id,
            limit: q.udp_size,
            name: question_name(q, packet).into(),
        }
    }
}

#[cfg(test)]
use super::tests::Stats;

pub struct Resolver {
    cache: Cache,
    cfg: DnsConfig,
    scopes: Vec<ExitScope>,
    // As given, before peer roots became `DoH` lists.
    scopes_given: Vec<ExitScope>,
    scores: Scores,
    zone: Zone,
    table: Box<[Option<Slot>]>,
    own: Vec<SocketAddr>,
    host: Vec<SocketAddr>,
    // With --accept-dns exit node clients get the tailnet's resolvers, as the host does.
    pub(super) accept: bool,
    #[cfg(test)]
    pub stats: Stats,
}

fn set_id(p: &mut [u8], id: u16) {
    p[..2].copy_from_slice(&id.to_be_bytes());
}

fn question_name<'a>(q: &Query, packet: &'a [u8]) -> &'a [u8] {
    &packet[12..12 + q.name.as_bytes().len()]
}

fn rewrite_reply(packet: &mut [u8], id: u16, name: &[u8], truncated: bool) {
    if truncated {
        packet[6..12].fill(0);
        packet[2] |= 2;
    }
    set_id(packet, id);
    packet[12..12 + name.len()].copy_from_slice(name);
}

fn deliver_cached(
    how: Count,
    client: &Client,
    q: &Query,
    pkt: &[u8],
    answer: &mut [u8],
    io: &mut impl Io,
) {
    counters::add(how, 1);
    let truncated = answer.len() > q.udp_size;
    let reply = if truncated {
        &mut answer[..q.end]
    } else {
        answer
    };
    rewrite_reply(reply, q.id, question_name(q, pkt), truncated);
    io.reply(client, reply);
}

impl Resolver {
    pub fn new(cfg: DnsConfig, zone: Zone) -> Self {
        Self {
            cache: Cache::default(),
            cfg: upgrade(cfg),
            scopes: Vec::new(),
            scopes_given: Vec::new(),
            scores: Scores::default(),
            zone,
            table: (0..SLOTS).map(|_| None).collect(),
            own: Vec::new(),
            host: Vec::new(),
            accept: crate::accept_dns(),
            #[cfg(test)]
            stats: Stats::default(),
        }
    }
    /// Also after a suspend: `Instant` did not run, so what is cached is older than it looks.
    pub(super) fn flush(&mut self) {
        self.cache.clear();
        for s in self.table.iter_mut().flatten() {
            s.key = None;
            s.stale_at = None;
        }
    }
    pub(super) fn abort(&mut self, now: Instant, io: &mut impl Io) {
        for i in 0..self.table.len() {
            if self.table[i].is_some() {
                self.servfail(i, now, io, true);
            }
        }
    }

    pub fn set_scopes(&mut self, scopes: &[ExitScope]) {
        if scopes == self.scopes_given.as_slice() {
            return;
        }
        self.flush();
        self.scopes_given = scopes.to_vec();
        self.scopes = scopes.to_vec();
        for scope in &mut self.scopes {
            if let ExitRoot::Peer(sa) = scope.root {
                scope.root = ExitRoot::List(vec![Upstream::Https(Arc::new(Https::proxy(sa)))]);
            }
            if let ExitRoot::List(list) = &mut scope.root {
                *list = super::doh::upgrade(list);
                // Marked here, so `targets` shares them with every query.
                for u in list {
                    if let Upstream::Https(h) = u {
                        *h = scoped_https(h, Some(scope.mark));
                    }
                }
            }
        }
    }
    pub fn set_own(&mut self, own: Vec<SocketAddr>) {
        self.own = own;
    }
    /// The nameservers the host had before ours. A change means another network: names may differ.
    pub fn host_servers(&mut self, servers: Vec<SocketAddr>) {
        if servers != self.host {
            self.flush();
            self.host = servers;
        }
    }
    fn is_self(&self, sa: &SocketAddr) -> bool {
        crate::service::is_service(sa.ip()) || self.own.contains(sa)
    }
    /// New control config; in-flight queries finish against the old upstreams. A config that
    /// differs clears the cache.
    pub fn update(&mut self, cfg: DnsConfig, zone: Zone) {
        let cfg = upgrade(cfg);
        if cfg != self.cfg {
            self.flush();
            self.cfg = cfg;
            // The resolver that failed may be gone.
            health::set(Warnable::DnsUpstream, false);
        }
        self.zone = zone;
    }
    pub fn https_upstreams(&self) -> Vec<Arc<Https>> {
        let c = &self.cfg;
        let mut out = Vec::new();
        let mut add = |list: &[Upstream], mark| {
            out.extend(list.iter().filter_map(|u| match u {
                Upstream::Https(h) => Some(scoped_https(h, mark)),
                _ => None,
            }));
        };
        add(&c.resolvers, None);
        add(&c.fallback, None);
        for r in &c.routes {
            add(&r.upstreams, None);
        }
        for s in &self.scopes {
            if let ExitRoot::List(list) = &s.root {
                add(list, Some(s.mark));
            }
            for r in &c.routes {
                add(
                    if s.proxy_dns { &r.exit } else { &r.upstreams },
                    Some(s.mark),
                );
            }
        }
        out
    }
    fn route(&self, name: &Name, scope: Option<&ExitScope>) -> Option<&crate::config::Route> {
        self.cfg
            .routes
            .iter()
            .filter(|r| {
                scope.is_none_or(|s| !s.proxy_dns) || r.upstreams.is_empty() || !r.exit.is_empty()
            })
            .filter(|r| name.is_under(&r.suffix))
            .max_by_key(|r| r.suffix.label_count())
    }
    fn pick<'a>(
        &'a self,
        name: &Name,
        scope: Option<&'a ExitScope>,
    ) -> Result<Cow<'a, [Upstream]>, u8> {
        if let Some(r) = self.route(name, scope) {
            return if r.upstreams.is_empty() {
                Err(NXDOMAIN)
            } else if scope.is_some_and(|s| s.proxy_dns) {
                Ok(r.exit.as_slice().into())
            } else {
                Ok(r.upstreams.as_slice().into())
            };
        }
        if let Some(scope) = scope {
            return match &scope.root {
                ExitRoot::List(list) => Ok(list.as_slice().into()),
                ExitRoot::Peer(_) | ExitRoot::None => Err(SERVFAIL),
            };
        }
        // A router sends all of 100/8 here once its lines fold into `100.in-addr.arpa`: the
        // public rest goes where the router would have sent it.
        if super::zone::public_100(name) {
            let router = crate::router::current().upstreams();
            if !router.is_empty() {
                return Ok(router.into());
            }
        }
        let list = if self.cfg.resolvers.is_empty() {
            &self.cfg.fallback
        } else {
            &self.cfg.resolvers
        };
        Ok(if list.is_empty() {
            let mut known = crate::router::current().upstreams();
            if known.is_empty() {
                let servers = crate::accept::original_servers();
                known = servers.into_iter().map(Upstream::Udp).collect();
            }
            known.into()
        } else {
            list.as_slice().into()
        })
    }

    fn peer_refuses(&self, name: &Name) -> bool {
        let listed = |(n, below): &(Name, bool)| if *below { name.is_under(n) } else { name == n };
        self.cfg.exit_filtered.iter().any(listed)
            || self.zone.suffix().is_some_and(|s| name.is_under(s))
            || super::zone::local_only(name) && !(self.accept && self.route(name, None).is_some())
    }

    /// For an exit node client: what the host itself would ask, but never a peer's proxy, so
    /// that two nodes cannot ask each other.
    fn peer_pick(&self, name: &Name) -> Result<Cow<'_, [Upstream]>, u8> {
        let mut list = if self.accept {
            self.pick(name, None)?.into_owned()
        } else {
            Vec::new()
        };
        list.retain(|u| !matches!(u, Upstream::Https(h) if h.transport == Transport::Http));
        if list.is_empty() {
            list = crate::accept::host_upstreams();
        }
        Ok(list.into())
    }

    fn pick_view<'a>(
        &'a self,
        name: &Name,
        port: u16,
        scope: Option<&'a ExitScope>,
    ) -> Result<Cow<'a, [Upstream]>, u8> {
        if port == PEER_VIEW {
            self.peer_pick(name)
        } else {
            self.pick(name, scope)
        }
    }

    fn targets(&self, list: &[Upstream], mark: Option<u32>, now: Instant) -> Vec<Upstream> {
        let mut out: Vec<Upstream> = Vec::new();
        for u in list {
            let t = match u {
                Upstream::Udp(sa) if !self.is_self(sa) => Upstream::Udp(*sa),
                Upstream::Https(h) => Upstream::Https(scoped_https(h, mark)),
                _ => continue,
            };
            // A repeated target would take the first one's place in every attribution.
            if !out.contains(&t) {
                out.push(t);
            }
        }
        self.scores.order(&mut out, mark.unwrap_or(0), now);
        out.truncate(MAX_UPSTREAMS);
        out
    }

    /// A cached answer, or a share in the live query for the same key. When that has no room, the
    /// client gets the stale answer or SERVFAIL: a second query would only add load.
    #[allow(clippy::too_many_arguments)]
    fn reuse(
        &mut self,
        key: &[u8],
        client: Client,
        q: &Query,
        pkt: &[u8],
        buf: &mut [u8],
        now: Instant,
        io: &mut impl Io,
    ) -> Reuse {
        let stale = match self.cache.get(key, now, buf) {
            Hit::Fresh(a, due) => {
                deliver_cached(Count::Cached, &client, q, pkt, a, io);
                return if due { Reuse::Prefetch } else { Reuse::Done };
            }
            Hit::Stale(a, true) => {
                deliver_cached(Count::Stale, &client, q, pkt, a, io);
                return Reuse::Done;
            }
            Hit::Stale(a, false) => Some(a),
            Hit::Miss => None,
        };
        let Some(s) = self
            .table
            .iter_mut()
            .flatten()
            .find(|s| now < s.expires && s.key.as_deref() == Some(key))
        else {
            return if stale.is_some() {
                Reuse::Stale
            } else {
                Reuse::Miss
            };
        };
        if s.staled
            && let Some(a) = stale
        {
            deliver_cached(Count::Stale, &client, q, pkt, a, io);
            return Reuse::Done;
        }
        // A query begun before the answer went stale: its clients wait no longer either.
        if stale.is_some() && s.stale_at.is_none() {
            s.stale_at = Some(now + STALE_WAIT);
        }
        // A retransmit takes over its earlier place.
        if let Some(w) = s
            .clients
            .iter_mut()
            .find(|w| w.client == client && w.id == q.id)
        {
            *w = Waiter::new(client, q, pkt);
        } else if s.clients.len() < WAITERS {
            s.silent = false;
            s.clients.push(Waiter::new(client, q, pkt));
        } else if let Some(a) = stale {
            deliver_cached(Count::Stale, &client, q, pkt, a, io);
        } else {
            Self::error(&client, q, pkt, SERVFAIL, io);
        }
        Reuse::Done
    }

    fn out_id(&self) -> u16 {
        let mut id = [0u8; 2];
        let _ = ermine_crypto::random::fill(&mut id);
        let mut out_id = u16::from_be_bytes(id);
        while self.table.iter().flatten().any(|s| s.out_id == out_id) {
            out_id = out_id.wrapping_add(1);
        }
        out_id
    }

    pub fn query(&mut self, client: Client, pkt: &[u8], now: Instant, io: &mut impl Io) {
        let mut buf = [0u8; REPLY_MAX];
        let Some(mut q) = msg::parse_query(pkt).filter(|_| pkt[2] & 0x80 == 0) else {
            if pkt.len() >= 12
                && pkt[2] & 0x80 == 0
                && let Some(n) =
                    msg::error_reply(pkt, &mut buf, if pkt[2] & 0x78 == 0 { 1 } else { NOTIMP })
            {
                counters::add(Count::Refused, 1);
                io.reply(&client, &buf[..n]);
            }
            return;
        };
        let stripped = msg::strip_hop_options(&q, pkt);
        let pkt = stripped.as_deref().unwrap_or(pkt);
        if !matches!(client.kind, Kind::Udp(_)) {
            q.udp_size = TCP_REPLY_MAX;
        }
        if q.qclass != IN {
            Self::error(&client, &q, pkt, REFUSED, io);
            return;
        }
        // RFC 7686: never forwarded.
        if q.name
            .labels()
            .last()
            .is_some_and(|l| l.eq_ignore_ascii_case(b"onion"))
        {
            Self::error(&client, &q, pkt, NXDOMAIN, io);
            return;
        }
        let peer = matches!(client.kind, Kind::Peer(_));
        if peer {
            counters::add(Count::Peer, 1);
            if self.peer_refuses(&q.name) {
                Self::error(&client, &q, pkt, REFUSED, io);
                return;
            }
        } else if let Verdict::Reply(n) = self.zone.answer(&q, pkt, &mut buf) {
            #[cfg(test)]
            {
                self.stats.local += 1;
            }
            counters::add(Count::Local, 1);
            io.reply(&client, &buf[..n]);
            return;
        }
        let port = self
            .scopes
            .iter()
            .find(|s| crate::service::is_service(client.dst.ip()) && s.port == client.dst.port())
            .map_or(0, |s| s.port);
        let port = if peer { PEER_VIEW } else { port };
        let key = Key::supported(&q, pkt).then(|| Key::new(port, &q, pkt));
        let key = key.as_ref().map(Key::as_bytes);
        let mut stale = false;
        let mut asker = Some(client);
        if let Some(key) = key {
            match self.reuse(key, client, &q, pkt, &mut buf, now, io) {
                Reuse::Done => return,
                Reuse::Stale => stale = true,
                Reuse::Miss => {}
                Reuse::Prefetch => {
                    if !self.prefetch_room(now) {
                        return;
                    }
                    self.cache.refreshing(key);
                    counters::add(Count::Prefetched, 1);
                    asker = None;
                }
            }
        }
        self.forward(asker, &q, pkt, key, port, stale, now, io);
    }

    // Refreshes ahead of expiry yield to real queries: a quarter of the table at most, and
    // none while it is more than half full.
    fn prefetch_room(&self, now: Instant) -> bool {
        let live = || self.table.iter().flatten().filter(|s| now < s.expires);
        live().count() * 2 <= SLOTS && live().filter(|s| s.silent).count() < SLOTS / 4
    }

    #[allow(clippy::too_many_arguments)]
    fn refuse(
        &mut self,
        client: Option<Client>,
        q: &Query,
        pkt: &[u8],
        key: Option<&[u8]>,
        code: u8,
        now: Instant,
        io: &mut impl Io,
    ) {
        let Some(client) = client else {
            return;
        };
        let mut buf = [0; msg::MAX_UDP];
        if let Some(key) = key
            && let Hit::Stale(a, _) = self.cache.get(key, now, &mut buf)
        {
            deliver_cached(Count::Stale, &client, q, pkt, a, io);
        } else {
            Self::error(&client, q, pkt, code, io);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn forward(
        &mut self,
        client: Option<Client>,
        q: &Query,
        pkt: &[u8],
        key: Option<&[u8]>,
        port: u16,
        stale: bool,
        now: Instant,
        io: &mut impl Io,
    ) {
        let scope = self.scopes.iter().find(|s| port != 0 && s.port == port);
        let mark = scope.map_or(0, |s| s.mark);
        let hosts = match self.pick_view(&q.name, port, scope) {
            // The config's own verdict: no stale answer stands in for it.
            Err(code) => {
                if let Some(c) = &client {
                    Self::error(c, q, pkt, code, io);
                }
                return;
            }
            Ok(list) => self.targets(&list, scope.map(|s| s.mark), now),
        };
        if hosts.is_empty() {
            health::set(Warnable::DnsUpstream, true);
            #[cfg(test)]
            {
                self.stats.failed += 1;
            }
            self.refuse(client, q, pkt, key, SERVFAIL, now, io);
            return;
        }
        if pkt.len() > QUERY_MAX {
            self.refuse(client, q, pkt, key, SERVFAIL, now, io);
            return;
        }
        let free = self
            .table
            .iter()
            .position(|s| s.as_ref().is_none_or(|s| now >= s.expires));
        // Full: a query nobody waits for goes, then the oldest that had its chance, then one of a
        // client that holds most, else the newcomer fails.
        let oldest = |keep: &dyn Fn(&Slot) -> bool| {
            (0..self.table.len())
                .filter(|&i| self.table[i].as_ref().is_some_and(keep))
                .min_by_key(|&i| self.table[i].as_ref().map(|s| s.expires))
        };
        let hogged = || {
            let first = |s: &Slot| s.clients.first().map(|w| w.client.src.ip());
            let held = self.table.iter().flatten().filter_map(first).collect();
            let ip = hog(client.as_ref()?.src.ip(), held)?;
            oldest(&|s| s.clients.iter().all(|w| w.client.src.ip() == ip))
        };
        let young = |s: &Slot| s.expires + EVICT_AFTER > now + LIFETIME;
        let Some(i) = free
            .or_else(|| oldest(&|s| s.clients.is_empty()))
            .or_else(|| oldest(&|s| !young(s)))
            .or_else(hogged)
        else {
            self.refuse(client, q, pkt, key, SERVFAIL, now, io);
            return;
        };
        match &self.table[i] {
            Some(s) if young(s) || s.clients.is_empty() && now < s.expires => {
                self.servfail(i, now, io, true);
            }
            Some(_) => self.evict(i, now, io),
            None => {}
        }
        let out_id = self.out_id();
        // With every resolver down the stale answer goes out at once.
        let stale_at = stale.then(|| {
            if self.scores.all_down(&hosts, mark, now) {
                now
            } else {
                now + STALE_WAIT
            }
        });
        let mut slot = Slot {
            mark,
            key: key.map(Into::into),
            silent: client.is_none(),
            clients: client.map(|c| Waiter::new(c, q, pkt)).into_iter().collect(),
            out_id,
            fallback: Vec::new(),
            deadline: now,
            expires: now + LIFETIME,
            hosts,
            next: 0,
            cur: 0,
            asked: 0,
            failed: 0,
            resent: 0,
            scored: 0,
            sent: [None; MAX_UPSTREAMS],
            bad: Vec::new(),
            query: pkt.to_vec(),
            stale_at,
            staled: false,
        };
        set_id(&mut slot.query, out_id);
        // Never invite an answer bigger than we relay over UDP.
        if q.edns && slot.query.len() >= q.end + 5 {
            let size = u16::from_be_bytes([slot.query[q.end + 3], slot.query[q.end + 4]]);
            let clamped = size.min(u16::try_from(msg::MAX_UDP).unwrap_or(1232));
            slot.query[q.end + 3..q.end + 5].copy_from_slice(&clamped.to_be_bytes());
        }
        self.table[i] = Some(slot);
        #[cfg(test)]
        {
            self.stats.forwarded += 1;
        }
        self.advance(i, now, io);
        self.stale_due(i, now, io);
    }

    fn stale_due(&mut self, i: usize, now: Instant, io: &mut impl Io) {
        let Some(s) = self.table[i].as_mut() else {
            return;
        };
        if s.stale_at.is_none_or(|t| now < t) {
            return;
        }
        s.stale_at = None;
        let mut buf = [0; msg::MAX_UDP];
        if let Some(key) = &s.key
            && let Hit::Stale(a, _) = self.cache.get(key, now, &mut buf)
        {
            s.staled = true;
            counters::add(Count::Stale, s.clients.len());
            for waiter in s.clients.drain(..) {
                Self::deliver(&waiter, a, io);
            }
        }
    }

    fn advance(&mut self, i: usize, now: Instant, io: &mut impl Io) {
        let Some(s) = self.table[i].as_mut() else {
            return;
        };
        let count = s.hosts.len();
        let all = (1u8 << count) - 1;
        s.timeouts(&mut self.scores, now);
        // Round one asks every target once, a slow one's successor after its hedge delay;
        // round two re-sends to the plain ones.
        while usize::from(s.next) < count * 2 && s.failed & all != all {
            let k = usize::from(s.next) % count;
            let again = usize::from(s.next) >= count;
            // Round one with an earlier target still awaited: a hedge.
            let hedge = !again && s.asked & !s.failed != 0;
            // Round two waits until every awaited target has had its whole try: a hedge
            // that failed fast must not cut the first target short.
            let open = (0..count)
                .filter(|&j| s.asked & !s.failed & (1 << j) != 0)
                .filter_map(|j| s.sent[j].map(|t| t + TRY_TIMEOUT))
                .filter(|&t| now < t)
                .min();
            if let Some(t) = open.filter(|_| again) {
                s.deadline = t;
                return;
            }
            s.next += 1;
            let bit = 1u8 << k;
            let target = u8::try_from(k).unwrap_or(0);
            if s.failed & bit != 0 {
                continue;
            }
            match s.hosts[k].clone() {
                Upstream::Udp(to) => {
                    counters::add(Count::Hedged, usize::from(hedge));
                    let later = (k + 1..count).any(|j| s.failed & (1 << j) == 0);
                    s.deadline = now
                        + if again || !later {
                            TRY_TIMEOUT
                        } else {
                            self.scores.hedge(&s.hosts[k], s.mark)
                        };
                    if again {
                        s.resent |= bit;
                    }
                    s.sent[k] = Some(now);
                    io.upstream(i, to, socket_mark(to.ip(), s.mark), &s.query);
                }
                Upstream::Https(_) if again => s.deadline = now + TRY_TIMEOUT,
                Upstream::Https(h) => {
                    s.asked |= bit;
                    if !io.https(i, target, s.out_id, &h, &s.query) {
                        s.failed |= bit;
                        continue;
                    }
                    s.sent[k] = Some(now);
                    counters::add(Count::Hedged, usize::from(hedge));
                    let others = (0..count).any(|j| j != k && s.failed & (1 << j) == 0);
                    s.deadline = now
                        + if others {
                            self.scores.hedge(&s.hosts[k], s.mark).max(DOH_HEAD_START)
                        } else {
                            DOH_TIMEOUT
                        };
                    s.cur = target;
                    return;
                }
                Upstream::Unsupported => {
                    s.failed |= bit;
                    continue;
                }
            }
            s.asked |= bit;
            s.cur = target;
            return;
        }
        self.servfail(i, now, io, false);
    }

    fn evict(&mut self, i: usize, now: Instant, io: &mut impl Io) {
        let Some(s) = self.table[i].as_ref() else {
            return;
        };
        // Older than a full UDP try, so silence counts as a failure of the upstream.
        if s.fallback.is_empty() {
            self.servfail(i, now, io, false);
        } else {
            self.fallback(i, now, io);
        }
    }

    fn target_failed(
        &mut self,
        i: usize,
        k: usize,
        reply: Option<&[u8]>,
        now: Instant,
        io: &mut impl Io,
    ) {
        let Some(s) = self.table[i].as_mut() else {
            return;
        };
        s.failed |= 1 << k;
        if let Some(a) = reply
            && s.bad.is_empty()
        {
            s.bad = keep_error(a);
        }
        if usize::from(s.cur) == k || s.asked & !s.failed == 0 {
            self.advance(i, now, io);
        }
    }

    fn answered(&mut self, i: usize, k: usize, now: Instant) {
        let Some(s) = self.table[i].as_mut() else {
            return;
        };
        for j in 0..s.hosts.len() {
            let bit = 1u8 << j;
            if j != k
                && s.asked & bit != 0
                && (s.failed | s.scored) & bit == 0
                && s.sent[j] <= s.sent[k]
            {
                s.scored |= bit;
                // Within its try it only lost a race: that counts once per try time.
                if s.sent[j].is_some_and(|t| now < t + TRY_TIMEOUT) {
                    self.scores.lost(&s.hosts[j], s.mark, now);
                } else {
                    self.scores.fail(&s.hosts[j], s.mark, now, Count::Timeout);
                    s.note_failed(j, Count::Timeout);
                }
            }
        }
    }

    /// `quiet`: our own doing (eviction, abort), not the upstreams' fault.
    fn servfail(&mut self, i: usize, now: Instant, io: &mut impl Io, quiet: bool) {
        #[cfg(test)]
        {
            self.stats.failed += 1;
        }
        let Some(s) = self.table[i].as_mut() else {
            return;
        };
        if !quiet {
            s.timeouts(&mut self.scores, now);
        }
        let replied = !s.bad.is_empty();
        let down = upstream_failed(replied, quiet || s.silent);
        // A failed refresh: the stale answer serves, and stands in for a while.
        let mut buf = [0; msg::MAX_UDP];
        let stale = match s.key.as_deref().filter(|_| !quiet) {
            Some(key) => {
                self.cache.failed(key, now);
                match self.cache.get(key, now, &mut buf) {
                    Hit::Stale(a, _) => Some(&*a),
                    _ => None,
                }
            }
            None => None,
        };
        if down {
            #[cfg(test)]
            {
                self.stats.warned += 1;
            }
            health::set(Warnable::DnsUpstream, true);
        }
        if replied {
            let bad = std::mem::take(&mut s.bad);
            let how = stale.map_or(Count::UpstreamError, |_| Count::Stale);
            self.finish_as(i, stale.unwrap_or(&bad), now, io, how);
            return;
        }
        if let Some(a) = stale {
            self.finish_as(i, a, now, io, Count::Stale);
            return;
        }
        let mut out = [0; QUERY_MAX];
        let echoed = msg::parse_query(&s.query)
            .and_then(|q| Reply::new(&q, &s.query, &mut out, SERVFAIL).map(Reply::finish));
        let n = echoed.or_else(|| msg::error_reply(&s.query, &mut out, SERVFAIL));
        if let Some(n) = n {
            let how = if quiet {
                Count::Dropped
            } else {
                Count::NoAnswer
            };
            self.finish_as(i, &out[..n], now, io, how);
        } else {
            self.table[i] = None;
            io.release(i);
        }
    }

    fn deliver(waiter: &Waiter, data: &[u8], io: &mut impl Io) {
        let truncated = data.len() > waiter.limit;
        let n = if truncated {
            msg::parse_query(data).map_or(12, |q| q.end)
        } else {
            data.len()
        };
        let mut out = data[..n].to_vec();
        rewrite_reply(&mut out, waiter.id, &waiter.name, truncated);
        io.reply(&waiter.client, &out);
    }

    fn finish(&mut self, i: usize, data: &[u8], now: Instant, io: &mut impl Io) {
        self.finish_as(i, data, now, io, Count::Forwarded);
    }

    /// `how`: what the clients get; an upstream answer (`Forwarded`) goes to the cache.
    fn finish_as(&mut self, i: usize, data: &[u8], now: Instant, io: &mut impl Io, how: Count) {
        let Some(s) = self.table[i].take() else {
            return;
        };
        if let Some(key) = s.key.filter(|_| how == Count::Forwarded) {
            self.cache.insert(key, data, now);
        }
        counters::add(how, s.clients.len());
        for waiter in s.clients {
            Self::deliver(&waiter, data, io);
        }
        io.release(i);
    }

    pub fn https_done(
        &mut self,
        i: usize,
        target: u8,
        id: u16,
        answer: Option<&[u8]>,
        now: Instant,
        io: &mut impl Io,
    ) {
        let k = usize::from(target);
        let Some(s) = self.table.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        if !(s.out_id == id && matches!(s.hosts.get(k), Some(Upstream::Https(_)))) {
            return;
        }
        if s.failed & (1 << k) != 0 {
            return;
        }
        let valid = answer.filter(|a| msg::answers(&s.query, a));
        if let Some(a) = valid {
            let rtt = s.rtt(k, now).filter(|_| !is_error(a[3] & 0x0f));
            self.scores.ok(&s.hosts[k], s.mark, rtt, now);
            s.scored |= 1 << k;
        } else if s.scored & (1 << k) == 0 {
            self.scores.fail(&s.hosts[k], s.mark, now, Count::DohFailed);
            s.note_failed(k, Count::DohFailed);
            s.scored |= 1 << k;
        }
        // A TCP retry is pending: a good `DoH` answer wins, a failed target is marked.
        if !s.fallback.is_empty() && valid.is_none_or(|a| is_error(a[3] & 0x0f)) {
            s.failed |= 1 << k;
            return;
        }
        if let Some(a) = valid {
            if is_error(a[3] & 0x0f) {
                self.target_failed(i, k, Some(a), now, io);
                return;
            }
            health::set(Warnable::DnsUpstream, false);
            self.answered(i, k, now);
            self.finish(i, a, now, io);
            return;
        }
        self.target_failed(i, k, None, now, io);
    }

    fn error(c: &Client, q: &Query, pkt: &[u8], rcode: u8, io: &mut impl Io) {
        let mut buf = [0u8; 512];
        if let Some(r) = Reply::new(q, pkt, &mut buf, rcode) {
            let n = r.finish();
            counters::add(Count::Refused, 1);
            io.reply(c, &buf[..n]);
        }
    }

    pub fn response(
        &mut self,
        i: usize,
        from: SocketAddr,
        data: &[u8],
        now: Instant,
        io: &mut impl Io,
    ) {
        if data.len() < 12 || data.len() > REPLY_MAX || data[2] & 0x80 == 0 {
            return;
        }
        let id = u16::from_be_bytes([data[0], data[1]]);
        if msg::parse_query(data).is_none() {
            return;
        }
        let Some(s) = self.table.get_mut(i).and_then(Option::as_mut) else {
            return;
        };
        let Some(k) = s.hosts.iter().position(|h| *h == Upstream::Udp(from)) else {
            return;
        };
        if !(s.fallback.is_empty()
            && s.out_id == id
            && s.asked & (1 << k) != 0
            && s.failed & (1 << k) == 0
            && msg::same_question(&s.query, data))
        {
            return;
        }
        // Even an error reply shows a live resolver, but its speed is no reason to prefer it.
        let rtt = s.rtt(k, now).filter(|_| !is_error(data[3] & 0x0f));
        self.scores.ok(&s.hosts[k], s.mark, rtt, now);
        s.scored |= 1 << k;
        if is_error(data[3] & 0x0f) {
            self.target_failed(i, k, Some(data), now, io);
            return;
        }
        health::set(Warnable::DnsUpstream, false);
        self.answered(i, k, now);
        let Some(s) = self.table[i].as_ref() else {
            return;
        };
        // Any TCP client needs the full answer.
        if data[2] & 0x02 != 0
            && s.clients
                .iter()
                .any(|w| !matches!(w.client.kind, Kind::Udp(_)))
        {
            let Some(slot) = self.table[i].as_mut() else {
                return;
            };
            // Fallback if TCP fails: the truncated answer, or just its question.
            slot.cur = u8::try_from(k).unwrap_or(0);
            slot.fallback = keep_error(data);
            slot.deadline = (now + TCP_TIMEOUT).min(slot.expires);
            if io.tcp_start(i, id, from, socket_mark(from.ip(), slot.mark), &slot.query) {
                return;
            }
            self.fallback(i, now, io);
            return;
        }
        self.finish(i, data, now, io);
    }

    fn fallback(&mut self, i: usize, now: Instant, io: &mut impl Io) {
        let Some(s) = self.table[i].as_mut() else {
            return;
        };
        let kept = std::mem::take(&mut s.fallback);
        if kept.len() >= 12 {
            self.finish(i, &kept, now, io);
        } else {
            self.servfail(i, now, io, false);
        }
    }

    /// True: a valid answer; the caller can drain the connection.
    pub fn tcp_done(
        &mut self,
        i: usize,
        id: u16,
        answer: Option<&[u8]>,
        now: Instant,
        io: &mut impl Io,
    ) -> bool {
        let Some(s) = self.table.get_mut(i).and_then(Option::as_mut) else {
            return false;
        };
        if s.fallback.is_empty() || s.out_id != id {
            return false;
        }
        if let Some(a) = answer
            && msg::answers(&s.query, a)
            && a.len() <= TCP_REPLY_MAX
            && a[..2] == id.to_be_bytes()
        {
            if is_error(a[3] & 0x0f) {
                // The truncated answer beats an error as the last resort.
                let k = usize::from(s.cur);
                s.bad = std::mem::take(&mut s.fallback);
                self.target_failed(i, k, None, now, io);
                return true;
            }
            self.finish(i, a, now, io);
            return true;
        }
        self.fallback(i, now, io);
        false
    }

    pub fn tick(&mut self, now: Instant, io: &mut impl Io) {
        for i in 0..self.table.len() {
            let Some(s) = self.table[i].as_mut() else {
                continue;
            };
            if s.stale_at.is_some_and(|t| t <= now) {
                self.stale_due(i, now, io);
            }
            let Some(s) = self.table[i].as_mut() else {
                continue;
            };
            if s.deadline.min(s.expires) > now {
                continue;
            }
            if !s.fallback.is_empty() {
                self.fallback(i, now, io);
            } else if now >= s.expires {
                self.servfail(i, now, io, false);
            } else {
                self.advance(i, now, io);
            }
        }
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.table
            .iter()
            .flatten()
            .map(|s| {
                let at = s.deadline.min(s.expires);
                s.stale_at.map_or(at, |t| t.min(at))
            })
            .min()
    }
}

fn upgrade(mut cfg: DnsConfig) -> DnsConfig {
    use super::doh::upgrade as up;
    cfg.resolvers = up(&cfg.resolvers);
    cfg.fallback = up(&cfg.fallback);
    for r in &mut cfg.routes {
        r.upstreams = up(&r.upstreams);
        r.exit = up(&r.exit);
    }
    cfg
}

/// Whether ending a query without an upstream answer is the upstreams' failure: not when one
/// replied (even with an error) or when we ended it ourselves.
pub(super) fn upstream_failed(replied: bool, quiet: bool) -> bool {
    !replied && !quiet
}

fn is_error(rcode: u8) -> bool {
    matches!(rcode, SERVFAIL | NOTIMP | REFUSED)
}

fn keep_error(a: &[u8]) -> Vec<u8> {
    if a.len() <= QUERY_MAX {
        return a.to_vec();
    }
    let end = msg::parse_query(a).map_or(12, |q| q.end);
    let mut k = a[..end].to_vec();
    k[6..12].fill(0);
    k
}

fn target_label(u: &Upstream) -> String {
    match u {
        Upstream::Udp(sa) => sa.to_string(),
        Upstream::Https(h) => h.url(),
        Upstream::Unsupported => "unsupported".to_owned(),
    }
}

pub(super) fn socket_mark(ip: IpAddr, mark: u32) -> u32 {
    if super::zone::in_tailnet(ip.to_canonical()) {
        0
    } else {
        mark
    }
}

fn scoped_https(h: &Arc<Https>, mark: Option<u32>) -> Arc<Https> {
    let Some(mark) = mark.filter(|m| h.transport != Transport::Http && h.mark != *m) else {
        return Arc::clone(h);
    };
    let mut h = (**h).clone();
    h.mark = mark;
    Arc::new(h)
}
