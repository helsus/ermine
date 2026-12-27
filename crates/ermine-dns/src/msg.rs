//! RFC 1035 wire format: parse one question, build replies in place.
use std::net::IpAddr;

pub const A: u16 = 1;
pub const SOA: u16 = 6;
pub const PTR: u16 = 12;
pub const AAAA: u16 = 28;
pub const OPT: u16 = 41;
pub const IN: u16 = 1;
pub const NOERROR: u8 = 0;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;
pub const NOTIMP: u8 = 4;
pub const REFUSED: u8 = 5;

const HEADER: usize = 12;
pub const TTL: u32 = 600;
/// TTL and minimum of the SOA in negative answers: local answers change with the netmap.
pub const NEG_TTL: u32 = 30;
pub const MAX_UDP: usize = 1232;

/// Lowercased wire-format name, at most 255 bytes, ending in the root label.
#[derive(Clone, Copy)]
pub struct Name {
    buf: [u8; 255],
    len: u8,
}

impl PartialEq for Name {
    fn eq(&self, o: &Self) -> bool {
        self.as_bytes() == o.as_bytes()
    }
}
impl Eq for Name {}
impl std::hash::Hash for Name {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}
impl std::fmt::Debug for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for l in self.labels() {
            write!(f, "{}.", String::from_utf8_lossy(l))?;
        }
        Ok(())
    }
}

impl Name {
    pub const ROOT: Self = Self {
        buf: [0; 255],
        len: 1,
    };
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self.as_bytes();
        std::iter::from_fn(move || {
            let (&n, tail) = rest.split_first()?;
            if n == 0 {
                return None;
            }
            let (label, tail) = tail.split_at(usize::from(n));
            rest = tail;
            Some(label)
        })
    }
    pub fn label_count(&self) -> usize {
        self.labels().count()
    }
    fn push(&mut self, label: &[u8]) -> Option<()> {
        let at = usize::from(self.len) - 1;
        let n = u8::try_from(label.len())
            .ok()
            .filter(|n| (1..=63).contains(n))?;
        if at + label.len() + 2 > 255 {
            return None;
        }
        self.buf[at] = n;
        for (i, b) in label.iter().enumerate() {
            self.buf[at + 1 + i] = b.to_ascii_lowercase();
        }
        self.buf[at + 1 + label.len()] = 0;
        self.len = u8::try_from(at + label.len() + 2).ok()?;
        Some(())
    }
    /// "a.b.c" or "a.b.c."; the empty string and "." are the root.
    pub fn parse(text: &str) -> Option<Self> {
        let mut name = Self::ROOT;
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return Some(name);
        }
        for label in text.split('.') {
            name.push(label.as_bytes())?;
        }
        Some(name)
    }
    pub fn is_under(&self, suffix: &Self) -> bool {
        let (a, b) = (self.label_count(), suffix.label_count());
        a >= b && self.labels().skip(a - b).eq(suffix.labels())
    }
    pub fn join(&self, suffix: &Self) -> Option<Self> {
        let mut out = Self::ROOT;
        for l in self.labels().chain(suffix.labels()) {
            out.push(l)?;
        }
        Some(out)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Query {
    pub id: u16,
    pub rd: bool,
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
    pub end: usize,
    pub edns: bool,
    /// Client payload size (512 without EDNS0), bounded by `MAX_UDP`.
    pub udp_size: usize,
}

pub(crate) use ermine_core::resolve::be16;

/// A standard-opcode packet with exactly one uncompressed question (QR not checked).
pub fn parse_query(p: &[u8]) -> Option<Query> {
    if p.len() < HEADER || p[2] & 0x78 != 0 || be16(p, 4)? != 1 {
        return None;
    }
    let mut name = Name::ROOT;
    let mut at = HEADER;
    loop {
        let n = usize::from(*p.get(at)?);
        if n == 0 {
            at += 1;
            break;
        }
        if n > 63 {
            return None;
        }
        name.push(p.get(at + 1..at + 1 + n)?)?;
        at += 1 + n;
    }
    let (qtype, qclass) = (be16(p, at)?, be16(p, at + 2)?);
    let end = at + 4;
    let (mut edns, mut udp_size) = (false, 512);
    if be16(p, 10)? > 0
        && be16(p, 6)? == 0
        && be16(p, 8)? == 0
        && p.get(end) == Some(&0)
        && be16(p, end + 1)? == OPT
    {
        edns = true;
        udp_size = usize::from(be16(p, end + 3)?).clamp(512, MAX_UDP);
    }
    Some(Query {
        id: be16(p, 0)?,
        rd: p[2] & 1 != 0,
        name,
        qtype,
        qclass,
        end,
        edns,
        udp_size,
    })
}

// EDNS options that only concern this hop (RFC 7873 cookies, RFC 7830 padding).
const HOP_OPTIONS: [u16; 2] = [10, 12];

/// The query without its hop-by-hop EDNS options, so it can be cached and is not passed
/// upstream; `None` when it has none or carries any other option.
pub(crate) fn strip_hop_options(q: &Query, p: &[u8]) -> Option<Vec<u8>> {
    let rdata = q.end + 11;
    if !q.edns || be16(p, 10)? != 1 || p.len() <= rdata {
        return None;
    }
    if usize::from(be16(p, q.end + 9)?) != p.len() - rdata {
        return None;
    }
    let mut at = rdata;
    while at < p.len() {
        if !HOP_OPTIONS.contains(&be16(p, at)?) {
            return None;
        }
        at += 4 + usize::from(be16(p, at + 2)?);
    }
    if at != p.len() {
        return None;
    }
    let mut out = p[..rdata].to_vec();
    out[q.end + 9..rdata].fill(0);
    Some(out)
}

/// A response (QR set) to the question in `asked`.
pub(crate) fn answers(asked: &[u8], a: &[u8]) -> bool {
    a.len() >= 12 && a[2] & 0x80 != 0 && same_question(asked, a)
}

pub(crate) fn same_question(asked: &[u8], answer: &[u8]) -> bool {
    parse_query(asked)
        .zip(parse_query(answer))
        .is_some_and(|(q, a)| q.name == a.name && q.qtype == a.qtype && q.qclass == a.qclass)
}

pub struct Reply<'a> {
    out: &'a mut [u8],
    pos: usize,
    answers: u16,
    ns: u16,
    limit: usize,
    q: Query,
    over: bool,
}

impl<'a> Reply<'a> {
    pub fn new(q: &Query, pkt: &[u8], out: &'a mut [u8], rcode: u8) -> Option<Self> {
        let limit = q.udp_size.min(out.len());
        if q.end > limit || pkt.len() < q.end {
            return None;
        }
        out[..q.end].copy_from_slice(&pkt[..q.end]);
        // QR, opcode 0, AA off, RD echoed, RA on.
        out[2] = 0x80 | u8::from(q.rd);
        out[3] = 0x80 | rcode;
        out[4..12].fill(0);
        out[5] = 1;
        Some(Self {
            out,
            pos: q.end,
            answers: 0,
            ns: 0,
            limit,
            q: *q,
            over: false,
        })
    }
    pub fn authoritative(&mut self) {
        self.out[2] |= 0x04;
    }
    fn put(&mut self, bytes: &[u8]) {
        match self.out.get_mut(self.pos..self.pos + bytes.len()) {
            Some(d) if self.pos + bytes.len() <= self.limit => {
                d.copy_from_slice(bytes);
                self.pos += bytes.len();
            }
            _ => self.over = true,
        }
    }
    fn record(&mut self, owner_at: u16, ty: u16, ttl: u32, rdata: &[u8]) -> bool {
        let start = self.pos;
        let Ok(len) = u16::try_from(rdata.len()) else {
            self.over = true;
            return false;
        };
        self.put(&(0xc000 | owner_at).to_be_bytes());
        self.put(&ty.to_be_bytes());
        self.put(&IN.to_be_bytes());
        self.put(&ttl.to_be_bytes());
        self.put(&len.to_be_bytes());
        self.put(rdata);
        if self.over {
            self.pos = start;
        }
        !self.over
    }
    pub fn rr(&mut self, ty: u16, rdata: &[u8]) {
        debug_assert_eq!(self.ns, 0, "answers come before authority");
        self.answers += u16::from(self.record(12, ty, TTL, rdata));
    }
    pub fn answers(&self) -> u16 {
        self.answers
    }
    pub fn addr(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(a) => self.rr(A, &a.octets()),
            IpAddr::V6(a) => self.rr(AAAA, &a.octets()),
        }
    }
    /// SOA data: mname and rname both point at the zone name at `owner_at`, then serial,
    /// refresh, retry, expire, minimum.
    fn soa_data(owner_at: u16) -> [u8; 24] {
        let mut d = [0u8; 24];
        let ptr = (0xc000 | owner_at).to_be_bytes();
        d[..2].copy_from_slice(&ptr);
        d[2..4].copy_from_slice(&ptr);
        for (i, v) in [1u32, 3600, 600, 86400, NEG_TTL].iter().enumerate() {
            d[4 + 4 * i..8 + 4 * i].copy_from_slice(&v.to_be_bytes());
        }
        d
    }
    pub fn soa(&mut self) {
        debug_assert_eq!(self.ns, 0, "answers come before authority");
        self.answers += u16::from(self.record(12, SOA, NEG_TTL, &Self::soa_data(12)));
    }
    /// Zone SOA in the authority section (RFC 2308), owned by the name suffix at `owner_at`.
    pub fn authority_soa(&mut self, owner_at: u16) {
        let d = Self::soa_data(owner_at);
        self.ns += u16::from(self.record(owner_at, SOA, NEG_TTL, &d));
    }
    /// Seals the packet; returns its length. Overflow drops answers and sets TC.
    pub fn finish(mut self) -> usize {
        if self.over {
            self.pos = self.q.end;
            self.answers = 0;
            self.ns = 0;
            self.out[2] |= 0x02;
        }
        let ar = if self.q.edns {
            let opt = [0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0];
            self.over = false;
            let before = self.pos;
            self.put(&opt);
            if self.over {
                self.pos = before;
                0
            } else {
                1
            }
        } else {
            0
        };
        self.out[6..8].copy_from_slice(&self.answers.to_be_bytes());
        self.out[8..10].copy_from_slice(&self.ns.to_be_bytes());
        self.out[10..12].copy_from_slice(&u16::to_be_bytes(ar));
        self.pos
    }
}

pub fn error_reply(pkt: &[u8], out: &mut [u8], rcode: u8) -> Option<usize> {
    if pkt.len() < HEADER || out.len() < HEADER {
        return None;
    }
    out[..2].copy_from_slice(&pkt[..2]);
    out[2] = 0x80 | (pkt[2] & 0x79);
    out[3] = 0x80 | rcode;
    out[4..HEADER].fill(0);
    Some(HEADER)
}

#[cfg(test)]
pub fn build_query(id: u16, name: &str, qtype: u16, edns: bool) -> Vec<u8> {
    let mut p = vec![
        id.to_be_bytes()[0],
        id.to_be_bytes()[1],
        1,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        u8::from(edns),
    ];
    for l in name
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
    {
        p.push(u8::try_from(l.len()).expect("label"));
        p.extend_from_slice(l.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&IN.to_be_bytes());
    if edns {
        p.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_question_fields_are_not_case_folded() {
        let asked = build_query(1, "host.example", 0x41, false);
        let mut answer = build_query(1, "HOST.EXAMPLE", 0x61, false);
        assert!(!same_question(&asked, &answer));
        answer = asked.clone();
        let end = answer.len();
        let mut asked = asked;
        asked[end - 1] = 0x41;
        answer[end - 1] = 0x61;
        assert!(!same_question(&asked, &answer));
    }

    #[test]
    fn question_matching_keeps_type_class_and_parse_checks() {
        let asked = build_query(1, "host.example", A, false);
        for (name, ty, class, expected) in [
            ("HOST.Example", A, IN, true),
            ("other.example", A, IN, false),
            ("host.example", AAAA, IN, false),
            ("host.example", A, 3, false),
            ("host.example", 0x41, IN, false),
        ] {
            let mut answer = build_query(2, name, ty, true);
            let end = parse_query(&answer).expect("query").end;
            answer[end - 2..end].copy_from_slice(&class.to_be_bytes());
            answer[2] |= 0x80;
            assert_eq!(same_question(&asked, &answer), expected);
        }
        for end in 0..asked.len() {
            assert!(!same_question(&asked[..end], &asked));
            assert!(!same_question(&asked, &asked[..end]));
        }
    }

    #[test]
    fn hop_options_are_stripped_and_others_kept() {
        let base = build_query(7, "a.b", A, true);
        let q = parse_query(&base).expect("query");
        let with = |opts: &[u8]| {
            let mut p = base.clone();
            let n = u16::try_from(opts.len()).expect("len");
            p[q.end + 9..q.end + 11].copy_from_slice(&n.to_be_bytes());
            p.extend_from_slice(opts);
            p
        };
        let cookie = [0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        let padding = [0, 12, 0, 2, 0, 0];
        let both: Vec<u8> = cookie.iter().chain(&padding).copied().collect();
        for opts in [&cookie[..], &padding[..], &both[..]] {
            let p = with(opts);
            let q = parse_query(&p).expect("query");
            assert_eq!(strip_hop_options(&q, &p), Some(base.clone()));
        }
        for p in [
            with(&[0, 8, 0, 4, 0, 1, 24, 0]),
            with(&cookie[..10]),
            base.clone(),
        ] {
            let q = parse_query(&p).expect("query");
            assert_eq!(strip_hop_options(&q, &p), None);
        }
    }

    #[test]
    fn parses_names_and_edns() {
        let p = build_query(0xabcd, "Host.Tail.TS.net.", AAAA, true);
        let q = parse_query(&p).expect("query");
        assert_eq!(
            (q.id, q.qtype, q.qclass, q.edns, q.udp_size),
            (0xabcd, AAAA, IN, true, 1232)
        );
        assert_eq!(q.name, Name::parse("host.tail.ts.net").expect("name"));
        assert_eq!(q.end, p.len() - 11);
        let q = parse_query(&build_query(1, "a", A, false)).expect("query");
        assert_eq!((q.edns, q.udp_size), (false, 512));
        let mut bad = build_query(1, "a.b", A, false);
        bad[12] = 0xc0;
        assert!(parse_query(&bad).is_none());
        let good = build_query(1, "a.b", A, false);
        assert!(parse_query(&good[..good.len() - 1]).is_none());
        let mut resp = good.clone();
        resp[2] |= 0x80;
        assert!(parse_query(&resp).is_some(), "QR is the caller's check");
        let mut two = good.clone();
        two[5] = 2;
        assert!(parse_query(&two).is_none());
        let mut opcode = good;
        opcode[2] = 0x10;
        assert!(parse_query(&opcode).is_none());
    }

    #[test]
    fn name_ops() {
        let n = Name::parse("a.b.ts.net.").expect("n");
        let z = Name::parse("ts.net").expect("z");
        assert!(n.is_under(&z) && z.is_under(&z) && !z.is_under(&n));
        assert!(!Name::parse("xts.net").expect("x").is_under(&z));
        assert_eq!(
            Name::parse("a").expect("a").join(&z),
            Name::parse("a.ts.net")
        );
        assert_eq!(Name::parse(".").expect("root"), Name::ROOT);
        assert!(Name::parse("a..b").is_none());
        assert!(Name::parse(&"x".repeat(64)).is_none());
    }

    #[test]
    fn text_names_allow_only_one_trailing_root_label() {
        assert_eq!(Name::parse(""), Some(Name::ROOT));
        assert_eq!(Name::parse("."), Some(Name::ROOT));
        assert_eq!(Name::parse("host.example."), Name::parse("host.example"));
        for text in ["..", "...", "host..", "host.example..", ".host", "a..b"] {
            assert!(Name::parse(text).is_none(), "{text}");
        }
    }

    #[test]
    fn an_authority_soa_that_does_not_fit_truncates_whole() {
        let p = build_query(7, "x.h.ts.net", A, false);
        let q = parse_query(&p).expect("q");
        let mut out = vec![0u8; q.end + 20];
        let mut r = Reply::new(&q, &p, &mut out, NXDOMAIN).expect("r");
        r.authority_soa(14);
        let n = r.finish();
        assert_eq!((n, out[2] & 2, out[8], out[9]), (q.end, 2, 0, 0));
        // With room it is 12 bytes of record header and 24 of data, names compressed.
        let mut out = [0u8; 512];
        let mut r = Reply::new(&q, &p, &mut out, NXDOMAIN).expect("r");
        r.authority_soa(14);
        assert_eq!(r.finish(), q.end + 12 + 24);
        assert_eq!((out[2] & 2, out[9]), (0, 1));
    }

    #[test]
    fn replies_fit_or_truncate() {
        let p = build_query(7, "h.ts.net", A, false);
        let q = parse_query(&p).expect("q");
        let mut out = [0u8; 2048];
        let mut r = Reply::new(&q, &p, &mut out, NOERROR).expect("r");
        r.authoritative();
        r.addr("100.64.0.9".parse().expect("ip"));
        let n = r.finish();
        assert_eq!(n, p.len() + 16);
        assert_eq!(&out[..2], &[0, 7]);
        assert_eq!(out[2], 0x85);
        assert_eq!((out[6], out[7]), (0, 1));
        assert_eq!(&out[n - 4..n], &[100, 64, 0, 9]);
        let mut r = Reply::new(&q, &p, &mut out, NOERROR).expect("r");
        for _ in 0..40 {
            r.addr("100.64.0.9".parse().expect("ip"));
        }
        let n = r.finish();
        assert_eq!((n, out[2] & 2, out[7]), (p.len(), 2, 0));
        let p = build_query(7, "h.ts.net", A, true);
        let q = parse_query(&p).expect("q");
        let mut r = Reply::new(&q, &p, &mut out, NOERROR).expect("r");
        for _ in 0..40 {
            r.addr("100.64.0.9".parse().expect("ip"));
        }
        let n = r.finish();
        assert_eq!((out[7], out[11], out[2] & 2), (40, 1, 0));
        assert_eq!(n, p.len() - 11 + 40 * 16 + 11);
    }
}
