//! DNS over HTTPS (RFC 8484) and over TLS (RFC 7858) upstreams: connections are tasks (`link`), the
//! pool (`pool`) routes requests.
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ermine_core::{http1, rt};

use super::service::Event as ServiceEvent;
use crate::bootstrap::{NEXTDNS, NEXTDNS_V6, addresses, known, known_addrs};
use crate::config::{Https, Transport, Upstream};
use crate::msg;

mod link;
mod pool;
#[cfg(test)]
pub(super) mod test_util;

pub use pool::Pool;

pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_millis(3500);
const HEAD_MAX: usize = 4096;
const BODY_MAX: usize = 65535;
const INBUF_MAX: usize = HEAD_MAX + BODY_MAX + 1024;
const DNS_TYPE: &str = "application/dns-message";
const TLS_SESSIONS: usize = 32;

/// The configurations for `DoH` and for `DoT`.
static TLS: OnceLock<[Arc<rustls::ClientConfig>; 2]> = OnceLock::new();

pub fn set_tls(config: &rustls::ClientConfig) {
    let mut https = config.clone();
    https.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Our own small session store: a reconnect resumes, and control's tickets stay apart.
    https.resumption = rustls::client::Resumption::in_memory_sessions(TLS_SESSIONS);
    // Many servers know no ALPN name for `DoT`.
    let mut tls = https.clone();
    tls.alpn_protocols.clear();
    let _ = TLS.set([Arc::new(https), Arc::new(tls)]);
}

fn https(host: &str, path: String) -> Arc<Https> {
    Arc::new(Https {
        host: host.into(),
        port: 443,
        path: path.into(),
        mark: 0,
        transport: Transport::Https,
        bootstrap: Vec::new(),
    })
}

/// The `DoH` endpoint of a known public resolver address, and whether plain DNS to it
/// is dropped (`NextDNS` profile addresses, as tailscaled).
fn endpoint_of(ip: IpAddr) -> Option<(Arc<Https>, bool)> {
    if let Some((host, path, _)) = known().find(|(_, _, ips)| addresses(ips).any(|a| a == ip)) {
        return Some((https(host, path.to_owned()), false));
    }
    let IpAddr::V6(a) = ip else { return None };
    let a = a.octets();
    // The /33 ranges: the profile ID is the low 12 bytes, without leading zeros.
    if !NEXTDNS_V6.iter().any(|p| a[..4] == *p) || a[4] & 0x80 != 0 {
        return None;
    }
    let id: Vec<u8> = a[4..].iter().copied().skip_while(|b| *b == 0).collect();
    Some((https(NEXTDNS, format!("/{}", hex::encode(id))), true))
}

/// Known public resolvers become their `DoH` endpoint, tried first; the plain address
/// follows it at once as the fallback, so a bounded target list keeps it.
pub fn upgrade(list: &[Upstream]) -> Vec<Upstream> {
    let mut out: Vec<Upstream> = Vec::with_capacity(list.len() * 2);
    for u in list {
        if let Upstream::Udp(sa) = u
            && sa.port() == 53
            && let Some((h, only)) = endpoint_of(sa.ip())
        {
            let h = Upstream::Https(h);
            if !out.contains(&h) {
                out.push(h);
            }
            if only {
                continue;
            }
        }
        out.push(u.clone());
    }
    out
}

fn dial(h: &Https, to: SocketAddr) -> io::Result<TcpStream> {
    let mark = super::forward::socket_mark(to.ip(), h.mark);
    let stream = super::service::connect(to, mark)?;
    // The split hello and each request leave at once.
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Where to split the first flight: inside `name`. Some networks drop a `ClientHello` whose SNI
/// names a `DoH` provider if one segment holds it all.
fn hello_cut(hello: &[u8], name: &[u8]) -> usize {
    let at = (!name.is_empty())
        .then(|| hello.windows(name.len()).position(|w| w == name))
        .flatten();
    match at {
        Some(at) => at + name.len() / 2,
        None => hello.len().min(1),
    }
}

/// The request as HTTP/1.1 or `DoT` sends it; HTTP/2 takes only the query at its end. `DoT` sets
/// the query's ID later.
pub(super) fn request(h: &Https, query: &[u8]) -> Vec<u8> {
    if h.transport == Transport::Tls {
        let len = u16::try_from(query.len()).unwrap_or(u16::MAX);
        return [&len.to_be_bytes(), query].concat();
    }
    let mut out = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ermine\r\nAccept: {DNS_TYPE}\r\n\
         Content-Type: {DNS_TYPE}\r\nContent-Length: {}\r\n\r\n",
        h.path,
        h.authority(443),
        query.len()
    )
    .into_bytes();
    let at = out.len();
    out.extend_from_slice(query);
    if out.len() >= at + 2 {
        out[at..at + 2].fill(0);
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    More,
    Bad,
}
use ParseError::{Bad, More};

impl From<http1::Invalid> for ParseError {
    fn from(_: http1::Invalid) -> Self {
        Bad
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Response {
    status: u16,
    dns: bool,
    close: bool,
    body: Vec<u8>,
    used: usize,
}

fn parse(buf: &[u8]) -> Result<Response, ParseError> {
    let mut at = 0;
    loop {
        let head = http1::response_head(&buf[at..], HEAD_MAX)?.ok_or(More)?;
        let fields = head.headers;
        let (len, chunked) = (fields.content_length()?, fields.chunked()?);
        let body_at = at + head.len;
        if (100..200).contains(&head.status) {
            at = body_at;
            continue;
        }
        let (body, used) = if chunked {
            let (body, n) = http1::dechunk(&buf[body_at..], BODY_MAX, HEAD_MAX)?.ok_or(More)?;
            (body, body_at + n)
        } else {
            let n = len.filter(|n| *n <= BODY_MAX).ok_or(Bad)?;
            let body = buf.get(body_at..body_at + n).ok_or(More)?;
            (body.to_vec(), body_at + n)
        };
        return Ok(Response {
            status: head.status,
            dns: fields.values("content-type").last().is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case(DNS_TYPE))
            }),
            close: head.minor == 0 || fields.has_token("connection", "close"),
            body,
            used,
        });
    }
}

type Tag = (usize, u8, u16);
type Done = (Tag, Option<Vec<u8>>);

pub(super) struct Req {
    tag: Tag,
    wire: Vec<u8>,
    asked: usize,
    deadline: Instant,
    retried: bool,
    tried: usize,
    requeued: u8,
}

impl Req {
    fn query(&self) -> &[u8] {
        &self.wire[self.wire.len() - self.asked..]
    }
}

fn answers(req: &Req, body: &[u8]) -> bool {
    msg::answers(req.query(), body)
}

pub(super) enum Event {
    /// The handshake chose the protocol; `multiplex`: it takes requests side by side.
    Ready { link: u64, multiplex: bool },
    /// The connection went to another address than the one it began with.
    Moved { link: u64, to: SocketAddr },
    Done {
        link: u64,
        req: Req,
        outcome: Outcome,
    },
    /// The connection is gone; every request it took was reported before.
    Closed { link: u64 },
    Resolved {
        https: Arc<Https>,
        found: Vec<SocketAddr>,
    },
    /// `er-doh` of start `generation` runs, or could not be built.
    Runtime {
        generation: u64,
        spawner: Option<rt::Spawner>,
    },
}

pub(super) enum Outcome {
    /// The answer, or None; true when it was the first response on its connection.
    Answer(Option<Vec<u8>>, bool),
    /// A reused connection closed before answering: send again on a new one.
    Retry,
    /// A new connection failed or stayed silent: the next address can still work.
    Failed,
    /// Never sent: queue it again, a bounded number of times.
    Requeue,
}

#[doc(hidden)]
pub fn parse_untrusted(data: &[u8]) {
    let _ = parse(data);
    link::fuzz_h2(data);
    link::fuzz_dot(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    use tokio::sync::mpsc;

    use super::test_util::{echo, h};
    use crate::bootstrap::v4;

    // `addresses` drops what does not parse.
    #[test]
    fn every_provider_address_parses() {
        for (host, _, ips) in known() {
            let count = ips.split_ascii_whitespace().count();
            assert!(count > 0, "{host}");
            assert_eq!(addresses(ips).count(), count, "{host}: {ips}");
        }
    }

    #[test]
    fn the_first_flight_splits_inside_the_server_name() {
        let hello = b"\x16\x03\x01..\x00\x0edns.nextdns.io\x00rest";
        let cut = hello_cut(hello, b"dns.nextdns.io");
        assert_eq!(&hello[cut - 7..cut], b"dns.nex");
        assert!(!hello[..cut].windows(14).any(|w| w == b"dns.nextdns.io"));
        assert_eq!(hello_cut(b"\x16\x03\x01", b"absent.example"), 1);
        assert_eq!(hello_cut(b"", b"x"), 0);
    }

    #[test]
    fn urls_parse_into_host_port_and_path() {
        let u = h("https://DNS.NextDNS.io/abc123");
        assert_eq!(
            (&*u.host, u.port, &*u.path),
            ("dns.nextdns.io", 443, "/abc123")
        );
        let u = h("https://[2001:db8::1]:8443?dns");
        assert_eq!((&*u.host, u.port, &*u.path), ("2001:db8::1", 8443, "/?dns"));
        assert_eq!(&*h("https://1.2.3.4").path, "/");
        for bad in [
            "http://x/",
            "https://",
            "https://u@x/",
            "https://x:0/",
            "https://x:99999/",
            "https://x y/",
            "https://x/#f",
            "https://[zz]/",
            "https://a!b/",
        ] {
            assert!(Https::parse(bad, Vec::new()).is_none(), "{bad}");
        }
    }

    #[test]
    fn known_resolvers_upgrade_and_keep_the_plain_fallback() {
        let udp = |s: &str| Upstream::Udp(s.parse().expect("addr"));
        let list = [
            udp("1.1.1.1:53"),
            udp("1.0.0.1:53"),
            udp("192.0.2.1:53"),
            udp("[2a07:a8c0::ab:c123]:53"),
            udp("8.8.8.8:5353"),
        ];
        let out = upgrade(&list);
        let Upstream::Https(cf) = &out[0] else {
            panic!("{out:?}")
        };
        assert_eq!((&*cf.host, &*cf.path), ("cloudflare-dns.com", "/dns-query"));
        let Upstream::Https(nd) = &out[4] else {
            panic!("{out:?}")
        };
        assert_eq!((&*nd.host, &*nd.path), ("dns.nextdns.io", "/abc123"));
        // The NextDNS address is DoH only; another port is not a public resolver.
        assert_eq!(out[1..4], list[..3]);
        assert_eq!(out[5], list[4]);
        assert_eq!(out.len(), 6);
        let nd_addrs = known_addrs(nd);
        assert_eq!(
            nd_addrs[2],
            "2a07:a8c0::ab:c123".parse::<IpAddr>().expect("ip")
        );
        assert_eq!(known_addrs(cf).len(), 4);
        assert_eq!(
            known_addrs(&h("https://dns.quad9.net/dns-query"))[1],
            v4(149, 112, 112, 112)
        );
        assert_eq!(
            known_addrs(&h("https://freedns.controld.com/p2"))[0],
            v4(76, 76, 2, 2)
        );
        assert_eq!(
            known_addrs(&h("https://protected.canadianshield.cira.ca/dns-query"))[0],
            v4(149, 112, 121, 20)
        );
        assert_eq!(
            known_addrs(&h("https://doh.example/q")),
            Vec::<IpAddr>::new()
        );
        assert_eq!(
            known_addrs(&h("https://[::1]:8443/q")),
            ["::1".parse::<IpAddr>().expect("ip")]
        );
    }

    #[test]
    fn requests_carry_id_zero_and_the_host() {
        let r = request(&h("https://[2001:db8::1]:8443/q?a=1"), &[0x12, 0x34, 1, 0]);
        let text = String::from_utf8_lossy(&r);
        assert!(text.starts_with("POST /q?a=1 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n"));
        assert!(text.contains("Content-Length: 4\r\n\r\n"));
        assert_eq!(&r[r.len() - 4..], &[0, 0, 1, 0]);
    }

    #[test]
    fn responses_parse_with_length_chunks_and_interim_headers() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\nabcHTTP";
        assert_eq!(
            parse(ok),
            Ok(Response {
                status: 200,
                dns: true,
                close: false,
                body: b"abc".to_vec(),
                used: ok.len() - 4,
            })
        );
        assert_eq!(parse(&ok[..ok.len() - 6]), Err(More));
        let chunked = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-type: application/dns-message; x=y\r\n\
            Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n1;e\r\nc\r\n0\r\nT: v\r\n\r\n";
        let Ok(Response {
            body,
            close,
            dns,
            used,
            ..
        }) = parse(chunked)
        else {
            panic!("chunked")
        };
        assert_eq!(
            (body.as_slice(), close, dns, used),
            (&b"abc"[..], true, true, chunked.len())
        );
        assert_eq!(parse(&chunked[..chunked.len() - 2]), Err(More));
        for bad in [
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabX\r\n",
            b"SSH-2.0 x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n",
        ] {
            assert_eq!(parse(bad), Err(Bad), "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(parse(&[b'x'; HEAD_MAX + 1]), Err(Bad));
    }

    #[test]
    fn chunk_sizes_near_the_word_size_are_rejected() {
        for size in [
            u64::from(u32::MAX),
            u64::from(u32::MAX - 1),
            u64::from(u32::MAX) - 2,
            u64::MAX,
            u64::MAX - 1,
            u64::MAX - 2,
            BODY_MAX as u64,
            BODY_MAX as u64 - 1,
        ] {
            let mut r =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n".to_vec();
            r.extend_from_slice(format!("{size:x}\r\n").as_bytes());
            r.extend_from_slice(&[b'x'; 64]);
            assert_eq!(parse(&r), Err(Bad), "{size:x}");
        }
    }

    #[test]
    fn response_limits_and_framing_precedence() {
        let mut head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ".to_vec();
        head.resize(HEAD_MAX, b'x');
        assert_eq!(parse(&head), Err(More));
        head.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse(&head).expect("header limit").used, head.len());
        head.insert(HEAD_MAX, b'x');
        assert_eq!(parse(&head), Err(Bad));
        let chunks = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        for (n, error) in [(64, More), (65, Bad)] {
            assert_eq!(parse(&[&chunks[..], &vec![b'1'; n]].concat()), Err(error));
        }
        for (n, error) in [(HEAD_MAX, More), (HEAD_MAX + 1, Bad)] {
            let mut last = [&chunks[..], b"0\r\n"].concat();
            last.resize(last.len() + n, b'x');
            assert_eq!(parse(&last), Err(error));
        }
        let response = parse(b"HTTP/1.0 200 OK\r\nContent-Length: 9\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n")
            .expect("chunked overrides length");
        assert_eq!(response.body, b"a");
        assert!(response.close);
        assert!(!response.dns);
        assert_eq!(parse(b"HTTP/1.1 200 OK\r\nX: \xff\r\n\r\n"), Err(Bad));
    }

    #[tokio::test]
    async fn the_wire_cuts_its_first_write_and_drains_only_after_shutdown() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let tcp = || {
            let s = std::net::TcpStream::connect(addr).expect("connect");
            s.set_nonblocking(true).expect("nonblocking");
            tokio::net::TcpStream::from_std(s).expect("register")
        };
        let (tx, mut rx) = mpsc::channel(4);
        let mut wire = link::Wire::new(tcp(), Some("doh.test"), tx.clone());
        let hello = b"\x16\x03\x01..\x00\x08doh.test\x00rest";
        let cut = hello_cut(hello, b"doh.test");
        assert_eq!(wire.write(hello).await.expect("first"), cut);
        let rest = &hello[cut..];
        assert_eq!(wire.write(rest).await.expect("rest"), rest.len());
        drop(wire);
        assert!(rx.try_recv().is_err(), "an abrupt close is not drained");
        let mut wire = link::Wire::new(tcp(), None, tx);
        assert_eq!(wire.write(hello).await.expect("whole"), hello.len());
        wire.shutdown().await.expect("FIN");
        drop(wire);
        assert!(matches!(rx.try_recv(), Ok(ServiceEvent::Drain(_))));
    }

    #[tokio::test]
    async fn http1_exchanges_span_reads_and_keep_what_follows() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let body = echo(&msg::build_query(0, "x.example", msg::A, false));
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {DNS_TYPE}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let response = [head.as_bytes(), &body, b"HTTP/1.1"].concat();
        let (mut ours, mut theirs) = tokio::io::duplex(4096);
        let mut inbuf = Vec::new();
        let serve = async {
            let mut asked = [0; 7];
            theirs.read_exact(&mut asked).await.expect("request");
            theirs.write_all(&response[..20]).await.expect("part");
            tokio::task::yield_now().await;
            theirs.write_all(&response[20..]).await.expect("rest");
            asked
        };
        let (got, asked) = tokio::join!(
            link::exchange_http1(&mut ours, b"request", &mut inbuf),
            serve
        );
        assert_eq!(&asked, b"request");
        let got = got.expect("response");
        assert_eq!((got.status, got.dns, &got.body), (200, true, &body));
        inbuf.drain(..got.used);
        assert_eq!(inbuf, b"HTTP/1.1");
        let mut inbuf = Vec::new();
        theirs.write_all(&response[..30]).await.expect("part");
        drop(theirs);
        let cut = link::exchange_http1(&mut ours, b"", &mut inbuf).await;
        assert_eq!(cut.expect_err("EOF").kind(), io::ErrorKind::UnexpectedEof);
        let (mut ours, mut theirs) = tokio::io::duplex(4096);
        theirs.write_all(b"SSH-2.0\r\n\r\n").await.expect("garbage");
        let mut inbuf = Vec::new();
        let bad = link::exchange_http1(&mut ours, b"", &mut inbuf).await;
        assert_eq!(bad.expect_err("garbage").kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn the_fuzz_harness_ends_on_any_input() {
        parse_untrusted(b"");
        parse_untrusted(&[0; 64]);
        let mut data = vec![255];
        data.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        data.extend_from_slice(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88]);
        parse_untrusted(&data);
    }
}
