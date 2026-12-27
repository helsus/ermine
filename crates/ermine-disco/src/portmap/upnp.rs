//! `UPnP` IGD v1 and v2: SSDP discovery, device description, SOAP. All input is untrusted LAN
//! bytes.
use std::fmt::Write as _;
use std::net::Ipv4Addr;

use ermine_core::http1;

pub(crate) const SSDP_PORT: u16 = 1900;
pub(crate) const SSDP_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub(crate) const MAX_DATAGRAM: usize = 2048;
pub(crate) const MAX_HEADER: usize = 8 * 1024;
pub(crate) const MAX_BODY: usize = 64 * 1024;
const MAX_PATH: usize = 512;

pub(crate) const MSEARCH: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 1\r\n\r\n";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Url {
    pub host: Ipv4Addr,
    pub port: u16,
    pub path: String,
}

fn plain(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_path(path: &str) -> bool {
    path.len() <= MAX_PATH && plain(path)
}

impl Url {
    /// `http://a.b.c.d[:port][/path]` only: no names, userinfo, IPv6 or https.
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let rest = s
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("http://"))
            .map(|_| &s[7..])?;
        let (authority, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, port.parse().ok().filter(|&p| p != 0)?),
            None => (authority, 80),
        };
        let path = path.split('#').next().unwrap_or("/");
        if !valid_path(path) {
            return None;
        }
        Some(Self {
            host: host.parse().ok()?,
            port,
            path: path.to_owned(),
        })
    }
    pub(crate) fn join(&self, reference: &str) -> Option<Self> {
        let reference = reference.trim();
        if reference
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        {
            return Self::parse(reference);
        }
        if reference.is_empty() || !valid_path(reference) {
            return None;
        }
        let path = if reference.starts_with('/') {
            reference.to_owned()
        } else {
            let dir = self.path.rfind('/').map_or("/", |at| &self.path[..=at]);
            format!("{dir}{reference}")
        };
        if !valid_path(&path) {
            return None;
        }
        Some(Self {
            host: self.host,
            port: self.port,
            path,
        })
    }
}

pub(crate) fn parse_ssdp(b: &[u8]) -> Option<Url> {
    if b.len() > MAX_DATAGRAM {
        return None;
    }
    // A datagram is whole, so its head can lack the blank line.
    let whole = [b, b"\r\n\r\n"].concat();
    let head = http1::response_head(&whole, MAX_DATAGRAM).ok()??;
    if head.status != 200 {
        return None;
    }
    let gateway = |v: Option<&str>| {
        v.is_some_and(|v| {
            [
                "InternetGatewayDevice:",
                "WANIPConnection:",
                "WANPPPConnection:",
            ]
            .iter()
            .any(|t| v.contains(t))
        })
    };
    if !gateway(head.headers.get("ST")) && !gateway(head.headers.get("USN")) {
        return None;
    }
    Url::parse(head.headers.get("LOCATION")?)
}

pub(crate) fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find('<') {
        rest = &rest[at + 1..];
        let end = rest
            .find(|c: char| matches!(c, '<' | '>' | '/') || c.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let tag = &rest[..end];
        let local = tag.rsplit(':').next().unwrap_or(tag);
        if tag.is_empty() || tag.starts_with(['/', '?', '!']) || local != name {
            continue;
        }
        let Some(open) = rest.find('>') else { break };
        if rest[..open].ends_with('/') {
            out.push("");
            rest = &rest[open + 1..];
            continue;
        }
        let body = &rest[open + 1..];
        let mut search = body;
        let mut close = None;
        while let Some(c) = search.find("</") {
            let after = &search[c + 2..];
            let end = after.find(['<', '>']).unwrap_or(after.len());
            let tag = after[..end].trim_end();
            if tag.rsplit(':').next() == Some(name) {
                close = Some(body.len() - search.len() + c);
                break;
            }
            search = after;
        }
        let Some(close) = close else { break };
        out.push(&body[..close]);
        rest = &body[close..];
    }
    out
}

pub(crate) fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s.trim();
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let entity = [
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
        ]
        .into_iter()
        .find(|(e, _)| rest.starts_with(e));
        if let Some((e, c)) = entity {
            out.push(c);
            rest = &rest[e.len()..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Service {
    pub kind: String,
    pub control: Url,
}
#[cfg(test)]
impl Service {
    pub(crate) fn v2(&self) -> bool {
        self.kind.ends_with("WANIPConnection:2")
    }
}

const SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

/// The best service of each kind, best first.
pub(crate) fn find_services(xml: &str, location: &Url) -> Vec<Service> {
    let base = elements(xml, "URLBase")
        .first()
        .and_then(|b| Url::parse(&unescape(b)))
        .unwrap_or_else(|| location.clone());
    let mut found = [const { None }; SERVICES.len()];
    for service in elements(xml, "service") {
        let kind = elements(service, "serviceType")
            .first()
            .map(|k| unescape(k));
        let control = elements(service, "controlURL").first().map(|c| unescape(c));
        let (Some(kind), Some(control)) = (kind, control) else {
            continue;
        };
        let Some(rank) = SERVICES.iter().position(|s| *s == kind) else {
            continue;
        };
        if found[rank].is_none()
            && let Some(control) = base.join(&control)
        {
            found[rank] = Some(Service { kind, control });
        }
    }
    found.into_iter().flatten().collect()
}

pub(crate) fn soap(service: &str, action: &str, args: &[(&str, &str)]) -> String {
    let mut body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">"
    );
    for (name, value) in args {
        let _ = write!(body, "<{name}>{value}</{name}>");
    }
    let _ = write!(body, "</u:{action}></s:Body></s:Envelope>\r\n");
    body
}

pub(crate) fn fault(body: &str) -> Option<u16> {
    elements(body, "errorCode").first()?.trim().parse().ok()
}

pub(crate) fn request(url: &Url, soap: Option<(&str, &str, &str)>) -> Vec<u8> {
    let host = format!("{}:{}", url.host, url.port);
    match soap {
        None => format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: ermine\r\n\r\n",
            url.path
        )
        .into_bytes(),
        Some((service, action, body)) => format!(
            "POST {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: ermine\r\n\
             Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service}#{action}\"\r\n\
             Content-Length: {}\r\n\r\n{body}",
            url.path,
            body.len()
        )
        .into_bytes(),
    }
}

/// Status, body and whether the body was framed (length or chunks) rather than read
/// until close. None when malformed, incomplete or over the limits.
pub(crate) fn parse_response(b: &[u8]) -> Option<(u16, Vec<u8>, bool)> {
    let head = http1::response_head(b, MAX_HEADER).ok()??;
    let fields = head.headers;
    let body = &b[head.len..];
    let chunked = fields
        .get("Transfer-Encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    let (body, framed) = if chunked {
        let (body, _) = http1::dechunk(body, MAX_BODY, MAX_HEADER).ok()??;
        (body, true)
    } else if let Some(len) = fields.get("Content-Length") {
        let len: usize = len.parse().ok()?;
        if len > MAX_BODY {
            return None;
        }
        (body.get(..len)?.to_vec(), true)
    } else {
        (body.to_vec(), false)
    };
    (body.len() <= MAX_BODY).then_some((head.status, body, framed))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/ctl/L3F</controlURL></service></serviceList>
<deviceList><device><deviceList><device><serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/PPP</controlURL></service>
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>ctl/IPConn?a=1&amp;b=2</controlURL></service>
</serviceList></device></deviceList></device></deviceList></device></root>"#;

    #[test]
    fn unclosed_tags_do_not_rescan_the_body() {
        let began = std::time::Instant::now();
        for body in ["<", "</", "<a "] {
            elements(&body.repeat(64 * 1024 / body.len()), "a");
        }
        assert!(began.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn a_chunked_ack_requires_the_complete_terminal_chunk_and_trailers() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
        assert!(parse_response(head).is_none());
        let mut full = head.to_vec();
        full.extend_from_slice(b"\r\n");
        assert_eq!(parse_response(&full), Some((200, Vec::new(), true)));
        let mut trailers = head.to_vec();
        trailers.extend_from_slice(b"X: y\r\n");
        assert!(parse_response(&trailers).is_none());
        trailers.extend_from_slice(b"\r\n");
        assert_eq!(parse_response(&trailers), Some((200, Vec::new(), true)));
    }

    #[test]
    fn urls() {
        let u = Url::parse("HTTP://192.168.1.1:5000/rootDesc.xml").expect("url");
        assert_eq!(
            (u.host, u.port, u.path.as_str()),
            (Ipv4Addr::new(192, 168, 1, 1), 5000, "/rootDesc.xml")
        );
        assert_eq!(
            Url::parse("http://10.0.0.1").map(|u| (u.port, u.path)),
            Some((80, "/".into()))
        );
        for bad in [
            "https://192.168.1.1/",
            "http://router.local/",
            "http://user@192.168.1.1/",
            "http://192.168.1.1:0/",
            "http://192.168.1.1:99999/",
            "http://[fe80::1]/",
            "http://192.168.1.1/a b",
            "http://192.168.1.1/a\r\nX: y",
        ] {
            assert!(Url::parse(bad).is_none(), "{bad}");
        }
        assert_eq!(u.join("/ctl/x").map(|u| u.path), Some("/ctl/x".into()));
        assert_eq!(u.join("ctl/x").map(|u| u.path), Some("/ctl/x".into()));
        assert_eq!(
            u.join("http://192.168.1.1:6000/c").map(|u| u.port),
            Some(6000)
        );
        assert!(u.join("").is_none());
    }

    #[test]
    fn joined_control_paths_obey_the_reload_limit() {
        let directory = format!("/{}/", "a".repeat(290));
        let base = Url::parse(&format!("http://192.168.1.1{directory}desc.xml")).expect("base");
        let control = "b".repeat(300);
        assert_eq!(directory.len() + control.len(), 592);
        assert!(Url::parse(&format!("http://192.168.1.1{directory}{control}")).is_none());
        assert!(base.join(&control).is_none());
        let xml = format!(
            "<service><serviceType>{}</serviceType><controlURL>{control}</controlURL></service>",
            SERVICES[0]
        );
        assert_eq!(find_services(&xml, &base), []);
        let control = "b".repeat(MAX_PATH - directory.len());
        let joined = base.join(&control).expect("limit");
        assert_eq!(joined.path.len(), MAX_PATH);
        assert_eq!(
            Url::parse(&format!("http://192.168.1.1{}", joined.path)),
            Some(joined)
        );
    }

    #[test]
    fn ssdp_answers() {
        let ok = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:x::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nlocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        assert_eq!(parse_ssdp(ok).map(|u| u.port), Some(5000));
        let printer = b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:Printer:1\r\nLOCATION: http://192.168.1.9/\r\n\r\n";
        assert!(parse_ssdp(printer).is_none());
        assert!(parse_ssdp(b"NOTIFY * HTTP/1.1\r\nST: InternetGatewayDevice:1\r\nLOCATION: http://1.2.3.4/\r\n\r\n").is_none());
        assert!(parse_ssdp(&[0xff; 64]).is_none());
        assert!(parse_ssdp(&vec![b'a'; MAX_DATAGRAM + 1]).is_none());
    }

    #[test]
    fn description_picks_the_best_service() {
        let location = Url::parse("http://192.168.1.1:5000/desc/root.xml").expect("url");
        let s = &find_services(DESC, &location)[0];
        assert!(s.v2());
        assert_eq!(s.control.path, "/desc/ctl/IPConn?a=1&b=2");
        let base = DESC.replace(
            "<device>",
            "<URLBase>http://192.168.1.1:6000/</URLBase><device>",
        );
        assert_eq!(
            find_services(&base, &location)
                .first()
                .map(|s| s.control.port),
            Some(6000)
        );
        for broken in [
            "<root><service><serviceType>x</serviceType></service>",
            "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1",
        ] {
            assert_eq!(find_services(broken, &location), []);
        }
    }

    #[test]
    fn xml_scanning() {
        let env = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse xmlns:u=\"x\"><NewExternalIPAddress>203.0.113.5</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
        assert_eq!(elements(env, "NewExternalIPAddress"), ["203.0.113.5"]);
        let f = "<s:Fault><detail><UPnPError xmlns=\"u\"><errorCode>718</errorCode><errorDescription>Conflict</errorDescription></UPnPError></detail></s:Fault>";
        assert_eq!(fault(f), Some(718));
        assert_eq!(elements("<a/><a >x</a ><b:a>y</b:a>", "a"), ["", "x", "y"]);
        assert_eq!(elements("<a>unclosed", "a"), Vec::<&str>::new());
        assert_eq!(elements("<<<</a>", "a"), Vec::<&str>::new());
        assert_eq!(unescape(" a&amp;b&lt;&bogus; "), "a&b<&bogus;");
    }

    #[test]
    fn soap_requests() {
        let body = soap(
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            "DeletePortMapping",
            &[("NewProtocol", "UDP")],
        );
        assert!(body.contains("<u:DeletePortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"><NewProtocol>UDP</NewProtocol></u:DeletePortMapping>"));
        let url = Url::parse("http://192.168.1.1:5000/ctl").expect("url");
        let r = String::from_utf8(request(&url, Some(("svc", "Act", "xyz")))).expect("utf8");
        assert!(r.starts_with("POST /ctl HTTP/1.1\r\nHost: 192.168.1.1:5000\r\n"));
        assert!(r.contains("SOAPAction: \"svc#Act\"\r\nContent-Length: 3\r\n\r\nxyz"));
    }

    #[test]
    fn http_responses() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        assert_eq!(parse_response(r), Some((200, b"hello".to_vec(), true)));
        let c = b"HTTP/1.1 500 Internal\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_response(c), Some((500, b"abcde".to_vec(), true)));
        assert_eq!(
            parse_response(b"HTTP/1.0 200 OK\r\n\r\nall"),
            Some((200, b"all".to_vec(), false))
        );
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").is_none());
        assert!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffff\r\n")
                .is_none()
        );
        assert!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab")
                .is_none()
        );
        assert!(parse_response(b"SSH-2.0\r\n\r\n").is_none());
        assert!(
            parse_response(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    MAX_BODY + 1
                )
                .as_bytes()
            )
            .is_none()
        );
    }
}
