//! Servers the labs start in their namespaces: `serve ROLE ARGS...`.
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread;
use std::time::{Duration, Instant};

use crate::util::{Result, append, bail, find, lock, matches, pause, read};

const POLICY_PORT: u16 = 38494;
/// GRE with a key, version 1, and `MikroTik`'s protocol.
const EOIP: [u8; 4] = [0x20, 0x01, 0x64, 0x00];

struct Request {
    method: String,
    /// With the query.
    path: String,
    headers: String,
    body: String,
}

fn answer(stream: TcpStream, handler: &dyn Fn(&Request) -> (u16, Vec<u8>)) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let (mut line, mut headers) = (String::new(), String::new());
    reader.read_line(&mut line)?;
    while reader.read_line(&mut headers)? > 2 {}
    let length = find(r"(?i)content-length: *(\d+)", &headers);
    let length = length.and_then(|l| l.parse().ok()).unwrap_or(0);
    let mut body = String::new();
    reader.by_ref().take(length).read_to_string(&mut body)?;
    let mut words = line.split(' ').map(str::to_owned);
    let request = Request {
        method: words.next().unwrap_or_default(),
        path: words.next().unwrap_or_default(),
        headers,
        body,
    };
    let (status, body) = handler(&request);
    let mut stream = reader.into_inner();
    let length = body.len();
    write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: text/xml\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
    )?;
    stream.write_all(&body)
}

/// Answers every connection on its own thread.
fn http(listener: &TcpListener, handler: impl Fn(&Request) -> (u16, Vec<u8>) + Send + Sync) {
    let handler = &handler;
    thread::scope(|scope| {
        for stream in listener.incoming().flatten() {
            scope.spawn(move || answer(stream, handler));
        }
    });
}

/// NAME=IP,... arguments.
fn records(entries: &[&str]) -> HashMap<String, Vec<String>> {
    let parse = |entry: &&str| {
        let (name, ips) = entry.split_once('=')?;
        Some((name.to_owned(), ips.split(',').map(str::to_owned).collect()))
    };
    entries.iter().filter_map(parse).collect()
}

/// The A or AAAA records of a known name, else NXDOMAIN.
fn dns_reply(query: &[u8], records: &HashMap<String, Vec<String>>) -> Option<Vec<u8>> {
    let mut labels = Vec::new();
    let mut at = 12;
    while *query.get(at)? != 0 {
        let end = at + 1 + usize::from(query[at]);
        labels.push(String::from_utf8_lossy(query.get(at + 1..end)?).to_lowercase());
        at = end;
    }
    let question = query.get(12..at + 5)?;
    let kind = query[at + 2];
    let known = records.get(&labels.join("."));
    let mut answers = Vec::new();
    let mut count = 0;
    for ip in known.into_iter().flatten().filter_map(|ip| ip.parse().ok()) {
        let data = match ip {
            IpAddr::V4(ip) if kind == 1 => ip.octets().to_vec(),
            IpAddr::V6(ip) if kind == 28 => ip.octets().to_vec(),
            _ => continue,
        };
        count += 1;
        let length = if kind == 1 { 4 } else { 16 };
        // The question's name, class IN, 60 s.
        answers.extend([0xc0, 0x0c, 0, kind, 0, 1, 0, 0, 0, 60, 0, length]);
        answers.extend(data);
    }
    let code = if known.is_some() { 0x80 } else { 0x83 };
    let head = [0x81, code, 0, 1, 0, count, 0, 0, 0, 0];
    Some([&query[..2], &head, question, &answers].concat())
}

fn dns(addrs: &str, ready: &str, entries: &[&str]) -> Result {
    let records = records(entries);
    let sockets = addrs.split(',').map(|a| UdpSocket::bind((a, 53)));
    let sockets = sockets.collect::<std::io::Result<Vec<_>>>()?;
    fs::write(ready, "ready\n")?;
    thread::scope(|scope| {
        for socket in &sockets {
            scope.spawn(|| {
                let mut buffer = [0; 1500];
                while let Ok((n, from)) = socket.recv_from(&mut buffer) {
                    if let Some(reply) = dns_reply(&buffer[..n], &records) {
                        let _ = socket.send_to(&reply, from);
                    }
                }
            });
        }
    });
    Ok(())
}

/// DERP's /bootstrap-dns, without TLS; each question is a line in LOG.
fn bootstrap(port: &str, log: &str, entries: &[&str]) -> Result {
    let records = records(entries);
    let listener = TcpListener::bind(("127.0.0.1", port.parse()?))?;
    fs::write(log, "ready\n")?;
    http(&listener, |request| {
        let name = find("[?&]q=([^&]*)", &request.path).unwrap_or_default();
        let _ = append(Path::new(log), &format!("q={name}\n"));
        let answer = match records.get(&name) {
            Some(ips) => serde_json::json!({ name: ips }),
            None => serde_json::json!({}),
        };
        (200, answer.to_string().into_bytes())
    });
    Ok(())
}

fn record(log: &str, kind: &str, data: &[u8]) {
    let line = format!("{kind}:{}\n", String::from_utf8_lossy(data));
    let _ = append(Path::new(log), &line);
}

/// Echoes TCP and UDP and logs what arrived.
fn policy_server(addr: &str, log: &str) -> Result {
    let udp = UdpSocket::bind((addr, POLICY_PORT))?;
    let tcp = TcpListener::bind((addr, POLICY_PORT))?;
    append(Path::new(log), "ready\n")?;
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut buffer = [0; 1500];
            while let Ok((n, from)) = udp.recv_from(&mut buffer) {
                record(log, "udp", &buffer[..n]);
                let _ = udp.send_to(&buffer[..n], from);
            }
        });
        for mut stream in tcp.incoming().flatten() {
            let mut buffer = [0; 1500];
            while let Ok(n @ 1..) = stream.read(&mut buffer) {
                record(log, "tcp", &buffer[..n]);
                let _ = stream.write_all(&buffer[..n]);
            }
        }
    });
    Ok(())
}

/// Sends each new content of COMMAND over both connections and logs the echoes.
fn policy_client(addr: &str, log: &str, command: &str) -> Result {
    let udp = UdpSocket::bind("0.0.0.0:0")?;
    udp.connect((addr, POLICY_PORT))?;
    let mut tcp = TcpStream::connect((addr, POLICY_PORT))?;
    let (mut echoes, udp_echoes) = (tcp.try_clone()?, udp.try_clone()?);
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut buffer = [0; 1500];
            while let Ok(n @ 1..) = echoes.read(&mut buffer) {
                record(log, "tcp", &buffer[..n]);
            }
        });
        scope.spawn(|| {
            let mut buffer = [0; 1500];
            loop {
                if let Ok(n) = udp_echoes.recv(&mut buffer) {
                    record(log, "udp", &buffer[..n]);
                }
            }
        });
        let mut last = String::new();
        loop {
            let next = read(command);
            if next != last {
                tcp.write_all(next.as_bytes())?;
                let _ = udp.send(next.as_bytes());
                last = next;
            }
            pause(0.1);
        }
    })
}

/// Sends 20 datagrams a second to each echo server until stdin ends. Prints for each the longest
/// time without an echo, in seconds.
fn flow(addrs: &[&str]) -> Result {
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let run = |addr: &str| -> std::io::Result<f64> {
            let any = if addr.contains(':') {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(any)?;
            socket.connect((addr, POLICY_PORT))?;
            socket.set_read_timeout(Some(Duration::from_millis(50)))?;
            let (mut last, mut longest) = (Instant::now(), 0.0_f64);
            while !done.load(Relaxed) {
                // An ICMP error counts as a gap.
                let _ = socket.send(b"flow");
                let sent = Instant::now();
                while sent.elapsed() < Duration::from_millis(50) {
                    if socket.recv(&mut [0; 16]).is_ok() {
                        longest = longest.max(last.elapsed().as_secs_f64());
                        last = Instant::now();
                    }
                }
            }
            Ok(longest.max(last.elapsed().as_secs_f64()))
        };
        let flows: Vec<_> = addrs.iter().map(|a| scope.spawn(move || run(a))).collect();
        std::io::stdin().read_to_end(&mut Vec::new())?;
        done.store(true, Relaxed);
        for flow in flows {
            println!("{:.1}", flow.join().map_err(|_| "a flow panicked")??);
        }
        Ok(())
    })
}

/// The end of a Keenetic `EoIP` tunnel: Ethernet frames between ROUTER and the unix socket LAN, over
/// GRE with `MikroTik`'s header. Ends with stdin.
fn eoip(router: &str, id: &str, path: &str) -> Result {
    let raw = rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::RAW,
        Some(rustix::net::ipproto::GRE),
    )?;
    // Only recv and send: a datagram socket for both.
    let raw = UdpSocket::from(raw);
    raw.connect((router, 0))?;
    let frames = UnixDatagram::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    let id = id.parse::<u16>()?.to_le_bytes();
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut buffer = [0; 2048];
            loop {
                let Ok(n) = raw.recv(&mut buffer) else {
                    continue;
                };
                if let Some(frame) = eoip_frame(&buffer[..n], id) {
                    let _ = frames.send_to(frame, format!("{path}.lan"));
                }
            }
        });
        scope.spawn(|| {
            let mut buffer = [0; 2048];
            loop {
                let Ok(n) = frames.recv(&mut buffer) else {
                    continue;
                };
                let length = u16::try_from(n).unwrap_or(0).to_be_bytes();
                let _ = raw.send(&[&EOIP[..], &length, &id, &buffer[..n]].concat());
            }
        });
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        std::process::exit(0)
    })
}

/// The Ethernet frame in an IPv4 packet of tunnel ID; none in a keepalive.
fn eoip_frame(packet: &[u8], id: [u8; 2]) -> Option<&[u8]> {
    let gre = packet.get(usize::from(packet.first()? & 15) * 4..)?;
    let (head, rest) = gre.split_at_checked(8)?;
    let length = usize::from(u16::from_be_bytes([head[4], head[5]]));
    (head[..4] == EOIP && head[6..] == id && length > 0).then_some(rest.get(..length)?)
}

/// A gateway at ADDR that maps ports by PROTOCOLS: pcp, pmp, upnp (IGD v2), upnp1.
///
/// Mappings get the internal port plus 1000, except `AddPortMapping`, which names its port. Each
/// request is a line in LOG: PROTOCOL ACTION LIFETIME PORT. `grantN` caps the lifetimes at N
/// seconds. Epochs count from the start, so a restart resets them.
struct Gateway {
    addr: String,
    external: Ipv4Addr,
    protocols: Vec<String>,
    log: String,
    started: Instant,
    /// `UPnP` mappings by external port.
    mappings: Mutex<HashMap<String, String>>,
}

impl Gateway {
    fn has(&self, protocol: &str) -> bool {
        self.protocols.iter().any(|p| p == protocol)
    }

    fn record(&self, line: &str) {
        let _ = append(Path::new(&self.log), &format!("{line}\n"));
    }

    fn port_mapping_reply(&self, m: &[u8]) -> Option<Vec<u8>> {
        let cap = self
            .protocols
            .iter()
            .find_map(|p| p.strip_prefix("grant")?.parse().ok());
        let grant = |lifetime: u32| lifetime.min(cap.unwrap_or(u32::MAX)).to_be_bytes();
        let u32_at = |i: usize| Some(u32::from_be_bytes(m.get(i..i + 4)?.try_into().ok()?));
        let u16_at = |i: usize| Some(u16::from_be_bytes(m.get(i..i + 2)?.try_into().ok()?));
        let epoch = u32::try_from(self.started.elapsed().as_secs())
            .ok()?
            .to_be_bytes();
        let op = *m.get(1)?;
        if m[0] == 2 {
            if !self.has("pcp") {
                // Unsupported version, as a NAT-PMP gateway answers.
                return self.has("pmp").then(|| vec![0, 0x80 | op, 0, 1]);
            }
            let announce = op.trailing_zeros() >= 7;
            let lifetime = if announce { 0 } else { u32_at(4)? };
            let mut reply = vec![2, 0x80 | op, 0, 0];
            reply.extend(grant(lifetime));
            reply.extend(epoch);
            reply.extend([0; 12]);
            if !announce {
                let internal = u16_at(40)?;
                self.record(&format!("pcp map {lifetime} {internal}"));
                reply.extend(&m[24..42]);
                reply.extend((internal + 1000).to_be_bytes());
                reply.extend(self.external.to_ipv6_mapped().octets());
            }
            return Some(reply);
        }
        if m[0] != 0 || !self.has("pmp") {
            return None;
        }
        let mut reply = vec![0, 0x80 | op, 0, 0];
        reply.extend(epoch);
        if op == 0 {
            reply.extend(self.external.octets());
        } else {
            let (internal, lifetime) = (u16_at(4)?, u32_at(8)?);
            self.record(&format!("pmp map {lifetime} {internal}"));
            let external = if lifetime == 0 { 0 } else { internal + 1000 };
            reply.extend(internal.to_be_bytes());
            reply.extend(external.to_be_bytes());
            reply.extend(grant(lifetime));
        }
        Some(reply)
    }

    fn igd_version(&self) -> u8 {
        if self.has("upnp") { 2 } else { 1 }
    }

    fn upnp(&self, request: &Request) -> (u16, Vec<u8>) {
        let version = self.igd_version();
        let service = format!("urn:schemas-upnp-org:service:WANIPConnection:{version}");
        if request.method == "GET" && request.path == "/rootDesc.xml" {
            let device = format!(
                "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>\
                 <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:{version}</deviceType>\
                 <deviceList><device><deviceList><device><serviceList><service>\
                 <serviceType>{service}</serviceType><controlURL>/ctl/IPConn</controlURL>\
                 </service></serviceList></device></deviceList></device></deviceList></device></root>"
            );
            return (200, device.into_bytes());
        }
        let action = find(r#"(?i)soapaction: *"?[^#\r]*#(\w+)"#, &request.headers);
        let action = action.unwrap_or_default();
        let value = |name: &str| {
            find(&format!("<{name}>([^<]*)</{name}>"), &request.body).unwrap_or_default()
        };
        let port = value("NewExternalPort");
        let asked = || {
            let (lease, port) = (value("NewLeaseDuration"), value("NewInternalPort"));
            self.record(&format!("upnp {action} {lease} {port}"));
        };
        let result = match &*action {
            "GetExternalIPAddress" => {
                let ip = self.external;
                Ok(format!("<NewExternalIPAddress>{ip}</NewExternalIPAddress>"))
            }
            "AddAnyPortMapping" if version == 2 => {
                asked();
                let port = value("NewInternalPort").parse().unwrap_or(0) + 1000;
                Ok(format!("<NewReservedPort>{port}</NewReservedPort>"))
            }
            "AddPortMapping" => {
                asked();
                let entry = [
                    "NewInternalPort",
                    "NewInternalClient",
                    "NewPortMappingDescription",
                ]
                .map(|name| format!("<{name}>{}</{name}>", value(name)));
                lock(&self.mappings).insert(port, entry.concat());
                Ok(String::new())
            }
            "GetSpecificPortMappingEntry" => lock(&self.mappings).get(&port).cloned().ok_or(714),
            "DeletePortMapping" => {
                self.record(&format!("upnp {action} {port}"));
                lock(&self.mappings).remove(&port);
                Ok(String::new())
            }
            _ => Err(401),
        };
        let (status, body) = match result {
            Ok(inner) => {
                let body = format!(
                    "<u:{action}Response xmlns:u=\"{service}\">{inner}</u:{action}Response>"
                );
                (200, body)
            }
            Err(code) => {
                let body = format!(
                    "<s:Fault><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">\
                     <errorCode>{code}</errorCode></UPnPError></detail></s:Fault>"
                );
                (500, body)
            }
        };
        let envelope = format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
             <s:Body>{body}</s:Body></s:Envelope>"
        );
        (status, envelope.into_bytes())
    }

    fn run(&self) -> Result {
        let mapping = UdpSocket::bind((&*self.addr, 5351))?;
        let web = TcpListener::bind((&*self.addr, 0))?;
        let location = format!("http://{}/rootDesc.xml", web.local_addr()?);
        let search = UdpSocket::bind("0.0.0.0:1900")?;
        // Optional: ermine's unicast search works without multicast.
        let _ = search.join_multicast_v4(&Ipv4Addr::new(239, 255, 255, 250), &self.addr.parse()?);
        let device = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
        let found = format!(
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: {device}\r\n\
             USN: uuid:fake-igd::{device}\r\nLOCATION: {location}\r\n\r\n"
        );
        thread::scope(|scope| {
            scope.spawn(|| {
                let mut buffer = [0; 1500];
                loop {
                    // An error is a client that closed before our answer.
                    if let Ok((n, from)) = mapping.recv_from(&mut buffer)
                        && let Some(reply) = self.port_mapping_reply(&buffer[..n])
                    {
                        let _ = mapping.send_to(&reply, from);
                    }
                }
            });
            if !self.has("upnp") && !self.has("upnp1") {
                return;
            }
            scope.spawn(|| {
                let mut buffer = [0; 1500];
                loop {
                    if let Ok((n, from)) = search.recv_from(&mut buffer)
                        && matches(
                            "(?s)^M-SEARCH.*InternetGatewayDevice",
                            &String::from_utf8_lossy(&buffer[..n]),
                        )
                    {
                        let _ = search.send_to(found.as_bytes(), from);
                    }
                }
            });
            http(&web, |request| self.upnp(request));
        });
        Ok(())
    }
}

pub(crate) fn run(args: &[String]) -> Result {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match &*args {
        ["web", addr] => http(&TcpListener::bind((*addr, 8080))?, |_| {
            (200, b"ok\n".to_vec())
        }),
        // FILE on port 8081.
        ["file", addr, file] => {
            let data = fs::read(file)?;
            http(&TcpListener::bind((*addr, 8081))?, |_| (200, data.clone()));
        }
        ["dns", addrs, ready, entries @ ..] => dns(addrs, ready, entries)?,
        ["bootstrap", port, log, entries @ ..] => bootstrap(port, log, entries)?,
        ["policy-server", addr, log] => policy_server(addr, log)?,
        ["policy-client", addr, log, command] => policy_client(addr, log, command)?,
        ["gateway", addr, external, protocols, log] => Gateway {
            addr: (*addr).to_owned(),
            external: external.parse()?,
            protocols: protocols.split(',').map(str::to_owned).collect(),
            log: (*log).to_owned(),
            started: Instant::now(),
            mappings: Mutex::default(),
        }
        .run()?,
        ["flow", addrs @ ..] => flow(addrs)?,
        ["eoip", router, id, path] => eoip(router, id, path)?,
        // One byte back per connection.
        ["echo", port] => {
            let listener = TcpListener::bind(("0.0.0.0", port.parse()?))?;
            for mut stream in listener.incoming().flatten() {
                thread::spawn(move || {
                    let mut byte = [0];
                    stream.read_exact(&mut byte)?;
                    stream.write_all(&byte)
                });
            }
        }
        _ => bail!("no such server: {}", args.join(" ")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_answers_known_names() -> Result {
        let records = records(&["a.test=192.0.2.1,2001:db8::1"]);
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend(b"\x01A\x04test\x00\x00\x01\x00\x01");
        let reply = dns_reply(&query, &records).ok_or("no reply")?;
        assert_eq!(reply[..8], [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1]);
        assert_eq!(reply[reply.len() - 4..], [192, 0, 2, 1]);
        query[13] = b'b';
        let reply = dns_reply(&query, &records).ok_or("no reply")?;
        assert_eq!(reply[3], 0x83);
        assert!(dns_reply(&query[..15], &records).is_none());
        Ok(())
    }
    #[test]
    fn eoip_takes_frames_of_its_tunnel() {
        let packet = [&[0x45; 20][..], &EOIP, &[0, 3, 77, 0], b"abc\0\0"].concat();
        assert_eq!(eoip_frame(&packet, [77, 0]), Some(&b"abc"[..]));
        assert_eq!(eoip_frame(&packet, [78, 0]), None);
        assert_eq!(eoip_frame(&packet[..30], [77, 0]), None);
    }
}
