//! `DoH` test servers and endpoints the resolver's tests share.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::Arc;

use super::set_tls;
use crate::config::{Https, Transport};

const CA: &str = concat!(
    "308201983082013fa003020102021478b31e2c6f029baee112682a186eef9431c6d86d300a06082a",
    "8648ce3d04030230193117301506035504030c0e65726d696e6520746573742043413020170d3236",
    "313130363135333635315a180f32313236313031333135333635315a30193117301506035504030c",
    "0e65726d696e6520746573742043413059301306072a8648ce3d020106082a8648ce3d0301070342",
    "0004ae83237d58a7a9be5307918b5d669a74bdf6824ee6a024f72cb276259625e13a35f41a89922e",
    "d92955dda776f585ce83f2a706af49f09a5dfb079b85457c74ada3633061301d0603551d0e041604",
    "14e6e8639ea676f70e80265a8c188318a2ad4716e8301f0603551d23041830168014e6e8639ea676",
    "f70e80265a8c188318a2ad4716e8300f0603551d130101ff040530030101ff300e0603551d0f0101",
    "ff040403020204300a06082a8648ce3d040302034700304402206ee1264c413a929af94752172d0f",
    "ad6f5ed54ad7d1840ed07586468ff5dd84f102203bb400af4c7f5c5a6bcb79fd5f77c0e17754505e",
    "19eb13877f84ae7dd42cac3e",
);

const CERT: &str = concat!(
    "308201b83082015fa0030201020214649b144651a1da05e4e90bd00d7116758c64b80b300a06082a",
    "8648ce3d04030230193117301506035504030c0e65726d696e6520746573742043413020170d3236",
    "313130363135333635315a180f32313236313031333135333635315a30133111300f06035504030c",
    "08646f682e746573743059301306072a8648ce3d020106082a8648ce3d03010703420004e4797d7c",
    "cce52e9ad4b507b45f2725925037b72ab4818bd0ff77e4b14881963988276ccbfb1d81f2328d9b32",
    "e2f116efe9243a7e2f14794c610d92d85f9c061ba3818830818530090603551d1304023000300e06",
    "03551d0f0101ff04040302078030130603551d25040c300a06082b0601050507030130130603551d",
    "11040c300a8208646f682e74657374301d0603551d0e04160414426c59f951ac7f9b8c026692e3c3",
    "f059f6d8749e301f0603551d23041830168014e6e8639ea676f70e80265a8c188318a2ad4716e830",
    "0a06082a8648ce3d0403020347003044022040e66ddbb3142a8550f05dfd860fb6c6c24a9476551e",
    "2ce516985f5e62ac1d3b022076689f77301883d30ec0ad2cab848da97ea03f76acc0acc9d0259e33",
    "829500b3",
);

const KEY: &str = concat!(
    "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420c5e39730",
    "d6eb496e4b8ace97f24257fe34524dbee1f595537b9d2b05377d73a0a14403420004e4797d7ccce5",
    "2e9ad4b507b45f2725925037b72ab4818bd0ff77e4b14881963988276ccbfb1d81f2328d9b32e2f1",
    "16efe9243a7e2f14794c610d92d85f9c061b",
);

pub(super) fn h(url: &str) -> Https {
    Https::parse(url, Vec::new()).expect("url")
}

pub(super) fn ep(host: &str, port: u16, bootstrap: &[IpAddr]) -> Arc<Https> {
    Arc::new(Https {
        host: host.into(),
        port,
        path: "/dns-query".into(),
        mark: 0,
        transport: Transport::Https,
        bootstrap: bootstrap.to_vec(),
    })
}

pub(super) fn server_config() -> Arc<rustls::ServerConfig> {
    use ermine_crypto::tests::hex;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let config =
        rustls::ServerConfig::builder_with_provider(Arc::new(ermine_crypto::tls::stock_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(hex(CERT))],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(hex(KEY))),
            )
            .expect("cert");
    Arc::new(config)
}

/// A TLS HTTP/1.1 `DoH` server on loopback: `conns` connections, `answers` requests each.
pub(crate) fn server(answers: usize, conns: usize) -> (SocketAddr, std::thread::JoinHandle<usize>) {
    let config = server_config();
    // An address per test process: a late redial of another test's server never lands here.
    let [_, b, c, d] = std::process::id().to_be_bytes();
    let listener =
        TcpListener::bind((std::net::Ipv4Addr::new(127, 64 | b, c, d), 0)).expect("bind");
    let addr = listener.local_addr().expect("addr");
    let worker = std::thread::spawn(move || {
        let mut taken = 0;
        while taken < conns
            && let Ok((tcp, _)) = listener.accept()
        {
            taken += 1;
            let tls = rustls::ServerConnection::new(Arc::clone(&config)).expect("conn");
            let mut s = rustls::StreamOwned::new(tls, tcp);
            for _ in 0..answers {
                if serve_one(&mut s).is_none() {
                    return taken;
                }
            }
        }
        taken
    });
    (addr, worker)
}

pub(super) fn echo(query: &[u8]) -> Vec<u8> {
    let mut answer = query.to_vec();
    answer[2] |= 0x80;
    answer[7] = 1;
    answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
    answer
}

pub(super) fn serve_one(s: &mut (impl Read + Write)) -> Option<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let (head, len) = loop {
        let n = s.read(&mut tmp).ok().filter(|n| *n > 0)?;
        buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len: usize = head
                .split("content-length: ")
                .nth(1)?
                .split("\r\n")
                .next()?
                .parse()
                .ok()?;
            if buf.len() >= end + 4 + len {
                break (head, len);
            }
        }
    };
    let query = &buf[buf.len() - len..];
    if !head.starts_with("post /dns-query http/1.1") || query[..2] != [0, 0] {
        return None;
    }
    let answer = echo(query);
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        answer.len()
    );
    s.write_all(head.as_bytes()).ok()?;
    s.write_all(&answer).ok()?;
    s.flush().ok()
}

/// An HTTP/2 `DoH` server on one connection; with `reset`, its first stream is refused.
pub(super) async fn h2_server(listener: tokio::net::TcpListener, reset: bool) {
    let mut config = Arc::unwrap_or_clone(server_config());
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let (tcp, _) = listener.accept().await.expect("accept");
    let tls = acceptor.accept(tcp).await.expect("TLS");
    let mut conn = h2::server::handshake(tls).await.expect("h2");
    let mut n = 0;
    while let Some(Ok((request, mut respond))) = conn.accept().await {
        n += 1;
        let refuse = reset && n == 1;
        tokio::spawn(async move {
            let mut body = request.into_body();
            let mut query = Vec::new();
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
                query.extend_from_slice(&chunk);
            }
            if refuse {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                return;
            }
            let response = http::Response::builder()
                .status(200)
                .body(())
                .expect("response");
            let mut send = respond.send_response(response, false).expect("headers");
            let _ = send.send_data(echo(&query).into(), true);
        });
    }
}

pub(crate) fn test_tls() {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            ermine_crypto::tests::hex(CA),
        ))
        .expect("root");
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(ermine_crypto::tls::provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
    set_tls(&config);
}
