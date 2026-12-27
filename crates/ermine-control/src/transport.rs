//! TLS-verified key fetch and TS2021 connection establishment.
use super::{
    derp_tls::DerpTls,
    noise::{Initiator, NoiseStream},
    origin::Origin,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ermine_core::http1;
use ermine_core::small::invalid;
use rustls::{ClientConfig, pki_types::ServerName};
use std::{future::Future, io, path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::capability_version;
const STAGE_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const READ: usize = 16 * 1024;
pub(super) const MAX_HEADER: usize = 16 * 1024;
pub(super) const MAX_BODY: usize = 64 * 1024;
const CHALLENGE: [u8; 5] = [0xff, 0xff, 0xff, b'T', b'S'];
const MAX_CHALLENGE: usize = 1024;

pub(super) type Tls = tokio_rustls::client::TlsStream<TcpStream>;
pub(super) type Stream = NoiseStream<Tls>;

async fn stage<T>(f: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    super::client::within(STAGE_TIMEOUT, "control connection stage", f).await
}

pub type TlsConfig = Arc<ClientConfig>;

/// Built once, so reconnects share one verifier and session cache.
pub fn tls_config(ca_file: Option<&Path>) -> io::Result<TlsConfig> {
    static CONFIG: std::sync::Mutex<Option<(Option<std::path::PathBuf>, TlsConfig)>> =
        std::sync::Mutex::new(None);
    super::roots::cached(
        &CONFIG,
        ca_file,
        || Ok(build_config(ca_file, false)?.config),
    )
}

/// DERP: ChaCha20-Poly1305 first, for CPUs without AES instructions.
pub fn derp_tls_config(ca_file: Option<&Path>) -> io::Result<DerpTls> {
    build_config(ca_file, true)
}

const TLS_SESSIONS: usize = 16;

pub(super) fn build_config(ca_file: Option<&Path>, derp: bool) -> io::Result<DerpTls> {
    let roots = super::roots::root_store(ca_file)?;
    let mut provider = ermine_crypto::tls::provider_pq();
    if derp {
        // Stable: keeps the rest of the default order.
        ermine_core::small::sort_by_key(&mut provider.cipher_suites, |suite| {
            suite.suite() != rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        });
    }
    let provider = Arc::new(provider);
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider))
            .build()
            .map_err(io::Error::other)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_webpki_verifier(Arc::clone(&verifier))
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::in_memory_sessions(TLS_SESSIONS);
    Ok(DerpTls::new(Arc::new(config), verifier))
}

// `Interrupted`, as a lookup on a retired path: the supervisor reads it as a move.
fn moved() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "the underlay moved")
}

async fn tls_connect(origin: &Origin, config: &TlsConfig) -> io::Result<Tls> {
    let path = ermine_core::selection::underlay_id();
    let deadline = std::time::Instant::now() + STAGE_TIMEOUT;
    let mut resolved = crate::dial::resolve(&origin.host, origin.port, deadline).await?;
    let addresses: Vec<_> = resolved.addresses().collect();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "control host resolved to no addresses",
        ));
    }
    let (socket, address) = ermine_core::rt::connect_any(&addresses, IO_TIMEOUT).await?;
    if !path.is_current() {
        return Err(moved());
    }
    let lookup = resolved.take_attempt(address);
    let name = ServerName::try_from(origin.host.clone())
        .map_err(|_| invalid("invalid control hostname"))?;
    let tls = tokio_rustls::TlsConnector::from(Arc::clone(config))
        .connect(name, socket)
        .await;
    if !path.is_current() {
        return Err(moved());
    }
    let tls = tls?;
    if let Some(lookup) = lookup {
        lookup.accept();
    }
    Ok(tls)
}

/// Checked more strictly than the shared parser: no repeated or mixed framing fields.
#[derive(Debug)]
pub(super) struct Head {
    pub(super) status: u16,
    content_length: Option<usize>,
    chunked: bool,
    location: Option<String>,
    connection_upgrade: bool,
    tailscale_upgrade: bool,
}

impl Head {
    pub(super) fn parse(bytes: &[u8]) -> io::Result<Self> {
        let head = http1::response_head(bytes, MAX_HEADER)?
            .ok_or_else(|| invalid("invalid HTTP header"))?;
        let fields = head.headers;
        let (content_length, chunked) = (fields.content_length()?, fields.chunked()?);
        if fields.values("content-length").count() > 1
            || fields.values("transfer-encoding").count() > 1
            || chunked && content_length.is_some()
        {
            return Err(invalid("ambiguous HTTP response framing"));
        }
        Ok(Self {
            status: head.status,
            content_length,
            chunked,
            location: fields.get("location").map(str::to_owned),
            connection_upgrade: fields.has_token("connection", "upgrade"),
            tailscale_upgrade: fields.has_token("upgrade", "tailscale-control-protocol"),
        })
    }

    fn validate_upgrade(&self) -> io::Result<()> {
        if self.status != 101
            || !self.connection_upgrade
            || !self.tailscale_upgrade
            || self.chunked
            || self.content_length.is_some_and(|n| n != 0)
        {
            return Err(invalid("control server rejected TS2021 upgrade"));
        }
        Ok(())
    }
}

/// Reads byte by byte, leaving what follows the head (the Noise handshake) in the stream.
async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Head> {
    let mut bytes = Vec::with_capacity(256);
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() >= MAX_HEADER {
            return Err(invalid("HTTP header limit exceeded"));
        }
        bytes.push(stream.read_u8().await?);
    }
    Head::parse(&bytes)
}

async fn read_body(
    stream: &mut (impl AsyncRead + Unpin),
    head: &Head,
    max: usize,
) -> io::Result<Vec<u8>> {
    let over = || invalid(format!("the HTTP body is over {max} bytes"));
    if head.content_length.is_some_and(|length| length > max) {
        return Err(over());
    }
    let most = if head.chunked {
        2 * max + MAX_HEADER
    } else {
        max
    };
    let mut wire = Vec::new();
    loop {
        if let Some(length) = head.content_length
            && wire.len() >= length
        {
            wire.truncate(length);
            return Ok(wire);
        }
        // Parsed only when the data could end the body, so the work stays linear.
        if head.chunked
            && wire.ends_with(b"\r\n\r\n")
            && let Some((body, _)) = http1::dechunk(&wire, max, MAX_HEADER)?
        {
            return Ok(body);
        }
        if wire.len() > most {
            return Err(over());
        }
        wire.reserve(READ);
        let read = stream.read_buf(&mut wire);
        if super::client::within(IDLE_TIMEOUT, "HTTP body", read).await? == 0 {
            return if head.chunked || head.content_length.is_some() {
                Err(io::ErrorKind::UnexpectedEof.into())
            } else {
                Ok(wire)
            };
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ControlKey {
    public_key: String,
}

fn parse_key(text: &str) -> io::Result<[u8; 32]> {
    use ermine_crypto::keys::{ExportableKey, MachinePublicKey};
    text.parse::<MachinePublicKey>()
        .map(|key| *key.bytes())
        .map_err(|_| invalid("invalid control public key"))
}

async fn request_key(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    authority: &str,
) -> io::Result<[u8; 32]> {
    let path = format!("/key?v={}", capability_version());
    let body = exchange(stream, authority, &path, MAX_BODY).await?;
    let body = body.ok_or_else(|| invalid("the control server has no key: HTTP 404"))?;
    let key: ControlKey = serde_json::from_slice(&body)
        .map_err(|error| invalid(ermine_core::json::diagnostic(&error)))?;
    parse_key(&key.public_key)
}

async fn fetch_key(origin: &Origin, config: &TlsConfig) -> io::Result<[u8; 32]> {
    let mut tls = stage(tls_connect(origin, config)).await?;
    stage(request_key(&mut tls, &origin.authority)).await
}

fn split_url(url: &str) -> io::Result<(Origin, &str)> {
    let path = (url.get(8..).and_then(|rest| rest.find('/'))).map_or(url.len(), |at| at + 8);
    let origin = Origin::parse(&url[..path])?;
    let path = &url[path..];
    if path.is_empty() || !path.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid("invalid path in a control URL"));
    }
    Ok((origin, path))
}

/// Sends a HEAD request to `url`; any answer will do.
pub(super) async fn head(url: &str, config: &TlsConfig) -> io::Result<()> {
    let (origin, path) = split_url(url)?;
    let mut tls = tls_connect(&origin, config).await?;
    let request = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        origin.authority
    );
    tls.write_all(request.as_bytes()).await?;
    tls.flush().await?;
    read_head(&mut tls).await.map(drop)
}

/// GETs `url`: the body of a 200, None for a 404. Follows redirects, only to HTTPS.
pub async fn fetch(url: &str, config: &TlsConfig, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut url = url.to_owned();
    for _ in 0..4 {
        let (origin, path) = split_url(&url)?;
        let mut tls = stage(tls_connect(&origin, config)).await?;
        match request(&mut tls, &origin.authority, path, max).await? {
            Answer::Body(body) => return Ok(body),
            Answer::Moved(_, to) => url = to,
        }
    }
    Err(invalid("too many HTTP redirects"))
}

enum Answer {
    Body(Option<Vec<u8>>),
    Moved(u16, String),
}

/// Like `fetch` on an open connection, but refuses redirects.
pub(super) async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    authority: &str,
    path: &str,
    max: usize,
) -> io::Result<Option<Vec<u8>>> {
    match request(stream, authority, path, max).await? {
        Answer::Body(body) => Ok(body),
        Answer::Moved(status, to) => Err(invalid(format!(
            "HTTP {status}: redirected to {to}; configure that address instead"
        ))),
    }
}

async fn request(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    authority: &str,
    path: &str,
    max: usize,
) -> io::Result<Answer> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: ermine/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        ermine_crypto::release::version()
    );
    let head = stage(async {
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        read_head(stream).await
    })
    .await?;
    match (head.status, &head.location) {
        (200, _) => Ok(Answer::Body(Some(read_body(stream, &head, max).await?))),
        (404, _) => Ok(Answer::Body(None)),
        (status @ 300..=399, Some(to)) => Ok(Answer::Moved(status, to.clone())),
        (status, _) => Err(invalid(format!("HTTP {status}"))),
    }
}

pub(super) async fn head_noise(url: &str, client: &super::client::Client) -> io::Result<()> {
    let (_, path) = split_url(url)?;
    let request = client.send(http::Method::HEAD, path, Vec::new().into(), None);
    request.await.map(drop)
}

async fn upgrade(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    authority: &str,
    initiation: &[u8; 96],
) -> io::Result<[u8; 48]> {
    let mut request = [0u8; 101];
    request[..2].copy_from_slice(&capability_version().to_be_bytes());
    request[2] = 1;
    request[3..5].copy_from_slice(&96_u16.to_be_bytes());
    request[5..].copy_from_slice(initiation);
    let head = format!(
        "POST /ts2021 HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: {}\r\nContent-Length: 0\r\n\r\n",
        STANDARD.encode(request)
    );
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    read_head(stream).await?.validate_upgrade()?;
    let mut header = [0; 3];
    stream.read_exact(&mut header).await?;
    if header != [2, 0, 48] {
        return Err(invalid("invalid Noise handshake response header"));
    }
    let mut response = [0; 48];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

async fn skip_challenge<T: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut NoiseStream<T>,
) -> io::Result<()> {
    let mut prefix = [0; 5];
    stream.read_exact(&mut prefix).await?;
    if prefix != CHALLENGE {
        stream.unread(prefix);
        return Ok(());
    }
    let size = stream.read_u32().await? as usize;
    if size > MAX_CHALLENGE {
        return Err(invalid("control challenge too large"));
    }
    let mut challenge = [0; MAX_CHALLENGE];
    stream.read_exact(&mut challenge[..size]).await?;
    Ok(())
}

#[derive(Default)]
pub(super) struct KeyCache(std::sync::Mutex<Option<[u8; 32]>>);

impl KeyCache {
    fn get(&self) -> Option<[u8; 32]> {
        *ermine_core::small::lock(&self.0)
    }
    fn set(&self, key: [u8; 32]) {
        *ermine_core::small::lock(&self.0) = Some(key);
    }
}

struct DialError(io::Error, bool);

fn key_suspect(error: &io::Error) -> bool {
    !matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}

/// The key is fetched when none is remembered, and once more when the handshake fails as a
/// changed key would.
async fn with_key<T>(
    cache: &KeyCache,
    fetch: impl AsyncFn() -> io::Result<[u8; 32]>,
    dial: impl AsyncFn([u8; 32]) -> Result<T, DialError>,
) -> io::Result<T> {
    let Some(known) = cache.get() else {
        let key = fetch().await?;
        let dialled = dial(key).await.map_err(|DialError(error, _)| error)?;
        cache.set(key);
        return Ok(dialled);
    };
    let error = match dial(known).await {
        Ok(dialled) => return Ok(dialled),
        Err(DialError(error, false)) => return Err(error),
        Err(DialError(error, true)) => error,
    };
    match fetch().await {
        Ok(key) if key != known => {
            tracing::info!("control: the server key changed");
            let dialled = dial(key).await.map_err(|DialError(error, _)| error)?;
            cache.set(key);
            Ok(dialled)
        }
        _ => Err(error),
    }
}

async fn dial(
    origin: &Origin,
    config: &TlsConfig,
    identity: &[u8; 32],
    key: [u8; 32],
) -> Result<Stream, DialError> {
    let plain = |error| DialError(error, false);
    let (handshake, initiation) = Initiator::new(
        identity,
        key,
        format!("Tailscale Control Protocol v{}", capability_version()).as_bytes(),
    )
    .map_err(plain)?;
    let mut tls = stage(tls_connect(origin, config)).await.map_err(plain)?;
    let response = stage(upgrade(&mut tls, &origin.authority, &initiation))
        .await
        .map_err(|error| {
            let suspect = key_suspect(&error);
            DialError(error, suspect)
        })?;
    let keys = handshake
        .finish(&response)
        .map_err(|error| DialError(error, true))?;
    let mut stream = NoiseStream::new(tls, &keys).map_err(plain)?;
    stage(skip_challenge(&mut stream)).await.map_err(plain)?;
    Ok(stream)
}

pub(super) async fn connect(
    origin: &Origin,
    config: &TlsConfig,
    identity: &[u8; 32],
    cache: &KeyCache,
) -> io::Result<Stream> {
    with_key(
        cache,
        async || fetch_key(origin, config).await,
        async |key| dial(origin, config, identity, key).await,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

    const CA: &str = "-----BEGIN CERTIFICATE-----
MIIBdzCCAR6gAwIBAgIUJ8p/fkh7oEZs81GMZ7cp+A0t+jYwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOZXJtaW5lLXRlc3QtY2EwIBcNMjYxMTEzMTUzNjQ3WhgPMjEy
NjEwMjAxNTM2NDdaMBkxFzAVBgNVBAMMDmVybWluZS10ZXN0LWNhMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAETvI8XiF0DNP6nctm8zwYwtO2Q6hmOiPld9A7TZSk
cjfmjTqr9T2MXtT9qTsqlpwHSOLj9PSslZWvugFNgIE3AqNCMEAwHQYDVR0OBBYE
FA9YvdKS7iYTNoCtTyU0h0KKgHmTMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/
BAQDAgIEMAoGCCqGSM49BAMCA0cAMEQCIHVPc3Mb5ftv+9FjkrtVDoFjG8vDBo+P
zCxgt/xA4JgMAiA77TXafvE67DY/TO3x/q1PSTF7QfT+R++T7IGO9uxNPw==
-----END CERTIFICATE-----
";
    const LEAF: &str = concat!(
        "308201883082012ea00302010202143a35bbe603a781dd970169e9f4a12abea78932a5300a06082a",
        "8648ce3d04030230193117301506035504030c0e65726d696e652d746573742d63613020170d3236",
        "313131333135333634375a180f32313236313032303135333634375a30173115301306035504030c",
        "0c636f6e74726f6c2e746573743059301306072a8648ce3d020106082a8648ce3d03010703420004",
        "159e9254fcdad8b489bc72d103e64280cd2d25efa4915223cf039fbdbd6af568952644f3662af2a2",
        "d3d60e427e06c169488d042f05c91b1013b617559a26ea78a3543052300c0603551d130101ff0402",
        "3000300e0603551d0f0101ff04040302078030130603551d25040c300a06082b0601050507030130",
        "1d0603551d1104163014820c636f6e74726f6c2e7465737487047f000001300a06082a8648ce3d04",
        "0302034800304502200a0933df78033be8e119183cb9e806d270bcc2888bdcacff3eda5510d394fd",
        "7402210081514bdd4dd5d88bebd83784704848033b7c2a041bf642bd719be012ad8c4369",
    );
    const LEAF_KEY: &str = concat!(
        "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420817bb2b1",
        "1a9ab728135fcf4caf81c383305c4b8c50043f74b8e3f5fc08e42e8da14403420004159e9254fcda",
        "d8b489bc72d103e64280cd2d25efa4915223cf039fbdbd6af568952644f3662af2a2d3d60e427e06",
        "c169488d042f05c91b1013b617559a26ea78",
    );

    use ermine_core::testing::block_on as run;

    #[test]
    fn the_control_key_is_fetched_once_and_again_only_for_a_failed_handshake() {
        use std::cell::Cell;
        let cache = KeyCache::default();
        let fetched = Cell::new(0);
        let served = Cell::new([1; 32]);
        let fetch = async || {
            fetched.set(fetched.get() + 1);
            Ok(served.get())
        };
        let dialled = Cell::new(0);
        let dial = async |key: [u8; 32]| {
            dialled.set(dialled.get() + 1);
            if key == served.get() {
                Ok(key)
            } else {
                Err(DialError(invalid("handshake refused"), true))
            }
        };
        for _ in 0..4 {
            assert_eq!(run(with_key(&cache, &fetch, &dial)).ok(), Some([1; 32]));
        }
        assert_eq!(
            (fetched.get(), dialled.get()),
            (1, 4),
            "one fetch for the process"
        );
        let down = async |_| Err::<(), _>(DialError(io::ErrorKind::TimedOut.into(), false));
        assert!(run(with_key(&cache, &fetch, &down)).is_err());
        assert_eq!(fetched.get(), 1);
        served.set([2; 32]);
        assert_eq!(run(with_key(&cache, &fetch, &dial)).ok(), Some([2; 32]));
        assert_eq!((fetched.get(), dialled.get()), (2, 6));
        assert_eq!(run(with_key(&cache, &fetch, &dial)).ok(), Some([2; 32]));
        assert_eq!((fetched.get(), dialled.get()), (2, 7));
        let attempts = Cell::new(0);
        let refused = async |_| {
            attempts.set(attempts.get() + 1);
            Err::<(), _>(DialError(invalid("handshake refused"), true))
        };
        let error = run(with_key(&cache, &fetch, &refused)).err();
        assert_eq!(
            error.map(|e| e.to_string()).as_deref(),
            Some("handshake refused")
        );
        assert_eq!((fetched.get(), attempts.get()), (3, 1));
        let fresh = KeyCache::default();
        assert!(run(with_key(&fresh, &fetch, &refused)).is_err());
        assert_eq!(fresh.get(), None);
        for (kind, suspect) in [
            (io::ErrorKind::TimedOut, false),
            (io::ErrorKind::Interrupted, false),
            (io::ErrorKind::UnexpectedEof, true),
            (io::ErrorKind::InvalidData, true),
        ] {
            assert_eq!(key_suspect(&kind.into()), suspect, "{kind:?}");
        }
    }

    fn key_server(tls12: bool, body: &str) -> io::Result<u16> {
        let length = body.len();
        serve(
            tls12,
            format!("200 OK\r\nContent-Length: {length}\r\n\r\n{body}"),
        )
    }

    fn serve(tls12: bool, answer: String) -> io::Result<u16> {
        use ermine_crypto::tests::hex;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let old: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12 {
            old
        } else {
            &[&rustls::version::TLS13]
        };
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            ermine_crypto::tls::stock_provider(),
        ))
        .with_protocol_versions(versions)
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(hex(LEAF))],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(hex(LEAF_KEY))),
        )
        .map_err(io::Error::other)?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        std::thread::spawn(move || -> io::Result<()> {
            let (tcp, _) = listener.accept()?;
            let tls = rustls::ServerConnection::new(Arc::new(config)).map_err(io::Error::other)?;
            let mut tls = rustls::StreamOwned::new(tls, tcp);
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") {
                tls.read_exact(&mut byte)?;
                request.push(byte[0]);
            }
            assert!(
                [&b"GET /key?v="[..], b"HEAD /ping?id=1 ", b"GET /file "]
                    .iter()
                    .any(|line| request.starts_with(line))
            );
            write!(tls, "HTTP/1.1 {answer}")?;
            tls.flush()?;
            tls.conn.send_close_notify();
            tls.flush()
        });
        Ok(port)
    }

    fn ca_file(name: &str) -> io::Result<(ermine_core::testing::TempDir, std::path::PathBuf)> {
        let dir = ermine_core::testing::TempDir::new(name)?;
        let path = dir.join("ca.pem");
        std::fs::write(&path, CA)?;
        Ok((dir, path))
    }

    #[test]
    fn the_key_is_fetched_over_tls_trusting_the_ca_file() -> io::Result<()> {
        let (_dir, ca) = ca_file("control-ca")?;
        let key = format!("{{\"publicKey\":\"mkey:{}\"}}", "12".repeat(32));
        for tls12 in [false, true] {
            let port = key_server(tls12, &key)?;
            let origin = Origin::parse(&format!("https://127.0.0.1:{port}"))?;
            let config = tls_config(Some(&ca))?;
            assert_eq!(run(fetch_key(&origin, &config))?, [0x12; 32], "{tls12}");
        }
        let port = key_server(false, &key)?;
        let origin = Origin::parse(&format!("https://127.0.0.1:{port}"))?;
        assert!(run(fetch_key(&origin, &tls_config(None)?)).is_err());
        Ok(())
    }

    #[test]
    fn a_ping_url_gets_a_head_request() -> io::Result<()> {
        let (_dir, ca) = ca_file("control-ping")?;
        let config = tls_config(Some(&ca))?;
        let port = key_server(false, "")?;
        run(head(
            &format!("https://127.0.0.1:{port}/ping?id=1"),
            &config,
        ))?;
        for url in [
            "http://127.0.0.1/ping",
            "https://127.0.0.1",
            "https://a@b/ping",
            "https://127.0.0.1/a b",
            "https://127.0.0.1/a\r\nX: y",
            "",
        ] {
            assert!(split_url(url).is_err(), "{url}");
        }
        Ok(())
    }

    #[test]
    fn a_file_is_fetched_over_tls() -> io::Result<()> {
        let (_dir, ca) = ca_file("control-fetch")?;
        let url = |port| format!("https://127.0.0.1:{port}/file");
        let port = key_server(false, "data")?;
        let got = run(fetch(&url(port), &tls_config(Some(&ca))?, 4096))?;
        assert_eq!(got.as_deref(), Some(&b"data"[..]));
        let port = key_server(false, "data")?;
        assert!(run(fetch(&url(port), &tls_config(None)?, 4096)).is_err());
        let moved = |to: &str| serve(false, format!("302 Found\r\nLocation: {to}\r\n\r\n"));
        let port = moved(&url(key_server(false, "data")?))?;
        let got = run(fetch(&url(port), &tls_config(Some(&ca))?, 4096))?;
        assert_eq!(got.as_deref(), Some(&b"data"[..]));
        let port = moved("http://127.0.0.1/file")?;
        assert!(run(fetch(&url(port), &tls_config(Some(&ca))?, 4096)).is_err());
        Ok(())
    }

    fn answer(response: &[u8]) -> io::Result<Option<Vec<u8>>> {
        // A byte at a time: every partial state is seen.
        let (mut client, mut server) = tokio::io::duplex(1);
        let (got, ()) = run(async {
            tokio::join!(
                async move { exchange(&mut client, "host.test", "/a", 5).await },
                async move {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(server.read_u8().await.unwrap_or_default());
                    }
                    assert!(request.starts_with(b"GET /a HTTP/1.1\r\nHost: host.test\r\n"));
                    // Fails when the client has seen enough.
                    let _ = server.write_all(response).await;
                }
            )
        });
        got
    }

    #[test]
    fn answers_are_bounded_and_redirects_refused() {
        for (response, body) in [
            ("200 OK\r\nContent-Length: 3\r\n\r\nabcde", Some("abc")),
            (
                "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n",
                Some("abc"),
            ),
            ("200 OK\r\n\r\nabc", Some("abc")),
            ("404 Not Found\r\nContent-Length: 0\r\n\r\n", None),
        ] {
            let got = answer(format!("HTTP/1.1 {response}").as_bytes());
            assert_eq!(got.ok(), Some(body.map(Into::into)), "{response:?}");
        }
        for (response, why) in [
            ("200 OK\r\nContent-Length: 6\r\n\r\nabcdef", "over 5"),
            ("200 OK\r\n\r\nabcdef", "over 5"),
            (
                "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nabcdef\r\n0\r\n\r\n",
                "malformed",
            ),
            ("200 OK\r\nContent-Length: 4\r\n\r\nabc", "end of file"),
            (
                "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab",
                "end of file",
            ),
            (
                "301 Moved\r\nLocation: https://other.test/\r\n\r\n",
                "redirected to https://other.test/",
            ),
            ("500 Oops\r\n\r\n", "HTTP 500"),
            ("200", "end of file"),
        ] {
            let error = answer(format!("HTTP/1.1 {response}").as_bytes());
            let error = error.err().map_or_default(|e| e.to_string());
            assert!(error.contains(why), "{response:?}: {error}");
        }
    }

    #[test]
    fn a_stage_that_never_completes_times_out() {
        let result =
            ermine_core::testing::block_paused(stage(std::future::pending::<io::Result<()>>()));
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
    }

    #[test]
    fn a_body_that_stalls_times_out() -> io::Result<()> {
        let head = Head::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n")?;
        let (mut client, _server) = tokio::io::duplex(1);
        let stalled = ermine_core::testing::block_paused(read_body(&mut client, &head, 9));
        assert_eq!(
            stalled.err().map(|e| e.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        Ok(())
    }

    #[test]
    fn bounded_body_and_framing() -> io::Result<()> {
        for bytes in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\n\n"[..],
        ] {
            assert!(Head::parse(bytes).is_err());
        }
        // Chunk extensions are not body, but count against the limit.
        let chunked = Head::parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")?;
        let wire = format!("1;{}\r\nx\r\n", "e".repeat(56)).repeat(1000);
        let error = run(read_body(&mut wire.as_bytes(), &chunked, 1024)).err();
        assert!(error.is_some_and(|e| e.to_string().contains("over 1024")));
        Ok(())
    }

    #[test]
    fn upgrade_requires_expected_headers_and_leaves_the_rest() -> io::Result<()> {
        run(async {
            let mut bytes = &b"HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\nhello"[..];
            read_head(&mut bytes).await?.validate_upgrade()?;
            assert_eq!(bytes, b"hello");
            let mut bad =
                &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\n\r\n"
                    [..];
            assert!(read_head(&mut bad).await?.validate_upgrade().is_err());
            Ok(())
        })
    }

    #[test]
    fn a_challenge_is_skipped_and_anything_else_is_kept() -> io::Result<()> {
        use super::super::noise::SessionKeys;
        run(async {
            let keys = SessionKeys {
                tx: [3; 32],
                rx: [3; 32],
            };
            let mut challenge = CHALLENGE.to_vec();
            challenge.extend_from_slice(&4_u32.to_be_bytes());
            challenge.extend_from_slice(b"abcdh2!");
            let mut oversize = CHALLENGE.to_vec();
            oversize.extend_from_slice(&1025_u32.to_be_bytes());
            for (plain, rest) in [
                (challenge, Some(&b"h2!"[..])),
                (
                    b"\0\0\x12\x04\0settings".to_vec(),
                    Some(&b"\0\0\x12\x04\0settings"[..]),
                ),
                (oversize, None),
            ] {
                let mut sender = NoiseStream::new(Vec::new(), &keys)?;
                sender.write_all(&plain).await?;
                sender.flush().await?;
                let wire = std::mem::take(sender.inner_mut());
                let mut receiver = NoiseStream::new(std::io::Cursor::new(wire), &keys)?;
                let skipped = skip_challenge(&mut receiver).await;
                match rest {
                    Some(rest) => {
                        skipped?;
                        let mut got = Vec::new();
                        receiver.read_to_end(&mut got).await?;
                        assert_eq!(got, rest);
                    }
                    None => assert!(skipped.is_err()),
                }
            }
            Ok(())
        })
    }

    #[test]
    #[ignore = "network"]
    fn live_hybrid_handshake() -> io::Result<()> {
        let origin = Origin::parse("https://controlplane.tailscale.com")?;
        let tls = run(tls_connect(&origin, &tls_config(None)?))?;
        let group = tls.get_ref().1.negotiated_key_exchange_group();
        assert_eq!(
            group.map(rustls::crypto::SupportedKxGroup::name),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        Ok(())
    }

    #[test]
    fn tls_provider_disables_private_keys_but_keeps_ring_defaults() -> io::Result<()> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let config = tls_config(None)?;
        let provider = config.crypto_provider();
        let default = ermine_crypto::tls::provider_pq();
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&[0x42; 32]);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der));
        assert!(provider.key_provider.load_private_key(key).is_err());
        assert!(!config.client_auth_cert_resolver.has_certs());

        assert_eq!(
            provider
                .cipher_suites
                .iter()
                .map(rustls::SupportedCipherSuite::suite)
                .collect::<Vec<_>>(),
            default
                .cipher_suites
                .iter()
                .map(rustls::SupportedCipherSuite::suite)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>(),
            default
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            provider
                .signature_verification_algorithms
                .supported_schemes(),
            default
                .signature_verification_algorithms
                .supported_schemes()
        );
        assert!(std::ptr::eq(
            provider.signature_verification_algorithms.all,
            default.signature_verification_algorithms.all
        ));
        Ok(())
    }

    #[test]
    fn public_key_parser_is_strict() {
        assert_eq!(
            parse_key(&format!("mkey:{}", "12".repeat(32))).ok(),
            Some([0x12; 32])
        );
        for invalid in [
            "",
            "mkey:xyz",
            "nodekey:0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert!(parse_key(invalid).is_err());
        }
    }
}
