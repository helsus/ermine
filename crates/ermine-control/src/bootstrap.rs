//! DERP `/bootstrap-dns` for the lookup chain, as tailscaled's dnsfallback: an HTTPS GET to a
//! DERP node's address, answered with a JSON map of name to addresses.
use super::{
    derp_tls::DerpTls,
    shared::DerpMap,
    transport::{MAX_BODY, exchange},
};
use ermine_core::{http2::within, lookups::Node, small::invalid, underlay::tcp_connect_policy};
use rustls::pki_types::ServerName;
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::OnceLock,
    time::Instant,
};

const PER_REGION: usize = 2;
const MAX_NODES: usize = 32;

static CA_FILE: OnceLock<Option<PathBuf>> = OnceLock::new();
static TLS: OnceLock<DerpTls> = OnceLock::new();

pub(crate) fn install(ca_file: Option<PathBuf>) {
    let _ = CA_FILE.set(ca_file);
    ermine_core::lookups::set_derp_fetch(fetch);
}

pub(crate) fn remember(map: &DerpMap) {
    ermine_core::lookups::set_derp_nodes(nodes(map));
}

// The limit of a DNS name.
const MAX_HOST: usize = 253;

fn nodes(map: &DerpMap) -> Vec<Node> {
    let mut nodes = Vec::new();
    for region in map.regions.values() {
        let usable = region
            .nodes
            .iter()
            .filter(|n| !n.stun_only && !n.insecure_for_tests)
            .filter(|n| n.ipv4.is_some() || n.ipv6.is_some())
            .filter(|n| n.host.len().max(n.cert_name.len()) <= MAX_HOST)
            .take(PER_REGION)
            .take(MAX_NODES - nodes.len());
        nodes.extend(usable.map(|n| {
            Node {
                host: n.host.clone(),
                cert_name: n.cert_name.clone(),
                port: n.derp_port,
                ips: n
                    .ipv4
                    .map(IpAddr::from)
                    .into_iter()
                    .chain(n.ipv6.map(IpAddr::from))
                    .collect(),
            }
        }));
        if nodes.len() == MAX_NODES {
            break;
        }
    }
    nodes
}

fn tls() -> io::Result<&'static DerpTls> {
    if let Some(tls) = TLS.get() {
        return Ok(tls);
    }
    let ca_file = CA_FILE.get().and_then(Option::as_deref);
    let built = super::transport::build_config(ca_file, false)?;
    Ok(TLS.get_or_init(|| built))
}

// Names go into the query unescaped, so only host name characters pass.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HOST
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

fn fetch<'a>(
    node: &'a Node,
    ip: IpAddr,
    name: &'a str,
    deadline: Instant,
) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
    let left = deadline.saturating_duration_since(Instant::now());
    Box::pin(within(left, "DERP lookup", ask(node, ip, name)))
}

async fn ask(node: &Node, ip: IpAddr, name: &str) -> io::Result<Vec<IpAddr>> {
    if !valid_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid host name",
        ));
    }
    let tcp = tcp_connect_policy(SocketAddr::new(ip, node.port))?;
    let tcp = ermine_core::rt::connected(tcp).await?;
    let config = tls()?.for_cert_name(&node.cert_name, !node.host.is_empty())?;
    let host = super::derp_server_name(&node.host, &node.cert_name, ip);
    let sni = ServerName::try_from(host.clone()).map_err(|_| invalid("invalid DERP host name"))?;
    let mut stream = tokio_rustls::TlsConnector::from(config)
        .connect(sni, tcp)
        .await?;
    let path = format!("/bootstrap-dns?q={name}");
    let body = exchange(&mut stream, &host, &path, MAX_BODY).await?;
    answer(&body.ok_or_else(|| invalid("HTTP 404"))?, name)
}

// `{"name": ["ip", ...]}`; the flat visitor keys a name as `a~1b` and an address as
// `<key>.<index>`.
fn answer(body: &[u8], name: &str) -> io::Result<Vec<IpAddr>> {
    // `valid_name` leaves no `~` to escape.
    let key = name.replace('.', "~1");
    let flat = ermine_core::state::flat_json(body)?;
    Ok(flat
        .iter()
        .filter_map(|(path, value)| {
            let (k, index) = path.rsplit_once('.')?;
            (k.eq_ignore_ascii_case(&key) && index.parse::<usize>().is_ok())
                .then(|| value.parse().ok())
                .flatten()
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::{DerpNode, DerpRegion};

    #[test]
    fn answers_parse_like_derper_writes_them() -> io::Result<()> {
        let body = br#"{
	"controlplane.tailscale.com": ["2606:b740:49::109", "192.200.0.104", "bad"],
	"log.tailscale.com": ["199.165.136.101"]
}"#;
        let ips = answer(body, "ControlPlane.tailscale.com")?;
        assert_eq!(
            ips,
            [
                "2606:b740:49::109".parse::<IpAddr>().ok(),
                "192.200.0.104".parse().ok()
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
        );
        assert_eq!(answer(body, "example.com")?, Vec::<IpAddr>::new());
        assert_eq!(answer(b"[1]", "x")?, Vec::<IpAddr>::new());
        assert!(answer(b"{", "x").is_err());
        Ok(())
    }

    #[test]
    fn only_host_names_go_into_the_query() {
        assert!(valid_name("derp4f.tailscale.com"));
        assert!(!valid_name("a b") && !valid_name("x&q=y") && !valid_name(""));
    }

    #[test]
    fn remembered_nodes_have_addresses_and_are_bounded() {
        let node = |host: &str, ipv4: Option<[u8; 4]>| DerpNode {
            name: host.into(),
            host: host.into(),
            ipv4: ipv4.map(Into::into),
            ipv4_dns: ipv4.is_none(),
            ipv6_dns: true,
            derp_port: 443,
            stun_port: 3478,
            ..DerpNode::default()
        };
        let mut map = DerpMap::default();
        map.regions.insert(
            1,
            DerpRegion {
                id: 1,
                nodes: vec![
                    node("a", None),
                    node("b", Some([192, 0, 2, 2])),
                    node("c", Some([192, 0, 2, 3])),
                    node("d", Some([192, 0, 2, 4])),
                ],
                ..DerpRegion::default()
            },
        );
        let kept = nodes(&map);
        assert_eq!(
            kept.iter().map(|n| n.host.as_str()).collect::<Vec<_>>(),
            ["b", "c"]
        );
        assert_eq!(kept[0].ips, [IpAddr::from([192, 0, 2, 2])]);
    }
}
