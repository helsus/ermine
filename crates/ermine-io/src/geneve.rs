//! Geneve framing (RFC 8926, no options) and relay path identities.
use std::net::{IpAddr, SocketAddr, SocketAddrV6};

/// Leading bytes of every disco message, before the sender key.
pub const DISCO_MAGIC: &[u8; 6] = b"TS\xf0\x9f\x92\xac";

pub const HEADER: usize = 8;
pub const PROTO_DISCO: u16 = 0x7A11;
pub const PROTO_WG: u16 = 0x7A12;
pub const MAX_VNI: u32 = (1 << 24) - 1;

const MARK: u32 = 0x8000_0000;
const CONTROL: u32 = 0x4000_0000;

/// A v6-mapped address whose flow info carries the VNI, so paths, candidates and pongs keep the
/// server and VNI without new types.
#[inline]
pub fn relay_addr(server: SocketAddr, vni: u32, control: bool) -> SocketAddr {
    let ip = match server.ip() {
        IpAddr::V4(a) => a.to_ipv6_mapped(),
        IpAddr::V6(a) => a,
    };
    let flow = MARK | (vni & MAX_VNI) | if control { CONTROL } else { 0 };
    SocketAddr::V6(SocketAddrV6::new(ip, server.port(), flow, 0))
}

#[inline]
pub fn is_relay(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(a) if a.flowinfo() & MARK != 0)
}

pub fn parts(addr: SocketAddr) -> Option<(SocketAddr, u32, bool)> {
    let SocketAddr::V6(a) = addr else { return None };
    let f = a.flowinfo();
    (f & MARK != 0).then(|| {
        (
            SocketAddr::new(a.ip().to_canonical(), a.port()),
            f & MAX_VNI,
            f & CONTROL != 0,
        )
    })
}

/// "ip:port:vni:N", as tailscaled's `PeerRelay`.
pub fn describe(addr: SocketAddr) -> Option<String> {
    parts(addr).map(|(s, vni, _)| format!("{s}:vni:{vni}"))
}

#[inline]
pub fn encode(out: &mut [u8; HEADER], vni: u32, proto: u16, control: bool) {
    out[0] = 0;
    out[1] = if control { 0x80 } else { 0 };
    out[2..4].copy_from_slice(&proto.to_be_bytes());
    out[4..8].copy_from_slice(&(vni << 8).to_be_bytes());
}

#[inline]
pub fn prefix_for(addr: SocketAddr, payload: &[u8]) -> Option<[u8; HEADER]> {
    let (_, vni, control) = parts(addr)?;
    let disco = control || payload.starts_with(DISCO_MAGIC);
    let mut h = [0; HEADER];
    encode(
        &mut h,
        vni,
        if disco { PROTO_DISCO } else { PROTO_WG },
        control,
    );
    Some(h)
}

/// Tailscale's receive rule (magicsock `packetLooksLike`): (VNI, protocol, O bit). The protocol
/// alone selects disco or `WireGuard`.
#[inline]
pub fn parse(b: &[u8]) -> Option<(u32, u16, bool)> {
    if b.len() < HEADER || b[0] & 0xC0 != 0 || b[1] & 0x3F != 0 || b[7] != 0 {
        return None;
    }
    let proto = u16::from_be_bytes([b[2], b[3]]);
    match proto {
        PROTO_DISCO if b[HEADER..].starts_with(DISCO_MAGIC) => {}
        PROTO_WG => {}
        _ => return None,
    }
    let vni = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) >> 8;
    Some((vni, proto, b[1] & 0x80 != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip_and_classification() {
        let mut h = [0u8; HEADER];
        encode(&mut h, 0x00ab_cdef, PROTO_WG, false);
        assert_eq!(h, [0, 0, 0x7a, 0x12, 0xab, 0xcd, 0xef, 0]);
        assert_eq!(parse(&h), Some((0x00ab_cdef, PROTO_WG, false)));
        encode(&mut h, 5, PROTO_DISCO, true);
        let mut d = h.to_vec();
        assert_eq!(h[1], 0x80);
        assert_eq!(parse(&d), None, "disco needs the magic");
        d.extend_from_slice(DISCO_MAGIC);
        assert_eq!(parse(&d), Some((5, PROTO_DISCO, true)));
        assert_eq!(parse(&[4, 0, 0, 0, 1, 2, 3, 4, 9]), None);
        let mut bad = [0u8; 9];
        bad[2..4].copy_from_slice(&0x1234u16.to_be_bytes());
        assert_eq!(parse(&bad), None);
        bad[2..4].copy_from_slice(&PROTO_WG.to_be_bytes());
        bad[0] = 0x40;
        assert_eq!(parse(&bad), None);
    }

    #[test]
    fn relay_addresses_carry_server_and_vni() {
        let s: SocketAddr = "192.0.2.7:4000".parse().expect("addr");
        let a = relay_addr(s, 77, false);
        assert!(is_relay(a));
        assert_eq!(parts(a), Some((s, 77, false)));
        assert_eq!(parts(relay_addr(s, 77, true)), Some((s, 77, true)));
        assert_ne!(a, relay_addr(s, 78, false));
        assert!(!is_relay(s));
        assert_eq!(describe(a).as_deref(), Some("192.0.2.7:4000:vni:77"));
        let wg = prefix_for(a, &[4, 0, 0, 0]).expect("prefix");
        assert_eq!(&wg[2..4], &PROTO_WG.to_be_bytes());
        let disco = prefix_for(a, DISCO_MAGIC).expect("prefix");
        assert_eq!(&disco[2..4], &PROTO_DISCO.to_be_bytes());
        assert_eq!(disco[1], 0);
        assert_eq!(
            prefix_for(relay_addr(s, 1, true), &[1]).expect("p")[1],
            0x80
        );
    }
}
