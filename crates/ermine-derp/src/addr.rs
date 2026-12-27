//! Synthetic DERP addresses.
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

/// The engine sees peers reached over DERP as `[::ffff:127.3.3.40]:region`.
const SYNTHETIC: Ipv6Addr = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f03, 0x0328);

pub const fn synthetic(region: u16) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(SYNTHETIC, region, 0, 0))
}

#[inline]
pub fn region_of(addr: SocketAddr) -> Option<u16> {
    match addr {
        SocketAddr::V6(a) if *a.ip() == SYNTHETIC => Some(a.port()),
        _ => None,
    }
}
