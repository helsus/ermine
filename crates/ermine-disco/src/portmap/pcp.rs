//! PCP (RFC 6887): ANNOUNCE and MAP for UDP over IPv4.
use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) const PORT: u16 = 5351;
const VERSION: u8 = 2;
const RESPONSE: u8 = 0x80;
pub(crate) const ANNOUNCE: u8 = 0;
pub(crate) const MAP: u8 = 1;
const UDP: u8 = 17;
const HEADER: usize = 24;
const MAP_LEN: usize = HEADER + 36;
// RFC 6887 7: responses are at most 1100 bytes.
pub(crate) const MAX: usize = 1100;

fn header(opcode: u8, lifetime: u32, client: Ipv4Addr, out: &mut Vec<u8>) {
    out.extend_from_slice(&[VERSION, opcode, 0, 0]);
    out.extend_from_slice(&lifetime.to_be_bytes());
    out.extend_from_slice(&client.to_ipv6_mapped().octets());
}

pub(crate) fn announce(client: Ipv4Addr) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER);
    header(ANNOUNCE, 0, client, &mut out);
    out
}

pub(crate) fn map(
    nonce: &[u8; 12],
    client: Ipv4Addr,
    internal: u16,
    external: (Ipv4Addr, u16),
    lifetime: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAP_LEN);
    header(MAP, lifetime, client, &mut out);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&[UDP, 0, 0, 0]);
    out.extend_from_slice(&internal.to_be_bytes());
    out.extend_from_slice(&external.1.to_be_bytes());
    out.extend_from_slice(&external.0.to_ipv6_mapped().octets());
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Response {
    pub opcode: u8,
    pub result: u8,
    pub lifetime: u32,
    pub epoch: u32,
    pub map: Option<([u8; 12], u16, Ipv4Addr, u16)>,
}

pub(crate) fn parse(b: &[u8]) -> Option<Response> {
    if b.len() < HEADER || b.len() > MAX || !b.len().is_multiple_of(4) || b[0] != VERSION {
        return None;
    }
    if b[1] & RESPONSE == 0 {
        return None;
    }
    let opcode = b[1] & !RESPONSE;
    let u32_at = |at: usize| u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let mut response = Response {
        opcode,
        result: b[3],
        lifetime: u32_at(4),
        epoch: u32_at(8),
        map: None,
    };
    if opcode == MAP && response.result == 0 {
        let m = b.get(HEADER..MAP_LEN)?;
        if m[12] != UDP {
            return None;
        }
        let mut nonce = [0; 12];
        nonce.copy_from_slice(&m[..12]);
        let internal = u16::from_be_bytes([m[16], m[17]]);
        let port = u16::from_be_bytes([m[18], m[19]]);
        let mut ip = [0; 16];
        ip.copy_from_slice(&m[20..36]);
        let ip = Ipv6Addr::from(ip).to_ipv4_mapped()?;
        response.map = Some((nonce, internal, ip, port));
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_request_layout() {
        let nonce = [7; 12];
        let b = map(
            &nonce,
            Ipv4Addr::new(192, 168, 1, 2),
            41641,
            (Ipv4Addr::UNSPECIFIED, 0),
            7200,
        );
        assert_eq!(b.len(), 60);
        assert_eq!(&b[..4], &[2, 1, 0, 0]);
        assert_eq!(&b[4..8], &7200u32.to_be_bytes());
        assert_eq!(
            &b[8..24],
            &Ipv4Addr::new(192, 168, 1, 2).to_ipv6_mapped().octets()
        );
        assert_eq!(&b[24..36], &nonce);
        assert_eq!(b[36], 17);
        assert_eq!(&b[40..42], &41641u16.to_be_bytes());
        assert_eq!(&b[44..60], &Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets());
        assert_eq!(announce(Ipv4Addr::LOCALHOST).len(), 24);
    }

    fn response(opcode: u8, result: u8) -> Vec<u8> {
        let mut b = vec![2, 0x80 | opcode, 0, result];
        b.extend_from_slice(&3600u32.to_be_bytes());
        b.extend_from_slice(&1234u32.to_be_bytes());
        b.extend_from_slice(&[0; 12]);
        if opcode == MAP {
            b.extend_from_slice(&[9; 12]);
            b.extend_from_slice(&[17, 0, 0, 0]);
            b.extend_from_slice(&41641u16.to_be_bytes());
            b.extend_from_slice(&50000u16.to_be_bytes());
            b.extend_from_slice(&Ipv4Addr::new(203, 0, 113, 5).to_ipv6_mapped().octets());
        }
        b
    }

    #[test]
    fn parses_map_and_announce_responses() {
        let r = parse(&response(MAP, 0)).expect("map");
        assert_eq!((r.lifetime, r.epoch), (3600, 1234));
        assert_eq!(
            r.map,
            Some(([9; 12], 41641, Ipv4Addr::new(203, 0, 113, 5), 50000))
        );
        let r = parse(&response(ANNOUNCE, 0)).expect("announce");
        assert_eq!((r.opcode, r.result, r.map), (ANNOUNCE, 0, None));
        // An error carries no mapping, even when the body is present.
        assert_eq!(
            parse(&response(MAP, 2)).map(|r| (r.result, r.map)),
            Some((2, None))
        );
    }

    #[test]
    fn rejects_bad_framing() {
        let good = response(MAP, 0);
        assert!(parse(&good[..good.len() - 4]).is_none());
        assert!(parse(&good[..23]).is_none());
        let mut v0 = good.clone();
        v0[0] = 0;
        assert!(parse(&v0).is_none());
        let mut request = good.clone();
        request[1] = MAP;
        assert!(parse(&request).is_none());
        let mut tcp = good.clone();
        tcp[36] = 6;
        assert!(parse(&tcp).is_none());
        let mut v6 = good;
        v6[44] = 0x20;
        assert!(parse(&v6).is_none());
        assert!(parse(&vec![2; MAX + 4]).is_none());
    }
}
