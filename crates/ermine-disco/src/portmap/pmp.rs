//! NAT-PMP (RFC 6886): external address and UDP mappings.
use std::net::Ipv4Addr;

const RESPONSE: u8 = 0x80;
pub(crate) const EXTERNAL: u8 = 0;
pub(crate) const MAP_UDP: u8 = 1;

pub(crate) const EXTERNAL_REQUEST: [u8; 2] = [0, EXTERNAL];

pub(crate) fn map(internal: u16, external: u16, lifetime: u32) -> [u8; 12] {
    let mut b = [0; 12];
    b[1] = MAP_UDP;
    b[4..6].copy_from_slice(&internal.to_be_bytes());
    b[6..8].copy_from_slice(&external.to_be_bytes());
    b[8..12].copy_from_slice(&lifetime.to_be_bytes());
    b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Response {
    External {
        result: u16,
        epoch: u32,
        ip: Ipv4Addr,
    },
    Map {
        result: u16,
        epoch: u32,
        internal: u16,
        external: u16,
        lifetime: u32,
    },
    /// Any other opcode, or an error too short to carry the fields (version errors).
    Error { result: u16 },
}

pub(crate) fn parse(b: &[u8]) -> Option<Response> {
    if b.len() < 4 || b.len() > 16 || b[0] != 0 || b[1] & RESPONSE == 0 {
        return None;
    }
    let result = u16::from_be_bytes([b[2], b[3]]);
    let u32_at = |at: usize| Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?));
    Some(match b[1] & !RESPONSE {
        EXTERNAL if b.len() == 12 => Response::External {
            result,
            epoch: u32_at(4)?,
            ip: Ipv4Addr::from(u32_at(8)?),
        },
        MAP_UDP if b.len() == 16 => Response::Map {
            result,
            epoch: u32_at(4)?,
            internal: u16::from_be_bytes([b[8], b[9]]),
            external: u16::from_be_bytes([b[10], b[11]]),
            lifetime: u32_at(12)?,
        },
        _ => Response::Error { result },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec() {
        assert_eq!(
            map(41641, 0, 7200),
            [0, 1, 0, 0, 0xa2, 0xa9, 0, 0, 0, 0, 0x1c, 0x20]
        );
        let ext = [0, 128, 0, 0, 0, 0, 1, 0, 203, 0, 113, 5];
        assert_eq!(
            parse(&ext),
            Some(Response::External {
                result: 0,
                epoch: 256,
                ip: Ipv4Addr::new(203, 0, 113, 5)
            })
        );
        let m = [
            0, 129, 0, 0, 0, 0, 0, 9, 0xa2, 0xa9, 0xc3, 0x50, 0, 0, 0x0e, 0x10,
        ];
        assert_eq!(
            parse(&m),
            Some(Response::Map {
                result: 0,
                epoch: 9,
                internal: 41641,
                external: 50000,
                lifetime: 3600
            })
        );
        assert_eq!(parse(&[0, 128, 0, 1]), Some(Response::Error { result: 1 }));
        assert_eq!(parse(&ext[..11]), Some(Response::Error { result: 0 }));
        assert!(parse(&[0, 0, 0, 0]).is_none());
        assert!(parse(&[2, 128, 0, 0]).is_none());
        assert!(parse(&[0; 17]).is_none());
        assert!(parse(&[0, 128]).is_none());
    }
}
