//! Relay disco messages (disco/disco.go); big-endian, after the 2-byte header.
use std::net::SocketAddr;

pub const BIND: u8 = 4;
pub const CHALLENGE: u8 = 5;
pub const ANSWER: u8 = 6;
pub const VIA: u8 = 7;
pub const ALLOC_REQUEST: u8 = 8;
pub const ALLOC_RESPONSE: u8 = 9;

pub const BIND_LEN: usize = 2 + 72;
pub const MAX_ADDRS: usize = 8;
const ENDPOINT_FIXED: usize = 124;
const ADDR_LEN: usize = 18;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bind {
    pub vni: u32,
    pub generation: u32,
    pub remote: [u8; 32],
    pub challenge: [u8; 32],
}

impl Bind {
    pub fn encode(&self, ty: u8, out: &mut [u8]) {
        out[..2].copy_from_slice(&[ty, 0]);
        out[2..6].copy_from_slice(&self.vni.to_be_bytes());
        out[6..10].copy_from_slice(&self.generation.to_be_bytes());
        out[10..42].copy_from_slice(&self.remote);
        out[42..74].copy_from_slice(&self.challenge);
    }
    pub fn parse(p: &[u8]) -> Option<Self> {
        let p = p.get(..BIND_LEN)?;
        Some(Self {
            vni: u32::from_be_bytes(p[2..6].try_into().ok()?),
            generation: u32::from_be_bytes(p[6..10].try_into().ok()?),
            remote: p[10..42].try_into().ok()?,
            challenge: p[42..74].try_into().ok()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub server: [u8; 32],
    pub clients: [[u8; 32]; 2],
    pub lamport: u64,
    pub vni: u32,
    pub bind_ns: u64,
    pub steady_ns: u64,
    pub addrs: Vec<SocketAddr>,
}

impl Endpoint {
    pub fn len(&self) -> usize {
        ENDPOINT_FIXED + ADDR_LEN * self.addrs.len()
    }
    pub fn encode(&self, out: &mut [u8]) {
        out[..32].copy_from_slice(&self.server);
        out[32..64].copy_from_slice(&self.clients[0]);
        out[64..96].copy_from_slice(&self.clients[1]);
        out[96..104].copy_from_slice(&self.lamport.to_be_bytes());
        out[104..108].copy_from_slice(&self.vni.to_be_bytes());
        out[108..116].copy_from_slice(&self.bind_ns.to_be_bytes());
        out[116..124].copy_from_slice(&self.steady_ns.to_be_bytes());
        for (chunk, a) in out[ENDPOINT_FIXED..]
            .as_chunks_mut::<ADDR_LEN>()
            .0
            .iter_mut()
            .zip(&self.addrs)
        {
            crate::discovery::encode_endpoint(chunk, *a);
        }
    }
    pub fn parse(p: &[u8]) -> Option<Self> {
        let fixed = p.get(..ENDPOINT_FIXED)?;
        let rest = p.get(ENDPOINT_FIXED..)?;
        if rest.len() % ADDR_LEN != 0 {
            return None;
        }
        Some(Self {
            server: fixed[..32].try_into().ok()?,
            clients: [
                fixed[32..64].try_into().ok()?,
                fixed[64..96].try_into().ok()?,
            ],
            lamport: u64::from_be_bytes(fixed[96..104].try_into().ok()?),
            vni: u32::from_be_bytes(fixed[104..108].try_into().ok()?),
            bind_ns: u64::from_be_bytes(fixed[108..116].try_into().ok()?),
            steady_ns: u64::from_be_bytes(fixed[116..124].try_into().ok()?),
            addrs: rest
                .as_chunks::<ADDR_LEN>()
                .0
                .iter()
                .take(MAX_ADDRS)
                .filter_map(|c| crate::discovery::decode_endpoint(c))
                .collect(),
        })
    }
}

pub fn alloc_request(clients: [&[u8; 32]; 2], generation: u32, out: &mut [u8]) {
    out[..2].copy_from_slice(&[ALLOC_REQUEST, 0]);
    out[2..34].copy_from_slice(clients[0]);
    out[34..66].copy_from_slice(clients[1]);
    out[66..70].copy_from_slice(&generation.to_be_bytes());
}
pub const ALLOC_REQUEST_LEN: usize = 70;

pub fn parse_alloc_request(p: &[u8]) -> Option<([[u8; 32]; 2], u32)> {
    let p = p.get(..ALLOC_REQUEST_LEN)?;
    Some((
        [p[2..34].try_into().ok()?, p[34..66].try_into().ok()?],
        u32::from_be_bytes(p[66..70].try_into().ok()?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_match_disco_go() {
        let b = Bind {
            vni: 0x0102_0304,
            generation: 9,
            remote: [7; 32],
            challenge: [8; 32],
        };
        let mut out = [0u8; BIND_LEN];
        b.encode(CHALLENGE, &mut out);
        assert_eq!(&out[..10], &[5, 0, 1, 2, 3, 4, 0, 0, 0, 9]);
        assert_eq!(Bind::parse(&out), Some(b));
        assert_eq!(Bind::parse(&out[..BIND_LEN - 1]), None);
        let e = Endpoint {
            server: [1; 32],
            clients: [[2; 32], [3; 32]],
            lamport: 5,
            vni: 77,
            bind_ns: 30_000_000_000,
            steady_ns: 300_000_000_000,
            addrs: vec![
                "192.0.2.1:4000".parse().expect("a"),
                "[2001:db8::1]:5".parse().expect("b"),
            ],
        };
        assert_eq!(e.len(), 124 + 36);
        let mut buf = vec![0u8; e.len()];
        e.encode(&mut buf);
        assert_eq!(Endpoint::parse(&buf), Some(e));
        assert_eq!(Endpoint::parse(&buf[..buf.len() - 1]), None);
        let mut r = [0u8; ALLOC_REQUEST_LEN];
        alloc_request([&[4; 32], &[5; 32]], 11, &mut r);
        assert_eq!(r.len(), 2 + 68);
        assert_eq!(parse_alloc_request(&r), Some(([[4; 32], [5; 32]], 11)));
    }
}
