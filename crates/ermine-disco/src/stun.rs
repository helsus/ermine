//! RFC 5389 binding request and response, as Tailscale's `net/stun` encodes them.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
pub type TxId = [u8; 12];
pub const REQUEST_LEN: usize = 40;

const MAPPED: u16 = 0x0001;
const XOR_MAPPED: u16 = 0x0020;
const XOR_MAPPED_ALT: u16 = 0x8020;

pub fn request(txid: &TxId) -> [u8; REQUEST_LEN] {
    let mut b = [0; REQUEST_LEN];
    b[..4].copy_from_slice(&[0, 1, 0, 20]);
    b[4..8].copy_from_slice(&COOKIE);
    b[8..20].copy_from_slice(txid);
    b[20..24].copy_from_slice(&[0x80, 0x22, 0, 8]);
    b[24..32].copy_from_slice(b"tailnode");
    b[32..36].copy_from_slice(&[0x80, 0x28, 0, 4]);
    let fp = crc32(&b[..32]) ^ 0x5354_554e;
    b[36..].copy_from_slice(&fp.to_be_bytes());
    b
}

// Bitwise IEEE CRC-32: runs once per request, not worth a table.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

pub fn response(b: &[u8]) -> Option<(TxId, SocketAddr)> {
    if b.len() < 20 || b[..2] != [1, 1] || b[4..8] != COOKIE {
        return None;
    }
    let txid: TxId = b[8..20].try_into().ok()?;
    let len = usize::from(u16::from_be_bytes([b[2], b[3]]));
    let mut attrs = b.get(20..20 + len)?;
    let (mut xor, mut plain) = (None, None);
    while !attrs.is_empty() {
        let head = attrs.get(..4)?;
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let n = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let padded = (n + 3) & !3;
        let value = attrs.get(4..4 + n)?;
        match kind {
            XOR_MAPPED | XOR_MAPPED_ALT => xor = Some(address(value, Some(&txid))?),
            MAPPED => plain = Some(address(value, None)?),
            _ => (),
        }
        attrs = attrs.get(4 + padded..)?;
    }
    Some((txid, xor.or(plain)?))
}

fn address(b: &[u8], txid: Option<&TxId>) -> Option<SocketAddr> {
    let mut port = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]);
    let mut key = [0; 16];
    if let Some(txid) = txid {
        port ^= 0x2112;
        key[..4].copy_from_slice(&COOKIE);
        key[4..].copy_from_slice(txid);
    }
    let n = match b[1] {
        1 => 4,
        2 => 16,
        _ => return None,
    };
    let mut ip = [0; 16];
    for ((out, raw), key) in ip.iter_mut().zip(b.get(4..4 + n)?).zip(key) {
        *out = raw ^ key;
    }
    let ip = if n == 4 {
        IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]))
    } else {
        IpAddr::V6(Ipv6Addr::from(ip)).to_canonical()
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(any(test, feature = "test-support"))]
pub fn success(txid: &TxId, addr: SocketAddr) -> Vec<u8> {
    let (family, ip) = match addr.ip() {
        IpAddr::V4(ip) => (1, ip.octets().to_vec()),
        IpAddr::V6(ip) => (2, ip.octets().to_vec()),
    };
    let mut key = COOKIE.to_vec();
    key.extend_from_slice(txid);
    let mut b = vec![1, 1, 0, 0];
    b[3] = u8::try_from(8 + ip.len()).unwrap_or(0);
    b.extend_from_slice(&COOKIE);
    b.extend_from_slice(txid);
    b.extend_from_slice(&[
        0,
        0x20,
        0,
        u8::try_from(4 + ip.len()).unwrap_or(0),
        0,
        family,
    ]);
    b.extend_from_slice(&(addr.port() ^ 0x2112).to_be_bytes());
    b.extend(ip.iter().zip(&key).map(|(a, k)| a ^ k));
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result = std::result::Result<(), Box<dyn std::error::Error>>;
    use ermine_crypto::tests::hex;
    #[test]
    fn request_matches_tailscale_encoding() {
        let txid: TxId = core::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let want =
            hex("000100142112a442000102030405060708090a0b802200087461696c6e6f6465802800048aabad90");
        assert_eq!(request(&txid).to_vec(), want);
        assert!(crate::netcheck::Netcheck::is_stun(&want));
    }
    #[test]
    fn fingerprint_matches_pion_vector() {
        let b = hex(
            "010100242112a442ebc2d36ef471217c4f3e308e8022000a656e64706f696e7465720000002000080001ce665e12a443",
        );
        assert_eq!(crc32(&b) ^ 0x5354_554e, 0xb699_bb02);
    }
    // Vectors from tailscale/net/stun/stun_test.go.
    #[test]
    fn responses_from_real_servers() -> Result {
        let google = hex("0101000c2112a4422360b11e3ec68ffa93e08007002000080001c7866957856f");
        let (txid, addr) = response(&google).ok_or("google")?;
        assert_eq!(txid.to_vec(), hex("2360b11e3ec68ffa93e08007"));
        assert_eq!(addr, "72.69.33.45:59028".parse()?);
        let sipgate = hex(concat!(
            "010100442112a442482eb64715e8b28eaead6444000100080001e4ab4845212d",
            "000400080001",
            "2710d90a4498000500080001",
            "2711d9747a8a802000080001c5b96957856f",
            "802200105",
            "66f766964612e6f726720302e393600"
        ));
        let (_, addr) = response(&sipgate).ok_or("sipgate")?;
        assert_eq!(addr, "72.69.33.45:58539".parse()?);
        let powervoip = hex(concat!(
            "010100242112a4427e57966829f444609d1deaa6000100080001e9d34845212d",
            "0004000800010d964d48a9d4000500080001",
            "0d974d48a9d5"
        ));
        let (_, addr) = response(&powervoip).ok_or("powervoip")?;
        assert_eq!(addr, "72.69.33.45:59859".parse()?);
        let pion = hex(concat!(
            "010100242112a442ebc2d36ef471217c4f3e308e8022000a656e64706f696e74",
            "65720000002000080001ce665e12a44380280004b699bb02",
            "010100242112a442"
        ));
        let (_, addr) = response(&pion).ok_or("pion")?;
        assert_eq!(addr, "127.0.0.1:61300".parse()?);
        let ipv6 = hex(concat!(
            "010100482112a44206f56685d28af3e69ce341e2000100140002",
            "90ce260200d1b4cfc10038b231fffeef96f6802b00140002",
            "0d962604a880000200d10000000000c57001002000140002",
            "b1dc0710a493b23aa785ea38c219620cd714"
        ));
        let (_, addr) = response(&ipv6).ok_or("ipv6")?;
        assert_eq!(
            addr,
            "[2602:d1:b4cf:c100:38b2:31ff:feef:96f6]:37070".parse()?
        );
        Ok(())
    }
    #[test]
    fn round_trip_and_malformed() -> Result {
        let txid = [7; 12];
        for addr in ["1.2.3.4:5", "[2001:db8::1]:41641"] {
            let addr: SocketAddr = addr.parse()?;
            assert_eq!(response(&success(&txid, addr)), Some((txid, addr)));
        }
        let good = success(&txid, "1.2.3.4:5".parse()?);
        for n in 0..good.len() {
            assert!(response(&good[..n]).is_none());
        }
        let mut bad = good.clone();
        bad[25] = 9;
        assert!(response(&bad).is_none());
        assert!(response(&request(&txid)).is_none());
        Ok(())
    }
}
