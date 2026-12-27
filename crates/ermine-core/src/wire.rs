//! Helper IPC and helper state files: a version byte, then postcard.
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io;

use crate::small::invalid;

pub const VERSION: u8 = 0xE2;

pub fn malformed() -> io::Error {
    invalid("malformed helper message")
}

/// Empty when `v` cannot be encoded (a sequence of unknown length); the peer rejects it.
pub fn encode<T: Serialize + ?Sized>(v: &T) -> Vec<u8> {
    postcard::to_extend(v, vec![VERSION]).unwrap_or_default()
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    match bytes.split_first() {
        Some((&VERSION, body)) => match postcard::take_from_bytes(body) {
            Ok((v, [])) => Ok(v),
            _ => Err(malformed()),
        },
        Some(_) => Err(invalid("helper message from another ermine version")),
        None => Err(malformed()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    type Sample = (
        Vec<(IpAddr, u32)>,
        Option<String>,
        Result<(bool, u16), String>,
        (IpNet, [u8; 3], i64, Vec<u8>),
    );
    fn sample() -> Sample {
        (
            vec![
                (IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 7),
                (IpAddr::V6(Ipv6Addr::LOCALHOST), u32::MAX),
            ],
            Some("t\u{e9}0".into()),
            Err("no such device".into()),
            (
                "fd7a:115c:a1e0::/48".parse().unwrap_or_default(),
                [1, 2, 3],
                -5,
                b"/tmp/\xff".to_vec(),
            ),
        )
    }

    #[test]
    fn values_round_trip() -> io::Result<()> {
        let value = sample();
        assert_eq!(decode::<Sample>(&encode(&value))?, value);
        let ok: Result<(bool, u16), String> = Ok((true, 9));
        assert_eq!(decode::<Result<(bool, u16), String>>(&encode(&ok))?, ok);
        decode::<()>(&encode(&()))?;
        assert_eq!(
            decode::<(String, Vec<u8>)>(&encode(&("a", &[1u8][..])))?,
            ("a".into(), vec![1])
        );
        Ok(())
    }

    #[test]
    fn every_truncation_and_extension_is_an_error() {
        let bytes = encode(&sample());
        for end in 0..bytes.len() {
            assert!(decode::<Sample>(&bytes[..end]).is_err(), "prefix {end}");
        }
        let mut longer = bytes;
        longer.push(0);
        assert!(decode::<Sample>(&longer).is_err());
    }

    #[test]
    fn malformed_input_is_rejected_without_panics() {
        assert!(decode::<u8>(&[VERSION - 1, 0]).is_err());
        assert!(decode::<Option<u8>>(&[VERSION, 2, 0]).is_err());
        assert!(decode::<bool>(&[VERSION, 2]).is_err());
        assert!(decode::<IpAddr>(&[VERSION, 5, 0, 0, 0, 0]).is_err());
        assert!(decode::<IpNet>(&[VERSION, 0, 10, 0, 0, 0, 33]).is_err());
        assert!(decode::<String>(&[VERSION, 1, 0xff]).is_err());
        assert!(decode::<Vec<u64>>(&[VERSION, 0xff, 0xff, 0xff, 0xff, 0x0f]).is_err());
        assert!(decode::<Result<u8, String>>(&[VERSION, 9, 0]).is_err());
        let mut seed = 0x2545_f491_u32;
        for _ in 0..2000 {
            let mut bytes = vec![VERSION];
            for _ in 0..(seed % 48) {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                bytes.push(seed.to_le_bytes()[0] % 8);
            }
            let _ = decode::<Sample>(&bytes);
        }
    }
}
