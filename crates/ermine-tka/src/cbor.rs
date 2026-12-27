//! Minimal CBOR: maps, byte/text strings, unsigned ints, arrays, simple values. Decoding follows
//! the Go TKA options: definite lengths, no tags, no duplicate keys, bounded nesting, no trailing
//! bytes. Encoding is CTAP2 canonical (shortest heads, sorted map keys).
use std::io;

const MAX_DEPTH: usize = 16;
const MAX_ITEMS: u64 = 4096;
const MAX_PAIRS: u64 = 1024;
// Items of one decode, containers included.
const MAX_TOTAL: usize = 128 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Value<'a> {
    Uint(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Value<'a>>),
    Map(Vec<(Value<'a>, Value<'a>)>),
    Bool(bool),
    Null,
}

fn malformed(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn decode(bytes: &[u8]) -> io::Result<Value<'_>> {
    let mut pos = 0;
    let mut left = MAX_TOTAL;
    let value = item(bytes, &mut pos, 0, &mut left)?;
    if pos != bytes.len() {
        return Err(malformed("trailing CBOR data"));
    }
    Ok(value)
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> io::Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| malformed("truncated CBOR"))?;
    let out = &bytes[*pos..end];
    *pos = end;
    Ok(out)
}

fn argument(bytes: &[u8], pos: &mut usize, info: u8) -> io::Result<u64> {
    let width = match info {
        0..=23 => return Ok(u64::from(info)),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return Err(malformed("unsupported CBOR length")),
    };
    Ok(take(bytes, pos, width)?
        .iter()
        .fold(0, |n, &b| (n << 8) | u64::from(b)))
}

fn item<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    depth: usize,
    left: &mut usize,
) -> io::Result<Value<'a>> {
    if depth > MAX_DEPTH {
        return Err(malformed("CBOR nesting too deep"));
    }
    *left = left
        .checked_sub(1)
        .ok_or_else(|| malformed("too many CBOR items"))?;
    let head = take(bytes, pos, 1)?[0];
    let (major, info) = (head >> 5, head & 0x1f);
    if major == 7 {
        return match info {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            _ => Err(malformed("unsupported CBOR simple value")),
        };
    }
    let n = argument(bytes, pos, info)?;
    match major {
        0 => Ok(Value::Uint(n)),
        2 | 3 => {
            let len = usize::try_from(n).map_err(|_| malformed("CBOR string too long"))?;
            let raw = take(bytes, pos, len)?;
            if major == 2 {
                Ok(Value::Bytes(raw))
            } else {
                std::str::from_utf8(raw)
                    .map(Value::Text)
                    .map_err(|_| malformed("invalid CBOR text"))
            }
        }
        4 | 5 => {
            if n > MAX_ITEMS || (major == 5 && n > MAX_PAIRS) {
                return Err(malformed("CBOR container too large"));
            }
            let count = usize::try_from(n).map_err(|_| malformed("CBOR container too large"))?;
            if major == 4 {
                let mut out = Vec::with_capacity(count.min(64));
                for _ in 0..count {
                    out.push(item(bytes, pos, depth + 1, left)?);
                }
                return Ok(Value::Array(out));
            }
            let mut out: Vec<(Value<'a>, Value<'a>)> = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                let key = item(bytes, pos, depth + 1, left)?;
                if out.iter().any(|(k, _)| *k == key) {
                    return Err(malformed("duplicate CBOR map key"));
                }
                let value = item(bytes, pos, depth + 1, left)?;
                out.push((key, value));
            }
            Ok(Value::Map(out))
        }
        _ => Err(malformed("unsupported CBOR type")),
    }
}

pub(super) fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let major = major << 5;
    #[expect(clippy::cast_possible_truncation, reason = "ranges checked per arm")]
    match n {
        0..=23 => out.push(major | n as u8),
        24..=0xff => out.extend_from_slice(&[major | 0x18, n as u8]),
        0x100..=0xffff => {
            out.push(major | 0x19);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 0x1a);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 0x1b);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}
pub(super) fn uint(out: &mut Vec<u8>, n: u64) {
    head(out, 0, n);
}
pub(super) fn bytes(out: &mut Vec<u8>, b: &[u8]) {
    head(out, 2, b.len() as u64);
    out.extend_from_slice(b);
}
pub(super) fn opt_bytes(out: &mut Vec<u8>, b: Option<&[u8]>) {
    match b {
        Some(b) => bytes(out, b),
        None => out.push(0xf6),
    }
}
pub(super) fn text(out: &mut Vec<u8>, s: &str) {
    head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}
pub(super) fn string_map(out: &mut Vec<u8>, map: &[(String, String)]) {
    let mut order: Vec<&(String, String)> = Vec::with_capacity(map.len());
    for entry in map {
        let key = (entry.0.len(), entry.0.as_bytes());
        let at = order
            .iter()
            .position(|e| (e.0.len(), e.0.as_bytes()) > key)
            .unwrap_or(order.len());
        order.insert(at, entry);
    }
    head(out, 5, map.len() as u64);
    for (key, value) in order {
        text(out, key);
        text(out, value);
    }
}

#[cfg(any(test, feature = "test-support"))]
mod tests {
    use super::*;

    #[test]
    fn decodes_definite_items_and_rejects_go_forbidden_forms() -> io::Result<()> {
        assert_eq!(
            decode(&[0xa2, 0x01, 0x42, 1, 2, 0x18, 0x17, 0xf6])?,
            Value::Map(vec![
                (Value::Uint(1), Value::Bytes(&[1, 2])),
                (Value::Uint(23), Value::Null)
            ])
        );
        assert_eq!(
            decode(&[0x1b, 0, 0, 0, 1, 0, 0, 0, 0])?,
            Value::Uint(1 << 32)
        );
        assert_eq!(
            decode(&[0x82, 0x61, b'a', 0xf5])?,
            Value::Array(vec![Value::Text("a"), Value::Bool(true)])
        );
        for bad in [
            &[0x5f, 0xff][..],
            &[0xc1, 0x00],
            &[0xa2, 0x01, 0x00, 0x01, 0x00],
            &[0x01, 0x00],
            &[0x42, 0x01],
            &[0x20],
            &[0xf9, 0, 0],
            &[0x61, 0xff],
        ] {
            assert!(decode(bad).is_err(), "{bad:x?}");
        }
        let mut deep = vec![0x81; 17];
        deep.push(0x00);
        assert!(decode(&deep).is_err());
        Ok(())
    }

    fn nested(inner: &[u16]) -> Vec<u8> {
        let mut out = Vec::new();
        head(&mut out, 4, inner.len() as u64);
        for &n in inner {
            head(&mut out, 4, u64::from(n));
            out.resize(out.len() + usize::from(n), 0x00);
        }
        out
    }

    #[test]
    fn items_are_bounded_over_the_whole_input() -> io::Result<()> {
        let small = nested(&[4000; 7]);
        let Value::Array(rows) = decode(&small)? else {
            return Err(malformed("not an array"));
        };
        assert_eq!(rows.len(), 7);
        for inner in [&[4000; 33][..], &[32; 4096]] {
            let error = decode(&nested(inner)).err().map(|e| e.to_string());
            assert_eq!(error.as_deref(), Some("too many CBOR items"));
        }
        let mut most = [4095; 32];
        most[31] = 4094;
        assert!(decode(&nested(&most)).is_ok());
        most[31] = 4095;
        assert!(decode(&nested(&most)).is_err());
        Ok(())
    }

    #[test]
    fn encodes_shortest_heads_and_canonical_string_maps() {
        let mut out = Vec::new();
        for n in [
            0,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            uint(&mut out, n);
        }
        assert_eq!(
            out,
            [
                &[
                    0x00, 0x17, 0x18, 24, 0x18, 0xff, 0x19, 1, 0, 0x19, 0xff, 0xff
                ][..],
                &[0x1a, 0, 1, 0, 0, 0x1a, 0xff, 0xff, 0xff, 0xff],
                &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ]
            .concat()
        );
        let mut out = Vec::new();
        let pairs =
            [("bb", "1"), ("c", "2"), ("a", "3")].map(|(k, v)| (k.to_owned(), v.to_owned()));
        string_map(&mut out, &pairs);
        assert_eq!(
            out,
            [
                0xa3, 0x61, b'a', 0x61, b'3', 0x61, b'c', 0x61, b'2', 0x62, b'b', b'b', 0x61, b'1'
            ]
        );
    }
}
