//! Checked native Linux ancillary-data decoding; no aligned pointer reads.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    pub segment: Option<usize>,
    pub overflow: Option<u32>,
    pub stamp: Option<u64>,
}
const ALIGN: usize = std::mem::size_of::<usize>();
pub const HEADER: usize = ALIGN + 8;
fn align(n: usize) -> Option<usize> {
    n.checked_add(ALIGN - 1).map(|v| v & !(ALIGN - 1))
}

const SO_TIMESTAMPNS_OLD: i32 = 35;
const SO_TIMESTAMPNS_NEW: i32 = 64;

// Decoded by payload width: 8 bytes is two i32, 16 bytes is two i64.
fn timestamp(data: &[u8]) -> Option<u64> {
    let (sec, nsec) = match data.len() {
        8 => (
            i64::from(i32::from_ne_bytes(data[..4].try_into().ok()?)),
            i64::from(i32::from_ne_bytes(data[4..].try_into().ok()?)),
        ),
        16 => (
            i64::from_ne_bytes(data[..8].try_into().ok()?),
            i64::from_ne_bytes(data[8..].try_into().ok()?),
        ),
        _ => return None,
    };
    if !(0..1_000_000_000).contains(&nsec) {
        return None;
    }
    u64::try_from(sec)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(nsec.unsigned_abs())
}

pub fn parse(mut bytes: &[u8]) -> Option<Metadata> {
    let mut meta = Metadata::default();
    while bytes.len() >= HEADER {
        let len = usize::from_ne_bytes(bytes[..ALIGN].try_into().ok()?);
        let level = i32::from_ne_bytes(bytes[ALIGN..ALIGN + 4].try_into().ok()?);
        let kind = i32::from_ne_bytes(bytes[ALIGN + 4..HEADER].try_into().ok()?);
        if len < HEADER || len > bytes.len() {
            return None;
        }
        let data = &bytes[HEADER..len];
        match (level, kind) {
            (libc::IPPROTO_UDP, libc::UDP_GRO) => {
                // UDP_GRO delivers an int, unlike UDP_SEGMENT's u16.
                let segment = u32::from_ne_bytes(data.try_into().ok()?);
                if segment == 0 || segment > 65535 || meta.segment.is_some() {
                    return None;
                }
                meta.segment = Some(usize::try_from(segment).ok()?);
            }
            (libc::SOL_SOCKET, libc::SO_RXQ_OVFL) => {
                meta.overflow = Some(u32::from_ne_bytes(data.try_into().ok()?));
            }
            (libc::SOL_SOCKET, SO_TIMESTAMPNS_OLD | SO_TIMESTAMPNS_NEW) => {
                if let Some(stamp) = timestamp(data) {
                    meta.stamp = Some(stamp);
                }
            }
            _ => (),
        }
        let next = align(len)?;
        if next >= bytes.len() {
            break;
        }
        bytes = &bytes[next..];
    }
    Some(meta)
}

// `bytes` comes zeroed.
pub fn gso(bytes: &mut [u8], segment: u16) -> usize {
    write(
        bytes,
        libc::IPPROTO_UDP,
        libc::UDP_SEGMENT,
        &segment.to_ne_bytes(),
    )
}

#[inline]
fn write(bytes: &mut [u8], level: i32, kind: i32, payload: &[u8]) -> usize {
    let len = HEADER + payload.len();
    bytes[..ALIGN].copy_from_slice(&len.to_ne_bytes());
    bytes[ALIGN..ALIGN + 4].copy_from_slice(&level.to_ne_bytes());
    bytes[ALIGN + 4..HEADER].copy_from_slice(&kind.to_ne_bytes());
    bytes[HEADER..len].copy_from_slice(payload);
    align(len).unwrap_or(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overflow_uses_target_socket_level() -> Result<(), Box<dyn std::error::Error>> {
        let bytes = stamp_cmsg(libc::SOL_SOCKET, libc::SO_RXQ_OVFL, &123_u32.to_ne_bytes())?;
        assert_eq!(parse(&bytes).ok_or("overflow")?.overflow, Some(123));
        Ok(())
    }
    fn stamp_cmsg(
        level: i32,
        kind: i32,
        payload: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut bytes = vec![0; align(HEADER + payload.len()).ok_or("align")?];
        write(&mut bytes, level, kind, payload);
        Ok(bytes)
    }
    fn pair<const N: usize>(a: [u8; N], b: [u8; N]) -> Vec<u8> {
        [a, b].concat()
    }
    #[test]
    fn receive_stamp_32_and_64_bit_layouts() -> Result<(), Box<dyn std::error::Error>> {
        let layouts = [
            pair(7_i32.to_ne_bytes(), 5_i32.to_ne_bytes()),
            pair(7_i64.to_ne_bytes(), 5_i64.to_ne_bytes()),
        ];
        for p in layouts {
            for kind in [35, 64] {
                let bytes = stamp_cmsg(libc::SOL_SOCKET, kind, &p)?;
                assert_eq!(parse(&bytes).ok_or("stamp")?.stamp, Some(7_000_000_005));
            }
        }
        Ok(())
    }
    #[test]
    fn receive_stamp_rejects_bad_fields() -> Result<(), Box<dyn std::error::Error>> {
        let bad = [
            pair((-1_i64).to_ne_bytes(), 5_i64.to_ne_bytes()),
            pair(1_i64.to_ne_bytes(), 1_000_000_000_i64.to_ne_bytes()),
            pair(1_i64.to_ne_bytes(), (-1_i64).to_ne_bytes()),
            pair((-1_i32).to_ne_bytes(), 5_i32.to_ne_bytes()),
            pair(i64::MAX.to_ne_bytes(), 5_i64.to_ne_bytes()),
            vec![0; 12],
        ];
        for p in bad {
            let bytes = stamp_cmsg(libc::SOL_SOCKET, 35, &p)?;
            assert_eq!(parse(&bytes).ok_or("parse")?.stamp, None);
        }
        Ok(())
    }
    #[test]
    fn ancillary_bounds_and_duplicates() -> Result<(), Box<dyn std::error::Error>> {
        let len = align(HEADER + 4).ok_or("align")?;
        let mut bytes = stamp_cmsg(17, 104, &1200_u32.to_ne_bytes())?;
        bytes.resize(2 * len, 0);
        assert_eq!(parse(&bytes[..len]).ok_or("parse")?.segment, Some(1200));
        for n in HEADER..HEADER + 4 {
            assert!(parse(&bytes[..n]).is_none());
        }
        bytes.copy_within(..len, len);
        assert!(parse(&bytes).is_none());
        bytes[..ALIGN].copy_from_slice(&usize::MAX.to_ne_bytes());
        assert!(parse(&bytes).is_none());
        Ok(())
    }
}
