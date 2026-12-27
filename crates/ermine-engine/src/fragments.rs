//! IP fragments from an exit. A later fragment has no ports to match a flow by, so it goes
//! where the first fragment of its datagram went, and nowhere without one.
use ermine_io::packet::{LATER_FRAGMENT, Packet};
use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::time::{Duration, Instant};

// Datagrams in flight per exit device: past this, the oldest loses its later fragments.
const MAX: usize = 64;
// As long as Linux waits for the rest of an IPv4 datagram.
const KEPT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Datagram {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    id: u32,
}

#[derive(Default)]
pub(crate) struct Fragments {
    open: VecDeque<(Datagram, Instant)>,
    ids: RandomState,
}

// The datagram that `bytes` is a fragment of. An IPv6 fragment header must be the only extension
// header: another could hide a second fragment header.
fn datagram(packet: &Packet, bytes: &[u8]) -> Option<Datagram> {
    let (proto, id) = match packet.src {
        IpAddr::V4(_) => (
            *bytes.get(9)?,
            u32::from(u16::from_be_bytes([*bytes.get(4)?, *bytes.get(5)?])),
        ),
        IpAddr::V6(_) => {
            let header = bytes.get(40..48)?;
            if bytes[6] != 44 || !matches!(header[0], 6 | 17 | 58) {
                return None;
            }
            let id = [header[4], header[5], header[6], header[7]];
            (0, u32::from_be_bytes(id))
        }
    };
    Some(Datagram {
        src: packet.src,
        dst: packet.dst,
        proto,
        id,
    })
}

impl Fragments {
    pub(crate) fn clear(&mut self) {
        self.open.clear();
    }

    /// Lets later fragments follow a first one whose flow passed. False when malformed.
    pub(crate) fn open(&mut self, packet: &Packet, bytes: &[u8], now: Instant) -> bool {
        let Some(datagram) = datagram(packet, bytes) else {
            return false;
        };
        self.open
            .retain(|(d, at)| *d != datagram && now.saturating_duration_since(*at) < KEPT);
        if self.open.len() >= MAX {
            self.open.pop_front();
        }
        self.open.push_back((datagram, now));
        true
    }

    pub(crate) fn continues(&self, packet: &Packet, bytes: &[u8], now: Instant) -> bool {
        packet.proto == LATER_FRAGMENT
            && datagram(packet, bytes).is_some_and(|datagram| {
                self.open
                    .iter()
                    .any(|(d, at)| *d == datagram && now.saturating_duration_since(*at) < KEPT)
            })
    }

    /// Gives an IPv6 fragment an ID of this device's own. Every device receives at the node's
    /// one IPv6 address, and the kernel joins fragments by addresses and ID: this way no other
    /// peer can name a datagram of this exit. IPv4 devices have an address each.
    pub(crate) fn rename(&self, packet: &Packet, bytes: &mut [u8]) {
        if packet.src.is_ipv6()
            && let Some(datagram) = datagram(packet, bytes)
            && let Some(field) = bytes.get_mut(44..48)
        {
            let key = (datagram.src, datagram.dst, datagram.id);
            let [a, b, c, d, ..] = self.ids.hash_one(key).to_le_bytes();
            field.copy_from_slice(&[a, b, c, d]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(v6: bool, id: u8, offset: u16, more: bool) -> Vec<u8> {
        let mut p = if v6 {
            let mut p = vec![0x60, 0, 0, 0, 0, 0, 44, 64];
            p.extend_from_slice(&[0x20; 16]);
            p.extend_from_slice(&[0xfd; 16]);
            p.extend_from_slice(&[17, 0]);
            p.extend_from_slice(&(offset | u16::from(more)).to_be_bytes());
            p.extend_from_slice(&[9, 9, 9, id]);
            p
        } else {
            let field = (offset / 8) | if more { 0x2000 } else { 0 };
            let mut p = vec![0x45, 0, 0, 0, 9, id];
            p.extend_from_slice(&field.to_be_bytes());
            p.extend_from_slice(&[64, 17, 0, 0, 8, 8, 8, 8, 100, 64, 0, 1]);
            p
        };
        p.extend_from_slice(&[0, 53, 0x9c, 0x40, 1, 0, 0, 0]);
        p.resize(p.len() + 72, 7);
        let total = u16::try_from(p.len()).unwrap_or(0);
        if v6 {
            p[4..6].copy_from_slice(&(total - 40).to_be_bytes());
        } else {
            p[2..4].copy_from_slice(&total.to_be_bytes());
        }
        p
    }
    fn parsed(bytes: &[u8]) -> Packet {
        Packet::parse(bytes).expect("packet")
    }

    #[test]
    fn later_fragments_need_their_first() {
        for v6 in [false, true] {
            let now = Instant::now();
            let mut f = Fragments::default();
            let first = fragment(v6, 1, 0, true);
            let later = fragment(v6, 1, 80, false);
            let other = fragment(v6, 2, 80, false);
            assert!(!f.continues(&parsed(&later), &later, now));
            assert!(f.open(&parsed(&first), &first, now));
            assert!(f.continues(&parsed(&later), &later, now));
            assert!(!f.continues(&parsed(&other), &other, now));
            assert!(!f.continues(&parsed(&first), &first, now));
            assert!(!f.continues(&parsed(&later), &later, now + KEPT));
            f.clear();
            assert!(!f.continues(&parsed(&later), &later, now));
        }
    }

    #[test]
    fn the_list_is_bounded_and_keeps_the_newest() {
        let now = Instant::now();
        let mut f = Fragments::default();
        for id in 0..200 {
            let first = fragment(false, id, 0, true);
            assert!(f.open(&parsed(&first), &first, now));
            assert!(f.open(&parsed(&first), &first, now));
        }
        assert_eq!(f.open.len(), MAX);
        let (old, new) = (
            fragment(false, 0, 80, false),
            fragment(false, 199, 80, false),
        );
        assert!(!f.continues(&parsed(&old), &old, now));
        assert!(f.continues(&parsed(&new), &new, now));
        let first = fragment(false, 0, 0, true);
        assert!(f.open(&parsed(&first), &first, now + KEPT));
        assert_eq!(f.open.len(), 1);
    }

    #[test]
    fn ipv6_ids_are_renamed_alike_within_a_device_only() {
        let (a, b) = (Fragments::default(), Fragments::default());
        let id = |f: &Fragments, mut p: Vec<u8>| {
            let packet = parsed(&p);
            let before = p.clone();
            f.rename(&packet, &mut p);
            assert_eq!(p[..44], before[..44]);
            assert_eq!(p[48..], before[48..]);
            p[44..48].to_vec()
        };
        let (first, later) = (fragment(true, 1, 0, true), fragment(true, 1, 80, false));
        assert_eq!(id(&a, first), id(&a, later));
        // Four draws: one equal pair by chance is possible, all of them are not.
        assert!(
            (0..4)
                .any(|n| id(&a, fragment(true, n, 0, true)) != id(&b, fragment(true, n, 0, true)))
        );
        let mut four = fragment(false, 1, 0, true);
        let packet = parsed(&four);
        a.rename(&packet, &mut four);
        assert_eq!(four, fragment(false, 1, 0, true));
    }

    #[test]
    fn an_ipv6_chain_around_the_fragment_header_is_refused() {
        let now = Instant::now();
        let mut f = Fragments::default();
        let mut nested = fragment(true, 1, 0, true);
        let packet = parsed(&nested);
        nested[40] = 44;
        assert!(!f.open(&packet, &nested, now));
        let mut ahead = fragment(true, 1, 0, true);
        ahead[6] = 60;
        assert!(!f.open(&packet, &ahead, now));
        assert!(!f.open(&packet, &ahead[..45], now));
    }
}
