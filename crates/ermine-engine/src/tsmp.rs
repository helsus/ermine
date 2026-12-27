//! TSMP ping/pong inside the tunnel (IP protocol 99), as tailscale's
//! net/packet/tsmp.go: request `'p'` + 8 data bytes, pong `'o'` + the same
//! data + a big-endian peer API port. The advertisement `'a'` + a disco key names the
//! process that holds the session.
use ermine_io::tun::offload::checksum;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ermine_wg::{Clock, TunnResult};
use ipnet::IpNet;

use super::{Engine, Peer, table::Table};
use ermine_crypto::keys::{DiscoPublicKey, ExportableKey, NodePublicKey};
use ermine_disco::discovery::Send;

pub(super) const PROTO: u8 = 99;
const PING: u8 = b'p';
const PONG: u8 = b'o';
pub(super) const ADVERTISEMENT: u8 = b'a';
pub(super) const MAX_LEN: usize = 40 + 11;
pub(super) const ADVERTISEMENT_MAX: usize = 40 + 1 + 32;
const OUTSTANDING: usize = 8;

#[derive(Debug, Default)]
pub(super) struct Pings(Vec<([u8; 8], Instant, Option<Duration>)>);

impl Pings {
    fn sent(&mut self, data: [u8; 8], now: Instant) {
        self.0.retain(|p| p.0 != data);
        if self.0.len() >= OUTSTANDING {
            self.0.remove(0);
        }
        self.0.push((data, now, None));
    }
    fn pong(&mut self, data: &[u8], now: Instant) {
        if let Some(p) = self.0.iter_mut().find(|p| p.0 == data && p.2.is_none()) {
            p.2 = Some(now.saturating_duration_since(p.1));
        }
    }
    pub(super) fn result(&mut self, data: [u8; 8], forget: bool) -> Option<Duration> {
        let at = self.0.iter().position(|p| p.0 == data)?;
        let rtt = self.0[at].2;
        if forget || rtt.is_some() {
            self.0.remove(at);
        }
        rtt
    }
}

fn header(src: IpAddr, dst: IpAddr, id: u32, len: usize, out: &mut [u8]) -> Option<usize> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = u16::try_from(20 + len).ok()?;
            let h = out.get_mut(..20)?;
            h.fill(0);
            h[0] = 0x45;
            h[2..4].copy_from_slice(&total.to_be_bytes());
            h[4..6].copy_from_slice(&u16::try_from(id & 0xffff).ok()?.to_be_bytes());
            h[8] = 64;
            h[9] = PROTO;
            h[12..16].copy_from_slice(&src.octets());
            h[16..20].copy_from_slice(&dst.octets());
            let sum = checksum(h);
            h[10..12].copy_from_slice(&sum.to_be_bytes());
            Some(20)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let h = out.get_mut(..40)?;
            h[..4].copy_from_slice(&(id & 0x000f_ffff).to_be_bytes());
            h[0] = 0x60;
            h[4..6].copy_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
            h[6] = PROTO;
            h[7] = 64;
            h[8..24].copy_from_slice(&src.octets());
            h[24..40].copy_from_slice(&dst.octets());
            Some(40)
        }
        _ => None,
    }
}

pub(super) fn message(
    src: IpAddr,
    dst: IpAddr,
    kind: u8,
    data: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let len = 1 + data.len();
    let at = header(src, dst, 0, len, out)?;
    let body = out.get_mut(at..at + len)?;
    body[0] = kind;
    body[1..].copy_from_slice(data);
    Some(at + len)
}

fn pong(ping: &[u8], out: &mut [u8]) -> Option<usize> {
    let (src, dst, id) = match ping.first()? >> 4 {
        4 => {
            let src: [u8; 4] = ping.get(12..16)?.try_into().ok()?;
            let dst: [u8; 4] = ping.get(16..20)?.try_into().ok()?;
            let id = !u16::from_be_bytes([ping[4], ping[5]]);
            (IpAddr::from(dst), IpAddr::from(src), u32::from(id))
        }
        6 => {
            let src: [u8; 16] = ping.get(8..24)?.try_into().ok()?;
            let dst: [u8; 16] = ping.get(24..40)?.try_into().ok()?;
            let label = u32::from_be_bytes(ping.get(..4)?.try_into().ok()?);
            (IpAddr::from(dst), IpAddr::from(src), !label & 0x000f_ffff)
        }
        _ => return None,
    };
    let data = payload(ping)?.get(1..9)?;
    let n = header(src, dst, id, 11, out)?;
    let body = out.get_mut(n..n + 11)?;
    body[0] = PONG;
    body[1..9].copy_from_slice(data);
    let (v4, v6) = ermine_dns::peer_ports();
    let port = if src.is_ipv4() { v4 } else { v6 };
    body[9..11].copy_from_slice(&port.to_be_bytes());
    Some(n + 11)
}

fn payload(packet: &[u8]) -> Option<&[u8]> {
    let at = match packet.first()? >> 4 {
        4 => usize::from(packet[0] & 15) * 4,
        6 => 40,
        _ => return None,
    };
    packet.get(at..)
}

/// Takes a decrypted TSMP packet from `key` before the packet filter, as tstun does. Answers pings
/// and records pongs. Returns the sealed pong to send, if any.
#[cold]
#[allow(clippy::too_many_arguments)] // Disjoint engine fields borrowed beside the peer.
pub(super) fn receive<'o>(
    packet: &[u8],
    src: IpAddr,
    dst: IpAddr,
    key: NodePublicKey,
    (ownership, addresses): (&Table, &[IpNet]),
    peer: &mut Peer,
    pings: &mut Pings,
    out: &'o mut [u8],
) -> Option<&'o [u8]> {
    let mut reply = [0; MAX_LEN];
    let n = receive_plain(
        packet,
        src,
        dst,
        key,
        (ownership, addresses),
        pings,
        &mut peer.advertised,
        &mut reply,
    )?;
    peer.alias_out(&mut reply[..n]);
    match peer.tunnel.encapsulate(Clock::now(), &reply[..n], out) {
        TunnResult::WriteToNetwork(sealed) => Some(sealed),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn receive_plain(
    packet: &[u8],
    src: IpAddr,
    dst: IpAddr,
    key: NodePublicKey,
    (ownership, addresses): (&Table, &[IpNet]),
    pings: &mut Pings,
    advertised: &mut Option<DiscoPublicKey>,
    out: &mut [u8],
) -> Option<usize> {
    if ownership.peer(&src) != Some(key) || !addresses.iter().any(|net| net.addr() == dst) {
        return None;
    }
    let body = payload(packet)?;
    match *body.first()? {
        PONG if body.len() >= 9 => {
            pings.pong(&body[1..9], Instant::now());
            None
        }
        PING if body.len() >= 9 => pong(packet, out),
        // Only for `apply_peers`: the key in use comes from the netmap.
        ADVERTISEMENT => {
            if let Some(&disco) = body[1..].first_chunk() {
                *advertised = Some(DiscoPublicKey::from_bytes(disco));
            }
            None
        }
        _ => None,
    }
}

/// Without a session this only starts a handshake and returns false; the caller retries.
#[cold]
pub(super) fn ping(
    e: &mut Engine,
    key: &NodePublicKey,
    (src, dst): (IpAddr, IpAddr),
    data: [u8; 8],
    send: &mut Send<'_>,
) -> bool {
    let home = e.discovery.derp_home(key);
    let Some(peer) = e.peers.get_mut(key) else {
        return false;
    };
    let mut packet = [0; MAX_LEN];
    let Some(len) = message(src, dst, PING, &data, &mut packet) else {
        return false;
    };
    peer.alias_out(&mut packet[..len]);
    let mut out = [0; 1500];
    let clock = Clock::now();
    let live = peer.tunnel.transport_sender_ref_at(clock).is_some();
    let sealed = if live {
        peer.tunnel.encapsulate(clock, &packet[..len], &mut out)
    } else {
        peer.tunnel
            .format_handshake_initiation(clock, &mut out, false)
    };
    if let TunnResult::WriteToNetwork(bytes) = sealed {
        // Like data: the send path, else DERP home and every endpoint.
        let to = peer.roaming.unwrap_or(ermine_derp::synthetic(home));
        send(key, bytes, to);
        if peer.roaming.is_none() {
            for &endpoint in &peer.endpoints {
                send(key, bytes, endpoint);
            }
        }
    }
    if live {
        e.tsmp.sent(data, Instant::now());
    }
    live
}

pub(super) fn source(addresses: &[IpNet], dst: IpAddr) -> Option<IpAddr> {
    addresses
        .iter()
        .map(IpNet::addr)
        .find(|a| a.is_ipv4() == dst.is_ipv4())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::node;

    #[test]
    fn wire_format_matches_tsmp_go() -> Result<(), Box<dyn std::error::Error>> {
        let (a, b): (IpAddr, IpAddr) = ("100.64.0.1".parse()?, "100.64.0.2".parse()?);
        let mut ping = [0; MAX_LEN];
        let n = message(a, b, PING, &[1, 2, 3, 4, 5, 6, 7, 8], &mut ping).ok_or("ping")?;
        assert_eq!(
            ping[..n],
            [
                0x45, 0, 0, 29, 0, 0, 0, 0, 64, 99, 0xb1, 0xfb, 100, 64, 0, 1, 100, 64, 0, 2, b'p',
                1, 2, 3, 4, 5, 6, 7, 8
            ]
        );
        let parsed = ermine_io::packet::Packet::parse(&ping[..n]).ok_or("parse")?;
        assert_eq!((parsed.proto, parsed.src, parsed.dst), (PROTO, a, b));
        let mut reply = [0; MAX_LEN];
        let m = pong(&ping[..n], &mut reply).ok_or("pong")?;
        assert_eq!(m, 31);
        assert_eq!(&reply[12..20], &[100, 64, 0, 2, 100, 64, 0, 1]);
        assert_eq!(&reply[4..6], &[0xff, 0xff]);
        assert_eq!(checksum(&reply[..20]), 0);
        assert_eq!(&reply[20..31], &[b'o', 1, 2, 3, 4, 5, 6, 7, 8, 0, 0]);
        let (a6, b6): (IpAddr, IpAddr) =
            ("fd7a:115c:a1e0::1".parse()?, "fd7a:115c:a1e0::2".parse()?);
        let n = message(a6, b6, PING, &[9; 8], &mut ping).ok_or("ping6")?;
        assert_eq!((n, ping[0], ping[6], ping[7]), (49, 0x60, PROTO, 64));
        let m = pong(&ping[..n], &mut reply).ok_or("pong6")?;
        assert_eq!(&reply[1..4], &[0x0f, 0xff, 0xff]);
        assert_eq!(&reply[8..24], &ping[24..40]);
        assert_eq!(reply[40..m], [b'o', 9, 9, 9, 9, 9, 9, 9, 9, 0, 0]);
        // An open peer API: the port of the family.
        ermine_dns::set_peer_ports(0x9c40, 0x9c41);
        pong(&ping[..n], &mut reply).ok_or("pong6")?;
        assert_eq!(reply[49..m], [0x9c, 0x41]);
        let n = message(a, b, PING, &[1; 8], &mut ping).ok_or("ping")?;
        let m = pong(&ping[..n], &mut reply).ok_or("pong")?;
        assert_eq!(reply[29..m], [0x9c, 0x40]);
        Ok(())
    }

    fn peer(tunnel: ermine_wg::Tunn) -> Result<Peer, Box<dyn std::error::Error>> {
        Ok(Peer {
            roaming: Some("192.0.2.2:41641".parse()?),
            pinned: true,
            ..Peer::new(super::super::PeerIndex::new(1).ok_or("index")?, tunnel)
        })
    }

    #[test]
    fn ping_through_the_tunnel_is_answered_and_timed() -> Result<(), Box<dyn std::error::Error>> {
        let (ta, mut tb) = ermine_io::pipeline::tests::pair()?;
        let (a_key, b_key) = (node([1; 32]), node([2; 32]));
        let (a_ip, b_ip): (IpAddr, IpAddr) = ("100.64.0.1".parse()?, "100.64.0.2".parse()?);
        let mut a = Engine::new(crate::tests::test_identity());
        a.addresses.push(a_ip.into());
        a.ownership.insert(b_ip, b_key);
        a.peers.insert(b_key, peer(ta)?);
        let mut wire = Vec::new();
        let sent = ping(&mut a, &b_key, (a_ip, b_ip), [7; 8], &mut |_, bytes, to| {
            wire.push((bytes.to_vec(), to));
        });
        assert!(sent);
        assert_eq!(wire.len(), 1);
        let mut plain = [0; 256];
        let TunnResult::WriteToTunnel(packet) = tb.decapsulate(
            Clock::now(),
            &mut ermine_io::pipeline::tests::limiter(),
            None,
            &wire[0].0,
            &mut plain,
        ) else {
            return Err("decrypt at B".into());
        };
        let packet = packet.to_vec();
        let mut b_owner = Table::new(Vec::new());
        b_owner.insert(a_ip, a_key);
        let b_addresses: Vec<IpNet> = vec![b_ip.into()];
        let mut b_peer = peer(tb)?;
        let mut b_pings = Pings::default();
        let mut out = [0; 256];
        let spoof = receive(
            &packet,
            "100.64.0.9".parse()?,
            b_ip,
            a_key,
            (&b_owner, &b_addresses),
            &mut b_peer,
            &mut b_pings,
            &mut out,
        );
        assert!(spoof.is_none());
        let sealed = receive(
            &packet,
            a_ip,
            b_ip,
            a_key,
            (&b_owner, &b_addresses),
            &mut b_peer,
            &mut b_pings,
            &mut out,
        )
        .ok_or("no pong")?
        .to_vec();
        let a_peer = a.peers.get_mut(&b_key).ok_or("peer")?;
        let TunnResult::WriteToTunnel(pong) = a_peer.tunnel.decapsulate(
            Clock::now(),
            &mut ermine_io::pipeline::tests::limiter(),
            None,
            &sealed,
            &mut plain,
        ) else {
            return Err("decrypt at A".into());
        };
        let pong = pong.to_vec();
        let a_peer = a.peers.get_mut(&b_key).ok_or("peer")?;
        assert!(
            receive(
                &pong,
                b_ip,
                a_ip,
                b_key,
                (&a.ownership, &a.addresses),
                a_peer,
                &mut a.tsmp,
                &mut out,
            )
            .is_none()
        );
        assert!(a.tsmp.result([7; 8], false).is_some());
        Ok(())
    }

    #[test]
    fn advertisement_wire_format_matches_tsmp_go() -> Result<(), Box<dyn std::error::Error>> {
        let (a, b): (IpAddr, IpAddr) = ("100.64.0.1".parse()?, "100.64.0.2".parse()?);
        let mut out = [0; ADVERTISEMENT_MAX];
        let n = message(a, b, ADVERTISEMENT, &[0x5a; 32], &mut out).ok_or("advertisement")?;
        assert_eq!((n, out[0], out[3], out[9]), (53, 0x45, 53, PROTO));
        assert_eq!(checksum(&out[..20]), 0);
        assert_eq!(&out[12..20], &[100, 64, 0, 1, 100, 64, 0, 2]);
        assert_eq!((out[20], out[21..n].to_vec()), (b'a', vec![0x5a; 32]));
        let parsed = ermine_io::packet::Packet::parse(&out[..n]).ok_or("parse")?;
        assert_eq!((parsed.proto, parsed.src, parsed.dst), (PROTO, a, b));
        let (a6, b6): (IpAddr, IpAddr) =
            ("fd7a:115c:a1e0::1".parse()?, "fd7a:115c:a1e0::2".parse()?);
        let n = message(a6, b6, ADVERTISEMENT, &[1; 32], &mut out).ok_or("v6")?;
        assert_eq!((n, out[0] >> 4, out[6], out[40]), (73, 6, PROTO, b'a'));
        let key = node([3; 32]);
        let mut owner = Table::new(Vec::new());
        owner.insert(a6, key);
        let addresses: Vec<IpNet> = vec![b6.into()];
        let mut reply = [0; MAX_LEN];
        for (sender, expected) in [
            (key, Some(DiscoPublicKey::from_bytes([1; 32]))),
            (node([4; 32]), None),
        ] {
            let mut advertised = None;
            let got = receive_plain(
                &out[..n],
                a6,
                b6,
                sender,
                (&owner, &addresses),
                &mut Pings::default(),
                &mut advertised,
                &mut reply,
            );
            assert!(got.is_none());
            assert_eq!(advertised, expected);
        }
        Ok(())
    }

    #[test]
    fn pings_match_their_pongs() {
        let now = Instant::now();
        let mut pings = Pings::default();
        pings.sent([1; 8], now);
        assert_eq!(pings.result([1; 8], false), None);
        pings.pong(&[2; 8], now);
        pings.pong(&[1; 8], now + Duration::from_millis(3));
        assert_eq!(pings.result([1; 8], false), Some(Duration::from_millis(3)));
        assert_eq!(pings.result([1; 8], false), None);
        for i in 0..=OUTSTANDING {
            pings.sent([u8::try_from(i).unwrap_or(0); 8], now);
        }
        assert_eq!(pings.0.len(), OUTSTANDING);
    }
}
