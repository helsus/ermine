//! Which peers get hybrid handshakes, and what status says about it.
use ermine_control::HybridSupport;
use ermine_core::settings::Pqc;
use ermine_wg::WireGuardError;
use ermine_wg::pq::{Hybrid, Keyed};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqKind {
    Hybrid,
    Classical,
    Blocked,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Peer {
    mode: Hybrid,
    support: HybridSupport,
    refused: bool,
}

impl Peer {
    pub(crate) fn set(&mut self, mode: Hybrid, support: HybridSupport) {
        (self.mode, self.support) = (mode, support);
    }

    pub(crate) fn note(&mut self, error: WireGuardError) {
        self.refused |= error == WireGuardError::ClassicalRefused;
    }

    pub(crate) fn established(&mut self) {
        self.refused = false;
    }

    pub(crate) fn status(self, keyed: Option<Keyed>) -> Pq {
        match (self.mode, keyed) {
            (_, Some(Keyed::Hybrid)) => Pq::Hybrid,
            (_, Some(Keyed::Classical)) => Pq::Classical(self.support),
            (Hybrid::Require, None) => match (self.refused, self.support) {
                (true, _) => Pq::Sent,
                (_, HybridSupport::Yes | HybridSupport::Unknown) => Pq::None,
                (_, support) => Pq::Blocked(support),
            },
            _ => Pq::None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Pq {
    #[default]
    None,
    Hybrid,
    Classical(HybridSupport),
    Blocked(HybridSupport),
    Sent,
}

impl Pq {
    pub fn kind(self) -> Option<PqKind> {
        Some(match self {
            Self::None => return None,
            Self::Hybrid => PqKind::Hybrid,
            Self::Classical(_) => PqKind::Classical,
            Self::Blocked(_) | Self::Sent => PqKind::Blocked,
        })
    }
}

impl fmt::Display for Pq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => Ok(()),
            Self::Hybrid => f.write_str("hybrid"),
            Self::Classical(HybridSupport::Yes | HybridSupport::Unknown) => {
                f.write_str("classical")
            }
            Self::Classical(why) => write!(f, "classical ({})", Why(*why)),
            Self::Blocked(why) => write!(f, "blocked: peer is classical ({})", Why(*why)),
            Self::Sent => f.write_str("blocked: peer sent a classical handshake"),
        }
    }
}

pub(crate) struct Why(pub(crate) HybridSupport);

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            HybridSupport::Cap(cap) => write!(f, "cap {cap}"),
            HybridSupport::Version => f.write_str("older than 1.105"),
            HybridSupport::Disabled => f.write_str("disabled by control"),
            HybridSupport::Yes | HybridSupport::Unknown => f.write_str("supported"),
        }
    }
}

pub(crate) fn unmatched<'a>(
    required: &[String],
    peers: impl IntoIterator<Item = &'a ermine_control::Peer> + Copy,
) -> Vec<String> {
    required
        .iter()
        .filter(|w| !peers.into_iter().any(|p| named(w, p)))
        .cloned()
        .collect()
}

pub(crate) fn wanted(all: Pqc, required: &[String], peer: &ermine_control::Peer) -> Hybrid {
    if all == Pqc::Require || required.iter().any(|w| named(w, peer)) {
        Hybrid::Require
    } else if peer.hybrid == HybridSupport::Yes {
        Hybrid::Use
    } else {
        Hybrid::Answer
    }
}

fn named(wanted: &str, peer: &ermine_control::Peer) -> bool {
    let name = peer.name.trim_end_matches('.');
    let label = name.split('.').next().unwrap_or_default();
    (!name.is_empty() && wanted.eq_ignore_ascii_case(name))
        || (!label.is_empty() && wanted.eq_ignore_ascii_case(label))
        || wanted == peer.public_key.to_string()
        || wanted
            .parse()
            .is_ok_and(|ip: std::net::IpAddr| peer.addresses.iter().any(|n| n.addr() == ip))
}

#[cfg(test)]
mod tests {
    use super::*;
    use HybridSupport::{Cap, Disabled, Unknown, Version, Yes};
    use ermine_crypto::keys::{Export, NodePublicKey};

    fn peer(name: &str, hybrid: HybridSupport) -> ermine_control::Peer {
        ermine_control::Peer {
            addresses: "100.64.0.9/32".parse().into_iter().collect(),
            hybrid,
            public_key: Export::<NodePublicKey>::from_bytes([7; 32]).import(),
            name: name.into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_peer_is_required_by_name_address_or_key() {
        let p = peer("Host.example.test.", Cap(148));
        let key = p.public_key.to_string();
        for (text, named) in [
            ("host", true),
            ("HOST.example.test", true),
            ("100.64.0.9", true),
            (key.as_str(), true),
            ("moo", false),
            ("10.0.0.0", false),
            ("", false),
        ] {
            let list = [text.to_owned()];
            let want = if named {
                Hybrid::Require
            } else {
                Hybrid::Answer
            };
            assert_eq!(wanted(Pqc::Auto, &list, &p), want, "{text}");
            let others = [peer("x", Yes), peer("host.example.test.", Yes)];
            assert_eq!(unmatched(&list, &others).is_empty(), named);
        }
        let nameless = wanted(Pqc::Auto, &[String::new()], &peer("", Yes));
        assert_eq!(nameless, Hybrid::Use);
    }

    #[test]
    fn the_map_decides_in_auto_only() {
        for support in [Unknown, Yes, Cap(151), Version, Disabled] {
            let p = peer("a", support);
            let auto = if support == Yes {
                Hybrid::Use
            } else {
                Hybrid::Answer
            };
            assert_eq!(wanted(Pqc::Auto, &[], &p), auto);
            assert_eq!(wanted(Pqc::Require, &[], &p), Hybrid::Require);
        }
    }

    #[test]
    fn status_lines() {
        let (hybrid, classical) = (Some(Keyed::Hybrid), Some(Keyed::Classical));
        for (mode, support, keyed, refused, want) in [
            (Hybrid::Use, Yes, hybrid, false, "hybrid"),
            (Hybrid::Use, Yes, classical, false, "classical"),
            (
                Hybrid::Answer,
                Cap(148),
                classical,
                false,
                "classical (cap 148)",
            ),
            (
                Hybrid::Answer,
                Disabled,
                classical,
                false,
                "classical (disabled by control)",
            ),
            (
                Hybrid::Answer,
                Version,
                classical,
                false,
                "classical (older than 1.105)",
            ),
            (
                Hybrid::Require,
                Cap(148),
                None,
                false,
                "blocked: peer is classical (cap 148)",
            ),
            (
                Hybrid::Require,
                Yes,
                None,
                true,
                "blocked: peer sent a classical handshake",
            ),
            (Hybrid::Require, Yes, None, false, ""),
        ] {
            let mut p = Peer::default();
            p.set(mode, support);
            if refused {
                p.note(WireGuardError::ClassicalRefused);
            }
            assert_eq!(p.status(keyed).to_string(), want);
        }
    }
}
