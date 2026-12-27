//! Which handshakes a peer takes, as control tells it, and what this node claims.

pub const fn capability_version() -> u16 {
    152
}

/// Hostinfo.IPNVersion: the Tailscale release of `capability_version`, so control compares
/// like with like. Change both together.
pub fn ipn_version() -> String {
    format!("1.106.6-ermine.{}", ermine_crypto::release::version())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HybridSupport {
    #[default]
    Unknown,
    Yes,
    Cap(u16),
    Version,
    Disabled,
}

/// The first capability version with hybrid handshakes.
const HYBRID_CAP: i64 = 152;

impl HybridSupport {
    /// As ipnlocal's `peerUsesHybridHandshakes`. Headscale before 0.29.8 sends every peer
    /// with our own capability version, so an old version string overrides it.
    pub(crate) fn of(cap: i64, disabled: bool, old: bool) -> Self {
        if cap < HYBRID_CAP {
            Self::Cap(u16::try_from(cap).unwrap_or(0))
        } else if disabled {
            Self::Disabled
        } else if old {
            Self::Version
        } else {
            Self::Yes
        }
    }
}

pub(crate) const DISABLE: &str = "https://tailscale.com/cap/disable-hybrid-handshakes";

pub(crate) fn older_than_1_105(version: &str) -> bool {
    let mut parts = version.split(['.', '-']).map(str::parse::<u32>);
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) < (1, 105),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_strings() {
        for (version, old) in [
            ("1.104.4-t0b1c2d3e4", true),
            ("1.104.7-ermine.1.0.0", true),
            ("1.98", true),
            ("0.200.1", true),
            ("1.105.12-pre", false),
            ("1.106.3", false),
            ("1.106.3-ermine.1.0.0", false),
            ("1.106.4", false),
            ("2.0.0", false),
            ("", false),
            ("1", false),
            ("date.20261203", false),
            ("v1.104.4", false),
            ("1.-5", false),
        ] {
            assert_eq!(older_than_1_105(version), old, "{version}");
        }
    }

    #[test]
    fn what_this_node_claims() {
        assert_eq!(capability_version(), 152);
        assert!(ipn_version().starts_with("1.106.6-ermine."));
        assert!(!older_than_1_105(&ipn_version()));
    }

    #[test]
    fn support_follows_the_map() {
        use HybridSupport as S;
        assert_eq!(S::of(152, false, false), S::Yes);
        assert_eq!(S::of(200, false, false), S::Yes);
        assert_eq!(S::of(151, false, false), S::Cap(151));
        assert_eq!(S::of(0, true, true), S::Cap(0));
        assert_eq!(S::of(-4, false, false), S::Cap(0));
        assert_eq!(S::of(152, true, true), S::Disabled);
        assert_eq!(S::of(152, false, true), S::Version);
    }
}
