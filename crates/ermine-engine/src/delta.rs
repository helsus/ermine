//! What a new map changed against the running one.
use ermine_control::Snapshot;
use ermine_crypto::keys::ExportableKey;
use std::sync::Arc;

const MAX_PATHS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Delta {
    Same,
    Paths(Vec<usize>),
    Full,
}

// `plain` must hold for `old`: with the same keys in the same places, it then holds for `new`.
pub(crate) fn delta(old: &Snapshot, new: &Snapshot) -> Delta {
    let same_identity = Arc::ptr_eq(&old.identity, &new.identity)
        || (old.identity.private_key().bytes() == new.identity.private_key().bytes()
            && old.identity.disco_key().public() == new.identity.disco_key().public());
    if !same_identity
        || old.addresses != new.addresses
        || old.expires_at != new.expires_at
        || !(Arc::ptr_eq(&old.filter, &new.filter) || old.filter == new.filter)
        || !(Arc::ptr_eq(&old.derp_map, &new.derp_map) || old.derp_map == new.derp_map)
        || old.tka != new.tka
        || old.self_node != new.self_node
        || old.peers.len() != new.peers.len()
    {
        return Delta::Full;
    }
    let mut moved = Vec::new();
    let shared = old.peers.shared().iter().zip(new.peers.shared());
    for (i, (a, b)) in shared.enumerate() {
        if Arc::ptr_eq(a, b) || a == b {
            continue;
        }
        if a.id != b.id || a.public_key != b.public_key || moved.len() == MAX_PATHS {
            return Delta::Full;
        }
        let mut rest = (**b).clone();
        rest.endpoints.clone_from(&a.endpoints);
        rest.home_derp = a.home_derp;
        if rest != **a {
            return Delta::Full;
        }
        moved.push(i);
    }
    if moved.is_empty() {
        Delta::Same
    } else {
        Delta::Paths(moved)
    }
}
