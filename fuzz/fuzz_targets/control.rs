#![no_main]
#![forbid(unsafe_code)]

use ermine_control::netmap;
use ermine_crypto::keys;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

fn nodes<'a>(value: &'a serde_json::Value, field: &str) -> Vec<&'a serde_json::Value> {
    match value.get(field) {
        Some(serde_json::Value::Array(nodes)) => nodes.iter().collect(),
        Some(node) if !node.is_null() => vec![node],
        _ => vec![],
    }
}

fn flag(node: &serde_json::Value, name: &str) -> Option<bool> {
    node.get(name).and_then(serde_json::Value::as_bool)
}

fn restrictions(node: &serde_json::Value) -> [bool; 3] {
    [
        // Only an explicit false hides a peer; Tailscale SaaS omits the field.
        flag(node, "MachineAuthorized") != Some(false),
        flag(node, "Expired") == Some(true),
        flag(node, "UnsignedPeerAPIOnly") == Some(true),
    ]
}

fuzz_target!(|data: &[u8]| {
    let identity = Arc::new(netmap::Identity::new(
        keys::Export::<keys::NodePrivateKey>::from_bytes([3; 32]).import(),
        keys::Export::<keys::DiscoKeyPair>::from_bytes([4; 32]).import(),
    ));
    let public = identity.private_key().public_key();
    let initial = serde_json::to_vec(&serde_json::json!({
        "Node":{"ID":1,"MachineAuthorized":true,"Key":public,"Addresses":["100.64.0.1/32"]},
        "Peers":[{"ID":2,"MachineAuthorized":true,"Addresses":["100.64.0.2/32"]}]
    }))
    .unwrap();
    let (mut map, _) = netmap::Netmap::default().apply(&initial, public).unwrap();
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) else {
        let _ = map.apply(data, public);
        return;
    };
    let frames = value
        .as_array()
        .map_or_else(|| vec![&value], |v| v.iter().take(32).collect());
    let mut expected = BTreeMap::from([(2, [true, false, false])]);
    for value in frames {
        let frame = serde_json::to_vec(value).unwrap();
        let Ok((next, _)) = map.apply(&frame, public) else {
            return;
        };
        map = next;
        for node in nodes(value, "Node") {
            assert_eq!(flag(node, "MachineAuthorized"), Some(true));
            assert_ne!(flag(node, "Expired"), Some(true));
            assert_ne!(flag(node, "IsJailed"), Some(true));
        }
        let full = value.get("Peers").is_some_and(|v| !v.is_null());
        if full {
            expected.clear();
        } else {
            for id in nodes(value, "PeersRemoved")
                .iter()
                .filter_map(|v| v.as_i64())
            {
                expected.remove(&id);
            }
        }
        for node in nodes(value, if full { "Peers" } else { "PeersChanged" }) {
            expected.insert(
                node.get("ID").and_then(|v| v.as_i64()).unwrap_or(0),
                restrictions(node),
            );
        }
        // Patches apply after Peers or PeersChanged; unknown peers are skipped.
        {
            let patches: BTreeMap<_, _> = nodes(value, "PeersChangedPatch")
                .into_iter()
                .map(|patch| {
                    (
                        patch.get("NodeID").and_then(|v| v.as_i64()).unwrap_or(0),
                        patch,
                    )
                })
                .collect();
            for (id, patch) in patches {
                let Some(state) = expected.get_mut(&id) else {
                    continue;
                };
                for (i, name) in ["MachineAuthorized", "Expired"].iter().enumerate() {
                    if let Some(value) = flag(patch, name) {
                        state[i] = value;
                    }
                }
            }
        }
        let locked = map.tka_info().is_some_and(|info| !info.disabled);
        let Ok(Some(snapshot)) = map.snapshot(Arc::clone(&identity), SystemTime::UNIX_EPOCH) else {
            return;
        };
        if locked {
            assert!(snapshot.peers.is_empty());
        }
        for peer in snapshot.peers.iter() {
            assert_eq!(expected[&peer.id], [true, false, false]);
        }
    }
});
