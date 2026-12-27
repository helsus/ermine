//! Vectors: byte layouts from Go's `tka/aum_test.go` `TestSerialization`, the
//! real genesis AUM from `TestDeserializeExistingAUMs`, and chains signed
//! here with seeded Ed25519 keys following the Go construction rules.
use super::aum::{self, Aum, NodeKeySignature, Signature, WireKey, WireState};
use super::*;
use base64::Engine as _;
use ermine_crypto::ed25519::{TestKeyPair as Ed25519KeyPair, TestKeyPairExt as _};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn signer(seed: u8) -> Result<Ed25519KeyPair, Box<dyn std::error::Error>> {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).map_err(|e| e.to_string().into())
}
fn public(pair: &Ed25519KeyPair) -> Vec<u8> {
    pair.public_key().as_ref().to_vec()
}
fn sign_aum(aum: &mut Aum, pair: &Ed25519KeyPair) {
    let hash = aum.sig_hash();
    aum.signatures.push(Signature {
        key_id: Some(public(pair)),
        signature: Some(pair.sign(&hash).as_ref().to_vec()),
    });
}
fn key(pair: &Ed25519KeyPair, votes: u64) -> WireKey {
    WireKey {
        kind: 1,
        votes,
        public: Some(public(pair)),
        meta: None,
    }
}
fn node(seed: u8) -> NodePublicKey {
    ermine_crypto::keys::NodePrivateKey::from_bytes([seed; 32]).public_key()
}

#[test]
fn go_serialization_fixtures() -> TestResult {
    let mut checkpoint_bytes = vec![
        0xa3, 0x01, 0x05, 0x02, 0x42, 0x01, 0x02, 0x05, 0xa3, 0x01, 0x58, 0x20,
    ];
    checkpoint_bytes.extend_from_slice(&[0; 32]);
    checkpoint_bytes.extend_from_slice(&[
        0x02, 0xf6, 0x03, 0x81, 0xa3, 0x01, 0x01, 0x02, 0x00, 0x03, 0x42, 0x05, 0x06,
    ]);
    let cases = [
        (
            Aum {
                kind: aum::ADD_KEY,
                key: Some(WireKey::default()),
                ..Aum::default()
            },
            vec![
                0xa3, 0x01, 0x01, 0x02, 0xf6, 0x03, 0xa3, 0x01, 0x00, 0x02, 0x00, 0x03, 0xf6,
            ],
        ),
        (
            Aum {
                kind: aum::REMOVE_KEY,
                key_id: Some(vec![1, 2]),
                ..Aum::default()
            },
            vec![0xa3, 0x01, 0x02, 0x02, 0xf6, 0x04, 0x42, 0x01, 0x02],
        ),
        (
            Aum {
                kind: aum::UPDATE_KEY,
                votes: Some(2),
                key_id: Some(vec![1, 2]),
                meta: Some([("a".to_owned(), "b".to_owned())].into()),
                ..Aum::default()
            },
            vec![
                0xa5, 0x01, 0x04, 0x02, 0xf6, 0x04, 0x42, 0x01, 0x02, 0x06, 0x02, 0x07, 0xa1, 0x61,
                0x61, 0x61, 0x62,
            ],
        ),
        (
            Aum {
                kind: aum::CHECKPOINT,
                prev: Some(vec![1, 2]),
                state: Some(WireState {
                    last: Some([0; 32]),
                    keys: Some(vec![WireKey {
                        kind: 1,
                        public: Some(vec![5, 6]),
                        ..WireKey::default()
                    }]),
                    ..WireState::default()
                }),
                ..Aum::default()
            },
            checkpoint_bytes,
        ),
        (
            Aum {
                kind: aum::ADD_KEY,
                signatures: vec![Signature {
                    key_id: Some(vec![1]),
                    signature: None,
                }],
                ..Aum::default()
            },
            vec![
                0xa3, 0x01, 0x01, 0x02, 0xf6, 0x17, 0x81, 0xa2, 0x01, 0x41, 0x01, 0x02, 0xf6,
            ],
        ),
    ];
    for (aum, expected) in cases {
        assert_eq!(aum.serialize(), expected);
        let parsed = Aum::parse(&expected)?;
        assert_eq!(parsed.digest, aum.hash());
        assert_eq!(parsed.sig_digest, aum.sig_hash());
        let parsed = Aum {
            digest: [0; 32],
            sig_digest: [0; 32],
            ..parsed
        };
        assert_eq!(parsed, aum);
    }
    Ok(())
}

// tka/aum_test.go TestDeserializeExistingAUMs: genesis-aum-2025-11-07.
const GO_GENESIS: &str = "pAEFAvYFpQH2AopYII0sLaLSEZU3W5DT1dG2WYnzjCBr4tXtVbCT2LvA9LS6WCAQhwVGDiUGRiu3P63gucZ/8otjt2DXyk+OBjbh5iWx1Fgg5VU4oRQiMoq5qK00McfpwtmjcheVammLCRwzdp2Zje9YIHDoOXe4ogPSy7lfA/veyPCKM6iZe3PTgzhQZ4W5Sh7wWCBYQtiQ6NcRlyVARJxgAj1BbbvdJQ0t4m+vHqU1J02oDlgg2sksJA+COfsBkrohwHBWlbKrpS8Mvigpl+enuHw9rIJYIB/+CUBBBLUz0KeHu7NKrg5ZEhjjPUWhNcf9QTNHjuNWWCCJuxqPZ6/IASPTmAERaoKnBNH/D+zY4p4TUGHR4fACjFggMtDAipPutgcxKnU9Tg2663gP3KlTQfztV3hBwiePZdRYIGYeD2erBkRouSL20lOnWHHlRq5kmNfN6xFb2CTaPjnXA4KjAQECAQNYIADftG3yaitV/YMoKSBP45zgyeodClumN9ZaeQg/DmCEowEBAgEDWCBRKbmWSzOyHXbHJuYn8s7dmMPDzxmIjgBoA80cBYgItAQbEWOrxfqJzIkFG/5uNUp0s/ScF4GiAVggAN+0bfJqK1X9gygpIE/jnODJ6h0KW6Y31lp5CD8OYIQCWEAENvzblKV2qx6PED5YdGy8kWa7nxEnaeuMmS5Wkx0n7CXs0XxD5f2NIE+pSv9cOsNkfYNndQkYD7ne33hQOsQM";

#[test]
fn real_genesis_reencodes_and_its_go_signature_verifies() -> TestResult {
    let data = base64::engine::general_purpose::STANDARD.decode(GO_GENESIS)?;
    let aum = Aum::parse(&data)?;
    assert_eq!(aum.serialize(), data);
    let state = aum.state.as_ref().ok_or("missing state")?;
    assert_eq!(state.id1, 1_253_033_988_139_371_657);
    assert_eq!(state.id2, 18_333_649_726_973_670_556);
    assert_eq!(state.disablement.as_ref().map(Vec::len), Some(10));
    assert_eq!(state.keys.as_ref().map(Vec::len), Some(2));
    assert_eq!(aum.signatures.len(), 1);
    let authority = Authority::from_genesis(&data)?;
    assert_eq!(authority.state.keys.len(), 2);
    assert_eq!(authority.head_text().len(), 52);
    assert_eq!(parse_head(&authority.head_text()), Some(authority.head()));
    assert_eq!(
        authority.sync_offer(),
        (authority.head_text(), vec![authority.head_text()])
    );
    let mut tampered = data.clone();
    tampered[20] ^= 1;
    assert!(Authority::from_genesis(&tampered).is_err());
    Ok(())
}

#[test]
fn unknown_fields_do_not_change_hashes() -> TestResult {
    let data = base64::engine::general_purpose::STANDARD.decode(GO_GENESIS)?;
    let original = Aum::parse(&data)?;
    let at = data
        .windows(3)
        .position(|w| w == [0x17, 0x81, 0xa2])
        .ok_or("no signature map")?;
    let mut extended = data.clone();
    extended[at + 2] = 0xa3;
    extended.extend_from_slice(&[0x03, 0x41, 0x00]);
    assert_eq!(extended[0], 0xa4);
    extended[0] = 0xa5;
    extended.extend_from_slice(&[0x18, 0x63, 0x63, b'x', b'y', b'z']);
    let parsed = Aum::parse(&extended)?;
    assert_eq!(parsed.digest, original.digest);
    assert_eq!(parsed.sig_digest, original.sig_digest);
    assert_eq!(
        Authority::from_genesis(&extended)?.head(),
        Authority::from_genesis(&data)?.head()
    );

    let mut inner = nks(aum::SIG_DIRECT);
    inner.pubkey = Some(vec![1; 32]);
    inner.key_id = Some(vec![2; 32]);
    let mut outer = nks(aum::SIG_ROTATION);
    outer.pubkey = Some(vec![3; 32]);
    outer.nested = Some(Box::new(inner));
    let plain = outer.serialize();
    let at = plain
        .windows(2)
        .position(|w| w == [0x05, 0xa3])
        .ok_or("no nested map")?;
    let mut extended = plain[..=at].to_vec();
    extended.push(0xa4);
    extended.extend_from_slice(&plain[at + 2..]);
    extended.extend_from_slice(&[0x09, 0x41, 0x00]);
    assert_eq!(
        NodeKeySignature::parse(&extended)?.sig_digest,
        NodeKeySignature::parse(&plain)?.sig_digest
    );
    Ok(())
}

/// Go's `DisablementKDF([]byte{1, 2, 3})`.
const GO_KDF_123: [u8; 32] = [
    0xa6, 0x28, 0xb2, 0xbf, 0x84, 0x9a, 0x89, 0xdc, 0x72, 0x89, 0xfd, 0xc8, 0x4d, 0x1d, 0x7e, 0xfe,
    0x61, 0xa8, 0x6b, 0xcf, 0x8e, 0x42, 0x9c, 0xf6, 0x5f, 0xa5, 0x45, 0x0c, 0x59, 0x87, 0xb8, 0x56,
];

struct Chain {
    aums: Vec<Vec<u8>>,
    k1: Ed25519KeyPair,
    k2: Ed25519KeyPair,
}
fn chain() -> Result<Chain, Box<dyn std::error::Error>> {
    let (k1, k2) = (signer(1)?, signer(2)?);
    let mut first = key(&k1, 2);
    first.meta = Some(
        [
            ("name".to_owned(), "one".to_owned()),
            ("a".to_owned(), "b".to_owned()),
        ]
        .into(),
    );
    let mut genesis = Aum {
        kind: aum::CHECKPOINT,
        state: Some(WireState {
            disablement: Some(vec![vec![0xa5; 32], GO_KDF_123.to_vec()]),
            keys: Some(vec![first]),
            id1: 7,
            id2: 300,
            ..WireState::default()
        }),
        ..Aum::default()
    };
    sign_aum(&mut genesis, &k1);
    let mut add = Aum {
        kind: aum::ADD_KEY,
        prev: Some(genesis.hash().to_vec()),
        key: Some(key(&k2, 1)),
        ..Aum::default()
    };
    sign_aum(&mut add, &k1);
    let mut update = Aum {
        kind: aum::UPDATE_KEY,
        prev: Some(add.hash().to_vec()),
        key_id: Some(public(&k2)),
        votes: Some(3),
        meta: Some([("x".to_owned(), "y".to_owned())].into()),
        ..Aum::default()
    };
    sign_aum(&mut update, &k2);
    let next = noop(update.hash(), &[&k1, &k2]);
    Ok(Chain {
        aums: [genesis, add, update, next]
            .iter()
            .map(Aum::serialize)
            .collect(),
        k1,
        k2,
    })
}
fn remove_k2(authority: &Authority, c: &Chain) -> Vec<u8> {
    let mut remove = Aum {
        kind: aum::REMOVE_KEY,
        prev: Some(authority.head().to_vec()),
        key_id: Some(public(&c.k2)),
        ..Aum::default()
    };
    sign_aum(&mut remove, &c.k1);
    remove.serialize()
}

#[test]
fn chain_applies_in_any_order_restores_and_rejects_bad_updates() -> TestResult {
    let c = chain()?;
    let mut authority = Authority::from_genesis(&c.aums[0])?;
    let shuffled = vec![c.aums[3].clone(), c.aums[1].clone(), c.aums[2].clone()];
    assert!(authority.inform(&shuffled)?);
    assert!(!authority.inform(&shuffled)?);
    let head = Aum::parse(&c.aums[3])?.hash();
    assert_eq!(authority.head(), head);
    let k2: KeyId = public(&c.k2).as_slice().try_into()?;
    assert_eq!(authority.state.key(&k2).map(|k| k.votes), Some(3));
    let restored = Authority::restore(authority.aums())?;
    assert_eq!(restored.head(), head);
    assert_eq!(
        authority
            .missing_after(&base32(&Aum::parse(&c.aums[1])?.hash()))
            .len(),
        2
    );
    assert_eq!(authority.missing_after("garbage").len(), 0);

    let stale = noop(Aum::parse(&c.aums[1])?.hash(), &[&c.k1]);
    assert!(authority.clone().apply(&stale.serialize()).is_err());
    let mut orphan = stale.clone();
    orphan.prev = Some(vec![9; 32]);
    assert!(authority.clone().inform(&[orphan.serialize()]).is_err());
    let mut unknown = noop(head, &[]);
    let unsigned = unknown.serialize();
    sign_aum(&mut unknown, &signer(9)?);
    assert!(authority.clone().apply(&unknown.serialize()).is_err());
    assert!(authority.clone().apply(&unsigned).is_err());
    let mut tampered = noop(head, &[&c.k1]);
    if let Some(sig) = tampered.signatures[0].signature.as_mut() {
        sig[5] ^= 1;
    }
    assert!(authority.clone().apply(&tampered.serialize()).is_err());

    let mut checkpoint = Aum {
        kind: aum::CHECKPOINT,
        prev: Some(head.to_vec()),
        state: Some(WireState {
            disablement: Some(vec![vec![1; 32]]),
            keys: Some(vec![key(&c.k1, 1)]),
            id1: 8,
            id2: 300,
            ..WireState::default()
        }),
        ..Aum::default()
    };
    sign_aum(&mut checkpoint, &c.k1);
    assert!(authority.clone().apply(&checkpoint.serialize()).is_err());

    authority.apply(&remove_k2(&authority, &c))?;
    assert_eq!(authority.state.keys.len(), 1);
    let mut last = Aum {
        kind: aum::REMOVE_KEY,
        prev: Some(authority.head().to_vec()),
        key_id: Some(public(&c.k1)),
        ..Aum::default()
    };
    sign_aum(&mut last, &c.k1);
    assert!(authority.clone().apply(&last.serialize()).is_err());
    Ok(())
}

#[test]
fn long_chains_compact_to_a_checkpoint_and_restore() -> TestResult {
    let c = chain()?;
    let mut authority = Authority::from_genesis(&c.aums[0])?;
    let mut aums = Vec::new();
    let mut prev = authority.head();
    for i in 0..80 {
        let mut aum = if i == 30 {
            Aum {
                kind: aum::CHECKPOINT,
                state: Some(WireState {
                    disablement: Some(vec![vec![0xa5; 32]]),
                    keys: Some(vec![key(&c.k1, 2)]),
                    id1: 7,
                    id2: 300,
                    ..WireState::default()
                }),
                ..Aum::default()
            }
        } else {
            Aum {
                kind: aum::NO_OP,
                ..Aum::default()
            }
        };
        aum.prev = Some(prev.to_vec());
        sign_aum(&mut aum, &c.k1);
        prev = aum.hash();
        aums.push(aum.serialize());
    }
    assert!(authority.inform(&aums)?);
    assert_eq!(authority.head(), prev);
    let (_, ancestors) = authority.sync_offer();
    assert_eq!(ancestors.len(), 1);
    assert_eq!(authority.entries[0].aum.kind, aum::CHECKPOINT);
    assert_eq!(authority.entries.len(), 50);
    assert_eq!(Authority::restore(authority.aums())?.head(), prev);
    Ok(())
}

fn noop(parent: [u8; 32], signers: &[&Ed25519KeyPair]) -> Aum {
    let mut aum = Aum {
        kind: aum::NO_OP,
        prev: Some(parent.to_vec()),
        ..Aum::default()
    };
    for signer in signers {
        sign_aum(&mut aum, signer);
    }
    aum
}

#[test]
fn forks_resolve_by_weight_then_removal_then_hash() -> TestResult {
    let c = chain()?;
    let mut authority = Authority::from_genesis(&c.aums[0])?;
    authority.inform(&c.aums[1..])?;
    let head = authority.head();
    let k2: KeyId = public(&c.k2).as_slice().try_into()?;

    let add = Aum::parse(&c.aums[1])?.hash();
    let heavy = noop(add, &[&c.k1]);
    let mut forked = authority.clone();
    assert!(forked.inform(&[heavy.serialize()])?);
    assert_eq!(forked.head(), heavy.hash());
    assert_eq!(forked.state.key(&k2).map(|k| k.votes), Some(1));
    let light = noop(
        heavy.prev.as_deref().unwrap_or_default().try_into()?,
        &[&c.k2],
    );
    assert!(!forked.inform(&[light.serialize()])?);
    assert_eq!(forked.head(), heavy.hash());
    assert_eq!(Authority::restore(forked.aums())?.head(), heavy.hash());

    let remove = remove_k2(&authority, &c);
    let other = noop(head, &[&c.k1]);
    for batches in [
        [vec![other.serialize()], vec![remove.clone()]],
        [vec![remove.clone()], vec![other.serialize()]],
    ] {
        let mut a = authority.clone();
        for batch in batches {
            a.inform(&batch)?;
        }
        assert_eq!(a.head(), Aum::parse(&remove)?.hash());
        assert!(a.state.key(&k2).is_none());
        let restored = Authority::restore(a.aums())?;
        assert_eq!(restored.head(), a.head());
        assert!(restored.state.key(&k2).is_none());
    }

    let twice = noop(head, &[&c.k1, &c.k1]);
    let mut a = authority.clone();
    a.inform(&[other.serialize(), twice.serialize()])?;
    assert_eq!(a.head(), other.hash().min(twice.hash()));
    Ok(())
}

#[test]
fn a_failed_batch_leaves_the_authority_unchanged() -> TestResult {
    let c = chain()?;
    let mut authority = Authority::from_genesis(&c.aums[0])?;
    authority.inform(&c.aums[1..])?;
    let (head, count) = (authority.head(), authority.aums().count());
    let good = noop(head, &[&c.k1]);
    let bad = noop(good.hash(), &[&signer(9)?]);
    let remove = remove_k2(&authority, &c);
    assert!(
        authority
            .inform(&[good.serialize(), remove, bad.serialize()])
            .is_err()
    );
    assert_eq!(authority.head(), head);
    assert_eq!(authority.aums().count(), count);
    assert!(
        authority
            .state
            .key(&public(&c.k2).as_slice().try_into()?)
            .is_some()
    );
    Ok(())
}

fn nks(kind: u8) -> NodeKeySignature {
    NodeKeySignature {
        kind,
        ..NodeKeySignature::default()
    }
}
fn sign_nks(sig: &mut NodeKeySignature, pair: &Ed25519KeyPair) {
    let hash = sig.sig_hash();
    sig.signature = Some(pair.sign(&hash).as_ref().to_vec());
}

#[test]
fn node_key_signature_layout_follows_sig_go() -> TestResult {
    let mut sig = nks(aum::SIG_DIRECT);
    sig.pubkey = Some(vec![1, 2]);
    sig.key_id = Some(vec![3]);
    sig.wrapping = Some(Vec::new());
    let unsigned = [0xa3, 0x01, 0x01, 0x02, 0x42, 1, 2, 0x03, 0x41, 3];
    assert_eq!(sig.serialize(), unsigned);
    let hash = sig.sig_hash();
    sig.signature = Some(vec![9]);
    assert_eq!(sig.sig_hash(), hash);
    let mut nested = nks(aum::SIG_ROTATION);
    nested.nested = Some(Box::new(sig.clone()));
    nested.wrapping = Some(vec![7]);
    assert_eq!(
        nested.serialize(),
        [
            &[
                0xa3, 0x01, 0x02, 0x05, 0xa4, 0x01, 0x01, 0x02, 0x42, 1, 2, 0x03, 0x41, 3, 0x04,
                0x41, 9
            ][..],
            &[0x06, 0x41, 7],
        ]
        .concat()
    );
    let parsed = NodeKeySignature::parse(&nested.serialize())?;
    assert_eq!(parsed.sig_digest, nested.sig_hash());
    let inner = parsed.nested.ok_or("no nested signature")?;
    assert_eq!(inner.sig_digest, sig.sig_hash());
    assert_eq!(
        NodeKeySignature {
            sig_digest: [0; 32],
            ..*inner
        },
        NodeKeySignature {
            wrapping: None,
            ..sig
        }
    );
    Ok(())
}

#[test]
#[expect(clippy::too_many_lines, reason = "one fixture set, several checks")]
fn direct_rotation_and_credential_signatures_verify_and_rotation_filters() -> TestResult {
    let c = chain()?;
    let mut authority = Authority::from_genesis(&c.aums[0])?;
    authority.inform(&c.aums[1..])?;
    let (wrap, cred_key) = (signer(3)?, signer(4)?);
    let (n1, n2, n3, n4, n5) = (node(11), node(12), node(13), node(14), node(15));

    let mut direct = nks(aum::SIG_DIRECT);
    direct.pubkey = Some(aum::node_binary(n1.bytes()));
    direct.key_id = Some(public(&c.k1));
    direct.wrapping = Some(public(&wrap));
    sign_nks(&mut direct, &c.k1);
    let mut rotation = nks(aum::SIG_ROTATION);
    rotation.pubkey = Some(aum::node_binary(n2.bytes()));
    rotation.nested = Some(Box::new(direct.clone()));
    sign_nks(&mut rotation, &wrap);
    let mut rotation2 = nks(aum::SIG_ROTATION);
    rotation2.pubkey = Some(aum::node_binary(n4.bytes()));
    rotation2.nested = Some(Box::new(rotation.clone()));
    sign_nks(&mut rotation2, &wrap);
    let mut credential = nks(aum::SIG_CREDENTIAL);
    credential.key_id = Some(public(&c.k2));
    credential.wrapping = Some(public(&cred_key));
    sign_nks(&mut credential, &c.k2);
    let mut by_credential = nks(aum::SIG_ROTATION);
    by_credential.pubkey = Some(aum::node_binary(n3.bytes()));
    by_credential.nested = Some(Box::new(credential.clone()));
    sign_nks(&mut by_credential, &cred_key);
    let mut tampered = direct.clone();
    if let Some(sig) = tampered.signature.as_mut() {
        sig[5] ^= 1;
    }
    let mut stranger = direct.clone();
    stranger.key_id = Some(public(&wrap));
    sign_nks(&mut stranger, &wrap);

    let (direct, rotation, rotation2, credential, by_credential, tampered, stranger) = (
        direct.serialize(),
        rotation.serialize(),
        rotation2.serialize(),
        credential.serialize(),
        by_credential.serialize(),
        tampered.serialize(),
        stranger.serialize(),
    );
    assert!(authority.verify_node(&n1, &direct).is_ok());
    assert!(matches!(
        authority.verify_node(&n2, &direct),
        Err(TkaError::BadSignature)
    ));
    assert!(authority.verify_node(&n2, &rotation).is_ok());
    assert!(authority.verify_node(&n4, &rotation2).is_ok());
    assert!(authority.verify_node(&n3, &by_credential).is_ok());
    assert!(authority.verify_node(&n3, &credential).is_err());
    assert!(matches!(
        authority.verify_node(&n1, &tampered),
        Err(TkaError::BadSignature)
    ));
    assert!(matches!(
        authority.verify_node(&n1, &stranger),
        Err(TkaError::UnknownKey)
    ));
    assert!(matches!(
        authority.verify_node(&n1, &[]),
        Err(TkaError::Unsigned)
    ));
    assert!(matches!(
        authority.verify_node(&n1, &[0xff]),
        Err(TkaError::Malformed)
    ));

    let results = authority.check_peers(
        [
            (n1, Some(direct.as_slice())),
            (n2, Some(rotation.as_slice())),
            (n4, Some(rotation2.as_slice())),
            (n3, Some(by_credential.as_slice())),
            (n5, None),
        ]
        .into_iter(),
    );
    let verdicts: Vec<_> = results
        .iter()
        .map(|r| match r {
            Ok(()) => "ok",
            Err(Rejection::Rotated) => "rotated",
            Err(Rejection::Signature(TkaError::Unsigned)) => "unsigned",
            Err(Rejection::Signature(_)) => "bad",
        })
        .collect();
    assert_eq!(verdicts, ["rotated", "rotated", "ok", "ok", "unsigned"]);

    let mut fork = nks(aum::SIG_ROTATION);
    fork.pubkey = Some(aum::node_binary(n5.bytes()));
    fork.nested = Some(Box::new(NodeKeySignature::parse(&direct)?));
    sign_nks(&mut fork, &wrap);
    let fork = fork.serialize();
    let results = authority
        .check_peers([(n2, Some(rotation.as_slice())), (n5, Some(fork.as_slice()))].into_iter());
    assert!(results.iter().all(|r| matches!(r, Err(Rejection::Rotated))));

    let before = VERIFIED.load(std::sync::atomic::Ordering::Relaxed);
    let again = authority
        .check_peers([(n2, Some(rotation.as_slice())), (n5, Some(fork.as_slice()))].into_iter());
    assert!(again.iter().all(|r| matches!(r, Err(Rejection::Rotated))));
    assert_eq!(VERIFIED.load(std::sync::atomic::Ordering::Relaxed), before);
    let long = vec![0xa1; 2048];
    for sig in [&[0xfe][..], &long[..]] {
        let before = VERIFIED.load(std::sync::atomic::Ordering::Relaxed);
        assert!(authority.verify_node(&n1, sig).is_err());
        assert!(authority.verify_node(&n1, sig).is_err());
        assert_eq!(
            VERIFIED.load(std::sync::atomic::Ordering::Relaxed),
            before + 1
        );
    }

    let remove = remove_k2(&authority, &c);
    authority.apply(&remove)?;
    assert!(matches!(
        authority.verify_node(&n3, &by_credential),
        Err(TkaError::UnknownKey)
    ));
    assert!(authority.verify_node(&n1, &direct).is_ok());
    Ok(())
}

#[test]
fn a_rotation_needs_the_wrapping_key_of_the_signature_it_carries() -> TestResult {
    let c = chain()?;
    let authority = Authority::from_genesis(&c.aums[0])?;
    let (wrap, n) = (signer(3)?, node(12));
    let mut direct = nks(aum::SIG_DIRECT);
    direct.pubkey = Some(aum::node_binary(node(11).bytes()));
    direct.key_id = Some(public(&c.k1));
    direct.wrapping = Some(public(&wrap));
    sign_nks(&mut direct, &c.k1);
    let mut rotation = nks(aum::SIG_ROTATION);
    rotation.pubkey = Some(aum::node_binary(n.bytes()));
    rotation.nested = Some(Box::new(direct));
    sign_nks(&mut rotation, &signer(9)?);
    assert_eq!(
        authority.verify_node(&n, &rotation.serialize()),
        Err(TkaError::BadSignature)
    );
    sign_nks(&mut rotation, &wrap);
    assert_eq!(authority.verify_node(&n, &rotation.serialize()), Ok(()));
    Ok(())
}

#[test]
fn nodes_of_one_reusable_auth_key_do_not_supersede_each_other() -> TestResult {
    let c = chain()?;
    let authority = Authority::from_genesis(&c.aums[0])?;
    let wrap = signer(4)?;
    let mut credential = nks(aum::SIG_CREDENTIAL);
    credential.key_id = Some(public(&c.k1));
    credential.wrapping = Some(public(&wrap));
    sign_nks(&mut credential, &c.k1);
    let signed = [node(11), node(12)].map(|n| {
        let mut sig = nks(aum::SIG_ROTATION);
        sig.pubkey = Some(aum::node_binary(n.bytes()));
        sig.nested = Some(Box::new(credential.clone()));
        sign_nks(&mut sig, &wrap);
        (n, sig.serialize())
    });
    let results = authority.check_peers(signed.iter().map(|(n, sig)| (*n, Some(sig.as_slice()))));
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    Ok(())
}

#[test]
fn aums_outside_the_limits_are_refused() -> TestResult {
    let c = chain()?;
    let mut authority = Authority::from_genesis(&c.aums[0])?;
    authority.inform(&c.aums[1..])?;
    let accepts = |mut aum: Aum| {
        aum.prev = Some(authority.head().to_vec());
        sign_aum(&mut aum, &c.k1);
        authority.clone().apply(&aum.serialize()).is_ok()
    };
    for (what, pair, ok) in [("a new", &signer(5)?, true), ("a known", &c.k2, false)] {
        let add = Aum {
            kind: aum::ADD_KEY,
            key: Some(key(pair, 1)),
            ..Aum::default()
        };
        assert_eq!(accepts(add), ok, "{what} key");
    }
    for (votes, ok) in [(0, false), (1, true), (4096, true), (4097, false)] {
        let update = Aum {
            kind: aum::UPDATE_KEY,
            key_id: Some(public(&c.k2)),
            votes: Some(votes),
            ..Aum::default()
        };
        assert_eq!(accepts(update), ok, "{votes} votes");
        let add = Aum {
            kind: aum::ADD_KEY,
            key: Some(key(&signer(6)?, votes)),
            ..Aum::default()
        };
        assert_eq!(accepts(add), ok, "a new key with {votes} votes");
    }
    let id = |i: u16| [i.to_be_bytes().as_slice(), &[1; 30]].concat();
    for (values, keys, ok) in [
        (32, 512, true),
        (0, 1, false),
        (33, 1, false),
        (1, 0, false),
        (1, 513, false),
    ] {
        let wire_key = |i| WireKey {
            public: Some(id(i)),
            ..key(&c.k1, 1)
        };
        let checkpoint = Aum {
            kind: aum::CHECKPOINT,
            state: Some(WireState {
                disablement: Some((0..values).map(id).collect()),
                keys: Some((0..keys).map(wire_key).collect()),
                id1: 7,
                id2: 300,
                ..WireState::default()
            }),
            ..Aum::default()
        };
        assert_eq!(accepts(checkpoint), ok, "{values} values, {keys} keys");
    }
    Ok(())
}

#[test]
fn a_renewed_node_key_keeps_its_signature_chain_valid() -> TestResult {
    let c = chain()?;
    let authority = Authority::from_genesis(&c.aums[0])?;
    let seed = [3; 32];
    let wrap = ermine_crypto::ed25519::public_from_seed(&seed).ok_or("seed")?;
    let mut direct = nks(aum::SIG_DIRECT);
    direct.pubkey = Some(aum::node_binary(node(100).bytes()));
    direct.key_id = Some(public(&c.k1));
    direct.wrapping = Some(wrap.to_vec());
    sign_nks(&mut direct, &c.k1);
    let mut sig = direct.serialize();
    assert_eq!(resign(&sig, &seed, &node(100))?, sig, "the same key");
    for round in 101..120 {
        sig = resign(&sig, &seed, &node(round))?;
        assert!(authority.verify_node(&node(round), &sig).is_ok(), "{round}");
    }
    let mut last = NodeKeySignature::parse(&sig)?;
    let mut keys = 1;
    while let Some(nested) = last.nested {
        last = *nested;
        keys += 1;
    }
    assert_eq!(keys, 16);
    assert_eq!(last.serialize(), direct.serialize());
    assert!(resign(b"junk", &seed, &node(1)).is_err());
    Ok(())
}

#[test]
fn direct_signature_pubkey_is_the_np_prefixed_node_key() -> TestResult {
    let c = chain()?;
    let authority = Authority::from_genesis(&c.aums[0])?;
    let n = node(31);
    let mut sig = nks(aum::SIG_DIRECT);
    sig.pubkey = Some(aum::node_binary(n.bytes()));
    sig.key_id = Some(public(&c.k1));
    sig.wrapping = Some(public(&signer(5)?));
    sign_nks(&mut sig, &c.k1);
    let bytes = sig.serialize();
    // {1: 1, 2: bytes(34) "np" || key, 3: bytes(32), 4: bytes(64), 6: bytes(32)}
    assert_eq!(bytes[..8], [0xa5, 0x01, 0x01, 0x02, 0x58, 0x22, b'n', b'p']);
    assert_eq!(bytes[8..40], *n.bytes());
    assert_eq!(bytes[40..43], [0x03, 0x58, 0x20]);
    authority.verify_node(&n, &bytes)?;
    let mut bare = sig.clone();
    bare.pubkey = Some(n.bytes().to_vec());
    sign_nks(&mut bare, &c.k1);
    assert!(matches!(
        authority.verify_node(&n, &bare.serialize()),
        Err(TkaError::BadSignature)
    ));
    let mut rotation = nks(aum::SIG_ROTATION);
    rotation.pubkey = Some(aum::node_binary(node(32).bytes()));
    rotation.nested = Some(Box::new(bare));
    sign_nks(&mut rotation, &signer(5)?);
    assert!(
        authority
            .verify_node(&node(32), &rotation.serialize())
            .is_err()
    );
    Ok(())
}

pub struct TestLock {
    pub genesis: Vec<u8>,
    pub next: Vec<u8>,
    pub head: String,
    pub signatures: Vec<Vec<u8>>,
}
pub fn test_lock(nodes: &[NodePublicKey]) -> Result<TestLock, Box<dyn std::error::Error>> {
    let c = chain()?;
    let genesis = Aum::parse(&c.aums[0])?;
    let next = noop(genesis.hash(), &[&c.k1]);
    let signatures = nodes
        .iter()
        .map(|node| {
            let mut sig = nks(aum::SIG_DIRECT);
            sig.pubkey = Some(aum::node_binary(node.bytes()));
            sig.key_id = Some(public(&c.k1));
            sign_nks(&mut sig, &c.k1);
            sig.serialize()
        })
        .collect();
    Ok(TestLock {
        genesis: c.aums[0].clone(),
        head: base32(&next.hash()),
        next: next.serialize(),
        signatures,
    })
}

pub const WRAPPED_FIXTURE: &str = "tskey-auth-k7UagY1CNTRL-ZZZZZ--TLpAEDA1ggnXuw4/fWnNWUwcoOjLemhOvml1juMl5lhLmY5sBUsj8EWEAfL2gdeD9g8VDw5tgcxCiHGlEb67BgU2DlFzZApi4LheLJraA+pYjTGChVhpZz1iyiBPD+U2qxDQAbM3+WFY0EBlggxmVqG53Hu0Rg+KmHJFMlUhfgzo+AQP6+Kk9GzvJJOs4-k36RdoSFqaoARfQo0UncHAV0t3YTqrkD5r/z2jTrE43GZWobnce7RGD4qYckUyVSF+DOj4BA/r4qT0bO8kk6zg";

pub fn check_credential_signature(
    sig: &[u8],
    node: &NodePublicKey,
) -> Result<(), Box<dyn std::error::Error>> {
    let parsed = NodeKeySignature::parse(sig)?;
    assert_eq!(parsed.kind, aum::SIG_ROTATION);
    let nested = parsed.nested.as_deref().ok_or("no credential")?;
    assert_eq!(nested.kind, aum::SIG_CREDENTIAL);
    let id: KeyId = parsed.authorizing_key_id()?.try_into()?;
    let key = Key {
        votes: 1,
        public: id,
    };
    parsed.verify(node.bytes(), &key)?;
    assert!(parsed.verify(&[7; 32], &key).is_err());
    Ok(())
}

#[test]
fn wrapped_auth_key_matches_go_fixture_and_signs_by_credential() -> TestResult {
    let (plain, none) = unwrap_auth_key("tskey-32mjsdkdsffds9o87dsfkjlh")?;
    assert_eq!(plain, "tskey-32mjsdkdsffds9o87dsfkjlh");
    assert!(none.is_none());
    let (plain, wrapped) = unwrap_auth_key(WRAPPED_FIXTURE)?;
    assert_eq!(plain, "tskey-auth-k7UagY1CNTRL-ZZZZZ");
    let wrapped = wrapped.ok_or("not wrapped")?;
    let cred = &wrapped.credential;
    assert!(ermine_crypto::ed25519::verify(
        cred.key_id.as_deref().unwrap_or_default(),
        &cred.sig_hash(),
        cred.signature.as_deref().unwrap_or_default()
    ));
    let pair =
        Ed25519KeyPair::from_seed_and_public_key(&wrapped.private[..32], &wrapped.private[32..])
            .map_err(|e| e.to_string())?;
    assert_eq!(Some(pair.public_key().as_ref()), cred.wrapping.as_deref());
    let n = node(21);
    check_credential_signature(&wrapped.sign(&n)?, &n)?;
    assert!(!format!("{wrapped:?}").contains("k36R"));
    Ok(())
}

#[test]
fn a_disablement_secret_matches_go_and_a_refused_one_is_not_derived_again() -> TestResult {
    let chain = chain()?;
    let mut authority = Authority::from_genesis(&chain.aums[0])?;
    assert_eq!(authority.state_id(), "7:300");
    let runs = || KDF_RUNS.get();
    let before = runs();
    for _ in 0..3 {
        assert!(!authority.valid_disablement(&[9])?);
    }
    assert_eq!(runs() - before, 1, "one derivation for one wrong secret");
    assert!(!authority.clone().valid_disablement(&[9])?);
    assert_eq!(runs() - before, 1);
    // The lock holds GO_KDF_123.
    assert!(authority.valid_disablement(&[1, 2, 3])?);
    assert_eq!(runs() - before, 2);
    authority.inform(&chain.aums[1..2])?;
    assert!(!authority.valid_disablement(&[9])?);
    assert_eq!(runs() - before, 3);
    Ok(())
}
