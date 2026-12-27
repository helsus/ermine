//! Tailnet Lock: authority state, head tracking, node signature checks.
// With `test-support` the fixtures are built for another crate's tests.
#![cfg_attr(
    all(feature = "test-support", not(test)),
    allow(dead_code, unused_imports, clippy::wildcard_imports)
)]
mod aum;
mod cbor;

use ermine_core::small::invalid;
use std::io;

use aum::{Aum, NodeKeySignature};
use ermine_crypto::keys::{ExportableKey, NodePublicKey};

pub type KeyId = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub votes: u32,
    pub public: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TkaError {
    #[error("node key signature is missing")]
    Unsigned,
    #[error("node key signature is malformed")]
    Malformed,
    #[error("node key signature uses an unknown key")]
    UnknownKey,
    #[error("node key signature is invalid")]
    BadSignature,
}

#[derive(Debug, thiserror::Error)]
pub enum Rejection {
    #[error(transparent)]
    Signature(#[from] TkaError),
    #[error("node key was superseded by a rotation")]
    Rotated,
}

#[derive(Clone, Debug)]
struct Entry {
    aum: Aum,
    bytes: Vec<u8>,
}
impl Entry {
    fn hash(&self) -> [u8; 32] {
        self.aum.digest
    }
    fn parent(&self) -> Option<&[u8]> {
        self.aum.parent()
    }
}

const COMPACT_ABOVE: usize = 64;
const KEEP_AT_LEAST: usize = 24;
const MAX_INFORM: usize = 2000;
/// Stored AUM bytes; base64 of this fits the state file limit.
const MAX_CHAIN_BYTES: usize = 180 * 1024;

type RotationGroup = (std::sync::Arc<aum::Rotation>, Vec<(NodePublicKey, usize)>);

fn aum_error(error: TkaError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("invalid AUM: {error}"))
}

#[derive(Clone, Debug, Default)]
struct State {
    keys: Vec<Key>,
    disablement: Vec<Vec<u8>>,
    ids: (u64, u64),
    head: [u8; 32],
}
impl State {
    fn from_checkpoint(aum: &Aum) -> Result<Self, TkaError> {
        let wire = aum.state.as_ref().ok_or(TkaError::Malformed)?;
        let mut keys: Vec<Key> = Vec::new();
        for key in wire.keys.iter().flatten() {
            let key = key.id()?;
            if keys.iter().any(|k| k.public == key.public) {
                return Err(TkaError::Malformed);
            }
            keys.push(key);
        }
        Ok(Self {
            keys,
            disablement: wire.disablement.clone().unwrap_or_default(),
            ids: (wire.id1, wire.id2),
            head: aum.digest,
        })
    }
    fn key(&self, id: &KeyId) -> Option<&Key> {
        self.keys.iter().find(|k| k.public == *id)
    }
    fn verify_signatures(&self, aum: &Aum) -> Result<(), TkaError> {
        if aum.signatures.is_empty() {
            return Err(TkaError::Unsigned);
        }
        for sig in &aum.signatures {
            let id = aum::key_id(sig.key_id.as_deref().unwrap_or_default())?;
            let key = self.key(&id).ok_or(TkaError::UnknownKey)?;
            if !ermine_crypto::ed25519::verify(
                &key.public,
                &aum.sig_digest,
                sig.signature.as_deref().unwrap_or_default(),
            ) {
                return Err(TkaError::BadSignature);
            }
        }
        Ok(())
    }
    fn verify_and_apply(&self, aum: &Aum) -> io::Result<Self> {
        aum.validate().map_err(aum_error)?;
        self.verify_signatures(aum).map_err(aum_error)?;
        if aum.kind == aum::REMOVE_KEY && self.keys.len() == 1 {
            return Err(invalid("AUM removes the last key"));
        }
        self.apply(aum)
    }
    fn apply(&self, aum: &Aum) -> io::Result<Self> {
        if aum.parent() != Some(self.head.as_slice()) {
            return Err(invalid("AUM does not extend the TKA head"));
        }
        let key_id = || -> io::Result<KeyId> {
            aum::key_id(aum.key_id.as_deref().unwrap_or_default())
                .map_err(|_| aum_error(TkaError::UnknownKey))
        };
        let mut next = match aum.kind {
            aum::CHECKPOINT => {
                let next = Self::from_checkpoint(aum).map_err(aum_error)?;
                if next.ids != self.ids {
                    return Err(invalid("checkpoint has a different TKA state ID"));
                }
                next
            }
            aum::ADD_KEY => {
                let key = aum
                    .key
                    .as_ref()
                    .ok_or_else(|| aum_error(TkaError::Malformed))?;
                let key = key.id().map_err(aum_error)?;
                if self.key(&key.public).is_some() {
                    return Err(invalid("AUM adds an existing key"));
                }
                let mut next = self.clone();
                next.keys.push(key);
                next
            }
            aum::UPDATE_KEY => {
                let id = key_id()?;
                let mut next = self.clone();
                let key = next
                    .keys
                    .iter_mut()
                    .find(|k| k.public == id)
                    .ok_or_else(|| invalid("AUM updates an unknown key"))?;
                if let Some(votes) = aum.votes {
                    key.votes = u32::try_from(votes)
                        .ok()
                        .filter(|v| (1..=4096).contains(v))
                        .ok_or_else(|| invalid("AUM sets invalid key votes"))?;
                }
                next
            }
            aum::REMOVE_KEY => {
                let id = key_id()?;
                let mut next = self.clone();
                let at = next
                    .keys
                    .iter()
                    .position(|k| k.public == id)
                    .ok_or_else(|| invalid("AUM removes an unknown key"))?;
                next.keys.remove(at);
                next
            }
            // NoOp and kinds from newer versions change nothing.
            _ => self.clone(),
        };
        next.head = aum.digest;
        Ok(next)
    }
    fn weight(&self, aum: &Aum) -> u64 {
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut weight = 0;
        for sig in &aum.signatures {
            let id = sig.key_id.as_deref().unwrap_or_default();
            let Some(key) = <&KeyId>::try_from(id).ok().and_then(|id| self.key(id)) else {
                continue;
            };
            if !seen.contains(&id) {
                seen.push(id);
                weight += u64::from(key.votes);
            }
        }
        weight
    }
}

/// `pickNextAUM` over the children of `state`: most signature weight, then
/// `RemoveKey`, then the lowest hash. Returns an index into `entries`.
fn pick(state: &State, entries: &[Entry]) -> Option<usize> {
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.parent() == Some(state.head.as_slice()))
        .min_by_key(|(_, e)| {
            (
                std::cmp::Reverse(state.weight(&e.aum)),
                e.aum.kind != aum::REMOVE_KEY,
                e.hash(),
            )
        })
        .map(|(i, _)| i)
}

/// Drop history before the newest primary checkpoint that still leaves
/// `KEEP_AT_LEAST` primary AUMs; every descendant of that checkpoint stays.
fn compact(entries: Vec<Entry>, path: &[usize]) -> Vec<Entry> {
    if path.len() <= COMPACT_ABOVE {
        return entries;
    }
    let limit = path.len() - KEEP_AT_LEAST;
    let Some(root) = path[1..=limit]
        .iter()
        .rev()
        .filter_map(|&i| entries.get(i))
        .find(|e| e.aum.kind == aum::CHECKPOINT)
        .map(Entry::hash)
    else {
        return entries;
    };
    let mut kept: Vec<Entry> = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.hash() == root
            || entry
                .parent()
                .is_some_and(|p| kept.iter().any(|k| k.hash().as_slice() == p))
        {
            kept.push(entry);
        }
    }
    kept
}

/// Verified AUMs from a trusted checkpoint (`entries[0]`), parents first; the head follows Go's
/// fork rules.
#[derive(Clone, Debug, Default)]
pub struct Authority {
    state: State,
    entries: Vec<Entry>,
    verdicts: std::sync::Arc<std::sync::Mutex<Verdicts>>,
}

type Verdict = Result<Option<std::sync::Arc<aum::Rotation>>, TkaError>;

// Signature verdicts under one head: each map repeats the same peers and signatures.
#[derive(Debug, Default)]
struct Verdicts {
    head: [u8; 32],
    // Keyed by node key and the signature's BLAKE2s digest: bounded whatever its size.
    by_node: std::collections::HashMap<([u8; 32], [u8; 32]), Verdict>,
    // BLAKE2s digest of the disablement secret this head refused last.
    refused_secret: Option<[u8; 32]>,
}
impl Verdicts {
    fn follow(&mut self, head: [u8; 32]) {
        if self.head != head {
            self.by_node.clear();
            self.refused_secret = None;
            self.head = head;
        }
    }
}

const MAX_VERDICTS: usize = 4096;

#[cfg(test)]
static VERIFIED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
impl Authority {
    pub fn from_genesis(aum: &[u8]) -> io::Result<Self> {
        let out = Self::from_checkpoint(aum)?;
        out.state
            .verify_signatures(&out.entries[0].aum)
            .map_err(aum_error)?;
        Ok(out)
    }
    /// Trust the first checkpoint (it came from our own state file), verify the rest.
    pub fn restore<'a>(mut aums: impl Iterator<Item = &'a [u8]>) -> io::Result<Self> {
        let first = aums.next().ok_or_else(|| invalid("empty TKA chain"))?;
        let mut out = Self::from_checkpoint(first)?;
        let rest: Vec<Vec<u8>> = aums.map(<[u8]>::to_vec).collect();
        if !rest.is_empty() {
            out.inform(&rest)?;
        }
        Ok(out)
    }
    fn from_checkpoint(bytes: &[u8]) -> io::Result<Self> {
        let aum = Aum::parse(bytes).map_err(aum_error)?;
        aum.validate().map_err(aum_error)?;
        if aum.kind != aum::CHECKPOINT {
            return Err(invalid("TKA chain must start with a checkpoint"));
        }
        Ok(Self {
            state: State::from_checkpoint(&aum).map_err(aum_error)?,
            entries: vec![Entry {
                aum,
                bytes: bytes.to_vec(),
            }],
            verdicts: std::sync::Arc::default(),
        })
    }
    fn find<'e>(entries: &'e [Entry], added: &'e [Entry], hash: &[u8]) -> Option<&'e Entry> {
        entries
            .iter()
            .chain(added)
            .find(|e| e.hash().as_slice() == hash)
    }
    fn state_at(entries: &[Entry], added: &[Entry], hash: &[u8]) -> io::Result<State> {
        let root = entries.first().ok_or_else(|| invalid("empty TKA chain"))?;
        let orphan = || invalid("AUM does not descend from the TKA root");
        let mut path = Vec::new();
        let mut cursor = Self::find(entries, added, hash).ok_or_else(orphan)?;
        while cursor.hash() != root.hash() {
            if path.len() > entries.len() + added.len() {
                return Err(orphan());
            }
            path.push(cursor);
            cursor = cursor
                .parent()
                .and_then(|p| Self::find(entries, added, p))
                .ok_or_else(orphan)?;
        }
        let mut state = State::from_checkpoint(&root.aum).map_err(aum_error)?;
        for entry in path.iter().rev() {
            state = state.apply(&entry.aum)?;
        }
        Ok(state)
    }
    fn primary(entries: &[Entry]) -> io::Result<(Vec<usize>, State)> {
        let root = entries.first().ok_or_else(|| invalid("empty TKA chain"))?;
        let mut state = State::from_checkpoint(&root.aum).map_err(aum_error)?;
        let mut path = vec![0];
        while path.len() <= entries.len() {
            let Some(next) = pick(&state, entries) else {
                return Ok((path, state));
            };
            state = state.apply(&entries[next].aum)?;
            path.push(next);
        }
        Err(invalid("TKA chain has a cycle"))
    }
    pub fn head(&self) -> [u8; 32] {
        self.state.head
    }
    pub fn head_text(&self) -> String {
        base32(&self.state.head)
    }
    pub fn trusted(&self) -> Vec<(String, u32)> {
        self.state
            .keys
            .iter()
            .map(|k| (format!("tlpub:{}", hex::encode(k.public)), k.votes))
            .collect()
    }
    pub fn state_id1(&self) -> u64 {
        self.state.ids.0
    }
    pub fn state_id(&self) -> String {
        format!("{}:{}", self.state.ids.0, self.state.ids.1)
    }
    /// `ValidDisablement`: the secret's KDF output is a stored disablement value.
    /// A secret this head refused is refused again without the KDF, which is costly.
    pub fn valid_disablement(&self, secret: &[u8]) -> io::Result<bool> {
        let digest = aum::hash(secret);
        let cache = || ermine_core::small::lock(&self.verdicts);
        {
            let mut cache = cache();
            cache.follow(self.state.head);
            if cache.refused_secret == Some(digest) {
                return Ok(false);
            }
        }
        let derived = disablement_kdf(secret)?;
        let valid = self.state.disablement.iter().fold(false, |found, value| {
            let diff = value
                .iter()
                .zip(&derived)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b));
            found | (value.len() == derived.len() && diff == 0)
        });
        if !valid {
            let mut cache = cache();
            cache.follow(self.state.head);
            cache.refused_secret = Some(digest);
        }
        Ok(valid)
    }
    pub fn aums(&self) -> impl Iterator<Item = &[u8]> {
        self.entries.iter().map(|e| e.bytes.as_slice())
    }
    fn primary_path(&self) -> Vec<&Entry> {
        Self::primary(&self.entries).map_or_default(|(path, _)| {
            path.into_iter()
                .filter_map(|i| self.entries.get(i))
                .collect()
        })
    }
    pub fn sync_offer(&self) -> (String, Vec<String>) {
        let path = self.primary_path();
        let mut ancestors: Vec<String> = path
            .iter()
            .skip(1)
            .rev()
            .filter(|e| e.aum.kind == aum::CHECKPOINT)
            .map(|e| base32(&e.hash()))
            .collect();
        if let Some(oldest) = path.first() {
            ancestors.push(base32(&oldest.hash()));
        }
        (self.head_text(), ancestors)
    }
    pub fn missing_after(&self, remote_head: &str) -> Vec<&[u8]> {
        let Some(remote) = parse_head(remote_head) else {
            return Vec::new();
        };
        let path = self.primary_path();
        path.iter()
            .position(|e| e.hash() == remote)
            .map_or_default(|i| path[i + 1..].iter().map(|e| e.bytes.as_slice()).collect())
    }
    /// `Inform`: verify each new AUM against the state at its parent (any order), then recompute
    /// the head with the fork rules. The batch applies whole or not at all; returns whether the
    /// head moved.
    pub fn inform(&mut self, aums: &[Vec<u8>]) -> io::Result<bool> {
        if aums.len() > MAX_INFORM {
            return Err(invalid("too many AUMs"));
        }
        let mut pending = aums
            .iter()
            .map(|bytes| Ok((Aum::parse(bytes).map_err(aum_error)?, bytes.as_slice())))
            .collect::<io::Result<Vec<_>>>()?;
        pending.retain(|(aum, _)| Self::find(&self.entries, &[], &aum.digest).is_none());
        let mut added: Vec<Entry> = Vec::new();
        let mut last: Option<State> = None;
        while !pending.is_empty() {
            let Some(i) = pending.iter().position(|(aum, _)| {
                aum.parent()
                    .is_some_and(|p| Self::find(&self.entries, &added, p).is_some())
            }) else {
                return Err(invalid("AUM parent is unknown to the local TKA"));
            };
            let (aum, bytes) = pending.remove(i);
            if Self::find(&[], &added, &aum.digest).is_some() {
                continue;
            }
            let parent = aum.parent().unwrap_or_default();
            let state = match last.take() {
                Some(state) if state.head.as_slice() == parent => state,
                _ => Self::state_at(&self.entries, &added, parent)?,
            };
            last = Some(state.verify_and_apply(&aum)?);
            added.push(Entry {
                aum,
                bytes: bytes.to_vec(),
            });
        }
        if added.is_empty() {
            return Ok(false);
        }
        let mut entries = self.entries.clone();
        entries.extend(added);
        let (path, state) = Self::primary(&entries)?;
        let entries = compact(entries, &path);
        if entries.iter().map(|e| e.bytes.len()).sum::<usize>() > MAX_CHAIN_BYTES {
            return Err(invalid("TKA chain would exceed its size limit"));
        }
        let moved = state.head != self.state.head;
        self.entries = entries;
        self.state = state;
        Ok(moved)
    }
    #[cfg(any(test, feature = "test-support"))]
    fn apply(&mut self, bytes: &[u8]) -> io::Result<()> {
        let aum = Aum::parse(bytes).map_err(aum_error)?;
        if aum.parent() != Some(self.state.head.as_slice()) {
            return Err(invalid("AUM does not extend the TKA head"));
        }
        self.inform(&[bytes.to_vec()]).map(drop)
    }
    pub fn verify_node(&self, node: &NodePublicKey, sig: &[u8]) -> Result<(), TkaError> {
        self.authorize(node, sig).map(drop)
    }
    fn authorize(&self, node: &NodePublicKey, sig: &[u8]) -> Verdict {
        let mut cache = ermine_core::small::lock(&self.verdicts);
        cache.follow(self.state.head);
        let key = (*node.bytes(), aum::hash(sig));
        if let Some(verdict) = cache.by_node.get(&key) {
            return verdict.clone();
        }
        let verdict = self.verify(node, sig);
        if cache.by_node.len() >= MAX_VERDICTS {
            cache.by_node.clear();
        }
        cache.by_node.insert(key, verdict.clone());
        verdict
    }
    fn verify(&self, node: &NodePublicKey, sig: &[u8]) -> Verdict {
        #[cfg(test)]
        VERIFIED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if sig.is_empty() {
            return Err(TkaError::Unsigned);
        }
        let decoded = NodeKeySignature::parse(sig)?;
        if decoded.kind == aum::SIG_CREDENTIAL {
            return Err(TkaError::BadSignature);
        }
        let id: KeyId = decoded
            .authorizing_key_id()?
            .try_into()
            .map_err(|_| TkaError::UnknownKey)?;
        let key = self.state.key(&id).ok_or(TkaError::UnknownKey)?;
        decoded.verify(node.bytes(), key)?;
        Ok(decoded.rotation()?.map(std::sync::Arc::new))
    }
    pub fn check_peers<'a>(
        &self,
        peers: impl Iterator<Item = (NodePublicKey, Option<&'a [u8]>)>,
    ) -> Vec<Result<(), Rejection>> {
        let mut results = Vec::new();
        let mut keys = Vec::new();
        let mut obsolete: Vec<[u8; 32]> = Vec::new();
        let mut by_wrapping: Vec<RotationGroup> = Vec::new();
        for (node, sig) in peers {
            keys.push(node);
            match self.authorize(&node, sig.unwrap_or_default()) {
                Ok(Some(rotation)) => {
                    obsolete.extend_from_slice(&rotation.prev_keys);
                    if rotation.initial_direct {
                        let entry = (node, rotation.prev_keys.len());
                        match by_wrapping
                            .iter_mut()
                            .find(|(r, _)| r.initial_wrapping == rotation.initial_wrapping)
                        {
                            Some((_, group)) => group.push(entry),
                            None => by_wrapping.push((rotation, vec![entry])),
                        }
                    }
                    results.push(Ok(()));
                }
                Ok(None) => results.push(Ok(())),
                Err(error) => results.push(Err(Rejection::Signature(error))),
            }
        }
        // Per wrapping key only the longest rotation chain survives; a tie keeps none.
        for (_, mut group) in by_wrapping {
            group.retain(|(node, _)| !obsolete.contains(node.bytes()));
            let Some(longest) = group.iter().map(|e| e.1).max() else {
                continue;
            };
            let tie = group.iter().filter(|e| e.1 == longest).count() > 1;
            let mut kept = tie;
            for (node, len) in group {
                if !kept && len == longest {
                    kept = true;
                } else {
                    obsolete.push(*node.bytes());
                }
            }
        }
        for (result, node) in results.iter_mut().zip(&keys) {
            if result.is_ok() && obsolete.contains(node.bytes()) {
                *result = Err(Rejection::Rotated);
            }
        }
        results
    }
}

/// A pre-auth key wrapped with a Tailnet Lock credential (`--TL<sig>-<priv>`); the private part
/// stays local.
pub struct WrappedAuthKey {
    credential: NodeKeySignature,
    private: zeroize::Zeroizing<[u8; 64]>,
}
impl std::fmt::Debug for WrappedAuthKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WrappedAuthKey([redacted])")
    }
}

/// `DecodeWrappedAuthkey`: the plain auth key and the wrapping, if any.
/// Unlike Go, a malformed wrapping is an error rather than sent verbatim.
pub fn unwrap_auth_key(key: &str) -> io::Result<(&str, Option<WrappedAuthKey>)> {
    use base64::Engine as _;
    let Some((auth, suffix)) = key.split_once("--TL") else {
        return Ok((key, None));
    };
    let bad = || invalid("malformed Tailnet Lock wrapped auth key");
    let (sig, private) = suffix.split_once('-').ok_or_else(bad)?;
    let raw = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone),
    );
    let sig = raw.decode(sig).map_err(|_| bad())?;
    let credential = NodeKeySignature::parse(&sig).map_err(|_| bad())?;
    if credential.kind != aum::SIG_CREDENTIAL {
        return Err(invalid("wrapped auth key does not carry a credential"));
    }
    let decoded = zeroize::Zeroizing::new(raw.decode(private).map_err(|_| bad())?);
    let mut private = zeroize::Zeroizing::new([0u8; 64]);
    if decoded.len() != private.len() {
        return Err(bad());
    }
    private.copy_from_slice(&decoded);
    // Go's ed25519.PrivateKey is seed || public; both halves must agree.
    if !ermine_crypto::ed25519::seed_matches(&private[..32], &private[32..]) {
        return Err(bad());
    }
    Ok((
        auth,
        Some(WrappedAuthKey {
            credential,
            private,
        }),
    ))
}
impl WrappedAuthKey {
    pub fn sign(&self, node: &NodePublicKey) -> io::Result<Vec<u8>> {
        let mut sig = NodeKeySignature {
            kind: aum::SIG_ROTATION,
            pubkey: Some(aum::node_binary(node.bytes())),
            nested: Some(Box::new(self.credential.clone())),
            ..NodeKeySignature::default()
        };
        let signature =
            ermine_crypto::ed25519::sign(&self.private[..32], &self.private[32..], &sig.sig_hash())
                .ok_or_else(|| invalid("invalid wrapped auth key"))?;
        sig.signature = Some(signature.to_vec());
        Ok(sig.serialize())
    }
}

/// `ResignNKS`: carries the signature `old` over to `node` with this node's lock key.
pub fn resign(old: &[u8], seed: &[u8; 32], node: &NodePublicKey) -> io::Result<Vec<u8>> {
    // One more level would pass the CBOR nesting limit.
    const MAX_KEYS: usize = 15;
    let bad = || invalid("malformed node key signature");
    let public = ermine_crypto::ed25519::public_from_seed(seed)
        .ok_or_else(|| invalid("invalid network lock key"))?;
    let rotate = |pubkey: Vec<u8>, nested: NodeKeySignature| {
        let mut sig = NodeKeySignature {
            kind: aum::SIG_ROTATION,
            pubkey: Some(pubkey),
            nested: Some(Box::new(nested)),
            ..NodeKeySignature::default()
        };
        let signature = ermine_crypto::ed25519::sign(seed, &public, &sig.sig_hash())
            .ok_or_else(|| invalid("invalid network lock key"))?;
        sig.signature = Some(signature.to_vec());
        Ok::<_, io::Error>(sig)
    };
    let key = aum::node_binary(node.bytes());
    let mut last = NodeKeySignature::parse(old).map_err(|_| bad())?;
    if last.pubkey.as_ref() == Some(&key) {
        return Ok(old.to_vec());
    }
    let mut previous = Vec::new();
    let mut first = last.clone();
    while first.kind == aum::SIG_ROTATION {
        previous.extend(first.pubkey.take());
        first = *first.nested.ok_or_else(bad)?;
    }
    if !previous.is_empty() && previous.len() + usize::from(first.pubkey.is_some()) > MAX_KEYS {
        last = first;
        for pubkey in previous.into_iter().take(MAX_KEYS - 1).rev() {
            last = rotate(pubkey, last)?;
        }
    }
    Ok(rotate(key, last)?.serialize())
}

const DISABLEMENT_SALT: &[u8] = b"tailscale network-lock disablement salt";
const KDF_BLOCKS: u32 = 16 * 1024;

#[cfg(test)]
thread_local! {
    static KDF_RUNS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// `DisablementKDF`: Argon2i, 4 passes over 16 MiB in 4 lanes, 32 bytes.
fn disablement_kdf(secret: &[u8]) -> io::Result<[u8; 32]> {
    #[cfg(test)]
    KDF_RUNS.set(KDF_RUNS.get() + 1);
    let kdf_error = |_| io::Error::other("disablement KDF failed");
    let params = argon2::Params::new(KDF_BLOCKS, 4, 4, Some(32)).map_err(kdf_error)?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2i, argon2::Version::V0x13, params);
    let blocks = KDF_BLOCKS as usize;
    let mut memory: Vec<argon2::Block> = Vec::new();
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    memory.resize(blocks, argon2::Block::default());
    let mut out = [0u8; 32];
    argon
        .hash_password_into_with_memory(secret, DISABLEMENT_SALT, &mut out, &mut memory)
        .map_err(kdf_error)?;
    Ok(out)
}

pub use ermine_core::state::{base32, parse_head};

#[cfg(any(test, feature = "test-support"))]
mod tests;
#[cfg(any(test, feature = "test-support"))]
pub use tests::{TestLock, WRAPPED_FIXTURE, check_credential_signature, test_lock};
