//! AUM and `NodeKeySignature` structures, hashes, Ed25519 verification. Field keys and omitempty
//! rules mirror Go tka; hashes are BLAKE2s-256 over the typed re-encoding, so fields Go does not
//! decode never reach one.

use super::cbor::{self, Value};
use super::{KeyId, TkaError};

pub(super) const ADD_KEY: u8 = 1;
pub(super) const REMOVE_KEY: u8 = 2;
#[cfg(any(test, feature = "test-support"))]
pub(super) const NO_OP: u8 = 3;
pub(super) const UPDATE_KEY: u8 = 4;
pub(super) const CHECKPOINT: u8 = 5;
const KEY_25519: u8 = 1;
pub(super) const SIG_DIRECT: u8 = 1;
pub(super) const SIG_ROTATION: u8 = 2;
pub(super) const SIG_CREDENTIAL: u8 = 3;
const MAX_DISABLEMENT: usize = 32;
const MAX_KEYS: usize = 512;
const MAX_META_BYTES: usize = 512;

/// Go map[string]string; CBOR decoding already rejects duplicate keys.
pub(super) type Meta = Vec<(String, String)>;

pub(super) fn hash(bytes: &[u8]) -> [u8; 32] {
    ermine_crypto::blake2s::hash(&[bytes])
}

fn fields<'v, 'a>(value: &'v Value<'a>) -> Result<Vec<(u64, &'v Value<'a>)>, TkaError> {
    match value {
        // Go ignores keys that name no field.
        Value::Map(entries) => Ok(entries
            .iter()
            .filter_map(|(k, v)| match k {
                Value::Uint(k) => Some((*k, v)),
                _ => None,
            })
            .collect()),
        _ => Err(TkaError::Malformed),
    }
}
fn uint(value: &Value<'_>) -> Result<u64, TkaError> {
    match value {
        Value::Uint(n) => Ok(*n),
        Value::Null => Ok(0),
        _ => Err(TkaError::Malformed),
    }
}
fn small(value: &Value<'_>) -> Result<u8, TkaError> {
    u8::try_from(uint(value)?).map_err(|_| TkaError::Malformed)
}
fn nullable<'v, 'a, T>(
    value: &'v Value<'a>,
    parse: impl FnOnce(&'v Value<'a>) -> Result<T, TkaError>,
) -> Result<Option<T>, TkaError> {
    match value {
        Value::Null => Ok(None),
        v => parse(v).map(Some),
    }
}
fn opt_bytes(value: &Value<'_>) -> Result<Option<Vec<u8>>, TkaError> {
    match value {
        Value::Bytes(b) => Ok(Some(b.to_vec())),
        Value::Null => Ok(None),
        _ => Err(TkaError::Malformed),
    }
}
fn meta(value: &Value<'_>) -> Result<Option<Meta>, TkaError> {
    match value {
        Value::Null => Ok(None),
        Value::Map(entries) => entries
            .iter()
            .map(|(k, v)| match (k, v) {
                (Value::Text(k), Value::Text(v)) => Ok(((*k).to_owned(), (*v).to_owned())),
                _ => Err(TkaError::Malformed),
            })
            .collect::<Result<Meta, _>>()
            .map(Some),
        _ => Err(TkaError::Malformed),
    }
}
fn array<'v, 'a>(value: &'v Value<'a>) -> Result<Option<&'v [Value<'a>]>, TkaError> {
    match value {
        Value::Null => Ok(None),
        Value::Array(items) => Ok(Some(items)),
        _ => Err(TkaError::Malformed),
    }
}
fn nonempty(b: Option<&Vec<u8>>) -> Option<&[u8]> {
    b.map(Vec::as_slice).filter(|b| !b.is_empty())
}
pub(super) fn key_id(b: &[u8]) -> Result<KeyId, TkaError> {
    b.try_into().map_err(|_| TkaError::Malformed)
}
pub(super) fn node_binary(node: &[u8; 32]) -> Vec<u8> {
    [b"np".as_slice(), node].concat()
}
fn node_from_binary(b: &[u8]) -> Result<[u8; 32], TkaError> {
    b.strip_prefix(b"np")
        .ok_or(TkaError::Malformed)
        .and_then(key_id)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct WireKey {
    pub kind: u8,
    pub votes: u64,
    pub public: Option<Vec<u8>>,
    pub meta: Option<Meta>,
}
impl WireKey {
    fn parse(value: &Value<'_>) -> Result<Self, TkaError> {
        let mut out = Self::default();
        for (k, v) in fields(value)? {
            match k {
                1 => out.kind = small(v)?,
                2 => out.votes = uint(v)?,
                3 => out.public = opt_bytes(v)?,
                12 => out.meta = meta(v)?,
                _ => (),
            }
        }
        Ok(out)
    }
    fn encode(&self, out: &mut Vec<u8>) {
        let meta = self.meta.as_ref().filter(|m| !m.is_empty());
        cbor::head(out, 5, 3 + u64::from(meta.is_some()));
        cbor::uint(out, 1);
        cbor::uint(out, u64::from(self.kind));
        cbor::uint(out, 2);
        cbor::uint(out, self.votes);
        cbor::uint(out, 3);
        cbor::opt_bytes(out, self.public.as_deref());
        if let Some(meta) = meta {
            cbor::uint(out, 12);
            cbor::string_map(out, meta);
        }
    }
    pub(super) fn validate(&self) -> Result<(), TkaError> {
        let meta_bytes: usize = self
            .meta
            .iter()
            .flatten()
            .map(|(k, v)| k.len() + v.len())
            .sum();
        if self.votes == 0 || self.votes > 4096 || meta_bytes > MAX_META_BYTES {
            return Err(TkaError::Malformed);
        }
        if self.kind != KEY_25519 {
            return Err(TkaError::Malformed);
        }
        Ok(())
    }
    pub(super) fn id(&self) -> Result<super::Key, TkaError> {
        let public = key_id(self.public.as_deref().unwrap_or_default())?;
        let votes = u32::try_from(self.votes).map_err(|_| TkaError::Malformed)?;
        Ok(super::Key { votes, public })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct WireState {
    pub last: Option<[u8; 32]>,
    pub disablement: Option<Vec<Vec<u8>>>,
    pub keys: Option<Vec<WireKey>>,
    pub id1: u64,
    pub id2: u64,
}
impl WireState {
    fn parse(value: &Value<'_>) -> Result<Self, TkaError> {
        let mut out = Self::default();
        for (k, v) in fields(value)? {
            match k {
                1 => {
                    out.last = opt_bytes(v)?.map(|b| key_id(&b)).transpose()?;
                }
                2 => {
                    out.disablement = array(v)?
                        .map(|items| {
                            items
                                .iter()
                                .map(|i| opt_bytes(i)?.ok_or(TkaError::Malformed))
                                .collect::<Result<Vec<_>, _>>()
                        })
                        .transpose()?;
                }
                3 => {
                    out.keys = array(v)?
                        .map(|items| items.iter().map(WireKey::parse).collect())
                        .transpose()?;
                }
                4 => out.id1 = uint(v)?,
                5 => out.id2 = uint(v)?,
                _ => (),
            }
        }
        Ok(out)
    }
    fn encode(&self, out: &mut Vec<u8>) {
        cbor::head(
            out,
            5,
            3 + u64::from(self.id1 != 0) + u64::from(self.id2 != 0),
        );
        cbor::uint(out, 1);
        cbor::opt_bytes(out, self.last.as_ref().map(<[u8; 32]>::as_slice));
        cbor::uint(out, 2);
        match &self.disablement {
            Some(values) => {
                cbor::head(out, 4, values.len() as u64);
                for value in values {
                    cbor::bytes(out, value);
                }
            }
            None => out.push(0xf6),
        }
        cbor::uint(out, 3);
        match &self.keys {
            Some(keys) => {
                cbor::head(out, 4, keys.len() as u64);
                for key in keys {
                    key.encode(out);
                }
            }
            None => out.push(0xf6),
        }
        if self.id1 != 0 {
            cbor::uint(out, 4);
            cbor::uint(out, self.id1);
        }
        if self.id2 != 0 {
            cbor::uint(out, 5);
            cbor::uint(out, self.id2);
        }
    }
    fn validate_checkpoint(&self) -> Result<(), TkaError> {
        let disablement = self.disablement.as_deref().unwrap_or_default();
        let keys = self.keys.as_deref().unwrap_or_default();
        if self.last.is_some()
            || disablement.is_empty()
            || disablement.len() > MAX_DISABLEMENT
            || disablement.iter().any(|d| d.len() != 32)
            || keys.is_empty()
            || keys.len() > MAX_KEYS
        {
            return Err(TkaError::Malformed);
        }
        for (i, d) in disablement.iter().enumerate() {
            if disablement[..i].contains(d) {
                return Err(TkaError::Malformed);
            }
        }
        for (i, key) in keys.iter().enumerate() {
            key.validate()?;
            if keys[..i].iter().any(|k| k.public == key.public) {
                return Err(TkaError::Malformed);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Signature {
    pub key_id: Option<Vec<u8>>,
    pub signature: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Aum {
    pub kind: u8,
    pub prev: Option<Vec<u8>>,
    pub key: Option<WireKey>,
    pub key_id: Option<Vec<u8>>,
    pub state: Option<WireState>,
    pub votes: Option<u64>,
    pub meta: Option<Meta>,
    pub signatures: Vec<Signature>,
    pub digest: [u8; 32],
    pub sig_digest: [u8; 32],
}
impl Aum {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, TkaError> {
        let value = cbor::decode(bytes).map_err(|_| TkaError::Malformed)?;
        let mut out = Self::default();
        for (k, v) in fields(&value)? {
            match k {
                1 => out.kind = small(v)?,
                2 => out.prev = opt_bytes(v)?,
                3 => out.key = nullable(v, WireKey::parse)?,
                4 => out.key_id = opt_bytes(v)?,
                5 => out.state = nullable(v, WireState::parse)?,
                6 => out.votes = nullable(v, uint)?,
                7 => out.meta = meta(v)?,
                23 => {
                    out.signatures = array(v)?
                        .unwrap_or_default()
                        .iter()
                        .map(|s| {
                            let mut sig = Signature::default();
                            for (k, v) in fields(s)? {
                                match k {
                                    1 => sig.key_id = opt_bytes(v)?,
                                    2 => sig.signature = opt_bytes(v)?,
                                    _ => (),
                                }
                            }
                            Ok(sig)
                        })
                        .collect::<Result<_, TkaError>>()?;
                }
                _ => (),
            }
        }
        out.digest = hash(&out.encode(true));
        out.sig_digest = hash(&out.encode(false));
        Ok(out)
    }
    fn encode(&self, signatures: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        let key_id = nonempty(self.key_id.as_ref());
        let meta = self.meta.as_ref().filter(|m| !m.is_empty());
        let signatures = signatures && !self.signatures.is_empty();
        let count = 2
            + u64::from(self.key.is_some())
            + u64::from(key_id.is_some())
            + u64::from(self.state.is_some())
            + u64::from(self.votes.is_some())
            + u64::from(meta.is_some())
            + u64::from(signatures);
        cbor::head(&mut out, 5, count);
        cbor::uint(&mut out, 1);
        cbor::uint(&mut out, u64::from(self.kind));
        cbor::uint(&mut out, 2);
        cbor::opt_bytes(&mut out, self.prev.as_deref());
        if let Some(key) = &self.key {
            cbor::uint(&mut out, 3);
            key.encode(&mut out);
        }
        if let Some(key_id) = key_id {
            cbor::uint(&mut out, 4);
            cbor::bytes(&mut out, key_id);
        }
        if let Some(state) = &self.state {
            cbor::uint(&mut out, 5);
            state.encode(&mut out);
        }
        if let Some(votes) = self.votes {
            cbor::uint(&mut out, 6);
            cbor::uint(&mut out, votes);
        }
        if let Some(meta) = meta {
            cbor::uint(&mut out, 7);
            cbor::string_map(&mut out, meta);
        }
        if signatures {
            cbor::uint(&mut out, 23);
            cbor::head(&mut out, 4, self.signatures.len() as u64);
            for sig in &self.signatures {
                cbor::head(&mut out, 5, 2);
                cbor::uint(&mut out, 1);
                cbor::opt_bytes(&mut out, sig.key_id.as_deref());
                cbor::uint(&mut out, 2);
                cbor::opt_bytes(&mut out, sig.signature.as_deref());
            }
        }
        out
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn serialize(&self) -> Vec<u8> {
        self.encode(true)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn hash(&self) -> [u8; 32] {
        hash(&self.encode(true))
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn sig_hash(&self) -> [u8; 32] {
        hash(&self.encode(false))
    }
    pub(super) fn validate(&self) -> Result<(), TkaError> {
        if let Some(key) = &self.key {
            key.validate()?;
        }
        if self.prev.as_ref().is_some_and(Vec::is_empty) {
            return Err(TkaError::Malformed);
        }
        if self.signatures.iter().any(|s| {
            s.key_id.as_ref().map_or(0, Vec::len) != 32
                || s.signature.as_ref().map_or(0, Vec::len) != 64
        }) {
            return Err(TkaError::Malformed);
        }
        if let Some(state) = &self.state {
            state.validate_checkpoint()?;
        }
        let only = |key: bool, key_id: bool, state: bool, update: bool| {
            (key || self.key.is_none())
                && (key_id || self.key_id.is_none())
                && (state || self.state.is_none())
                && (update || (self.votes.is_none() && self.meta.is_none()))
        };
        let ok = match self.kind {
            ADD_KEY => self.key.is_some() && only(true, false, false, false),
            REMOVE_KEY => {
                nonempty(self.key_id.as_ref()).is_some() && only(false, true, false, false)
            }
            UPDATE_KEY => {
                nonempty(self.key_id.as_ref()).is_some()
                    && (self.meta.is_some() || self.votes.is_some())
                    && only(false, true, false, true)
            }
            CHECKPOINT => self.state.is_some() && only(false, false, true, false),
            _ => true,
        };
        if ok { Ok(()) } else { Err(TkaError::Malformed) }
    }
    pub(super) fn parent(&self) -> Option<&[u8]> {
        self.prev.as_deref().filter(|p| !p.is_empty())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct NodeKeySignature {
    pub kind: u8,
    pub pubkey: Option<Vec<u8>>,
    pub key_id: Option<Vec<u8>>,
    pub signature: Option<Vec<u8>>,
    pub nested: Option<Box<NodeKeySignature>>,
    pub wrapping: Option<Vec<u8>>,
    pub sig_digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Rotation {
    pub prev_keys: Vec<[u8; 32]>,
    pub initial_direct: bool,
    pub initial_wrapping: Vec<u8>,
}

impl NodeKeySignature {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, TkaError> {
        let value = cbor::decode(bytes).map_err(|_| TkaError::Malformed)?;
        Self::from_value(&value)
    }
    fn from_value(value: &Value<'_>) -> Result<Self, TkaError> {
        let mut out = Self::default();
        for (k, v) in fields(value)? {
            match k {
                1 => out.kind = small(v)?,
                2 => out.pubkey = opt_bytes(v)?,
                3 => out.key_id = opt_bytes(v)?,
                4 => out.signature = opt_bytes(v)?,
                5 => {
                    out.nested = match v {
                        Value::Null => None,
                        v => Some(Box::new(Self::from_value(v)?)),
                    };
                }
                6 => out.wrapping = opt_bytes(v)?,
                _ => (),
            }
        }
        out.sig_digest = out.sig_hash();
        Ok(out)
    }
    fn encode(&self, out: &mut Vec<u8>, signature: bool) {
        let pubkey = nonempty(self.pubkey.as_ref());
        let key_id = nonempty(self.key_id.as_ref());
        let sig = nonempty(self.signature.as_ref()).filter(|_| signature);
        let wrapping = nonempty(self.wrapping.as_ref());
        let count = 1
            + u64::from(pubkey.is_some())
            + u64::from(key_id.is_some())
            + u64::from(sig.is_some())
            + u64::from(self.nested.is_some())
            + u64::from(wrapping.is_some());
        cbor::head(out, 5, count);
        cbor::uint(out, 1);
        cbor::uint(out, u64::from(self.kind));
        for (field, value) in [(2, pubkey), (3, key_id), (4, sig)] {
            if let Some(value) = value {
                cbor::uint(out, field);
                cbor::bytes(out, value);
            }
        }
        if let Some(nested) = &self.nested {
            cbor::uint(out, 5);
            nested.encode(out, true);
        }
        if let Some(wrapping) = wrapping {
            cbor::uint(out, 6);
            cbor::bytes(out, wrapping);
        }
    }
    pub(super) fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        self.encode(&mut out, true);
        out
    }
    pub(super) fn sig_hash(&self) -> [u8; 32] {
        let mut out = Vec::with_capacity(160);
        self.encode(&mut out, false);
        hash(&out)
    }
    fn wrapping_public(&self) -> Option<&[u8]> {
        if let Some(w) = nonempty(self.wrapping.as_ref()) {
            return Some(w);
        }
        match (self.kind, &self.nested) {
            (SIG_ROTATION, Some(nested)) => nested.wrapping_public(),
            _ => None,
        }
    }
    pub(super) fn authorizing_key_id(&self) -> Result<&[u8], TkaError> {
        match self.kind {
            SIG_DIRECT | SIG_CREDENTIAL => {
                nonempty(self.key_id.as_ref()).ok_or(TkaError::Malformed)
            }
            SIG_ROTATION => self
                .nested
                .as_ref()
                .ok_or(TkaError::Malformed)?
                .authorizing_key_id(),
            _ => Err(TkaError::Malformed),
        }
    }
    pub(super) fn verify(&self, node: &[u8; 32], key: &super::Key) -> Result<(), TkaError> {
        if self.kind != SIG_CREDENTIAL && self.pubkey.as_deref() != Some(&node_binary(node)) {
            return Err(TkaError::BadSignature);
        }
        let sig_hash = self.sig_digest;
        let signature = self.signature.as_deref().unwrap_or_default();
        match self.kind {
            SIG_ROTATION => {
                let nested = self.nested.as_ref().ok_or(TkaError::Malformed)?;
                let wrapping = nested.wrapping_public().ok_or(TkaError::Malformed)?;
                if wrapping.len() != 32 {
                    return Err(TkaError::Malformed);
                }
                if !ermine_crypto::ed25519::verify(wrapping, &sig_hash, signature) {
                    return Err(TkaError::BadSignature);
                }
                let nested_node = if nested.kind == SIG_CREDENTIAL {
                    [0; 32]
                } else {
                    node_from_binary(nested.pubkey.as_deref().unwrap_or_default())?
                };
                nested.verify(&nested_node, key)
            }
            SIG_DIRECT | SIG_CREDENTIAL => {
                if self.nested.is_some() {
                    return Err(TkaError::Malformed);
                }
                if ermine_crypto::ed25519::verify(&key.public, &sig_hash, signature) {
                    Ok(())
                } else {
                    Err(TkaError::BadSignature)
                }
            }
            _ => Err(TkaError::Malformed),
        }
    }
    pub(super) fn rotation(&self) -> Result<Option<Rotation>, TkaError> {
        if self.kind != SIG_ROTATION {
            return Ok(None);
        }
        let mut prev_keys = Vec::new();
        let mut nested = self.nested.as_deref();
        while let Some(sig) = nested {
            if let Some(key) = nonempty(sig.pubkey.as_ref()) {
                prev_keys.push(node_from_binary(key)?);
            }
            if sig.kind != SIG_ROTATION {
                break;
            }
            nested = sig.nested.as_deref();
        }
        let initial = nested.ok_or(TkaError::Malformed)?;
        Ok(Some(Rotation {
            prev_keys,
            initial_direct: initial.kind == SIG_DIRECT,
            initial_wrapping: initial.wrapping.clone().unwrap_or_default(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_preserves_null_empty_and_omitted_fields() {
        let key = WireKey {
            kind: 1,
            votes: 2,
            ..WireKey::default()
        };
        let mut out = Vec::new();
        key.encode(&mut out);
        assert_eq!(out, [0xa3, 1, 1, 2, 2, 3, 0xf6]);
        out.clear();
        WireKey {
            public: Some(Vec::new()),
            meta: Some(Vec::new()),
            ..key
        }
        .encode(&mut out);
        assert_eq!(out, [0xa3, 1, 1, 2, 2, 3, 0x40]);
        out.clear();
        WireState::default().encode(&mut out);
        assert_eq!(out, [0xa3, 1, 0xf6, 2, 0xf6, 3, 0xf6]);
        out.clear();
        WireState {
            disablement: Some(Vec::new()),
            keys: Some(Vec::new()),
            id2: 24,
            ..WireState::default()
        }
        .encode(&mut out);
        assert_eq!(out, [0xa4, 1, 0xf6, 2, 0x80, 3, 0x80, 5, 0x18, 24]);
        assert_eq!(Aum::default().encode(true), [0xa2, 1, 0, 2, 0xf6]);
        assert_eq!(NodeKeySignature::default().serialize(), [0xa1, 1, 0]);
    }
}
