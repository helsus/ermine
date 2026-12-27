//! Durable node identity and Tailnet Lock state; files are replaced atomically.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use crate::small::invalid;
use base64::Engine as _;
use ermine_crypto::keys::{
    DiscoKeyPair, ExportRef, ExportableKey, MachineKeyPair, NetworkLockSeed, NodeKeyPair,
    NodeState, PersistState,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct DiskState {
    version: u8,
    keys: PersistState,
    #[serde(default)]
    disallowed_tka_state_ids: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub control_url: String,
    pub hostname: String,
}

#[derive(Debug)]
pub struct Stored {
    pub keys: NodeState,
    pub tka: Vec<Vec<u8>>,
    pub disallowed_tka: Vec<String>,
    pub imported: Option<Imported>,
}

#[derive(Serialize)]
struct DiskStateRef<'a> {
    version: u8,
    keys: PersistStateRef<'a>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    disallowed_tka_state_ids: &'a [String],
}
#[derive(Serialize)]
#[expect(clippy::struct_field_names, reason = "stable on-disk format")]
struct PersistStateRef<'a> {
    machine_key: ExportRef<'a, MachineKeyPair>,
    network_lock_key: ExportRef<'a, NetworkLockSeed>,
    node_key: ExportRef<'a, NodeKeyPair>,
}

#[cfg(test)]
pub fn load_or_create(path: &Path) -> io::Result<NodeState> {
    load(path, None).map(|stored| stored.keys)
}

pub fn load(path: &Path, tailscaled: Option<&Path>) -> io::Result<Stored> {
    // A missing source matters only without a state of our own.
    if let Some(source) = tailscaled.filter(|s| s.exists()) {
        check_import_source(path, source)?;
    }
    let parent = crate::persist::parent(path);
    match read_state(path) {
        // A rival creator syncs its own link; a start writes nothing to flash.
        Ok(state) => return Ok(state),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }

    let (state, imported, disallowed) = match tailscaled {
        Some(source) => {
            let (keys, imported, disallowed) = import_tailscaled(source)?;
            (keys, Some(imported), disallowed)
        }
        None => (NodeState::generate()?, None, Vec::new()),
    };
    fs::create_dir_all(parent)?;
    let bytes = encode(&state, &disallowed)?;
    let mut temp = create_temp(parent, &bytes, true)?;

    let published = match fs::hard_link(&temp.0, path) {
        Ok(()) => {
            // The lock of an identity that was here before.
            remove_tka(path)?;
            true
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e),
    };
    // Both directory changes must be durable before an identity, ours or a rival's, is returned.
    fs::remove_file(&temp.0)?;
    temp.1 = false;
    sync_directory_chain(parent)?;
    if published {
        Ok(Stored {
            keys: state,
            tka: Vec::new(),
            disallowed_tka: disallowed,
            imported,
        })
    } else {
        read_state(path)
    }
}

fn encode(state: &NodeState, disallowed: &[String]) -> io::Result<Zeroizing<Vec<u8>>> {
    let disk = DiskStateRef {
        version: 1,
        keys: PersistStateRef {
            machine_key: state.machine_keys.export_ref(),
            network_lock_key: state.network_lock_seed.export_ref(),
            node_key: state.node_keys.export_ref(),
        },
        disallowed_tka_state_ids: disallowed,
    };
    let capacity = disallowed.iter().map(|id| id.len() + 3).sum::<usize>() + 1024;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    serde_json::to_writer(&mut *bytes, &disk).map_err(io::Error::other)?;
    Ok(bytes)
}

pub fn replace_keys(path: &Path, keys: &NodeState, disallowed: &[String]) -> io::Result<()> {
    crate::persist::write(path, &encode(keys, disallowed)?).map(drop)
}

/// Whether `replace_keys` could save now, tried beside the state file.
pub fn check_writable(path: &Path, keys: &NodeState, disallowed: &[String]) -> io::Result<()> {
    let bytes = encode(keys, disallowed)?;
    create_temp(crate::persist::parent(path), &bytes, true).map(drop)
}

/// Refuse a tailscaled source that is, or aliases, a file ermine writes.
fn check_import_source(path: &Path, source: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let id = |m: &fs::Metadata| (m.dev(), m.ino());
    let real = fs::canonicalize(source)?;
    let file = id(&fs::metadata(&real)?);
    let dir = real.parent().map(fs::metadata).transpose()?.map(|m| id(&m));
    for dest in [path.to_path_buf(), tka_path(path), sibling(path, ".dns")] {
        let same_file = fs::metadata(&dest).is_ok_and(|m| id(&m) == file);
        let same_entry = dest
            .file_name()
            .is_some_and(|name| Some(name) == real.file_name())
            && fs::metadata(crate::persist::parent(&dest)).is_ok_and(|m| Some(id(&m)) == dir);
        if same_file || same_entry {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "--tailscaled-state {} would be overwritten by ermine's state {}",
                    source.display(),
                    dest.display()
                ),
            ));
        }
    }
    Ok(())
}

pub fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn tka_path(path: &Path) -> PathBuf {
    sibling(path, ".tka")
}

pub fn save_tka<'a>(path: &Path, aums: impl Iterator<Item = &'a [u8]>) -> io::Result<()> {
    let mut text = String::new();
    for aum in aums {
        base64::engine::general_purpose::STANDARD.encode_string(aum, &mut text);
        text.push('\n');
    }
    if text.len() > MAX_STATE {
        return Err(invalid("Tailnet Lock state would exceed its size limit"));
    }
    save_sibling(path, ".tka", text.as_bytes())
}

pub fn save_sibling(path: &Path, suffix: &str, data: &[u8]) -> io::Result<()> {
    crate::persist::write(&sibling(path, suffix), data).map(drop)
}

pub fn read_sibling(path: &Path, suffix: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    read_private(&sibling(path, suffix), limit)
}

pub fn remove_tka(path: &Path) -> io::Result<()> {
    crate::persist::remove(&tka_path(path)).map(drop)
}

fn read_tka(path: &Path) -> io::Result<Vec<Vec<u8>>> {
    let data = match read_private(&tka_path(path), MAX_STATE) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    data.split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .map(base64_decode)
        .collect::<Option<_>>()
        .ok_or_else(|| invalid("invalid stored AUM"))
}

pub(crate) fn sync_directory_chain(parent: &Path) -> io::Result<()> {
    // create_dir_all may add several ancestors: sync the entry of each in its parent.
    for directory in parent
        .ancestors()
        .filter(|path| !path.as_os_str().is_empty())
        .chain(parent.is_relative().then_some(Path::new(".")))
    {
        match sync_dir(directory) {
            // An ancestor we may enter but not list: the file itself is saved.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && directory != parent => break,
            other => other?,
        }
    }
    Ok(())
}

/// fsync of a directory; root and ramfs-like filesystems (Keenetic) reject it with EINVAL,
/// which is no error.
pub fn sync_dir(directory: &Path) -> io::Result<()> {
    tolerate_unsyncable(File::open(directory)?.sync_all())
}

fn tolerate_unsyncable(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        other => other,
    }
}

pub(crate) struct TempFile(pub(crate) PathBuf, pub(crate) bool);
impl Drop for TempFile {
    fn drop(&mut self) {
        if self.1 {
            let _ = fs::remove_file(&self.0);
        }
    }
}

/// Removes staging files, which hold keys, that a power cut left next to the state file.
pub fn sweep_temps(state: &Path) {
    let parent = crate::persist::parent(state);
    for entry in fs::read_dir(parent).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let ours = name
            .to_str()
            .and_then(|n| n.strip_suffix(".tmp"))
            .is_some_and(|n| n.starts_with(TEMP_PREFIX));
        // `ermine login` may be writing one now. A time ahead of a router's clock is old.
        let fresh = || {
            let age = entry.metadata().ok()?.modified().ok()?.elapsed().ok()?;
            Some(age < std::time::Duration::from_secs(60))
        };
        if ours && fresh() != Some(true) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

const TEMP_PREFIX: &str = ".ermine-state-";

// Written, synced if asked, and closed; removed on any error.
pub(crate) fn create_temp(parent: &Path, bytes: &[u8], sync: bool) -> io::Result<TempFile> {
    for _ in 0..16 {
        let mut random = [0_u8; 16];
        ermine_crypto::random::fill(&mut random)?;
        let a = u64::from_ne_bytes(random[..8].try_into().map_err(io::Error::other)?);
        let b = u64::from_ne_bytes(random[8..].try_into().map_err(io::Error::other)?);
        let path = parent.join(format!("{TEMP_PREFIX}{a:016x}{b:016x}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                let temp = TempFile(path, true);
                file.write_all(bytes)?;
                if sync {
                    file.sync_all()?;
                }
                return Ok(temp);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique state staging file",
    ))
}

const MAX_STATE: usize = 256 * 1024;

#[inline(never)]
pub fn read_private(path: &Path, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    // Checks go to the opened file, not the path. Nonblocking, as the path may name a FIFO.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "state must be a regular file with permissions 0600 or stricter",
        ));
    }
    // Full size at once: growing would leave unwiped copies of the secrets behind.
    let mut data = Zeroizing::new(Vec::with_capacity(limit + 1));
    file.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(invalid("state file too large"));
    }
    Ok(data)
}

fn read_state(path: &Path) -> io::Result<Stored> {
    let data = read_private(path, MAX_STATE)?;
    let disk: DiskState =
        serde_json::from_slice(&data).map_err(|error| invalid(crate::json::diagnostic(&error)))?;
    if disk.version != 1 {
        return Err(invalid("unsupported state version"));
    }
    Ok(Stored {
        keys: NodeState {
            machine_keys: disk.keys.machine_key.into_key(),
            network_lock_seed: disk.keys.network_lock_key.into_key(),
            node_keys: disk.keys.node_key.into_key(),
            // New on each start, as in tailscaled: peers then end their old sessions.
            disco_keys: DiscoKeyPair::try_random()?,
        },
        tka: read_tka(path)?,
        disallowed_tka: disk.disallowed_tka_state_ids,
        imported: None,
    })
}

/// JSON leaves keyed by dotted path: in keys `~` is `~0`, `.` is `~1`, an empty key `~2`. Strings,
/// integers and bools are kept as text; nulls and floats are dropped.
pub type Flat = Vec<(String, Zeroizing<String>)>;
const MAX_FLAT: usize = 65_536;
const MAX_FLAT_DEPTH: u8 = 8;
// Every value keeps its own full path.
const MAX_FLAT_PATH: usize = 512;

pub fn flatten<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Flat, D::Error> {
    let mut out = Vec::new();
    d.deserialize_any(Level {
        out: &mut out,
        path: String::new(),
        depth: 0,
    })?;
    Ok(out)
}
pub fn flat_json(bytes: &[u8]) -> io::Result<Flat> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    flatten(&mut de)
        .and_then(|flat| de.end().map(|()| flat))
        .map_err(|e| invalid(crate::json::diagnostic(&e)))
}
pub fn flat_get<'f>(flat: &'f Flat, path: &str) -> Option<&'f str> {
    flat.iter()
        .find(|(p, _)| p == path)
        .map(|(_, v)| v.as_str())
}
fn append_flat_segment(encoded: &mut String, key: &str) {
    if key.is_empty() {
        encoded.push_str("~2");
        return;
    }
    for c in key.chars() {
        match c {
            '~' => encoded.push_str("~0"),
            '.' => encoded.push_str("~1"),
            _ => encoded.push(c),
        }
    }
}

fn flat_segment(key: &str) -> String {
    let mut encoded = String::with_capacity(key.len());
    append_flat_segment(&mut encoded, key);
    encoded
}

struct Level<'o> {
    out: &'o mut Flat,
    path: String,
    depth: u8,
}
impl Level<'_> {
    fn leaf<E: serde::de::Error>(self, value: String) -> Result<(), E> {
        if self.out.len() >= MAX_FLAT {
            return Err(E::custom("JSON has too many values"));
        }
        self.out.push((self.path, Zeroizing::new(value)));
        Ok(())
    }
    fn child<E: serde::de::Error>(&mut self, key: &str) -> Result<Level<'_>, E> {
        if self.depth >= MAX_FLAT_DEPTH {
            return Err(E::custom("JSON nested too deeply"));
        }
        let mut path = String::with_capacity(self.path.len() + 1 + key.len());
        if !self.path.is_empty() {
            path.push_str(&self.path);
            path.push('.');
        }
        append_flat_segment(&mut path, key);
        if path.len() > MAX_FLAT_PATH {
            return Err(E::custom("JSON key too long"));
        }
        Ok(Level {
            out: self.out,
            path,
            depth: self.depth + 1,
        })
    }
}
impl<'de> serde::de::DeserializeSeed<'de> for Level<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de> serde::de::Visitor<'de> for Level<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<(), E> {
        self.leaf(if v { "true" } else { "false" }.to_owned())
    }
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<(), E> {
        self.leaf(v.to_string())
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<(), E> {
        self.leaf(v.to_string())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<(), E> {
        self.leaf(v.to_owned())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        let mut i = 0usize;
        while seq
            .next_element_seed(self.child(&i.to_string())?)?
            .is_some()
        {
            i += 1;
        }
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        if self.depth == 0 {
            self.out.push((String::new(), Zeroizing::default()));
        }
        while let Some(key) = map.next_key::<String>()? {
            map.next_value_seed(self.child(&key)?)?;
        }
        Ok(())
    }
}

pub fn base64_decode(text: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

fn hex_key(text: Option<&str>, prefix: &str, out: &mut [u8]) -> io::Result<()> {
    let digits = text
        .and_then(|t| t.strip_prefix(prefix))
        .filter(|d| d.len() == 2 * out.len())
        .ok_or_else(|| invalid("invalid key in tailscaled state"))?;
    hex::decode_to_slice(digits, out).map_err(|_| invalid("invalid key hex"))
}

/// Read-only import of tailscaled's `ipn/store` file: base64 values keyed by state key.
#[inline(never)]
pub fn import_tailscaled(path: &Path) -> io::Result<(NodeState, Imported, Vec<String>)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(invalid("tailscaled state is not a regular file"));
    }
    let mut data = Zeroizing::new(Vec::with_capacity(1024 * 1024 + 1));
    file.take(1024 * 1024 + 1).read_to_end(&mut data)?;
    if data.len() > 1024 * 1024 {
        return Err(invalid("tailscaled state file too large"));
    }
    let store = flat_json(&data)?;
    let value = |key: &str| -> io::Result<Zeroizing<Vec<u8>>> {
        let encoded = flat_get(&store, &flat_segment(key)).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("tailscaled state lacks {key}, or is encrypted: start tailscaled once with --encrypt-state=false"),
            )
        })?;
        base64_decode(encoded)
            .map(Zeroizing::new)
            .ok_or_else(|| invalid("invalid base64 in tailscaled state"))
    };
    let mut machine = Zeroizing::new([0u8; 32]);
    hex_key(
        std::str::from_utf8(&value("_machinekey")?).ok(),
        "privkey:",
        &mut *machine,
    )?;
    let profiles = flat_json(&value("_profiles")?)?;
    let keys: Vec<(&str, &str)> = profiles
        .iter()
        .filter_map(|(p, v)| Some((p.strip_suffix(".Key")?, v.as_str())))
        .filter(|(id, _)| !id.contains('.'))
        .collect();
    let current = match value("_current-profile") {
        Ok(key) => String::from_utf8(key.to_vec()).map_err(|_| invalid("invalid profile key"))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound && keys.len() == 1 => {
            keys.first().map_or_default(|(_, k)| (*k).to_owned())
        }
        Err(e) => return Err(e),
    };
    let (id, _) = keys
        .iter()
        .find(|(_, k)| **k == current)
        .ok_or_else(|| invalid("tailscaled current profile is missing"))?;
    let field = |name: &str| flat_get(&profiles, &format!("{id}.{name}")).unwrap_or_default();
    let prefs = flat_json(&value(&current)?)?;
    let node_key = flat_get(&prefs, "Config.PrivateNodeKey")
        .ok_or_else(|| invalid("tailscaled profile has no node identity"))?;
    let mut node = Zeroizing::new([0u8; 32]);
    hex_key(Some(node_key), "privkey:", &mut *node)?;
    if *machine == [0; 32] || *node == [0; 32] {
        return Err(invalid("tailscaled profile is logged out"));
    }
    // NLPrivate is an Ed25519 private key: seed followed by the public key.
    let mut seed = Zeroizing::new([0u8; 32]);
    match flat_get(&prefs, "Config.NetworkLockKey").filter(|k| !k.is_empty()) {
        Some(nl_key) => {
            let mut nl = Zeroizing::new([0u8; 64]);
            hex_key(Some(nl_key), "nlpriv:", &mut *nl)?;
            seed.copy_from_slice(&nl[..32]);
        }
        None => ermine_crypto::random::fill(&mut *seed)?,
    }
    if *seed == [0; 32] {
        ermine_crypto::random::fill(&mut *seed)?;
    }
    let keys = NodeState {
        machine_keys: MachineKeyPair::from_bytes(*machine),
        network_lock_seed: NetworkLockSeed::from_bytes(*seed),
        node_keys: NodeKeyPair::from_bytes(*node),
        disco_keys: DiscoKeyPair::try_random()?,
    };
    let imported = Imported {
        control_url: flat_get(&prefs, "ControlURL")
            .filter(|u| !u.is_empty())
            .unwrap_or(field("ControlURL"))
            .to_owned(),
        hostname: flat_get(&prefs, "Hostname").unwrap_or_default().to_owned(),
    };
    let disallowed: Vec<String> = prefs
        .iter()
        .filter(|(p, _)| {
            p.strip_prefix("Config.DisallowedTKAStateIDs.")
                .is_some_and(|i| i.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(|(_, v)| v.to_string())
        .collect();
    if disallowed.len() > 256 || disallowed.iter().any(|id| id.len() > 64) {
        return Err(invalid("too many disallowed Tailnet Lock state IDs"));
    }
    Ok((keys, imported, disallowed))
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

pub fn parse_head(text: &str) -> Option<[u8; 32]> {
    if text.len() != 52 {
        return None;
    }
    let mut out = [0u8; 32];
    let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
    for c in text.bytes() {
        let v = BASE32.iter().position(|&a| a == c)?;
        acc = (acc << 5) | u32::try_from(v).ok()?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(n)? = u8::try_from((acc >> bits) & 0xff).ok()?;
            n += 1;
        }
    }
    // Go's non-strict decoder ignores the 4 trailing bits.
    (n == 32).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::symlink,
        sync::{Arc, Barrier},
    };

    #[test]
    fn head_encoding_keeps_go_trailing_bit_and_case_rules() {
        let text = base32(&[255; 32]);
        assert_eq!(text, "777777777777777777777777777777777777777777777777777Q");
        for suffix in b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" {
            let mut head = text.clone().into_bytes();
            head[51] = *suffix;
            let parsed = parse_head(&String::from_utf8(head).unwrap());
            let mut expected = [255; 32];
            if *suffix <= b'P' && *suffix >= b'A' {
                expected[31] &= !1;
            }
            assert_eq!(parsed, Some(expected));
        }
        assert_eq!(parse_head(&text.to_lowercase()), None);
        assert_eq!(parse_head(&(text.clone() + "=")), None);
        assert_eq!(parse_head(&text[..51]), None);
        assert_eq!(base32(b"foo"), "MZXW6");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(b"fo"), "MZXQ");
    }

    #[test]
    fn literal_dotted_keys_cannot_impersonate_nested_fields() -> io::Result<()> {
        let flat = flat_json(br#"{"Config.PrivateNodeKey":"wrong","Config":{"PrivateNodeKey":"right"},"a~1b":"tilde","a.b":"dot"}"#)?;
        assert_eq!(flat_get(&flat, "Config.PrivateNodeKey"), Some("right"));
        let names: std::collections::HashSet<_> = flat.iter().map(|(name, _)| name).collect();
        assert_eq!(names.len(), flat.len());
        Ok(())
    }

    #[test]
    fn directory_fsync_einval_is_not_an_error() {
        let einval = io::Error::from_raw_os_error(libc::EINVAL);
        assert!(tolerate_unsyncable(Err(einval)).is_ok());
        assert!(tolerate_unsyncable(Ok(())).is_ok());
        let eio = io::Error::from_raw_os_error(libc::EIO);
        assert!(tolerate_unsyncable(Err(eio)).is_err());
    }

    #[test]
    fn invalid_state_diagnostic_does_not_echo_secret() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let path = dir.join("state.json");
        fs::write(&path, br#"{"version":"sensitive-state-value"}"#)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let Err(error) = read_state(&path) else {
            panic!("invalid state accepted");
        };
        assert!(error.to_string().contains("invalid JSON (Data"));
        assert!(!error.to_string().contains("sensitive-state-value"));
        assert!(!format!("{error:?}").contains("sensitive-state-value"));
        Ok(())
    }

    #[test]
    fn the_state_file_format_is_stable() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let path = dir.join("state.json");
        let fixture = format!(
            r#"{{"version":1,"keys":{{"machine_key":"privkey:{}","network_lock_key":"nlpriv:{}","node_key":"privkey:{}"}}}}"#,
            "01".repeat(32),
            "02".repeat(32),
            "03".repeat(32)
        );
        fs::write(&path, fixture.as_bytes())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let keys = load_or_create(&path)?;
        assert_eq!(keys.machine_keys.bytes(), &[1; 32]);
        assert_eq!(keys.network_lock_seed.bytes(), &[2; 32]);
        assert_eq!(keys.node_keys.bytes(), &[3; 32]);
        // Public key independently verified with ts_keys 0.6.1.
        assert_eq!(
            keys.node_keys.public().bytes(),
            &[
                93, 254, 221, 59, 107, 212, 127, 111, 162, 142, 225, 93, 150, 157, 91, 176, 234,
                83, 119, 77, 72, 139, 218, 249, 223, 28, 110, 1, 36, 179, 239, 34
            ]
        );
        assert_eq!(fs::read(&path)?, fixture.as_bytes());
        Ok(())
    }

    #[test]
    fn a_newer_or_oversized_state_file_is_refused_and_kept() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let path = dir.join("state.json");
        load(&path, None)?;
        let good = fs::read_to_string(&path)?;
        let newer = good.replacen("\"version\":1", "\"version\":2", 1);
        assert!(newer != good, "no version field");
        let large = good + &" ".repeat(MAX_STATE);
        for (text, want) in [
            (newer, "unsupported state version"),
            (large, "state file too large"),
        ] {
            fs::write(&path, &text)?;
            let error = load(&path, None).map(drop).expect_err(want);
            assert_eq!(error.to_string(), want);
            assert!(fs::read_to_string(&path)? == text, "{want}: rewritten");
        }
        assert!(save_tka(&path, [vec![0; MAX_STATE].as_slice()].into_iter()).is_err());
        assert!(!tka_path(&path).exists());
        Ok(())
    }

    #[test]
    fn concurrent_creation_publishes_one_private_identity() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let path = dir.join("state.json");
        let barrier = Arc::new(Barrier::new(8));
        let results = std::thread::scope(|scope| -> io::Result<Vec<_>> {
            let mut threads = Vec::new();
            for _ in 0..8 {
                let barrier = barrier.clone();
                let path = &path;
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    load_or_create(path)
                        .map(|keys| (keys.machine_keys.public(), keys.node_keys.public()))
                }));
            }
            threads
                .into_iter()
                .map(|thread| {
                    thread
                        .join()
                        .map_err(|_| io::Error::other("initialization thread panicked"))?
                })
                .collect()
        })?;
        assert!(results.iter().all(|keys| keys == &results[0]));
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::read_dir(&dir)?.count(),
            1,
            "temporary files must be cleaned up"
        );
        Ok(())
    }

    #[test]
    fn refuses_corruption_permissions_and_symlinks_without_replacing_state() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let path = dir.join("state.json");
        let first = load_or_create(&path)?;
        assert_eq!(
            load_or_create(&path)?.node_keys.public(),
            first.node_keys.public()
        );
        let original = fs::read(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(
            matches!(load_or_create(&path), Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let link = dir.join("link");
        symlink(&path, &link)?;
        assert!(load_or_create(&link).is_err());
        assert_eq!(fs::read(&path)?, original);
        fs::write(&path, b"not json")?;
        assert!(matches!(load_or_create(&path), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert_eq!(fs::read(&path)?, b"not json");
        Ok(())
    }

    #[test]
    fn staging_files_of_a_power_cut_are_swept() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let name = |n: &str| dir.join(n);
        let aged = |n: &str, time: std::time::SystemTime| {
            File::create(name(n)).and_then(|f| f.set_modified(time))
        };
        let (now, hour) = (
            std::time::SystemTime::now(),
            std::time::Duration::from_hours(1),
        );
        aged(".ermine-state-1.tmp", now - hour)?;
        aged(".ermine-state-2.tmp", now + hour)?;
        aged(".ermine-state-3.tmp", now)?;
        aged("state.json", now - hour)?;
        sweep_temps(&name("state.json"));
        assert!(!name(".ermine-state-1.tmp").exists() && !name(".ermine-state-2.tmp").exists());
        assert!(name(".ermine-state-3.tmp").exists() && name("state.json").exists());
        Ok(())
    }

    #[test]
    fn staging_file_is_removed_on_error() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let failed = (|| -> io::Result<()> {
            let _temp = create_temp(&dir, b"", false)?;
            Err(io::Error::other("simulated write failure"))
        })();
        assert!(failed.is_err());
        assert_eq!(fs::read_dir(&dir)?.count(), 0);
        Ok(())
    }

    #[test]
    fn initializes_nested_directories_and_reuses_identity() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let path = dir.join("new/nested/state.json");
        let first = load_or_create(&path)?;
        assert_eq!(
            load_or_create(&path)?.node_keys.public(),
            first.node_keys.public()
        );
        assert_eq!(
            fs::read_dir(path.parent().ok_or_else(|| io::Error::other("no parent"))?)?.count(),
            1
        );
        Ok(())
    }

    // Proves nothing as root, which may list any directory.
    #[test]
    fn an_unlistable_ancestor_does_not_fail_a_saved_state() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state-unlistable")?;
        let middle = dir.join("middle");
        let path = middle.join("own/state.json");
        fs::create_dir_all(crate::persist::parent(&path))?;
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o311))?;
        let created = load_or_create(&path).map(drop);
        let replaced = NodeState::generate().and_then(|keys| replace_keys(&path, &keys, &[]));
        // Before the asserts, or the directory could not be removed.
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o700))?;
        created?;
        replaced
    }

    #[test]
    fn fifo_is_rejected_without_waiting_for_a_writer() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let path = dir.join("fifo");
        if !std::process::Command::new("mkfifo")
            .arg(&path)
            .status()?
            .success()
        {
            return Err(io::Error::other("mkfifo failed"));
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(load_or_create(&path).is_err());
        });
        let rejected = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .map_err(io::Error::other)?;
        assert!(rejected);
        Ok(())
    }

    fn tailscaled_fixture(dir: &Path) -> io::Result<PathBuf> {
        use base64::Engine as _;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let nl = format!("nlpriv:{}{}", "05".repeat(32), "aa".repeat(32));
        let prefs = format!(
            r#"{{"ControlURL":"https://controlplane.tailscale.com","RouteAll":true,"ExitNodeID":"","ExitNodeIP":"","Hostname":"keenetic","AdvertiseRoutes":["192.168.1.0/24","0.0.0.0/0","::/0"],"WantRunning":true,"Config":{{"PrivateNodeKey":"privkey:{}","OldPrivateNodeKey":"privkey:{}","UserProfile":{{"ID":1,"LoginName":"user@example.com"}},"NetworkLockKey":"{nl}","NodeID":"nABCDEF1CNTRL","DisallowedTKAStateIDs":["7:300","1:2"]}}}}"#,
            "03".repeat(32),
            "00".repeat(32)
        );
        let profiles = r#"{"a1b2":{"ID":"a1b2","Name":"user@example.com","NetworkProfile":{"MagicDNSName":"tail1234.ts.net","DomainName":"user@example.com"},"Key":"profile-a1b2","UserProfile":{"ID":1},"NodeID":"nABCDEF1CNTRL","LocalUserID":"","ControlURL":"https://controlplane.tailscale.com"}}"#;
        let store = format!(
            "{{\n  \"_current-profile\": \"{}\",\n  \"_machinekey\": \"{}\",\n  \"_profiles\": \"{}\",\n  \"profile-a1b2\": \"{}\"\n}}",
            b64("profile-a1b2"),
            b64(&format!("privkey:{}", "01".repeat(32))),
            b64(profiles),
            b64(&prefs)
        );
        let path = dir.join("tailscaled.state");
        fs::write(&path, store)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
        Ok(path)
    }

    #[test]
    fn imports_tailscaled_identity_read_only_and_persists_it() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let source = tailscaled_fixture(&dir)?;
        let before = fs::read(&source)?;
        let modified = fs::metadata(&source)?.modified()?;
        let path = dir.join("ermine/state.json");
        let stored = load(&path, Some(&source))?;
        assert_eq!(stored.keys.machine_keys.bytes(), &[1; 32]);
        assert_eq!(stored.keys.node_keys.bytes(), &[3; 32]);
        assert_eq!(stored.keys.network_lock_seed.bytes(), &[5; 32]);
        let imported = stored.imported.ok_or(io::ErrorKind::NotFound)?;
        assert_eq!(imported.control_url, "https://controlplane.tailscale.com");
        assert_eq!(imported.hostname, "keenetic");
        assert_eq!(stored.disallowed_tka, ["7:300", "1:2"]);
        assert_eq!(fs::read(&source)?, before);
        assert_eq!(fs::metadata(&source)?.modified()?, modified);
        assert!(load(&path, Some(&dir.join("gone"))).is_ok());
        let again = load(&path, None)?;
        assert_eq!(again.keys.node_keys.bytes(), &[3; 32]);
        assert!(again.imported.is_none());
        assert_eq!(again.disallowed_tka, ["7:300", "1:2"]);
        Ok(())
    }

    #[test]
    fn tailscaled_source_may_not_alias_any_state_file() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let source = tailscaled_fixture(&dir)?;
        let before = fs::read(&source)?;
        let sidecar = dir.join("node.tka");
        fs::copy(&source, &sidecar)?;
        let alias = dir.join("alias");
        symlink(&dir, &alias)?;
        let link = dir.join("link");
        symlink(&sidecar, &link)?;
        symlink(&sidecar, dir.join("other.tka"))?;
        for (state, from) in [
            (source.clone(), source.clone()),
            (dir.join("node"), sidecar.clone()),
            (alias.join("node"), sidecar.clone()),
            (dir.join("other"), sidecar.clone()),
            (dir.join("node"), link.clone()),
            (alias.join("node"), link.clone()),
        ] {
            let err = load(&state, Some(&from)).err();
            assert_eq!(
                err.map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput),
                "{state:?} {from:?}"
            );
        }
        assert_eq!(fs::read(&sidecar)?, before);
        let state = dir.join("hard.json");
        fs::hard_link(&source, &state)?;
        assert!(load(&state, Some(&source)).is_err());
        fs::remove_file(&state)?;
        assert_eq!(fs::read(&source)?, before);
        assert!(load(&dir.join("ermine.json"), Some(&source)).is_ok());
        Ok(())
    }

    #[test]
    fn tailscaled_import_rejects_logged_out_and_malformed_stores() -> io::Result<()> {
        use base64::Engine as _;
        let dir = crate::testing::TempDir::new("state")?;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let logged_out = format!(
            r#"{{"_machinekey":"{}","_profiles":"{}","profile-x":"{}"}}"#,
            b64(&format!("privkey:{}", "01".repeat(32))),
            b64(r#"{"x":{"ID":"x","Key":"profile-x"}}"#),
            b64(&format!(
                r#"{{"Config":{{"PrivateNodeKey":"privkey:{}"}}}}"#,
                "00".repeat(32)
            ))
        );
        for (name, body) in [
            ("logged-out", logged_out.as_str()),
            ("not-json", "{"),
            ("no-machine", r#"{"_profiles":"e30="}"#),
        ] {
            let path = dir.join(name);
            fs::write(&path, body)?;
            assert!(import_tailscaled(&path).is_err(), "{name}");
        }
        let sealed = dir.join("sealed");
        fs::write(&sealed, r#"{"key":{},"nonce":"AA==","data":"AA=="}"#)?;
        let error = import_tailscaled(&sealed).err().map(|e| e.to_string());
        assert!(
            error
                .as_ref()
                .is_some_and(|e| e.contains("--encrypt-state")),
            "{error:?}"
        );
        Ok(())
    }

    #[test]
    fn base64_and_flat_json_follow_go_encodings() -> io::Result<()> {
        use base64::Engine as _;
        let std = base64::engine::general_purpose::STANDARD;
        for len in 0..8u8 {
            let data: Vec<u8> = (0..len).map(|i| i.wrapping_mul(97)).collect();
            assert_eq!(base64_decode(std.encode(&data)), Some(data));
        }
        for bad in ["QQ", "QR==", "Q===", "QUJD=", "QU*D"] {
            assert_eq!(base64_decode(bad), None, "{bad}");
        }
        let flat = flat_json(br#"{"a":{"b":[1,"x",true,null,1.5]},"c":{}}"#)?;
        let paths: Vec<(&str, &str)> = flat.iter().map(|(p, v)| (p.as_str(), v.as_str())).collect();
        assert_eq!(
            paths,
            [("", ""), ("a.b.0", "1"), ("a.b.1", "x"), ("a.b.2", "true")]
        );
        assert!(matches!(flat_json(b"null")?.as_slice(), []));
        assert!(flat_json(&[b'['; 20]).is_err());
        Ok(())
    }

    #[test]
    fn a_long_key_is_not_copied_for_every_value() {
        let key = "k".repeat(MAX_FLAT_PATH + 1);
        assert!(flat_json(format!(r#"{{"{key}":[1,1]}}"#).as_bytes()).is_err());
        assert!(flat_json(format!(r#"{{"{}":1}}"#, &key[1..]).as_bytes()).is_ok());
    }

    #[test]
    fn a_new_identity_drops_the_lock_of_the_old_one() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("new-identity")?;
        let path = dir.join("state.json");
        load(&path, None)?;
        save_tka(&path, [b"genesis".as_slice()].into_iter())?;
        fs::remove_file(&path)?;
        load(&path, None)?;
        assert!(load(&path, None)?.tka.is_empty() && !tka_path(&path).exists());
        Ok(())
    }

    #[test]
    fn tka_chain_is_saved_atomically_beside_the_identity() -> io::Result<()> {
        let dir = crate::testing::TempDir::new("state")?;
        let path = dir.join("state.json");
        let first = load(&path, None)?;
        assert_eq!(first.tka.len(), 0);
        let aums: [&[u8]; 2] = [b"genesis", b"next"];
        save_tka(&path, aums.into_iter())?;
        let stored = load(&path, None)?;
        assert_eq!(stored.tka, [b"genesis".to_vec(), b"next".to_vec()]);
        assert_eq!(stored.keys.node_keys.bytes(), first.keys.node_keys.bytes());
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(tka_path(&path))?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&dir)?.count(), 2);
        assert_eq!(stored.disallowed_tka, [] as [String; 0]);
        remove_tka(&path)?;
        remove_tka(&path)?;
        assert_eq!(load(&path, None)?.tka, [] as [Vec<u8>; 0]);
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        Ok(())
    }
}
