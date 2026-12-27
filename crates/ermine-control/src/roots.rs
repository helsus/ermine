//! Trust roots: system CA certificates plus the additive `--ca-file`, parsed once.
use ermine_core::small::{invalid, lock};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const MAX_CA_FILE: u64 = 1024 * 1024;
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CERTS: usize = 1024;
const BUNDLES: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/cert.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/opt/etc/ssl/certs/ca-certificates.crt",
    "/opt/etc/ssl/cert.pem",
];
const DIRS: [&str; 2] = ["/etc/ssl/certs", "/opt/etc/ssl/certs"];

struct Sources {
    cert_file: Option<PathBuf>,
    cert_dir: Option<OsString>,
    bundles: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

impl Sources {
    fn from_env() -> Self {
        let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        Self {
            cert_file: var("SSL_CERT_FILE").map(PathBuf::from),
            cert_dir: var("SSL_CERT_DIR"),
            bundles: BUNDLES.iter().map(PathBuf::from).collect(),
            dirs: DIRS.iter().map(PathBuf::from).collect(),
        }
    }
}

struct Loader {
    store: RootCertStore,
    seen: HashSet<[u8; 32]>,
    bytes: u64,
    skipped: usize,
}

fn context(path: &Path, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

impl Loader {
    fn new() -> Self {
        Self {
            store: RootCertStore::empty(),
            seen: HashSet::new(),
            bytes: 0,
            skipped: 0,
        }
    }

    fn read(&mut self, path: &Path) -> io::Result<Result<Vec<u8>, io::Error>> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) => return Ok(Err(context(path, &error))),
        };
        let room = MAX_BYTES - self.bytes;
        // One byte more than the file, or the end costs another allocation.
        let size = file.metadata().map_or(0, |m| m.len()).min(room) + 1;
        let mut data = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        if let Err(error) = file.take(room + 1).read_to_end(&mut data) {
            return Ok(Err(context(path, &error)));
        }
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if len > room {
            return Err(invalid("CA certificates exceed 8 MiB"));
        }
        self.bytes += len;
        Ok(Ok(data))
    }

    fn add_pem(&mut self, pem: &[u8]) -> io::Result<()> {
        for item in CertificateDer::pem_slice_iter(pem) {
            let Ok(cert) = item else {
                self.skipped += 1;
                continue;
            };
            if !self
                .seen
                .insert(ermine_crypto::blake2s::hash(&[cert.as_ref()]))
            {
                continue;
            }
            if self.store.len() >= MAX_CERTS {
                return Err(invalid("more than 1024 CA certificates"));
            }
            if self.store.add_parsable_certificates([cert]).0 == 0 {
                self.skipped += 1;
            }
        }
        Ok(())
    }

    fn add_ca_file(&mut self, path: &Path) -> io::Result<()> {
        if std::fs::metadata(path)
            .map_err(|e| context(path, &e))?
            .len()
            > MAX_CA_FILE
        {
            return Err(invalid("control CA file exceeds 1 MiB"));
        }
        let certs = CertificateDer::pem_file_iter(path).map_err(io::Error::other)?;
        let mut count = 0usize;
        for cert in certs {
            self.store
                .add(cert.map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
            count += 1;
        }
        if count == 0 {
            return Err(invalid("control CA file contains no certificates"));
        }
        Ok(())
    }

    fn add_bundle(&mut self, path: &Path, required: bool) -> io::Result<bool> {
        let before = self.store.len();
        match self.read(path)? {
            Ok(data) => self.add_pem(&data)?,
            Err(error) if required => return Err(error),
            Err(_) => {}
        }
        Ok(self.store.len() > before)
    }

    fn add_dir(&mut self, dir: &Path, required: bool) -> io::Result<()> {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) if !required => return Ok(()),
            Err(error) => return Err(context(dir, &error)),
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                required
                    || path
                        .extension()
                        .is_some_and(|ext| ext == "pem" || ext == "crt")
            })
            .collect();
        ermine_core::small::sort(&mut paths);
        for path in paths {
            if !std::fs::metadata(&path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            match self.read(&path)? {
                Ok(data) => self.add_pem(&data)?,
                Err(_) => self.skipped += 1,
            }
        }
        Ok(())
    }
}

fn no_roots(searched: &[PathBuf]) -> io::Error {
    let list: Vec<_> = searched.iter().map(|p| p.display().to_string()).collect();
    io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "no CA certificates found (searched: {}); install a CA bundle (on Keenetic, \
             for example `opkg install ca-certificates`) or pass --ca-file",
            list.join(", ")
        ),
    )
}

fn load(ca_file: Option<&Path>, sources: &Sources) -> io::Result<RootCertStore> {
    let mut loader = Loader::new();
    if let Some(path) = ca_file {
        loader.add_ca_file(path)?;
    }
    let mut searched = Vec::new();
    if sources.cert_file.is_some() || sources.cert_dir.is_some() {
        if let Some(file) = &sources.cert_file {
            searched.push(file.clone());
            loader.add_bundle(file, true)?;
        }
        if let Some(dirs) = &sources.cert_dir {
            for dir in std::env::split_paths(dirs).filter(|d| !d.as_os_str().is_empty()) {
                loader.add_dir(&dir, true)?;
                searched.push(dir);
            }
        }
    } else {
        let mut found = false;
        for bundle in &sources.bundles {
            searched.push(bundle.clone());
            if loader.add_bundle(bundle, false)? {
                found = true;
                break;
            }
        }
        if !found {
            for dir in &sources.dirs {
                searched.push(dir.clone());
                loader.add_dir(dir, false)?;
            }
        }
    }
    if loader.skipped > 0 {
        tracing::warn!(
            "CA certificates: loaded {}, skipped {} malformed",
            loader.store.len(),
            loader.skipped
        );
    }
    if loader.store.is_empty() {
        return Err(no_roots(&searched));
    }
    Ok(loader.store)
}

pub(crate) fn cached<T: Clone>(
    cache: &Mutex<Option<(Option<PathBuf>, T)>>,
    ca_file: Option<&Path>,
    build: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let mut cache = lock(cache);
    if let Some((_, value)) = cache.as_ref().filter(|(key, _)| key.as_deref() == ca_file) {
        return Ok(value.clone());
    }
    let value = build()?;
    *cache = Some((ca_file.map(Path::to_path_buf), value.clone()));
    Ok(value)
}

pub fn root_store(ca_file: Option<&Path>) -> io::Result<Arc<RootCertStore>> {
    static CACHE: Mutex<Option<(Option<PathBuf>, Arc<RootCertStore>)>> = Mutex::new(None);
    cached(&CACHE, ca_file, || {
        Ok(Arc::new(load(ca_file, &Sources::from_env())?))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA1: &str = "-----BEGIN CERTIFICATE-----
MIIBjTCCATOgAwIBAgIUULElhkNRN4ZQAAJdWHFl+DgS32wwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQZXJtaW5lIHRlc3QgY2EgMTAgFw0yNjExMDExODM2MzVaGA8y
MTI2MTAwODE4MzYzNVowGzEZMBcGA1UEAwwQZXJtaW5lIHRlc3QgY2EgMTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABAFFO+jvXhUbwR33gL7u09tp70hSrpOAcg4P
sci8VVQ/cbSyjPKeKe0hP2UA09NCn/q8mE9Bs75+dtDqnMRSQpijUzBRMB0GA1Ud
DgQWBBSJHrum0Wq0jII8b0WVnQxhQuq22jAfBgNVHSMEGDAWgBSJHrum0Wq0jII8
b0WVnQxhQuq22jAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQCf
1hf3M+rS/Z875+KjAZs0qi4cb948LxBwl1w0JHxuFgIgbg9xBYYUVxfX89aPPsiQ
4lCQ/67sKMX6ibg2UEkMThQ=
-----END CERTIFICATE-----
";
    const CA2: &str = "-----BEGIN CERTIFICATE-----
MIIBjDCCATOgAwIBAgIUGj1jarSUurv25dMxZems+yyrfDEwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQZXJtaW5lIHRlc3QgY2EgMjAgFw0yNjExMDExODM2MzVaGA8y
MTI2MTAwODE4MzYzNVowGzEZMBcGA1UEAwwQZXJtaW5lIHRlc3QgY2EgMjBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABD6FLZBO0diDGKgR80ClBz5fsSku2/8nQZWz
DhdGkkhzt4fW3YW2dG1H5mxxwuj7ZpsIfaJ652Ed68P9FHAg2cajUzBRMB0GA1Ud
DgQWBBQC7m/1Do6B8McxqLHeYpL37cg2DDAfBgNVHSMEGDAWgBQC7m/1Do6B8Mcx
qLHeYpL37cg2DDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIBvN
0NIJu9pd9O9132FZwDdos+C0lLRZfR1b1h3pWyCsAiA6rQU+6k5rJ/NXj/SEps3W
P/4ESPP1VwO5hGxPTFOGTA==
-----END CERTIFICATE-----
";

    use ermine_core::testing::TempDir;

    fn put(dir: &Path, name: &str, data: &str) -> io::Result<PathBuf> {
        let path = dir.join(name);
        std::fs::write(&path, data)?;
        Ok(path)
    }

    #[test]
    fn a_file_is_read_with_one_allocation() -> io::Result<()> {
        let dir = TempDir::new("roots-read")?;
        let path = put(&dir, "ca.pem", &CA1.repeat(20))?;
        let mut loader = Loader::new();
        ermine_core::profile_memory::count_allocations(true);
        let data = loader.read(&path);
        let allocations = ermine_core::profile_memory::count_allocations(false);
        assert_eq!(data??.len(), CA1.len() * 20);
        assert_eq!(allocations, 1);
        Ok(())
    }

    fn sources(file: Option<&Path>, dir: Option<&Path>) -> Sources {
        Sources {
            cert_file: file.map(Path::to_path_buf),
            cert_dir: dir.map(|d| d.as_os_str().to_owned()),
            bundles: Vec::new(),
            dirs: Vec::new(),
        }
    }

    #[test]
    fn explicit_file_and_ca_file_add_up() -> io::Result<()> {
        let dir = TempDir::new("roots-explicit")?;
        let bundle = put(&dir, "b.pem", &format!("{CA1}\n{CA1}"))?;
        let extra = put(&dir, "x.pem", CA2)?;
        let store = load(Some(&extra), &sources(Some(&bundle), None))?;
        assert_eq!(store.len(), 2);
        Ok(())
    }

    #[test]
    fn ca_file_works_alone() -> io::Result<()> {
        let dir = TempDir::new("roots-alone")?;
        let extra = put(&dir, "x.pem", CA2)?;
        let empty = Sources {
            cert_file: None,
            cert_dir: None,
            bundles: Vec::new(),
            dirs: Vec::new(),
        };
        assert_eq!(load(Some(&extra), &empty)?.len(), 1);
        Ok(())
    }

    #[test]
    fn empty_store_lists_searched_paths() {
        let missing = PathBuf::from("/nonexistent/ermine-bundle.pem");
        let empty = Sources {
            cert_file: None,
            cert_dir: None,
            bundles: vec![missing],
            dirs: vec![PathBuf::from("/nonexistent/ermine-certs")],
        };
        let message = load(None, &empty).err().map_or_default(|e| e.to_string());
        assert!(
            message.contains("/nonexistent/ermine-bundle.pem"),
            "{message}"
        );
        assert!(message.contains("/nonexistent/ermine-certs"), "{message}");
        assert!(
            message.contains("opkg install ca-certificates"),
            "{message}"
        );
        assert!(message.contains("--ca-file"), "{message}");
    }

    #[test]
    fn invalid_explicit_paths_are_errors() {
        let bad = PathBuf::from("/nonexistent/ermine-explicit");
        assert!(load(None, &sources(Some(&bad), None)).is_err());
        assert!(load(None, &sources(None, Some(&bad))).is_err());
    }

    #[test]
    fn malformed_entries_are_skipped() -> io::Result<()> {
        let dir = TempDir::new("roots-malformed")?;
        let broken = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        let junk = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let bundle = put(&dir, "b.pem", &format!("{broken}{CA1}{junk}{CA2}"))?;
        let mut loader = Loader::new();
        assert!(loader.add_bundle(&bundle, true)?);
        assert_eq!(loader.store.len(), 2);
        assert_eq!(loader.skipped, 2);
        Ok(())
    }

    #[test]
    fn directories_take_pem_files_and_dedupe() -> io::Result<()> {
        let dir = TempDir::new("roots-dirs")?;
        put(&dir, "a.pem", CA1)?;
        put(&dir, "b.crt", CA1)?;
        put(&dir, "c.crt", CA2)?;
        put(&dir, "ignored.txt", CA2)?;
        let probe = Sources {
            dirs: vec![dir.to_path_buf()],
            ..sources(None, None)
        };
        assert_eq!(load(None, &probe)?.len(), 2);
        Ok(())
    }

    #[test]
    fn first_default_bundle_wins() -> io::Result<()> {
        let dir = TempDir::new("roots-bundles")?;
        let first = put(&dir, "1.pem", CA1)?;
        let second = put(&dir, "2.pem", CA2)?;
        let probe = Sources {
            bundles: vec![dir.join("none.pem"), first, second],
            ..sources(None, None)
        };
        assert_eq!(load(None, &probe)?.len(), 1);
        Ok(())
    }

    #[test]
    fn ca_file_rejects_empty_and_oversize() -> io::Result<()> {
        let dir = TempDir::new("roots-strict")?;
        let empty = put(&dir, "e.pem", "nothing here\n")?;
        let mut loader = Loader::new();
        assert!(loader.add_ca_file(&empty).is_err());
        let big = put(&dir, "big.pem", &"#".repeat(1024 * 1024 + 1))?;
        assert!(loader.add_ca_file(&big).is_err());
        Ok(())
    }
}
