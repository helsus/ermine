//! `ermine verify SHA256SUMS`, and `ermine upgrade` from the releases on GitHub. The checks are in
//! `ermine_crypto::release`.
use std::cmp::Ordering;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ermine_core::http2::within;
use ermine_crypto::release::{self, MAX_SUMS, Sums, Version};
use ermine_crypto::sshsig::{self, MAX_SIGNATURE_FILE, Signers};

const LIST: &str = "https://api.github.com/repos/helsus/ermine/releases?per_page=100";
const RELEASES: &str = "https://github.com/helsus/ermine/releases";
const OPKG_CONF: &str = "/opt/etc/opkg.conf";
const OPKG_CONF_DIR: &str = "/opt/etc/opkg";
const OPKG_STATUS: &str = "/opt/lib/opkg/status";
const OPKG: &str = "/opt/bin/opkg";
const MAX_LIST: usize = 4 * 1024 * 1024;
const MAX_PACKAGE: usize = 16 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_mins(5);
pub(crate) const CHANNELS: [&str; 2] = ["stable", "testing"];

type Result<T> = std::result::Result<T, String>;

fn read_capped(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX) + 1;
    file.take(limit)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    Ok(data)
}

fn title(sums: &Sums) -> String {
    let signed = (sums.signed.as_ref()).map_or_default(|date| format!(", signed {date}"));
    format!("ermine {}{signed}", sums.version)
}

/// Checks the signature of SHA256SUMS at PATH and the files of the release next to it.
fn verify(path: &Path, signers: &Signers) -> Result<()> {
    let data = read_capped(path, MAX_SUMS)?;
    let signature = path.with_added_extension("sig");
    let signature = read_capped(&signature, MAX_SIGNATURE_FILE)
        .map_err(|e| format!("{}: {e}", signature.display()))?;
    signers
        .verify(&data, &signature)
        .map_err(|e| e.to_string())?;
    let sums = Sums::parse(&data)?;
    let own = ermine_crypto::release::version().parse::<Version>()?;
    let older = if sums.version < own {
        format!(", older than this ermine {own}")
    } else {
        String::new()
    };
    println!("{}: good signature{older}", title(&sums));
    let mut checked = false;
    for name in sums.names() {
        let file = path.with_file_name(name);
        match fs::read(&file) {
            Ok(data) => sums.check(name, &data)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", file.display())),
        }
        println!("{name}: OK");
        checked = true;
    }
    if checked {
        Ok(())
    } else {
        Err("none of the files in the list is next to it".into())
    }
}

fn opkg_confs() -> Result<Vec<String>> {
    let main = fs::read_to_string(OPKG_CONF).map_err(|e| {
        format!(
            "{OPKG_CONF}: {e}: `ermine upgrade` updates the Entware package on Keenetic routers"
        )
    })?;
    let mut confs = vec![main];
    let mut extra: Vec<PathBuf> = fs::read_dir(OPKG_CONF_DIR)
        .map_or_default(|dir| dir.filter_map(|e| Some(e.ok()?.path())).collect());
    extra.retain(|p| p.extension().is_some_and(|e| e == "conf"));
    extra.sort();
    for path in extra {
        confs.push(fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?);
    }
    Ok(confs)
}

fn get(tls: &ermine_control::TlsConfig, url: &str, max: usize) -> Result<Option<Vec<u8>>> {
    let fetch = ermine_control::fetch(url, tls, max);
    ermine_core::rt::block_on(within(REQUEST_TIMEOUT, "the download", fetch))
        .flatten()
        .map_err(|e| format!("{url}: {e}"))
}

#[derive(Debug)]
pub(crate) enum Task {
    Verify(PathBuf),
    Upgrade(Upgrade),
}

#[derive(Debug, Default)]
pub(crate) struct Upgrade {
    pub(crate) check: bool,
    pub(crate) allow_downgrade: bool,
    /// One of `CHANNELS`. Without it, a release candidate stays in testing.
    pub(crate) channel: Option<String>,
}

/// Returns the exit status.
pub(crate) fn run(task: Task) -> i32 {
    let done = release::signers()
        .map_err(|e| format!("the release keys of this build: {e}"))
        .and_then(|signers| match task {
            Task::Verify(path) => {
                verify(&path, &signers).map_err(|e| format!("{}: {e}", path.display()))
            }
            Task::Upgrade(options) => upgrade(&options, &signers),
        });
    if let Err(error) = &done {
        eprintln!("error: {error}");
    }
    i32::from(done.is_err())
}

/// The version and architecture of ermine in opkg's status file.
fn installed(status: &str) -> Option<(&str, &str)> {
    status.split("\n\n").find_map(|package| {
        let field = |name: &str| {
            let mut lines = package.lines();
            lines.find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
        };
        let here = field("Package") == Some("ermine")
            && field("Status").is_some_and(|s| s.ends_with(" installed"));
        here.then(|| Some((field("Version")?, field("Architecture")?)))?
    })
}

fn upgrade(options: &Upgrade, signers: &Signers) -> Result<()> {
    let confs = opkg_confs()?;
    let status = fs::read_to_string(OPKG_STATUS).map_err(|e| format!("{OPKG_STATUS}: {e}"))?;
    let (version, arch) = installed(&status).ok_or(
        "opkg has no ermine package installed: `ermine upgrade` updates the Entware package",
    )?;
    let version = Version::of_package(version)
        .ok_or_else(|| format!("the installed version {version} is not from a release"))?;
    let tls = ermine_control::tls_config(None).map_err(|e| e.to_string())?;
    let fetch = |url: &str, max: usize| get(&tls, url, max);
    let Some(new) = download(options, version, arch, signers, &fetch)? else {
        return Ok(());
    };
    let dir = std::env::temp_dir().join(format!("ermine-upgrade.{}", std::process::id()));
    let file = (release::package(arch), new.package);
    let done = install(Path::new(OPKG), &confs, &dir, &file, new.version < version);
    let _ = fs::remove_dir_all(&dir);
    done?;
    println!("ermine {} is installed", new.version);
    if let Some(newer) = new.skipped {
        println!("Run `ermine upgrade` again for ermine {newer}");
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct Listed {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

/// The versions of a channel in GitHub's list, the newest first.
fn versions(list: &[u8], channel: &str) -> Result<Vec<Version>> {
    let list: Vec<Listed> =
        serde_json::from_slice(list).map_err(|e| ermine_core::json::diagnostic(&e))?;
    let releases: Vec<(Version, bool)> = list
        .iter()
        .filter(|release| !release.draft)
        .filter_map(|release| {
            let version = release.tag_name.strip_prefix('v')?.parse().ok()?;
            Some((version, release.prerelease))
        })
        .collect();
    let mut versions: Vec<Version> = releases
        .iter()
        .map(|(version, _)| *version)
        // A stable release marked as a pre-release was withdrawn, with its candidates.
        .filter(|version| !releases.contains(&(version.stable(), true)))
        .filter(|version| version.is_stable() || channel == "testing")
        .collect();
    versions.sort_unstable_by(|a, b| b.cmp(a));
    Ok(versions)
}

struct New {
    version: Version,
    package: Vec<u8>,
    /// The newest version, if this one doesn't know its key.
    skipped: Option<Version>,
}

type Fetch<'a> = &'a dyn Fn(&str, usize) -> Result<Option<Vec<u8>>>;

/// The checked package of the newest release, or None if there is nothing to install. If this
/// version does not know the key of a release, it takes an older release, which has the new key.
fn download(
    options: &Upgrade,
    installed: Version,
    arch: &str,
    signers: &Signers,
    fetch: Fetch<'_>,
) -> Result<Option<New>> {
    let default = if installed.is_stable() {
        "stable"
    } else {
        "testing"
    };
    let channel = options.channel.as_deref().unwrap_or(default);
    let need = |url: &str, max| fetch(url, max)?.ok_or_else(|| format!("{url}: not found"));
    let list = need(LIST, MAX_LIST).map_err(|e| {
        if e.ends_with("HTTP 403") || e.ends_with("HTTP 429") {
            format!("{e}: GitHub answers 60 requests an hour from one address, try again later")
        } else {
            e
        }
    })?;
    let mut versions = versions(&list, channel).map_err(|e| format!("{LIST}: {e}"))?;
    let newest = *versions
        .first()
        .ok_or_else(|| format!("no release in the {channel} channel"))?;
    match newest.cmp(&installed) {
        Ordering::Greater => versions.retain(|v| *v > installed),
        Ordering::Equal => {
            println!("ermine {installed} is the newest in the {channel} channel");
            return Ok(None);
        }
        Ordering::Less if options.allow_downgrade => {}
        Ordering::Less => {
            return Err(format!(
                "the newest release in the {channel} channel is {newest}, older than the installed {installed}: add --allow-downgrade to install it"
            ));
        }
    }
    let mut skipped = None;
    for version in versions {
        let need = |name: &str, max| need(&format!("{RELEASES}/download/v{version}/{name}"), max);
        let data = need("SHA256SUMS", MAX_SUMS)?;
        match signers.verify(&data, &need("SHA256SUMS.sig", MAX_SIGNATURE_FILE)?) {
            Ok(()) => {}
            Err(e @ sshsig::Error::UnknownKey) => {
                println!("ermine {version}: {e}, looking for an older release");
                skipped = skipped.or(Some(version));
                continue;
            }
            Err(e) => return Err(format!("ermine {version}: {e}")),
        }
        let sums = Sums::parse(&data)?;
        if sums.version != version {
            return Err(format!(
                "release {version} has the files of {}",
                sums.version
            ));
        }
        let name = release::package(arch);
        if !sums.names().any(|n| n == name) {
            return Err(format!("ermine {version} has no package for {arch}"));
        }
        if options.check {
            println!(
                "{} from the {channel} channel would replace {installed}",
                title(&sums)
            );
            return Ok(None);
        }
        let package = need(&name, MAX_PACKAGE)?;
        sums.check(&name, &package)?;
        return Ok(Some(New {
            version,
            package,
            skipped,
        }));
    }
    Err(format!(
        "no newer release has a key that this version knows: check and install the package by hand, see {RELEASES}/tag/v{newest}"
    ))
}

/// opkg's configuration without feeds: otherwise `opkg install FILE` can take a package of the same
/// version from an unsigned feed.
fn conf_without_feeds(confs: &[String], lists: &Path) -> String {
    let mut conf = String::new();
    for line in confs.iter().flat_map(|c| c.lines()) {
        if let Some("dest" | "arch" | "option") = line.split_whitespace().next() {
            conf.push_str(line);
            conf.push('\n');
        }
    }
    conf + &format!("lists_dir ext {}\n", lists.display())
}

fn install(
    opkg: &Path,
    confs: &[String],
    dir: &Path,
    (name, package): &(String, Vec<u8>),
    downgrade: bool,
) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let _ = fs::remove_dir_all(dir);
    let none = dir.join("none");
    for dir in [dir, &none] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let write = |name: &str, data: &[u8]| {
        let file = dir.join(name);
        fs::write(&file, data).map_err(|e| format!("{}: {e}", file.display()))?;
        Ok::<_, String>(file)
    };
    let file = write(name, package)?;
    let conf = write("opkg.conf", conf_without_feeds(confs, &none).as_bytes())?;
    let mut command = std::process::Command::new(opkg);
    // opkg reads *.conf of this directory after CONF.
    command.env("OPKG_CONF_DIR", &none).arg("-f").arg(conf);
    if downgrade {
        command.arg("--force-downgrade");
    }
    let status = command
        .arg("install")
        .arg(&file)
        .status()
        .map_err(|e| format!("{}: {e}", opkg.display()))?;
    if !status.success() {
        return Err(format!("opkg install {}: {status}", file.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_core::testing::TempDir;
    use ermine_crypto::digest::{SHA256, digest};
    use ermine_crypto::release::{NAMESPACE, SIGNER};
    use ermine_crypto::sshsig::testing::SigningKey;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::fmt::Write as _;

    const ARCH: &str = "mipsel-3.4";

    fn signers(keys: &[&SigningKey]) -> Signers {
        let text: String = keys.iter().map(|k| k.allowed(SIGNER, NAMESPACE)).collect();
        Signers::parse(&text, SIGNER, NAMESPACE).unwrap()
    }

    fn sums(version: &str, name: &str, data: &[u8]) -> String {
        let mut sums = format!("# ermine {version}\n");
        for byte in digest(&SHA256, data).as_ref() {
            write!(sums, "{byte:02x}").unwrap();
        }
        sums + "  " + name + "\n"
    }

    /// A stand-in for GitHub that records the requested URLs.
    #[derive(Default)]
    struct Site {
        list: Vec<String>,
        files: HashMap<String, Vec<u8>>,
        asked: RefCell<Vec<String>>,
    }

    impl Site {
        fn release(&mut self, version: &str, key: &SigningKey) {
            self.list(version, version.contains('-'));
            let name = release::package(ARCH);
            let sums = sums(version, &name, version.as_bytes());
            let sig = key.sign(NAMESPACE, sums.as_bytes());
            self.put(version, "SHA256SUMS", &sums);
            self.put(version, "SHA256SUMS.sig", &sig);
            self.put(version, &name, version);
        }

        fn list(&mut self, version: &str, prerelease: bool) {
            self.list.push(format!(
                r#"{{"tag_name":"v{version}","draft":false,"prerelease":{prerelease},"assets":[]}}"#
            ));
        }

        fn put(&mut self, version: &str, name: &str, text: &str) {
            let url = format!("{RELEASES}/download/v{version}/{name}");
            self.files.insert(url, text.into());
        }

        /// The version that would be installed, and the one skipped.
        fn get(
            &self,
            options: &Upgrade,
            installed: &str,
            signers: &Signers,
        ) -> Result<Option<(String, Option<String>)>> {
            let list = format!("[{}]", self.list.join(","));
            self.asked.borrow_mut().clear();
            let fetch = |url: &str, max: usize| {
                self.asked.borrow_mut().push(url.to_owned());
                let data = if url == LIST {
                    Some(list.clone().into_bytes())
                } else {
                    self.files.get(url).cloned()
                };
                assert!(data.as_ref().is_none_or(|d| d.len() <= max));
                Ok(data)
            };
            let new = download(options, installed.parse()?, ARCH, signers, &fetch)?;
            Ok(new.map(|new| {
                assert_eq!(new.package, new.version.to_string().as_bytes());
                (new.version.to_string(), new.skipped.map(|v| v.to_string()))
            }))
        }
    }

    fn channel(name: &str) -> Upgrade {
        Upgrade {
            channel: Some(name.into()),
            ..Upgrade::default()
        }
    }

    #[test]
    fn the_newest_release_of_the_channel_is_installed() {
        let key = SigningKey::new();
        let signers = signers(&[&key]);
        let mut site = Site::default();
        for version in [
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.2",
            "1.1.0-rc.1",
            "1.0.10",
            "1.1.0-rc.2",
        ] {
            site.release(version, &key);
        }
        site.list("0.9.0", true);
        // Withdrawn, with its candidate.
        site.list("2.0.0", true);
        site.release("2.0.0-rc.1", &key);
        site.list("3.0.0-beta.1", false);
        site.list("3.0.0/../../x", false);
        let own = Upgrade::default();
        let get = |options: &Upgrade, installed: &str| {
            let new = site.get(options, installed, &signers);
            new.map(|new| new.map(|(version, _)| version))
        };
        assert_eq!(get(&own, "1.0.0").unwrap().unwrap(), "1.0.10");
        assert_eq!(
            get(&channel("stable"), "1.0.0-rc.1").unwrap().unwrap(),
            "1.0.10"
        );
        assert_eq!(get(&own, "1.0.10").unwrap(), None);
        assert_eq!(get(&own, "1.1.0-rc.1").unwrap().unwrap(), "1.1.0-rc.2");
        let error = get(&own, "1.2.0").unwrap_err();
        assert!(error.contains("--allow-downgrade"), "{error}");
        let back = Upgrade {
            allow_downgrade: true,
            ..Upgrade::default()
        };
        assert_eq!(get(&back, "1.2.0").unwrap().unwrap(), "1.0.10");
        let check = Upgrade {
            check: true,
            ..Upgrade::default()
        };
        assert_eq!(get(&check, "1.0.0").unwrap(), None);
        assert!(!site.asked.borrow().iter().any(|url| url.contains("mipsel")));
        site.release("2.0.0", &key);
        site.list
            .retain(|release| !release.contains("v2.0.0\",\"draft\":false,\"prerelease\":true"));
        let get = |installed: &str| site.get(&own, installed, &signers).unwrap().unwrap().0;
        assert_eq!(get("1.1.0-rc.1"), "2.0.0");
    }

    #[test]
    fn a_missed_key_change_takes_two_upgrades() {
        let (old, spare, new) = (SigningKey::new(), SigningKey::new(), SigningKey::new());
        let mut site = Site::default();
        site.release("1.0.0", &old);
        // The spare key signs the first release that has the new key.
        site.release("1.1.0", &spare);
        site.release("1.2.0", &new);
        let own = Upgrade::default();
        let get = |installed, keys: &[&SigningKey]| site.get(&own, installed, &signers(keys));
        assert_eq!(
            get("1.0.0", &[&old, &spare]).unwrap(),
            Some(("1.1.0".into(), Some("1.2.0".into())))
        );
        assert_eq!(
            get("1.1.0", &[&new, &spare]).unwrap(),
            Some(("1.2.0".into(), None))
        );
        let error = get("1.0.0", &[&old]).unwrap_err();
        assert!(error.contains("by hand"), "{error}");
    }

    #[test]
    fn only_the_signed_package_is_installed() {
        let key = SigningKey::new();
        let signers = signers(&[&key]);
        let own = Upgrade::default();
        let name = release::package(ARCH);
        let refused = |change: &dyn Fn(&mut Site), why: &str| {
            let mut site = Site::default();
            site.release("1.0.1", &key);
            change(&mut site);
            let error = site.get(&own, "1.0.0", &signers).unwrap_err();
            assert!(error.contains(why), "{why}: {error}");
        };
        refused(&|site| site.put("1.0.1", &name, "evil"), "not the file");
        refused(
            &|site| site.put("1.0.1", "SHA256SUMS", &sums("1.0.1", &name, b"evil")),
            "doesn't match",
        );
        refused(
            &|site| {
                let sig = key.sign("file", sums("1.0.1", &name, b"1.0.1").as_bytes());
                site.put("1.0.1", "SHA256SUMS.sig", &sig);
            },
            "something else",
        );
        // An old release under a new tag.
        refused(
            &|site| {
                site.release("1.0.0", &key);
                for file in ["SHA256SUMS", "SHA256SUMS.sig"] {
                    let url = |version| format!("{RELEASES}/download/v{version}/{file}");
                    let old = site.files[&url("1.0.0")].clone();
                    site.files.insert(url("1.0.1"), old);
                }
            },
            "the files of 1.0.0",
        );
        refused(
            &|site| {
                let sums = sums("1.0.1", "ermine-x86_64", b"");
                site.put("1.0.1", "SHA256SUMS", &sums);
                let sig = key.sign(NAMESPACE, sums.as_bytes());
                site.put("1.0.1", "SHA256SUMS.sig", &sig);
            },
            "no package for mipsel-3.4",
        );
        refused(&|site| site.files.clear(), "not found");
        refused(&|site| site.list.clear(), "no release");
        let limited = |_: &str, _| Err("x: HTTP 403".to_owned());
        let limited = download(&own, "1.0.0".parse().unwrap(), ARCH, &signers, &limited);
        assert!(limited.err().unwrap().contains("try again later"));
    }

    #[test]
    fn the_installed_package_is_found() {
        let status = "Package: ermine-x\nVersion: 9-1\nStatus: install user installed\nArchitecture: all\n\nPackage: ermine\nVersion: 1.0.0~rc.1-1\nDepends: ca-certs\nStatus: install user installed\nArchitecture: mipsel-3.4\nConffiles:\n /opt/etc/x 00\n\n";
        assert_eq!(installed(status), Some(("1.0.0~rc.1-1", ARCH)));
        assert_eq!(
            installed(&status.replace("user installed", "user not-installed")),
            None
        );
        assert_eq!(installed(""), None);
    }

    #[test]
    fn opkg_gets_no_feeds_with_the_checked_package() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new("opkg-install").unwrap();
        let opkg = dir.join("opkg");
        let log = dir.join("log");
        fs::write(
            &opkg,
            format!(
                "#!/bin/sh\nexec > '{}'\necho \"$@\"\ncat \"$2\"\nls \"$OPKG_CONF_DIR\"\ncat \"$5\"\n",
                log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&opkg, fs::Permissions::from_mode(0o700)).unwrap();
        let confs = [
            "src/gz entware http://a.test\n \"src/gz\" b http://b.test\ndest root /\narch all 100\n"
                .to_owned(),
            "lists_dir ext /opt/var/opkg-lists\nsrc ermine https://c.test\noption tmp_dir /opt/tmp"
                .to_owned(),
        ];
        let work = dir.join("work");
        install(
            &opkg,
            &confs,
            &work,
            &("ermine.ipk".into(), b"good".to_vec()),
            true,
        )
        .unwrap();
        let w = work.display();
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            format!(
                "-f {w}/opkg.conf --force-downgrade install {w}/ermine.ipk\ndest root /\narch all 100\noption tmp_dir /opt/tmp\nlists_dir ext {w}/none\ngood"
            )
        );
    }

    #[test]
    fn verify_checks_the_signature_and_the_files() {
        let key = SigningKey::new();
        let signers = signers(&[&key]);
        let dir = TempDir::new("verify").unwrap();
        let path = dir.join("SHA256SUMS");
        let text = sums("1.0.0", "ermine-x86_64", b"good");
        fs::write(&path, &text).unwrap();
        let verify = || verify(&path, &signers);
        assert!(verify().unwrap_err().contains("SHA256SUMS.sig"));
        let sig = dir.join("SHA256SUMS.sig");
        fs::write(&sig, key.sign(NAMESPACE, text.as_bytes())).unwrap();
        assert!(verify().unwrap_err().contains("none of the files"));
        fs::write(dir.join("ermine-x86_64"), "good").unwrap();
        verify().unwrap();
        fs::write(dir.join("ermine-x86_64"), "evil").unwrap();
        assert!(verify().unwrap_err().contains("ermine-x86_64"));
        fs::write(&sig, SigningKey::new().sign(NAMESPACE, text.as_bytes())).unwrap();
        assert!(verify().unwrap_err().contains("a key that"));
    }
}
