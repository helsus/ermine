//! What `ermine verify` and `ermine upgrade` check: SHA256SUMS of a release, signed with a key of
//! `keys/allowed_signers` (see docs/release.md).
use std::fmt;
use std::str::FromStr;

use crate::digest::{SHA256, digest};
use crate::sshsig::{Error, Signers};

pub const SIGNER: &str = "ermine";
pub const NAMESPACE: &str = "ermine-release";
pub const MAX_SUMS: usize = 4096;

const NAME: &[u8] = b"ermine ";
static OWN: [u8; 32] = field(include_str!("../../../VERSION"));

/// The version in a binary, in one size for all: a release and the candidate that it was promoted
/// from differ only here. `just publish` compares them.
pub const fn field(version: &str) -> [u8; 32] {
    let version = version.as_bytes();
    let mut field = [0; 32];
    let mut i = 0;
    while i < NAME.len() {
        field[i] = NAME[i];
        i += 1;
    }
    while i < NAME.len() + version.len() && version[i - NAME.len()] != b'\n' {
        field[i] = version[i - NAME.len()];
        i += 1;
    }
    field
}

/// The version of this build, from the file VERSION.
pub fn version() -> &'static str {
    // Without this the compiler builds different code for each version.
    let own: &'static [u8; 32] = std::hint::black_box(&OWN);
    let version = std::str::from_utf8(&own[NAME.len()..]).unwrap_or_default();
    version.trim_end_matches('\0')
}

/// The keys that this build trusts; an error without `keys/allowed_signers`.
pub fn signers() -> Result<Signers, Error> {
    let text = include_str!(concat!(env!("OUT_DIR"), "/allowed_signers"));
    Signers::parse(text, SIGNER, NAMESPACE)
}

/// The router package in a release, for ARCH of opkg, such as `mipsel-3.4`.
pub fn package(arch: &str) -> String {
    let arch = arch.split_once('-').map_or(arch, |(cpu, _)| cpu);
    format!("ermine-keenetic-{arch}.ipk")
}

/// `X.Y.Z` or `X.Y.Z-rc.N`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    numbers: [u32; 3],
    /// `u32::MAX` for a stable version, which follows its candidates.
    candidate: u32,
}

impl Version {
    pub fn is_stable(self) -> bool {
        self.candidate == u32::MAX
    }

    /// The stable version that a candidate is for.
    #[must_use]
    pub fn stable(self) -> Self {
        Self {
            candidate: u32::MAX,
            ..self
        }
    }

    /// The version of an opkg package, `X.Y.Z-1` or `X.Y.Z~rc.N-1`.
    pub fn of_package(version: &str) -> Option<Self> {
        let (version, _) = version.rsplit_once('-')?;
        version.replace('~', "-").parse().ok()
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.numbers;
        write!(f, "{major}.{minor}.{patch}")?;
        if self.is_stable() {
            return Ok(());
        }
        write!(f, "-rc.{}", self.candidate)
    }
}

impl FromStr for Version {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || format!("bad version {text:?}");
        let (core, candidate) = match text.split_once("-rc.") {
            Some((core, n)) => (core, n.parse().map_err(|_| bad())?),
            None => (text, u32::MAX),
        };
        let numbers: Vec<u32> = (core.split('.').map(str::parse))
            .collect::<Result<_, _>>()
            .map_err(|_| bad())?;
        let version = Self {
            numbers: numbers.try_into().map_err(|_| bad())?,
            candidate,
        };
        // Only one way to write each.
        (version.to_string() == text)
            .then_some(version)
            .ok_or_else(bad)
    }
}

/// SHA256SUMS: `# ermine VERSION signed DATE`, then the lines of `sha256sum`. `just publish` adds
/// the date.
#[derive(Debug)]
pub struct Sums {
    pub version: Version,
    /// `YYYY-MM-DD` in UTC, by the clock of the signer.
    pub signed: Option<String>,
    files: Vec<(String, [u8; 32])>,
}

impl Sums {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let bad = || "malformed SHA256SUMS".to_owned();
        let mut lines = std::str::from_utf8(data).map_err(|_| bad())?.lines();
        let title = lines.next().and_then(|l| l.strip_prefix("# ermine "));
        let title = title.ok_or_else(bad)?;
        let (version, signed) = match title.split_once(" signed ") {
            Some((version, day)) => (version, Some(day.to_owned())),
            None => (title, None),
        };
        let digits = |day: &str| day.bytes().all(|b| b.is_ascii_digit() || b == b'-');
        if signed.as_ref().is_some_and(|d| d.len() != 10 || !digits(d)) {
            return Err(bad());
        }
        let mut files: Vec<(String, [u8; 32])> = Vec::new();
        for line in lines {
            let (hex, name) = line.split_once("  ").ok_or_else(bad)?;
            let mut hash = [0; 32];
            hex::decode_to_slice(hex, &mut hash).map_err(|_| bad())?;
            let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
            if name.is_empty() || name.starts_with('.') || !name.bytes().all(plain) {
                return Err(bad());
            }
            if files.iter().any(|(other, _)| other == name) {
                return Err(bad());
            }
            files.push((name.to_owned(), hash));
        }
        Ok(Self {
            version: version.parse()?,
            signed,
            files,
        })
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.files.iter().map(|(name, _)| name.as_str())
    }

    /// DATA is the file NAME of this release.
    pub fn check(&self, name: &str, data: &[u8]) -> Result<(), String> {
        let (_, hash) = (self.files.iter().find(|(other, _)| other == name))
            .ok_or_else(|| format!("ermine {} has no {name}", self.version))?;
        if digest(&SHA256, data).as_ref() != hash {
            return Err(format!("{name}: not the file that was signed"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys_of_this_repository_are_embedded() {
        assert!(signers().is_ok());
    }

    #[test]
    fn versions_order_and_parse_strictly() {
        let sorted = [
            "0.19.0",
            "1.0.0-rc.2",
            "1.0.0-rc.10",
            "1.0.0",
            "1.0.1",
            "1.10.0",
        ];
        let versions: Vec<Version> = sorted.iter().map(|v| v.parse().unwrap()).collect();
        assert!(versions.is_sorted());
        assert_eq!(
            versions.iter().map(Version::to_string).collect::<Vec<_>>(),
            sorted
        );
        for bad in [
            "",
            "1.0",
            "1.0.0.0",
            "1.0.00",
            "+1.0.0",
            "1.0.0-beta.1",
            "1.0.0-rc.",
            "1.0.0-rc.01",
            "1.0.0-rc.4294967295",
            "v1.0.0",
            "1.0.0/..",
        ] {
            assert!(bad.parse::<Version>().is_err(), "{bad}");
        }
        assert_eq!(Version::of_package("1.0.0~rc.2-1"), Some(versions[1]));
        assert_eq!(Version::of_package("1.0.0-1"), Some(versions[3]));
        assert_eq!(Version::of_package("1.0.0"), None);
        assert_eq!(package("mipsel-3.4"), "ermine-keenetic-mipsel.ipk");
        assert_eq!(package("aarch64"), "ermine-keenetic-aarch64.ipk");
    }

    #[test]
    fn sums_name_each_file_once() {
        let hash = hex::encode(digest(&SHA256, b"good"));
        let text = format!("# ermine 1.0.0\n{hash}  a.ipk\n");
        let sums = Sums::parse(text.as_bytes()).unwrap();
        assert_eq!(
            (sums.version.to_string().as_str(), sums.signed.as_deref()),
            ("1.0.0", None)
        );
        let dated = |date: &str| {
            let text = text.replace("1.0.0", &format!("1.0.0 signed {date}"));
            Sums::parse(text.as_bytes()).map(|sums| sums.signed)
        };
        assert_eq!(dated("2026-12-22"), Ok(Some("2026-12-22".into())));
        for bad in [
            "",
            "2026-12-2",
            "2026-12-22 signed 2026-12-23",
            "\x1b[2J------",
        ] {
            assert!(dated(bad).is_err(), "{bad}");
        }
        assert_eq!(sums.names().collect::<Vec<_>>(), ["a.ipk"]);
        assert!(sums.check("a.ipk", b"good").is_ok());
        assert!(sums.check("a.ipk", b"evil").is_err());
        assert!(sums.check("b.ipk", b"good").is_err());
        for bad in [
            String::new(),
            format!("{hash}  a.ipk\n"),
            text.replace("1.0.0", "1.0"),
            format!("{text}{hash}  a.ipk\n"),
            format!("{text}{hash}  ../b\n"),
            format!("{text}{hash}  .b\n"),
            format!("{text}{hash}\n"),
            format!("{text}00  b\n"),
        ] {
            assert!(Sums::parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
