//! SSH signatures of files (`ssh-keygen -Y sign`) by ECDSA P-384 keys, as in OpenSSH's
//! PROTOCOL.sshsig.
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::digest::{SHA512, digest};
use ring::signature::{ECDSA_P384_SHA384_FIXED, UnparsedPublicKey};

const ALGORITHM: &str = "ecdsa-sha2-nistp384";
const CURVE: &str = "nistp384";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
const MAGIC: &[u8] = b"SSHSIG";
const VERSION: [u8; 4] = [0, 0, 0, 1];
const HASH: &[u8] = b"sha512";
const POINT: usize = 97;
const SCALAR: usize = 48;
pub const MAX_SIGNATURE_FILE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Keys,
    Malformed,
    Namespace,
    UnknownKey,
    BadSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keys => "bad list of allowed signers",
            Self::Malformed => "not an ECDSA P-384 SSH signature",
            Self::Namespace => "the signature is for something else",
            Self::UnknownKey => "signed by a key that this version doesn't know",
            Self::BadSignature => "the signature doesn't match",
        })
    }
}

impl std::error::Error for Error {}

fn take<'a>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = from.split_first_chunk()?;
    let (field, rest) = rest.split_at_checked(u32::from_be_bytes(*len).try_into().ok()?)?;
    *from = rest;
    Some(field)
}

fn put(to: &mut Vec<u8>, field: &[u8]) {
    to.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
    to.extend_from_slice(field);
}

/// The SSH form of a public key.
fn key_blob(point: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    for field in [ALGORITHM.as_bytes(), CURVE.as_bytes(), point] {
        put(&mut blob, field);
    }
    blob
}

/// What is signed for a file with this SHA-512.
fn message(namespace: &str, hash: &[u8]) -> Vec<u8> {
    let mut message = MAGIC.to_vec();
    for field in [namespace.as_bytes(), b"", HASH, hash] {
        put(&mut message, field);
    }
    message
}

/// A signer's keys for one namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signers {
    namespace: String,
    points: Vec<[u8; POINT]>,
}

impl Signers {
    /// From an `allowed_signers` file (`ssh-keygen(1)`). Every line must be
    /// `SIGNER namespaces="NAMESPACE" ecdsa-sha2-nistp384 KEY [COMMENT]`, without repeated keys.
    pub fn parse(text: &str, signer: &str, namespace: &str) -> Result<Self, Error> {
        let mut points = Vec::new();
        for line in text.lines() {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            let [name, option, algorithm, key, ..] = fields.as_slice() else {
                return Err(Error::Keys);
            };
            let blob = STANDARD.decode(key).map_err(|_| Error::Keys)?;
            let point = *blob.last_chunk::<POINT>().ok_or(Error::Keys)?;
            let known = *name == signer
                && *option == format!("namespaces=\"{namespace}\"")
                && *algorithm == ALGORITHM
                && point[0] == 4
                && blob == key_blob(&point);
            if !known || points.contains(&point) {
                return Err(Error::Keys);
            }
            points.push(point);
        }
        if points.is_empty() {
            return Err(Error::Keys);
        }
        Ok(Self {
            namespace: namespace.to_owned(),
            points,
        })
    }

    /// Checks SIGNATURE, the text of FILE.sig, over the file's DATA.
    pub fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        let blob = dearmor(signature).ok_or(Error::Malformed)?;
        let (key, namespace, rest) = parse(&blob).ok_or(Error::Malformed)?;
        if namespace != self.namespace.as_bytes() {
            return Err(Error::Namespace);
        }
        let mut points = self.points.iter();
        let point = points
            .find(|point| key_blob(*point) == key)
            .ok_or(Error::UnknownKey)?;
        let signature = numbers(rest).ok_or(Error::Malformed)?;
        let message = message(&self.namespace, digest(&SHA512, data).as_ref());
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
            .verify(&message, &signature)
            .map_err(|_| Error::BadSignature)
    }
}

fn dearmor(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() > MAX_SIGNATURE_FILE {
        return None;
    }
    let text = std::str::from_utf8(text).ok()?.trim_ascii();
    let body = text.strip_prefix(BEGIN)?.strip_suffix(END)?;
    let body: String = body.split_ascii_whitespace().collect();
    STANDARD.decode(body).ok()
}

/// The key, the namespace, and the rest, whose form depends on the key.
fn parse(blob: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut rest = blob.strip_prefix(MAGIC)?.strip_prefix(&VERSION)?;
    let key = take(&mut rest)?;
    let namespace = take(&mut rest)?;
    Some((key, namespace, rest))
}

/// `r || s`.
fn numbers(mut rest: &[u8]) -> Option<[u8; 2 * SCALAR]> {
    let _reserved = take(&mut rest).filter(|r| r.is_empty())?;
    let _hash = take(&mut rest).filter(|h| *h == HASH)?;
    let mut signature = take(&mut rest)?;
    let _algorithm = take(&mut signature).filter(|a| *a == ALGORITHM.as_bytes())?;
    let mut numbers = take(&mut signature)?;
    let mut fixed = [0; 2 * SCALAR];
    for half in fixed.as_chunks_mut::<SCALAR>().0 {
        let number = take(&mut numbers)?;
        let number = number.strip_prefix(&[0]).unwrap_or(number);
        half.get_mut(SCALAR.checked_sub(number.len())?..)?
            .copy_from_slice(number);
    }
    (rest.is_empty() && signature.is_empty() && numbers.is_empty()).then_some(fixed)
}

/// A stand-in for `ssh-keygen` in tests.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::unwrap_used, clippy::missing_panics_doc)]
pub mod testing {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

    pub struct SigningKey(EcdsaKeyPair);

    impl SigningKey {
        #[allow(clippy::new_without_default)]
        pub fn new() -> Self {
            let (algorithm, random) = (&ECDSA_P384_SHA384_FIXED_SIGNING, SystemRandom::new());
            let key = EcdsaKeyPair::generate_pkcs8(algorithm, &random).unwrap();
            Self(EcdsaKeyPair::from_pkcs8(algorithm, key.as_ref(), &random).unwrap())
        }

        fn blob(&self) -> Vec<u8> {
            key_blob(self.0.public_key().as_ref())
        }

        /// A line of `allowed_signers`.
        pub fn allowed(&self, signer: &str, namespace: &str) -> String {
            let key = STANDARD.encode(self.blob());
            format!("{signer} namespaces=\"{namespace}\" {ALGORITHM} {key}\n")
        }

        /// The text of FILE.sig.
        pub fn sign(&self, namespace: &str, data: &[u8]) -> String {
            let message = message(namespace, digest(&SHA512, data).as_ref());
            let fixed = self.0.sign(&SystemRandom::new(), &message).unwrap();
            let mut numbers = Vec::new();
            for half in fixed.as_ref().as_chunks::<SCALAR>().0 {
                let start = half.iter().position(|b| *b != 0).unwrap();
                let sign: &[u8] = if half[start] < 0x80 { &[] } else { &[0] };
                put(&mut numbers, &[sign, &half[start..]].concat());
            }
            let mut signature = Vec::new();
            put(&mut signature, ALGORITHM.as_bytes());
            put(&mut signature, &numbers);
            let mut blob = [MAGIC, &VERSION].concat();
            for field in [&*self.blob(), namespace.as_bytes(), b"", HASH, &signature] {
                put(&mut blob, field);
            }
            format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(blob))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::SigningKey;
    use super::*;

    const SIGNER: &str = "ermine";
    const SPACE: &str = "ermine-release";

    const FILE: &[u8] = b"signed\n";
    const ALLOWED: &str = r#"ermine namespaces="ermine-release" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLKpoTKczSs3jVp+U6S0TqSKhdLn8jEZxAE0aFlOigTl4jI28usyOtzf/odZ0D9FERXLXbo6yKXSzUww+kWBG9P4FCZq9NQnuqsHnrg/ypyOiwhjv0k1ghDzqWNDzz5tzg==
"#;
    const SIGNATURE: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAIgAAAATZWNkc2Etc2hhMi1uaXN0cDM4NAAAAAhuaXN0cDM4NAAAAG
EEsqmhMpzNKzeNWn5TpLROpIqF0ufyMRnEATRoWU6KBOXiMjby6zI63N/+h1nQP0URFctd
ujrIpdLNTDD6RYEb0/gUJmr01Ce6qweeuD/KnI6LCGO/STWCEPOpY0PPPm3OAAAADmVybW
luZS1yZWxlYXNlAAAAAAAAAAZzaGE1MTIAAACEAAAAE2VjZHNhLXNoYTItbmlzdHAzODQA
AABpAAAAMQDe1KPPkU8DsGpWgQmsycK22xYbSwFx+1Y3U/Sghpql/pL0NV5GBWJoHoy7J9
HrWugAAAAwdtEDWFZR/Uk0g80E6KJKlr9r/n2oSwVu1KRSsJAywQvxNUEj5QV45/N7NXTZ
aGhr
-----END SSH SIGNATURE-----
";

    fn signers(keys: &[&SigningKey]) -> Signers {
        let text: String = keys.iter().map(|k| k.allowed(SIGNER, SPACE)).collect();
        Signers::parse(&text, SIGNER, SPACE).unwrap()
    }

    #[test]
    fn a_signature_by_ssh_keygen_is_good() {
        let signers = Signers::parse(ALLOWED, SIGNER, SPACE).unwrap();
        assert_eq!(signers.verify(FILE, SIGNATURE.as_bytes()), Ok(()));
        assert_eq!(
            signers.verify(b"other\n", SIGNATURE.as_bytes()),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn only_the_listed_keys_and_the_namespace_are_accepted() {
        let (key, spare, other) = (SigningKey::new(), SigningKey::new(), SigningKey::new());
        let signers = signers(&[&key, &spare]);
        let check = |key: &SigningKey, space| {
            let signature = key.sign(space, b"file");
            signers.verify(b"file", signature.as_bytes())
        };
        // Many, as r and s have leading zeros now and then.
        for _ in 0..300 {
            assert_eq!(check(&key, SPACE), Ok(()));
        }
        assert_eq!(check(&spare, SPACE), Ok(()));
        assert_eq!(check(&other, SPACE), Err(Error::UnknownKey));
        assert_eq!(check(&key, "file"), Err(Error::Namespace));
    }

    #[test]
    fn a_key_of_another_type_is_unknown() {
        let mut key = Vec::new();
        put(&mut key, b"ssh-ed25519");
        put(&mut key, &[7; 32]);
        let mut signature = Vec::new();
        put(&mut signature, b"ssh-ed25519");
        put(&mut signature, &[7; 64]);
        let mut blob = [MAGIC, &VERSION].concat();
        for field in [&key, SPACE.as_bytes(), b"", HASH, &signature] {
            put(&mut blob, field);
        }
        let text = format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(blob));
        assert_eq!(
            signers(&[&SigningKey::new()]).verify(b"file", text.as_bytes()),
            Err(Error::UnknownKey)
        );
    }

    #[test]
    fn no_changed_signature_is_accepted() {
        let key = SigningKey::new();
        let signers = signers(&[&key]);
        let blob = dearmor(key.sign(SPACE, b"file").as_bytes()).unwrap();
        let verify = |blob: &[u8]| {
            let text = format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(blob));
            signers.verify(b"file", text.as_bytes())
        };
        assert_eq!(verify(&blob), Ok(()));
        for at in 0..blob.len() {
            let mut changed = blob.clone();
            changed[at] ^= 1;
            assert!(verify(&changed).is_err(), "byte {at}");
            assert!(verify(&blob[..at]).is_err(), "length {at}");
        }
        assert!(verify(&[&*blob, &[0]].concat()).is_err());
        let long = [b' '; MAX_SIGNATURE_FILE + 1];
        for text in [&b""[..], b"-----BEGIN SSH SIGNATURE-----", b"\xff", &long] {
            assert_eq!(signers.verify(b"file", text), Err(Error::Malformed));
        }
    }

    #[test]
    fn a_bad_list_of_signers_is_refused() {
        let line = SigningKey::new().allowed(SIGNER, SPACE);
        let ok = |text: &str| Signers::parse(text, SIGNER, SPACE).is_ok();
        assert!(ok(&line));
        assert!(ok(&line.replace('\n', " a comment\n")));
        for text in [
            String::new(),
            line.repeat(2),
            format!("{line}\n"),
            line.replace(SPACE, "git"),
            line.replacen(SIGNER, "other", 1),
            line.replace("nistp384", "nistp256"),
            line.replace("AAAA", "AAAB"),
            line.replace("namespaces=\"ermine-release\" ", ""),
        ] {
            assert!(!ok(&text), "{text}");
        }
    }
}
