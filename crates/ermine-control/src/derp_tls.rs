//! DERP TLS and `DERPNode.CertName`, as Go's `derphttp` and `tlsdial`.
use ermine_core::date::{self, Civil};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, hash::Hash};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::io;
use std::sync::Arc;

const PIN: &str = "sha256-raw:";

#[derive(Clone, Debug)]
pub struct DerpTls {
    pub(crate) config: Arc<ClientConfig>,
    verifier: Arc<WebPkiServerVerifier>,
}

impl DerpTls {
    pub fn new(config: Arc<ClientConfig>, verifier: Arc<WebPkiServerVerifier>) -> Self {
        Self { config, verifier }
    }

    pub fn config(&self) -> &Arc<ClientConfig> {
        &self.config
    }

    pub fn insecure_verifier(provider: &CryptoProvider) -> Arc<dyn ServerCertVerifier> {
        Arc::new(Verifier {
            policy: Policy::Insecure,
            algorithms: provider.signature_verification_algorithms,
        })
    }

    /// A name is checked against the roots instead of the host; `sha256-raw:<hex>` pins the leaf's
    /// DER without a chain, and `host_set` false skips the host check there.
    pub fn for_cert_name(&self, cert_name: &str, host_set: bool) -> io::Result<Arc<ClientConfig>> {
        if cert_name.is_empty() {
            return Ok(self.config.clone());
        }
        let provider = self.config.crypto_provider();
        let verifier: Arc<dyn ServerCertVerifier> = if let Some(hex) = cert_name.strip_prefix(PIN) {
            Arc::new(Verifier::pinned(hex, host_set, provider)?)
        } else {
            let name = ServerName::try_from(cert_name.to_owned())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Arc::new(Verifier {
                policy: Policy::Name(name, self.verifier.clone()),
                algorithms: provider.signature_verification_algorithms,
            })
        };
        Ok(self.with_verifier(verifier))
    }

    pub fn with_verifier(&self, verifier: Arc<dyn ServerCertVerifier>) -> Arc<ClientConfig> {
        let mut config = ClientConfig::clone(&self.config);
        config.dangerous().set_certificate_verifier(verifier);
        Arc::new(config)
    }
}

fn sha256(provider: &CryptoProvider) -> Option<&'static dyn Hash> {
    provider
        .cipher_suites
        .iter()
        .filter_map(rustls::SupportedCipherSuite::tls13)
        .map(|suite| suite.common.hash_provider)
        .find(|hash| hash.algorithm() == rustls::crypto::hash::HashAlgorithm::SHA256)
}

enum Policy {
    Name(ServerName<'static>, Arc<dyn ServerCertVerifier>),
    Pin {
        want: [u8; 32],
        sha256: &'static dyn Hash,
        host_set: bool,
    },
    Insecure,
}

struct Verifier {
    policy: Policy,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Verifier {
    /// Lowercase hex only: Go compares the hex strings.
    fn pinned(hex: &str, host_set: bool, provider: &CryptoProvider) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid sha256-raw CertName");
        let mut want = [0; 32];
        if hex.bytes().any(|c| c.is_ascii_uppercase())
            || hex::decode_to_slice(hex, &mut want).is_err()
        {
            return Err(invalid());
        }
        Ok(Self {
            policy: Policy::Pin {
                want,
                sha256: sha256(provider)
                    .ok_or_else(|| io::Error::other("no SHA-256 in the TLS provider"))?,
                host_set,
            },
            algorithms: provider.signature_verification_algorithms,
        })
    }
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DerpVerifier")
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let (want, sha256, host_set) = match &self.policy {
            Policy::Name(name, inner) => {
                return inner.verify_server_cert(end, intermediates, name, ocsp, now);
            }
            Policy::Insecure => return Ok(ServerCertVerified::assertion()),
            Policy::Pin {
                want,
                sha256,
                host_set,
            } => (want, sha256, *host_set),
        };
        if sha256.hash(end).as_ref() != want {
            return Err(Error::General(
                "cert hash does not match expected cert hash".into(),
            ));
        }
        if host_set {
            rustls::client::verify_server_name(&ParsedCertificate::try_from(end)?, name)?;
        }
        let (start, expiry) =
            validity(end).ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if now < start {
            return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now > expiry {
            return Err(Error::InvalidCertificate(CertificateError::Expired));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn validity(cert: &[u8]) -> Option<(i64, i64)> {
    let (cert, _) = element(cert, 0x30)?;
    let (mut tbs, _) = element(cert, 0x30)?;
    if tbs.first() == Some(&0xa0) {
        tbs = element(tbs, 0xa0)?.1;
    }
    let rest = element(tbs, 0x02)?.1; // serial
    let rest = element(rest, 0x30)?.1; // signature algorithm
    let rest = element(rest, 0x30)?.1; // issuer
    let (validity, _) = element(rest, 0x30)?;
    let (start, rest) = time(validity)?;
    let (end, _) = time(rest)?;
    Some((start, end))
}

fn element(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&t, b) = b.split_first()?;
    if t != tag {
        return None;
    }
    let (&first, b) = b.split_first()?;
    let (len, b) = if first < 0x80 {
        (usize::from(first), b)
    } else {
        let (bytes, b) = b.split_at_checked(usize::from(first & 0x7f))?;
        if bytes.is_empty() || bytes.len() > 4 {
            return None;
        }
        let len = bytes
            .iter()
            .fold(0usize, |len, &x| len << 8 | usize::from(x));
        (len, b)
    };
    b.split_at_checked(len)
}

fn time(b: &[u8]) -> Option<(i64, &[u8])> {
    let tag = *b.first()?;
    let (v, rest) = element(b, tag)?;
    let (year, v) = match (tag, v.len()) {
        (0x17, 13) => {
            let y = date::digits(v.get(..2)?)?;
            (if y < 50 { 2000 + y } else { 1900 + y }, v.get(2..)?)
        }
        (0x18, 15) => (date::digits(v.get(..4)?)?, v.get(4..)?),
        _ => return None,
    };
    if v.get(10) != Some(&b'Z') {
        return None;
    }
    let field = |at: usize| date::digits(v.get(at..at + 2)?);
    let civil = Civil {
        year,
        month: field(0)?,
        day: field(2)?,
        hour: field(4)?,
        minute: field(6)?,
        // DER has no leap second.
        second: field(8).filter(|&s| s < 60)?,
    };
    Some((civil.to_unix()?, rest))
}

/// The TLS server name of a DERP node, as Go's: `HostName`, else a plain `CertName`, else the
/// dialed address.
pub fn derp_server_name(host: &str, cert_name: &str, ip: std::net::IpAddr) -> String {
    if !host.is_empty() {
        host.to_owned()
    } else if !cert_name.is_empty() && !cert_name.starts_with(PIN) {
        cert_name.to_owned()
    } else {
        ip.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ermine_crypto::tests::{TEST_CERT, hex};
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct Record(Mutex<Vec<String>>);
    impl ServerCertVerifier for Record {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            name: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            self.0.lock().unwrap().push(name.to_str().into_owned());
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            Vec::new()
        }
    }

    // 2030-01-01; the test cert runs 2026-11-01 to 2126-10-08.
    const NOW: u64 = 1_893_456_000;

    fn at(secs: u64) -> UnixTime {
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs))
    }

    fn check(
        v: &impl ServerCertVerifier,
        host: &str,
        now: u64,
    ) -> Result<ServerCertVerified, Error> {
        let cert = CertificateDer::from(hex(TEST_CERT));
        let name = ServerName::try_from(host.to_owned()).unwrap();
        v.verify_server_cert(&cert, &[], &name, &[], at(now))
    }

    fn pin() -> String {
        let provider = ermine_crypto::tls::provider();
        hex::encode(sha256(&provider).unwrap().hash(&hex(TEST_CERT)))
    }

    #[test]
    fn a_cert_name_is_verified_instead_of_the_host() {
        let record = Arc::new(Record::default());
        let renamed = Verifier {
            policy: Policy::Name(
                ServerName::try_from("derp.example").unwrap(),
                record.clone(),
            ),
            algorithms: ermine_crypto::tls::provider().signature_verification_algorithms,
        };
        check(&renamed, "192.0.2.1", NOW).unwrap();
        assert_eq!(*record.0.lock().unwrap(), ["derp.example"]);
    }

    #[test]
    fn for_cert_name_picks_the_config() {
        let tls = crate::derp_tls_config(None).unwrap();
        assert!(Arc::ptr_eq(
            &tls.for_cert_name("", true).unwrap(),
            &tls.config
        ));
        let named = tls.for_cert_name("derp.example", true).unwrap();
        assert!(!Arc::ptr_eq(&named, &tls.config));
        assert!(tls.for_cert_name("not a name", true).is_err());
        tls.for_cert_name(&format!("{PIN}{}", pin()), true).unwrap();
        assert!(
            tls.for_cert_name(&format!("{PIN}{}", pin().to_uppercase()), true)
                .is_err()
        );
        assert!(tls.for_cert_name(&format!("{PIN}abc"), true).is_err());
    }

    #[test]
    fn a_sha256_raw_cert_name_pins_the_leaf() {
        let provider = ermine_crypto::tls::provider();
        let pinned = Verifier::pinned(&pin(), true, &provider).unwrap();
        check(&pinned, "derp.test", NOW).unwrap();
        assert!(check(&pinned, "other.test", NOW).is_err());
        let any_host = Verifier::pinned(&pin(), false, &provider).unwrap();
        check(&any_host, "other.test", NOW).unwrap();
        assert_eq!(
            check(&pinned, "derp.test", 1_700_000_000).unwrap_err(),
            Error::InvalidCertificate(CertificateError::NotValidYet)
        );
        assert_eq!(
            check(&pinned, "derp.test", 5_000_000_000).unwrap_err(),
            Error::InvalidCertificate(CertificateError::Expired)
        );
        let mut other = pin();
        let last = if other.ends_with('0') { "1" } else { "0" };
        other.replace_range(63.., last);
        let wrong = Verifier::pinned(&other, true, &provider).unwrap();
        assert!(check(&wrong, "derp.test", NOW).is_err());
    }

    #[test]
    fn validity_reads_the_test_cert() {
        assert_eq!(
            validity(&hex(TEST_CERT)),
            Some((1_793_491_616, 4_947_091_616))
        );
        assert_eq!(validity(&hex(TEST_CERT)[..40]), None);
    }

    #[test]
    fn time_reads_both_forms_and_checks_fields() {
        let t = |tag: u8, s: &str| {
            let mut b = vec![tag, u8::try_from(s.len()).unwrap()];
            b.extend_from_slice(s.as_bytes());
            time(&b).map(|(secs, _)| secs)
        };
        assert_eq!(t(0x17, "491231235959Z"), Some(2_524_607_999));
        assert_eq!(t(0x17, "500101000000Z"), Some(-631_152_000));
        assert_eq!(t(0x18, "21260101000000Z"), Some(4_922_899_200));
        for bad in [
            "491301000000Z",
            "490132000000Z",
            "491231240000Z",
            "491231235960Z",
            "491231235959X",
            "4912312359590",
        ] {
            assert_eq!(t(0x17, bad), None, "{bad}");
        }
        assert_eq!(t(0x18, "491231235959Z"), None);
    }

    #[test]
    fn the_server_name_is_the_host_then_a_plain_cert_name() {
        let ip = [192, 0, 2, 1].into();
        let name = |host, cert_name| derp_server_name(host, cert_name, ip);
        assert_eq!(name("derp.example", "cert.example"), "derp.example");
        assert_eq!(name("", "cert.example"), "cert.example");
        assert_eq!(name("", "sha256-raw:00"), "192.0.2.1");
    }
}
