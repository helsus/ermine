//! The rustls provider. TLS 1.3 takes X25519 and ChaCha20-Poly1305 from this crate, and hashing,
//! HKDF and signatures from ring.
use rustls::crypto::CryptoProvider;

mod hybrid;

/// X25519MLKEM768 first: rustls adds a plain X25519 share to the same hello.
pub fn provider_pq() -> CryptoProvider {
    let hybrid: &'static dyn rustls::crypto::SupportedKxGroup = &hybrid::X25519Mlkem768;
    let mut provider = in_tree::provider();
    provider.kx_groups.retain(|g| g.name() != hybrid.name());
    provider.kx_groups.insert(0, hybrid);
    provider
}

/// Without the post-quantum group, for test peers.
#[cfg(any(test, feature = "test-support"))]
pub fn provider() -> CryptoProvider {
    in_tree::provider()
}

/// ring's provider without P-384 groups, for test peers: a rustls server asks a P-384 client to
/// retry with it, and P-384 under qemu is slow.
#[cfg(any(test, feature = "test-support"))]
pub fn stock_provider() -> CryptoProvider {
    let mut provider = {
        use rustls::crypto::ring as stock;
        CryptoProvider {
            cipher_suites: stock::DEFAULT_CIPHER_SUITES.to_vec(),
            kx_groups: stock::DEFAULT_KX_GROUPS.to_vec(),
            signature_verification_algorithms: ring_base::SIG_ALGS,
            secure_random: &ring_base::Rng,
            key_provider: &ring_base::RingKeys,
        }
    };
    provider.kx_groups.retain(|g| {
        !matches!(
            g.name(),
            rustls::NamedGroup::secp384r1 | rustls::NamedGroup::secp384r1MLKEM1024
        )
    });
    provider
}

// rustls's ring defaults rebuilt from public parts: `default_provider()` is deprecated.
mod ring_base {
    use rustls::SignatureScheme as S;
    use rustls::crypto::{GetRandomFailed, SecureRandom, WebPkiSupportedAlgorithms};
    use webpki::ring as a;

    pub(super) static SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
        all: &[
            a::ECDSA_P256_SHA256,
            a::ECDSA_P256_SHA384,
            a::ECDSA_P384_SHA256,
            a::ECDSA_P384_SHA384,
            a::ED25519,
            a::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            a::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            a::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            a::RSA_PKCS1_2048_8192_SHA256,
            a::RSA_PKCS1_2048_8192_SHA384,
            a::RSA_PKCS1_2048_8192_SHA512,
            a::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
            a::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
            a::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        ],
        // TLS 1.2 does not fix the curve; TLS 1.3 does.
        mapping: &[
            (
                S::ECDSA_NISTP384_SHA384,
                &[a::ECDSA_P384_SHA384, a::ECDSA_P256_SHA384],
            ),
            (
                S::ECDSA_NISTP256_SHA256,
                &[a::ECDSA_P256_SHA256, a::ECDSA_P384_SHA256],
            ),
            (S::ED25519, &[a::ED25519]),
            (S::RSA_PSS_SHA512, &[a::RSA_PSS_2048_8192_SHA512_LEGACY_KEY]),
            (S::RSA_PSS_SHA384, &[a::RSA_PSS_2048_8192_SHA384_LEGACY_KEY]),
            (S::RSA_PSS_SHA256, &[a::RSA_PSS_2048_8192_SHA256_LEGACY_KEY]),
            (S::RSA_PKCS1_SHA512, &[a::RSA_PKCS1_2048_8192_SHA512]),
            (S::RSA_PKCS1_SHA384, &[a::RSA_PKCS1_2048_8192_SHA384]),
            (S::RSA_PKCS1_SHA256, &[a::RSA_PKCS1_2048_8192_SHA256]),
        ],
    };

    #[derive(Debug)]
    pub(super) struct Rng;

    impl SecureRandom for Rng {
        fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
            getrandom::fill(buf).map_err(|_| GetRandomFailed)
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[derive(Debug)]
    pub(super) struct RingKeys;

    #[cfg(any(test, feature = "test-support"))]
    impl rustls::crypto::KeyProvider for RingKeys {
        fn load_private_key(
            &self,
            der: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> Result<std::sync::Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
            rustls::crypto::ring::sign::any_supported_type(&der)
        }
    }
}

mod in_tree {
    use crate::aead::{self, TAG};
    use crate::x25519::{PublicKey, StaticSecret};
    use rustls::crypto::cipher::{
        AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
        OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
        UnsupportedOperationError, make_tls13_aad,
    };
    use rustls::crypto::{
        ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, SharedSecret, SupportedKxGroup,
    };
    use rustls::{
        ConnectionTrafficSecrets, ContentType, Error, NamedGroup, ProtocolVersion,
        SupportedCipherSuite, Tls13CipherSuite,
    };
    use zeroize::{Zeroize, ZeroizeOnDrop};

    pub(super) fn provider() -> CryptoProvider {
        let x25519: &'static dyn SupportedKxGroup = &X25519;
        // ring's TLS 1.2 suites and NIST groups are for older servers.
        let (cipher_suites, kx_groups) = {
            use rustls::crypto::ring::{cipher_suite as cs, kx_group};
            (
                vec![
                    cs::TLS13_AES_256_GCM_SHA384,
                    cs::TLS13_AES_128_GCM_SHA256,
                    CHACHA20_POLY1305,
                    cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                    cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                    cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                    cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                    cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                ],
                vec![x25519, kx_group::SECP256R1, kx_group::SECP384R1],
            )
        };
        CryptoProvider {
            cipher_suites,
            kx_groups,
            signature_verification_algorithms: super::ring_base::SIG_ALGS,
            secure_random: &super::ring_base::Rng,
            key_provider: &NoPrivateKeys,
        }
    }

    // No client certificates anywhere: naming ring's key provider would keep its
    // private-key parsers and RSA/ECDSA signing in the binary.
    #[derive(Debug)]
    struct NoPrivateKeys;

    impl rustls::crypto::KeyProvider for NoPrivateKeys {
        fn load_private_key(
            &self,
            _: rustls::pki_types::PrivateKeyDer<'static>,
        ) -> Result<std::sync::Arc<dyn rustls::sign::SigningKey>, Error> {
            Err(Error::General(
                "client authentication is unsupported".into(),
            ))
        }
    }

    static CHACHA20_POLY1305: SupportedCipherSuite = {
        let stock = rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256;
        #[allow(irrefutable_let_patterns)] // TLS 1.2 may be enabled by another crate.
        if let SupportedCipherSuite::Tls13(suite) = stock {
            SupportedCipherSuite::Tls13(&Tls13CipherSuite {
                common: CipherSuiteCommon {
                    suite: suite.common.suite,
                    hash_provider: suite.common.hash_provider,
                    confidentiality_limit: suite.common.confidentiality_limit,
                },
                hkdf_provider: suite.hkdf_provider,
                aead_alg: &ChaCha,
                quic: None,
            })
        } else {
            stock
        }
    };

    struct ChaCha;

    impl Tls13AeadAlgorithm for ChaCha {
        fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
            Box::new(Records::new(&key, &iv))
        }
        fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
            Box::new(Records::new(&key, &iv))
        }
        fn key_len(&self) -> usize {
            32
        }
        fn extract_keys(
            &self,
            _: AeadKey,
            _: Iv,
        ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
            Err(UnsupportedOperationError)
        }
    }

    // One direction of TLS 1.3 records; a key that failed setup fails every record.
    struct Records {
        key: Option<aead::AeadKey>,
        iv: Nonce,
    }

    #[derive(Zeroize, ZeroizeOnDrop)]
    struct Nonce([u8; 12]);

    impl Records {
        fn new(key: &AeadKey, iv: &Iv) -> Self {
            // A bad IV disables the key too, never a zero nonce base.
            let iv = <&[u8; 12]>::try_from(iv.as_ref()).ok().copied();
            let key = <&[u8; 32]>::try_from(key.as_ref())
                .ok()
                .filter(|_| iv.is_some())
                .and_then(|k| aead::AeadKey::new(k).ok());
            Self {
                key,
                iv: Nonce(iv.unwrap_or_default()),
            }
        }

        fn nonce(&self, seq: u64) -> aead::Nonce {
            let mut n = self.iv.0;
            for (d, s) in n[4..].iter_mut().zip(seq.to_be_bytes()) {
                *d ^= s;
            }
            n
        }
    }

    impl MessageEncrypter for Records {
        fn encrypt(
            &mut self,
            msg: OutboundPlainMessage<'_>,
            seq: u64,
        ) -> Result<OutboundOpaqueMessage, Error> {
            let key = self.key.as_ref().ok_or(Error::EncryptError)?;
            let total = self.encrypted_payload_len(msg.payload.len());
            let mut payload = PrefixedPayload::with_capacity(total);
            payload.extend_from_chunks(&msg.payload);
            payload.extend_from_slice(&msg.typ.to_array());
            let len = payload.as_ref().len();
            payload.extend_from_slice(&[0; TAG]);
            key.seal_in_place(
                &self.nonce(seq),
                &make_tls13_aad(total),
                payload.as_mut(),
                len,
            )
            .map_err(|_| Error::EncryptError)?;
            Ok(OutboundOpaqueMessage::new(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                payload,
            ))
        }

        fn encrypted_payload_len(&self, payload_len: usize) -> usize {
            payload_len + 1 + TAG
        }
    }

    impl MessageDecrypter for Records {
        fn decrypt<'a>(
            &mut self,
            mut msg: InboundOpaqueMessage<'a>,
            seq: u64,
        ) -> Result<InboundPlainMessage<'a>, Error> {
            let key = self.key.as_ref().ok_or(Error::DecryptError)?;
            let payload = &mut msg.payload;
            let aad = make_tls13_aad(payload.len());
            let plain = key
                .open_in_place(&self.nonce(seq), &aad, payload)
                .map_err(|_| Error::DecryptError)?
                .len();
            payload.truncate(plain);
            msg.into_tls13_unpadded_message()
        }
    }

    #[derive(Debug)]
    pub(super) struct X25519Group;
    pub(super) static X25519: X25519Group = X25519Group;

    struct Exchange {
        secret: StaticSecret,
        public: PublicKey,
    }

    impl SupportedKxGroup for X25519Group {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            let secret = StaticSecret::random().map_err(|_| Error::FailedToGetRandomBytes)?;
            let public = PublicKey::from(&secret);
            Ok(Box::new(Exchange { secret, public }))
        }
        fn name(&self) -> NamedGroup {
            NamedGroup::X25519
        }
    }

    impl ActiveKeyExchange for Exchange {
        fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
            let shared = super::hybrid::agree(&self.secret, peer)?;
            Ok(SharedSecret::from(&shared[..]))
        }
        fn pub_key(&self) -> &[u8] {
            self.public.as_bytes()
        }
        fn group(&self) -> NamedGroup {
            NamedGroup::X25519
        }
    }
}

#[cfg(test)]
mod tests {
    use super::in_tree::X25519;
    use crate::tests::{TEST_CERT, TEST_KEY, hex};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, SupportedKxGroup};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::{
        CipherSuite, ClientConfig, ClientConnection, DigitallySignedStruct, NamedGroup,
        ServerConfig, ServerConnection, SignatureScheme,
    };
    use std::io::{Read, Write};
    use std::sync::Arc;

    #[derive(Debug)]
    struct AnyCert(Arc<CryptoProvider>);
    impl ServerCertVerifier for AnyCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    fn pair() -> (rustls::Connection, rustls::Connection) {
        let mut stock = super::stock_provider();
        stock
            .cipher_suites
            .retain(|s| s.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
        pair_of(super::provider(), stock)
    }

    fn pair_of(
        client: CryptoProvider,
        server: CryptoProvider,
    ) -> (rustls::Connection, rustls::Connection) {
        let provider = Arc::new(client);
        let client = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_no_client_auth();
        let server = CryptoProvider {
            key_provider: super::stock_provider().key_provider,
            ..server
        };
        let server = ServerConfig::builder_with_provider(Arc::new(server))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(hex(TEST_CERT))],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(hex(TEST_KEY))),
            )
            .unwrap();
        let name = ServerName::try_from("derp.test").unwrap();
        (
            ClientConnection::new(Arc::new(client), name)
                .unwrap()
                .into(),
            ServerConnection::new(Arc::new(server)).unwrap().into(),
        )
    }

    fn transfer(
        from: &mut rustls::Connection,
        to: &mut rustls::Connection,
        sink: &mut Vec<u8>,
    ) -> bool {
        let mut buf = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut buf).unwrap();
        }
        let mut rest = buf.as_slice();
        while !rest.is_empty() {
            to.read_tls(&mut rest).unwrap();
            to.process_new_packets().unwrap();
            to.reader().read_to_end(sink).ok();
        }
        !buf.is_empty()
    }

    fn pump(client: &mut rustls::Connection, server: &mut rustls::Connection) -> [Vec<u8>; 2] {
        let mut got = [Vec::new(), Vec::new()];
        loop {
            let [up, down] = &mut got;
            if !(transfer(client, server, up) | transfer(server, client, down)) {
                return got;
            }
        }
    }

    fn negotiated(
        (mut client, mut server): (rustls::Connection, rustls::Connection),
    ) -> Option<NamedGroup> {
        pump(&mut client, &mut server);
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(client.handshake_kind(), Some(rustls::HandshakeKind::Full));
        client.writer().write_all(b"hybrid").unwrap();
        assert_eq!(pump(&mut client, &mut server)[0], b"hybrid");
        client
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name)
    }

    #[test]
    fn hybrid_where_both_can_else_x25519_at_once() {
        assert_eq!(
            negotiated(pair_of(super::provider_pq(), super::provider_pq())),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            negotiated(pair_of(super::provider_pq(), super::stock_provider())),
            Some(NamedGroup::X25519)
        );
    }

    #[test]
    fn bad_hybrid_shares_are_refused() {
        let group = super::hybrid::X25519Mlkem768;
        let start = || group.start().unwrap();
        let share = start().pub_key().to_vec();
        let reply = group.start_and_complete(&share).unwrap().pub_key;
        assert_eq!((share.len(), reply.len()), (1216, 1120));
        for len in [0, 32, 1088, 1119] {
            assert!(start().complete(&reply[..len]).is_err(), "{len}");
            assert!(group.start_and_complete(&share[..len]).is_err(), "{len}");
        }
        assert!(start().complete(&[&reply[..], &[0]].concat()).is_err());
        assert!(
            group
                .start_and_complete(&[&share[..], &[0]].concat())
                .is_err()
        );
        let mut low = reply;
        low[1088..].fill(0);
        assert!(start().complete(&low).is_err());
        assert!(start().complete_hybrid_component(&[0; 32]).is_err());
        let mut low = share.clone();
        low[1184..].fill(0);
        assert!(group.start_and_complete(&low).is_err());
        let mut big = share;
        big[..3].fill(0xff);
        assert!(group.start_and_complete(&big).is_err());
    }

    #[test]
    fn handshake_and_data_against_ring() {
        let (mut client, mut server) = pair();
        pump(&mut client, &mut server);
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(
            client.negotiated_cipher_suite().map(|s| s.suite()),
            Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        );
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519)
        );
        let up: Vec<u8> = (0..=255u8).cycle().take(40_000).collect();
        let down: Vec<u8> = up.iter().rev().copied().collect();
        client.writer().write_all(&up).unwrap();
        server.writer().write_all(&down).unwrap();
        assert_eq!(pump(&mut client, &mut server), [up, down]);
    }

    #[test]
    fn x25519_agrees_with_ring() {
        for _ in 0..8 {
            let ours = X25519.start().unwrap();
            let theirs = rustls::crypto::ring::kx_group::X25519.start().unwrap();
            let ours_pub = ours.pub_key().to_vec();
            let a = ours.complete(theirs.pub_key()).unwrap();
            let b = theirs.complete(&ours_pub).unwrap();
            assert_eq!(a.secret_bytes(), b.secret_bytes());
        }
    }

    #[test]
    fn x25519_rejects_low_order_and_bad_lengths() {
        let mut one = [0u8; 32];
        one[0] = 1;
        let order8: [u8; 32] =
            hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
                .try_into()
                .unwrap();
        for peer in [[0u8; 32], one, order8] {
            assert!(X25519.start().unwrap().complete(&peer).is_err());
        }
        assert!(X25519.start().unwrap().complete(&[9; 31]).is_err());
        assert!(X25519.start().unwrap().complete(&[9; 33]).is_err());
    }
}

#[cfg(test)]
mod group_tests {
    use rustls::NamedGroup;
    use rustls::crypto::CryptoProvider;

    fn names(p: &CryptoProvider) -> Vec<NamedGroup> {
        p.kx_groups.iter().map(|g| g.name()).collect()
    }

    #[test]
    fn the_hybrid_share_comes_first() {
        let pq = names(&super::provider_pq());
        assert_eq!(pq[..2], [NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
    }
}
