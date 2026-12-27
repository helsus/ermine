//! X25519MLKEM768 (0x11ec), draft-ietf-tls-ecdhe-mlkem. ML-KEM comes first in both shares and in
//! the secret.
use crate::mlkem::{self, CT, EK, KeyPair};
use crate::x25519::{PublicKey, StaticSecret};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

const X: usize = 32;
const CLIENT: usize = EK + X;
const SERVER: usize = CT + X;

#[derive(Debug)]
pub(super) struct X25519Mlkem768;

struct Exchange {
    mlkem: KeyPair,
    x25519: StaticSecret,
    public: Box<[u8; CLIENT]>,
}

fn refused() -> Error {
    PeerMisbehaved::InvalidKeyShare.into()
}

fn ephemeral() -> Result<StaticSecret, Error> {
    StaticSecret::random().map_err(|_| Error::FailedToGetRandomBytes)
}

pub(super) fn agree(ours: &StaticSecret, theirs: &[u8]) -> Result<Zeroizing<[u8; X]>, Error> {
    let theirs = <[u8; X]>::try_from(theirs).map_err(|_| refused())?;
    let shared = ours.diffie_hellman(&PublicKey::from(theirs));
    // A low-order peer key yields all zeros (RFC 7748 6.1).
    if !shared.was_contributory() {
        return Err(refused());
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

fn combine(mlkem: &mlkem::Shared, x25519: &[u8; X]) -> SharedSecret {
    let mut both = Zeroizing::new([0; 64]);
    both[..32].copy_from_slice(&mlkem[..]);
    both[32..].copy_from_slice(x25519);
    SharedSecret::from(&both[..])
}

impl SupportedKxGroup for X25519Mlkem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mlkem = KeyPair::generate().map_err(|_| Error::FailedToGetRandomBytes)?;
        let x25519 = ephemeral()?;
        let mut public = Box::new([0; CLIENT]);
        public[..EK].copy_from_slice(&mlkem.ek()[..]);
        public[EK..].copy_from_slice(PublicKey::from(&x25519).as_bytes());
        Ok(Box::new(Exchange {
            mlkem,
            x25519,
            public,
        }))
    }

    fn start_and_complete(&self, client: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client.len() != CLIENT {
            return Err(refused());
        }
        let (ek, x) = client.split_first_chunk::<EK>().ok_or_else(refused)?;
        let x25519 = ephemeral()?;
        let shared = agree(&x25519, x)?;
        let (ct, secret) = mlkem::encapsulate(ek)
            .map_err(|_| Error::FailedToGetRandomBytes)?
            .ok_or_else(refused)?;
        let mut pub_key = Vec::with_capacity(SERVER);
        pub_key.extend_from_slice(&ct[..]);
        pub_key.extend_from_slice(PublicKey::from(&x25519).as_bytes());
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: combine(&secret, &shared),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for Exchange {
    fn complete(self: Box<Self>, server: &[u8]) -> Result<SharedSecret, Error> {
        if server.len() != SERVER {
            return Err(refused());
        }
        let (ct, x) = server.split_first_chunk::<CT>().ok_or_else(refused)?;
        let x = agree(&self.x25519, x)?;
        Ok(combine(&self.mlkem.decapsulate(ct), &x))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.public[EK..]))
    }

    fn complete_hybrid_component(self: Box<Self>, server: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(&agree(&self.x25519, server)?[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public[..]
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_secrets_in_order() {
        let exchange = X25519Mlkem768.start().expect("start");
        let (ek, x) = exchange.pub_key().split_at(EK);
        let (ct, kem) = mlkem::encapsulate(ek.try_into().expect("ek"))
            .expect("random")
            .expect("key");
        let ours = StaticSecret::from([9; X]);
        let theirs: [u8; X] = x.try_into().expect("share");
        let x25519 = ours.diffie_hellman(&PublicKey::from(theirs));
        let reply = [&ct[..], PublicKey::from(&ours).as_bytes()].concat();
        let secret = exchange.complete(&reply).expect("secret");
        let want = [&kem[..], x25519.as_bytes()].concat();
        assert_eq!(secret.secret_bytes(), want);
    }
}
