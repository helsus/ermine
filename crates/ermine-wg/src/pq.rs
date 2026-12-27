//! Hybrid handshakes, as Tailscale's wireguard-go: an ephemeral ML-KEM-768 exchange inside
//! the Noise handshake.

use super::WireGuardError;
use ermine_crypto::mlkem::{CT, EK, KeyPair, Shared, encapsulate};
use ermine_crypto::random;
use std::time::Duration;
use zeroize::Zeroizing;

pub(super) const EK_FIELD: usize = 1184 + 16;
pub(super) const CT_FIELD: usize = 1088 + 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keyed {
    Classical,
    Hybrid,
}

impl Keyed {
    pub(crate) fn of(hybrid: bool) -> Self {
        if hybrid {
            Self::Hybrid
        } else {
            Self::Classical
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Hybrid {
    /// Starts classical handshakes, answers both kinds.
    #[default]
    Answer,
    /// Starts hybrid handshakes, answers both kinds.
    Use,
    /// Starts and answers only hybrid handshakes.
    Require,
}

impl Hybrid {
    pub fn initiates(self) -> bool {
        matches!(self, Self::Use | Self::Require)
    }

    pub fn requires(self) -> bool {
        self == Self::Require
    }

    pub fn accepts(self, keyed: Keyed) -> bool {
        keyed == Keyed::Hybrid || !self.requires()
    }
}

// Room for three initiations.
const UPGRADE: Duration = Duration::from_secs(14);

const _: () = assert!(EK + 16 == EK_FIELD && CT + 16 == CT_FIELD);

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static OPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn kem_ops() -> usize {
    OPS.with(std::cell::Cell::get)
}

fn count() {
    #[cfg(any(test, feature = "test-support"))]
    OPS.with(|c| c.set(c.get() + 1));
}

#[derive(Clone)]
pub(crate) struct Seed(Box<Zeroizing<[u8; 64]>>);

impl Seed {
    pub(crate) fn generate() -> Result<Self, WireGuardError> {
        let mut seed = Box::new(Zeroizing::new([0; 64]));
        random::fill(&mut **seed).map_err(|_| WireGuardError::Random)?;
        Ok(Self(seed))
    }

    #[cfg(test)]
    pub(crate) fn fixed(bytes: [u8; 64]) -> Self {
        Self(Box::new(Zeroizing::new(bytes)))
    }

    fn pair(&self) -> KeyPair {
        count();
        KeyPair::from_seed(&self.0)
    }

    pub(crate) fn ek(&self) -> Field {
        Field::of(self.pair().ek())
    }

    pub(crate) fn open(&self, ct: &[u8]) -> Result<Shared, WireGuardError> {
        let ct = ct.try_into().map_err(|_| WireGuardError::InvalidPacket)?;
        let pair = self.pair();
        count();
        Ok(pair.decapsulate(ct))
    }
}

pub(crate) fn answer(ek: &[u8]) -> Result<(Shared, Field), WireGuardError> {
    let ek = ek.try_into().map_err(|_| WireGuardError::InvalidPacket)?;
    count();
    let (ct, shared) = encapsulate(ek)
        .map_err(|_| WireGuardError::Random)?
        .ok_or(WireGuardError::WrongKey)?;
    Ok((shared, Field::of(&*ct)))
}

/// Public values only.
pub(crate) struct Field(Box<[u8]>);

impl Field {
    fn of(plain: &[u8]) -> Self {
        let mut field = vec![0; plain.len() + 16];
        field[..plain.len()].copy_from_slice(plain);
        Self(field.into())
    }

    pub(crate) fn copy(sealed: &[u8]) -> Self {
        Self(sealed.into())
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub(crate) struct Later {
    pub(crate) key: [u8; 32],
    pub(crate) hash: [u8; 32],
}

#[derive(Debug, Default)]
pub(crate) enum Upgrade {
    #[default]
    No,
    Wanted,
    Since(Duration),
}

impl Upgrade {
    /// An attempt under way keeps its end, whatever is asked.
    pub(crate) fn ask(&mut self, ask: bool) {
        if !matches!(self, Self::Since(_)) {
            *self = if ask { Self::Wanted } else { Self::No };
        }
    }

    pub(crate) fn end(&mut self) {
        *self = Self::No;
    }

    pub(crate) fn wanted(&self) -> bool {
        matches!(self, Self::Wanted)
    }

    pub(crate) fn begin(&mut self, now: Duration) {
        *self = Self::Since(now);
    }

    pub(crate) fn until(&self) -> Option<Duration> {
        match self {
            Self::Since(at) => Some(*at + UPGRADE),
            _ => None,
        }
    }

    /// A new session ends an attempt; a hybrid one also ends the wish for it.
    pub(crate) fn established(&mut self, keyed: Keyed) {
        if matches!(self, Self::Since(_)) || keyed == Keyed::Hybrid {
            self.end();
        }
    }
}

#[derive(Default)]
pub(crate) struct Slots(u8);

const _: () = assert!(super::N_SESSIONS == 8);

impl Slots {
    pub(crate) fn store(&mut self, slot: usize, keyed: Keyed) {
        self.0 &= !(1 << slot);
        self.0 |= u8::from(keyed == Keyed::Hybrid) << slot;
    }

    pub(crate) fn keyed(&self, slot: usize) -> Keyed {
        Keyed::of(self.0 & (1 << slot) != 0)
    }
}
