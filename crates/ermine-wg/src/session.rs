//! Transport sessions: keys, send counter, reservation tickets, replay window.
//! Adapted from BoringTun 0.7.1 (BSD-3-Clause, Cloudflare).
use super::{Clock, WireGuardError};
use ermine_crypto::aead::{AeadKey, nonce_le};
#[cfg(not(target_has_atomic = "64"))]
use std::sync::atomic::AtomicU32 as SendCounter;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64 as SendCounter;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[cfg(target_has_atomic = "64")]
type SendInt = u64;
#[cfg(not(target_has_atomic = "64"))]
type SendInt = u32;

pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub(crate) const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

// Without 64-bit atomics the counter is u32, which caps the limits: such a CPU can't send that many
// packets within REJECT_AFTER_TIME.
const SEND_REJECT: u64 = if REJECT_AFTER_MESSAGES < SendInt::MAX as u64 {
    REJECT_AFTER_MESSAGES
} else {
    SendInt::MAX as u64
};
const SEND_REKEY: u64 = if REKEY_AFTER_MESSAGES < SEND_REJECT - (1 << 20) {
    REKEY_AFTER_MESSAGES
} else {
    SEND_REJECT - (1 << 20)
};

const DATA_OFFSET: usize = 16;

/// The replay window lives in the owning tunnel, not here.
pub struct Session {
    pub(super) receiving_index: u32,
    sending_index: u32,
    receiver: AeadKey,
    sender: AeadKey,
    sending_key_counter: SendCounter,
    created: Clock,
    id: u32,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Session: {}<- ->{}",
            self.receiving_index, self.sending_index
        )
    }
}

#[derive(Debug)]
pub struct Sealed {
    wire_len: usize,
    pub(super) id: u32,
    pub(super) index: u32,
}
impl Sealed {
    #[inline]
    pub fn wire_len(&self) -> usize {
        self.wire_len
    }
}

#[derive(Debug)]
pub struct Reserved {
    counter: u64,
    mtu: usize,
    id: u32,
}
impl Reserved {
    pub fn seal_receipt_at(
        self,
        session: &Session,
        now: Clock,
        packet: &mut [u8],
        len: usize,
    ) -> Result<Sealed, WireGuardError> {
        if session.id != self.id {
            return Err(WireGuardError::NoCurrentSession);
        }
        let wire_len = session.seal_reserved(now, self.counter, self.mtu, packet, len)?;
        Ok(Sealed {
            wire_len,
            id: self.id,
            index: session.receiving_index,
        })
    }
}

/// The packet is authentic. The owning tunnel commits the replay counter.
#[derive(Debug)]
pub struct Opened {
    pub(super) counter: u64,
    pub(super) len: usize,
    pub(super) id: u32,
}

impl Session {
    pub(super) fn new(
        local_index: u32,
        peer_index: u32,
        receiving_key: &[u8; 32],
        sending_key: &[u8; 32],
        now: Clock,
        id: u32,
    ) -> Result<Self, WireGuardError> {
        Ok(Self {
            created: now,
            receiving_index: local_index,
            sending_index: peer_index,
            receiver: AeadKey::new(receiving_key).map_err(|_| WireGuardError::InvalidAeadTag)?,
            sender: AeadKey::new(sending_key).map_err(|_| WireGuardError::InvalidAeadTag)?,
            sending_key_counter: SendCounter::new(0),
            id,
        })
    }

    pub(super) fn id(&self) -> u32 {
        self.id
    }

    #[cfg(test)]
    pub(super) fn local_index_for_peer(&self) -> u32 {
        self.sending_index
    }

    pub(super) fn local_index(&self) -> usize {
        self.receiving_index as usize
    }

    #[inline]
    pub fn is_live_at(&self, now: Clock) -> bool {
        // A cached clock may predate a new session.
        now.checked_duration_since(self.created)
            .is_none_or(|age| age < REJECT_AFTER_TIME)
    }

    pub(super) fn counter_exhausted(&self) -> bool {
        u64::from(self.sending_key_counter.load(Ordering::Relaxed)) >= SEND_REJECT
    }

    pub(super) fn needs_rekey(&self) -> bool {
        u64::from(self.sending_key_counter.load(Ordering::Relaxed)) >= SEND_REKEY
    }

    fn next_counter(&self) -> Result<u64, WireGuardError> {
        self.sending_key_counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (u64::from(n) < SEND_REJECT).then(|| n + 1)
            })
            .map(u64::from)
            .map_err(|_| WireGuardError::InvalidCounter)
    }

    pub fn reserve_unowned_at(&self, now: Clock, mtu: usize) -> Result<Reserved, WireGuardError> {
        if !self.is_live_at(now) {
            return Err(WireGuardError::ConnectionExpired);
        }
        Ok(Reserved {
            counter: self.next_counter()?,
            mtu,
            id: self.id,
        })
    }

    fn seal_reserved(
        &self,
        now: Clock,
        counter: u64,
        mtu: usize,
        packet: &mut [u8],
        len: usize,
    ) -> Result<usize, WireGuardError> {
        if !self.is_live_at(now) {
            return Err(WireGuardError::ConnectionExpired);
        }
        let padded = (len
            .checked_add(15)
            .ok_or(WireGuardError::IncorrectPacketLength)?
            & !15)
            .min(mtu)
            .max(len);
        if padded.checked_add(32).is_none_or(|n| packet.len() < n) {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        packet[..4].copy_from_slice(&4u32.to_le_bytes());
        packet[4..8].copy_from_slice(&self.sending_index.to_le_bytes());
        packet[8..16].copy_from_slice(&counter.to_le_bytes());
        // One fixed write covers any padding; the rest of it lies where the tag goes.
        packet[16 + len..32 + len].copy_from_slice(&[0; 16]);
        let n = self
            .sender
            .seal_in_place(&nonce_le(counter), &[], &mut packet[16..], padded)
            .map_err(|_| WireGuardError::InvalidAeadTag)?;
        Ok(16 + n)
    }

    pub fn open_unowned_at(&self, now: Clock, packet: &mut [u8]) -> Result<Opened, WireGuardError> {
        if !self.is_live_at(now) {
            return Err(WireGuardError::ConnectionExpired);
        }
        if packet.len() < 32 || packet[..4] != 4u32.to_le_bytes() {
            return Err(WireGuardError::InvalidPacket);
        }
        let receiver = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let mut counter = [0; 8];
        counter.copy_from_slice(&packet[8..16]);
        let counter = u64::from_le_bytes(counter);
        if receiver != self.receiving_index {
            return Err(WireGuardError::WrongIndex);
        }
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::InvalidCounter);
        }
        let len = self
            .receiver
            .open_in_place(&nonce_le(counter), &[], &mut packet[DATA_OFFSET..])
            .map_err(|_| WireGuardError::InvalidAeadTag)?
            .len();
        Ok(Opened {
            counter,
            len,
            id: self.id,
        })
    }

    pub(super) fn format_packet_data<'a>(
        &self,
        now: Clock,
        src: &[u8],
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        if dst.len() < src.len() + super::wire::DATA_OVERHEAD_SZ {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        if !self.is_live_at(now) {
            return Err(WireGuardError::ConnectionExpired);
        }
        let counter = self.next_counter()?;
        dst[..4].copy_from_slice(&super::wire::DATA.to_le_bytes());
        dst[4..8].copy_from_slice(&self.sending_index.to_le_bytes());
        dst[8..16].copy_from_slice(&counter.to_le_bytes());
        let n = self
            .sender
            .seal(&nonce_le(counter), &[], src, &mut dst[DATA_OFFSET..])
            .map_err(|_| WireGuardError::InvalidAeadTag)?;
        Ok(&mut dst[..DATA_OFFSET + n])
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn seal_test(
        &self,
        mtu: usize,
        packet: &mut [u8],
        len: usize,
    ) -> Result<usize, WireGuardError> {
        let now = Clock::now();
        let sealed = self
            .reserve_unowned_at(now, mtu)?
            .seal_receipt_at(self, now, packet, len)?;
        Ok(sealed.wire_len())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn open_in_place(&self, packet: &mut [u8]) -> Result<usize, WireGuardError> {
        self.open_unowned_at(Clock::now(), packet).map(|o| o.len)
    }

    #[cfg(test)]
    pub(super) fn set_sending_counter(&self, counter: u64) {
        self.sending_key_counter.store(
            SendInt::try_from(counter).unwrap_or(SendInt::MAX),
            Ordering::Relaxed,
        );
    }
}

const WORD_SIZE: u64 = 64;
const N_WORDS: u64 = 128;
const N_BITS: u64 = WORD_SIZE * N_WORDS;

#[derive(Debug)]
pub(super) struct ReplayWindow {
    next: u64,
    bitmap: [u64; N_WORDS as usize],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            next: 0,
            bitmap: [0; N_WORDS as usize],
        }
    }
}

impl ReplayWindow {
    fn set_bit(&mut self, idx: u64) {
        let bit = idx % N_BITS;
        self.bitmap[(bit / WORD_SIZE) as usize] |= 1 << (bit % WORD_SIZE);
    }

    fn clear_bit(&mut self, idx: u64) {
        let bit = idx % N_BITS;
        self.bitmap[(bit / WORD_SIZE) as usize] &= !(1u64 << (bit % WORD_SIZE));
    }

    fn clear_word(&mut self, idx: u64) {
        self.bitmap[((idx % N_BITS) / WORD_SIZE) as usize] = 0;
    }

    fn check_bit(&self, idx: u64) -> bool {
        let bit = idx % N_BITS;
        (self.bitmap[(bit / WORD_SIZE) as usize] >> (bit % WORD_SIZE)) & 1 == 1
    }

    pub(super) fn will_accept(&self, counter: u64) -> Result<(), WireGuardError> {
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::InvalidCounter);
        }
        if counter >= self.next {
            return Ok(());
        }
        if counter + N_BITS < self.next {
            return Err(WireGuardError::InvalidCounter);
        }
        if self.check_bit(counter) {
            Err(WireGuardError::DuplicateCounter)
        } else {
            Ok(())
        }
    }

    pub(super) fn mark_did_receive(&mut self, counter: u64) -> Result<(), WireGuardError> {
        self.will_accept(counter)?;
        if counter == self.next {
            self.set_bit(counter);
            self.next += 1;
            return Ok(());
        }
        if counter < self.next {
            self.set_bit(counter);
            return Ok(());
        }
        if counter - self.next >= N_BITS {
            self.bitmap.fill(0);
        } else {
            let mut i = self.next;
            while i % WORD_SIZE != 0 && i < counter {
                self.clear_bit(i);
                i += 1;
            }
            while i + WORD_SIZE < counter {
                self.clear_word(i);
                i = (i + WORD_SIZE) & 0u64.wrapping_sub(WORD_SIZE);
            }
            while i < counter {
                self.clear_bit(i);
                i += 1;
            }
        }
        self.set_bit(counter);
        self.next = counter + 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{N_BITS, ReplayWindow, WireGuardError};

    #[test]
    fn a_jump_forward_clears_the_bits_of_the_last_lap() {
        let mut window = ReplayWindow::default();
        // From inside one word over whole words into another.
        let (from, to) = (N_BITS + 8, N_BITS + 300);
        for i in (0..from).chain([to]) {
            assert_eq!(window.mark_did_receive(i), Ok(()), "{i}");
        }
        for i in (from..to).rev() {
            assert_eq!(window.mark_did_receive(i), Ok(()), "{i}");
            let again = window.mark_did_receive(i);
            assert_eq!(again, Err(WireGuardError::DuplicateCounter), "{i}");
        }
    }
}
