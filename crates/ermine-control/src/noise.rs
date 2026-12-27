//! The client side of the TS2021 Noise IK handshake, `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
//! `NoiseStream` carries the session records, which use a separate nonce convention.
use ermine_core::small::invalid;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use ermine_crypto::aead::{AeadKey, nonce_be};
use ermine_crypto::blake2s;
use ermine_crypto::x25519::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

const PROTOCOL: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const INIT_SIZE: usize = 96;
const RESPONSE_SIZE: usize = 48;

#[derive(Zeroize, ZeroizeOnDrop)]
struct Transcript {
    hash: [u8; 32],
    chaining_key: [u8; 32],
}

impl Transcript {
    fn new(prologue: &[u8], peer: &[u8; 32]) -> Self {
        let initial = blake2s::hash(&[PROTOCOL]);
        let mut state = Self {
            hash: initial,
            chaining_key: initial,
        };
        state.mix_hash(prologue);
        state.mix_hash(peer);
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = blake2s::hash(&[&self.hash, data]);
    }

    fn derive(&self, input: &[u8]) -> [[u8; 32]; 2] {
        blake2s::kdf::<2>(&self.chaining_key, input)
    }

    fn mix_dh(&mut self, secret: &StaticSecret, public: &PublicKey) -> io::Result<AeadKey> {
        let shared = secret.diffie_hellman(public);
        if !shared.was_contributory() {
            return Err(invalid("non-contributory Noise public key"));
        }
        let derived = zeroize::Zeroizing::new(self.derive(shared.as_bytes()));
        self.chaining_key = derived[0];
        AeadKey::new(&derived[1]).map_err(|_| invalid("AEAD key setup failed"))
    }

    fn seal(&mut self, cipher: &AeadKey, buf: &mut [u8], len: usize) -> io::Result<()> {
        cipher
            .seal_in_place(&nonce_be(0), &self.hash, buf, len)
            .map_err(|_| invalid("Noise encryption failed"))?;
        self.hash = blake2s::hash(&[&self.hash, &buf[..len + TAG_LEN]]);
        Ok(())
    }

    fn open(&mut self, cipher: &AeadKey, buf: &mut [u8]) -> io::Result<()> {
        let hash = self.hash;
        self.hash = blake2s::hash(&[&hash, buf]);
        cipher
            .open_in_place(&nonce_be(0), &hash, buf)
            .map(|_| ())
            .map_err(|_| invalid("Noise authentication failed"))
    }
}

pub(super) struct Initiator {
    state: Transcript,
    ephemeral: StaticSecret,
    identity: StaticSecret,
}

impl Initiator {
    pub(super) fn new(
        identity: &[u8; 32],
        peer: [u8; 32],
        prologue: &[u8],
    ) -> io::Result<(Self, [u8; INIT_SIZE])> {
        let mut ephemeral = zeroize::Zeroizing::new([0; 32]);
        ermine_crypto::random::fill(&mut *ephemeral)?;
        Self::with_ephemeral(identity, peer, prologue, StaticSecret::from(*ephemeral))
    }

    fn with_ephemeral(
        identity: &[u8; 32],
        peer: [u8; 32],
        prologue: &[u8],
        ephemeral: StaticSecret,
    ) -> io::Result<(Self, [u8; INIT_SIZE])> {
        let identity = StaticSecret::from(*identity);
        let peer = PublicKey::from(peer);
        let mut state = Transcript::new(prologue, peer.as_bytes());
        let mut out = [0; INIT_SIZE];
        out[..32].copy_from_slice(PublicKey::from(&ephemeral).as_bytes());
        state.mix_hash(&out[..32]);
        let cipher = state.mix_dh(&ephemeral, &peer)?;
        out[32..64].copy_from_slice(PublicKey::from(&identity).as_bytes());
        state.seal(&cipher, &mut out[32..80], 32)?;
        let cipher = state.mix_dh(&identity, &peer)?;
        state.seal(&cipher, &mut out[80..], 0)?;
        Ok((
            Self {
                state,
                ephemeral,
                identity,
            },
            out,
        ))
    }

    pub(super) fn finish(mut self, response: &[u8]) -> io::Result<SessionKeys> {
        if response.len() != RESPONSE_SIZE {
            return Err(invalid("invalid Noise response length"));
        }
        let mut peer = [0; 32];
        peer.copy_from_slice(&response[..32]);
        self.state.mix_hash(&peer);
        let peer = PublicKey::from(peer);
        self.state.mix_dh(&self.ephemeral, &peer)?;
        let cipher = self.state.mix_dh(&self.identity, &peer)?;
        let mut tag = [0; 16];
        tag.copy_from_slice(&response[32..]);
        self.state.open(&cipher, &mut tag)?;
        let keys = zeroize::Zeroizing::new(self.state.derive(&[]));
        Ok(SessionKeys {
            tx: keys[0],
            rx: keys[1],
        })
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct SessionKeys {
    pub(super) tx: [u8; 32],
    pub(super) rx: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(start: u8) -> [u8; 32] {
        std::array::from_fn(|i| start + u8::try_from(i).unwrap_or_default())
    }
    use ermine_crypto::tests::hex;

    #[test]
    fn matches_noise_ik_independent_vector() -> io::Result<()> {
        // Vector also verified against noise-protocol by ts_noise 0.6.1.
        let peer = PublicKey::from(&StaticSecret::from(bytes(64)));
        let (handshake, init) = Initiator::with_ephemeral(
            &bytes(0),
            *peer.as_bytes(),
            b"TEST HANDSHAKE",
            StaticSecret::from(bytes(32)),
        )?;
        assert_eq!(
            init.as_slice(),
            hex(
                "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254ad5b8febedeb97415be53612205e6bfab385e34cb127dd8854c4f9afb10f9b0e49075a6f14f9d5bc61412f096ae4950589aef8286944be93ca02ab76a5483b51"
            )
        );
        let response = hex(
            "675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f5ef5508032efff8066fc858410f411e8",
        );
        let _keys = handshake.finish(&response)?;
        Ok(())
    }

    #[test]
    fn rejects_bad_keys_and_response() -> io::Result<()> {
        assert!(
            Initiator::with_ephemeral(&bytes(0), [0; 32], b"test", StaticSecret::from(bytes(32)))
                .is_err()
        );
        let peer = PublicKey::from(&StaticSecret::from(bytes(64)));
        let (handshake, _) = Initiator::with_ephemeral(
            &bytes(0),
            *peer.as_bytes(),
            b"TEST HANDSHAKE",
            StaticSecret::from(bytes(32)),
        )?;
        assert!(handshake.finish(&[0; RESPONSE_SIZE]).is_err());
        Ok(())
    }
}

const MAX_RECORD: usize = 4096;
const HEADER_LEN: usize = 3;
const TAG_LEN: usize = 16;
const MAX_PLAINTEXT: usize = MAX_RECORD - HEADER_LEN - TAG_LEN;

/// A single authenticated byte stream over TS2021 records. Any failure, and a clean end, ends
/// both directions. Plaintext is wiped on failure and drop.
pub(super) struct NoiseStream<T> {
    inner: T,
    tx: AeadKey,
    rx: AeadKey,
    tx_nonce: u64,
    rx_nonce: u64,
    read_buffer: Box<[u8; MAX_RECORD]>,
    read_count: usize,
    read_target: usize,
    clear_start: usize,
    clear_end: usize,
    write_buffer: Box<[u8; MAX_RECORD]>,
    write_start: usize,
    write_end: usize,
    prefix: [u8; 5],
    prefix_start: usize,
    failed: bool,
    closed: bool,
}

impl<T> NoiseStream<T> {
    pub(super) fn new(inner: T, keys: &SessionKeys) -> io::Result<Self> {
        let key =
            |bytes: &[u8; 32]| AeadKey::new(bytes).map_err(|_| invalid("AEAD key setup failed"));
        Ok(Self {
            inner,
            tx: key(&keys.tx)?,
            rx: key(&keys.rx)?,
            tx_nonce: 0,
            rx_nonce: 0,
            read_buffer: Box::new([0; MAX_RECORD]),
            read_count: 0,
            read_target: HEADER_LEN,
            clear_start: 0,
            clear_end: 0,
            write_buffer: Box::new([0; MAX_RECORD]),
            write_start: 0,
            write_end: 0,
            prefix: [0; 5],
            prefix_start: 5,
            failed: false,
            closed: false,
        })
    }

    pub(super) fn unread(&mut self, bytes: [u8; 5]) {
        self.prefix = bytes;
        self.prefix_start = 0;
    }

    #[cfg(test)]
    pub(super) fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    fn fail(&mut self, error: io::Error) -> io::Error {
        self.failed = true;
        self.read_buffer.zeroize();
        self.write_buffer.zeroize();
        self.clear_start = 0;
        self.clear_end = 0;
        self.write_start = 0;
        self.write_end = 0;
        error
    }

    fn usable(&self) -> io::Result<()> {
        if self.failed || self.closed {
            return Err(invalid("Noise stream already ended"));
        }
        Ok(())
    }
}

impl<T> Drop for NoiseStream<T> {
    fn drop(&mut self) {
        self.read_buffer.zeroize();
        self.write_buffer.zeroize();
    }
}

fn record_nonce(counter: &mut u64) -> io::Result<[u8; 12]> {
    if *counter == u64::MAX {
        return Err(invalid("Noise record nonce exhausted"));
    }
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    *counter += 1;
    Ok(nonce)
}

fn take(from: &[u8], out: &mut ReadBuf<'_>) -> usize {
    let n = out.remaining().min(from.len());
    out.put_slice(&from[..n]);
    n
}

impl<T: AsyncRead + Unpin> AsyncRead for NoiseStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.prefix_start < this.prefix.len() {
            this.prefix_start += take(&this.prefix[this.prefix_start..], out);
            return Poll::Ready(Ok(()));
        }
        if this.closed {
            return Poll::Ready(Ok(()));
        }
        this.usable()?;
        loop {
            if this.clear_start < this.clear_end {
                let clear = &this.read_buffer[this.clear_start..this.clear_end];
                this.clear_start += take(clear, out);
                return Poll::Ready(Ok(()));
            }
            while this.read_count < this.read_target {
                let mut buf =
                    ReadBuf::new(&mut this.read_buffer[this.read_count..this.read_target]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(this.fail(error))),
                    Poll::Ready(Ok(())) => {
                        let n = buf.filled().len();
                        if n == 0 && this.read_count == 0 {
                            this.closed = true;
                            return Poll::Ready(Ok(()));
                        }
                        if n == 0 {
                            let eof = io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Noise record",
                            );
                            return Poll::Ready(Err(this.fail(eof)));
                        }
                        this.read_count += n;
                    }
                }
            }
            if this.read_target == HEADER_LEN {
                let length =
                    u16::from_be_bytes([this.read_buffer[1], this.read_buffer[2]]) as usize;
                if this.read_buffer[0] != 4
                    || !(TAG_LEN + 1..=MAX_RECORD - HEADER_LEN).contains(&length)
                {
                    return Poll::Ready(Err(this.fail(invalid("invalid Noise record header"))));
                }
                this.read_target = HEADER_LEN + length;
                continue;
            }
            let end = this.read_target - TAG_LEN;
            let nonce = match record_nonce(&mut this.rx_nonce) {
                Ok(nonce) => nonce,
                Err(error) => return Poll::Ready(Err(this.fail(error))),
            };
            if this
                .rx
                .open_in_place(
                    &nonce,
                    &[],
                    &mut this.read_buffer[HEADER_LEN..this.read_target],
                )
                .is_err()
            {
                return Poll::Ready(Err(this.fail(invalid("Noise record authentication failed"))));
            }
            this.clear_start = HEADER_LEN;
            this.clear_end = end;
            this.read_count = 0;
            this.read_target = HEADER_LEN;
        }
    }
}

impl<T: AsyncWrite + Unpin> NoiseStream<T> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_start < self.write_end {
            let pending = &self.write_buffer[self.write_start..self.write_end];
            match Pin::new(&mut self.inner).poll_write(cx, pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(self.fail(io::ErrorKind::WriteZero.into())));
                }
                Poll::Ready(Ok(n)) => self.write_start += n,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(self.fail(error))),
            }
        }
        Poll::Ready(Ok(()))
    }

    fn seal(&mut self, data: &[u8]) -> io::Result<usize> {
        let len = data.len().min(MAX_PLAINTEXT);
        let buffer = &mut self.write_buffer;
        buffer[0] = 4;
        buffer[1..3].copy_from_slice(
            &u16::try_from(len + TAG_LEN)
                .map_err(|_| invalid("Noise record too large"))?
                .to_be_bytes(),
        );
        buffer[HEADER_LEN..HEADER_LEN + len].copy_from_slice(&data[..len]);
        // A reserved nonce is never reused, so a seal failure ends the stream too.
        let sealed = record_nonce(&mut self.tx_nonce).and_then(|nonce| {
            self.tx
                .seal_in_place(&nonce, &[], &mut self.write_buffer[HEADER_LEN..], len)
                .map_err(|_| invalid("Noise record encryption failed"))
        });
        if let Err(error) = sealed {
            return Err(self.fail(error));
        }
        self.write_start = 0;
        self.write_end = HEADER_LEN + len + TAG_LEN;
        Ok(len)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for NoiseStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.usable()?;
        ready!(this.poll_drain(cx))?;
        let len = this.seal(data)?;
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.usable()?;
        ready!(this.poll_drain(cx))?;
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(this.fail(error))),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.usable().is_ok() {
            ready!(this.poll_drain(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod record_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const KEYS: SessionKeys = SessionKeys {
        tx: [1; 32],
        rx: [1; 32],
    };

    use ermine_core::testing::block_on as run;

    #[test]
    fn record_stream_setup_failure_is_an_error() {
        ermine_crypto::aead::FAIL_INIT.set(true);
        let failed = NoiseStream::new(Vec::<u8>::new(), &KEYS).is_err();
        ermine_crypto::aead::FAIL_INIT.set(false);
        assert!(failed);
    }

    #[test]
    fn record_roundtrip_and_reject_tampering() -> io::Result<()> {
        run(async {
            let mut sender = NoiseStream::new(Vec::new(), &KEYS)?;
            let plain = vec![42; MAX_PLAINTEXT + 100];
            sender.write_all(&plain).await?;
            sender.flush().await?;
            let wire = std::mem::take(&mut sender.inner);
            assert_eq!(wire.len(), plain.len() + 2 * (HEADER_LEN + TAG_LEN));
            let mut receiver = NoiseStream::new(wire.as_slice(), &KEYS)?;
            let mut plaintext = Vec::new();
            receiver.read_to_end(&mut plaintext).await?;
            assert_eq!(plaintext, plain);
            drop(receiver);
            let mut corrupt = wire;
            corrupt[HEADER_LEN] ^= 1;
            let mut receiver = NoiseStream::new(corrupt.as_slice(), &KEYS)?;
            assert!(receiver.read(&mut [0; 1]).await.is_err());
            assert!(receiver.read(&mut [0; 1]).await.is_err());
            Ok(())
        })
    }

    #[test]
    fn resumes_a_partial_record_and_serves_unread_bytes_first() -> io::Result<()> {
        run(async {
            let keys = SessionKeys {
                tx: [2; 32],
                rx: [2; 32],
            };
            let mut sender = NoiseStream::new(Vec::new(), &keys)?;
            sender.write_all(b"hello").await?;
            let wire = std::mem::take(&mut sender.inner);
            let (mut server, client) = tokio::io::duplex(64);
            let mut receiver = NoiseStream::new(client, &keys)?;
            server.write_all(&wire[..4]).await?;
            let quick = std::time::Duration::from_millis(20);
            let mut plain = [0; 5];
            assert!(
                tokio::time::timeout(quick, receiver.read(&mut plain))
                    .await
                    .is_err()
            );
            server.write_all(&wire[4..]).await?;
            receiver.read_exact(&mut plain).await?;
            assert_eq!(&plain, b"hello");
            receiver.unread(*b"again");
            receiver.read_exact(&mut plain).await?;
            assert_eq!(&plain, b"again");
            Ok(())
        })
    }

    struct Scripted {
        calls: usize,
        fail: Option<bool>,
    }
    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.calls += 1;
            if self.fail.is_some() || self.calls > 2 {
                return Poll::Ready(Ok(()));
            }
            if self.calls == 1 {
                out.put_slice(&[4]);
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()))
        }
    }
    impl AsyncWrite for Scripted {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.fail == Some(false) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.fail == Some(true) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn an_error_during_a_partial_record_is_terminal() -> io::Result<()> {
        run(async {
            let mut reader = NoiseStream::new(
                Scripted {
                    calls: 0,
                    fail: None,
                },
                &KEYS,
            )?;
            let error = reader.read(&mut [0; 1]).await.err().map(|e| e.kind());
            assert_eq!(error, Some(io::ErrorKind::ConnectionAborted));
            assert_eq!(reader.inner.calls, 2);
            assert!(reader.read(&mut [0; 1]).await.is_err());
            Ok(())
        })
    }

    fn sink(fail: Option<bool>) -> NoiseStream<Scripted> {
        let keys = SessionKeys {
            tx: [7; 32],
            rx: [7; 32],
        };
        NoiseStream::new(Scripted { calls: 0, fail }, &keys).expect("stream")
    }
    async fn ended(stream: &mut NoiseStream<Scripted>) -> bool {
        stream.write(b"again").await.is_err()
            && stream.flush().await.is_err()
            && stream.write(b"").await.is_ok()
    }

    #[test]
    fn write_flush_and_seal_failures_end_both_directions() {
        run(async {
            for flush in [false, true] {
                let mut stream = sink(Some(flush));
                let result = if flush {
                    stream.flush().await
                } else {
                    stream.write_all(b"hi").await
                };
                assert!(result.is_err());
                assert!(ended(&mut stream).await && stream.read(&mut [0; 1]).await.is_err());
            }
            let mut stream = sink(Some(true));
            ermine_crypto::aead::FAIL_SEAL.set(true);
            let result = stream.write(b"reserved but never sent").await;
            ermine_crypto::aead::FAIL_SEAL.set(false);
            assert!(result.is_err());
            assert!(ended(&mut stream).await && stream.read(&mut [0; 1]).await.is_err());
        });
    }

    #[test]
    fn the_last_nonce_is_sent_once_then_the_stream_ends() {
        run(async {
            let mut stream = sink(Some(true));
            stream.tx_nonce = u64::MAX - 1;
            assert_eq!(stream.write(b"last").await.ok(), Some(4));
            assert!(stream.write(b"overflow").await.is_err());
            assert!(ended(&mut stream).await && stream.read(&mut [0; 1]).await.is_err());
        });
    }

    #[test]
    fn a_clean_end_closes_the_write_side_too() {
        run(async {
            let mut stream = sink(Some(true));
            assert_eq!(stream.read(&mut [0; 1]).await.ok(), Some(0));
            assert_eq!(stream.read(&mut [0; 1]).await.ok(), Some(0));
            assert!(ended(&mut stream).await);
        });
    }

    #[test]
    fn rejects_short_and_oversize_records() {
        run(async {
            for bytes in [
                &[4, 0, 15][..],
                &[4, 0, 16][..],
                &[4, 0x10, 0][..],
                &[4, 0, 16, 0][..],
            ] {
                let mut stream = NoiseStream::new(bytes, &KEYS).expect("stream");
                assert!(stream.read(&mut [0; 1]).await.is_err());
            }
        });
    }
}
