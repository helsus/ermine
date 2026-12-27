//! TLS for DERP: unbuffered rustls over a nonblocking socket.
use std::io;
use std::net::TcpStream;
use std::sync::Arc;

use rustls::ClientConfig;
use rustls::pki_types::ServerName;

use super::frame;
use super::thread::{handshake, invalid};
use super::tls::{Blocking, Run, Session};
use ermine_control::shared::DerpNode;
use ermine_crypto::keys::NodePrivateKey;

#[derive(Clone, Debug)]
pub(super) struct Config {
    secure: ermine_control::DerpTls,
    insecure: Arc<ClientConfig>,
}

impl Config {
    pub(super) fn new(tls: &ermine_control::DerpTls) -> Self {
        let verifier = ermine_control::DerpTls::insecure_verifier(tls.config().crypto_provider());
        let insecure = tls.with_verifier(verifier);
        Self {
            secure: tls.clone(),
            insecure,
        }
    }

    pub(super) fn connect(
        &self,
        node: &DerpNode,
        host: &str,
        tcp: &mut TcpStream,
        private: &NodePrivateKey,
        deadline: std::time::Instant,
    ) -> io::Result<(Secure, Vec<u8>)> {
        let config = if node.insecure_for_tests {
            self.insecure.clone()
        } else {
            self.secure
                .for_cert_name(&node.cert_name, !node.host.is_empty())?
        };
        let name = ServerName::try_from(host.to_owned()).map_err(|e| invalid(e.to_string()))?;
        let mut session = Session::new(config, name)?;
        session.set_deadline(Some(deadline));
        handshake(
            &mut Blocking {
                session: &mut session,
                tcp,
            },
            host,
            private,
        )?;
        let greeted = Secure::greeted(session, tcp)?;
        super::tls::remaining(deadline)?;
        Ok(greeted)
    }
}

#[cfg_attr(test, derive(Default))]
pub(super) enum Secure {
    #[cfg(test)]
    #[default]
    Plain,
    Tls(Box<Session>),
}

impl Secure {
    /// The session after its blocking handshake, and what the server sent since.
    pub(super) fn greeted(
        mut session: Session,
        tcp: &mut TcpStream,
    ) -> io::Result<(Self, Vec<u8>)> {
        session.send_out(tcp)?;
        session.set_deadline(None);
        let mut rbuf = Vec::new();
        session.take_plain(&mut rbuf);
        Ok((Self::Tls(Box::new(session)), rbuf))
    }
    pub(super) fn wants_write(&self) -> bool {
        match self {
            #[cfg(test)]
            Self::Plain => false,
            Self::Tls(tls) => tls.out_pending(),
        }
    }
    pub(super) fn flush(&mut self, tcp: &mut TcpStream, data: &[u8]) -> io::Result<(usize, bool)> {
        let mut used = 0;
        match self {
            Self::Tls(tls) => loop {
                match tls.send_out(tcp) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return Ok((used, tls.take_sent()));
                    }
                    Err(e) => return Err(e),
                }
                if used == data.len() {
                    return Ok((used, tls.take_sent()));
                }
                used += tls.write(tcp, &data[used..])?;
            },
            #[cfg(test)]
            Self::Plain => tests::flush(tcp, data),
        }
    }
    pub(super) fn fill(
        &mut self,
        tcp: &mut TcpStream,
        rbuf: &mut Vec<u8>,
        more: &mut bool,
    ) -> io::Result<bool> {
        match self {
            Self::Tls(tls) => {
                *more = true;
                let mut idle = 0;
                // What a handshake or a write read.
                tls.take_plain(rbuf);
                while idle < FILL_TURNS {
                    if rbuf.len() >= 2 * frame::MAX_FRAME {
                        return Ok(true);
                    }
                    if tls.is_closed() {
                        return Ok(false);
                    }
                    let before = rbuf.len();
                    let step = match tls.run_into(tcp, &[], Some(rbuf)) {
                        Ok(Run::NeedInput) => tls.read_input(tcp),
                        Ok(_) => Ok(()),
                        Err(e) => Err(e),
                    };
                    idle += usize::from(rbuf.len() == before);
                    match step {
                        Ok(()) => (),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            *more = false;
                            return Ok(true);
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(true)
            }
            #[cfg(test)]
            Self::Plain => tests::fill(tcp, rbuf, more),
        }
    }
}

// Cap on data-free turns per fill, so empty or KeyUpdate records cannot pin the reader.
const FILL_TURNS: usize = 32;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    pub(super) fn flush(tcp: &mut TcpStream, data: &[u8]) -> io::Result<(usize, bool)> {
        let mut used = 0;
        while used < data.len() {
            match tcp.write(&data[used..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => used += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok((used, used > 0))
    }

    pub(super) fn fill(
        tcp: &mut TcpStream,
        rbuf: &mut Vec<u8>,
        more: &mut bool,
    ) -> io::Result<bool> {
        let mut tmp = [0u8; 16 * 1024];
        *more = true;
        while rbuf.len() < 2 * frame::MAX_FRAME {
            match tcp.read(&mut tmp) {
                Ok(0) => return Ok(false),
                Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    *more = false;
                    return Ok(true);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }
}
