//! Strict parsing of HTTPS control origins without a general-purpose URL stack.
use std::{io, net::Ipv6Addr, str::FromStr};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Origin {
    pub(super) host: String,
    pub(super) authority: String,
    pub(super) port: u16,
}

impl Origin {
    pub(super) fn parse(input: &str) -> io::Result<Self> {
        fn invalid() -> io::Error {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "control URL must be an HTTPS origin with no path or credentials",
            )
        }
        if !input
            .as_bytes()
            .get(..8)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"https://"))
        {
            return Err(invalid());
        }
        let rest = input.get(8..).ok_or_else(invalid)?;
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty()
            || authority.bytes().any(|b| {
                b <= b' ' || b >= 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | b'%')
            })
        {
            return Err(invalid());
        }
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (host, suffix) = rest.split_once(']').ok_or_else(invalid)?;
            Ipv6Addr::from_str(host).map_err(|_| invalid())?;
            let port = if suffix.is_empty() {
                443
            } else {
                parse_port(suffix.strip_prefix(':').ok_or_else(invalid)?)?
            };
            (host, port)
        } else {
            let (host, port) = match authority.split_once(':') {
                Some((host, port)) => (host, parse_port(port)?),
                None => (authority, 443),
            };
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return Err(invalid());
            }
            (host, port)
        };
        Ok(Self {
            host: host.to_owned(),
            authority: authority.to_owned(),
            port,
        })
    }
}

fn parse_port(port: &str) -> io::Result<u16> {
    let bad = || io::Error::new(io::ErrorKind::InvalidInput, "invalid control port");
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match port.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(bad()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_https_origin() {
        for input in [
            "https://example.com",
            "HTTPS://example.com",
            "https://example.com:8443/",
            "https://[::1]:1234/",
        ] {
            assert!(Origin::parse(input).is_ok(), "{input}");
        }
        for input in [
            "http://example.com",
            "https://",
            "https://a/b",
            "https://u@h",
            "https://h?q=1",
            "https://h/#x",
            "https://h\\x",
            "https://h:0",
            "https://h:+443",
            "https://[::1]oops",
            "https://h:3:4",
            "https://a%0d",
        ] {
            assert!(Origin::parse(input).is_err(), "{input}");
        }
    }
}
