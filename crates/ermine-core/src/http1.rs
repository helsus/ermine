//! HTTP/1 message heads and chunked bodies: bounded, synchronous, no I/O.
use std::{fmt, io};

pub const MAX_HEADERS: usize = 64;
const MAX_CHUNK_LINE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid;

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed HTTP message")
    }
}

impl std::error::Error for Invalid {}

impl From<Invalid> for io::Error {
    fn from(error: Invalid) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Headers<'a>(&'a str);

impl<'a> Headers<'a> {
    pub fn values(self, name: &str) -> impl Iterator<Item = &'a str> {
        self.0.split("\r\n").filter_map(move |line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    pub fn get(self, name: &str) -> Option<&'a str> {
        self.values(name).next()
    }

    pub fn has_token(self, name: &str, token: &str) -> bool {
        self.values(name)
            .flat_map(|value| value.split(','))
            .any(|item| item.trim().eq_ignore_ascii_case(token))
    }

    pub fn content_length(self) -> Result<Option<usize>, Invalid> {
        let mut length = None;
        for value in self.values("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Invalid);
            }
            let n = value.parse().map_err(|_| Invalid)?;
            if length.is_some_and(|known| known != n) {
                return Err(Invalid);
            }
            length = Some(n);
        }
        Ok(length)
    }

    pub fn chunked(self) -> Result<bool, Invalid> {
        let mut chunked = false;
        for value in self.values("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(Invalid);
            }
            chunked = true;
        }
        Ok(chunked)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Response<'a> {
    pub status: u16,
    pub minor: u8,
    pub headers: Headers<'a>,
    pub len: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub headers: Headers<'a>,
    pub len: usize,
}

pub fn response_head(buf: &[u8], limit: usize) -> Result<Option<Response<'_>>, Invalid> {
    let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Response::new(&mut fields);
    let Some((headers, len)) = head(buf, limit, |buf| parsed.parse(buf))? else {
        return Ok(None);
    };
    match (parsed.code, parsed.version) {
        (Some(status), Some(minor)) => Ok(Some(Response {
            status,
            minor,
            headers,
            len,
        })),
        _ => Err(Invalid),
    }
}

pub fn request_head(buf: &[u8], limit: usize) -> Result<Option<Request<'_>>, Invalid> {
    let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut fields);
    let Some((headers, len)) = head(buf, limit, |buf| parsed.parse(buf))? else {
        return Ok(None);
    };
    match (parsed.method, parsed.path) {
        (Some(method), Some(target)) => Ok(Some(Request {
            method,
            target,
            headers,
            len,
        })),
        _ => Err(Invalid),
    }
}

// Runs httparse, then holds the head to what it lets through: CRLF line ends only, no
// blank line before the start line, UTF-8.
fn head<'a>(
    buf: &'a [u8],
    limit: usize,
    parse: impl FnOnce(&'a [u8]) -> httparse::Result<usize>,
) -> Result<Option<(Headers<'a>, usize)>, Invalid> {
    if matches!(buf.first(), Some(b'\r' | b'\n')) {
        return Err(Invalid);
    }
    let httparse::Status::Complete(len) = parse(buf).map_err(|_| Invalid)? else {
        return if buf.len() > limit {
            Err(Invalid)
        } else {
            Ok(None)
        };
    };
    let text = buf[..len]
        .strip_suffix(b"\r\n\r\n")
        .filter(|text| text.len() <= limit)
        .and_then(|text| std::str::from_utf8(text).ok())
        .ok_or(Invalid)?;
    if text.split("\r\n").any(|line| line.contains('\n')) {
        return Err(Invalid);
    }
    let lines = text.split_once("\r\n").map_or("", |(_, lines)| lines);
    Ok(Some((Headers(lines), len)))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn partial<T>(rest: &[u8], limit: usize) -> Result<Option<T>, Invalid> {
    if rest.len() > limit {
        Err(Invalid)
    } else {
        Ok(None)
    }
}

fn chunk_size(line: &[u8]) -> Result<usize, Invalid> {
    let digits = line.split(|&b| b == b';').next().unwrap_or_default();
    let digits = std::str::from_utf8(digits.trim_ascii()).map_err(|_| Invalid)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Invalid);
    }
    usize::from_str_radix(digits, 16).map_err(|_| Invalid)
}

pub fn dechunk(
    buf: &[u8],
    max_body: usize,
    max_trailers: usize,
) -> Result<Option<(Vec<u8>, usize)>, Invalid> {
    let mut body = Vec::new();
    let mut at = 0;
    loop {
        let rest = &buf[at..];
        let Some(eol) = find(rest, b"\r\n").filter(|&eol| eol <= MAX_CHUNK_LINE) else {
            return partial(rest, MAX_CHUNK_LINE);
        };
        let size = chunk_size(&rest[..eol])?;
        at += eol + 2;
        let rest = &buf[at..];
        if size == 0 {
            if rest.starts_with(b"\r\n") {
                return Ok(Some((body, at + 2)));
            }
            let Some(end) = find(rest, b"\r\n\r\n").filter(|&end| end <= max_trailers) else {
                return partial(rest, max_trailers);
            };
            if rest[..end]
                .split(|&b| b == b'\n')
                .any(|line| !line.contains(&b':'))
            {
                return Err(Invalid);
            }
            return Ok(Some((body, at + end + 4)));
        }
        // Checked before adding: offsets must fit on 32-bit targets.
        if size > max_body.saturating_sub(body.len()) {
            return Err(Invalid);
        }
        let Some((chunk, tail)) = rest.split_at_checked(size).filter(|(_, t)| t.len() >= 2) else {
            return Ok(None);
        };
        if !tail.starts_with(b"\r\n") {
            return Err(Invalid);
        }
        body.extend_from_slice(chunk);
        at += size + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_heads_parse() -> Result<(), Invalid> {
        let bytes = b"HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\n\
            upgrade:  DERP \r\nContent-Length: 0\r\nX: a\r\nx: b\r\n\r\nrest";
        let head = response_head(bytes, 4096)?.ok_or(Invalid)?;
        assert_eq!((head.status, head.minor), (101, 1));
        assert_eq!(head.len, bytes.len() - 4);
        assert!(head.headers.has_token("connection", "upgrade"));
        assert!(!head.headers.has_token("connection", "close"));
        assert_eq!(head.headers.get("Upgrade"), Some("DERP"));
        assert_eq!(head.headers.get("missing"), None);
        assert_eq!(head.headers.values("x").collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(head.headers.content_length(), Ok(Some(0)));
        assert_eq!(head.headers.chunked(), Ok(false));
        let bare = response_head(b"HTTP/1.0 200\r\n\r\n", 4096)?.ok_or(Invalid)?;
        assert_eq!((bare.status, bare.minor, bare.len), (200, 0, 16));
        assert_eq!(bare.headers.content_length(), Ok(None));
        for end in 0..bytes.len() - 4 {
            assert!(response_head(&bytes[..end], 4096)?.is_none(), "{end}");
        }
        Ok(())
    }

    #[test]
    fn malformed_heads_are_refused() {
        for bad in [
            &b"HTTP/1.1 200 OK\n\n"[..],
            b"HTTP/1.1 200 OK\nX: y\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: y\n\r\n",
            b"\r\nHTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX : y\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: \xff\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/2 200 OK\r\n\r\n",
            b"SSH-2.0 x\r\n\r\n",
        ] {
            assert_eq!(
                response_head(bad, 4096).err(),
                Some(Invalid),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn framing_fields_are_checked() -> Result<(), Invalid> {
        let framing = |fields: &str| -> Result<_, Invalid> {
            let bytes = format!("HTTP/1.1 200 OK\r\n{fields}\r\n");
            let head = response_head(bytes.as_bytes(), 4096)?.ok_or(Invalid)?;
            Ok((head.headers.content_length(), head.headers.chunked()))
        };
        assert_eq!(
            framing("Content-Length: 7\r\ncontent-length: 7\r\n")?,
            (Ok(Some(7)), Ok(false))
        );
        assert_eq!(
            framing("Transfer-Encoding: Chunked\r\n")?,
            (Ok(None), Ok(true))
        );
        for bad in [
            "Content-Length: 1\r\nContent-Length: 2\r\n",
            "Content-Length: +1\r\n",
            "Content-Length:\r\n",
            "Content-Length: 99999999999999999999999\r\n",
        ] {
            assert_eq!(framing(bad)?.0, Err(Invalid), "{bad}");
        }
        assert_eq!(framing("Transfer-Encoding: gzip\r\n")?.1, Err(Invalid));
        Ok(())
    }

    #[test]
    fn heads_are_bounded() -> Result<(), Invalid> {
        let mut head = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        head.resize(64, b'x');
        assert!(response_head(&head, 64)?.is_none());
        head.extend_from_slice(b"\r\n\r\n");
        assert_eq!(response_head(&head, 64)?.map(|h| h.len), Some(68));
        assert_eq!(response_head(&head, 63).err(), Some(Invalid));
        head.insert(64, b'x');
        assert_eq!(response_head(&head[..65], 64).err(), Some(Invalid));
        assert_eq!(response_head(&head, 64).err(), Some(Invalid));

        let fields = |n: usize| {
            let mut bytes = b"HTTP/1.1 200 OK\r\n".to_vec();
            for _ in 0..n {
                bytes.extend_from_slice(b"X: y\r\n");
            }
            bytes.extend_from_slice(b"\r\n");
            bytes
        };
        assert!(response_head(&fields(MAX_HEADERS), 4096)?.is_some());
        assert_eq!(
            response_head(&fields(MAX_HEADERS + 1), 4096).err(),
            Some(Invalid)
        );
        Ok(())
    }

    #[test]
    fn request_heads_parse() -> Result<(), Invalid> {
        let bytes = b"POST /a?b=c HTTP/1.1\r\nHost: x\r\n\r\nbody";
        let head = request_head(bytes, 4096)?.ok_or(Invalid)?;
        assert_eq!((head.method, head.target), ("POST", "/a?b=c"));
        assert_eq!(head.headers.get("host"), Some("x"));
        assert_eq!(head.len, bytes.len() - 4);
        assert!(request_head(b"GET / HTTP/1.1\r\n", 4096)?.is_none());
        for bad in [
            &b"GET /\r\n\r\n"[..],
            b"GET / HTTP/1.1\n\n",
            b"\r\nGET / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1 x\r\n\r\n",
        ] {
            assert_eq!(request_head(bad, 4096).err(), Some(Invalid));
        }
        Ok(())
    }

    #[test]
    fn chunks_decode() -> Result<(), Invalid> {
        let bytes = b"2\r\nab\r\n1;e\r\nc\r\n0\r\nT: v\r\n\r\nnext";
        assert_eq!(
            dechunk(bytes, 3, 64)?,
            Some((b"abc".to_vec(), bytes.len() - 4))
        );
        for end in 0..bytes.len() - 4 {
            assert_eq!(dechunk(&bytes[..end], 3, 64)?, None, "{end}");
        }
        assert_eq!(dechunk(b"0\r\n\r\n", 0, 0)?, Some((Vec::new(), 5)));
        assert_eq!(dechunk(bytes, 2, 64), Err(Invalid));
        for bad in [
            &b"2\r\nabX\r\n"[..],
            b"\r\n",
            b"+1\r\na\r\n",
            b"g\r\n",
            b"ffffffffffffffffffffff\r\n",
            b"0\r\nbroken\r\n\r\n",
        ] {
            assert_eq!(
                dechunk(bad, 64, 64),
                Err(Invalid),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        Ok(())
    }

    #[test]
    fn chunk_lines_and_trailers_are_bounded() {
        assert_eq!(dechunk(&[b'1'; MAX_CHUNK_LINE], 64, 64), Ok(None));
        assert_eq!(dechunk(&[b'1'; MAX_CHUNK_LINE + 1], 64, 64), Err(Invalid));
        let mut line = b"0;".to_vec();
        line.resize(MAX_CHUNK_LINE, b'e');
        line.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(dechunk(&line, 64, 64), Ok(Some(_))));
        line.insert(2, b'e');
        assert_eq!(dechunk(&line, 64, 64), Err(Invalid));
        for (n, expected) in [(64, Ok(None)), (65, Err(Invalid))] {
            let mut chunks = b"0\r\n".to_vec();
            chunks.resize(chunks.len() + n, b'x');
            assert_eq!(dechunk(&chunks, 64, 64), expected);
        }
        let mut trailers = b"0\r\nT: ".to_vec();
        trailers.resize(3 + 64, b'x');
        trailers.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(dechunk(&trailers, 64, 64), Ok(Some(_))));
        assert_eq!(dechunk(&trailers, 64, 63), Err(Invalid));
    }
}
