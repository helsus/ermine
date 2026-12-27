//! The HTTP/2 client layer control and `DoH` share, so the h2 library is built once. Push and the
//! server's use of the HPACK dynamic table are off.
use std::future::Future;
use std::io;
use std::time::Duration;

use crate::small::invalid;
use bytes::Bytes;
use h2::RecvStream;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

pub trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

pub type Io = Box<dyn Transport>;

pub type Connection = h2::client::Connection<Io, Bytes>;
pub type SendRequest = h2::client::SendRequest<Bytes>;

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub max_header_list: u32,
    pub stream_window: u32,
    pub connection_window: u32,
}

pub async fn handshake(io: Io, settings: Settings) -> io::Result<(SendRequest, Connection)> {
    debug_assert!(settings.connection_window > settings.stream_window);
    h2::client::Builder::new()
        .enable_push(false)
        .header_table_size(0)
        .max_header_list_size(settings.max_header_list)
        .initial_window_size(settings.stream_window)
        .initial_connection_window_size(settings.connection_window)
        .handshake(io)
        .await
        .map_err(h2_error)
}

pub fn h2_error(error: h2::Error) -> io::Error {
    if error.is_io() {
        return error
            .into_io()
            .unwrap_or_else(|| io::Error::other("HTTP/2 I/O error"));
    }
    let kind = if error.is_reset() {
        io::ErrorKind::InvalidData
    } else {
        io::ErrorKind::ConnectionAborted
    };
    io::Error::new(kind, error)
}

pub async fn within<T>(
    wait: Duration,
    what: &str,
    f: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(wait, f).await.unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{what} timed out"),
        ))
    })
}

pub async fn drive<R, E: From<io::Error>>(
    connection: Connection,
    peer: &str,
    work: impl Future<Output = Result<R, E>>,
) -> Result<R, E> {
    tokio::select! {
        biased;
        result = work => result,
        result = connection => Err(match result {
            Ok(()) => io::Error::new(io::ErrorKind::UnexpectedEof, format!("{peer} closed the connection")),
            Err(error) => h2_error(error),
        }
        .into()),
    }
}

pub async fn read_body(body: &mut RecvStream, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(h2_error)?;
        if chunk.len() > limit - out.len() {
            return Err(invalid("HTTP/2 response body too large"));
        }
        extend_secret(&mut out, &chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    Ok(out)
}

// Grows by copying into a new buffer, so no reallocation leaves an unwiped copy.
fn extend_secret(out: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) {
    let need = out.len() + bytes.len();
    if need > out.capacity() {
        let mut grown = Zeroizing::new(Vec::with_capacity(need.max(out.capacity() * 2)));
        grown.extend_from_slice(out);
        *out = grown;
    }
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn limits_reach_the_peer_and_bodies_are_capped() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let settings = Settings {
            max_header_list: 8 * 1024,
            stream_window: 64 * 1024,
            connection_window: 1024 * 1024,
        };
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(theirs).await.expect("server");
            let (_, mut respond) = conn.accept().await.expect("request").expect("stream");
            let response = http::Response::builder()
                .status(200)
                .body(())
                .expect("response");
            let mut send = respond.send_response(response, false).expect("headers");
            send.send_data(bytes::Bytes::from(vec![1; 300]), true)
                .expect("data");
            while conn.accept().await.is_some() {}
        });
        let (send, connection) = handshake(Box::new(ours), settings)
            .await
            .expect("handshake");
        let work = async {
            let mut send = send.ready().await.map_err(h2_error)?;
            let request = http::Request::get("https://x.example/")
                .body(())
                .expect("request");
            let (response, _) = send.send_request(request, true).map_err(h2_error)?;
            let mut body = response.await.map_err(h2_error)?.into_body();
            let capped = read_body(&mut body, 100).await;
            Ok::<_, io::Error>(capped.expect_err("over the limit").kind())
        };
        let kind = drive(connection, "test server", work).await.expect("work");
        assert_eq!(kind, io::ErrorKind::InvalidData);
        server.abort();
    }
}
