//! HTTP/2 to control inside the Noise stream: requests with their limits and deadlines.
use bytes::Bytes;
use ermine_core::http2::{self, Settings, Transport, read_body};
use ermine_core::small::invalid;
use h2::RecvStream;
use http::{HeaderMap, HeaderValue, Method, Request, header};
use std::{io, time::Duration};
use zeroize::Zeroizing;

pub(crate) use ermine_core::http2::{Connection, h2_error, within};

pub(crate) const MAX_HEADER_LIST: u32 = 32 * 1024;
const SETTINGS: Settings = Settings {
    max_header_list: MAX_HEADER_LIST,
    stream_window: 65_535,
    // An unread map stream cannot starve side requests.
    connection_window: 1024 * 1024,
};
const MAX_REQUEST: usize = 1024 * 1024;

pub(crate) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(header::RETRY_AFTER)?.as_bytes().trim_ascii();
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let seconds = value.iter().fold(0u64, |n, &b| {
        n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    });
    Some(Duration::from_secs(seconds))
}

pub(crate) struct Response<B = RecvStream> {
    pub(crate) status: u16,
    pub(crate) retry_after: Option<Duration>,
    pub(crate) body: B,
}

pub(crate) type Exchange = Response<Zeroizing<Vec<u8>>>;

#[derive(Clone)]
pub(crate) struct Client {
    send: http2::SendRequest,
    authority: String,
}

pub(crate) async fn handshake(
    io: impl Transport + 'static,
    authority: &str,
) -> io::Result<(Client, Connection)> {
    let (send, connection) = http2::handshake(Box::new(io), SETTINGS).await?;
    let client = Client {
        send,
        authority: authority.into(),
    };
    Ok((client, connection))
}

impl Client {
    /// `node` adds the `ts-lb` routing header, never indexed.
    pub(crate) async fn send(
        &self,
        method: Method,
        path: &str,
        body: Zeroizing<Vec<u8>>,
        node: Option<&str>,
    ) -> io::Result<Response> {
        if body.len() > MAX_REQUEST {
            return Err(invalid("control request too large"));
        }
        let mut request = Request::builder()
            .method(method)
            .uri(format!("https://{}{path}", self.authority))
            .header(header::CONTENT_LENGTH, body.len());
        if let Some(node) = node {
            let mut value =
                HeaderValue::from_str(node).map_err(|_| invalid("invalid node public key"))?;
            value.set_sensitive(true);
            request = request.header("ts-lb", value);
        }
        let request = request
            .body(())
            .map_err(|_| invalid("invalid control request"))?;
        let mut send = self.send.clone().ready().await.map_err(h2_error)?;
        let empty = body.is_empty();
        let (response, mut stream) = send.send_request(request, empty).map_err(h2_error)?;
        if !empty {
            stream
                .send_data(Bytes::from_owner(body), true)
                .map_err(h2_error)?;
        }
        let (parts, body) = response.await.map_err(h2_error)?.into_parts();
        Ok(Response {
            status: parts.status.as_u16(),
            retry_after: retry_after(&parts.headers),
            body,
        })
    }

    pub(crate) async fn exchange(
        &self,
        method: Method,
        path: &str,
        body: Zeroizing<Vec<u8>>,
        node: Option<&str>,
        limit: usize,
        wait: Duration,
    ) -> io::Result<Exchange> {
        within(wait, "control request", async {
            let mut response = self.send(method, path, body, node).await?;
            let body = if (200..300).contains(&response.status) {
                read_body(&mut response.body, limit).await?
            } else {
                Zeroizing::new(Vec::new())
            };
            Ok(Exchange {
                status: response.status,
                retry_after: response.retry_after,
                body,
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_takes_seconds_only() {
        let mut headers = HeaderMap::new();
        assert_eq!(retry_after(&headers), None);
        for (value, want) in [
            (" 30 ", Some(30)),
            ("0", Some(0)),
            ("99999999999999999999999", Some(u64::MAX)),
            ("Wed, 21 Oct 2015 07:28:00 GMT", None),
            ("-1", None),
            ("", None),
        ] {
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static(value));
            assert_eq!(
                retry_after(&headers),
                want.map(Duration::from_secs),
                "{value}"
            );
        }
    }
}
