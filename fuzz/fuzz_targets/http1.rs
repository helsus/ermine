#![no_main]
#![forbid(unsafe_code)]
// HTTP/1 heads and chunked bodies from control, DERP, DoH, UPnP and LocalAPI peers.
use ermine_core::http1;
use libfuzzer_sys::fuzz_target;

fn fields(headers: http1::Headers<'_>) {
    let _ = headers.content_length();
    let _ = headers.chunked();
    let _ = headers.has_token("connection", "upgrade");
    let _ = headers.get("location");
}

fuzz_target!(|data: &[u8]| {
    if let Ok(Some(head)) = http1::response_head(data, 4096) {
        assert!(head.len <= data.len() && head.len <= 4096 + 4);
        fields(head.headers);
        if let Ok(Some((body, used))) = http1::dechunk(&data[head.len..], 65535, 4096) {
            assert!(body.len() <= 65535 && used <= data.len() - head.len);
        }
    }
    if let Ok(Some(head)) = http1::request_head(data, 4096) {
        assert!(head.len <= data.len());
        fields(head.headers);
    }
    let _ = http1::dechunk(data, 64, 64);
});
