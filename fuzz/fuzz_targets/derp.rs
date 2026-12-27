#![no_main]
#![forbid(unsafe_code)]

// Exercise the private codec without adding a daemon API.
#[allow(dead_code)]
#[path = "../../crates/ermine-derp/src/frame.rs"]
mod frame;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Some((kind, payload, used)) = frame::parse(rest) {
        assert!(payload.len() <= frame::MAX_FRAME);
        assert_eq!(frame::declared_len(rest), Some(payload.len()));
        let mut encoded = Vec::new();
        frame::push(&mut encoded, kind, &[payload]);
        assert_eq!(encoded, rest[..used]);
        rest = &rest[used..];
    }

    let Some((&kind, payload)) = data.split_first() else {
        return;
    };
    let mut encoded = Vec::new();
    frame::push(&mut encoded, kind, &[payload]);
    if payload.len() <= frame::MAX_FRAME {
        assert_eq!(frame::parse(&encoded), Some((kind, payload, encoded.len())));
        assert!(frame::parse(&encoded[..encoded.len() - 1]).is_none());
    } else {
        assert!(frame::parse(&encoded).is_none());
    }
});
