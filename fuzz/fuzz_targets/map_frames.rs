#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

// Raw stream bytes through frame splitting and zstd decoding.
fuzz_target!(|data: &[u8]| ermine_control::fuzz_frames(data));
