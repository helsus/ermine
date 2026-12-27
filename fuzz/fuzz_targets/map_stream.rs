#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

// The first byte sets the pipe size, the rest is what control sends.
fuzz_target!(|data: &[u8]| ermine_control::fuzz_map_stream(data));
