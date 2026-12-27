#![no_main]
#![forbid(unsafe_code)]
use ermine_io::cmsg;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let _ = cmsg::parse(data);
});
