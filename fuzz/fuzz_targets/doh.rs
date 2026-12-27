#![no_main]
#![forbid(unsafe_code)]
// DNS-over-HTTPS responses from a configured resolver.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    ermine_dns::doh::parse_untrusted(data);
});
