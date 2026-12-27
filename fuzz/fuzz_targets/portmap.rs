#![no_main]
#![forbid(unsafe_code)]
// PCP, NAT-PMP, SSDP, HTTP and IGD XML from the LAN.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    ermine_disco::portmap::parse_untrusted(data);
});
