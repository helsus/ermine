#![no_main]
#![forbid(unsafe_code)]

use ermine_io::packet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parsed = packet::Packet::parse(data);
    assert_eq!(parsed, packet::Packet::parse(data));
    if parsed.is_some() {
        // Both supported IP versions carry an exact total-length field.
        let mut extended = data.to_vec();
        extended.push(0);
        assert!(packet::Packet::parse(&extended).is_none());
        assert!(packet::Packet::parse(&data[..data.len() - 1]).is_none());
    }
});
