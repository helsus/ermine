#![no_main]
#![forbid(unsafe_code)]
// STUN binding responses: any host can send them to the UDP socket.
use ermine_disco::netcheck::Netcheck;
use ermine_disco::stun;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((txid, mapped)) = stun::response(data) else {
        return;
    };
    assert!(Netcheck::is_stun(data));
    assert_eq!(txid, data[8..20]);
    let again = stun::success(&txid, mapped);
    assert_eq!(stun::response(&again), Some((txid, mapped)));
});
