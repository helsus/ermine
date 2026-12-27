#![no_main]
#![forbid(unsafe_code)]

use base64::Engine as _;
use ermine_crypto::keys;
use ermine_tka as tka;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

// Go-generated genesis AUM, as in crates/ermine-tka/src/tests.rs.
const GO_GENESIS: &str = "pAEFAvYFpQH2AopYII0sLaLSEZU3W5DT1dG2WYnzjCBr4tXtVbCT2LvA9LS6WCAQhwVGDiUGRiu3P63gucZ/8otjt2DXyk+OBjbh5iWx1Fgg5VU4oRQiMoq5qK00McfpwtmjcheVammLCRwzdp2Zje9YIHDoOXe4ogPSy7lfA/veyPCKM6iZe3PTgzhQZ4W5Sh7wWCBYQtiQ6NcRlyVARJxgAj1BbbvdJQ0t4m+vHqU1J02oDlgg2sksJA+COfsBkrohwHBWlbKrpS8Mvigpl+enuHw9rIJYIB/+CUBBBLUz0KeHu7NKrg5ZEhjjPUWhNcf9QTNHjuNWWCCJuxqPZ6/IASPTmAERaoKnBNH/D+zY4p4TUGHR4fACjFggMtDAipPutgcxKnU9Tg2663gP3KlTQfztV3hBwiePZdRYIGYeD2erBkRouSL20lOnWHHlRq5kmNfN6xFb2CTaPjnXA4KjAQECAQNYIADftG3yaitV/YMoKSBP45zgyeodClumN9ZaeQg/DmCEowEBAgEDWCBRKbmWSzOyHXbHJuYn8s7dmMPDzxmIjgBoA80cBYgItAQbEWOrxfqJzIkFG/5uNUp0s/ScF4GiAVggAN+0bfJqK1X9gygpIE/jnODJ6h0KW6Y31lp5CD8OYIQCWEAENvzblKV2qx6PED5YdGy8kWa7nxEnaeuMmS5Wkx0n7CXs0XxD5f2NIE+pSv9cOsNkfYNndQkYD7ne33hQOsQM";

fn genesis() -> &'static tka::Authority {
    static AUTHORITY: OnceLock<tka::Authority> = OnceLock::new();
    AUTHORITY.get_or_init(|| {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(GO_GENESIS)
            .expect("genesis base64");
        tka::Authority::from_genesis(&bytes).expect("genesis")
    })
}

// Length-prefixed AUM batch.
fn split(mut data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let [hi, lo, rest @ ..] = data {
        let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(rest.len());
        out.push(rest[..len].to_vec());
        data = &rest[len..];
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let _ = tka::Authority::from_genesis(data);
    let base = genesis();
    // Control sends a node key signature for every peer.
    let node = keys::Export::<keys::NodePublicKey>::from_bytes([7; 32]).import();
    let _ = base.verify_node(&node, data);
    let aums = split(data);
    let mut authority = base.clone();
    if authority.inform(&aums).is_err() {
        assert_eq!(authority.head(), base.head());
        assert!(authority.aums().eq(base.aums()));
    }
    let _ = tka::Authority::restore(aums.iter().map(Vec::as_slice));
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = tka::parse_head(text);
        let _ = tka::unwrap_auth_key(text);
    }
});
