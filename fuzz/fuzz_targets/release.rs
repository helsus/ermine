#![no_main]
#![forbid(unsafe_code)]
// What `ermine upgrade` downloads: SHA256SUMS and its SSH signature.
use ermine_crypto::release::{Sums, Version};
use ermine_crypto::sshsig::Signers;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

// The key of the test in sshsig.rs: corpus/release/signature is by it, over "signed\n".
const ALLOWED: &str = r#"ermine namespaces="ermine-release" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLKpoTKczSs3jVp+U6S0TqSKhdLn8jEZxAE0aFlOigTl4jI28usyOtzf/odZ0D9FERXLXbo6yKXSzUww+kWBG9P4FCZq9NQnuqsHnrg/ypyOiwhjv0k1ghDzqWNDzz5tzg==
"#;

fuzz_target!(|data: &[u8]| {
    static SIGNERS: OnceLock<Signers> = OnceLock::new();
    let signers = SIGNERS
        .get_or_init(|| Signers::parse(ALLOWED, "ermine", "ermine-release").expect("signers"));
    if signers.verify(b"signed\n", data).is_ok() {
        assert!(signers.verify(b"other\n", data).is_err());
    }
    if let Ok(sums) = Sums::parse(data) {
        let version = sums.version.to_string();
        assert_eq!(version.parse(), Ok(sums.version));
        for name in sums.names() {
            let _ = sums.check(name, data);
        }
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = Signers::parse(text, "ermine", "ermine-release");
    if let Some(version) = Version::of_package(text) {
        assert!(version.stable().is_stable());
    }
});
