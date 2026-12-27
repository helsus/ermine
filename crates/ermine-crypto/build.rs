//! Selects the in-tree `MIPS32r2` assembly (`ermine_mips_asm`) on little-endian MIPS with a CPU of
//! at least `MIPS32r2`: rustc never emits `target_feature = "mips32r2"`. Generates its X25519 field
//! multiply.
//!
//! Generates the NEON kernels (`ermine_arm64_asm`) on little-endian `AArch64`.
//!
//! Copies `keys/allowed_signers` to `OUT_DIR` for `release`, empty if missing. A release build
//! (`ERMINE_AUDITABLE=1`) fails without a key and its spare in it.
#[path = "build/arm64.rs"]
mod arm64;
#[path = "build/fe10.rs"]
mod fe10;

use std::env;
use std::fs;
use std::path::Path;

fn fail(message: &str) -> ! {
    eprintln!("error: {message}");
    std::process::exit(1);
}

fn write(name: &str, text: &str) {
    let out = env::var("OUT_DIR").unwrap_or_else(|_| fail("no OUT_DIR"));
    if let Err(e) = fs::write(Path::new(&out).join(name), text) {
        fail(&format!("{out}/{name}: {e}"));
    }
}

fn keys() {
    let manifest = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let file = Path::new(&manifest).join("../../keys/allowed_signers");
    println!("cargo:rerun-if-changed={}", file.display());
    println!("cargo:rerun-if-env-changed=ERMINE_AUDITABLE");
    let text = fs::read_to_string(file).unwrap_or_default();
    write("allowed_signers", &text);
    if text.lines().count() < 2 && env::var("ERMINE_AUDITABLE").is_ok_and(|v| v == "1") {
        fail(
            "a release build needs a key and its spare in keys/allowed_signers: see docs/release.md, Signing keys",
        );
    }
}

fn main() {
    keys();
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build/arm64.rs");
    println!("cargo:rerun-if-changed=build/fe10.rs");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    println!("cargo:rustc-check-cfg=cfg(ermine_mips_asm, ermine_arm64_asm)");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let endian = env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    let linux = env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "linux");
    // On a Mac, only xtask uses this crate.
    if arch == "aarch64" && endian == "little" && linux {
        write("chacha-arm64.S", &arm64::kernels());
        println!("cargo:rustc-cfg=ermine_arm64_asm");
    }
    if arch != "mips" || endian != "little" {
        return;
    }
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let too_old = flags.split('\x1f').any(|f| {
        f.strip_prefix("target-cpu=")
            .or_else(|| f.strip_prefix("-Ctarget-cpu="))
            .is_some_and(|cpu| matches!(cpu, "mips1" | "mips2" | "mips3" | "mips32"))
    });
    if too_old {
        println!("cargo:warning=target-cpu is older than mips32r2: using the portable crypto");
        return;
    }
    write("fe10-mips.S", &fe10::source());
    println!("cargo:rustc-cfg=ermine_mips_asm");
}
