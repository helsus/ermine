//! Release builds for the routers and servers, with a std built without backtraces.
//!
//! - `build mipsel [CARGO ARGS]`: static musl. `ERMINE_PROFILE` (release, profiling)
//! - `build aarch64 [CARGO ARGS]`: static musl
//! - `build x86_64 [CARGO ARGS]`: the server build, against the host's glibc
//!
//! `ERMINE_AUDITABLE=1` embeds the crate list for SBOMs and needs a release key and its spare in
//! `keys/allowed_signers`. `just musl-toolchains` makes the C toolchains.
use std::fmt::Write as _;
use std::path::PathBuf;

use crate::toolchains;
use crate::util::{Result, Run as _, bail, cargo, ensure, nightly, read, target_dir, var, var_or};

// Nothing unwinds under panic=abort; panic messages keep their text but no source location.
const LEAN: &str = "-Cforce-unwind-tables=no -Zlocation-detail=none";

pub(crate) fn build(arch: &str, args: &[String]) -> Result<PathBuf> {
    let mut profile = "release".to_owned();
    let mut std_features = "";
    let mut more: &[&str] = &[];
    // The same binary from every machine.
    let home = var_or("CARGO_HOME", &format!("{}/.cargo", var("HOME")));
    let remap = format!("--remap-path-prefix={home}=/cargo");
    let (target, mut flags) = match arch {
        "mipsel" => {
            profile = var_or("ERMINE_PROFILE", "release");
            std_features = "optimize_for_size";
            // MIPS Keenetic kernels use 4K pages; the default 64K alignment pads the file.
            let flags = format!("{LEAN} -Clink-arg=-Wl,-z,max-page-size=4096");
            ("mipsel-unknown-linux-musl".to_owned(), flags)
        }
        "aarch64" => (
            "aarch64-unknown-linux-musl".to_owned(),
            format!("-Clink-self-contained=no {LEAN}"),
        ),
        "x86_64" => {
            more = &["--no-default-features"];
            // Optional in std, and the only symbols that need a glibc later than 2.35.
            let old_glibc = ["pidfd_spawnp", "pidfd_getpid"]
                .map(|symbol| format!(" -Clink-arg=-Wl,--defsym={symbol}=0"))
                .concat();
            (
                "x86_64-unknown-linux-gnu".to_owned(),
                // A build ID would tell a release from its candidate, see `xtask promote`.
                format!("{LEAN}{old_glibc} -Clink-arg=-Wl,--build-id=none"),
            )
        }
        _ => bail!("usage: build mipsel|aarch64|x86_64 [CARGO ARGS...]"),
    };
    let upper = target.to_uppercase().replace('-', "_");
    let rustflags = format!("CARGO_TARGET_{upper}_RUSTFLAGS");

    let mut cargo = cargo();
    cargo.arg(nightly()?);
    if var("ERMINE_AUDITABLE") == "1" {
        // As `cargo auditable` does, but it gives its full path, which Cargo hashes into the crates.
        cargo.env("RUSTC_WORKSPACE_WRAPPER", "cargo-auditable").env(
            "CARGO_AUDITABLE_ORIG_ARGS",
            r#"{"offline":false,"locked":true,"frozen":false,"config":[]}"#,
        );
    }
    cargo
        .args([
            "build",
            "--locked",
            "--profile",
            &profile,
            "--target",
            &target,
        ])
        .args(["-Z", "build-std=std,panic_abort"])
        .arg(format!("-Zbuild-std-features={std_features}"))
        .args(more)
        .args(args);
    if target.ends_with("musl") {
        let toolchain = toolchains::directory(arch);
        let bin = toolchain.join("bin");
        let prefix = toolchains::prefix(arch);
        let gcc = format!("{prefix}gcc");
        ensure!(
            bin.join(&gcc).exists(),
            "no musl toolchain in {}: run `just musl-toolchains {arch}`",
            bin.display()
        );
        // Cargo does not see a new libc or linker at the same path.
        let recipe = read(toolchain.join(toolchains::RECIPE));
        write!(flags, " --cfg=toolchain_{recipe}")?;
        let lower = target.replace('-', "_");
        cargo
            .env("PATH", format!("{}:{}", bin.display(), var("PATH")))
            // OpenWrt's GCC warns without it.
            .env("STAGING_DIR", &toolchain)
            .env(format!("CC_{lower}"), &gcc)
            .env(format!("AR_{lower}"), format!("{prefix}ar"))
            .env(format!("CARGO_TARGET_{upper}_LINKER"), &gcc);
    }
    cargo
        .env(
            &rustflags,
            format!("{} {remap} {flags}", var(&rustflags)).trim(),
        )
        .run()?;
    Ok(target_dir().join(target).join(profile).join("ermine"))
}

pub(crate) fn run(args: &[String]) -> Result {
    let (arch, args) = args
        .split_first()
        .ok_or("usage: build ARCH [CARGO ARGS...]")?;
    println!("{}", build(arch, args)?.display());
    Ok(())
}
