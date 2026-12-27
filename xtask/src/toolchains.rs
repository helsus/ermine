//! `toolchains ARCH...`: C toolchains for the router builds, in `ERMINE_MUSL_TOOLCHAINS`:
//! the GCC of `OpenWrt`, with musl built from source. It needs an x86-64 host.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::util::{
    Result, Run as _, TempDir, cache_dir, cmd, ensure, fetch_pinned, read, root, sha256, var_or,
};

// Renovate leaves the hashes and the GCC version below alone: update them by hand.
// renovate: datasource=custom.openwrt depName=openwrt
const OPENWRT: &str = "25.12.7";
/// Arch, `OpenWrt` target, sha256 of its toolchain. All use soft float on MIPS.
const COMPILERS: [(&str, &str, &str); 2] = [
    (
        "mipsel",
        "ramips/mt7621",
        "dcedd8bae6d73a4ae46530097cb97789a711a1b598473545c2fbb7521301a0e7",
    ),
    (
        "aarch64",
        "armsr/armv8",
        "a282e9371a3a60a7cdc57d0302aaa237d207aa605b4f3e80599b21d520af294e",
    ),
];
const GCC: &str = "14.3.0";
/// A file in each toolchain: the hash of this source, which pins everything in it.
pub(crate) const RECIPE: &str = "recipe";

// renovate: datasource=custom.crosstool-ng depName=musl versioning=loose
const MUSL: &str = "1.2.6";
/// Its `packages/musl` has the hash of the release, and the security fixes made after it.
// renovate: datasource=git-refs depName=https://github.com/crosstool-ng/crosstool-ng branch=master
const CROSSTOOL_NG: &str = "f2fa51d9dbc47b5c1b8191af4eab003265c2812d";

pub(crate) fn directory(arch: &str) -> PathBuf {
    let base = var_or("ERMINE_MUSL_TOOLCHAINS", "/opt/x-tools");
    root().join(base).join(arch)
}

/// The prefix of the tools in `directory(arch)/bin`.
pub(crate) fn prefix(arch: &str) -> String {
    format!("{arch}-openwrt-linux-musl-")
}

pub(crate) fn run(args: &[String]) -> Result {
    let recipe = sha256(include_bytes!("toolchains.rs"));
    let mut wanted = Vec::new();
    for arch in args {
        ensure!(
            COMPILERS.iter().any(|c| c.0 == arch),
            "no toolchain for {arch}"
        );
    }
    for compiler in &COMPILERS {
        let asked = args.is_empty() || args.iter().any(|arch| arch == compiler.0);
        if asked && read(directory(compiler.0).join(RECIPE)) != recipe {
            wanted.push(compiler);
        }
    }
    if wanted.is_empty() {
        return Ok(());
    }
    ensure!(
        std::env::consts::ARCH == "x86_64",
        "the toolchains of `OpenWrt` run on x86-64 only"
    );
    let base = directory("");
    if fs::create_dir_all(&base).is_err() {
        let uid = rustix::process::getuid().as_raw().to_string();
        cmd!("sudo", "install", "-d", "-o", &uid, &base).run()?;
    }
    // Beside the result, for an atomic rename.
    let work = TempDir::under(&base, "toolchains")?;
    let musl = musl_source(work.path())?;
    for (arch, target, hash) in wanted {
        let new = compiler(arch, target, hash, work.path())?;
        libc(arch, &new, &musl)?;
        fs::write(new.join(RECIPE), &recipe)?;
        let out = directory(arch);
        if out.exists() {
            fs::remove_dir_all(&out)?;
        }
        fs::rename(&new, &out)?;
        println!("{}", out.display());
    }
    Ok(())
}

/// The patched source of musl.
fn musl_source(work: &Path) -> Result<PathBuf> {
    let ct = work.join("crosstool-ng");
    cmd!(
        "git",
        "clone",
        "-q",
        "--no-checkout",
        "--filter=tree:0",
        "--branch=master"
    )
    .arg("https://github.com/crosstool-ng/crosstool-ng")
    .arg(&ct)
    .run()?;
    let git = |args: &[&str]| {
        let mut git = cmd!("git", "-C", &ct);
        git.args(args).run()
    };
    // GitHub serves the commits of every fork under this URL.
    git(&["merge-base", "--is-ancestor", CROSSTOOL_NG, "origin/master"])
        .map_err(|_| format!("{CROSSTOOL_NG} is not on crosstool-NG's master"))?;
    git(&["checkout", "-q", CROSSTOOL_NG])?;
    let package = ct.join("packages/musl").join(MUSL);
    let file = format!("musl-{MUSL}.tar.gz");
    let sums = fs::read_to_string(package.join("chksum"))?;
    let hash = sums
        .lines()
        .find_map(|l| {
            l.strip_prefix("sha256 ")?
                .strip_prefix(&file)?
                .split_whitespace()
                .next()
        })
        .ok_or("crosstool-NG has no sha256 of musl")?;
    // The mirror of `OpenWrt`: musl.libc.org is often down.
    let archive = cache_dir().join(&file);
    fetch_pinned(
        &format!("https://sources.cdn.openwrt.org/{file}"),
        hash,
        &archive,
    )?;
    cmd!("tar", "-xzf", &archive, "-C", work).run()?;
    let source = work.join(format!("musl-{MUSL}"));
    let mut patches = fs::read_dir(&package)?
        .map(|entry| Ok(entry?.path()))
        .collect::<Result<Vec<_>>>()?;
    patches.retain(|path| path.extension().is_some_and(|e| e == "patch"));
    patches.sort();
    for patch in patches {
        cmd!("patch", "-s", "-p1", "-d", &source, "-i", &patch).run()?;
    }
    Ok(source)
}

fn compiler(arch: &str, target: &str, hash: &str, work: &Path) -> Result<PathBuf> {
    let name = format!(
        "openwrt-toolchain-{OPENWRT}-{}_gcc-{GCC}_musl.Linux-x86_64",
        target.replace('/', "-")
    );
    let archive = cache_dir().join(format!("{name}.tar.zst"));
    let url =
        format!("https://downloads.openwrt.org/releases/{OPENWRT}/targets/{target}/{name}.tar.zst");
    fetch_pinned(&url, hash, &archive)?;
    let out = work.join(arch);
    fs::create_dir(&out)?;
    // ARCHIVE/toolchain-CPU_gcc-VERSION_musl/bin
    let wanted = format!("{name}/toolchain-*");
    cmd!(
        "tar",
        "-xf",
        &archive,
        "-C",
        &out,
        "--strip-components=2",
        "--wildcards",
        &wanted
    )
    .run()?;
    Ok(out)
}

/// Builds musl into the toolchain, in place of the one there.
fn libc(arch: &str, toolchain: &Path, source: &Path) -> Result {
    let build = toolchain.with_extension("musl");
    fs::create_dir(&build)?;
    let prefix = prefix(arch);
    let path = format!("{}:{}", toolchain.join("bin").display(), var_or("PATH", ""));
    let tool = |program: &Path| {
        let mut command = Command::new(program);
        command
            .current_dir(&build)
            .env("PATH", &path)
            .env("STAGING_DIR", toolchain);
        command
    };
    // Position-independent, for a static PIE on aarch64. On MIPS, `dlsym` crashes otherwise: it
    // takes its own address from $25, which only callers of position-independent code set.
    tool(&source.join("configure"))
        .arg(format!("--target={}", prefix.trim_end_matches('-')))
        .arg(format!("--prefix={}", toolchain.display()))
        .args(["--disable-shared", "--disable-gcc-wrapper"])
        .env("CC", format!("{prefix}gcc -fPIC"))
        .env("CROSS_COMPILE", &prefix)
        .text()?;
    let jobs = std::thread::available_parallelism()?;
    tool(Path::new("make"))
        .arg(format!("-j{jobs}"))
        .arg("install")
        .text()?;
    let lib = toolchain.join("lib");
    let members = tool(Path::new(&format!("{prefix}ar")))
        .arg("t")
        .arg(lib.join("libc.a"))
        .text()?;
    ensure!(
        members.lines().any(|m| m == "dlsym.lo"),
        "musl is not position-independent"
    );
    fs::remove_file(lib.join("libc.so"))?;
    // Rust's std links -lunwind on musl; GCC's unwinder is libgcc_eh.
    fs::write(lib.join("libunwind.a"), "INPUT(-lgcc_eh)\n")?;
    Ok(())
}
