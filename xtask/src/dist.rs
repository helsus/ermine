//! `smoke ARCH`: the release binary runs, and fits a release.
//! `dist ARCH DIR [CANDIDATE]`: its release file in DIR, built here or from that release's program.
use std::fs;
use std::path::{Path, PathBuf};

use crate::package::{package, workspace_version};
use crate::util::{Result, Run as _, bail, cmd, ensure, file_name, matches, target_dir};
use crate::{build, release, toolchains};

const SERVER_ARCH: &str = "x86_64";

/// Where `build ARCH` puts the release binary.
pub(crate) fn binary(arch: &str) -> PathBuf {
    let libc = if arch == SERVER_ARCH { "gnu" } else { "musl" };
    target_dir().join(format!("{arch}-unknown-linux-{libc}/release/ermine"))
}

/// The newest glibc that the symbols from `objdump -T` need.
fn glibc(symbols: &str) -> Option<(u32, u32)> {
    let versions = symbols.split("GLIBC_").skip(1).filter_map(|text| {
        let mut numbers = text.split(|c: char| !c.is_ascii_digit());
        Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
    });
    versions.max()
}

pub(crate) fn smoke(args: &[String]) -> Result {
    let [arch] = args else {
        bail!("usage: smoke ARCH");
    };
    let bin = binary(arch);
    let shown = bin.display();
    let run = |args: &[&str]| {
        let mut run = if arch == SERVER_ARCH {
            cmd!(&bin)
        } else {
            cmd!(format!("qemu-{arch}"), &bin)
        };
        run.args(args).text()
    };
    if arch == SERVER_ARCH {
        let (major, minor) = glibc(&cmd!("objdump", "-T", &bin).text()?).unwrap_or_default();
        // As in Ubuntu 22.04.
        ensure!(
            (major, minor) <= (2, 35),
            "{shown} needs glibc {major}.{minor}"
        );
    } else {
        let gcc = cmd!("readelf", "-p", ".comment", &bin).text()?;
        ensure!(
            matches(r"GCC: \(OpenWrt", &gcc),
            "{shown} has C code from another toolchain"
        );
    }
    let version = workspace_version()?;
    let own = run(&["--version"])?;
    ensure!(
        own.trim() == format!("ermine {version}"),
        "{shown} is {}, not {version}",
        own.trim()
    );
    // Else `promote` can't replace the version.
    let version = version.parse()?;
    release::stamp(fs::read(&bin)?, version, version)?;
    ensure!(
        run(&["up", "--help"])?.contains("--pqc-require"),
        "{shown} was built without pqc"
    );
    Ok(())
}

pub(crate) fn dist(args: &[String]) -> Result {
    let (arch, dir, candidate) = match args {
        [arch, dir] => (arch, dir, None),
        [arch, dir, candidate] => (arch, dir, Some(candidate)),
        _ => bail!("usage: dist ARCH DIR [CANDIDATE]"),
    };
    let binary = if let Some(candidate) = candidate {
        release::promote(&[arch.clone(), candidate.clone()])?;
        binary(arch)
    } else {
        if arch != SERVER_ARCH {
            toolchains::run(std::slice::from_ref(arch))?;
        }
        build::build(arch, &[])?
    };
    let dir = Path::new(dir);
    fs::create_dir_all(dir)?;
    if arch == SERVER_ARCH {
        fs::copy(binary, dir.join(release::SERVER))?;
    } else {
        let file = package(
            arch,
            &workspace_version()?,
            Some(&binary.display().to_string()),
            &target_dir().join("package"),
        )?;
        fs::copy(&file, dir.join(file_name(&file)))?;
    }
    Ok(())
}

#[test]
fn glibc_versions_are_numbers() {
    let symbols = "(GLIBC_2.9) read\n(GLIBC_2.34) dlsym\n(GLIBC_2.2.5) free\n(GCC_3.0) _Unwind";
    assert_eq!(glibc(symbols), Some((2, 34)));
}
