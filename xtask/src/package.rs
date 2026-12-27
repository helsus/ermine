//! Entware package of a built binary: `package mipsel|aarch64 [BINARY]`, prints its path.
//!
//! The same inputs give the same bytes.
//! `ERMINE_PACKAGE_RELEASE` is the package revision (default 1), `SOURCE_DATE_EPOCH` the file
//! time (default: of the last commit).
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::Mode;
use rustix::process::umask;

use crate::util::{
    Result, Run as _, TempDir, bail, cmd, ensure, read, root, target_dir, var, var_or,
};

const SCRIPTS: [(&str, &str); 4] = [
    ("S99ermine", "opt/etc/init.d/S99ermine"),
    // Package-owned: the daemon never removes them, so a restart writes nothing to flash.
    (
        "hooks/050-ermine-rewrite.sh",
        "opt/etc/ndm/netfilter.d/050-ermine-rewrite.sh",
    ),
    (
        "hooks/050-ermine-event.sh",
        "opt/etc/ndm/wan.d/050-ermine-event.sh",
    ),
    (
        "hooks/050-ermine-event.sh",
        "opt/etc/ndm/time.d/050-ermine-event.sh",
    ),
];

pub(crate) fn workspace_version() -> Result<String> {
    let version = read(root().join("VERSION")).trim().to_owned();
    ensure!(!version.is_empty(), "no VERSION");
    Ok(version)
}

/// The version for opkg: `~` sorts before the end, so `1.0.0~rc.1` comes before `1.0.0`. A `-`
/// would end the upstream version.
fn control_version(cargo: &str, release: &str) -> String {
    format!("{}-{release}", cargo.replace('-', "~"))
}

/// Copies a file and returns its size.
fn install(from: &Path, to: &Path, mode: u32) -> Result<u64> {
    if let Some(dir) = to.parent() {
        fs::create_dir_all(dir)?;
    }
    let size = fs::copy(from, to).map_err(|e| format!("{}: {e}", from.display()))?;
    fs::set_permissions(to, Permissions::from_mode(mode))?;
    Ok(size)
}

fn archive(dir: &Path, out: &Path, epoch: &str, members: &[&str]) -> Result {
    cmd!(
        "tar",
        "-C",
        dir,
        "--sort=name",
        "--owner=0",
        "--group=0",
        "--numeric-owner"
    )
    .arg(format!("--mtime=@{epoch}"))
    .args(["-I", "gzip -9n", "-cf"])
    .arg(out)
    .args(members)
    .run()
}

pub(crate) fn package(
    name: &str,
    version: &str,
    binary: Option<&String>,
    packages: &Path,
) -> Result<PathBuf> {
    // The archives record the modes of new directories.
    umask(Mode::from_raw_mode(0o022));
    let (target, arch, machine) = match name {
        "mipsel" => ("mipsel-unknown-linux-musl", "mipsel-3.4", "MIPS R3000"),
        "aarch64" => ("aarch64-unknown-linux-musl", "aarch64-3.10", "AArch64"),
        _ => bail!("usage: package mipsel|aarch64 [BINARY]"),
    };
    let built = target_dir().join(target).join("release/ermine");
    let binary = binary.map_or(built, PathBuf::from);
    let header = cmd!("readelf", "-hl", &binary).text()?;
    let shown = binary.display();
    ensure!(
        header.contains(machine) && header.contains("little endian"),
        "{shown} is not a {name} binary"
    );
    // Entware has no loader at the path that a dynamic musl binary names.
    ensure!(!header.contains("INTERP"), "{shown} is not static");

    let version = control_version(version, &var_or("ERMINE_PACKAGE_RELEASE", "1"));
    let mut epoch = var("SOURCE_DATE_EPOCH");
    if epoch.is_empty() {
        epoch = cmd!("git", "-C", root(), "log", "-1", "--format=%ct").text()?;
    }
    let epoch = epoch.trim();
    let deploy = root().join("deploy");
    let work = TempDir::new("ipk")?;
    let (data, control, outer) = (work.join("data"), work.join("control"), work.join("outer"));
    fs::create_dir(&control)?;
    fs::create_dir(&outer)?;

    let mut size = install(&binary, &data.join("opt/sbin/ermine"), 0o755)?;
    for (from, to) in SCRIPTS {
        let from = deploy.join(from);
        cmd!("sh", "-n", &from).run()?;
        size += install(&from, &data.join(to), 0o755)?;
    }
    size += install(
        &deploy.join("opkg/ermine.conf"),
        &data.join("opt/etc/ermine.conf"),
        0o600,
    )?;
    for script in ["postinst", "prerm"] {
        let from = deploy.join("opkg").join(script);
        cmd!("sh", "-n", &from).run()?;
        install(&from, &control.join(script), 0o755)?;
    }
    fs::write(control.join("conffiles"), "/opt/etc/ermine.conf\n")?;
    fs::write(
        control.join("control"),
        format!(
            "Package: ermine\nVersion: {version}\nDepends: ca-bundle, iptables\nLicense: MIT OR Apache-2.0\nSection: net\n\
             Architecture: {arch}\nInstalled-Size: {size}\n\
             Description: Tailscale-compatible WireGuard daemon with KeeneticOS integration\n"
        ),
    )?;

    fs::write(outer.join("debian-binary"), "2.0\n")?;
    archive(&data, &outer.join("data.tar.gz"), epoch, &["."])?;
    archive(&control, &outer.join("control.tar.gz"), epoch, &["."])?;
    fs::create_dir_all(packages)?;
    let out = packages.join(ermine_crypto::release::package(arch));
    let members = ["./debian-binary", "./data.tar.gz", "./control.tar.gz"];
    archive(&outer, &out, epoch, &members)?;
    Ok(out)
}

pub(crate) fn run(args: &[String]) -> Result {
    let arch = args.first().map_or("", String::as_str);
    let packages = target_dir().join("package");
    println!(
        "{}",
        package(arch, &workspace_version()?, args.get(1), &packages)?.display()
    );
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The ELF header of a static little-endian MIPS file, as far as readelf looks.
    pub(crate) fn elf() -> [u8; 52] {
        let mut elf = [0; 52];
        elf[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        elf[18] = 8;
        elf
    }

    fn write(tmp: &TempDir, elf: &[u8]) -> Result<String> {
        let binary = tmp.join("ermine");
        fs::write(&binary, elf)?;
        Ok(binary.display().to_string())
    }

    #[test]
    fn a_package_ignores_the_umask() -> Result {
        let tmp = TempDir::new("package-test")?;
        let binary = write(&tmp, &elf())?;
        let mut packages = Vec::new();
        for mask in [0o022, 0o077] {
            umask(Mode::from_raw_mode(mask));
            packages.push(fs::read(package(
                "mipsel",
                "1.0.0",
                Some(&binary),
                tmp.path(),
            )?)?);
        }
        assert!(packages[0] == packages[1], "the packages differ");
        Ok(())
    }

    /// Mode and path of each file in an archive.
    fn files(archive: &Path) -> Result<Vec<String>> {
        let list = cmd!("tar", "-tvf", archive).text()?;
        let file = |line: &str| {
            let (mode, rest) = line.split_once(' ')?;
            let path = rest.rsplit_once(' ')?.1;
            (!mode.starts_with('d')).then(|| format!("{mode} {path}"))
        };
        Ok(list.lines().filter_map(file).collect())
    }

    #[test]
    fn a_package_holds_what_opkg_needs() -> Result {
        let tmp = TempDir::new("package-test")?;
        let binary = write(&tmp, &elf())?;
        let ipk = package("mipsel", "1.0.0", Some(&binary), tmp.path())?;
        cmd!("tar", "-C", tmp.path(), "-xf", ipk).run()?;
        assert_eq!(
            files(&tmp.join("data.tar.gz"))?,
            [
                "-rw------- ./opt/etc/ermine.conf",
                "-rwxr-xr-x ./opt/etc/init.d/S99ermine",
                "-rwxr-xr-x ./opt/etc/ndm/netfilter.d/050-ermine-rewrite.sh",
                "-rwxr-xr-x ./opt/etc/ndm/time.d/050-ermine-event.sh",
                "-rwxr-xr-x ./opt/etc/ndm/wan.d/050-ermine-event.sh",
                "-rwxr-xr-x ./opt/sbin/ermine",
            ]
        );
        let control = tmp.join("control.tar.gz");
        assert_eq!(
            files(&control)?,
            [
                "-rw-r--r-- ./conffiles",
                "-rw-r--r-- ./control",
                "-rwxr-xr-x ./postinst",
                "-rwxr-xr-x ./prerm",
            ]
        );
        cmd!("tar", "-C", tmp.path(), "-xf", control).run()?;
        // Without it an upgrade replaces the user's settings.
        assert_eq!(read(tmp.join("conffiles")), "/opt/etc/ermine.conf\n");
        let control = read(tmp.join("control"));
        assert!(
            control.contains("\nDepends: ca-bundle, iptables\n"),
            "{control}"
        );
        Ok(())
    }

    #[test]
    fn a_binary_that_cannot_run_there_is_refused() -> Result {
        let tmp = TempDir::new("package-test")?;
        let refusal = |name, elf: &[u8]| -> Result<String> {
            let binary = write(&tmp, elf)?;
            let made = package(name, "1.0.0", Some(&binary), tmp.path());
            Ok(made.err().map_or_else(String::new, |e| e.to_string()))
        };
        let error = refusal("aarch64", &elf())?;
        assert!(error.contains("not a aarch64 binary"), "{error:?}");
        // One program header, PT_INTERP.
        let mut dynamic = elf().to_vec();
        dynamic[28] = 52;
        dynamic[42] = 32;
        dynamic[44] = 1;
        dynamic.extend([0; 32]);
        dynamic[52] = 3;
        let error = refusal("mipsel", &dynamic)?;
        assert!(error.contains("not static"), "{error:?}");
        Ok(())
    }

    #[test]
    fn prerelease_sorts_before_release_in_opkg() {
        assert_eq!(control_version("1.0.0-rc.1", "1"), "1.0.0~rc.1-1");
        assert_eq!(control_version("1.0.0", "2"), "1.0.0-2");
    }
}
