//! `Hostinfo` OS and device fields as tailscaled reports them on Linux, but the distro release
//! follows the kernel in `OSVersion`. `OS` stays linux: control flags a node whose OS changes
//! as copied state and sends it no addresses.
use std::sync::OnceLock;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Distro {
    pub title: String,
    pub name: String,
    pub version: String,
    pub code_name: String,
    pub device_model: String,
}

pub(crate) struct Host {
    kernel: String,
    pub(crate) machine: String,
    found: Distro,
}

impl Host {
    pub(crate) fn distro(&self) -> &Distro {
        SET.get().unwrap_or(&self.found)
    }
    pub(crate) fn os_version(&self) -> String {
        match SET.get() {
            Some(set) => os_version(set, &self.kernel),
            None => found_version(&self.found, &self.kernel),
        }
    }
}

static SET: OnceLock<Distro> = OnceLock::new();
static HOST: OnceLock<Host> = OnceLock::new();

pub fn set_distro(distro: Distro) {
    let _ = SET.set(distro);
}

pub(crate) fn get() -> &'static Host {
    HOST.get_or_init(|| {
        let un = rustix::system::uname();
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let mut found = os_release(&read("/etc/os-release"), &read("/etc/debian_version"));
        read("/sys/firmware/devicetree/base/model")
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .clone_into(&mut found.device_model);
        Host {
            kernel: un.release().to_string_lossy().into_owned(),
            machine: un.machine().to_string_lossy().into_owned(),
            found,
        }
    })
}

fn os_version(set: &Distro, kernel: &str) -> String {
    if set.version.is_empty() {
        return kernel.to_owned();
    }
    let title = if set.title.is_empty() {
        &set.name
    } else {
        &set.title
    };
    format!("{kernel}, {title} {}", set.version)
}

fn found_version(found: &Distro, kernel: &str) -> String {
    if found.title.is_empty() {
        kernel.to_owned()
    } else {
        format!("{kernel}, {}", found.title)
    }
}

fn os_release(text: &str, debian_version: &str) -> Distro {
    let mut d = Distro::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim_matches(|c| c == '"' || c == '\'').to_owned();
        match k {
            "ID" => d.name = v,
            "VERSION_ID" => d.version = v,
            "VERSION_CODENAME" => d.code_name = v,
            "PRETTY_NAME" => d.title = v,
            _ => {}
        }
    }
    // Debian's VERSION_ID is "12"; debian_version has "12.5", or "trixie/sid".
    let dv = debian_version.trim();
    if d.name == "debian" && !dv.is_empty() {
        if dv.starts_with(|c: char| c.is_ascii_digit()) {
            dv.clone_into(&mut d.version);
            // "Debian GNU/Linux 12 (bookworm)" lacks the point release.
            d.title = format!("Debian GNU/Linux {dv}");
        } else if d.code_name.is_empty() {
            dv.clone_into(&mut d.code_name);
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_os_release() {
        let text = "NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n";
        let d = os_release(text, "");
        assert_eq!((d.name.as_str(), d.version.as_str()), ("arch", ""));
        let text = "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n";
        let d = os_release(text, "12.5\n");
        assert_eq!(
            (d.name.as_str(), d.version.as_str(), d.code_name.as_str()),
            ("debian", "12.5", "bookworm")
        );
        let d = os_release("ID=debian\n", "trixie/sid\n");
        assert_eq!(
            (d.version.as_str(), d.code_name.as_str()),
            ("", "trixie/sid")
        );
        assert_eq!(os_release("", ""), Distro::default());
    }

    #[test]
    fn the_pretty_name_follows_the_kernel() {
        let ubuntu = "PRETTY_NAME=\"Ubuntu 26.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\nID=ubuntu\n";
        let d = os_release(ubuntu, "trixie/sid\n");
        assert_eq!(d.version, "26.04");
        assert_eq!(
            found_version(&d, "7.0.0-43-generic"),
            "7.0.0-43-generic, Ubuntu 26.04.1 LTS"
        );
        let arch = "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\n";
        assert_eq!(
            found_version(&os_release(arch, ""), "7.3.4-arch1-2"),
            "7.3.4-arch1-2, Arch Linux"
        );
        let debian =
            "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n";
        assert_eq!(
            found_version(&os_release(debian, "12.5\n"), "6.1.0"),
            "6.1.0, Debian GNU/Linux 12.5"
        );
        assert_eq!(found_version(&Distro::default(), "6.1.0"), "6.1.0");
    }

    #[test]
    fn a_set_release_follows_the_kernel() {
        let mut keenetic = Distro {
            name: "keeneticos".into(),
            version: "5.2 Beta 3".into(),
            ..Distro::default()
        };
        assert_eq!(
            os_version(&keenetic, "4.9-ndm-5"),
            "4.9-ndm-5, keeneticos 5.2 Beta 3"
        );
        keenetic.title = "KeeneticOS".into();
        assert_eq!(
            os_version(&keenetic, "4.9-ndm-5"),
            "4.9-ndm-5, KeeneticOS 5.2 Beta 3"
        );
        keenetic.version.clear();
        assert_eq!(os_version(&keenetic, "4.9-ndm-5"), "4.9-ndm-5");
    }

    #[test]
    fn knows_this_host() {
        let h = get();
        assert!(!h.os_version().is_empty() && !h.machine.is_empty());
    }
}
