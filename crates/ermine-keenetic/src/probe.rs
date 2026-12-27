//! What this router offers, read once at start.
use super::{Ndmc, Runner, clean, field, first_line};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

const ATTEMPTS: u32 = 3;
pub(crate) const NO_NDMC: &str = "ndmc not found";
const PAUSE: Duration = Duration::from_secs(2);
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ndm {
    Absent,
    Silent(String),
    Answering {
        transport: &'static str,
        release: String,
        model: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub ndm: Ndm,
    pub components: Vec<String>,
    pub ip6tables: bool,
    pub ram: Option<u64>,
}

static PROBE: OnceLock<Probe> = OnceLock::new();

pub fn get() -> &'static Probe {
    PROBE.get_or_init(|| {
        let ndmc = super::detect();
        let socket = Path::new(super::socket::PATH).exists();
        let probe = run(
            ndmc.map(Ndmc).as_mut(),
            socket,
            std::fs::read_to_string("/proc/meminfo").ok().as_deref(),
            on_path("ip6tables"),
            |_| std::thread::sleep(PAUSE),
        );
        if !matches!(probe.ndm, Ndm::Absent) {
            tracing::info!("keenetic: {}", summary(&probe));
        }
        if let Ndm::Answering { release, model, .. } = &probe.ndm {
            ermine_control::host::set_distro(distro(release, model));
        }
        probe
    })
}

pub fn get_if_run() -> Option<&'static Probe> {
    PROBE.get()
}

#[cfg(test)]
pub fn set(probe: Probe) {
    let _ = PROBE.set(probe);
}

fn run(
    ndm: Option<&mut impl Runner>,
    socket: bool,
    meminfo: Option<&str>,
    ip6tables: bool,
    mut pause: impl FnMut(u32),
) -> Probe {
    let mut probe = Probe {
        ndm: Ndm::Absent,
        components: Vec::new(),
        ip6tables,
        ram: meminfo.and_then(mem_total),
    };
    let Some(r) = ndm else {
        if socket {
            probe.ndm = Ndm::Silent(NO_NDMC.to_owned());
        }
        return probe;
    };
    // ndm may be busy at boot or after a config change.
    let mut last = String::new();
    for attempt in 1..=ATTEMPTS {
        match r.run("show version") {
            Ok(text) => {
                let text = clean(&text);
                probe.components = components(&text);
                probe.ndm = Ndm::Answering {
                    transport: super::transport(),
                    release: field(&text, "title").unwrap_or_default().to_owned(),
                    model: field(&text, "description").unwrap_or_default().to_owned(),
                };
                return probe;
            }
            Err(e) => last = first_line(&e),
        }
        if attempt < ATTEMPTS {
            pause(attempt);
        }
    }
    probe.ndm = Ndm::Silent(last);
    probe
}

fn distro(release: &str, model: &str) -> ermine_control::host::Distro {
    ermine_control::host::Distro {
        title: "KeeneticOS".to_owned(),
        name: "keeneticos".to_owned(),
        version: release.to_owned(),
        code_name: String::new(),
        device_model: model.to_owned(),
    }
}

// ndmc wraps the list and may split a name at a hyphen.
pub(crate) fn components(text: &str) -> Vec<String> {
    let mut lines = text.lines().map(str::trim);
    let Some(first) = lines.find_map(|l| l.strip_prefix("components:")) else {
        return Vec::new();
    };
    let mut joined = first.trim().to_owned();
    for l in lines.take_while(|l| !l.is_empty() && !l.contains(':')) {
        joined.push_str(l);
    }
    joined
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_owned)
        .collect()
}

fn mem_total(meminfo: &str) -> Option<u64> {
    let kb: u64 = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()?;
    kb.checked_mul(1024)
}

pub(crate) fn on_path(name: &str) -> bool {
    on_path_in(name, &std::env::var("PATH").unwrap_or_default())
}

fn on_path_in(name: &str, path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.split(':').filter(|d| !d.is_empty()).any(|d| {
        std::fs::metadata(Path::new(d).join(name))
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

impl Probe {
    pub fn lacks(&self, component: &str) -> bool {
        !self.components.is_empty() && !self.components.iter().any(|c| c == component)
    }

    pub fn no_opkgtun(&self) -> Option<String> {
        match &self.ndm {
            Ndm::Absent => Some("no ndm".to_owned()),
            Ndm::Silent(e) => Some(format!("ndm did not answer at start ({e})")),
            // Try anyway: older firmware may word `show version` differently.
            Ndm::Answering { .. } if self.lacks("opkg") => {
                Some("the opkg component (Open Package support) is not installed".to_owned())
            }
            Ndm::Answering { .. } => None,
        }
    }
}

fn summary(p: &Probe) -> String {
    let mut out = match &p.ndm {
        Ndm::Absent => "ndm: none".to_owned(),
        Ndm::Silent(e) => format!("ndm: not answering ({e})"),
        Ndm::Answering {
            transport, release, ..
        } => format!("ndm {release}: {transport}"),
    };
    let _ = write!(
        out,
        ", OpkgTun: {}",
        p.no_opkgtun().as_deref().unwrap_or("available")
    );
    let _ = write!(
        out,
        ", ip6tables: {}",
        if p.ip6tables { "found" } else { "missing" }
    );
    if super::forwarding::no_lists() {
        out.push_str(", no ndm access lists: the tunnel filter is ermine's chains alone");
    }
    if p.lacks("ip6") {
        out.push_str(", no ip6 component: IPv6 addresses not shown in ndm");
    }
    match p.ram {
        Some(ram) => {
            let _ = write!(out, ", RAM {} MiB", ram >> 20);
        }
        None => out.push_str(", RAM unknown"),
    }
    out
}

pub(crate) fn summary_short(p: &Probe) -> String {
    let mut parts = vec![match &p.ndm {
        Ndm::Absent => "no ndm".to_owned(),
        Ndm::Silent(e) => format!("ndm silent ({e})"),
        Ndm::Answering { release, model, .. } => {
            let model = model.strip_prefix("Keenetic ").unwrap_or(model);
            format!("{release} {model}").trim_end().to_owned()
        }
    }];
    if !p.ip6tables {
        parts.push("no ip6tables".to_owned());
    }
    if p.lacks("ip6") {
        parts.push("no ip6 component".to_owned());
    }
    if super::forwarding::no_lists() {
        parts.push("no ndm access lists".to_owned());
    }
    parts.join(", ")
}

pub(crate) fn write_items(p: &Probe, out: &mut String) {
    let mut item = |key: &str, text: &str| {
        let _ = writeln!(out, "  {key:<10} {text}");
    };
    match &p.ndm {
        Ndm::Absent => item("ndm", "none"),
        Ndm::Silent(e) => item("ndm", &format!("silent ({e})")),
        Ndm::Answering {
            transport,
            release,
            model,
        } => item(
            "ndm",
            format!("{release} {transport}, {model}").trim_end_matches([',', ' ']),
        ),
    }
    item("opkgtun", p.no_opkgtun().as_deref().unwrap_or("available"));
    item("ip6tables", if p.ip6tables { "found" } else { "missing" });
    if p.lacks("ip6") {
        item("ip6", "no component, IPv6 not shown in ndm");
    }
    if super::forwarding::no_lists() {
        item("acl", "no ndm access lists, ermine chains only");
    }
    let ram = p
        .ram
        .map_or_else(|| "unknown".to_owned(), |r| format!("{}M", r >> 20));
    item("ram", &ram);
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERSION: &str = include_str!("fixtures/show-version.txt");
    const MEMINFO: &str = include_str!("fixtures/meminfo-256m.txt");

    struct Fake {
        fail: u32,
        text: &'static str,
        asked: u32,
    }
    impl Runner for Fake {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            assert_eq!(cmd, "show version");
            self.asked += 1;
            if self.asked <= self.fail {
                return Err("ndmc: timed out".to_owned());
            }
            Ok(self.text.to_owned())
        }
    }

    #[test]
    fn status_names_the_model_and_only_what_is_missing() {
        let mut p = Probe {
            ndm: Ndm::Answering {
                transport: "socket",
                release: "5.1.8".to_owned(),
                model: "Keenetic Example (KN-0000)".to_owned(),
            },
            components: vec!["opkg".to_owned(), "ip6".to_owned()],
            ip6tables: true,
            ram: Some(512 << 20),
        };
        assert_eq!(summary_short(&p), "5.1.8 Example (KN-0000)");
        let mut out = String::new();
        write_items(&p, &mut out);
        assert_eq!(
            out,
            "  ndm        5.1.8 socket, Keenetic Example (KN-0000)\n\
             \x20 opkgtun    available\n\
             \x20 ip6tables  found\n\
             \x20 ram        512M\n"
        );
        p.ip6tables = false;
        p.components.pop();
        assert_eq!(
            summary_short(&p),
            "5.1.8 Example (KN-0000), no ip6tables, no ip6 component"
        );
        p.ndm = Ndm::Silent("timed out".to_owned());
        assert!(summary_short(&p).starts_with("ndm silent (timed out)"));
    }

    #[test]
    fn a_missing_component_needs_a_list_to_be_missing_from() {
        let probe = |components: &[&str]| Probe {
            ndm: Ndm::Answering {
                transport: "socket",
                release: "5.1.8".to_owned(),
                model: String::new(),
            },
            components: components.iter().map(|&c| c.to_owned()).collect(),
            ip6tables: true,
            ram: None,
        };
        let none = probe(&["opkg"]);
        assert!(none.lacks("ip6"));
        assert!(summary(&none).contains("no ip6 component"));
        let some = probe(&["opkg", "ip6"]);
        assert!(!some.lacks("ip6"));
        assert!(!summary(&some).contains("no ip6 component"));
        let unknown = probe(&[]);
        assert!(!unknown.lacks("ip6"));
        assert_eq!(unknown.no_opkgtun(), None);
    }

    #[test]
    fn reads_a_captured_version_and_meminfo() {
        let mut ndm = Fake {
            fail: 0,
            text: VERSION,
            asked: 0,
        };
        let p = run(Some(&mut ndm), true, Some(MEMINFO), true, |_| {});
        assert!(matches!(&p.ndm, Ndm::Answering { release, model, .. }
            if release == "5.1.8" && model == "Keenetic Example (KN-0000)"));
        let d = distro("5.1.8", "Keenetic Example (KN-0000)");
        assert_eq!(
            (d.name.as_str(), d.version.as_str()),
            ("keeneticos", "5.1.8")
        );
        assert_eq!(p.components.len(), 42, "{:?}", p.components);
        for c in [
            "opkg",
            "nathelper-sip",
            "opkg-kmod-audio",
            "wireguard-server",
        ] {
            assert!(p.components.iter().any(|x| x == c), "{c}");
        }
        assert_eq!(p.ram, Some(254_472 * 1024));
        assert_eq!(mem_total("MemTotal: x kB"), None);
        assert_eq!(p.no_opkgtun(), None);
        assert_eq!(
            components("version: 1\ncomponents: base,opkg,ip6\nndw4: \n"),
            ["base", "opkg", "ip6"]
        );
    }

    #[test]
    fn without_opkg_there_is_no_opkgtun() {
        let mut ndm = Fake {
            fail: 0,
            text: "title: 4.3\ncomponents: base,ip6,\n   wireguard\n",
            asked: 0,
        };
        let p = run(Some(&mut ndm), false, None, false, |_| {});
        assert_eq!(p.components, ["base", "ip6", "wireguard"]);
        assert!(p.no_opkgtun().is_some_and(|r| r.contains("opkg component")));
        let p = Probe {
            components: Vec::new(),
            ..p
        };
        assert_eq!(p.no_opkgtun(), None);
    }

    #[test]
    fn ndm_gets_three_tries_then_is_silent() {
        let mut pauses = Vec::new();
        let mut ndm = Fake {
            fail: 2,
            text: VERSION,
            asked: 0,
        };
        let p = run(Some(&mut ndm), true, None, true, |n| pauses.push(n));
        assert!(matches!(p.ndm, Ndm::Answering { .. }));
        assert_eq!(pauses, [1, 2]);
        let mut ndm = Fake {
            fail: 9,
            text: VERSION,
            asked: 0,
        };
        let p = run(Some(&mut ndm), true, None, true, |_| {});
        assert_eq!(ndm.asked, ATTEMPTS);
        assert_eq!(p.ndm, Ndm::Silent("ndmc: timed out".to_owned()));
        assert!(p.no_opkgtun().is_some_and(|r| r.contains("did not answer")));
        let p = run(None::<&mut Fake>, false, None, true, |_| {});
        assert_eq!(p.ndm, Ndm::Absent);
        let p = run(None::<&mut Fake>, true, None, true, |_| {});
        assert!(matches!(p.ndm, Ndm::Silent(_)));
    }

    #[test]
    fn ip6tables_counts_only_on_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = ermine_core::testing::TempDir::new("path").expect("dir");
        let tool = dir.join("ip6tables");
        std::fs::write(&tool, "").expect("write");
        let d = dir.to_str().expect("utf8");
        assert!(!on_path_in("ip6tables", d));
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).expect("mode");
        assert!(on_path_in(
            "ip6tables",
            &format!("/nonexistent-ermine::{d}")
        ));
        assert!(!on_path_in("ip6tables", "/nonexistent-ermine"));
    }
}
