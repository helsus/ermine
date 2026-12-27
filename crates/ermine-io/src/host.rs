//! Host classes, and the thread defaults that measured best on each. Only a measured chipset gets
//! its own class.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// Two cores with two threads each, pinned: see `placement`.
    Mt7621,
    /// 3 or 4 Cortex cores.
    SmallArm64,
    /// 2 or 4 CPUs.
    SmallX86,
    /// 32-bit, or up to 4 CPUs.
    Small,
    Router,
    /// Cores to spare for more I/O threads.
    Server,
}

// Read once: decisions made from this must not move when a cpuset does.
fn cpus() -> usize {
    static CPUS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    #[cfg(test)]
    if let Some(cpus) = tests::CPUS.get() {
        return cpus;
    }
    *CPUS.get_or_init(|| std::thread::available_parallelism().map_or(1, std::num::NonZero::get))
}

// Few CPUs do not make a router: flash marks Keenetic and OpenWrt, and 32-bit counts as one.
// OpenWrt on x86_64 drains like a server.
pub(crate) fn router_class(bits32: bool, flash_router: bool, x86_64: bool) -> bool {
    bits32 || (flash_router && !x86_64)
}

pub(crate) fn router() -> bool {
    static ROUTER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    #[cfg(test)]
    if let Some(router) = tests::ROUTER.get() {
        return router;
    }
    *ROUTER.get_or_init(|| {
        router_class(
            cfg!(target_pointer_width = "32"),
            ermine_core::runtime_dir::flash_router(),
            cfg!(target_arch = "x86_64"),
        )
    })
}

impl Class {
    pub(crate) fn detect() -> Self {
        if crate::placement::detect().is_some() {
            return Self::Mt7621;
        }
        Self::of(
            std::env::consts::ARCH,
            cfg!(target_pointer_width = "32"),
            cpus(),
            router(),
        )
    }

    fn of(arch: &str, bits32: bool, cpus: usize, router: bool) -> Self {
        match (arch, cpus) {
            ("aarch64", 3 | 4) => Self::SmallArm64,
            ("x86_64", 2 | 4) => Self::SmallX86,
            _ if bits32 || cpus <= 4 => Self::Small,
            _ if router => Self::Router,
            _ => Self::Server,
        }
    }

    /// Crypto threads for receiving and for sending; with 0 the packet threads do the work.
    fn workers(self, cores: usize) -> (usize, usize) {
        // Takes the open off the UDP and TUN thread.
        let second_core = usize::from(cores >= 2);
        match self {
            Self::Mt7621 => (1, 2),
            // An RX worker costs more CPU per byte here. A TX one helps upload and ping.
            Self::SmallArm64 => (0, 1),
            Self::SmallX86 => (second_core, 1),
            // The handoff to a TX worker costs more than it overlaps.
            Self::Small => (second_core, 0),
            // On 8 cores the I/O threads keep up with two workers.
            Self::Server if cores >= 8 => (2, 2),
            Self::Router | Self::Server => (1, 1),
        }
    }
}

pub(crate) fn workers() -> (usize, usize) {
    Class::detect().workers(physical_cores())
}

fn cores_in(sibling_lists: &[String]) -> usize {
    let mut seen: Vec<&str> = Vec::new();
    for list in sibling_lists {
        if !seen.contains(&list.trim()) {
            seen.push(list.trim());
        }
    }
    seen.len()
}

#[cold]
fn physical_cores() -> usize {
    let cpus = cpus();
    let allowed = crate::placement::allowed_cpus();
    let lists: Vec<String> = std::fs::read_dir("/sys/devices/system/cpu")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.strip_prefix("cpu")
                .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|n| n.parse::<usize>().ok())
                .is_some_and(|n| allowed.as_ref().is_none_or(|set| set.contains(&n)))
        })
        .filter_map(|e| {
            std::fs::read_to_string(e.path().join("topology/thread_siblings_list")).ok()
        })
        .collect();
    match cores_in(&lists) {
        0 => cpus,
        n => n.min(cpus),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Class, cores_in, physical_cores, router_class};

    thread_local! {
        // A CPU count for this test's thread in place of the host's.
        pub(crate) static CPUS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
        // Likewise the host class: the real one is read once per process.
        pub(crate) static ROUTER: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    }

    #[test]
    fn physical_cores_count_distinct_sibling_lists() {
        let lists = |l: &[&str]| cores_in(&l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(lists(&["0-1\n", "0-1\n", "2-3\n", "2-3\n"]), 2);
        assert_eq!(lists(&["0\n", "1\n", "2\n", "3\n"]), 4);
        assert_eq!(lists(&["0\n"]), 1);
        assert_eq!(lists(&[]), 0);
        assert!(physical_cores() >= 1);
    }

    #[test]
    fn a_router_is_flash_or_32_bit_whatever_its_cpu_count() {
        // MT7621 on Keenetic or OpenWrt; aarch64 on Keenetic; a 32-bit board.
        assert!(router_class(true, true, false));
        assert!(router_class(false, true, false));
        assert!(router_class(true, false, false));
        assert!(!router_class(false, false, true));
        assert!(!router_class(false, false, false));
        assert!(!router_class(false, true, true));
    }

    #[test]
    fn thread_defaults_by_host() {
        use Class::{Mt7621, Router, Server, Small, SmallArm64, SmallX86};
        assert_eq!(Mt7621.workers(2), (1, 2));
        // Architecture, CPUs, cores, router; class, RX and TX workers.
        for (arch, cpus, cores, router, class, workers) in [
            ("mips", 4, 2, true, Small, (1, 0)),
            ("mips", 1, 1, true, Small, (0, 0)),
            ("mips", 32, 16, true, Small, (1, 0)),
            ("aarch64", 1, 1, true, Small, (0, 0)),
            ("aarch64", 2, 2, true, Small, (1, 0)),
            ("aarch64", 3, 3, true, SmallArm64, (0, 1)),
            ("aarch64", 4, 4, false, SmallArm64, (0, 1)),
            ("aarch64", 8, 8, true, Router, (1, 1)),
            ("aarch64", 8, 8, false, Server, (2, 2)),
            ("x86_64", 1, 1, false, Small, (0, 0)),
            ("x86_64", 2, 1, false, SmallX86, (0, 1)),
            ("x86_64", 2, 2, false, SmallX86, (1, 1)),
            ("x86_64", 3, 3, false, Small, (1, 0)),
            ("x86_64", 4, 4, false, SmallX86, (1, 1)),
            ("x86_64", 8, 4, false, Server, (1, 1)),
            ("x86_64", 32, 16, false, Server, (2, 2)),
        ] {
            let got = Class::of(arch, arch == "mips", cpus, router);
            assert_eq!(got, class, "{arch}, {cpus} CPUs, router {router}");
            assert_eq!(
                got.workers(cores),
                workers,
                "{arch}, {cpus} CPUs, {cores} cores"
            );
        }
    }
}
