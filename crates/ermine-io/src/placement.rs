//! Placement on MT7621 (two cores, two threads each): RX beside the NIC softirq, send and crypto on
//! the other core.
//! LAN uploads put softirq on the TX CPU (RPS); then send moves away and crypto takes the NIC core.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    nic: usize,
    rx: usize,
    tx: usize,
    crypto: usize,
}

fn siblings(list: &str) -> Option<(usize, usize)> {
    let (a, b) = list.trim().split_once(['-', ','])?;
    let pair = (a.parse().ok()?, b.parse().ok()?);
    (pair.0 < pair.1).then_some(pair)
}

fn plan(sibling_lists: &[String], nic: usize) -> Option<Layout> {
    let mut cores: Vec<(usize, usize)> = Vec::new();
    for list in sibling_lists {
        let pair = siblings(list)?;
        if !cores.contains(&pair) {
            cores.push(pair);
        }
    }
    let &[one, two] = cores.as_slice() else {
        return None;
    };
    if sibling_lists.len() != 4 {
        return None;
    }
    let (near, far) = if nic == one.0 || nic == one.1 {
        (one, two)
    } else if nic == two.0 || nic == two.1 {
        (two, one)
    } else {
        return None;
    };
    Some(Layout {
        nic,
        rx: if near.0 == nic { near.1 } else { near.0 },
        tx: far.0,
        crypto: far.1,
    })
}

fn nic_cpu(interrupts: &str) -> Option<usize> {
    let mut lines = interrupts.lines();
    let cpus = lines.next()?.split_whitespace().count();
    let mut totals = vec![0u64; cpus];
    for line in lines {
        let lower = line.to_ascii_lowercase();
        let Some(tail) = lower.split_once(':').map(|(_, t)| t) else {
            continue;
        };
        if !tail.contains("eth") {
            continue;
        }
        for (total, count) in totals.iter_mut().zip(tail.split_whitespace()) {
            *total += count.parse().unwrap_or(0);
        }
    }
    let (cpu, &count) = totals.iter().enumerate().max_by_key(|&(_, c)| *c)?;
    (count > 0).then_some(cpu)
}

pub fn detect() -> Option<Layout> {
    // Once: a pinned thread sees one CPU, and nothing pins before the first call.
    static LAYOUT: std::sync::OnceLock<Option<Layout>> = std::sync::OnceLock::new();
    *LAYOUT.get_or_init(find_layout)
}
#[cold]
fn find_layout() -> Option<Layout> {
    // Measured only on MT7621. Two SMT pairs elsewhere may behave differently.
    if !cfg!(target_arch = "mips") {
        return None;
    }
    // A cpuset we cannot widen.
    if std::thread::available_parallelism().map_or(0, std::num::NonZero::get) != 4 {
        return None;
    }
    let lists: Vec<String> = (0..4)
        .map(|n| {
            std::fs::read_to_string(format!(
                "/sys/devices/system/cpu/cpu{n}/topology/thread_siblings_list"
            ))
        })
        .collect::<Result<_, _>>()
        .ok()?;
    if std::path::Path::new("/sys/devices/system/cpu/cpu4").exists() {
        return None;
    }
    plan(
        &lists,
        nic_cpu(&std::fs::read_to_string("/proc/interrupts").ok()?)?,
    )
}

pub fn allowed_cpus() -> Option<Vec<usize>> {
    let mask = rustix::thread::sched_getaffinity(None).ok()?;
    Some(
        (0..rustix::thread::CpuSet::MAX_CPU)
            .filter(|&cpu| mask.is_set(cpu))
            .collect(),
    )
}

// Writes only a differing mask: a write can migrate the thread, a read cannot.
fn set(tid: i32, cpus: &[usize]) -> bool {
    let mut mask = rustix::thread::CpuSet::new();
    for &cpu in cpus {
        mask.set(cpu);
    }
    let pid = rustix::process::Pid::from_raw(tid);
    rustix::thread::sched_getaffinity(pid).is_ok_and(|now| now == mask)
        || rustix::thread::sched_setaffinity(pid, &mask).is_ok()
}

impl Layout {
    // `float` lets the TUN reader also use the crypto CPU: useful when another thread does the UDP
    // sends, unless a busy receive needs that CPU. `lan` is for send softirq on `tx`.
    fn cpus(self, comm: &str, float: bool, lan: bool) -> Vec<usize> {
        match comm {
            "er-tx-send" if lan => vec![self.crypto],
            "er-tx-io" if lan => vec![self.tx],
            "er-tx-crypto0" | "er-crypto0" if lan => vec![self.nic],
            // A receive needs the second worker beside softirq, which leaves RX its own CPU.
            "er-crypto1" if !float => vec![self.nic],
            "er-tx-io" if float => vec![self.tx, self.crypto],
            "er-tx-send" | "er-tx-io" => vec![self.tx],
            "er-tx-crypto1" | "er-crypto1" => vec![self.rx],
            c if c.starts_with("er-tx-crypto")
                || c.starts_with("er-rx-crypto")
                || c.starts_with("er-crypto") =>
            {
                vec![self.crypto]
            }
            _ => vec![0, 1, 2, 3],
        }
    }
}

// Percent of the TX CPU in softirq: LAN mode starts at the first and ends below the second.
const LAN_ON: u64 = 15;
const LAN_OFF: u64 = 5;

fn softirq_ticks(stat: &str, cpu: usize) -> Option<(u64, u64)> {
    let name = format!("cpu{cpu}");
    let line = stat
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name.as_str()))?;
    let ticks: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|tick| tick.parse().ok())
        .collect();
    Some((*ticks.get(6)?, ticks.iter().sum()))
}

fn wants_lan(on: bool, softirq: u64, all: u64) -> bool {
    let percent = softirq.saturating_mul(100) / all.max(1);
    percent >= if on { LAN_OFF } else { LAN_ON }
}

// Datagrams a second: RPS starts at the first and ends below the second.
const RPS_ON: u64 = 10_000;
const RPS_OFF: u64 = 5_000;

// Receive must outweigh send: on the send path RPS loses more than it gains.
fn wants_rps(on: bool, received: u64, sent: u64) -> bool {
    if on {
        received >= RPS_OFF && received > sent
    } else {
        received >= RPS_ON && received > sent.saturating_mul(2)
    }
}

/// Moves the TUN device's forward path off the RX thread while receive dominates. Called once
/// a second; writes only over a zero mask or its own, so another writer's mask stays.
pub struct ReceiveRps {
    path: String,
    mask: String,
    on: bool,
    received: u64,
    sent: u64,
}

impl ReceiveRps {
    pub fn new(layout: Layout, interface: &str) -> Option<Self> {
        Self::at(
            format!("/sys/class/net/{interface}/queues/rx-0/rps_cpus"),
            format!("{:x}", 1_u32 << layout.tx),
        )
    }
    fn at(path: String, mask: String) -> Option<Self> {
        let mut rps = Self {
            path,
            mask,
            on: false,
            received: 0,
            sent: 0,
        };
        let current = rps.current()?;
        // A killed process leaves its mask behind.
        rps.on = current == rps.mask;
        (rps.on || current.is_empty()).then_some(rps)
    }
    fn current(&self) -> Option<String> {
        let mask = std::fs::read_to_string(&self.path).ok()?;
        Some(
            mask.trim()
                .replace(',', "")
                .trim_start_matches('0')
                .to_owned(),
        )
    }
    // None: the I/O failed, try again. False: another writer owns the mask.
    fn swap(&self, expected: &str, mask: &str) -> Option<bool> {
        if self.current()? != expected {
            return Some(false);
        }
        std::fs::write(&self.path, mask).ok().map(|()| true)
    }
    pub fn tick(&mut self, received: u64, sent: u64) -> bool {
        let rate = (
            received.saturating_sub(self.received),
            sent.saturating_sub(self.sent),
        );
        (self.received, self.sent) = (received, sent);
        let want = wants_rps(self.on, rate.0, rate.1);
        if want && !self.on {
            self.on = self.swap("", &self.mask).unwrap_or(false);
        } else if !want && self.on && self.swap(&self.mask, "0").is_some() {
            self.on = false;
        }
        self.on
    }
}

impl Drop for ReceiveRps {
    fn drop(&mut self) {
        if self.on {
            let _ = self.swap(&self.mask, "0");
        }
    }
}

/// Pins threads by name to the CPUs of a layout while real traffic moves: a new thread starts with
/// its creator's mask and gets its name later. Idle, nothing is read.
pub struct Pinner {
    layout: Layout,
    receiving: bool,
    lan: bool,
    ticks: (u64, u64),
    plan: Option<(bool, bool)>,
    threads: Vec<(i32, String)>,
}

impl Pinner {
    pub fn new(layout: Layout) -> Self {
        Self {
            layout,
            receiving: false,
            lan: false,
            ticks: (0, 0),
            plan: None,
            threads: Vec::new(),
        }
    }
    pub fn set_receiving(&mut self, receiving: bool) {
        self.receiving = receiving;
    }
    // RPS on the TUN device also softirqs on the TX CPU, so a receive decides nothing.
    fn sample_lan(&mut self) {
        let Some(now) = std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|stat| softirq_ticks(&stat, self.layout.tx))
        else {
            return;
        };
        let delta = (
            now.0 - self.ticks.0.min(now.0),
            now.1 - self.ticks.1.min(now.1),
        );
        self.ticks = now;
        let lan = wants_lan(self.lan, delta.0, delta.1);
        if !self.receiving {
            self.lan = lan;
        }
    }
    pub fn tick(&mut self, busy: bool) {
        if !busy && self.plan.is_some() {
            return;
        }
        self.sample_lan();
        let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
            return;
        };
        let threads: Vec<(i32, String)> = tasks
            .filter_map(|task| {
                let task = task.ok()?;
                let tid = task.file_name().to_str()?.parse().ok()?;
                let comm = std::fs::read_to_string(task.path().join("comm")).ok()?;
                Some((tid, comm.trim().to_owned()))
            })
            .collect();
        self.apply_changed(threads);
    }
    fn apply_changed(&mut self, threads: Vec<(i32, String)>) {
        let float = !self.receiving && threads.iter().any(|(_, comm)| comm == "er-tx-send");
        let plan = (float, float && self.lan);
        let all = self.plan != Some(plan);
        let fresh: Vec<_> = threads
            .iter()
            .filter(|t| all || !self.threads.contains(t))
            .cloned()
            .collect();
        if all {
            set(0, &[self.layout.rx]);
        }
        self.apply(&fresh, plan);
        self.plan = Some(plan);
        self.threads = threads;
    }
    fn apply(&self, threads: &[(i32, String)], (float, lan): (bool, bool)) {
        let me = rustix::thread::gettid().as_raw_nonzero().get();
        for (tid, comm) in threads {
            if *tid != me {
                set(*tid, &self.layout.cpus(comm, float, lan));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_rps_retries_a_failed_write() {
        let base = ermine_core::testing::TempDir::new("rps").unwrap();
        let dir = base.join("queue");
        let path = dir.join("rps_cpus");
        let mut rps = ReceiveRps {
            path: path.to_string_lossy().into_owned(),
            mask: "8".to_owned(),
            on: false,
            received: 0,
            sent: 0,
        };
        assert!(!rps.tick(RPS_ON, 0), "no file yet");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&path, "0").unwrap();
        assert!(rps.tick(2 * RPS_ON, 0));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "8");
        drop(rps);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "0");
    }

    #[test]
    fn receive_rps_takes_over_the_mask_of_a_killed_process() {
        let dir = ermine_core::testing::TempDir::new("rps-left").unwrap();
        let path = dir.join("rps_cpus");
        let at = |text: &str| {
            std::fs::write(&path, text).unwrap();
            ReceiveRps::at(path.to_string_lossy().into_owned(), "8".to_owned())
        };
        assert!(at("4\n").is_none());
        let mut rps = at("00000000,00000008\n").unwrap();
        assert!(!rps.tick(0, 0));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "0");
    }

    #[test]
    fn receive_rps_leaves_a_foreign_mask() {
        let dir = ermine_core::testing::TempDir::new("rps-foreign").unwrap();
        let path = dir.join("rps_cpus");
        std::fs::write(&path, "00000000,00000000\n").unwrap();
        let mut rps = ReceiveRps {
            path: path.to_string_lossy().into_owned(),
            mask: "8".to_owned(),
            on: false,
            received: 0,
            sent: 0,
        };
        assert!(rps.tick(2 * RPS_ON, 0));
        std::fs::write(&path, "00000004\n").unwrap();
        drop(rps);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "00000004\n");
    }

    #[test]
    fn receive_rps_retries_a_failed_clear() {
        let dir = ermine_core::testing::TempDir::new("rps-clear").unwrap();
        let path = dir.join("rps_cpus");
        std::fs::write(&path, "8").unwrap();
        let mut rps = ReceiveRps {
            path: path.to_string_lossy().into_owned(),
            mask: "8".into(),
            on: true,
            received: 0,
            sent: 0,
        };
        std::fs::remove_file(&path).unwrap();
        assert!(rps.tick(0, 0));
        std::fs::write(&path, "8").unwrap();
        assert!(!rps.tick(0, 0));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "0");
    }

    #[test]
    fn affinity_follows_a_late_thread_name() {
        let cpu = allowed_cpus().unwrap()[0];
        let pinner = Pinner::new(Layout {
            nic: cpu,
            rx: cpu,
            tx: cpu,
            crypto: cpu,
        });
        let (tid_tx, tid) = std::sync::mpsc::channel();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            tid_tx
                .send(rustix::thread::gettid().as_raw_nonzero().get())
                .unwrap();
            wait.recv().unwrap();
            allowed_cpus()
        });
        let tid = tid.recv().unwrap();
        let mut pinner = pinner;
        pinner.apply_changed(vec![(tid, "worker".to_owned())]);
        pinner.apply_changed(vec![(tid, "er-crypto0".to_owned())]);
        done.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), Some(vec![cpu]));
    }

    fn lists(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| format!("{s}\n")).collect()
    }
    const MT7621: [&str; 4] = ["0-1", "0-1", "2-3", "2-3"];

    #[test]
    fn rx_stays_beside_the_nic_and_tx_takes_the_other_core() {
        let l = lists(&MT7621);
        assert_eq!(
            plan(&l, 0),
            Some(Layout {
                nic: 0,
                rx: 1,
                tx: 2,
                crypto: 3
            })
        );
        assert_eq!(
            plan(&l, 1),
            Some(Layout {
                nic: 1,
                rx: 0,
                tx: 2,
                crypto: 3
            })
        );
        assert_eq!(
            plan(&l, 3),
            Some(Layout {
                nic: 3,
                rx: 2,
                tx: 0,
                crypto: 1
            })
        );
        assert_eq!(plan(&lists(&["0,1", "0,1", "2,3", "2,3"]), 0), plan(&l, 0));
    }

    #[test]
    fn rps_follows_a_dominant_receive() {
        assert!(!wants_rps(false, 100, 0));
        assert!(!wants_rps(false, 8_000, 16_000));
        assert!(!wants_rps(false, 12_000, 12_000));
        assert!(wants_rps(false, 18_000, 5_000));
        assert!(wants_rps(true, 6_000, 4_000));
        assert!(!wants_rps(true, 4_000, 0));
        assert!(!wants_rps(true, 8_000, 16_000));
    }

    #[test]
    fn threads_get_their_cpus() {
        let l = Layout {
            nic: 0,
            rx: 1,
            tx: 2,
            crypto: 3,
        };
        assert_eq!(l.cpus("er-tx-send", true, false), [2]);
        assert_eq!(l.cpus("er-tx-io", true, false), [2, 3]);
        assert_eq!(l.cpus("er-tx-io", false, false), [2]);
        assert_eq!(l.cpus("er-tx-crypto0", true, false), [3]);
        assert_eq!(l.cpus("er-tx-crypto1", true, false), [1]);
        assert_eq!(l.cpus("er-tx-crypto2", true, false), [3]);
        assert_eq!(l.cpus("er-rx-crypto0", true, false), [3]);
        assert_eq!(l.cpus("er-crypto0", true, false), [3]);
        assert_eq!(l.cpus("er-crypto1", true, false), [1]);
        assert_eq!(l.cpus("er-crypto0", true, true), [0]);
        assert_eq!(l.cpus("er-crypto1", true, true), [1]);
        assert_eq!(l.cpus("er-crypto0", false, false), [3]);
        assert_eq!(l.cpus("er-crypto1", false, false), [0]);
        assert_eq!(l.cpus("er-exits", true, false), [0, 1, 2, 3]);
        assert_eq!(l.cpus("er-tx-send", true, true), [3]);
        assert_eq!(l.cpus("er-tx-io", true, true), [2]);
        assert_eq!(l.cpus("er-tx-crypto0", true, true), [0]);
        assert_eq!(l.cpus("er-tx-crypto1", true, true), [1]);
        assert_eq!(l.cpus("er-rx-crypto0", true, true), [3]);
    }

    #[test]
    fn lan_mode_follows_softirq_on_the_tx_cpu() {
        let stat =
            "cpu  9 9 9 9 9 9 9 9\ncpu0 1 1 1 1 1 1 90 0 0 0\ncpu2 10 0 20 60 0 0 10 0 0 0\n";
        assert_eq!(softirq_ticks(stat, 2), Some((10, 100)));
        assert_eq!(softirq_ticks(stat, 3), None);
        assert!(!wants_lan(false, 10, 100));
        assert!(wants_lan(false, 20, 100));
        assert!(wants_lan(true, 10, 100));
        assert!(!wants_lan(true, 2, 100));
        assert!(!wants_lan(true, 0, 0));
    }

    #[test]
    fn only_two_cores_of_two_threads_get_a_layout() {
        assert_eq!(plan(&lists(&["0", "1", "2", "3"]), 0), None);
        assert_eq!(plan(&lists(&["0-1", "0-1"]), 0), None);
        assert_eq!(plan(&lists(&["0-3", "0-3", "0-3", "0-3"]), 0), None);
        assert_eq!(plan(&lists(&MT7621), 9), None);
    }

    #[test]
    fn nic_cpu_comes_from_the_ethernet_interrupt() {
        let dump = "           CPU0  CPU1  CPU2  CPU3\n 8:  5  9  9  9  MIPS GIC  timer\n18: 700  0  0  0  MIPS GIC  ethernet\n";
        assert_eq!(nic_cpu(dump), Some(0));
        let spread = "  CPU0 CPU1\n 18: 1 500 PCI eth0\n 19: 2 2 x y\n";
        assert_eq!(nic_cpu(spread), Some(1));
        assert_eq!(nic_cpu("  CPU0 CPU1\n 8: 5 5 timer\n"), None);
    }
}
