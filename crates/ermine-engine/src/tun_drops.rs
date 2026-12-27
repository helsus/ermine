//! Packets that the kernel dropped at the TUN devices since start.
use super::Plane;
use super::io::lock;
use std::sync::atomic::Ordering;

// A device's `tx_dropped`: it restarts at zero when ndm recreates the link.
#[derive(Clone, Copy, Debug, Default)]
struct Drops {
    last: Option<u64>,
    total: u64,
}

impl Drops {
    fn observe(&mut self, dropped: Option<u64>) {
        let Some(dropped) = dropped else {
            self.last = self.last.and(Some(0));
            return;
        };
        self.total += match self.last {
            // The first look is the baseline: a device that outlives us keeps its count.
            None => 0,
            Some(last) if dropped >= last => dropped - last,
            Some(_) => dropped,
        };
        self.last = Some(dropped);
    }
}

#[derive(Default)]
pub(super) struct TunDrops {
    main: Drops,
    exits: Vec<(String, Drops)>,
    retired: u64,
    warned: bool,
}

impl TunDrops {
    /// The total since start.
    pub(super) fn read(&mut self, state: &Plane, interface: &str) -> u64 {
        if state.exit_count.load(Ordering::Relaxed) != self.exits.len() {
            self.follow(
                lock(&state.exit_tuns)
                    .iter()
                    .filter_map(|(tun, ..)| tun.name().ok())
                    .collect(),
            );
        }
        match std::fs::read_to_string("/proc/net/dev") {
            Ok(text) => self.observe(&text, interface),
            Err(error) if !std::mem::replace(&mut self.warned, true) => {
                tracing::warn!("TUN queue drops are not counted: /proc/net/dev: {error}");
            }
            Err(_) => (),
        }
        self.total()
    }

    fn follow(&mut self, names: Vec<String>) {
        self.exits.retain(|(name, drops)| {
            let kept = names.contains(name);
            if !kept {
                self.retired += drops.total;
            }
            kept
        });
        for name in names {
            if !self.exits.iter().any(|(known, _)| *known == name) {
                self.exits.push((name, Drops::default()));
            }
        }
    }

    fn observe(&mut self, text: &str, interface: &str) {
        let dropped = |name: &str| ermine_io::tun::parse_tx_dropped(text, name);
        self.main.observe(dropped(interface));
        for (name, drops) in &mut self.exits {
            drops.observe(dropped(name));
        }
    }

    fn total(&self) -> u64 {
        self.retired + self.main.total + self.exits.iter().map(|(_, d)| d.total).sum::<u64>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    fn dev(rows: &[(&str, u64)]) -> String {
        let mut text = String::new();
        for (name, dropped) in rows {
            let _ = writeln!(text, "{name}: 1 1 0 0 0 0 0 0 1 1 0 {dropped} 0 0 0 0");
        }
        text
    }

    #[test]
    fn exit_devices_count_and_keep_their_drops_when_they_leave() {
        let mut drops = TunDrops::default();
        let total = |drops: &mut TunDrops, rows: &[(&str, u64)]| {
            drops.observe(&dev(rows), "opkgtun0");
            drops.total()
        };
        assert_eq!(total(&mut drops, &[("opkgtun0", 9000)]), 0);
        drops.follow(vec!["opkgtun1".to_owned()]);
        let rows = [("opkgtun0", 9003), ("opkgtun1", 40)];
        assert_eq!(total(&mut drops, &rows), 3);
        let rows = [("opkgtun0", 9003), ("opkgtun1", 47)];
        assert_eq!(total(&mut drops, &rows), 10);
        drops.follow(Vec::new());
        assert_eq!(total(&mut drops, &[("opkgtun0", 2)]), 12);
        assert_eq!(total(&mut drops, &[]), 12);
        assert_eq!(total(&mut drops, &[("opkgtun0", 5)]), 17);
    }

    #[test]
    fn a_device_missing_at_first_has_no_drops_yet() {
        let mut d = Drops::default();
        d.observe(None);
        d.observe(Some(40));
        assert_eq!(d.total, 0);
        d.observe(None);
        d.observe(Some(5));
        assert_eq!(d.total, 5);
    }
}
