//! ndm reads shared by jobs, kept until an event or a write may have changed them.
//! Interface configs outlive events. Other settings turn suspect on a config event and are checked
//! once against `show last-change`, whose date moves with every command ndm accepts.
use crate::{Runner, events};

#[derive(Default)]
struct Reads {
    at: usize,
    config: usize,
    status: usize,
    writes: usize,
    entries: Vec<(String, String)>,
    other: usize,
    clock: usize,
    suspect: Vec<String>,
    // ndm's last-change date (Unix seconds), and whether it was `OLD` when asked.
    change: Option<(i64, bool)>,
    dateless: bool,
    unanswered: u8,
}

const UNANSWERED_MAX: u8 = 3;

fn stands_on_date(cmd: &str) -> bool {
    cmd.starts_with("show rc ") || cmd == "show interface"
}

// The date has a resolution of 1 s: a later change could have the same one.
const OLD: i64 = 2;
const LAST_CHANGE: &str = "show last-change";

impl Reads {
    fn sync(&mut self, g: &Gens) {
        if self.clock != g.clock {
            self.clock = g.clock;
            self.change = None;
        }
        // Only ndm's config changes settings; a link also changes the interface list.
        let links = self.other == g.other;
        let gate = !self.dateless;
        if self.status != g.status {
            self.entries.retain(|(c, _)| {
                gate && (c.starts_with("show rc ") || links && c == "show interface")
            });
            for (c, _) in &self.entries {
                if !self.suspect.contains(c) {
                    self.suspect.push(c.clone());
                }
            }
        } else if self.config != g.config {
            self.entries.retain(|(c, _)| {
                sticky(c) || gate && (config_only(c) || links && c == "show interface")
            });
            for (c, _) in &self.entries {
                if !sticky(c) && !self.suspect.contains(c) {
                    self.suspect.push(c.clone());
                }
            }
        } else if self.at != g.at {
            self.entries.retain(|(c, _)| sticky(c) || config_only(c));
        }
        (self.at, self.config, self.status, self.other) = (g.at, g.config, g.status, g.other);
        let entries = &self.entries;
        self.suspect.retain(|s| entries.iter().any(|(c, _)| c == s));
    }

    fn find(&self, cmd: &str) -> Option<(String, bool)> {
        let (_, text) = self.entries.iter().find(|(c, _)| c == cmd)?;
        Some((text.clone(), self.suspect.iter().any(|s| s == cmd)))
    }

    // Takes ndm's date, asked at wall clock `asked` under generations `g`. False when an event
    // came in meanwhile: the reply may predate it.
    fn settle(&mut self, reply: Result<Option<i64>, ()>, asked: i64, g: &Gens) -> bool {
        if self.config != g.config || self.status != g.status {
            return false;
        }
        let suspect = std::mem::take(&mut self.suspect);
        if let Ok(Some(date)) = reply {
            self.unanswered = 0;
            if self.change != Some((date, true)) {
                self.entries.retain(|(c, _)| !stands_on_date(c));
                self.change = Some((date, asked.saturating_sub(date) >= OLD));
            }
        } else {
            self.entries.retain(|(c, _)| !suspect.contains(c));
            self.change = None;
            self.unanswered = self.unanswered.saturating_add(1);
            self.dateless = reply.is_ok() || self.unanswered >= UNANSWERED_MAX;
        }
        true
    }
}

struct Gens {
    at: usize,
    config: usize,
    status: usize,
    other: usize,
    clock: usize,
}

impl Gens {
    fn now() -> Self {
        Self {
            at: events::generation(events::GEN_ANY),
            config: events::generation(events::GEN_CONFIG),
            status: events::generation(events::GEN_STATUS),
            other: events::generation(events::GEN_OTHER),
            clock: events::generation(events::GEN_CLOCK),
        }
    }
}

fn last_change(reply: &str) -> Option<i64> {
    let reply = crate::clean(reply);
    let date = reply
        .lines()
        .find_map(|l| l.trim().strip_prefix("date: "))?;
    ermine_core::date::parse_rfc1123(date.trim())
}

#[cfg(not(test))]
fn wall() -> i64 {
    i64::try_from(ermine_core::date::unix_secs(std::time::SystemTime::now())).unwrap_or(i64::MAX)
}

#[cfg(test)]
fn wall() -> i64 {
    WALL.get()
}

#[cfg(not(test))]
static READS: std::sync::LazyLock<std::sync::Mutex<Reads>> =
    std::sync::LazyLock::new(std::sync::Mutex::default);

#[cfg(not(test))]
fn with<T>(f: impl FnOnce(&mut Reads) -> T) -> T {
    f(&mut ermine_core::small::lock(&READS))
}

// Off unless a test turns it on: fakes change ndm without events.
#[cfg(test)]
thread_local! {
    static READS: std::cell::RefCell<Reads> = std::cell::RefCell::new(Reads::default());
    static ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static WALL: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
    static EVENT_DURING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn with<T>(f: impl FnOnce(&mut Reads) -> T) -> T {
    READS.with(|r| {
        let mut r = r.borrow_mut();
        if !ON.get() {
            r.entries.clear();
        }
        f(&mut r)
    })
}

#[cfg(test)]
pub(crate) fn enable() {
    ON.set(true);
}

fn shows_interfaces(cmd: &str) -> bool {
    cmd == "show interface" || cmd.starts_with("show interface ")
}

fn sticky(cmd: &str) -> bool {
    cmd.strip_prefix("show rc interface ")
        .is_some_and(|name| !name.contains(' '))
}

fn config_only(cmd: &str) -> bool {
    matches!(
        cmd,
        "show rc dns-proxy" | "show rc ip hotspot" | "show rc ip policy"
    )
}

fn reads_config(cmd: &str, name: &str) -> bool {
    cmd.strip_prefix("show rc interface ")
        .and_then(|rest| rest.strip_prefix(name))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

pub(crate) fn fresh(cmd: &str) {
    with(|r| r.entries.retain(|(c, _)| c != cmd));
}

/// Drops the reads `cmd` may change. An `OpkgTun` write keeps `show interface`: its readers skip
/// `OpkgTun`.
pub(crate) fn forget(cmd: &str) {
    with(|r| {
        r.writes += 1;
        drop_for(r, cmd);
    });
}

fn drop_for(r: &mut Reads, cmd: &str) {
    let cmd = cmd.strip_prefix("no ").unwrap_or(cmd);
    let name = cmd
        .strip_prefix("interface ")
        .and_then(|rest| rest.split_whitespace().next());
    match name {
        Some(name) => {
            let tunnel = name.starts_with("OpkgTun");
            r.entries.retain(|(c, _)| {
                !reads_config(c, name)
                    && c != "show running-config"
                    && (tunnel || !shows_interfaces(c))
            });
        }
        None => r.entries.retain(|(c, _)| shows_interfaces(c) || sticky(c)),
    }
}

pub(crate) fn write(
    cmd: &str,
    run: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    if crate::helper::tailnet_first_args(cmd).is_some() {
        return run();
    }
    // Twice: a read between the two may or may not show the change.
    forget(cmd);
    let result = run();
    forget(cmd);
    result
}

pub(crate) struct Memo<'a>(pub &'a mut dyn Runner);

impl Runner for Memo<'_> {
    fn tunnel_gone(&mut self) -> Result<bool, String> {
        self.0.tunnel_gone()
    }
    fn run(&mut self, cmd: &str) -> Result<String, String> {
        if !cmd.starts_with("show ") {
            return write(cmd, || self.0.run(cmd));
        }
        let gens = Gens::now();
        let (at, config, status) = (gens.at, gens.config, gens.status);
        let mut since = 0;
        let mut hit = with(|r| {
            since = r.writes;
            r.sync(&gens);
            r.find(cmd)
        });
        if matches!(hit, Some((_, true))) {
            let asked = wall();
            let reply = self
                .0
                .run(LAST_CHANGE)
                .map(|t| last_change(&t))
                .map_err(drop);
            hit = with(|r| r.settle(reply, asked, &gens).then(|| r.find(cmd)).flatten());
        }
        if let Some((text, _)) = hit {
            return Ok(text);
        }
        let text = self.0.run(cmd)?;
        with(|r| {
            let current = if sticky(cmd) {
                events::generation(events::GEN_STATUS) == status && r.status == status
            } else if config_only(cmd) {
                r.config == config && events::generation(events::GEN_CONFIG) == config
            } else {
                r.at == at && events::generation(events::GEN_ANY) == at
            };
            if current && r.writes == since && !r.entries.iter().any(|(c, _)| c == cmd) {
                r.suspect.retain(|s| s != cmd);
                r.entries.push((cmd.to_owned(), text.clone()));
            }
        });
        Ok(text)
    }
    fn proxy_conf(&mut self) -> Option<String> {
        self.0.proxy_conf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Log(Vec<String>);
    impl Runner for Log {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            self.0.push(cmd.to_owned());
            Ok(format!("{} {cmd}", self.0.len()))
        }
    }

    #[test]
    fn a_link_or_wan_event_keeps_ndm_settings() {
        enable();
        let mut ndm = Log(Vec::new());
        let reads = [
            "show interface",
            "show rc dns-proxy",
            "show rc ip hotspot",
            "show rc ip policy",
        ];
        for cmd in reads {
            Memo(&mut ndm).run(cmd).unwrap();
        }
        ndm.0.clear();
        events::raise(events::WAN | events::LINK);
        for cmd in reads {
            Memo(&mut ndm).run(cmd).unwrap();
        }
        assert_eq!(ndm.0, ["show interface"]);
        ndm.0.clear();
        events::raise(events::NETFILTER);
        for cmd in reads {
            Memo(&mut ndm).run(cmd).unwrap();
        }
        assert_eq!(ndm.0[0], LAST_CHANGE);
        assert_eq!(ndm.0[1..], reads);
        ndm.0.clear();
        events::raise(events::NETFILTER);
        for cmd in reads {
            Memo(&mut ndm).run(cmd).unwrap();
        }
        assert_eq!(ndm.0, reads);
    }

    const DATE: i64 = 1_794_690_336;

    struct Dated(i64, Vec<String>);
    impl Runner for Dated {
        fn tunnel_gone(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            self.1.push(cmd.to_owned());
            if cmd == LAST_CHANGE && EVENT_DURING.replace(false) {
                events::raise(events::NETFILTER);
                with(|r| r.sync(&Gens::now()));
            }
            if cmd == LAST_CHANGE {
                let fixture = include_str!("../fixtures/show-last-change.txt");
                let t = self.0.rem_euclid(86_400);
                let text = format!(
                    "Sat, 14 Nov 2026 {:02}:{:02}:{:02} GMT",
                    t / 3600,
                    t / 60 % 60,
                    t % 60
                );
                if self.0 == i64::MIN {
                    return Err("ndm did not answer in 5 s".into());
                }
                let key = if self.0 < 0 { "date: " } else { "no such text" };
                return Ok(fixture
                    .replace("Sat, 14 Nov 2026 21:05:36 GMT", &text)
                    .replace(key, "then: "));
            }
            Ok(cmd.to_owned())
        }
    }
    const READS: [&str; 4] = [
        "show interface",
        "show rc dns-proxy",
        "show rc ip hotspot",
        "show rc ip policy",
    ];
    fn round(ndm: &mut Dated) -> Vec<String> {
        ndm.1.clear();
        for cmd in READS {
            Memo(ndm).run(cmd).unwrap();
        }
        std::mem::take(&mut ndm.1)
    }
    fn dated(wall: i64) -> Dated {
        enable();
        WALL.set(wall);
        let mut ndm = Dated(DATE, Vec::new());
        assert_eq!(round(&mut ndm), READS);
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm).len(), 1 + READS.len());
        ndm
    }

    #[test]
    fn last_change_parses() {
        let fixture = include_str!("../fixtures/show-last-change.txt");
        assert_eq!(last_change(fixture), Some(DATE));
        assert_eq!(
            ermine_core::date::parse_rfc3339("2026-11-14T21:05:36Z"),
            Some((DATE, 0))
        );
        assert_eq!(
            last_change("  date: Sat, 14 Nov 2026 21:05:36 GMT\n  agent: cli\n"),
            Some(DATE)
        );
        assert_eq!(last_change("  agent: cli\n"), None);
        assert_eq!(last_change("  date: yesterday\n"), None);
    }

    #[test]
    fn a_netfilter_event_without_a_config_change_costs_one_read() {
        let mut ndm = dated(DATE + 60);
        for _ in 0..3 {
            events::raise(events::NETFILTER);
            events::raise(events::NDNPROXY);
            assert_eq!(round(&mut ndm), [LAST_CHANGE]);
        }
        assert_eq!(round(&mut ndm), Vec::<String>::new());
        events::raise(events::NETFILTER | events::LINK);
        assert_eq!(round(&mut ndm), ["show interface", LAST_CHANGE]);
        events::raise(events::LINK);
        assert_eq!(round(&mut ndm), ["show interface"]);
    }

    #[test]
    fn a_date_that_moved_drops_interface_configs_too() {
        let mut ndm = dated(DATE + 60);
        let sticky = "show rc interface OpkgTun3";
        Memo(&mut ndm).run(sticky).unwrap();
        ndm.0 = DATE + 100;
        WALL.set(DATE + 200);
        events::raise(events::NETFILTER);
        round(&mut ndm);
        ndm.1.clear();
        Memo(&mut ndm).run(sticky).unwrap();
        assert_eq!(ndm.1, [sticky]);
        events::raise(events::STATUS);
        ndm.1.clear();
        Memo(&mut ndm).run(sticky).unwrap();
        assert_eq!(ndm.1, [LAST_CHANGE]);
        ndm.0 = -1;
        events::raise(events::NETFILTER);
        round(&mut ndm);
        ndm.1.clear();
        Memo(&mut ndm).run(sticky).unwrap();
        assert_eq!(ndm.1, [""; 0]);
    }

    #[test]
    fn an_event_during_the_date_read_is_not_settled_by_it() {
        let mut ndm = dated(DATE + 60);
        events::raise(events::NETFILTER);
        EVENT_DURING.set(true);
        ndm.1.clear();
        Memo(&mut ndm).run("show rc dns-proxy").unwrap();
        assert_eq!(ndm.1, [LAST_CHANGE, "show rc dns-proxy"]);
        assert_eq!(round(&mut ndm), [LAST_CHANGE]);
        assert_eq!(round(&mut ndm), [""; 0]);
    }

    // Asked 1 s after the date, answered 4 s later: a change may still carry that date.
    #[test]
    fn the_date_is_judged_by_when_it_was_asked() {
        enable();
        WALL.set(DATE + 1);
        let mut inner = Dated(DATE, Vec::new());
        let mut ndm = crate::Script(|cmd| {
            let out = inner.run(cmd);
            if cmd == LAST_CHANGE {
                WALL.set(WALL.get() + 4);
            }
            out
        });
        for _ in 0..2 {
            events::raise(events::NETFILTER);
            for cmd in READS {
                Memo(&mut ndm).run(cmd).unwrap();
            }
        }
        let dates = inner.1.iter().filter(|c| *c == LAST_CHANGE).count();
        assert_eq!(inner.1.len() - dates, 2 * READS.len());
    }

    #[test]
    fn status_with_nothing_changed_costs_one_read() {
        let mut ndm = dated(DATE + 60);
        let ask = |ndm: &mut Dated| {
            ndm.1.clear();
            for cmd in READS
                .iter()
                .chain(&["show rc interface OpkgTun3", "show ip name-server"])
            {
                Memo(ndm).run(cmd).unwrap();
            }
            std::mem::take(&mut ndm.1)
        };
        assert_eq!(ask(&mut ndm).len(), 2);
        for _ in 0..2 {
            events::raise(events::STATUS);
            assert_eq!(ask(&mut ndm), [LAST_CHANGE, "show ip name-server"]);
        }
        ndm.0 = DATE + 30;
        events::raise(events::STATUS);
        assert_eq!(ask(&mut ndm).len(), 3 + READS.len());
    }

    #[test]
    fn a_moved_date_reads_again() {
        let mut ndm = dated(DATE + 60);
        ndm.0 = DATE + 30;
        events::raise(events::NETFILTER);
        let mut all = vec![LAST_CHANGE];
        all.extend(READS);
        assert_eq!(round(&mut ndm), all);
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm), [LAST_CHANGE]);
        events::raise(events::TIME);
        events::raise(events::NETFILTER);
        let mut asked = round(&mut ndm);
        asked.sort_unstable();
        all.sort_unstable();
        assert_eq!(asked, all);
        let sorted = all;
        ndm.0 = i64::MIN;
        for _ in 0..UNANSWERED_MAX {
            events::raise(events::NETFILTER);
            let mut asked = round(&mut ndm);
            asked.sort_unstable();
            assert_eq!(asked, sorted);
        }
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm), READS);
    }

    #[test]
    fn a_reply_without_a_date_ends_the_asking() {
        let mut ndm = dated(DATE + 60);
        let all = [&[LAST_CHANGE][..], &READS[..]].concat();
        ndm.0 = i64::MIN;
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm), all);
        ndm.0 = DATE;
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm), all);
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm), [LAST_CHANGE]);
        ndm.0 = -1;
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm), all);
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm), READS);
    }

    #[test]
    fn a_change_in_the_same_second_is_not_trusted() {
        let mut ndm = dated(DATE + 1);
        let mut all = vec![LAST_CHANGE];
        all.extend(READS);
        WALL.set(DATE + 5);
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm), all);
        events::raise(events::NETFILTER);
        assert_eq!(round(&mut ndm), [LAST_CHANGE]);
    }

    #[test]
    fn reads_are_shared_until_an_event_or_a_write() {
        enable();
        let mut ndm = Log(Vec::new());
        let reads = [
            "show interface",
            "show rc interface OpkgTun3",
            "show rc interface OpkgTun3 ip access-group",
            "show rc dns-proxy",
        ];
        for _ in 0..3 {
            for cmd in reads {
                Memo(&mut ndm).run(cmd).unwrap();
            }
        }
        assert_eq!(ndm.0, reads);
        ndm.0.clear();
        Memo(&mut ndm).run("interface OpkgTun3 up").unwrap();
        for cmd in reads {
            Memo(&mut ndm).run(cmd).unwrap();
        }
        assert_eq!(
            ndm.0,
            [
                "interface OpkgTun3 up",
                "show rc interface OpkgTun3",
                "show rc interface OpkgTun3 ip access-group"
            ]
        );
        ndm.0.clear();
        forget("ip policy Ta permit global OpkgTun3");
        for cmd in reads {
            Memo(&mut ndm).run(cmd).unwrap();
        }
        assert_eq!(
            ndm.0,
            [
                "show rc interface OpkgTun3 ip access-group",
                "show rc dns-proxy"
            ]
        );
        ndm.0.clear();
        forget("interface Bridge0 ip name-servers");
        for cmd in reads {
            Memo(&mut ndm).run(cmd).unwrap();
        }
        assert_eq!(ndm.0, ["show interface"]);
        ndm.0.clear();
        let first = "ermine tailnet-first opkgtun0 100.64.0.1";
        Memo(&mut ndm).run(first).unwrap();
        for cmd in reads {
            Memo(&mut ndm).run(cmd).unwrap();
        }
        assert_eq!(ndm.0, [first]);
        ndm.0.clear();
        events::raise(events::WAN | events::LINK | events::NETFILTER);
        for _ in 0..2 {
            for cmd in reads {
                Memo(&mut ndm).run(cmd).unwrap();
            }
        }
        assert_eq!(
            ndm.0,
            [
                "show interface",
                "show rc interface OpkgTun3 ip access-group",
                LAST_CHANGE,
                "show rc dns-proxy"
            ]
        );
        ndm.0.clear();
        fresh("show rc interface OpkgTun3");
        for cmd in reads {
            Memo(&mut ndm).run(cmd).unwrap();
        }
        assert_eq!(ndm.0, ["show rc interface OpkgTun3"]);
        ndm.0.clear();
        events::raise(events::STATUS);
        for _ in 0..2 {
            for cmd in reads {
                Memo(&mut ndm).run(cmd).unwrap();
            }
        }
        ndm.0.retain(|c| c != LAST_CHANGE);
        assert_eq!(ndm.0, reads);
    }

    #[test]
    fn a_read_that_a_write_overtook_is_not_kept() {
        let mut log = Vec::new();
        let mut ndm = crate::Script(|cmd| {
            if log.is_empty() {
                write("interface OpkgTun9 down", || Err("refused".into())).unwrap_err();
            }
            log.push(cmd.to_owned());
            Ok(String::new())
        });
        enable();
        for _ in 0..3 {
            Memo(&mut ndm).run("show rc interface OpkgTun9").unwrap();
        }
        assert_eq!(log.len(), 2);
    }

    #[test]
    fn a_read_during_a_write_is_not_kept() {
        enable();
        let mut ndm = Log(Vec::new());
        let read = "show rc interface OpkgTun9";
        Memo(&mut ndm).run(read).unwrap();
        write("interface OpkgTun9 down", || {
            Memo(&mut ndm).run(read).unwrap();
            Ok(String::new())
        })
        .unwrap();
        Memo(&mut ndm).run(read).unwrap();
        assert_eq!(ndm.0, [read; 3]);
    }
}
