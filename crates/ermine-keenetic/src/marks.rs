//! Who set the `up` of each ndm interface: `<interface><TAB><mark>` lines on tmpfs. A reboot
//! clears them, so flash keeps only `seen` (marked in an earlier boot) and `set`.
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::Init;

static LOCK: Mutex<()> = Mutex::new(());
// Without a runtime directory, the marks last for this run.
static RAM: Mutex<Vec<(String, Init)>> = Mutex::new(Vec::new());
const LIMIT: usize = 4096;

#[derive(Clone, Debug, Default)]
pub(crate) struct Marks(Option<PathBuf>);

impl Marks {
    pub(crate) fn of(state: &Path) -> Self {
        Self(ermine_core::persist::runtime_file(state, "init"))
    }

    #[cfg(test)]
    pub(crate) fn at(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn read(&self) -> Vec<(String, Init)> {
        let Some(path) = &self.0 else {
            return crate::lock(&RAM).clone();
        };
        let bytes = ermine_core::persist::read_runtime(path, LIMIT).unwrap_or_default();
        String::from_utf8_lossy(&bytes)
            .lines()
            .filter_map(|line| {
                let (iface, mark) = line.split_once('\t')?;
                Some((iface.to_owned(), Init::parse(mark)))
            })
            .collect()
    }

    pub(crate) fn get(&self, iface: &str) -> Option<Init> {
        let _held = crate::lock(&LOCK);
        self.read()
            .into_iter()
            .find_map(|(i, mark)| (i == iface).then_some(mark))
    }

    /// Interfaces made but not set up.
    pub(crate) fn unfinished(&self) -> Vec<String> {
        let _held = crate::lock(&LOCK);
        let marks = self.read().into_iter();
        marks
            .filter_map(|(iface, mark)| (mark == Init::Unknown).then_some(iface))
            .collect()
    }

    pub(crate) fn effective(&self, iface: &str, durable: &Init) -> Init {
        self.get(iface).unwrap_or_else(|| durable.clone())
    }

    pub(crate) fn put(&self, iface: &str, init: &Init) -> std::io::Result<()> {
        let _held = crate::lock(&LOCK);
        let mut marks = self.read();
        marks.retain(|(i, _)| i != iface);
        if *init != Init::Set {
            marks.push((iface.to_owned(), init.clone()));
        }
        let Some(path) = &self.0 else {
            *crate::lock(&RAM) = marks;
            return Ok(());
        };
        let text: String = marks
            .iter()
            .map(|(i, m)| match m {
                Init::Unknown => format!("{i}\tunknown\n"),
                other => format!("{i}\t{}\n", other.field()),
            })
            .collect();
        ermine_core::persist::write_runtime(path, text.as_bytes()).map(drop)
    }
}

/// The durable field after `init`: `set` once reached, `seen` at the first mark, else unchanged.
pub(crate) fn durable(init: &Init, prev: &Init) -> Init {
    match (init, prev) {
        (Init::Set, _) => Init::Set,
        (Init::Seen(_), Init::Unknown) => Init::Seen(String::new()),
        _ => prev.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_live_on_tmpfs_and_flash_keeps_seen_and_set() {
        let dir = ermine_core::testing::TempDir::new("marks").unwrap();
        let path = dir.join("marks");
        let marks = Marks::at(path.clone());
        let seen = |b: &str| Init::Seen(b.to_owned());
        assert_eq!(marks.get("OpkgTun1"), None);
        marks.put("OpkgTun1", &Init::Raising("b1".into())).unwrap();
        marks.put("OpkgTun2", &Init::Unknown).unwrap();
        marks.put("OpkgTun1", &seen("b1")).unwrap();
        assert_eq!(marks.get("OpkgTun1"), Some(seen("b1")));
        assert_eq!(marks.get("OpkgTun2"), Some(Init::Unknown));
        assert_eq!(marks.effective("OpkgTun3", &Init::Set), Init::Set);
        assert_eq!(marks.effective("OpkgTun2", &Init::Set), Init::Unknown);
        marks.put("OpkgTun2", &Init::Set).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "OpkgTun1\tseen:b1\n"
        );
        assert_eq!(durable(&seen("b1"), &Init::Unknown), seen(""));
        assert_eq!(durable(&seen("b2"), &seen("")), seen(""));
        assert_eq!(
            durable(&Init::Raising("b1".into()), &Init::Unknown),
            Init::Unknown
        );
        assert_eq!(durable(&Init::Unknown, &Init::Set), Init::Set);
        assert_eq!(durable(&Init::Set, &seen("")), Init::Set);
        assert_eq!(Init::parse("seen"), seen(""));
        assert_eq!(seen("").field(), "seen");
    }
}
