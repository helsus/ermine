//! Coherent underlay selection and policy acknowledgment.
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use crate::settings::{Selection, UnderlayFamily};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Pending,
    Applied(bool),
    Halted,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    phase: Phase,
    pub(crate) socket_version: u32,
    pub(crate) revision: u32,
    remote_revision: Option<u32>,
    index: u32,
    device: String,
    carries: [bool; 2],
    pub(crate) view: Option<Selection>,
    pub(crate) family: UnderlayFamily,
    bind: bool,
    pub(crate) pins: [u32; 2],
    pub(crate) generation: u32,
}
impl Default for Snapshot {
    fn default() -> Self {
        Self {
            phase: Phase::Pending,
            socket_version: 1,
            revision: 0,
            remote_revision: None,
            index: 0,
            device: String::new(),
            carries: [true; 2],
            view: None,
            family: UnderlayFamily::Any,
            bind: false,
            pins: [0; 2],
            generation: 0,
        }
    }
}
impl Snapshot {
    pub fn remote_revision(&self) -> Option<u32> {
        self.remote_revision
    }
    pub fn pins(&self) -> [u32; 2] {
        self.pins
    }
    pub fn revision(&self) -> u32 {
        self.revision
    }
    pub fn active(&self) -> bool {
        self.phase != Phase::Halted
    }
    pub fn confirmed(&self) -> bool {
        matches!(self.phase, Phase::Applied(_))
    }
    pub fn steer(&self) -> u32 {
        if self.active() { self.index } else { u32::MAX }
    }
    pub fn blocked(&self) -> bool {
        self.steer() == u32::MAX
    }
    pub fn applied(&self) -> u32 {
        if self.confirmed() { self.steer() } else { 0 }
    }
    pub(crate) fn restricted_target(&self) -> &str {
        if self.active() { &self.device } else { "lo" }
    }
    pub fn binding(&self) -> &str {
        if self.phase == Phase::Applied(false) {
            ""
        } else {
            self.restricted_target()
        }
    }
    pub fn allows(&self, v6: bool) -> bool {
        self.family.allows(v6) && (!self.active() || self.carries[usize::from(v6)])
    }
    pub fn endpoint_allowed(&self, index: u32, v6: bool) -> bool {
        !self.blocked()
            && self.family.allows(v6)
            && self.view.as_ref().is_none_or(|s| {
                !s.denied.iter().any(|d| d.0 == index)
                    && s.endpoints.as_ref().is_none_or(|e| e.contains(&index))
            })
    }
    fn pending(&mut self) -> bool {
        if !self.active() {
            return false;
        }
        if let (Some(revision), Some(generation)) =
            (self.revision.checked_add(1), self.generation.checked_add(1))
        {
            (self.revision, self.generation) = (revision, generation);
            self.phase = Phase::Pending;
            true
        } else {
            self.phase = Phase::Halted;
            false
        }
    }
    fn commit(&mut self, captured: &Self) -> bool {
        if self.phase != Phase::Pending || captured.revision != self.revision {
            return false;
        }
        self.phase = Phase::Applied(captured.bind);
        true
    }
    fn select(&mut self, selection: Selection) -> bool {
        if !self.active() {
            return false;
        }
        if let Some(view) = &mut self.view {
            view.unused.clone_from(&selection.unused);
            if *view == selection {
                return false;
            }
        }
        let selected = selection.selected.as_ref().filter(|s| {
            s.ifindex != 0
                && s.ifindex != u32::MAX
                && !s.name.is_empty()
                && s.name.len() < 16
                && s.name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        });
        self.carries = [true; 2];
        (self.index, self.device) = match selected {
            _ if selection.blocked => (u32::MAX, "lo".into()),
            Some(s) => {
                if s.usable && (s.v4 || s.v6) {
                    self.carries = [s.v4, s.v6];
                }
                (s.ifindex, s.name.clone())
            }
            None if selection.selected.is_some() || !selection.listed.is_empty() => {
                (u32::MAX, "lo".into())
            }
            None => (0, String::new()),
        };
        self.view = Some(selection);
        self.pending();
        true
    }
}

#[derive(Debug)]
struct PathState {
    current: AtomicBool,
    retired: tokio::sync::Notify,
}
impl PathState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            current: AtomicBool::new(true),
            retired: tokio::sync::Notify::new(),
        })
    }
    fn retire(&self) {
        self.current.store(false, Ordering::Release);
        self.retired.notify_waiters();
    }
}

#[derive(Clone, Debug)]
pub struct UnderlayId(Arc<PathState>);
impl UnderlayId {
    pub fn is_current(&self) -> bool {
        self.0.current.load(Ordering::Acquire)
    }
    pub async fn retired(&self) {
        loop {
            let mut notified = std::pin::pin!(self.0.retired.notified());
            notified.as_mut().enable();
            if !self.is_current() {
                return;
            }
            notified.await;
        }
    }
}
static SOCKET_VERSION: AtomicU32 = AtomicU32::new(1);
/// A send checks this once per syscall; zero and exhaustion never authorize sends.
pub fn socket_version() -> u32 {
    SOCKET_VERSION.load(std::sync::atomic::Ordering::Acquire)
}

#[inline]
pub fn socket_version_relaxed() -> u32 {
    SOCKET_VERSION.load(Ordering::Relaxed)
}

struct Published {
    snapshot: Snapshot,
    path: Arc<PathState>,
}
static SNAPSHOT: LazyLock<Mutex<Published>> = LazyLock::new(|| {
    Mutex::new(Published {
        snapshot: Snapshot::default(),
        path: PathState::new(),
    })
});
static ON_MOVE: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();
pub fn on_move(hook: fn()) {
    let _ = ON_MOVE.set(hook);
}
static ON_CHANGE: crate::poll::Hooks = crate::poll::Hooks::new();
pub fn on_change(hook: &crate::poll::Hook) {
    ON_CHANGE.add(hook);
}
fn update<T>(f: impl FnOnce(&mut Snapshot) -> T) -> T {
    let (result, moved, changed) = update_locked(f);
    if moved && let Some(hook) = ON_MOVE.get() {
        hook();
    }
    if changed {
        ON_CHANGE.run();
    }
    result
}
fn update_locked<T>(f: impl FnOnce(&mut Snapshot) -> T) -> (T, bool, bool) {
    let mut published = crate::small::lock(&SNAPSHOT);
    let state = &mut published.snapshot;
    let before = (state.revision, state.generation, state.active());
    let binding = state.binding().to_owned();
    let pins = state.pins;
    let result = f(state);
    let changed =
        before != (state.revision, state.generation, state.active()) || binding != state.binding();
    let notify = changed || pins != state.pins;
    if changed {
        state.socket_version = state.socket_version.saturating_add(1);
        if state.socket_version == u32::MAX {
            state.phase = Phase::Halted;
        }
    }
    let version = state.socket_version;
    let moved = before != (state.revision, state.generation, state.active());
    if moved {
        published.path.retire();
        published.path = PathState::new();
    }
    if changed {
        SOCKET_VERSION.store(version, Ordering::Release);
    }
    (result, moved, notify)
}
pub fn underlay_id() -> UnderlayId {
    UnderlayId(crate::small::lock(&SNAPSHOT).path.clone())
}
pub fn with_snapshot<T>(f: impl FnOnce(&Snapshot) -> T) -> T {
    f(&crate::small::lock(&SNAPSHOT).snapshot)
}
pub fn snapshot() -> Snapshot {
    with_snapshot(Snapshot::clone)
}
pub fn set_selection(selection: Selection) -> bool {
    update(|state| state.select(selection))
}
pub fn commit_routes(captured: &Snapshot, pins: [u32; 2]) -> bool {
    update(|state| {
        state.pins = pins;
        state.commit(captured)
    })
}
pub fn observe_pins(pins: [u32; 2]) {
    update(|state| state.pins = pins);
}
pub fn policy_lost() {
    // The rules go with the process: nothing dials again over a new path.
    if crate::helper::stopping() {
        return;
    }
    update(|state| {
        if state.confirmed() {
            state.pending();
        }
    });
}
pub fn address_lost() {
    update(Snapshot::pending);
}
pub fn set_family(family: UnderlayFamily) {
    update(|state| {
        if state.family != family {
            state.family = family;
            state.pending();
        }
    });
}
pub fn set_bind(bind: bool) {
    update(|state| {
        if state.bind != bind {
            state.bind = bind;
            state.pending();
        }
    });
}
pub fn set_steer(index: u32) -> bool {
    update(|state| {
        if state.steer() == index {
            return false;
        }
        if state.pending() {
            state.index = index;
            state.device = if index == 0 { "" } else { "lo" }.into();
            state.carries = [true; 2];
        }
        true
    })
}
pub fn set_remote(index: u32, revision: u32) -> bool {
    update(|state| state.install_remote(index, revision))
}
impl Snapshot {
    fn install_remote(&mut self, index: u32, revision: u32) -> bool {
        if self.remote_revision.is_some_and(|seen| revision < seen)
            || self.index == index && self.remote_revision == Some(revision)
            || !self.pending()
        {
            return false;
        }
        self.index = index;
        self.remote_revision = Some(revision);
        self.device = if index == 0 { "" } else { "lo" }.into();
        true
    }
}
#[cfg(test)]
pub(crate) fn commit_for_test() -> bool {
    update(|state| state.commit(&state.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retiring_a_path_wakes_its_waiters() -> std::io::Result<()> {
        let state = PathState::new();
        let id = UnderlayId(Arc::clone(&state));
        let waiter = id.clone();
        let woke = crate::rt::block_on(async move {
            let retire = async {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                state.retire();
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = waiter.retired() => true,
                () = retire => false,
                () = tokio::time::sleep(std::time::Duration::from_secs(5)) => false,
            }
        })?;
        assert!(woke && !id.is_current());
        crate::rt::block_on(id.retired())?;
        Ok(())
    }
    use crate::settings::{Selected, Unused};

    fn view(index: u32, name: &str, usable: bool, v4: bool, v6: bool) -> Selection {
        Selection {
            selected: Some(Selected {
                ifindex: index,
                name: name.into(),
                position: 0,
                usable,
                v4,
                v6,
            }),
            ..Selection::default()
        }
    }

    #[test]
    fn returning_to_the_same_interface_does_not_revive_an_old_receipt() {
        let mut state = Snapshot::default();
        state.select(view(3, "eth0", true, true, false));
        let old = state.clone();
        state.select(view(4, "eth1", true, true, false));
        state.select(view(3, "eth0", true, true, false));
        assert!(!state.commit(&old));
        assert!(!state.confirmed());
        assert!(state.commit(&state.clone()));
    }

    #[test]
    fn parent_revisions_cannot_collide_with_local_helper_revisions() {
        let mut state = Snapshot::default();
        state.select(view(3, "eth0", true, true, false));
        let old = state.clone();
        assert!(state.install_remote(4, old.revision));
        assert_eq!(state.remote_revision(), Some(old.revision));
        assert!(!state.commit(&old));
        let captured = state.clone();
        assert!(state.commit(&captured));
        assert!(state.install_remote(3, old.revision + 1));
        assert!(!state.commit(&captured));
        assert!(!state.install_remote(4, old.revision));
        assert_eq!(state.steer(), 3);
    }

    #[test]
    fn incomplete_restricted_observations_cannot_become_automatic() {
        let mut snapshot = Snapshot::default();
        snapshot.select(Selection {
            listed: vec!["eth0".into()],
            ..Selection::default()
        });
        assert!(snapshot.blocked());
        assert!(!snapshot.endpoint_allowed(7, false));
        snapshot.select(Selection {
            blocked: true,
            ..Selection::default()
        });
        assert!(!snapshot.endpoint_allowed(7, true));
    }

    #[test]
    fn stale_policy_cannot_confirm_a_new_selection() {
        let mut state = Snapshot::default();
        let old = state.clone();
        state.select(Selection {
            blocked: true,
            ..Selection::default()
        });
        assert!(!state.commit(&old));
        assert!(!state.confirmed());
        assert_eq!(state.binding(), "lo");
        assert!(state.commit(&state.clone()));
        assert!(state.confirmed());
        state.select(Selection::default());
        assert!(!state.confirmed());
        state.phase = Phase::Halted;
        assert!(!state.select(Selection::default()));
        assert!(!state.active());
    }

    #[test]
    fn standby_diagnostics_preserve_active_path() {
        for confirmed in [false, true] {
            let mut state = Snapshot {
                bind: true,
                ..Snapshot::default()
            };
            let mut selection = view(3, "eth0", true, true, false);
            selection.listed = vec!["eth0".into(), "eth1".into()];
            selection.unused = vec![("eth1".into(), Unused::Standby)];
            assert!(state.select(selection.clone()));
            let captured = state.clone();
            if confirmed {
                assert!(state.commit(&captured));
            }
            for reason in [Unused::NoCarrier, Unused::Standby, Unused::NoCarrier] {
                selection.unused[0].1 = reason;
                assert!(!state.select(selection.clone()));
                assert_eq!(state.view, Some(selection.clone()));
                assert_eq!(state.revision, captured.revision);
                assert_eq!(state.generation, captured.generation);
                assert_eq!(state.confirmed(), confirmed);
                assert_eq!(state.steer(), 3);
                assert_eq!(state.binding(), "eth0");
                assert!(state.allows(false) && !state.allows(true));
            }
            if !confirmed {
                assert!(state.commit(&captured));
            }
        }
    }

    #[test]
    fn every_choice_confirmation_and_loss() {
        for selection in [
            Selection {
                listed: vec!["eth3".into()],
                ..Selection::default()
            },
            Selection::default(),
            view(3, "eth3", true, true, false),
            view(3, "eth3", true, false, true),
            view(3, "eth3", true, true, true),
            view(3, "eth3", false, false, false),
            Selection {
                blocked: true,
                ..Selection::default()
            },
        ] {
            for bind in [false, true] {
                let mut state = Snapshot {
                    bind,
                    ..Snapshot::default()
                };
                state.select(selection.clone());
                let binding = state.binding().to_owned();
                let generation = state.generation;
                assert!(state.commit(&state.clone()));
                assert_eq!(state.binding(), if bind { &binding } else { "" });
                assert_eq!(state.generation, generation);
                assert!(state.pending());
                assert!(!state.confirmed());
                assert_eq!(state.binding(), binding);
            }
        }
    }

    #[test]
    fn selection_validates_devices_and_keeps_family_and_endpoint_rules() {
        for (index, name) in [
            (0, "eth3"),
            (u32::MAX, "eth3"),
            (3, ""),
            (3, "bad/name"),
            (3, "abcdefghijklmnop"),
        ] {
            let mut state = Snapshot::default();
            state.select(view(index, name, true, true, true));
            assert!(state.blocked(), "{index}/{name}");
            assert_eq!(state.binding(), "lo");
        }
        for (usable, v4, v6, allowed) in [
            (true, true, false, [true, false]),
            (true, false, true, [false, true]),
            (true, true, true, [true, true]),
            (true, false, false, [true, true]),
            (false, true, false, [true, true]),
        ] {
            let mut state = Snapshot::default();
            let mut selection = view(3, "eth-3_.", usable, v4, v6);
            selection.endpoints = Some(vec![3, 4]);
            selection.denied = vec![(4, "denied".into(), crate::settings::Unused::Excluded)];
            state.select(selection.clone());
            assert_eq!(state.steer(), 3);
            assert_eq!([state.allows(false), state.allows(true)], allowed);
            assert!(state.endpoint_allowed(3, false));
            assert!(!state.endpoint_allowed(4, false));
            assert!(!state.endpoint_allowed(5, false));
            assert!(!state.select(selection));
            state.family = UnderlayFamily::Ipv6;
            assert!(!state.allows(false));
            assert!(!state.endpoint_allowed(3, false));
            assert!(state.endpoint_allowed(3, true));
        }
    }

    #[test]
    fn exhausted_revisions_and_generations_halt() {
        for (revision, generation) in [(u32::MAX, 0), (0, u32::MAX)] {
            let mut state = Snapshot {
                revision,
                generation,
                ..Snapshot::default()
            };
            assert!(!state.pending());
            assert!(!state.active());
            assert!(state.blocked());
            assert_eq!(state.binding(), "lo");
            assert!(!state.commit(&state.clone()));
            assert!(!state.pending());
        }
    }
}
