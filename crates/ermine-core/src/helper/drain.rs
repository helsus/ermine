//! The helper's end: parent quiescence, joins, then recovery.
use std::io;
use std::thread::JoinHandle;
use std::time::Duration;

pub struct Workers {
    pub active: Vec<JoinHandle<io::Result<()>>>,
    completed: io::Result<()>,
}
impl Workers {
    pub fn new() -> Self {
        Self {
            active: Vec::new(),
            completed: Ok(()),
        }
    }
    pub fn reap(&mut self, all: bool) {
        for worker in self
            .active
            .extract_if(.., |worker| all || worker.is_finished())
        {
            let result = worker
                .join()
                .map_err(|_| io::Error::other("helper worker panicked"))
                .and_then(|r| r);
            if self.completed.is_ok() {
                self.completed = result;
            }
        }
    }
}

/// Only an explicit quiescence request permits recovery before parent death.
/// A worker error does not stop recovery; the recovery error is reported first.
pub fn run(
    parent_gone: impl Fn() -> bool,
    quiesced: bool,
    mut workers: Workers,
    recover: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    while !quiesced && !parent_gone() {
        std::thread::sleep(Duration::from_millis(10));
    }
    super::quiesce();
    workers.reap(true);
    recover().and(workers.completed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;
    struct Parent(Cell<bool>);
    impl Parent {
        fn gone(&self) -> bool {
            self.0.get()
        }
    }
    #[test]
    fn recovery_waits_for_the_parent_to_go() {
        for cleanup_ok in [false, true] {
            let parent = Rc::new(Parent(Cell::new(false)));
            let flip = Flip(Rc::clone(&parent), Cell::new(3));
            let result = run(
                || flip.gone(),
                false,
                Workers::new(),
                || {
                    assert!(parent.0.get());
                    if cleanup_ok {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::PermissionDenied.into())
                    }
                },
            );
            assert_eq!(result.is_ok(), cleanup_ok);
        }
    }
    // Reports the parent gone after a few probes.
    struct Flip(Rc<Parent>, Cell<u8>);
    impl Flip {
        fn gone(&self) -> bool {
            self.1.set(self.1.get().saturating_sub(1));
            if self.1.get() == 0 {
                self.0.0.set(true);
            }
            self.0.0.get()
        }
    }
    #[test]
    fn a_worker_error_still_runs_general_recovery_and_reports_debt() {
        let parent = Rc::new(Parent(Cell::new(true)));
        let worker = std::thread::spawn(|| Err(io::ErrorKind::InvalidData.into()));
        let mut workers = Workers::new();
        workers.active.push(worker);
        let called = Cell::new(false);
        let done = run(
            || parent.gone(),
            false,
            workers,
            || {
                called.set(true);
                Ok(())
            },
        );
        assert!(called.get());
        assert!(done.is_err());
    }

    #[test]
    fn explicit_quiescence_joins_workers_and_recovers_before_parent_death() {
        let parent = Rc::new(Parent(Cell::new(false)));
        let joined = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker = std::sync::Arc::clone(&joined);
        let mut workers = Workers::new();
        workers.active.push(std::thread::spawn(move || {
            worker.store(true, std::sync::atomic::Ordering::Release);
            Ok(())
        }));
        let result = run(
            || parent.gone(),
            true,
            workers,
            || {
                assert!(joined.load(std::sync::atomic::Ordering::Acquire));
                assert!(!parent.gone());
                Ok(())
            },
        );
        assert!(result.is_ok());
    }
}
