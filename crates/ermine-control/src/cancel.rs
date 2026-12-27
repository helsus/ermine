//! Stop and underlay moves for the control session; any thread may signal them.
use ermine_core::rt::Stop;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::watch;

#[derive(Clone, Default)]
pub struct Cancellation(Arc<Shared>);

#[derive(Default)]
struct Shared {
    stop: Stop,
    epoch: watch::Sender<u32>,
    interrupted: AtomicBool,
    retry: watch::Sender<u32>,
}

impl std::fmt::Debug for Cancellation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cancellation")
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl Cancellation {
    pub fn cancel(&self) {
        self.0.stop.stop();
        self.0.epoch.send_modify(|e| *e = e.wrapping_add(1));
    }

    pub fn interrupt(&self) {
        self.0.interrupted.store(true, Ordering::Release);
        self.0.epoch.send_modify(|e| *e = e.wrapping_add(1));
    }

    pub fn retry_now(&self) {
        self.0.retry.send_modify(|e| *e = e.wrapping_add(1));
    }

    pub(super) fn retries(&self) -> u32 {
        *self.0.retry.borrow()
    }

    pub(super) async fn retried(&self, seen: u32) {
        let mut rx = self.0.retry.subscribe();
        let _ = rx.wait_for(|e| *e != seen).await;
    }

    pub(super) fn take_interrupted(&self) -> bool {
        self.0.interrupted.swap(false, Ordering::AcqRel)
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.0.stop.is_stopped()
    }

    pub(super) fn epoch(&self) -> u32 {
        *self.0.epoch.borrow()
    }

    pub(super) async fn ended(&self, epoch: u32) {
        let mut seen = self.0.epoch.subscribe();
        tokio::select! {
            () = self.0.stop.stopped() => (),
            _ = seen.wait_for(|e| *e != epoch) => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn ends(f: impl Future) -> bool {
        tokio::time::timeout(Duration::from_millis(50), f)
            .await
            .is_ok()
    }

    #[test]
    fn interrupt_and_cancel_end_a_wait_and_are_told_apart() {
        let token = Cancellation::default();
        let clone = token.clone();
        ermine_core::testing::block_on(async {
            let epoch = token.epoch();
            assert!(!ends(token.ended(epoch)).await);
            clone.interrupt();
            assert!(ends(token.ended(epoch)).await);
            assert!(token.take_interrupted() && !token.take_interrupted());
            let epoch = token.epoch();
            assert!(!ends(token.ended(epoch)).await);
            assert!(!token.is_cancelled());
            clone.cancel();
            assert!(ends(token.ended(epoch)).await);
            assert!(token.is_cancelled() && !token.take_interrupted());
            let seen = token.retries();
            assert!(!ends(token.retried(seen)).await);
            clone.retry_now();
            assert!(ends(token.retried(seen)).await);
            assert!(ends(token.ended(token.epoch())).await);
        });
    }
}
