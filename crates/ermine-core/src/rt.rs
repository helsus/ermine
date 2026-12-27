//! Current-thread tokio runtimes on named threads, with stop and wake bridges from the
//! threaded side. Tasks never resolve names and never block: see clippy.toml.
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::Instant;

#[derive(Default)]
struct StopState {
    set: AtomicBool,
    notify: Notify,
}

#[derive(Clone, Default)]
pub struct Stop(Arc<StopState>);

impl Stop {
    pub fn stop(&self) {
        self.0.set.store(true, Ordering::Release);
        self.0.notify.notify_waiters();
    }

    pub fn is_stopped(&self) -> bool {
        self.0.set.load(Ordering::Acquire)
    }

    pub async fn stopped(&self) {
        let mut notified = std::pin::pin!(self.0.notify.notified());
        // Registered before the flag is read, so a concurrent stop is not missed.
        notified.as_mut().enable();
        if !self.is_stopped() {
            notified.await;
        }
    }
}

pub struct Handle {
    stop: Stop,
    spawner: Spawner,
    thread: Option<JoinHandle<()>>,
}

impl Handle {
    pub fn stop(&self) {
        self.stop.stop();
    }

    pub fn spawner(&self) -> Spawner {
        self.spawner.clone()
    }

    pub fn join(mut self) {
        self.wait();
    }

    fn wait(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Handle")
    }
}

/// Once that runtime is gone, a spawned task is dropped unpolled.
#[derive(Clone)]
pub struct Spawner(tokio::runtime::Handle);

impl Spawner {
    pub fn current() -> Option<Self> {
        tokio::runtime::Handle::try_current().ok().map(Self)
    }

    pub fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        drop(self.0.spawn(task));
    }

    pub fn spawn_into<T: Send + 'static>(
        &self,
        set: &mut tokio::task::JoinSet<T>,
        task: impl Future<Output = T> + Send + 'static,
    ) -> tokio::task::AbortHandle {
        set.spawn_on(task, &self.0)
    }
}

impl std::fmt::Debug for Spawner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Spawner")
    }
}

/// A runtime thread its starter never waits on. Dropping it only asks the root future to return.
pub struct Background {
    stop: Stop,
    exited: tokio::sync::oneshot::Receiver<()>,
}

impl Background {
    pub fn stop(&self) {
        self.stop.stop();
    }

    pub async fn exited(mut self) {
        self.stop();
        let _ = (&mut self.exited).await;
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.stop();
    }
}

impl std::fmt::Debug for Background {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Background")
    }
}

/// Returns at once: `root` learns its runtime from `Spawner::current`. If the runtime cannot be
/// built, `failed` gets the error on the new thread.
pub fn spawn_background<F, Fut, E>(
    name: &str,
    stack: usize,
    root: F,
    failed: E,
) -> io::Result<Background>
where
    F: FnOnce(Stop) -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
    E: FnOnce(io::Error) + Send + 'static,
{
    let stop = Stop::default();
    let (exit, exited) = tokio::sync::oneshot::channel();
    let run = {
        let stop = stop.clone();
        move || {
            let runtime = runtime();
            match runtime {
                Ok(runtime) => {
                    runtime.block_on(root(stop));
                    drop(runtime);
                }
                Err(e) => failed(e),
            }
            let _ = exit.send(());
        }
    };
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(stack)
        .spawn(run)?;
    Ok(Background { stop, exited })
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.stop();
        self.wait();
    }
}

/// The root future returns when its `Stop` fires; the runtime then drops its tasks, closing
/// sockets.
pub fn spawn_thread<F, Fut>(name: &str, stack: usize, root: F) -> io::Result<Handle>
where
    F: FnOnce(Stop) -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    let stop = Stop::default();
    // Slot plus unit channel: a channel of the handle itself costs code size.
    let slot = Arc::new(Mutex::new(None));
    let (built, result) = std::sync::mpsc::sync_channel::<()>(1);
    let run = {
        let stop = stop.clone();
        let slot = Arc::clone(&slot);
        move || {
            // Built here, not by the caller, to keep the caller's heap small.
            let runtime = runtime();
            let (runtime, handle) = match runtime {
                Ok(runtime) => {
                    let handle = runtime.handle().clone();
                    (Some(runtime), Ok(handle))
                }
                Err(e) => (None, Err(e)),
            };
            *crate::small::lock(&slot) = Some(handle);
            drop(built);
            if let Some(runtime) = runtime {
                runtime.block_on(root(stop));
            }
        }
    };
    let thread = std::thread::Builder::new()
        .name(name.into())
        .stack_size(stack)
        .spawn(run)?;
    // Returns when the thread drops its end, the slot filled or not.
    let _ = result.recv();
    let runtime = (crate::small::lock(&slot).take())
        .unwrap_or_else(|| Err(io::Error::other("runtime thread exited")))?;
    Ok(Handle {
        stop,
        spawner: Spawner(runtime),
        thread: Some(thread),
    })
}

struct SignalState(Notify);
impl std::task::Wake for SignalState {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

pub struct Signal(Arc<SignalState>);

impl Signal {
    pub fn new() -> Self {
        Self(Arc::new(SignalState(Notify::new())))
    }

    pub fn waker(&self) -> Waker {
        Waker::from(Arc::clone(&self.0))
    }

    /// Completes once per burst of wakes; re-check what the wake announces after it.
    pub async fn signaled(&self) {
        self.0.0.notified().await;
    }
}

pub async fn connected(stream: std::net::TcpStream) -> io::Result<TcpStream> {
    let stream = TcpStream::from_std(stream)?;
    stream.writable().await?;
    match stream.take_error()? {
        Some(error) => Err(error),
        None => Ok(stream),
    }
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
}

pub fn block_on<F: Future>(future: F) -> io::Result<F::Output> {
    Ok(runtime()?.block_on(future))
}

/// Dropping the future leaves the thread to finish on its own.
pub async fn on_thread<T: Send + 'static>(
    name: &str,
    stack: usize,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(stack)
        .spawn(move || {
            let _ = tx.send(work());
        })?;
    rx.await
        .unwrap_or_else(|_| Err(io::Error::other("worker thread exited")))
}

/// The next address starts when one fails, or after `attempt`, or after 250 ms with a preferred
/// family.
pub async fn connect_any(
    addrs: &[SocketAddr],
    attempt: Duration,
) -> io::Result<(TcpStream, SocketAddr)> {
    async fn dial(addr: SocketAddr, attempt: Duration) -> io::Result<TcpStream> {
        let connect = async { connected(crate::underlay::tcp_connect_policy(addr)?).await };
        tokio::time::timeout(attempt, connect)
            .await
            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "timed out")))
    }
    let order = crate::underlay::dial_order(addrs);
    if order.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            if addrs.is_empty() {
                "no addresses"
            } else {
                "no address of an allowed family"
            },
        ));
    }
    let stagger = crate::underlay::dial_stagger(attempt);
    let mut next = order.into_iter();
    let mut flying = Vec::new();
    let mut last = io::Error::new(io::ErrorKind::TimedOut, "connection timed out");
    let mut start_at = Instant::now();
    loop {
        if Instant::now() >= start_at || flying.is_empty() {
            match next.next() {
                Some(addr) => {
                    flying.push((Box::pin(dial(addr, attempt)), addr));
                    start_at = Instant::now() + stagger;
                    continue;
                }
                None if flying.is_empty() => return Err(last),
                None => start_at = Instant::now() + attempt,
            }
        }
        let mut tick = std::pin::pin!(tokio::time::sleep_until(start_at));
        let event = std::future::poll_fn(|cx| {
            for (i, (dial, _)) in flying.iter_mut().enumerate() {
                if let Poll::Ready(result) = dial.as_mut().poll(cx) {
                    return Poll::Ready(Some((i, result)));
                }
            }
            tick.as_mut().poll(cx).map(|()| None)
        })
        .await;
        match event {
            Some((i, Ok(stream))) => return Ok((stream, flying[i].1)),
            Some((i, Err(error))) => {
                let (_, addr) = flying.remove(i);
                last = io::Error::new(error.kind(), format!("{addr}: {error}"));
                start_at = Instant::now();
            }
            None => (),
        }
    }
}

pub fn spawn(task: impl Future<Output = ()> + Send + 'static) {
    drop(tokio::spawn(task));
}

pub fn channel<T>(bound: usize) -> (Sender<T>, Receiver<T>) {
    let (tx, rx) = std::sync::mpsc::sync_channel(bound);
    let signal = Signal::new();
    let sender = Sender {
        tx: Some(tx),
        wake: signal.waker(),
    };
    (sender, Receiver { rx, signal })
}

pub struct Sender<T> {
    tx: Option<SyncSender<T>>,
    wake: Waker,
}

impl<T> Sender<T> {
    /// Gives `value` back when the channel is full or the receiver is gone.
    pub fn try_send(&self, value: T) -> Result<(), T> {
        let Some(tx) = &self.tx else {
            return Err(value);
        };
        match tx.try_send(value) {
            Ok(()) => {
                self.wake.wake_by_ref();
                Ok(())
            }
            Err(TrySendError::Full(value) | TrySendError::Disconnected(value)) => Err(value),
        }
    }

    pub fn wake(&self) {
        self.wake.wake_by_ref();
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        // Disconnected before the wake, so the task sees the end.
        drop(self.tx.take());
        self.wake.wake_by_ref();
    }
}

impl<T> std::fmt::Debug for Sender<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sender")
    }
}

pub struct Receiver<T> {
    rx: std::sync::mpsc::Receiver<T>,
    signal: Signal,
}

impl<T> Receiver<T> {
    pub async fn recv(&mut self) -> Option<T> {
        loop {
            match self.rx.try_recv() {
                Ok(value) => return Some(value),
                Err(TryRecvError::Disconnected) => return None,
                Err(TryRecvError::Empty) => self.signal.signaled().await,
            }
        }
    }

    pub async fn woken(&mut self) {
        self.signal.signaled().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;
    use std::time::Instant;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
    const PROMPT: Duration = Duration::from_secs(10);

    #[test]
    fn stop_ends_the_root_and_drops_spawned_tasks() -> Result<()> {
        struct Dropped(std::sync::mpsc::SyncSender<()>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                let _ = self.0.try_send(());
            }
        }
        let (tx, dropped) = sync_channel(1);
        let (up, running) = sync_channel(1);
        let handle = spawn_thread("er-test-rt", 128 * 1024, move |stop| async move {
            // Owned by the task from its creation: it may be dropped before its first poll.
            let held = Dropped(tx);
            tokio::spawn(async move {
                let _held = held;
                std::future::pending::<()>().await;
            });
            assert_eq!(std::thread::current().name(), Some("er-test-rt"));
            let _ = up.send(());
            stop.stopped().await;
        })?;
        running.recv_timeout(PROMPT)?;
        let start = Instant::now();
        handle.stop();
        handle.join();
        dropped.recv_timeout(PROMPT)?;
        assert!(start.elapsed() < PROMPT);
        Ok(())
    }

    #[test]
    fn a_spawner_runs_tasks_on_the_runtime_thread_until_it_is_gone() -> Result<()> {
        let (tx, ran) = sync_channel(2);
        let handle = spawn_thread("er-test-rt", 128 * 1024, |stop| async move {
            stop.stopped().await;
        })?;
        let spawner = handle.spawner();
        let on = tx.clone();
        spawner.spawn(async move {
            let _ = on.send(std::thread::current().name().map(str::to_owned));
        });
        assert_eq!(ran.recv_timeout(PROMPT)?.as_deref(), Some("er-test-rt"));
        handle.stop();
        handle.join();
        spawner.spawn(async move {
            let _ = tx.send(None);
        });
        assert!(ran.recv_timeout(PROMPT).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn a_background_thread_hands_on_its_runtime_and_exits_unjoined() -> Result<()> {
        let (tx, mut ready) = tokio::sync::mpsc::channel(1);
        let thread = spawn_background(
            "er-test-bg",
            128 * 1024,
            move |stop| async move {
                let _ = tx.send(Spawner::current()).await;
                stop.stopped().await;
            },
            |_| {},
        )?;
        let spawner = ready.recv().await.flatten().ok_or("no runtime")?;
        let mut set = tokio::task::JoinSet::new();
        spawner.spawn_into(&mut set, async {
            std::thread::current().name().map(str::to_owned)
        });
        let name = set.join_next().await.ok_or("no task")??;
        assert_eq!(name.as_deref(), Some("er-test-bg"));
        let held = Arc::new(());
        let task = Arc::clone(&held);
        spawner.spawn(async move {
            std::future::pending::<()>().await;
            drop(task);
        });
        tokio::time::timeout(PROMPT, thread.exited()).await?;
        assert_eq!(Arc::strong_count(&held), 1);
        assert!(Spawner::current().is_some());
        Ok(())
    }

    #[test]
    fn a_root_that_returns_by_itself_joins() -> Result<()> {
        spawn_thread("er-test-rt", 128 * 1024, |_| async {})?.join();
        drop(spawn_thread("er-test-rt", 128 * 1024, |stop| async move {
            stop.stopped().await;
            assert!(stop.is_stopped());
        })?);
        Ok(())
    }

    #[test]
    fn a_signal_bridges_a_thread_and_coalesces() -> Result<()> {
        let signal = Signal::new();
        let waker = signal.waker();
        let (seen, results) = sync_channel(4);
        let (go, gate) = sync_channel::<()>(1);
        waker.wake_by_ref();
        waker.wake_by_ref();
        let handle = spawn_thread("er-test-rt", 128 * 1024, move |stop| async move {
            signal.signaled().await;
            let _ = seen.send(1);
            let _ = gate.recv_timeout(PROMPT);
            signal.signaled().await;
            let _ = seen.send(2);
            tokio::select! {
                () = signal.signaled() => { let _ = seen.send(3); }
                () = stop.stopped() => (),
            }
        })?;
        assert_eq!(results.recv_timeout(PROMPT)?, 1);
        waker.wake_by_ref();
        go.send(())?;
        assert_eq!(results.recv_timeout(PROMPT)?, 2);
        assert!(results.recv_timeout(Duration::from_millis(50)).is_err());
        waker.wake();
        assert_eq!(results.recv_timeout(PROMPT)?, 3);
        drop(handle);
        Ok(())
    }

    #[test]
    fn a_channel_delivers_wakes_and_ends_with_its_sender() -> Result<()> {
        let (tx, mut rx) = channel::<u8>(1);
        let (seen, results) = sync_channel(4);
        assert_eq!(tx.try_send(1), Ok(()));
        assert_eq!(tx.try_send(2), Err(2));
        let handle = spawn_thread("er-test-rt", 128 * 1024, move |_| async move {
            let _ = seen.send(rx.recv().await);
            rx.woken().await;
            let _ = seen.send(Some(0));
            let _ = seen.send(rx.recv().await);
            let _ = seen.send(rx.recv().await);
        })?;
        assert_eq!(results.recv_timeout(PROMPT)?, Some(1));
        tx.wake();
        assert_eq!(results.recv_timeout(PROMPT)?, Some(0));
        assert_eq!(tx.try_send(3), Ok(()));
        assert_eq!(results.recv_timeout(PROMPT)?, Some(3));
        drop(tx);
        assert_eq!(results.recv_timeout(PROMPT)?, None);
        handle.join();
        Ok(())
    }

    #[test]
    fn connected_finishes_or_fails_a_begun_connect() -> Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let closed = {
            let unused = std::net::TcpListener::bind("127.0.0.1:0")?;
            unused.local_addr()?
        };
        let (tx, results) = sync_channel(2);
        let handle = spawn_thread("er-test-rt", 128 * 1024, move |_| async move {
            for addr in [addr, closed] {
                let result = match crate::underlay::tcp_connect(addr) {
                    Ok(stream) => connected(stream).await,
                    Err(error) => Err(error),
                };
                let _ = tx.send(result.map(|s| s.peer_addr().ok()));
            }
        })?;
        assert_eq!(results.recv_timeout(PROMPT)??, Some(addr));
        let refused = results.recv_timeout(PROMPT)?;
        // qemu-user passes SO_ERROR through untranslated, and MIPS errno numbers differ.
        let refused_kind = cfg!(target_arch = "mips")
            || matches!(&refused, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused);
        assert!(refused.is_err() && refused_kind, "{refused:?}");
        handle.join();
        Ok(())
    }

    #[test]
    fn connect_any_skips_a_refused_address() -> Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let closed = {
            let unused = std::net::TcpListener::bind("127.0.0.1:0")?;
            unused.local_addr()?
        };
        let (tx, results) = sync_channel(2);
        let handle = spawn_thread("er-test-rt", 128 * 1024, move |_| async move {
            let attempt = Duration::from_secs(1);
            let reached = connect_any(&[closed, addr], attempt).await;
            let _ = tx.send(reached.map(|(_, a)| a));
            let _ = tx.send(connect_any(&[], attempt).await.map(|(_, a)| a));
        })?;
        assert_eq!(results.recv_timeout(PROMPT)??, addr);
        assert!(results.recv_timeout(PROMPT)?.is_err());
        handle.join();
        Ok(())
    }
}
