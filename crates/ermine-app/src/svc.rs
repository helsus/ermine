//! `er-svc`: the runtime thread for `LocalAPI`, the metrics listener, the `MagicDNS` resolver (its
//! `DoH` connections run on `er-doh`), and netcheck's topology, TCP fallback and port mapping
//! tasks.
use std::io;
use std::sync::Arc;
use std::sync::mpsc::SyncSender;

use ermine_core::rt;
use ermine_disco::netcheck;
use ermine_engine::status::{PingRequest, SharedStatus};

use crate::localapi;

const STACK: usize = 256 * 1024;

/// Starts the runtime; dropping the handle stops and joins it. If the `LocalAPI` socket cannot be
/// bound, this logs it and still runs the tasks.
pub(crate) fn spawn(
    options: &localapi::Options,
    status: SharedStatus,
    pings: SyncSender<PingRequest>,
    tasks: Option<netcheck::Tasks>,
) -> io::Result<rt::Handle> {
    let listener = localapi::listen(options)
        .map_err(|error| tracing::warn!("localapi {}: {error}", options.socket.display()))
        .ok();
    let metrics = options
        .metrics_listen
        .map(|addr| (addr, Arc::clone(&status)));
    let handle = rt::spawn_thread("er-svc", STACK, move |stop| async move {
        if let Some(tasks) = tasks {
            rt::spawn(netcheck::serve(tasks));
        }
        let wanted = rt::Signal::new();
        ermine_net::routing::wake_startup_lookup(wanted.waker());
        rt::spawn(async move {
            let (min, max) = ermine_net::routing::STARTUP_REFRESH;
            ermine_core::resolve::follow(
                ermine_net::routing::startup_lookup,
                ermine_net::routing::startup_found,
                &wanted,
                ermine_core::backoff::Backoff::new(min, max),
            )
            .await;
        });
        if let Some((addr, status)) = metrics {
            rt::spawn(localapi::serve_metrics(addr, status, stop.clone()));
        }
        if let Some(listener) = listener {
            localapi::serve(listener, status, pings, stop.clone()).await;
        }
        // The tasks outlive LocalAPI.
        stop.stopped().await;
    })?;
    ermine_dns::serve_on(handle.spawner());
    Ok(handle)
}
