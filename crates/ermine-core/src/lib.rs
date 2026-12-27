//! Shared foundations: settings, the state file, the packet filter, name resolution, health
//! warnings and the small system helpers every other crate uses.

pub mod backoff;
pub mod date;
pub mod filter;
pub mod health;
pub mod helper;
pub mod http1;
pub mod http2;
pub mod instance;
pub mod json;
pub mod log;
pub mod lookups;
pub mod metrics;
pub mod notify;
pub mod persist;
pub mod poll;
pub mod procstat;
#[cfg(any(test, feature = "test-support"))]
pub mod profile_memory;
pub mod resolve;
pub mod rt;
pub mod runtime_dir;
pub mod selection;
pub mod settings;
pub mod small;
pub mod source;
pub mod state;
pub mod testing;
pub mod underlay;
pub mod wire;
