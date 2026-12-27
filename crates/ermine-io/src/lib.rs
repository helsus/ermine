//! The packet path: TUN with virtio offloads, batched UDP, the bounded crypto pipeline, per-path
//! connected sockets, queue-delay control, data-plane config and counters. No protocol logic;
//! the engine drives it from its TX and RX loops.

pub mod arena;
pub mod cmsg;
pub mod control;
pub mod dataplane;
pub mod fq;
pub mod geneve;
mod host;
pub mod packet;
pub mod pages;
pub mod pipeline;
pub mod placement;
pub mod relay_queue;
pub mod routes;
pub mod sojourn;
pub mod tun;
pub mod udp_batch;
