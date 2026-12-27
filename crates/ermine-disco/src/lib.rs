//! NAT traversal: disco endpoint discovery, candidate path selection, the
//! STUN netcheck and the peer relay client and server.

pub mod discovery;
pub mod netcheck;
pub mod paths;
pub mod portmap;
pub mod relay;
pub mod stun;
