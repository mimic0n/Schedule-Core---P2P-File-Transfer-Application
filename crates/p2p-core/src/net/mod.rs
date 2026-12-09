//! Networking layer: iroh QUIC endpoint, Control framing codec, stream priority,
//! handshake, and per-peer session management (SPEC §6, §7).

pub mod codec;
pub mod endpoint;
pub mod priority;
pub mod session;
