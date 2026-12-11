//! Streaming large-file transfer engine with 1 MiB block verification, resume,
//! atomic `.part` promotion, and filename sanitization (SPEC §7.5, §8.4–§8.7, §9.5).

pub mod bandwidth;
pub mod folder;
pub mod hashing;
pub mod receiver;
pub mod sanitize;
pub mod sender;
pub mod state;
