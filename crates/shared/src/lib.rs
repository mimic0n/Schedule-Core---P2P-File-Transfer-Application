#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Shared protocol, domain, cryptographic, and IPC types for RustP2P.
//!
//! This crate is runtime-agnostic and compiles for both native targets and
//! `wasm32-unknown-unknown` (no `tokio`, `iroh`, or `rusqlite` dependencies).

pub mod hlc;
pub mod ids;
pub mod limits;
pub mod safety;
pub mod ui_types;
pub mod wire;
