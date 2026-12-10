//! Leptos CSR frontend library for RustP2P (SPEC §5, §12).

pub mod format;
pub mod i18n;

#[cfg(target_arch = "wasm32")]
pub mod components;
#[cfg(target_arch = "wasm32")]
pub mod ipc;
#[cfg(target_arch = "wasm32")]
pub mod state;
