//! Leptos CSR frontend entry point for RustP2P (compiles to `wasm32-unknown-unknown`).

#[cfg(target_arch = "wasm32")]
fn main() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(rustp2p_ui::components::app::App);
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    // Native stub so `cargo check --workspace` / `cargo test --workspace` succeed
    // without launching a browser runtime. Build the UI with `trunk build` for wasm32.
    let _ = rustp2p_ui::format::format_bytes(0);
}
