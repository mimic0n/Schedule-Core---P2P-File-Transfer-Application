#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Desktop binary entry point for RustP2P (Tauri v2).

fn main() {
    rustp2p_desktop_lib::run();
}
