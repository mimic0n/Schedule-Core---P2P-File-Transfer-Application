use std::fs;
use std::path::Path;

fn main() {
    // Ensure `../src-ui/dist` exists on fresh checkouts (e.g., CI `cargo test --workspace`
    // before `trunk build`) so `tauri::generate_context!()` always succeeds.
    let dist_dir = Path::new("../src-ui/dist");
    if !dist_dir.exists() {
        let _ = fs::create_dir_all(dist_dir);
        let index_path = dist_dir.join("index.html");
        if !index_path.exists() {
            let _ = fs::write(
                index_path,
                "<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\"/><title>RustP2P</title></head><body><h1>RustP2P</h1><p>Phase 6 backend shell ready.</p></body></html>\n",
            );
        }
    }

    tauri_build::build();
}
