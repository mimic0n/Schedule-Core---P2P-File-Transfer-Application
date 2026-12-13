#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tauri v2 desktop backend shell for RustP2P (SPEC §5, §11, §12.3, §13).

pub mod commands;
pub mod events;
pub mod logging;
pub mod state;
pub mod tray;
pub mod updater;

use tauri::{Manager, WindowEvent};

use crate::state::{AppState, init_node_for_app_dir, resolve_profile_paths};

/// Initializes rolling file logging, System Tray, and launches the Tauri v2 desktop app.
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let base_data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("failed to resolve app data dir: {e}"))?;
            let (app_data_dir, keyring_service) = resolve_profile_paths(&base_data_dir);

            let log_dir = if let Some(handle) = logging::init_rolling_logging(&app_data_dir) {
                let dir = handle.log_dir().to_path_buf();
                app.manage(handle);
                dir
            } else {
                app_data_dir.join("logs")
            };

            let download_dir = app
                .path()
                .download_dir()
                .unwrap_or_else(|_| app_data_dir.join("downloads"));

            let (node, node_event_rx, minimize_to_tray) = tauri::async_runtime::block_on(
                init_node_for_app_dir(&app_data_dir, &download_dir, &keyring_service),
            )
            .map_err(|e| format!("failed to initialize p2p node: {e}"))?;

            let app_state = AppState::with_options(node, log_dir, minimize_to_tray);
            app.manage(app_state.clone());

            if let Err(err) = tray::setup_tray(app.handle()) {
                tracing::warn!(error = %err, "failed to initialize system tray");
            }

            events::spawn_node_event_bridge(app.handle().clone(), app_state, node_event_rx);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event
                && let Some(state) = window.try_state::<AppState>()
                && state.minimize_to_tray()
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_identity,
            commands::set_display_name,
            commands::create_ticket,
            commands::create_short_invite,
            commands::add_contact_from_ticket,
            commands::add_contact_from_short_code,
            commands::respond_pairing,
            commands::list_contacts,
            commands::remove_contact,
            commands::get_safety_number,
            commands::set_contact_trust,
            commands::set_contact_auto_accept,
            commands::send_message,
            commands::list_messages,
            commands::mark_read,
            commands::retry_message,
            commands::offer_file,
            commands::send_files_to_peers,
            commands::offer_folder,
            commands::offer_path,
            commands::respond_offer,
            commands::pause_transfer,
            commands::resume_transfer,
            commands::cancel_transfer,
            commands::list_transfers,
            commands::get_settings,
            commands::update_settings,
            commands::open_transfer_folder,
            commands::open_transfer_file,
            commands::export_diagnostic_logs,
            commands::check_update,
            commands::install_update,
            commands::create_group,
            commands::list_groups,
            commands::send_group_message,
            commands::delete_message,
            commands::delete_group_message,
            commands::list_group_messages,
            commands::list_linked_devices,
            commands::revoke_device,
            commands::sync_from_mailbox,
            commands::list_nearby_peers,
            commands::rescan_nearby_peers,
            commands::pair_nearby_peer,
        ]);

    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(err) => {
            tracing::error!(error = %err, "failed to build Tauri application");
            return;
        }
    };

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event
            && let Some(state) = app_handle.try_state::<AppState>()
        {
            let cloned = state.inner().clone();
            tauri::async_runtime::block_on(cloned.shutdown_once());
        }
    });
}
