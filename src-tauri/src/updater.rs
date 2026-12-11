//! Auto-update verification, download/install, and active-transfer relaunch guard
//! built on `tauri-plugin-updater` and `tauri-plugin-process` (SPEC §19.2).

use p2p_core::store::TransferRecord;
use shared::ui_types::{ErrorCode, TransferState, UiError, UpdateCheckResult};
use tauri::{AppHandle, Runtime};
use tauri_plugin_updater::UpdaterExt;

use crate::state::AppState;

/// Returns `true` if `pubkey` looks like a configured Minisign public key (non-empty and not
/// a template placeholder).
#[must_use]
pub fn is_updater_pubkey_configured(pubkey: &str) -> bool {
    let trimmed = pubkey.trim();
    !trimmed.is_empty() && !trimmed.starts_with("REPLACE_WITH_")
}

/// Counts transfers currently performing active I/O or verification that must not be
/// interrupted unexpectedly by an application restart (SPEC §19.2).
#[must_use]
pub fn count_active_transfers(transfers: &[TransferRecord]) -> usize {
    transfers
        .iter()
        .filter(|t| {
            matches!(
                t.state,
                TransferState::Preparing
                    | TransferState::Accepted
                    | TransferState::Transferring
                    | TransferState::Verifying
            )
        })
        .count()
}

/// Guards against relaunching the application while file transfers are actively running,
/// unless the user explicitly confirmed (`force = true`) (SPEC §19.2).
pub fn ensure_safe_to_install_update(active_count: usize, force: bool) -> Result<(), UiError> {
    if active_count > 0 && !force {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            format!(
                "cannot install update and restart while {active_count} file transfer(s) are active"
            ),
        ));
    }
    Ok(())
}

fn configured_pubkey_from_app<R: Runtime>(app: &AppHandle<R>) -> String {
    app.config()
        .plugins
        .0
        .get("updater")
        .and_then(|v| v.get("pubkey"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned()
}

/// Queries the configured updater endpoint for a newer signed release (SPEC §19.2).
pub async fn check_update_impl<R: Runtime>(
    app: &AppHandle<R>,
) -> Result<UpdateCheckResult, UiError> {
    let current_version = app.package_info().version.to_string();
    let pubkey = configured_pubkey_from_app(app);
    if !is_updater_pubkey_configured(&pubkey) {
        return Ok(UpdateCheckResult {
            current_version,
            available: false,
            version: None,
            notes: None,
            pub_date: None,
            configured: false,
        });
    }

    let updater = app.updater().map_err(|e| {
        UiError::new(
            ErrorCode::InternalError,
            format!("failed to initialize updater: {e}"),
        )
    })?;

    let maybe_update = updater.check().await.map_err(|e| {
        UiError::new(
            ErrorCode::NetworkError,
            format!("failed to check for updates: {e}"),
        )
    })?;

    match maybe_update {
        Some(update) => Ok(UpdateCheckResult {
            current_version: update.current_version,
            available: true,
            version: Some(update.version),
            notes: update.body,
            pub_date: update.date.map(|d| d.to_string()),
            configured: true,
        }),
        None => Ok(UpdateCheckResult {
            current_version,
            available: false,
            version: None,
            notes: None,
            pub_date: None,
            configured: true,
        }),
    }
}

/// Downloads, verifies (Minisign), installs the latest available update, gracefully shuts down
/// the P2P node, and restarts the application (SPEC §19.2).
///
/// Refuses to proceed if active transfers exist and `force == false`.
pub async fn install_update_impl<R: Runtime>(
    app: &AppHandle<R>,
    state: &AppState,
    force: bool,
) -> Result<(), UiError> {
    let pubkey = configured_pubkey_from_app(app);
    if !is_updater_pubkey_configured(&pubkey) {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "updater public key is not configured for this build",
        ));
    }

    let transfers = state
        .node()
        .list_transfers()
        .await
        .map_err(|e| UiError::from(&e))?;
    let active_count = count_active_transfers(&transfers);
    ensure_safe_to_install_update(active_count, force)?;

    let updater = app.updater().map_err(|e| {
        UiError::new(
            ErrorCode::InternalError,
            format!("failed to initialize updater: {e}"),
        )
    })?;

    let Some(update) = updater.check().await.map_err(|e| {
        UiError::new(
            ErrorCode::NetworkError,
            format!("failed to check for updates: {e}"),
        )
    })?
    else {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "no update is currently available",
        ));
    };

    tracing::info!(
        current = %update.current_version,
        target = %update.version,
        "downloading and installing verified update"
    );

    update
        .download_and_install(|_chunk_len, _content_len| {}, || {})
        .await
        .map_err(|e| {
            UiError::new(
                ErrorCode::NetworkError,
                format!("failed to download or verify update: {e}"),
            )
        })?;

    // Flush SQLite WAL and send `Bye` to peers before restarting.
    state.shutdown_once().await;
    app.restart();
}

#[cfg(test)]
mod tests {
    use shared::limits::FILE_BLOCK_SIZE;

    use super::*;

    fn sample_transfer(state: TransferState) -> TransferRecord {
        TransferRecord {
            transfer_id: [1u8; 16],
            peer_id: [2u8; 32],
            outgoing: true,
            file_name: "a.bin".to_owned(),
            size: 1024,
            sha256: [3u8; 32],
            block_size: FILE_BLOCK_SIZE,
            state,
            local_path: None,
            src_mtime: None,
            blocks_done: 0,
            error: None,
            created_at_ms: 1,
            updated_at_ms: 1,
            batch_id: None,
            relative_path: None,
        }
    }

    #[test]
    fn pubkey_configuration_detection() {
        assert!(!is_updater_pubkey_configured(""));
        assert!(!is_updater_pubkey_configured("   "));
        assert!(!is_updater_pubkey_configured(
            "REPLACE_WITH_MINISIGN_PUBKEY"
        ));
        assert!(is_updater_pubkey_configured(
            "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk="
        ));
    }

    #[test]
    fn active_transfer_guard_blocks_relaunch_unless_forced() {
        let transfers = vec![
            sample_transfer(TransferState::Completed),
            sample_transfer(TransferState::Paused),
            sample_transfer(TransferState::Transferring),
            sample_transfer(TransferState::Verifying),
        ];
        assert_eq!(count_active_transfers(&transfers), 2);

        let err = ensure_safe_to_install_update(2, false).expect_err("must block");
        assert_eq!(err.code, ErrorCode::InvalidInput);

        ensure_safe_to_install_update(2, true).expect("force allowed");
        ensure_safe_to_install_update(0, false).expect("idle allowed");
    }
}
