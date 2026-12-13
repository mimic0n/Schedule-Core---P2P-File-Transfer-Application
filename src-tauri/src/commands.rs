//! Tauri v2 IPC command handlers mapping UI requests to `p2p-core::Node`
//! (SPEC §9.6, §11.1, §11.3).

use std::path::PathBuf;

use p2p_core::error::CoreError;
use p2p_core::net::endpoint::EndpointConfig;
use shared::ids::{GroupId, MsgId, PeerId, TransferId, from_hex, to_hex};
use shared::limits::MAX_BANDWIDTH_LIMIT_KBPS;
use shared::ui_types::{
    BatchTransferResult, ContactInfo, DeviceInfo, ErrorCode, GroupInfo, GroupMessageInfo,
    IdentityInfo, MessageInfo, NearbyPeerInfo, SafetyNumberInfo, Settings, ShortInviteInfo,
    TicketInfo, TicketOptions, TransferFilter, TransferInfo, UiError, UpdateCheckResult,
};
use tauri::{AppHandle, State};

use crate::events::{
    contact_record_to_info, device_record_to_info, group_message_record_to_info,
    group_record_to_info, is_terminal_transfer_state, message_record_to_info,
    transfer_record_to_info,
};
use crate::state::AppState;

// -----------------------------------------------------------------------------
// Validation & Parsing Helpers
// -----------------------------------------------------------------------------

fn parse_peer_id(hex: &str) -> Result<PeerId, UiError> {
    from_hex::<32>(hex.trim())
        .map_err(|e| UiError::new(ErrorCode::InvalidInput, format!("invalid peer_id: {e}")))
}

fn parse_msg_id(hex: &str) -> Result<MsgId, UiError> {
    from_hex::<16>(hex.trim())
        .map_err(|e| UiError::new(ErrorCode::InvalidInput, format!("invalid msg_id: {e}")))
}

fn parse_transfer_id(hex: &str) -> Result<TransferId, UiError> {
    from_hex::<16>(hex.trim())
        .map_err(|e| UiError::new(ErrorCode::InvalidInput, format!("invalid transfer_id: {e}")))
}

fn parse_group_id(hex: &str) -> Result<GroupId, UiError> {
    from_hex::<16>(hex.trim())
        .map_err(|e| UiError::new(ErrorCode::InvalidInput, format!("invalid group_id: {e}")))
}

fn map_core_err(err: CoreError) -> UiError {
    UiError::from(&err)
}

/// Validates a file path supplied by the UI before offering it (SPEC §9.6):
/// must be non-empty, exist, not be a symlink, and be a regular file.
async fn validate_source_file_path(raw_path: &str) -> Result<PathBuf, UiError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "file path must not be empty",
        ));
    }
    let path = PathBuf::from(trimmed);
    let meta = tokio::fs::symlink_metadata(&path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            UiError::new(ErrorCode::FileNotFound, "source file not found")
        } else {
            UiError::new(
                ErrorCode::PermissionDenied,
                format!("cannot access source file: {err}"),
            )
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(UiError::new(
            ErrorCode::PermissionDenied,
            "symlinks are not allowed as transfer sources",
        ));
    }
    if !meta.is_file() {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "transfer source must be a regular file",
        ));
    }
    Ok(path)
}

/// Validates a folder path supplied by the UI before offering it (SPEC §9.6, §19.1):
/// must be non-empty, exist, not be a symlink, and be a directory.
async fn validate_source_folder_path(raw_path: &str) -> Result<PathBuf, UiError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "folder path must not be empty",
        ));
    }
    let path = PathBuf::from(trimmed);
    let meta = tokio::fs::symlink_metadata(&path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            UiError::new(ErrorCode::FileNotFound, "source folder not found")
        } else {
            UiError::new(
                ErrorCode::PermissionDenied,
                format!("cannot access source folder: {err}"),
            )
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(UiError::new(
            ErrorCode::PermissionDenied,
            "symlinks are not allowed as transfer sources",
        ));
    }
    if !meta.is_dir() {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "transfer source must be a directory",
        ));
    }
    Ok(path)
}

fn validate_settings(settings: &Settings) -> Result<(), UiError> {
    if settings.max_concurrent_transfers == 0 || settings.max_concurrent_transfers > 32 {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "max_concurrent_transfers must be between 1 and 32",
        ));
    }
    if settings.max_file_size_bytes == 0 {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "max_file_size_bytes must be greater than 0",
        ));
    }
    if settings.orphan_part_retention_days > 3650 {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "orphan_part_retention_days must be <= 3650",
        ));
    }
    if settings.upload_limit_kbps > MAX_BANDWIDTH_LIMIT_KBPS {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "upload_limit_kbps exceeds maximum allowed limit",
        ));
    }
    if settings.download_limit_kbps > MAX_BANDWIDTH_LIMIT_KBPS {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "download_limit_kbps exceeds maximum allowed limit",
        ));
    }
    if let Some(url) = settings.custom_relay_url.as_deref()
        && !url.trim().is_empty()
    {
        EndpointConfig::production(settings.mdns_enabled, Some(url)).map_err(|e| {
            UiError::new(
                ErrorCode::InvalidInput,
                format!("invalid custom relay URL: {e}"),
            )
        })?;
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Pure Async Command Implementations (directly unit-testable without a GUI)
// -----------------------------------------------------------------------------

pub async fn get_identity_impl(state: &AppState) -> Result<IdentityInfo, UiError> {
    Ok(IdentityInfo {
        peer_id: to_hex(&state.node().peer_id()),
        display_name: state.node().display_name().await,
    })
}

pub async fn set_display_name_impl(state: &AppState, name: String) -> Result<(), UiError> {
    state
        .node()
        .set_display_name(name)
        .await
        .map_err(map_core_err)
}

pub async fn create_ticket_impl(
    state: &AppState,
    options: TicketOptions,
) -> Result<TicketInfo, UiError> {
    state
        .node()
        .create_ticket(options)
        .await
        .map_err(map_core_err)
}

pub async fn create_short_invite_impl(
    state: &AppState,
    options: TicketOptions,
) -> Result<ShortInviteInfo, UiError> {
    state
        .node()
        .create_short_invite(options)
        .await
        .map_err(map_core_err)
}

pub async fn add_contact_from_ticket_impl(
    state: &AppState,
    ticket: String,
) -> Result<ContactInfo, UiError> {
    let contact = state
        .node()
        .add_contact_from_ticket(&ticket)
        .await
        .map_err(map_core_err)?;
    let status = state.peer_status(&contact.peer_id).await;
    Ok(contact_record_to_info(contact, status, 0))
}

pub async fn add_contact_from_short_code_impl(
    state: &AppState,
    code: String,
) -> Result<ContactInfo, UiError> {
    let contact = state
        .node()
        .add_contact_from_short_code(&code)
        .await
        .map_err(map_core_err)?;
    let status = state.peer_status(&contact.peer_id).await;
    Ok(contact_record_to_info(contact, status, 0))
}

pub async fn respond_pairing_impl(
    state: &AppState,
    request_id: String,
    accept: bool,
) -> Result<(), UiError> {
    state
        .node()
        .respond_pairing(&request_id, accept)
        .await
        .map_err(map_core_err)
}

pub async fn list_contacts_impl(state: &AppState) -> Result<Vec<ContactInfo>, UiError> {
    let contacts = state.node().list_contacts().await.map_err(map_core_err)?;
    let unread_map = state
        .node()
        .store()
        .count_unread_by_peer()
        .await
        .map_err(|e| map_core_err(CoreError::Store(e)))?;

    let mut out = Vec::with_capacity(contacts.len());
    for contact in contacts {
        let status = state.peer_status(&contact.peer_id).await;
        let unread = unread_map.get(&contact.peer_id).copied().unwrap_or(0);
        out.push(contact_record_to_info(contact, status, unread));
    }
    Ok(out)
}

pub async fn remove_contact_impl(state: &AppState, peer_id: String) -> Result<bool, UiError> {
    let id = parse_peer_id(&peer_id)?;
    let removed = state
        .node()
        .remove_contact(id)
        .await
        .map_err(map_core_err)?;
    if removed {
        state.remove_peer_status(&id).await;
    }
    Ok(removed)
}

pub async fn get_safety_number_impl(
    state: &AppState,
    peer_id: String,
) -> Result<SafetyNumberInfo, UiError> {
    let id = parse_peer_id(&peer_id)?;
    state
        .node()
        .get_safety_number(id)
        .await
        .map_err(map_core_err)
}

pub async fn set_contact_trust_impl(
    state: &AppState,
    peer_id: String,
    verified: bool,
) -> Result<bool, UiError> {
    let id = parse_peer_id(&peer_id)?;
    state
        .node()
        .set_contact_trust(id, verified)
        .await
        .map_err(map_core_err)
}

pub async fn set_contact_auto_accept_impl(
    state: &AppState,
    peer_id: String,
    enabled: bool,
) -> Result<bool, UiError> {
    let id = parse_peer_id(&peer_id)?;
    state
        .node()
        .set_contact_auto_accept(id, enabled)
        .await
        .map_err(map_core_err)
}

pub async fn send_message_impl(
    state: &AppState,
    peer_id: String,
    body: String,
    reply_to: Option<String>,
) -> Result<String, UiError> {
    let peer = parse_peer_id(&peer_id)?;
    let reply_id = reply_to.as_deref().map(parse_msg_id).transpose()?;
    let msg_id = state
        .node()
        .send_message(peer, body, reply_id)
        .await
        .map_err(map_core_err)?;
    Ok(to_hex(&msg_id))
}

pub async fn list_messages_impl(
    state: &AppState,
    peer_id: String,
    before: Option<String>,
    limit: u32,
) -> Result<Vec<MessageInfo>, UiError> {
    let peer = parse_peer_id(&peer_id)?;
    let before_id = before.as_deref().map(parse_msg_id).transpose()?;
    let clamped_limit = limit.clamp(1, 200);
    let rows = state
        .node()
        .list_messages(peer, before_id, clamped_limit)
        .await
        .map_err(map_core_err)?;
    Ok(rows.into_iter().map(message_record_to_info).collect())
}

pub async fn mark_read_impl(
    state: &AppState,
    peer_id: String,
    up_to_msg_id: String,
) -> Result<usize, UiError> {
    let peer = parse_peer_id(&peer_id)?;
    let msg_id = parse_msg_id(&up_to_msg_id)?;
    state
        .node()
        .mark_read(peer, msg_id)
        .await
        .map_err(map_core_err)
}

pub async fn retry_message_impl(
    state: &AppState,
    peer_id: String,
    msg_id: String,
) -> Result<bool, UiError> {
    let peer = parse_peer_id(&peer_id)?;
    let id = parse_msg_id(&msg_id)?;
    state
        .node()
        .retry_message(peer, id)
        .await
        .map_err(map_core_err)
}

pub async fn offer_file_impl(
    state: &AppState,
    peer_id: String,
    path: String,
) -> Result<String, UiError> {
    let peer = parse_peer_id(&peer_id)?;
    let validated_path = validate_source_file_path(&path).await?;
    let transfer_id = state
        .node()
        .offer_file(peer, validated_path)
        .await
        .map_err(map_core_err)?;
    Ok(to_hex(&transfer_id))
}

/// Sends one or more regular files to multiple peers under a single `BatchId` (SPEC §19.1).
pub async fn send_files_to_peers_impl(
    state: &AppState,
    peer_ids: Vec<String>,
    paths: Vec<String>,
) -> Result<BatchTransferResult, UiError> {
    if peer_ids.is_empty() || paths.is_empty() {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "peer_ids and paths must not be empty",
        ));
    }
    let mut parsed_peers = Vec::with_capacity(peer_ids.len());
    for raw in &peer_ids {
        parsed_peers.push(parse_peer_id(raw)?);
    }
    let mut validated_paths = Vec::with_capacity(paths.len());
    for raw in &paths {
        validated_paths.push(validate_source_file_path(raw).await?);
    }
    let (batch_id, transfer_ids) = state
        .node()
        .offer_files_to_peers(&parsed_peers, &validated_paths)
        .await
        .map_err(map_core_err)?;
    Ok(BatchTransferResult {
        batch_id: to_hex(&batch_id),
        transfer_ids: transfer_ids.iter().map(|id| to_hex(id)).collect(),
    })
}

/// Scans a local folder and offers all contained regular files to one or more peers (SPEC §19.1).
pub async fn offer_folder_impl(
    state: &AppState,
    peer_ids: Vec<String>,
    folder_path: String,
) -> Result<BatchTransferResult, UiError> {
    if peer_ids.is_empty() {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "peer_ids must not be empty",
        ));
    }
    let mut parsed_peers = Vec::with_capacity(peer_ids.len());
    for raw in &peer_ids {
        parsed_peers.push(parse_peer_id(raw)?);
    }
    let validated_dir = validate_source_folder_path(&folder_path).await?;
    let (batch_id, transfer_ids) = state
        .node()
        .offer_folder(&parsed_peers, validated_dir)
        .await
        .map_err(map_core_err)?;
    Ok(BatchTransferResult {
        batch_id: to_hex(&batch_id),
        transfer_ids: transfer_ids.iter().map(|id| to_hex(id)).collect(),
    })
}

/// Dispatches a dragged-and-dropped path (regular file or directory) to `peer_id` (SPEC §19.1).
pub async fn offer_path_impl(
    state: &AppState,
    peer_id: String,
    path: String,
) -> Result<Vec<String>, UiError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(UiError::new(
            ErrorCode::InvalidInput,
            "path must not be empty",
        ));
    }
    let p = PathBuf::from(trimmed);
    let meta = tokio::fs::symlink_metadata(&p).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            UiError::new(ErrorCode::FileNotFound, "source path not found")
        } else {
            UiError::new(
                ErrorCode::PermissionDenied,
                format!("cannot access source path: {err}"),
            )
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(UiError::new(
            ErrorCode::PermissionDenied,
            "symlinks are not allowed as transfer sources",
        ));
    }
    if meta.is_dir() {
        let res = offer_folder_impl(state, vec![peer_id], trimmed.to_owned()).await?;
        Ok(res.transfer_ids)
    } else if meta.is_file() {
        let tid = offer_file_impl(state, peer_id, trimmed.to_owned()).await?;
        Ok(vec![tid])
    } else {
        Err(UiError::new(
            ErrorCode::InvalidInput,
            "transfer source must be a regular file or directory",
        ))
    }
}

pub async fn respond_offer_impl(
    state: &AppState,
    transfer_id: String,
    accept: bool,
    save_dir: Option<String>,
) -> Result<(), UiError> {
    let tid = parse_transfer_id(&transfer_id)?;
    let dir = match save_dir {
        Some(raw) if !raw.trim().is_empty() => Some(PathBuf::from(raw.trim())),
        _ => None,
    };
    state
        .node()
        .respond_offer(tid, accept, dir)
        .await
        .map_err(map_core_err)
}

pub async fn pause_transfer_impl(state: &AppState, transfer_id: String) -> Result<(), UiError> {
    let tid = parse_transfer_id(&transfer_id)?;
    state.node().pause_transfer(tid).await.map_err(map_core_err)
}

pub async fn resume_transfer_impl(state: &AppState, transfer_id: String) -> Result<(), UiError> {
    let tid = parse_transfer_id(&transfer_id)?;
    state
        .node()
        .resume_transfer(tid)
        .await
        .map_err(map_core_err)
}

pub async fn cancel_transfer_impl(state: &AppState, transfer_id: String) -> Result<(), UiError> {
    let tid = parse_transfer_id(&transfer_id)?;
    state
        .node()
        .cancel_transfer(tid)
        .await
        .map_err(map_core_err)
}

pub async fn list_transfers_impl(
    state: &AppState,
    filter: Option<TransferFilter>,
) -> Result<Vec<TransferInfo>, UiError> {
    let filter = filter.unwrap_or_default();
    let peer_filter = filter.peer_id.as_deref().map(parse_peer_id).transpose()?;

    let records = state.node().list_transfers().await.map_err(map_core_err)?;

    let mut out = Vec::with_capacity(records.len());
    for rec in records {
        if let Some(target_peer) = peer_filter
            && rec.peer_id != target_peer
        {
            continue;
        }
        if filter.active_only == Some(true) && is_terminal_transfer_state(rec.state) {
            continue;
        }
        if let Some(target_state) = filter.state
            && rec.state != target_state
        {
            continue;
        }
        let live = state.transfer_bytes_done(&rec.transfer_id).await;
        out.push(transfer_record_to_info(rec, live));
    }
    Ok(out)
}

pub async fn get_settings_impl(state: &AppState) -> Result<Settings, UiError> {
    state
        .node()
        .store()
        .load_settings()
        .await
        .map_err(|e| map_core_err(CoreError::Store(e)))
}

pub async fn update_settings_impl(state: &AppState, settings: Settings) -> Result<(), UiError> {
    validate_settings(&settings)?;
    state.set_minimize_to_tray(settings.minimize_to_tray);
    state
        .node()
        .set_bandwidth_limits(settings.upload_limit_kbps, settings.download_limit_kbps);
    state
        .node()
        .set_lan_nearby_enabled(settings.lan_nearby_enabled)
        .await;
    state
        .node()
        .configure_mailbox_url(settings.mailbox_url.as_deref())
        .await
        .map_err(map_core_err)?;
    state
        .node()
        .store()
        .save_settings(&settings)
        .await
        .map_err(|e| map_core_err(CoreError::Store(e)))
}

/// Exports sanitized diagnostic logs into the configured download directory (SPEC §13)
/// and returns the resulting file path.
pub async fn export_diagnostic_logs_impl(state: &AppState) -> Result<String, UiError> {
    let settings = state
        .node()
        .store()
        .load_settings()
        .await
        .map_err(|e| map_core_err(CoreError::Store(e)))?;
    let out_dir = if settings.download_dir.trim().is_empty() {
        std::env::temp_dir().join("rustp2p-diagnostics")
    } else {
        PathBuf::from(settings.download_dir)
    };
    let log_dir = state.log_dir().to_path_buf();
    let exported = tokio::task::spawn_blocking(move || {
        crate::logging::export_diagnostic_logs(&log_dir, &out_dir)
    })
    .await
    .map_err(|e| UiError::new(ErrorCode::InternalError, format!("export task failed: {e}")))??;
    Ok(exported.to_string_lossy().into_owned())
}

/// Opens the local directory containing a completed/known file transfer in the OS file manager
/// (SPEC §12.1). Never accepts an arbitrary path from the UI.
pub async fn open_transfer_folder_impl(
    state: &AppState,
    transfer_id: String,
) -> Result<(), UiError> {
    let tid = parse_transfer_id(&transfer_id)?;
    let Some(rec) = state
        .node()
        .store()
        .get_transfer(tid)
        .await
        .map_err(|e| map_core_err(CoreError::Store(e)))?
    else {
        return Err(UiError::new(
            ErrorCode::TransferNotFound,
            "transfer not found",
        ));
    };

    let target_dir = match rec.local_path {
        Some(raw) if !raw.trim().is_empty() => {
            let p = PathBuf::from(raw);
            if p.is_dir() {
                p
            } else {
                p.parent().map(PathBuf::from).unwrap_or(p)
            }
        }
        _ => {
            let settings = state
                .node()
                .store()
                .load_settings()
                .await
                .map_err(|e| map_core_err(CoreError::Store(e)))?;
            if settings.download_dir.trim().is_empty() {
                return Err(UiError::new(
                    ErrorCode::FileNotFound,
                    "transfer folder is not available",
                ));
            }
            PathBuf::from(settings.download_dir)
        }
    };

    if !target_dir.exists() {
        return Err(UiError::new(
            ErrorCode::FileNotFound,
            "transfer folder does not exist",
        ));
    }

    open_dir_in_os(&target_dir)
}

/// Opens a completed local file transfer with the OS default application (QoL pack).
/// Never accepts an arbitrary path from the UI — resolves strictly via `transfer_id` in SQLite.
pub async fn open_transfer_file_impl(state: &AppState, transfer_id: String) -> Result<(), UiError> {
    let tid = parse_transfer_id(&transfer_id)?;
    let Some(rec) = state
        .node()
        .store()
        .get_transfer(tid)
        .await
        .map_err(|e| map_core_err(CoreError::Store(e)))?
    else {
        return Err(UiError::new(
            ErrorCode::TransferNotFound,
            "transfer not found",
        ));
    };

    let Some(raw) = rec.local_path.filter(|p| !p.trim().is_empty()) else {
        return Err(UiError::new(
            ErrorCode::FileNotFound,
            "transfer file path is not available",
        ));
    };
    let path = PathBuf::from(raw);
    if !path.is_file() {
        return Err(UiError::new(
            ErrorCode::FileNotFound,
            "transfer file does not exist",
        ));
    }
    open_file_in_os(&path)
}

fn open_file_in_os(path: &std::path::Path) -> Result<(), UiError> {
    #[cfg(target_os = "windows")]
    let status = std::process::Command::new("cmd")
        .args(["/C", "start", ""])
        .arg(path)
        .spawn();
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(path).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let status = std::process::Command::new("xdg-open").arg(path).spawn();

    status.map(|_| ()).map_err(|e| {
        UiError::new(
            ErrorCode::InternalError,
            format!("failed to open file: {e}"),
        )
    })
}

fn open_dir_in_os(dir: &std::path::Path) -> Result<(), UiError> {
    #[cfg(target_os = "windows")]
    let status = std::process::Command::new("explorer").arg(dir).spawn();
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(dir).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let status = std::process::Command::new("xdg-open").arg(dir).spawn();

    status.map(|_| ()).map_err(|e| {
        UiError::new(
            ErrorCode::InternalError,
            format!("failed to open folder: {e}"),
        )
    })
}

// -----------------------------------------------------------------------------
// Tauri Command Wrappers (SPEC §11.1)
// -----------------------------------------------------------------------------

#[tauri::command]
pub async fn get_identity(state: State<'_, AppState>) -> Result<IdentityInfo, UiError> {
    get_identity_impl(state.inner()).await
}

#[tauri::command]
pub async fn set_display_name(state: State<'_, AppState>, name: String) -> Result<(), UiError> {
    set_display_name_impl(state.inner(), name).await
}

#[tauri::command]
pub async fn create_ticket(
    state: State<'_, AppState>,
    options: Option<TicketOptions>,
) -> Result<TicketInfo, UiError> {
    create_ticket_impl(state.inner(), options.unwrap_or_default()).await
}

#[tauri::command]
pub async fn create_short_invite(
    state: State<'_, AppState>,
    options: Option<TicketOptions>,
) -> Result<ShortInviteInfo, UiError> {
    create_short_invite_impl(state.inner(), options.unwrap_or_default()).await
}

#[tauri::command]
pub async fn add_contact_from_ticket(
    state: State<'_, AppState>,
    ticket: String,
) -> Result<ContactInfo, UiError> {
    add_contact_from_ticket_impl(state.inner(), ticket).await
}

#[tauri::command]
pub async fn add_contact_from_short_code(
    state: State<'_, AppState>,
    code: String,
) -> Result<ContactInfo, UiError> {
    add_contact_from_short_code_impl(state.inner(), code).await
}

#[tauri::command]
pub async fn respond_pairing(
    state: State<'_, AppState>,
    request_id: String,
    accept: bool,
) -> Result<(), UiError> {
    respond_pairing_impl(state.inner(), request_id, accept).await
}

#[tauri::command]
pub async fn list_contacts(state: State<'_, AppState>) -> Result<Vec<ContactInfo>, UiError> {
    list_contacts_impl(state.inner()).await
}

#[tauri::command]
pub async fn remove_contact(state: State<'_, AppState>, peer_id: String) -> Result<bool, UiError> {
    remove_contact_impl(state.inner(), peer_id).await
}

#[tauri::command]
pub async fn get_safety_number(
    state: State<'_, AppState>,
    peer_id: String,
) -> Result<SafetyNumberInfo, UiError> {
    get_safety_number_impl(state.inner(), peer_id).await
}

#[tauri::command]
pub async fn set_contact_trust(
    state: State<'_, AppState>,
    peer_id: String,
    verified: bool,
) -> Result<bool, UiError> {
    set_contact_trust_impl(state.inner(), peer_id, verified).await
}

#[tauri::command]
pub async fn set_contact_auto_accept(
    state: State<'_, AppState>,
    peer_id: String,
    enabled: bool,
) -> Result<bool, UiError> {
    set_contact_auto_accept_impl(state.inner(), peer_id, enabled).await
}

#[tauri::command]
pub async fn send_message(
    state: State<'_, AppState>,
    peer_id: String,
    body: String,
    reply_to: Option<String>,
) -> Result<String, UiError> {
    send_message_impl(state.inner(), peer_id, body, reply_to).await
}

#[tauri::command]
pub async fn list_messages(
    state: State<'_, AppState>,
    peer_id: String,
    before: Option<String>,
    limit: u32,
) -> Result<Vec<MessageInfo>, UiError> {
    list_messages_impl(state.inner(), peer_id, before, limit).await
}

#[tauri::command]
pub async fn mark_read(
    state: State<'_, AppState>,
    peer_id: String,
    up_to_msg_id: String,
) -> Result<usize, UiError> {
    mark_read_impl(state.inner(), peer_id, up_to_msg_id).await
}

#[tauri::command]
pub async fn retry_message(
    state: State<'_, AppState>,
    peer_id: String,
    msg_id: String,
) -> Result<bool, UiError> {
    retry_message_impl(state.inner(), peer_id, msg_id).await
}

#[tauri::command]
pub async fn offer_file(
    state: State<'_, AppState>,
    peer_id: String,
    path: String,
) -> Result<String, UiError> {
    offer_file_impl(state.inner(), peer_id, path).await
}

#[tauri::command]
pub async fn send_files_to_peers(
    state: State<'_, AppState>,
    peer_ids: Vec<String>,
    paths: Vec<String>,
) -> Result<BatchTransferResult, UiError> {
    send_files_to_peers_impl(state.inner(), peer_ids, paths).await
}

#[tauri::command]
pub async fn offer_folder(
    state: State<'_, AppState>,
    peer_ids: Vec<String>,
    folder_path: String,
) -> Result<BatchTransferResult, UiError> {
    offer_folder_impl(state.inner(), peer_ids, folder_path).await
}

#[tauri::command]
pub async fn offer_path(
    state: State<'_, AppState>,
    peer_id: String,
    path: String,
) -> Result<Vec<String>, UiError> {
    offer_path_impl(state.inner(), peer_id, path).await
}

#[tauri::command]
pub async fn respond_offer(
    state: State<'_, AppState>,
    transfer_id: String,
    accept: bool,
    save_dir: Option<String>,
) -> Result<(), UiError> {
    respond_offer_impl(state.inner(), transfer_id, accept, save_dir).await
}

#[tauri::command]
pub async fn pause_transfer(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<(), UiError> {
    pause_transfer_impl(state.inner(), transfer_id).await
}

#[tauri::command]
pub async fn resume_transfer(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<(), UiError> {
    resume_transfer_impl(state.inner(), transfer_id).await
}

#[tauri::command]
pub async fn cancel_transfer(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<(), UiError> {
    cancel_transfer_impl(state.inner(), transfer_id).await
}

#[tauri::command]
pub async fn list_transfers(
    state: State<'_, AppState>,
    filter: Option<TransferFilter>,
) -> Result<Vec<TransferInfo>, UiError> {
    list_transfers_impl(state.inner(), filter).await
}

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> Result<Settings, UiError> {
    get_settings_impl(state.inner()).await
}

#[tauri::command]
pub async fn update_settings(
    state: State<'_, AppState>,
    settings: Settings,
) -> Result<(), UiError> {
    update_settings_impl(state.inner(), settings).await
}

pub async fn create_group_impl(
    state: &AppState,
    name: String,
    member_ids: Vec<String>,
) -> Result<GroupInfo, UiError> {
    let mut parsed = Vec::with_capacity(member_ids.len());
    for raw in &member_ids {
        parsed.push(parse_peer_id(raw)?);
    }
    let rec = state
        .node()
        .create_group(name, parsed)
        .await
        .map_err(map_core_err)?;
    Ok(group_record_to_info(rec))
}

pub async fn list_groups_impl(state: &AppState) -> Result<Vec<GroupInfo>, UiError> {
    let rows = state.node().list_groups().await.map_err(map_core_err)?;
    Ok(rows.into_iter().map(group_record_to_info).collect())
}

pub async fn send_group_message_impl(
    state: &AppState,
    group_id: String,
    body: String,
    reply_to: Option<String>,
) -> Result<String, UiError> {
    let gid = parse_group_id(&group_id)?;
    let reply_id = match reply_to.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(parse_msg_id(raw)?),
        None => None,
    };
    let mid = state
        .node()
        .send_group_message_with_reply(gid, body, reply_id)
        .await
        .map_err(map_core_err)?;
    Ok(to_hex(&mid))
}

pub async fn delete_message_impl(
    state: &AppState,
    peer_id: String,
    msg_id: String,
) -> Result<bool, UiError> {
    let pid = parse_peer_id(&peer_id)?;
    let mid = parse_msg_id(&msg_id)?;
    state
        .node()
        .delete_message(pid, mid)
        .await
        .map_err(map_core_err)
}

pub async fn delete_group_message_impl(
    state: &AppState,
    group_id: String,
    msg_id: String,
) -> Result<bool, UiError> {
    let gid = parse_group_id(&group_id)?;
    let mid = parse_msg_id(&msg_id)?;
    state
        .node()
        .delete_group_message(gid, mid)
        .await
        .map_err(map_core_err)
}

pub async fn list_group_messages_impl(
    state: &AppState,
    group_id: String,
    limit: u32,
) -> Result<Vec<GroupMessageInfo>, UiError> {
    let gid = parse_group_id(&group_id)?;
    let clamped = limit.clamp(1, 200);
    let rows = state
        .node()
        .list_group_messages(gid, clamped)
        .await
        .map_err(map_core_err)?;
    Ok(rows.into_iter().map(group_message_record_to_info).collect())
}

pub async fn list_linked_devices_impl(state: &AppState) -> Result<Vec<DeviceInfo>, UiError> {
    let local_id = state.node().peer_id();
    let rows = state
        .node()
        .list_linked_devices()
        .await
        .map_err(map_core_err)?;
    Ok(rows
        .into_iter()
        .map(|r| device_record_to_info(r, local_id))
        .collect())
}

pub async fn revoke_device_impl(state: &AppState, device_id: String) -> Result<(), UiError> {
    let dev = parse_peer_id(&device_id)?;
    let _ = state
        .node()
        .revoke_device(dev)
        .await
        .map_err(map_core_err)?;
    Ok(())
}

pub async fn sync_from_mailbox_impl(state: &AppState) -> Result<usize, UiError> {
    let out = state
        .node()
        .sync_from_mailbox()
        .await
        .map_err(map_core_err)?;
    Ok(out.sync_events_applied + out.group_messages.len() + out.groups_updated.len())
}

pub async fn list_nearby_peers_impl(state: &AppState) -> Result<Vec<NearbyPeerInfo>, UiError> {
    state.node().list_nearby_peers().await.map_err(map_core_err)
}

pub async fn rescan_nearby_peers_impl(state: &AppState) -> Result<Vec<NearbyPeerInfo>, UiError> {
    state
        .node()
        .rescan_nearby_peers()
        .await
        .map_err(map_core_err)
}

pub async fn pair_nearby_peer_impl(
    state: &AppState,
    peer_id: String,
) -> Result<ContactInfo, UiError> {
    let pid = parse_peer_id(&peer_id)?;
    let rec = state
        .node()
        .pair_nearby_peer(pid)
        .await
        .map_err(map_core_err)?;
    let status = state.peer_status(&pid).await;
    Ok(contact_record_to_info(rec, status, 0))
}

#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<UpdateCheckResult, UiError> {
    crate::updater::check_update_impl(&app).await
}

#[tauri::command]
pub async fn install_update(
    app: AppHandle,
    state: State<'_, AppState>,
    force: Option<bool>,
) -> Result<(), UiError> {
    crate::updater::install_update_impl(&app, state.inner(), force.unwrap_or(false)).await
}

#[tauri::command]
pub async fn create_group(
    state: State<'_, AppState>,
    name: String,
    member_ids: Vec<String>,
) -> Result<GroupInfo, UiError> {
    create_group_impl(state.inner(), name, member_ids).await
}

#[tauri::command]
pub async fn list_groups(state: State<'_, AppState>) -> Result<Vec<GroupInfo>, UiError> {
    list_groups_impl(state.inner()).await
}

#[tauri::command]
pub async fn send_group_message(
    state: State<'_, AppState>,
    group_id: String,
    body: String,
    reply_to: Option<String>,
) -> Result<String, UiError> {
    send_group_message_impl(state.inner(), group_id, body, reply_to).await
}

#[tauri::command]
pub async fn delete_message(
    state: State<'_, AppState>,
    peer_id: String,
    msg_id: String,
) -> Result<bool, UiError> {
    delete_message_impl(state.inner(), peer_id, msg_id).await
}

#[tauri::command]
pub async fn delete_group_message(
    state: State<'_, AppState>,
    group_id: String,
    msg_id: String,
) -> Result<bool, UiError> {
    delete_group_message_impl(state.inner(), group_id, msg_id).await
}

#[tauri::command]
pub async fn list_group_messages(
    state: State<'_, AppState>,
    group_id: String,
    limit: u32,
) -> Result<Vec<GroupMessageInfo>, UiError> {
    list_group_messages_impl(state.inner(), group_id, limit).await
}

#[tauri::command]
pub async fn list_linked_devices(state: State<'_, AppState>) -> Result<Vec<DeviceInfo>, UiError> {
    list_linked_devices_impl(state.inner()).await
}

#[tauri::command]
pub async fn revoke_device(state: State<'_, AppState>, device_id: String) -> Result<(), UiError> {
    revoke_device_impl(state.inner(), device_id).await
}

#[tauri::command]
pub async fn sync_from_mailbox(state: State<'_, AppState>) -> Result<usize, UiError> {
    sync_from_mailbox_impl(state.inner()).await
}

#[tauri::command]
pub async fn open_transfer_folder(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<(), UiError> {
    open_transfer_folder_impl(state.inner(), transfer_id).await
}

#[tauri::command]
pub async fn open_transfer_file(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<(), UiError> {
    open_transfer_file_impl(state.inner(), transfer_id).await
}

#[tauri::command]
pub async fn export_diagnostic_logs(state: State<'_, AppState>) -> Result<String, UiError> {
    export_diagnostic_logs_impl(state.inner()).await
}

#[tauri::command]
pub async fn list_nearby_peers(state: State<'_, AppState>) -> Result<Vec<NearbyPeerInfo>, UiError> {
    list_nearby_peers_impl(state.inner()).await
}

#[tauri::command]
pub async fn rescan_nearby_peers(
    state: State<'_, AppState>,
) -> Result<Vec<NearbyPeerInfo>, UiError> {
    rescan_nearby_peers_impl(state.inner()).await
}

#[tauri::command]
pub async fn pair_nearby_peer(
    state: State<'_, AppState>,
    peer_id: String,
) -> Result<ContactInfo, UiError> {
    pair_nearby_peer_impl(state.inner(), peer_id).await
}
