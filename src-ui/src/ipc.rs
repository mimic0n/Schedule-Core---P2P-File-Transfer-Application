//! Typed Rust IPC bridge to Tauri v2 (`window.__TAURI__.core.invoke` and
//! `window.__TAURI__.event.listen`) without manual JavaScript (SPEC §3.1, §11.1–§11.3).
//!
//! File selection uses ONLY Tauri's native `dialog` plugin and `tauri://drag-drop`
//! (returning filesystem paths). Browser File APIs are strictly forbidden.

#![cfg(target_arch = "wasm32")]

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use shared::ui_types::{
    BatchTransferResult, ContactInfo, DeviceInfo, ErrorCode, GroupInfo, GroupMessageInfo,
    IdentityInfo, MessageInfo, NearbyPeerInfo, SafetyNumberInfo, Settings, ShortInviteInfo,
    TicketInfo, TicketOptions, TransferFilter, TransferInfo, UiError, UpdateCheckResult,
};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "core"], catch)]
    fn invoke(cmd: &str, args: JsValue) -> Result<js_sys::Promise, JsValue>;

    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "event"], catch)]
    fn listen(event: &str, handler: &js_sys::Function) -> Result<js_sys::Promise, JsValue>;
}

async fn invoke_cmd<A: Serialize, R: DeserializeOwned>(cmd: &str, args: &A) -> Result<R, UiError> {
    let js_args = serde_wasm_bindgen::to_value(args)
        .map_err(|e| UiError::new(ErrorCode::InvalidInput, format!("serialize args: {e}")))?;
    let promise =
        invoke(cmd, js_args).map_err(|e| parse_js_error(e, "Tauri IPC bridge unavailable"))?;
    let result = JsFuture::from(promise)
        .await
        .map_err(|e| parse_js_error(e, "Tauri command failed"))?;
    serde_wasm_bindgen::from_value(result)
        .map_err(|e| UiError::new(ErrorCode::InternalError, format!("decode response: {e}")))
}

async fn invoke_no_args<R: DeserializeOwned>(cmd: &str) -> Result<R, UiError> {
    #[derive(Serialize)]
    struct Empty {}
    invoke_cmd(cmd, &Empty {}).await
}

fn parse_js_error(val: JsValue, fallback: &str) -> UiError {
    if let Ok(ui_err) = serde_wasm_bindgen::from_value::<UiError>(val.clone()) {
        return ui_err;
    }
    if let Some(msg) = val.as_string() {
        return UiError::new(ErrorCode::InternalError, msg);
    }
    UiError::new(ErrorCode::InternalError, fallback)
}

/// Subscribes to a Tauri backend event (SPEC §11.2). The closure lives for the app lifetime.
pub fn listen_event<T, F>(event_name: &'static str, mut callback: F)
where
    T: DeserializeOwned + 'static,
    F: FnMut(T) + 'static,
{
    let closure = Closure::<dyn FnMut(JsValue)>::new(move |raw_event: JsValue| {
        if let Ok(payload) = js_sys::Reflect::get(&raw_event, &JsValue::from_str("payload"))
            && let Ok(parsed) = serde_wasm_bindgen::from_value::<T>(payload)
        {
            callback(parsed);
        }
    });

    if let Ok(promise) = listen(event_name, closure.as_ref().unchecked_ref()) {
        wasm_bindgen_futures::spawn_local(async move {
            let _ = JsFuture::from(promise).await;
        });
    }
    // Intentionally leaked for the single-page desktop app lifetime.
    closure.forget();
}

/// Payload emitted by Tauri v2 native window drag-and-drop (`tauri://drag-drop`).
#[derive(Debug, Clone, Deserialize)]
pub struct DragDropPayload {
    pub paths: Vec<String>,
}

/// Opens a native OS file picker via `tauri-plugin-dialog` (returns file path only, Zero-OOM).
pub async fn pick_file_path() -> Result<Option<String>, UiError> {
    #[derive(Serialize)]
    struct DialogOpenArgs {
        options: DialogOpenOptions,
    }
    #[derive(Serialize)]
    struct DialogOpenOptions {
        multiple: bool,
        directory: bool,
    }
    invoke_cmd(
        "plugin:dialog|open",
        &DialogOpenArgs {
            options: DialogOpenOptions {
                multiple: false,
                directory: false,
            },
        },
    )
    .await
}

/// Opens a native OS multi-file picker via `tauri-plugin-dialog` (returns paths only, Zero-OOM).
pub async fn pick_multiple_file_paths() -> Result<Vec<String>, UiError> {
    #[derive(Serialize)]
    struct DialogOpenArgs {
        options: DialogOpenOptions,
    }
    #[derive(Serialize)]
    struct DialogOpenOptions {
        multiple: bool,
        directory: bool,
    }
    let res: Option<Vec<String>> = invoke_cmd(
        "plugin:dialog|open",
        &DialogOpenArgs {
            options: DialogOpenOptions {
                multiple: true,
                directory: false,
            },
        },
    )
    .await?;
    Ok(res.unwrap_or_default())
}

/// Opens a native OS directory picker via `tauri-plugin-dialog`.
pub async fn pick_directory_path() -> Result<Option<String>, UiError> {
    #[derive(Serialize)]
    struct DialogOpenArgs {
        options: DialogOpenOptions,
    }
    #[derive(Serialize)]
    struct DialogOpenOptions {
        multiple: bool,
        directory: bool,
    }
    invoke_cmd(
        "plugin:dialog|open",
        &DialogOpenArgs {
            options: DialogOpenOptions {
                multiple: false,
                directory: true,
            },
        },
    )
    .await
}

/// Copies text to the OS clipboard via `navigator.clipboard.writeText`.
pub fn copy_to_clipboard(text: String) {
    if let Some(window) = web_sys::window() {
        let clipboard = window.navigator().clipboard();
        let promise = clipboard.write_text(&text);
        wasm_bindgen_futures::spawn_local(async move {
            let _ = JsFuture::from(promise).await;
        });
    }
}

// -----------------------------------------------------------------------------
// Typed IPC Command Wrappers (SPEC §11.1)
// -----------------------------------------------------------------------------

pub async fn get_identity() -> Result<IdentityInfo, UiError> {
    invoke_no_args("get_identity").await
}

pub async fn set_display_name(name: String) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        name: String,
    }
    invoke_cmd("set_display_name", &Args { name }).await
}

pub async fn create_ticket(options: TicketOptions) -> Result<TicketInfo, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        options: TicketOptions,
    }
    invoke_cmd("create_ticket", &Args { options }).await
}

pub async fn create_short_invite(options: TicketOptions) -> Result<ShortInviteInfo, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        options: TicketOptions,
    }
    invoke_cmd("create_short_invite", &Args { options }).await
}

pub async fn add_contact_from_ticket(ticket: String) -> Result<ContactInfo, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        ticket: String,
    }
    invoke_cmd("add_contact_from_ticket", &Args { ticket }).await
}

pub async fn add_contact_from_short_code(code: String) -> Result<ContactInfo, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        code: String,
    }
    invoke_cmd("add_contact_from_short_code", &Args { code }).await
}

pub async fn respond_pairing(request_id: String, accept: bool) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        request_id: String,
        accept: bool,
    }
    invoke_cmd("respond_pairing", &Args { request_id, accept }).await
}

pub async fn list_contacts() -> Result<Vec<ContactInfo>, UiError> {
    invoke_no_args("list_contacts").await
}

pub async fn remove_contact(peer_id: String) -> Result<bool, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
    }
    invoke_cmd("remove_contact", &Args { peer_id }).await
}

pub async fn get_safety_number(peer_id: String) -> Result<SafetyNumberInfo, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
    }
    invoke_cmd("get_safety_number", &Args { peer_id }).await
}

pub async fn set_contact_trust(peer_id: String, verified: bool) -> Result<bool, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
        verified: bool,
    }
    invoke_cmd("set_contact_trust", &Args { peer_id, verified }).await
}

pub async fn set_contact_auto_accept(peer_id: String, enabled: bool) -> Result<bool, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
        enabled: bool,
    }
    invoke_cmd("set_contact_auto_accept", &Args { peer_id, enabled }).await
}

pub async fn send_message(
    peer_id: String,
    body: String,
    reply_to: Option<String>,
) -> Result<String, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
        body: String,
        reply_to: Option<String>,
    }
    invoke_cmd(
        "send_message",
        &Args {
            peer_id,
            body,
            reply_to,
        },
    )
    .await
}

pub async fn list_messages(
    peer_id: String,
    before: Option<String>,
    limit: u32,
) -> Result<Vec<MessageInfo>, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
        before: Option<String>,
        limit: u32,
    }
    invoke_cmd(
        "list_messages",
        &Args {
            peer_id,
            before,
            limit,
        },
    )
    .await
}

pub async fn mark_read(peer_id: String, up_to_msg_id: String) -> Result<usize, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
        up_to_msg_id: String,
    }
    invoke_cmd(
        "mark_read",
        &Args {
            peer_id,
            up_to_msg_id,
        },
    )
    .await
}

pub async fn retry_message(peer_id: String, msg_id: String) -> Result<bool, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
        msg_id: String,
    }
    invoke_cmd("retry_message", &Args { peer_id, msg_id }).await
}

pub async fn offer_file(peer_id: String, path: String) -> Result<String, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
        path: String,
    }
    invoke_cmd("offer_file", &Args { peer_id, path }).await
}

pub async fn send_files_to_peers(
    peer_ids: Vec<String>,
    paths: Vec<String>,
) -> Result<BatchTransferResult, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_ids: Vec<String>,
        paths: Vec<String>,
    }
    invoke_cmd("send_files_to_peers", &Args { peer_ids, paths }).await
}

pub async fn offer_folder(
    peer_ids: Vec<String>,
    folder_path: String,
) -> Result<BatchTransferResult, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_ids: Vec<String>,
        folder_path: String,
    }
    invoke_cmd(
        "offer_folder",
        &Args {
            peer_ids,
            folder_path,
        },
    )
    .await
}

pub async fn offer_path(peer_id: String, path: String) -> Result<Vec<String>, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
        path: String,
    }
    invoke_cmd("offer_path", &Args { peer_id, path }).await
}

pub async fn respond_offer(
    transfer_id: String,
    accept: bool,
    save_dir: Option<String>,
) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        transfer_id: String,
        accept: bool,
        save_dir: Option<String>,
    }
    invoke_cmd(
        "respond_offer",
        &Args {
            transfer_id,
            accept,
            save_dir,
        },
    )
    .await
}

pub async fn pause_transfer(transfer_id: String) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        transfer_id: String,
    }
    invoke_cmd("pause_transfer", &Args { transfer_id }).await
}

pub async fn resume_transfer(transfer_id: String) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        transfer_id: String,
    }
    invoke_cmd("resume_transfer", &Args { transfer_id }).await
}

pub async fn cancel_transfer(transfer_id: String) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        transfer_id: String,
    }
    invoke_cmd("cancel_transfer", &Args { transfer_id }).await
}

pub async fn list_transfers(filter: Option<TransferFilter>) -> Result<Vec<TransferInfo>, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        filter: Option<TransferFilter>,
    }
    invoke_cmd("list_transfers", &Args { filter }).await
}

pub async fn get_settings() -> Result<Settings, UiError> {
    invoke_no_args("get_settings").await
}

pub async fn update_settings(settings: Settings) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        settings: Settings,
    }
    invoke_cmd("update_settings", &Args { settings }).await
}

pub async fn open_transfer_folder(transfer_id: String) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        transfer_id: String,
    }
    invoke_cmd("open_transfer_folder", &Args { transfer_id }).await
}

pub async fn open_transfer_file(transfer_id: String) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        transfer_id: String,
    }
    invoke_cmd("open_transfer_file", &Args { transfer_id }).await
}

pub async fn export_diagnostic_logs() -> Result<String, UiError> {
    invoke_no_args("export_diagnostic_logs").await
}

pub async fn check_update() -> Result<UpdateCheckResult, UiError> {
    invoke_no_args("check_update").await
}

pub async fn install_update(force: bool) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        force: bool,
    }
    invoke_cmd("install_update", &Args { force }).await
}

pub async fn create_group(name: String, member_ids: Vec<String>) -> Result<GroupInfo, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        name: String,
        member_ids: Vec<String>,
    }
    invoke_cmd("create_group", &Args { name, member_ids }).await
}

pub async fn list_groups() -> Result<Vec<GroupInfo>, UiError> {
    invoke_no_args("list_groups").await
}

pub async fn send_group_message(
    group_id: String,
    body: String,
    reply_to: Option<String>,
) -> Result<String, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        group_id: String,
        body: String,
        reply_to: Option<String>,
    }
    invoke_cmd(
        "send_group_message",
        &Args {
            group_id,
            body,
            reply_to,
        },
    )
    .await
}

pub async fn delete_message(peer_id: String, msg_id: String) -> Result<bool, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
        msg_id: String,
    }
    invoke_cmd("delete_message", &Args { peer_id, msg_id }).await
}

pub async fn delete_group_message(group_id: String, msg_id: String) -> Result<bool, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        group_id: String,
        msg_id: String,
    }
    invoke_cmd("delete_group_message", &Args { group_id, msg_id }).await
}

pub async fn list_group_messages(
    group_id: String,
    limit: u32,
) -> Result<Vec<GroupMessageInfo>, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        group_id: String,
        limit: u32,
    }
    invoke_cmd("list_group_messages", &Args { group_id, limit }).await
}

pub async fn list_linked_devices() -> Result<Vec<DeviceInfo>, UiError> {
    invoke_no_args("list_linked_devices").await
}

pub async fn revoke_device(device_id: String) -> Result<(), UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        device_id: String,
    }
    invoke_cmd("revoke_device", &Args { device_id }).await
}

pub async fn sync_from_mailbox() -> Result<usize, UiError> {
    invoke_no_args("sync_from_mailbox").await
}

pub async fn list_nearby_peers() -> Result<Vec<NearbyPeerInfo>, UiError> {
    invoke_no_args("list_nearby_peers").await
}

pub async fn rescan_nearby_peers() -> Result<Vec<NearbyPeerInfo>, UiError> {
    invoke_no_args("rescan_nearby_peers").await
}

pub async fn pair_nearby_peer(peer_id: String) -> Result<ContactInfo, UiError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        peer_id: String,
    }
    invoke_cmd("pair_nearby_peer", &Args { peer_id }).await
}
