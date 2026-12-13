//! Backend → UI event bridge and 10 Hz EMA progress throttler (SPEC §8.7, §11.2).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use p2p_core::NodeEvent;
use p2p_core::store::{
    ContactRecord, DeviceRecord, GroupMessageRecord, GroupRecord, MessageRecord, TransferRecord,
};
use shared::ids::{DeviceId, TransferId, to_hex};
use shared::ui_types::{
    ContactInfo, DeviceInfo, GroupInfo, GroupMessageInfo, MessageInfo, MessageStatusChangedEvent,
    PeerStatus, PeerStatusChangedEvent, TransferInfo, TransferProgress, TransferState,
    TransferStateChangedEvent, UiError, event_names,
};
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tauri_plugin_notification::NotificationExt;
use tokio::sync::mpsc;

/// Minimum interval between emitted `transfer_progress` events per transfer (10 Hz max, SPEC §8.7).
pub const PROGRESS_THROTTLE_INTERVAL: Duration = Duration::from_millis(100);

/// Measurement window for instantaneous transfer speed samples (1 second, SPEC §8.7).
pub const SPEED_WINDOW: Duration = Duration::from_secs(1);

/// Exponential moving average smoothing factor (`alpha = 0.2`, SPEC §8.7).
pub const EMA_ALPHA: f64 = 0.2;

#[derive(Debug, Clone)]
struct TransferMetrics {
    last_emit: Option<Instant>,
    window_start: Instant,
    window_start_bytes: u64,
    ema_speed_bps: f64,
}

/// Per-transfer progress throttler computing EMA speed and ETA (SPEC §8.7).
#[derive(Debug, Default)]
pub struct ProgressThrottler {
    entries: HashMap<TransferId, TransferMetrics>,
}

impl ProgressThrottler {
    /// Creates an empty [`ProgressThrottler`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Processes a raw progress update at `now` and returns a [`TransferProgress`] payload
    /// if the 10 Hz throttle allows emission (or if the transfer just reached 100%).
    pub fn on_progress(
        &mut self,
        transfer_id: TransferId,
        bytes_done: u64,
        total_bytes: u64,
        now: Instant,
    ) -> Option<TransferProgress> {
        let clamped_done = bytes_done.min(total_bytes);
        let entry = self
            .entries
            .entry(transfer_id)
            .or_insert_with(|| TransferMetrics {
                last_emit: None,
                window_start: now,
                window_start_bytes: clamped_done,
                ema_speed_bps: 0.0,
            });

        // Update 1-second window EMA speed sample.
        let window_elapsed = now.saturating_duration_since(entry.window_start);
        if window_elapsed >= SPEED_WINDOW {
            let delta_bytes = clamped_done.saturating_sub(entry.window_start_bytes);
            let secs = window_elapsed.as_secs_f64();
            if secs > 0.0 {
                let sample_bps = delta_bytes as f64 / secs;
                entry.ema_speed_bps = if entry.ema_speed_bps <= 0.0 {
                    sample_bps
                } else {
                    EMA_ALPHA * sample_bps + (1.0 - EMA_ALPHA) * entry.ema_speed_bps
                };
            }
            entry.window_start = now;
            entry.window_start_bytes = clamped_done;
        } else if entry.ema_speed_bps <= 0.0 && window_elapsed >= PROGRESS_THROTTLE_INTERVAL {
            // Early estimate before the first full 1-second window completes.
            let delta_bytes = clamped_done.saturating_sub(entry.window_start_bytes);
            let secs = window_elapsed.as_secs_f64();
            if secs > 0.0 && delta_bytes > 0 {
                entry.ema_speed_bps = delta_bytes as f64 / secs;
            }
        }

        let is_complete = total_bytes > 0 && clamped_done >= total_bytes;
        let should_emit = match entry.last_emit {
            None => true,
            Some(_) if is_complete => true,
            Some(prev) => now.saturating_duration_since(prev) >= PROGRESS_THROTTLE_INTERVAL,
        };

        if !should_emit {
            return None;
        }

        entry.last_emit = Some(now);
        let remaining = total_bytes.saturating_sub(clamped_done);
        let eta_secs = if remaining == 0 {
            Some(0)
        } else if entry.ema_speed_bps > 1.0 {
            Some((remaining as f64 / entry.ema_speed_bps).ceil() as u64)
        } else {
            None
        };

        Some(TransferProgress {
            transfer_id: to_hex(&transfer_id),
            bytes_done: clamped_done,
            total_bytes,
            speed_bytes_per_sec: entry.ema_speed_bps,
            eta_secs,
        })
    }

    /// Removes tracked metrics for `transfer_id` when a transfer finishes or is cancelled.
    pub fn remove(&mut self, transfer_id: &TransferId) {
        self.entries.remove(transfer_id);
    }
}

/// Converts a `p2p-core` [`ContactRecord`] into the IPC [`ContactInfo`] view model.
#[must_use]
pub fn contact_record_to_info(
    rec: ContactRecord,
    status: PeerStatus,
    unread_count: u32,
) -> ContactInfo {
    ContactInfo {
        peer_id: to_hex(&rec.peer_id),
        display_name: rec.display_name,
        trust: rec.trust,
        status,
        auto_accept_files: rec.auto_accept_files,
        unread_count,
        last_seen_ms: rec.last_seen_ms,
    }
}

/// Converts a `p2p-core` [`MessageRecord`] into the IPC [`MessageInfo`] view model.
#[must_use]
pub fn message_record_to_info(rec: MessageRecord) -> MessageInfo {
    MessageInfo {
        msg_id: to_hex(&rec.msg_id),
        peer_id: to_hex(&rec.peer_id),
        from_me: rec.from_me,
        seq: rec.seq,
        hlc: rec.hlc,
        body: rec.body,
        reply_to: rec.reply_to.map(|id| to_hex(&id)),
        status: rec.status,
        created_at_ms: rec.created_at_ms,
    }
}

/// Converts a `p2p-core` [`TransferRecord`] into the IPC [`TransferInfo`] view model.
#[must_use]
pub fn transfer_record_to_info(rec: TransferRecord, live_bytes_done: Option<u64>) -> TransferInfo {
    let computed_bytes = if rec.state == TransferState::Completed {
        rec.size
    } else {
        u64::from(rec.blocks_done)
            .saturating_mul(u64::from(rec.block_size))
            .min(rec.size)
    };
    let bytes_done = live_bytes_done
        .map(|live| live.max(computed_bytes).min(rec.size))
        .unwrap_or(computed_bytes);

    TransferInfo {
        transfer_id: to_hex(&rec.transfer_id),
        peer_id: to_hex(&rec.peer_id),
        outgoing: rec.outgoing,
        file_name: rec.file_name,
        size: rec.size,
        state: rec.state,
        bytes_done,
        local_path: rec.local_path,
        error: rec.error,
        created_at_ms: rec.created_at_ms,
        updated_at_ms: rec.updated_at_ms,
        batch_id: rec.batch_id.map(|b| to_hex(&b)),
        relative_path: rec.relative_path,
    }
}

/// Returns `true` if `state` is terminal and no longer actively transferring.
#[must_use]
pub fn is_terminal_transfer_state(state: TransferState) -> bool {
    matches!(
        state,
        TransferState::Completed
            | TransferState::Failed
            | TransferState::Cancelled
            | TransferState::Rejected
    )
}

/// Converts a `p2p-core` [`GroupRecord`] into the IPC [`GroupInfo`] view model.
#[must_use]
pub fn group_record_to_info(rec: GroupRecord) -> GroupInfo {
    GroupInfo {
        group_id: to_hex(&rec.group_id),
        name: rec.name,
        members: rec.members.iter().map(|m| to_hex(m)).collect(),
        created_at_ms: rec.created_at_ms,
    }
}

/// Converts a `p2p-core` [`GroupMessageRecord`] into the IPC [`GroupMessageInfo`] view model.
#[must_use]
pub fn group_message_record_to_info(rec: GroupMessageRecord) -> GroupMessageInfo {
    GroupMessageInfo {
        group_id: to_hex(&rec.group_id),
        msg_id: to_hex(&rec.msg_id),
        sender_device_id: to_hex(&rec.sender_device_id),
        from_me: rec.from_me,
        hlc: rec.hlc,
        body: rec.body,
        reply_to: rec.reply_to.map(|id| to_hex(&id)),
        created_at_ms: rec.created_at_ms,
    }
}

/// Converts a `p2p-core` [`DeviceRecord`] into the IPC [`DeviceInfo`] view model.
#[must_use]
pub fn device_record_to_info(rec: DeviceRecord, local_device_id: DeviceId) -> DeviceInfo {
    DeviceInfo {
        device_id: to_hex(&rec.device_id),
        account_id: to_hex(&rec.account_id),
        is_local: rec.device_id == local_device_id,
        revoked: rec.revoked,
        issued_at_ms: rec.issued_at_ms,
    }
}

/// Emits a structured `app_error` event to the frontend (SPEC §11.2).
pub fn emit_app_error<R: Runtime>(app: &AppHandle<R>, error: UiError) {
    if let Err(err) = app.emit(event_names::APP_ERROR, error) {
        tracing::warn!(error = %err, "failed to emit app_error event");
    }
}

/// Spawns the background task bridging `p2p-core` [`NodeEvent`]s to Tauri frontend events
/// (SPEC §8.7, §11.2).
pub fn spawn_node_event_bridge<R: Runtime>(
    app: AppHandle<R>,
    state: crate::state::AppState,
    mut rx: mpsc::Receiver<NodeEvent>,
) {
    tauri::async_runtime::spawn(async move {
        let mut throttler = ProgressThrottler::new();

        while let Some(event) = rx.recv().await {
            match event {
                NodeEvent::PeerStatusChanged {
                    peer_id, status, ..
                } => {
                    state.set_peer_status(peer_id, status).await;
                    let payload = PeerStatusChangedEvent {
                        peer_id: to_hex(&peer_id),
                        status,
                    };
                    if let Err(err) = app.emit(event_names::PEER_STATUS_CHANGED, payload) {
                        tracing::warn!(error = %err, "failed to emit peer_status_changed");
                    }
                }
                NodeEvent::PairingRequest(info) => {
                    if let Err(err) = app.emit(event_names::PAIRING_REQUEST, info) {
                        tracing::warn!(error = %err, "failed to emit pairing_request");
                    }
                }
                NodeEvent::MessageReceived(rec) => {
                    let from_me = rec.from_me;
                    let sender_peer = rec.peer_id;
                    let payload = message_record_to_info(rec);
                    if let Err(err) = app.emit(event_names::MESSAGE_RECEIVED, payload) {
                        tracing::warn!(error = %err, "failed to emit message_received");
                    }
                    if !from_me {
                        let sender_name = state
                            .node()
                            .store()
                            .get_contact(sender_peer)
                            .await
                            .ok()
                            .flatten()
                            .map(|c| c.display_name)
                            .unwrap_or_else(|| to_hex(&sender_peer[..4]));
                        maybe_notify_background(
                            &app,
                            &state,
                            "RustP2P",
                            &format!("New message from {sender_name}"),
                        )
                        .await;
                    }
                }
                NodeEvent::MessageStatusChanged {
                    peer_id,
                    msg_id,
                    status,
                } => {
                    let payload = MessageStatusChangedEvent {
                        peer_id: to_hex(&peer_id),
                        msg_id: to_hex(&msg_id),
                        status,
                    };
                    if let Err(err) = app.emit(event_names::MESSAGE_STATUS_CHANGED, payload) {
                        tracing::warn!(error = %err, "failed to emit message_status_changed");
                    }
                }
                NodeEvent::TransferOfferReceived(rec) => {
                    let file_name = rec.file_name.clone();
                    let payload = transfer_record_to_info(rec, None);
                    if let Err(err) = app.emit(event_names::TRANSFER_OFFER_RECEIVED, payload) {
                        tracing::warn!(error = %err, "failed to emit transfer_offer_received");
                    }
                    maybe_notify_background(
                        &app,
                        &state,
                        "RustP2P",
                        &format!("Incoming file: {file_name}"),
                    )
                    .await;
                }
                NodeEvent::TransferStateChanged {
                    transfer_id,
                    peer_id,
                    state: transfer_state,
                    error,
                } => {
                    if is_terminal_transfer_state(transfer_state) {
                        throttler.remove(&transfer_id);
                        state.clear_transfer_progress(&transfer_id).await;
                    }
                    let payload = TransferStateChangedEvent {
                        transfer_id: to_hex(&transfer_id),
                        peer_id: to_hex(&peer_id),
                        state: transfer_state,
                        error,
                    };
                    if let Err(err) = app.emit(event_names::TRANSFER_STATE_CHANGED, payload) {
                        tracing::warn!(error = %err, "failed to emit transfer_state_changed");
                    }
                }
                NodeEvent::TransferProgress {
                    transfer_id,
                    bytes_done,
                    total_bytes,
                } => {
                    state.set_transfer_bytes_done(transfer_id, bytes_done).await;
                    if let Some(progress) =
                        throttler.on_progress(transfer_id, bytes_done, total_bytes, Instant::now())
                        && let Err(err) = app.emit(event_names::TRANSFER_PROGRESS, progress)
                    {
                        tracing::warn!(error = %err, "failed to emit transfer_progress");
                    }
                }
                NodeEvent::GroupMessageReceived(rec) => {
                    let from_me = rec.from_me;
                    let payload = group_message_record_to_info(rec);
                    if let Err(err) = app.emit(event_names::GROUP_MESSAGE_RECEIVED, payload) {
                        tracing::warn!(error = %err, "failed to emit group_message_received");
                    }
                    if !from_me {
                        maybe_notify_background(&app, &state, "RustP2P", "New E2EE group message")
                            .await;
                    }
                }
                NodeEvent::GroupUpdated(rec) => {
                    let payload = group_record_to_info(rec);
                    if let Err(err) = app.emit(event_names::GROUP_UPDATED, payload) {
                        tracing::warn!(error = %err, "failed to emit group_updated");
                    }
                }
                NodeEvent::DeviceSyncApplied { count } => {
                    if let Err(err) = app.emit(event_names::DEVICE_SYNC_APPLIED, count) {
                        tracing::warn!(error = %err, "failed to emit device_sync_applied");
                    }
                }
                NodeEvent::NearbyPeersChanged(peers) => {
                    if let Err(err) = app.emit(event_names::NEARBY_PEERS_CHANGED, peers) {
                        tracing::warn!(error = %err, "failed to emit nearby_peers_changed");
                    }
                }
                NodeEvent::PeerPaired { .. }
                | NodeEvent::ControlMessage { .. }
                | NodeEvent::IncomingFileStream { .. } => {}
            }
        }
    });
}

async fn maybe_notify_background<R: Runtime>(
    app: &AppHandle<R>,
    state: &crate::state::AppState,
    title: &str,
    body: &str,
) {
    let is_foreground = app
        .get_webview_window("main")
        .map(|w| w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false))
        .unwrap_or(false);
    if is_foreground {
        return;
    }
    let enabled = state
        .node()
        .store()
        .load_settings()
        .await
        .map(|s| s.notifications_enabled)
        .unwrap_or(true);
    if !enabled {
        return;
    }
    if let Err(err) = app.notification().builder().title(title).body(body).show() {
        tracing::debug!(error = %err, "failed to display OS notification");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttler_enforces_max_10hz_and_emits_completion_immediately() {
        let mut throttler = ProgressThrottler::new();
        let tid = [0x42u8; 16];
        let t0 = Instant::now();

        // First update always emits.
        let p0 = throttler
            .on_progress(tid, 64 * 1024, 10 * 1024 * 1024, t0)
            .expect("first event emitted");
        assert_eq!(p0.bytes_done, 64 * 1024);

        // Updates within 100ms are throttled.
        assert!(
            throttler
                .on_progress(
                    tid,
                    128 * 1024,
                    10 * 1024 * 1024,
                    t0 + Duration::from_millis(50)
                )
                .is_none()
        );
        assert!(
            throttler
                .on_progress(
                    tid,
                    192 * 1024,
                    10 * 1024 * 1024,
                    t0 + Duration::from_millis(99)
                )
                .is_none()
        );

        // At >= 100ms, emission is allowed again.
        let p1 = throttler
            .on_progress(
                tid,
                256 * 1024,
                10 * 1024 * 1024,
                t0 + Duration::from_millis(100),
            )
            .expect("event at 100ms emitted");
        assert_eq!(p1.bytes_done, 256 * 1024);

        // Reaching 100% emits immediately even 10ms after the previous event.
        let done = throttler
            .on_progress(
                tid,
                10 * 1024 * 1024,
                10 * 1024 * 1024,
                t0 + Duration::from_millis(110),
            )
            .expect("completion emitted immediately");
        assert_eq!(done.bytes_done, 10 * 1024 * 1024);
        assert_eq!(done.eta_secs, Some(0));

        throttler.remove(&tid);
    }

    #[test]
    fn throttler_computes_ema_speed_and_eta_over_1s_windows() {
        let mut throttler = ProgressThrottler::new();
        let tid = [0x11u8; 16];
        let total = 10_000_000u64;
        let t0 = Instant::now();

        let _ = throttler.on_progress(tid, 0, total, t0);

        // Window 1: 1_000_000 bytes in 1.0s -> EMA initialized to 1_000_000 B/s.
        let p1 = throttler
            .on_progress(tid, 1_000_000, total, t0 + Duration::from_secs(1))
            .expect("window 1 emit");
        assert!((p1.speed_bytes_per_sec - 1_000_000.0).abs() < 1.0);
        assert_eq!(p1.eta_secs, Some(9));

        // Window 2: 2_000_000 bytes in 1.0s -> EMA = 0.2 * 2_000_000 + 0.8 * 1_000_000 = 1_200_000 B/s.
        let p2 = throttler
            .on_progress(tid, 3_000_000, total, t0 + Duration::from_secs(2))
            .expect("window 2 emit");
        assert!((p2.speed_bytes_per_sec - 1_200_000.0).abs() < 1.0);
        // Remaining = 7_000_000 / 1_200_000 = 5.833... -> ceil = 6s.
        assert_eq!(p2.eta_secs, Some(6));
    }
}
