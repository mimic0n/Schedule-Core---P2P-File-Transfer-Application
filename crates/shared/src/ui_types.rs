//! Shared IPC data types serialized as JSON between `src-tauri` and `src-ui`
//! (SPEC §11.1–§11.3).

use serde::{Deserialize, Serialize};

use crate::hlc::Hlc;
use crate::limits::{
    DEFAULT_AUTO_ACCEPT_MAX_BYTES, DEFAULT_DOWNLOAD_LIMIT_KBPS, DEFAULT_MAX_CONCURRENT_TRANSFERS,
    DEFAULT_MAX_FILE_SIZE_BYTES, DEFAULT_UPLOAD_LIMIT_KBPS,
};

/// Stable error codes returned to the UI for i18n mapping (SPEC §11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidInput,
    InvalidTicket,
    PeerNotFound,
    PeerOffline,
    TransferNotFound,
    FileNotFound,
    InsufficientDiskSpace,
    FileTooLarge,
    PermissionDenied,
    StorageError,
    NetworkError,
    InternalError,
}

/// Structured IPC error returned by all Tauri commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiError {
    pub code: ErrorCode,
    pub message: String,
}

impl UiError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Local node identity shown in the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityInfo {
    /// Hex-encoded 32-byte `EndpointId`.
    pub peer_id: String,
    pub display_name: String,
}

/// Connection path status of a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerStatus {
    Direct,
    Relay,
    Lan,
    Offline,
}

/// Contact verification state (SPEC §9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    Unverified,
    Verified,
}

/// Contact record rendered in the sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactInfo {
    pub peer_id: String,
    pub display_name: String,
    pub trust: TrustLevel,
    pub status: PeerStatus,
    pub auto_accept_files: bool,
    pub unread_count: u32,
    pub last_seen_ms: Option<u64>,
}

/// Options when generating a pairing ticket (SPEC §9.2, §18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketOptions {
    /// If `false` (default, safest), ticket contains only `EndpointId` + relay info.
    pub include_direct_addrs: bool,
    /// Ticket validity duration in hours (default 24).
    pub expires_in_hours: u32,
}

impl Default for TicketOptions {
    fn default() -> Self {
        Self {
            include_direct_addrs: false,
            expires_in_hours: 24,
        }
    }
}

/// Generated pairing ticket string and backend-rendered QR SVG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketInfo {
    pub ticket: String,
    pub qr_svg: String,
    pub expires_at_ms: u64,
}

/// Generated short 6-digit pairing invite (formatted `XXX-XXX`, burn-after-read, short TTL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortInviteInfo {
    /// Formatted 6-digit code (`XXX-XXX`) to read aloud or send via any channel.
    pub code: String,
    /// Unix timestamp in milliseconds when the invite expires on the mailbox server.
    pub expires_at_ms: u64,
}

/// Incoming pairing request awaiting user approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingRequestInfo {
    pub request_id: String,
    pub peer_id: String,
    pub short_id: String,
    pub display_name: String,
}

/// Safety Number and QR SVG for a contact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyNumberInfo {
    pub formatted: String,
    pub qr_payload: String,
    pub qr_svg: String,
}

/// Delivery lifecycle state of a chat message (SPEC §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageStatus {
    Pending,
    Sent,
    Delivered,
    Read,
    Failed,
}

/// Chat message view model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageInfo {
    pub msg_id: String,
    pub peer_id: String,
    pub from_me: bool,
    pub seq: u64,
    pub hlc: Hlc,
    pub body: String,
    pub reply_to: Option<String>,
    pub status: MessageStatus,
    pub created_at_ms: u64,
}

/// File transfer state machine (SPEC §8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Preparing,
    Offered,
    Rejected,
    Accepted,
    Transferring,
    Paused,
    Verifying,
    Completed,
    Failed,
    Cancelled,
}

/// File transfer view model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferInfo {
    pub transfer_id: String,
    pub peer_id: String,
    pub outgoing: bool,
    pub file_name: String,
    pub size: u64,
    pub state: TransferState,
    pub bytes_done: u64,
    pub local_path: Option<String>,
    pub error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    /// Optional hex-encoded `BatchId` grouping multi-recipient or folder transfers (SPEC §19.1).
    #[serde(default)]
    pub batch_id: Option<String>,
    /// Optional sanitized POSIX relative path inside a folder transfer (SPEC §19.1).
    #[serde(default)]
    pub relative_path: Option<String>,
}

/// Result returned when initiating a multi-recipient or folder batch transfer (SPEC §19.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchTransferResult {
    pub batch_id: String,
    pub transfer_ids: Vec<String>,
}

/// Result returned by `check_update` IPC command (SPEC §19.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub available: bool,
    pub version: Option<String>,
    pub notes: Option<String>,
    pub pub_date: Option<String>,
    /// `false` when the build was packaged without a Minisign public key.
    pub configured: bool,
}

/// Linked device record for multi-device management UI (SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub account_id: String,
    pub is_local: bool,
    pub revoked: bool,
    pub issued_at_ms: u64,
}

/// Group conversation view model (SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInfo {
    pub group_id: String,
    pub name: String,
    pub members: Vec<String>,
    pub created_at_ms: u64,
}

/// Group chat message view model (SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMessageInfo {
    pub group_id: String,
    pub msg_id: String,
    pub sender_device_id: String,
    pub from_me: bool,
    pub hlc: Hlc,
    pub body: String,
    #[serde(default)]
    pub reply_to: Option<String>,
    pub created_at_ms: u64,
}

/// Throttled transfer progress event payload (max 10 Hz per transfer, SPEC §8.7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transfer_id: String,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub speed_bytes_per_sec: f64,
    pub eta_secs: Option<u64>,
}

/// Optional filter for `list_transfers` IPC command (SPEC §11.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferFilter {
    /// If set, only return transfers for this hex-encoded `PeerId`.
    pub peer_id: Option<String>,
    /// If `Some(true)`, only return non-terminal transfers.
    pub active_only: Option<bool>,
    /// If set, only return transfers currently in this state.
    pub state: Option<TransferState>,
}

/// Canonical Tauri backend → UI event names (SPEC §11.2).
pub mod event_names {
    pub const PEER_STATUS_CHANGED: &str = "peer_status_changed";
    pub const PAIRING_REQUEST: &str = "pairing_request";
    pub const MESSAGE_RECEIVED: &str = "message_received";
    pub const MESSAGE_STATUS_CHANGED: &str = "message_status_changed";
    pub const TRANSFER_OFFER_RECEIVED: &str = "transfer_offer_received";
    pub const TRANSFER_PROGRESS: &str = "transfer_progress";
    pub const TRANSFER_STATE_CHANGED: &str = "transfer_state_changed";
    pub const GROUP_MESSAGE_RECEIVED: &str = "group_message_received";
    pub const GROUP_UPDATED: &str = "group_updated";
    pub const DEVICE_SYNC_APPLIED: &str = "device_sync_applied";
    pub const NEARBY_PEERS_CHANGED: &str = "nearby_peers_changed";
    pub const APP_ERROR: &str = "app_error";
}

/// Discovered peer on the local LAN via mDNS (1-click nearby pairing without a ticket).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NearbyPeerInfo {
    pub peer_id: String,
    pub short_id: String,
    pub display_name: String,
}

/// Payload for `peer_status_changed` event (SPEC §11.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStatusChangedEvent {
    pub peer_id: String,
    pub status: PeerStatus,
}

/// Payload for `message_status_changed` event (SPEC §11.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageStatusChangedEvent {
    pub peer_id: String,
    pub msg_id: String,
    pub status: MessageStatus,
}

/// Payload for `transfer_state_changed` event (SPEC §11.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStateChangedEvent {
    pub transfer_id: String,
    pub peer_id: String,
    pub state: TransferState,
    pub error: Option<String>,
}

/// Supported UI languages (SPEC §12.3, DECISIONS.md §2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    /// Follow the operating system locale (`vi*` → Vietnamese, otherwise English).
    #[default]
    System,
    Vi,
    En,
}

/// Supported UI color themes (QoL pack).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Dark,
    Light,
    System,
}

const fn default_true() -> bool {
    true
}

/// Application settings persisted in SQLite `settings` table (SPEC §13, §19.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub download_dir: String,
    pub mdns_enabled: bool,
    pub max_file_size_bytes: u64,
    pub max_concurrent_transfers: usize,
    pub auto_accept_max_bytes: u64,
    pub orphan_part_retention_days: u32,
    pub custom_relay_url: Option<String>,
    pub language: Language,
    pub minimize_to_tray: bool,
    /// Upload bandwidth limit in KiB/s (`0` = unlimited, SPEC §19.1).
    #[serde(default)]
    pub upload_limit_kbps: u64,
    /// Download bandwidth limit in KiB/s (`0` = unlimited, SPEC §19.1).
    #[serde(default)]
    pub download_limit_kbps: u64,
    /// Optional HTTP URL of an Untrusted E2EE Mailbox Server (e.g. `http://127.0.0.1:8787`)
    /// used for offline-first group chat and multi-device sync (SPEC §19.3).
    #[serde(default)]
    pub mailbox_url: Option<String>,
    /// UI color theme (`dark`, `light`, or `system`).
    #[serde(default)]
    pub theme: Theme,
    /// Automatically resume interrupted outgoing transfers when a peer reconnects.
    #[serde(default = "default_true")]
    pub auto_resume_transfers: bool,
    /// Emit native OS notifications when messages or file offers arrive in the background.
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    /// Enable LAN Nearby auto-discovery and 1-click ticketless pairing on the local network.
    #[serde(default = "default_true")]
    pub lan_nearby_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            download_dir: String::new(),
            mdns_enabled: true,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            max_concurrent_transfers: DEFAULT_MAX_CONCURRENT_TRANSFERS,
            auto_accept_max_bytes: DEFAULT_AUTO_ACCEPT_MAX_BYTES,
            orphan_part_retention_days: 7,
            custom_relay_url: None,
            language: Language::System,
            minimize_to_tray: true,
            upload_limit_kbps: DEFAULT_UPLOAD_LIMIT_KBPS,
            download_limit_kbps: DEFAULT_DOWNLOAD_LIMIT_KBPS,
            mailbox_url: None,
            theme: Theme::Dark,
            auto_resume_transfers: true,
            notifications_enabled: true,
            lan_nearby_enabled: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_and_ui_error_json_round_trip() {
        let settings = Settings::default();
        let json = serde_json::to_string(&settings).expect("serialize settings");
        let parsed: Settings = serde_json::from_str(&json).expect("deserialize settings");
        assert_eq!(parsed, settings);
        assert!(parsed.mdns_enabled);
        assert_eq!(parsed.language, Language::System);
        assert_eq!(parsed.auto_accept_max_bytes, 0);

        let err = UiError::new(ErrorCode::InsufficientDiskSpace, "Not enough space");
        let json = serde_json::to_string(&err).expect("serialize error");
        assert!(json.contains("INSUFFICIENT_DISK_SPACE"));
        let parsed_err: UiError = serde_json::from_str(&json).expect("deserialize error");
        assert_eq!(parsed_err, err);
    }
}
