//! Shared application state and headless [`Node`] initialization for `src-tauri`
//! (SPEC §5, §6.1, §8.6, §9.4, §13).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use p2p_core::error::CoreError;
use p2p_core::identity::{
    KEYRING_SERVICE, LocalIdentity, OsKeyringStore, load_or_create_db_key_with_service,
};
use p2p_core::net::endpoint::EndpointConfig;
use p2p_core::store::Store;
use p2p_core::{Node, NodeConfig, NodeEvent};
use shared::ids::{PeerId, TransferId};
use shared::limits::MAX_DISPLAY_NAME_BYTES;
use shared::ui_types::{Language, PeerStatus};
use tokio::sync::{RwLock, mpsc};

use crate::logging::cleanup_orphan_part_files;

/// Thread-safe application state managed by Tauri (`app.manage(AppState)`).
#[derive(Clone)]
pub struct AppState {
    node: Node,
    peer_statuses: Arc<RwLock<HashMap<PeerId, PeerStatus>>>,
    transfer_bytes_done: Arc<RwLock<HashMap<TransferId, u64>>>,
    minimize_to_tray: Arc<AtomicBool>,
    log_dir: Arc<PathBuf>,
    shutting_down: Arc<AtomicBool>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Wraps a running [`Node`] in a new [`AppState`] with default log dir and tray behavior.
    #[must_use]
    pub fn new(node: Node) -> Self {
        Self::with_options(node, PathBuf::new(), true)
    }

    /// Wraps a running [`Node`] with explicit `log_dir` and initial `minimize_to_tray` flag.
    #[must_use]
    pub fn with_options(node: Node, log_dir: PathBuf, minimize_to_tray: bool) -> Self {
        Self {
            node,
            peer_statuses: Arc::new(RwLock::new(HashMap::new())),
            transfer_bytes_done: Arc::new(RwLock::new(HashMap::new())),
            minimize_to_tray: Arc::new(AtomicBool::new(minimize_to_tray)),
            log_dir: Arc::new(log_dir),
            shutting_down: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns a reference to the underlying P2P [`Node`].
    #[must_use]
    pub fn node(&self) -> &Node {
        &self.node
    }

    /// Returns whether closing the window should minimize to the System Tray.
    #[must_use]
    pub fn minimize_to_tray(&self) -> bool {
        self.minimize_to_tray.load(Ordering::Relaxed)
    }

    /// Updates the cached `minimize_to_tray` flag after settings change.
    pub fn set_minimize_to_tray(&self, enabled: bool) {
        self.minimize_to_tray.store(enabled, Ordering::Relaxed);
    }

    /// Returns the directory containing rolling log files for diagnostic export.
    #[must_use]
    pub fn log_dir(&self) -> &Path {
        &self.log_dir
    }

    /// Returns the last known connection path status for `peer_id` (default `Offline`).
    pub async fn peer_status(&self, peer_id: &PeerId) -> PeerStatus {
        self.peer_statuses
            .read()
            .await
            .get(peer_id)
            .copied()
            .unwrap_or(PeerStatus::Offline)
    }

    /// Updates the cached connection path status for `peer_id`.
    pub async fn set_peer_status(&self, peer_id: PeerId, status: PeerStatus) {
        self.peer_statuses.write().await.insert(peer_id, status);
    }

    /// Removes cached status when a contact is deleted.
    pub async fn remove_peer_status(&self, peer_id: &PeerId) {
        self.peer_statuses.write().await.remove(peer_id);
    }

    /// Records live `bytes_done` for an active transfer.
    pub async fn set_transfer_bytes_done(&self, transfer_id: TransferId, bytes_done: u64) {
        self.transfer_bytes_done
            .write()
            .await
            .insert(transfer_id, bytes_done);
    }

    /// Returns cached live `bytes_done` for an active transfer, if present.
    pub async fn transfer_bytes_done(&self, transfer_id: &TransferId) -> Option<u64> {
        self.transfer_bytes_done
            .read()
            .await
            .get(transfer_id)
            .copied()
    }

    /// Clears live progress tracking for a transfer that reached a terminal state.
    pub async fn clear_transfer_progress(&self, transfer_id: &TransferId) {
        self.transfer_bytes_done.write().await.remove(transfer_id);
    }

    /// Idempotently shuts down the P2P node cleanly on application exit (SPEC §13).
    pub async fn shutdown_once(&self) {
        if !self.shutting_down.swap(true, Ordering::SeqCst) {
            self.node.shutdown().await;
        }
    }
}

/// Resolves the keyring service namespace and data directory for optional
/// multi-instance testing (`RUSTP2P_PROFILE=alice` / `RUSTP2P_PROFILE=bob`).
#[must_use]
pub fn resolve_profile_paths(base_app_data_dir: &Path) -> (PathBuf, String) {
    match std::env::var("RUSTP2P_PROFILE") {
        Ok(raw) if !raw.trim().is_empty() => {
            let clean: String = raw
                .trim()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(32)
                .collect();
            if clean.is_empty() {
                (base_app_data_dir.to_path_buf(), KEYRING_SERVICE.to_owned())
            } else {
                (
                    base_app_data_dir.join("profiles").join(&clean),
                    format!("{KEYRING_SERVICE}-{clean}"),
                )
            }
        }
        _ => (base_app_data_dir.to_path_buf(), KEYRING_SERVICE.to_owned()),
    }
}

/// Initializes [`LocalIdentity`], encrypted SQLCipher [`Store`], settings, and [`Node`]
/// inside the platform application data directory (SPEC §6.1, §8.6, §9.4, §10).
pub async fn init_node_for_app_dir(
    app_data_dir: &Path,
    default_download_dir: &Path,
    keyring_service: &str,
) -> Result<(Node, mpsc::Receiver<NodeEvent>, bool), CoreError> {
    std::fs::create_dir_all(app_data_dir).map_err(p2p_core::error::StoreError::Io)?;

    let keyring = OsKeyringStore;
    let identity = LocalIdentity::load_or_create_with_service(&keyring, keyring_service)?;
    let db_key = load_or_create_db_key_with_service(&keyring, keyring_service)?;

    let db_path = app_data_dir.join("rustp2p.db");
    let store = Store::open(&db_path, &db_key).await?;

    let mut settings = store.load_settings().await?;
    if settings.download_dir.trim().is_empty() {
        settings.download_dir = default_download_dir.to_string_lossy().into_owned();
        store.save_settings(&settings).await?;
    }

    // Clean up orphaned `.rustp2p-*.part` files older than retention policy (SPEC §8.6, §13).
    cleanup_orphan_part_files(
        Path::new(&settings.download_dir),
        settings.orphan_part_retention_days,
    );

    let minimize_to_tray = settings.minimize_to_tray;

    let display_name = match store.get_setting("display_name".to_owned()).await? {
        Some(name) if !name.trim().is_empty() => name,
        _ => {
            let fallback = default_display_name();
            store
                .set_setting("display_name".to_owned(), fallback.clone())
                .await?;
            fallback
        }
    };

    let endpoint =
        EndpointConfig::production(settings.mdns_enabled, settings.custom_relay_url.as_deref())?;

    let (node, rx) = Node::start_with_secrets(
        identity,
        store,
        NodeConfig {
            display_name,
            endpoint,
        },
        Arc::new(OsKeyringStore),
        keyring_service.to_owned(),
    )
    .await?;

    // Attach HTTP Untrusted Mailbox Server if configured via env var or persisted Settings.
    let effective_mailbox_url = std::env::var("RUSTP2P_MAILBOX_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            settings
                .mailbox_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    if let Some(ref url) = effective_mailbox_url {
        if let Err(err) = node.configure_mailbox_url(Some(url)).await {
            tracing::warn!(url = %url, error = %err, "failed to configure HTTP mailbox");
        } else {
            tracing::info!(url = %url, "attached HTTP untrusted mailbox");
        }
    }

    Ok((node, rx, minimize_to_tray))
}

/// Resolves the effective UI language from OS environment hints when `Language::System`
/// is selected (DECISIONS.md §2).
#[must_use]
pub fn detect_system_language() -> Language {
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            let lower = val.trim().to_ascii_lowercase();
            if lower.starts_with("vi") {
                return Language::Vi;
            }
            if !lower.is_empty() && lower != "c" && lower != "posix" {
                return Language::En;
            }
        }
    }
    Language::En
}

fn default_display_name() -> String {
    let raw = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "RustP2P User".to_owned());
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "RustP2P User".to_owned();
    }
    truncate_utf8(trimmed, MAX_DISPLAY_NAME_BYTES)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
