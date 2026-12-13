#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Core P2P engine crate for RustP2P (SPEC §5).
//!
//! Exposes the headless [`Node`] API and [`NodeEvent`] stream independent of Tauri/UI.

pub mod chat;
pub mod crypto;
pub mod error;
pub mod files;
pub mod group_sync;
pub mod identity;
pub mod mailbox;
pub mod net;
pub mod store;
pub mod testing;
pub mod trust;

pub use shared;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::EndpointAddr;
use iroh::endpoint::{RecvStream, SendStream};
use iroh_mdns_address_lookup::DiscoveryEvent;
use rand::Rng;
use shared::ids::{
    AccountId, BatchId, DeviceId, GroupId, MsgId, PeerId, TicketId, TransferId, new_batch_id,
    new_msg_id, new_transfer_id, short_peer_id, to_hex,
};
use shared::limits::{
    CAP_APP_E2EE, CAP_FOLDER_TRANSFER, CAP_GROUP_CHAT, CAP_MULTI_DEVICE_SYNC,
    DEFAULT_MAX_CONCURRENT_TRANSFERS, FILE_BLOCK_SIZE, LAN_NEARBY_TICKET_ID,
    MAX_DISPLAY_NAME_BYTES, PROTOCOL_VERSION,
};
use shared::ui_types::{
    MessageStatus, NearbyPeerInfo, PairingRequestInfo, PeerStatus, SafetyNumberInfo,
    ShortInviteInfo, TicketInfo, TicketOptions, TransferState, TrustLevel,
};
use shared::wire::{
    Ack, AckKind, BatchFileOffer, ByeReason, CancelReason, ChatMsg, CloseCode, ControlMsg,
    DeviceCertificate, DeviceRevocation, E2eeEnvelope, FailReason, FileDecision, FileOffer,
    FileResult, FileStreamHeader, FolderOffer, Hello, InnerE2eeMsg, RejectReason, SyncEventPayload,
};
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc, oneshot};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::chat::outbox::{OutboxConfig, flush_peer_outbox};
use crate::chat::service::ChatService;
use crate::crypto::{AccountIdentity, DeviceX25519Key};
use crate::error::{CoreError, FileError, NetError, TrustError};
use crate::files::bandwidth::BandwidthLimiter;
use crate::files::folder::scan_folder;
use crate::files::hashing::{FileHashCache, hash_file_streaming, inspect_regular_file};
use crate::files::receiver::{ReceiverTransferSpec, receive_file_blocks_after_header_with_limiter};
use crate::files::sanitize::{part_file_path, sanitize_filename, sanitize_relative_path};
use crate::files::sender::{SenderTransferSpec, stream_file_blocks_with_limiter};
use crate::group_sync::{DeviceLinkBundle, GroupSyncService, ProcessedE2eeOutcome};
use crate::identity::{LocalIdentity, SecretStore};
use crate::mailbox::{
    HttpMailbox, UntrustedMailbox, decrypt_ticket_with_short_code, encrypt_ticket_with_short_code,
    format_short_code, generate_short_code, normalize_short_code,
};
use crate::net::codec::{read_file_frame, write_file_frame};
use crate::net::endpoint::{
    EndpointConfig, P2pEndpoint, close_connection, connection_peer_status, endpoint_id_to_peer_id,
    peer_id_to_endpoint_id,
};
use crate::net::session::{
    PAIRING_APPROVAL_TIMEOUT, PeerSessionHandle, SessionEvent, SessionState,
    perform_outgoing_pairing, read_incoming_pairing_request, spawn_peer_session,
};
use crate::store::{
    ContactRecord, DeviceRecord, GroupMessageRecord, GroupRecord, MessageRecord, Store,
    TransferRecord,
};
use crate::trust::{PairingTicket, build_safety_number_info, render_qr_svg};

/// Configuration for starting a headless [`Node`].
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub display_name: String,
    pub endpoint: EndpointConfig,
}

/// High-level asynchronous events emitted by [`Node`] to the application/UI layer.
pub enum NodeEvent {
    PeerStatusChanged {
        peer_id: PeerId,
        status: PeerStatus,
        state: SessionState,
    },
    PairingRequest(PairingRequestInfo),
    PeerPaired {
        peer_id: PeerId,
        display_name: String,
    },
    MessageReceived(MessageRecord),
    MessageStatusChanged {
        peer_id: PeerId,
        msg_id: MsgId,
        status: MessageStatus,
    },
    TransferOfferReceived(TransferRecord),
    TransferStateChanged {
        transfer_id: TransferId,
        peer_id: PeerId,
        state: TransferState,
        error: Option<String>,
    },
    TransferProgress {
        transfer_id: TransferId,
        bytes_done: u64,
        total_bytes: u64,
    },
    ControlMessage {
        peer_id: PeerId,
        msg: ControlMsg,
    },
    IncomingFileStream {
        peer_id: PeerId,
        send: SendStream,
        recv: RecvStream,
    },
    GroupMessageReceived(GroupMessageRecord),
    GroupUpdated(GroupRecord),
    DeviceSyncApplied {
        count: usize,
    },
    NearbyPeersChanged(Vec<NearbyPeerInfo>),
}

impl std::fmt::Debug for NodeEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerStatusChanged {
                peer_id,
                status,
                state,
            } => f
                .debug_struct("PeerStatusChanged")
                .field("peer", &short_peer_id(peer_id))
                .field("status", status)
                .field("state", state)
                .finish(),
            Self::PairingRequest(info) => f
                .debug_struct("PairingRequest")
                .field("request_id", &info.request_id)
                .field("short_id", &info.short_id)
                .finish(),
            Self::PeerPaired { peer_id, .. } => f
                .debug_struct("PeerPaired")
                .field("peer", &short_peer_id(peer_id))
                .finish(),
            Self::MessageReceived(rec) => f
                .debug_struct("MessageReceived")
                .field("peer", &short_peer_id(&rec.peer_id))
                .field("seq", &rec.seq)
                .field("status", &rec.status)
                .finish(),
            Self::MessageStatusChanged {
                peer_id, status, ..
            } => f
                .debug_struct("MessageStatusChanged")
                .field("peer", &short_peer_id(peer_id))
                .field("status", status)
                .finish(),
            Self::TransferOfferReceived(rec) => f
                .debug_struct("TransferOfferReceived")
                .field("peer", &short_peer_id(&rec.peer_id))
                .field("size", &rec.size)
                .finish(),
            Self::TransferStateChanged {
                peer_id,
                state,
                error,
                ..
            } => f
                .debug_struct("TransferStateChanged")
                .field("peer", &short_peer_id(peer_id))
                .field("state", state)
                .field("error", error)
                .finish(),
            Self::TransferProgress {
                bytes_done,
                total_bytes,
                ..
            } => f
                .debug_struct("TransferProgress")
                .field("bytes_done", bytes_done)
                .field("total_bytes", total_bytes)
                .finish(),
            Self::ControlMessage { peer_id, .. } => f
                .debug_struct("ControlMessage")
                .field("peer", &short_peer_id(peer_id))
                .finish(),
            Self::IncomingFileStream { peer_id, .. } => f
                .debug_struct("IncomingFileStream")
                .field("peer", &short_peer_id(peer_id))
                .finish(),
            Self::GroupMessageReceived(rec) => f
                .debug_struct("GroupMessageReceived")
                .field("group", &to_hex(&rec.group_id[..4]))
                .field("sender", &short_peer_id(&rec.sender_device_id))
                .finish(),
            Self::GroupUpdated(rec) => f
                .debug_struct("GroupUpdated")
                .field("group", &to_hex(&rec.group_id[..4]))
                .field("members", &rec.members.len())
                .finish(),
            Self::DeviceSyncApplied { count } => f
                .debug_struct("DeviceSyncApplied")
                .field("count", count)
                .finish(),
            Self::NearbyPeersChanged(peers) => f
                .debug_struct("NearbyPeersChanged")
                .field("count", &peers.len())
                .finish(),
        }
    }
}

struct NodeInner {
    peer_id: PeerId,
    endpoint: P2pEndpoint,
    store: Store,
    chat: ChatService,
    group_sync: GroupSyncService,
    outbox_flush_lock: Mutex<()>,
    file_hash_cache: Mutex<FileHashCache>,
    upload_limiter: Arc<BandwidthLimiter>,
    download_limiter: Arc<BandwidthLimiter>,
    active_transfers: Mutex<HashMap<TransferId, CancellationToken>>,
    transfer_semaphore: Arc<Semaphore>,
    display_name: Arc<RwLock<String>>,
    sessions: Mutex<HashMap<PeerId, PeerSessionHandle>>,
    pending_inner_e2ee: Mutex<HashMap<DeviceId, Vec<InnerE2eeMsg>>>,
    pending_envelopes: Mutex<HashMap<DeviceId, Vec<E2eeEnvelope>>>,
    pending_pairings: Mutex<HashMap<String, oneshot::Sender<bool>>>,
    lan_nearby_enabled: Arc<AtomicBool>,
    nearby_peers: Mutex<HashMap<PeerId, (String, EndpointAddr)>>,
    session_event_tx: mpsc::Sender<SessionEvent>,
    node_event_tx: mpsc::Sender<NodeEvent>,
    shutdown: CancellationToken,
}

/// Main headless P2P engine handle.
#[derive(Clone)]
pub struct Node {
    inner: Arc<NodeInner>,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("peer_id_short", &short_peer_id(&self.inner.peer_id))
            .finish()
    }
}

impl Node {
    /// Starts the P2P node: binds the iroh QUIC endpoint, spawns per-contact sessions,
    /// and begins accepting incoming connections.
    pub async fn start(
        identity: LocalIdentity,
        store: Store,
        config: NodeConfig,
    ) -> Result<(Self, mpsc::Receiver<NodeEvent>), CoreError> {
        Self::start_internal(identity, store, config, None).await
    }

    /// Starts the P2P node with persistent [`AccountIdentity`] and [`DeviceX25519Key`]
    /// stored in `secret_store` under `keyring_service` so multi-device links and Double Ratchet
    /// identity keys survive restarts (SPEC §9.4, §19.3).
    pub async fn start_with_secrets(
        identity: LocalIdentity,
        store: Store,
        config: NodeConfig,
        secret_store: Arc<dyn SecretStore>,
        keyring_service: String,
    ) -> Result<(Self, mpsc::Receiver<NodeEvent>), CoreError> {
        Self::start_internal(
            identity,
            store,
            config,
            Some((secret_store, keyring_service)),
        )
        .await
    }

    async fn start_internal(
        identity: LocalIdentity,
        store: Store,
        config: NodeConfig,
        secret_persistence: Option<(Arc<dyn SecretStore>, String)>,
    ) -> Result<(Self, mpsc::Receiver<NodeEvent>), CoreError> {
        validate_display_name(&config.display_name)?;

        let signing_seed = identity.secret_seed_bytes();
        let endpoint = P2pEndpoint::bind(&identity, config.endpoint).await?;
        // Subscribe to mDNS IMMEDIATELY after bind (before any SQLite/keyring I/O) so we never
        // miss initial DiscoveryEvent::Discovered packets from peers already on the LAN.
        let initial_mdns_stream = match endpoint.mdns() {
            Some(mdns) => Some(mdns.subscribe().await),
            None => None,
        };
        let peer_id = endpoint.peer_id();
        let display_name = Arc::new(RwLock::new(config.display_name));
        let chat = ChatService::new(store.clone(), OutboxConfig::default()).await?;
        let group_sync = match secret_persistence {
            Some((secret_store, keyring_service)) => {
                let account = AccountIdentity::load_or_create_with_service(
                    secret_store.as_ref(),
                    &keyring_service,
                )?;
                let device_x25519 = DeviceX25519Key::load_or_create_with_service(
                    secret_store.as_ref(),
                    &keyring_service,
                )?;
                GroupSyncService::new_with_keys(
                    peer_id,
                    signing_seed,
                    account,
                    device_x25519,
                    Some((secret_store, keyring_service)),
                    store.clone(),
                )
                .await?
            }
            None => GroupSyncService::new(peer_id, signing_seed, store.clone()).await?,
        };

        let (node_event_tx, node_event_rx) = mpsc::channel(256);
        let (session_event_tx, session_event_rx) = mpsc::channel(256);
        let shutdown = CancellationToken::new();

        let initial_settings = store.load_settings().await.unwrap_or_default();
        let upload_limiter = Arc::new(BandwidthLimiter::from_kbps(
            initial_settings.upload_limit_kbps,
        ));
        let download_limiter = Arc::new(BandwidthLimiter::from_kbps(
            initial_settings.download_limit_kbps,
        ));
        let lan_nearby_enabled = Arc::new(AtomicBool::new(initial_settings.lan_nearby_enabled));
        if initial_settings.lan_nearby_enabled {
            let initial_name = display_name.read().await.clone();
            endpoint.set_user_data(Some(&format!("rp2p:{initial_name}")));
        }

        let inner = Arc::new(NodeInner {
            peer_id,
            endpoint,
            store,
            chat,
            group_sync,
            outbox_flush_lock: Mutex::new(()),
            file_hash_cache: Mutex::new(FileHashCache::new()),
            upload_limiter,
            download_limiter,
            active_transfers: Mutex::new(HashMap::new()),
            transfer_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_TRANSFERS)),
            display_name,
            sessions: Mutex::new(HashMap::new()),
            pending_inner_e2ee: Mutex::new(HashMap::new()),
            pending_envelopes: Mutex::new(HashMap::new()),
            pending_pairings: Mutex::new(HashMap::new()),
            lan_nearby_enabled,
            nearby_peers: Mutex::new(HashMap::new()),
            session_event_tx,
            node_event_tx,
            shutdown,
        });

        let node = Self { inner };

        // Spawn session managers for all persisted contacts
        let contacts = node.inner.store.list_contacts().await?;
        for contact in contacts {
            node.ensure_session(contact.peer_id, None).await;
        }

        // Spawn internal SessionEvent forwarder
        tokio::spawn(run_session_event_loop(
            Arc::clone(&node.inner),
            session_event_rx,
        ));

        // Spawn periodic outbox retry loop
        tokio::spawn(run_outbox_retry_loop(Arc::clone(&node.inner)));

        // Spawn periodic untrusted mailbox sync loop (active only when a mailbox is attached)
        tokio::spawn(run_mailbox_sync_loop(Arc::clone(&node.inner)));

        // Spawn mDNS LAN Nearby discovery listener using the early subscription
        if let Some(stream) = initial_mdns_stream {
            tokio::spawn(run_mdns_nearby_loop(Arc::clone(&node.inner), stream));
        }

        // Spawn incoming QUIC connection accept loop
        tokio::spawn(run_accept_loop(Arc::clone(&node.inner)));

        tracing::info!(peer = %short_peer_id(&peer_id), "p2p node started");
        Ok((node, node_event_rx))
    }

    /// Returns the local 32-byte [`PeerId`] (`EndpointId`).
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.inner.peer_id
    }

    /// Returns the local `iroh::EndpointAddr`.
    #[must_use]
    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.inner.endpoint.addr()
    }

    /// Returns a reference to the backing [`Store`].
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// Returns the current local display name.
    pub async fn display_name(&self) -> String {
        self.inner.display_name.read().await.clone()
    }

    /// Updates the local display name (validated against `MAX_DISPLAY_NAME_BYTES`).
    pub async fn set_display_name(&self, name: String) -> Result<(), CoreError> {
        validate_display_name(&name)?;
        *self.inner.display_name.write().await = name.clone();
        if self.inner.lan_nearby_enabled.load(Ordering::Relaxed) {
            self.inner
                .endpoint
                .set_user_data(Some(&format!("rp2p:{name}")));
        }
        self.inner
            .store
            .set_setting("display_name".to_owned(), name)
            .await?;
        Ok(())
    }

    /// Enables or disables LAN Nearby auto-discovery and 1-click ticketless pairing at runtime.
    pub async fn set_lan_nearby_enabled(&self, enabled: bool) {
        self.inner
            .lan_nearby_enabled
            .store(enabled, Ordering::Relaxed);
        if enabled {
            let name = self.inner.display_name.read().await.clone();
            self.inner
                .endpoint
                .set_user_data(Some(&format!("rp2p:{name}")));
        } else {
            self.inner.endpoint.set_user_data(None);
        }
        emit_nearby_peers_inner(&self.inner).await;
    }

    /// Lists discovered peers on the local LAN that are not yet in our contacts.
    pub async fn list_nearby_peers(&self) -> Result<Vec<NearbyPeerInfo>, CoreError> {
        collect_nearby_peers_inner(&self.inner).await
    }

    /// Actively rescans the local LAN via a fresh non-advertising mDNS query (~1.5s) and
    /// re-announces our own `rp2p:<name>` user data, bypassing `iroh-mdns-address-lookup`'s
    /// cache suppression for peers that were already running before startup.
    pub async fn rescan_nearby_peers(&self) -> Result<Vec<NearbyPeerInfo>, CoreError> {
        if !self.inner.lan_nearby_enabled.load(Ordering::Relaxed)
            || self.inner.endpoint.mdns().is_none()
        {
            return collect_nearby_peers_inner(&self.inner).await;
        }

        // Re-announce ourselves so peers on the LAN also discover/refresh us.
        let name = self.inner.display_name.read().await.clone();
        self.inner
            .endpoint
            .set_user_data(Some(&format!("rp2p:{name}")));

        if let Ok(scanner) = iroh_mdns_address_lookup::MdnsAddressLookup::builder()
            .advertise(false)
            .build(self.inner.endpoint.inner().id())
        {
            let mut stream = scanner.subscribe().await;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(1600);
            loop {
                tokio::select! {
                    _ = self.inner.shutdown.cancelled() => break,
                    _ = tokio::time::sleep_until(deadline) => break,
                    ev_opt = stream.next() => {
                        let Some(ev) = ev_opt else { break; };
                        process_mdns_discovery_event(&self.inner, ev).await;
                    }
                }
            }
        }

        let list = collect_nearby_peers_inner(&self.inner).await?;
        let _ = self
            .inner
            .node_event_tx
            .send(NodeEvent::NearbyPeersChanged(list.clone()))
            .await;
        Ok(list)
    }

    /// Seeds a nearby peer hint (used by deterministic local tests without multicast).
    pub async fn register_nearby_peer_hint(
        &self,
        peer_id: PeerId,
        display_name: String,
        addr: EndpointAddr,
    ) {
        if peer_id == self.inner.peer_id {
            return;
        }
        self.inner
            .nearby_peers
            .lock()
            .await
            .insert(peer_id, (sanitize_display_name(&display_name), addr));
        emit_nearby_peers_inner(&self.inner).await;
    }

    /// Connects to a discovered LAN Nearby peer and sends a 1-click pairing request without
    /// requiring a manual pairing ticket. On approval, saves as `TrustLevel::Unverified`.
    pub async fn pair_nearby_peer(&self, peer_id: PeerId) -> Result<ContactRecord, CoreError> {
        if !self.inner.lan_nearby_enabled.load(Ordering::Relaxed) {
            return Err(CoreError::InvalidInput(
                "LAN Nearby discovery is disabled in settings".to_owned(),
            ));
        }
        if peer_id == self.inner.peer_id {
            return Err(TrustError::SelfPairing.into());
        }

        let target_addr = {
            let guard = self.inner.nearby_peers.lock().await;
            guard.get(&peer_id).map(|(_, addr)| addr.clone())
        };
        let target_addr = match target_addr {
            Some(addr) => addr,
            None => EndpointAddr::new(peer_id_to_endpoint_id(&peer_id)?),
        };

        let conn = self.inner.endpoint.connect(target_addr.clone()).await?;
        let local_hello = self.build_local_hello().await;

        let ready = perform_outgoing_pairing(conn, local_hello, LAN_NEARBY_TICKET_ID).await?;
        let remote_name = sanitize_display_name(&ready.remote_hello.display_name);
        let now_ms = now_unix_ms();

        let contact = ContactRecord {
            peer_id,
            display_name: remote_name.clone(),
            trust: TrustLevel::Unverified,
            auto_accept_files: false,
            created_at_ms: now_ms,
            last_seen_ms: Some(now_ms),
        };
        self.inner.store.upsert_contact(contact.clone()).await?;

        let handle = self.ensure_session(peer_id, Some(target_addr)).await;
        handle.attach_ready(ready).await?;

        let _ = self
            .inner
            .node_event_tx
            .send(NodeEvent::PeerPaired {
                peer_id,
                display_name: remote_name,
            })
            .await;
        emit_nearby_peers_inner(&self.inner).await;

        tracing::info!(peer = %short_peer_id(&peer_id), "paired with nearby LAN peer");
        Ok(contact)
    }

    /// Generates a single-use, time-bounded pairing ticket and backend QR SVG (SPEC §9.2).
    pub async fn create_ticket(&self, options: TicketOptions) -> Result<TicketInfo, CoreError> {
        let hours = options.expires_in_hours.clamp(1, 24 * 30);
        let now_ms = now_unix_ms();
        let expires_at_ms = now_ms.saturating_add(u64::from(hours) * 3_600_000);

        let mut ticket_id: TicketId = [0u8; 16];
        rand::rng().fill_bytes(&mut ticket_id);

        self.inner
            .store
            .insert_pairing_ticket(ticket_id, expires_at_ms)
            .await?;

        let addr = self.inner.endpoint.addr();
        let ticket =
            PairingTicket::from_endpoint_addr(&addr, ticket_id, options.include_direct_addrs);
        let encoded = ticket.encode()?;
        let qr_svg = render_qr_svg(&encoded)?;

        tracing::info!(
            ticket_short = %to_hex(&ticket_id[..4]),
            include_direct_addrs = options.include_direct_addrs,
            expires_in_hours = hours,
            "created pairing ticket"
        );

        Ok(TicketInfo {
            ticket: encoded,
            qr_svg,
            expires_at_ms,
        })
    }

    /// Generates a short 6-digit pairing code (`XXX-XXX`, default 5-minute TTL, burn-after-read)
    /// by encrypting a fresh one-time `PairingTicket` with Argon2id + XChaCha20-Poly1305 and
    /// uploading only opaque ciphertext to the configured `UntrustedMailbox`.
    pub async fn create_short_invite(
        &self,
        options: TicketOptions,
    ) -> Result<ShortInviteInfo, CoreError> {
        let Some(mailbox) = self.inner.group_sync.mailbox().await else {
            return Err(CoreError::InvalidInput(
                "Chưa cấu hình Mailbox Server URL trong Cài đặt (cần Mailbox để dùng mã mời ngắn 6 số)"
                    .to_owned(),
            ));
        };

        let ticket_info = self.create_ticket(options).await?;
        let ticket_str = ticket_info.ticket;

        let (code_digits, expires_at_ms) = tokio::task::spawn_blocking(move || {
            const DEFAULT_SHORT_INVITE_TTL_SECS: u64 = 300;
            for _attempt in 0..5 {
                let code = generate_short_code();
                let enc = encrypt_ticket_with_short_code(&code, &ticket_str)
                    .map_err(CoreError::InvalidInput)?;
                match mailbox.publish_short_invite(
                    &code,
                    &enc.salt,
                    &enc.nonce,
                    &enc.ciphertext,
                    DEFAULT_SHORT_INVITE_TTL_SECS,
                ) {
                    Ok(exp) => return Ok((code, exp)),
                    Err(err) if err == "code already in use" => continue,
                    Err(err) => return Err(CoreError::Net(NetError::StreamIo(err))),
                }
            }
            Err(CoreError::Net(NetError::StreamIo(
                "failed to allocate unique short invite code".to_owned(),
            )))
        })
        .await
        .map_err(|e| CoreError::InvalidInput(format!("short invite task failed: {e}")))??;

        tracing::info!("published encrypted 6-digit short pairing invite");
        Ok(ShortInviteInfo {
            code: format_short_code(&code_digits),
            expires_at_ms,
        })
    }

    /// Claims a 6-digit short pairing code from the configured `UntrustedMailbox`, decrypts the
    /// underlying `PairingTicket` locally with Argon2id + XChaCha20-Poly1305, and pairs with the peer.
    pub async fn add_contact_from_short_code(
        &self,
        raw_code: &str,
    ) -> Result<ContactRecord, CoreError> {
        let Some(code_digits) = normalize_short_code(raw_code) else {
            return Err(CoreError::InvalidInput(
                "Mã mời ngắn phải gồm đúng 6 chữ số (ví dụ: 482-915)".to_owned(),
            ));
        };
        let Some(mailbox) = self.inner.group_sync.mailbox().await else {
            return Err(CoreError::InvalidInput(
                "Chưa cấu hình Mailbox Server URL trong Cài đặt".to_owned(),
            ));
        };

        let ticket_str = tokio::task::spawn_blocking(move || {
            let record = mailbox
                .claim_short_invite(&code_digits)
                .map_err(|e| CoreError::Net(NetError::StreamIo(e)))?
                .ok_or_else(|| CoreError::Trust(TrustError::TicketExpiredOrUsed))?;
            decrypt_ticket_with_short_code(
                &code_digits,
                &record.salt,
                &record.nonce,
                &record.ciphertext,
            )
            .map_err(|e| CoreError::Trust(TrustError::InvalidTicket(e)))
        })
        .await
        .map_err(|e| CoreError::InvalidInput(format!("claim invite task failed: {e}")))??;

        self.add_contact_from_ticket(&ticket_str).await
    }

    /// Connects to a remote peer using their pairing ticket, requests pairing, and on
    /// approval persists them as an `Unverified` contact with an active session (SPEC §9.2).
    pub async fn add_contact_from_ticket(
        &self,
        ticket_str: &str,
    ) -> Result<ContactRecord, CoreError> {
        let ticket = PairingTicket::decode(ticket_str)?;
        if ticket.peer_id == self.inner.peer_id {
            return Err(TrustError::SelfPairing.into());
        }

        let target_addr = ticket.to_endpoint_addr()?;
        let conn = self.inner.endpoint.connect(target_addr.clone()).await?;
        let local_hello = self.build_local_hello().await;

        let ready = perform_outgoing_pairing(conn, local_hello, ticket.ticket_id).await?;
        let remote_name = sanitize_display_name(&ready.remote_hello.display_name);
        let now_ms = now_unix_ms();

        let contact = ContactRecord {
            peer_id: ticket.peer_id,
            display_name: remote_name.clone(),
            trust: TrustLevel::Unverified,
            auto_accept_files: false,
            created_at_ms: now_ms,
            last_seen_ms: Some(now_ms),
        };
        self.inner.store.upsert_contact(contact.clone()).await?;

        let handle = self.ensure_session(ticket.peer_id, Some(target_addr)).await;
        handle.attach_ready(ready).await?;

        let _ = self
            .inner
            .node_event_tx
            .send(NodeEvent::PeerPaired {
                peer_id: ticket.peer_id,
                display_name: remote_name,
            })
            .await;

        tracing::info!(peer = %short_peer_id(&ticket.peer_id), "paired with remote peer");
        Ok(contact)
    }

    /// Responds (`accept = true/false`) to a pending incoming pairing request (SPEC §9.2).
    pub async fn respond_pairing(&self, request_id: &str, accept: bool) -> Result<(), CoreError> {
        let sender = {
            let mut guard = self.inner.pending_pairings.lock().await;
            guard.remove(request_id)
        };
        let Some(tx) = sender else {
            return Err(TrustError::PairingRequestNotFound.into());
        };
        tx.send(accept)
            .map_err(|_| CoreError::Trust(TrustError::PairingRequestNotFound))
    }

    /// Lists all contacts in the local address book.
    pub async fn list_contacts(&self) -> Result<Vec<ContactRecord>, CoreError> {
        Ok(self.inner.store.list_contacts().await?)
    }

    /// Removes a contact from the address book and shuts down their session with `ByeReason::Removed`.
    pub async fn remove_contact(&self, peer_id: PeerId) -> Result<bool, CoreError> {
        let removed = self.inner.store.remove_contact(peer_id).await?;
        let handle = {
            let mut guard = self.inner.sessions.lock().await;
            guard.remove(&peer_id)
        };
        if let Some(h) = handle {
            h.shutdown(ByeReason::Removed).await;
        }
        Ok(removed)
    }

    /// Marks a contact as `Verified` or `Unverified` (SPEC §9.3).
    pub async fn set_contact_trust(
        &self,
        peer_id: PeerId,
        verified: bool,
    ) -> Result<bool, CoreError> {
        let level = if verified {
            TrustLevel::Verified
        } else {
            TrustLevel::Unverified
        };
        Ok(self.inner.store.set_contact_trust(peer_id, level).await?)
    }

    /// Updates whether incoming files from `peer_id` are auto-accepted when `Verified` (QoL).
    pub async fn set_contact_auto_accept(
        &self,
        peer_id: PeerId,
        enabled: bool,
    ) -> Result<bool, CoreError> {
        Ok(self
            .inner
            .store
            .set_contact_auto_accept(peer_id, enabled)
            .await?)
    }

    /// Computes the symmetric Safety Number and QR SVG for a known contact (SPEC §9.3).
    pub async fn get_safety_number(&self, peer_id: PeerId) -> Result<SafetyNumberInfo, CoreError> {
        if self.inner.store.get_contact(peer_id).await?.is_none() {
            return Err(TrustError::ContactNotFound.into());
        }
        Ok(build_safety_number_info(&self.inner.peer_id, &peer_id)?)
    }

    /// Registers a peer's known `EndpointAddr` and triggers an immediate connection attempt.
    pub async fn connect_peer(&self, addr: EndpointAddr) -> Result<(), CoreError> {
        let peer_id = endpoint_id_to_peer_id(addr.id);
        if self.inner.store.get_contact(peer_id).await?.is_none() {
            return Err(TrustError::ContactNotFound.into());
        }
        let handle = self.ensure_session(peer_id, Some(addr.clone())).await;
        handle.update_addr(addr).await?;
        Ok(())
    }

    /// Sends a [`ControlMsg`] directly over the peer's active Control stream.
    pub async fn send_control(&self, peer_id: PeerId, msg: ControlMsg) -> Result<(), CoreError> {
        let handle = {
            let guard = self.inner.sessions.lock().await;
            guard.get(&peer_id).cloned()
        };
        let Some(h) = handle else {
            return Err(NetError::UnknownPeer.into());
        };
        h.send_control(msg).await?;
        Ok(())
    }

    /// Persists a chat message to SQLite + outbox (`Pending`) and immediately attempts
    /// delivery if the peer is online. Returns `MsgId` immediately (SPEC §8.3, §11.1).
    pub async fn send_message(
        &self,
        peer_id: PeerId,
        body: String,
        reply_to: Option<MsgId>,
    ) -> Result<MsgId, CoreError> {
        let record = self
            .inner
            .chat
            .prepare_outgoing(peer_id, body, reply_to, now_unix_ms())
            .await?;

        let _ = self
            .inner
            .node_event_tx
            .send(NodeEvent::MessageStatusChanged {
                peer_id,
                msg_id: record.msg_id,
                status: MessageStatus::Pending,
            })
            .await;

        let handle = self.ensure_session(peer_id, None).await;
        let _ = handle.trigger_reconnect().await;
        flush_peer_outbox_inner(&self.inner, peer_id).await;

        // Replicate outgoing message to other linked devices (Self-Group E2EE sync, SPEC §19.3).
        let _ = broadcast_sync_event_inner(
            &self.inner,
            record.hlc,
            SyncEventPayload::DirectMessage {
                peer_id,
                msg_id: record.msg_id,
                from_me: true,
                seq: record.seq,
                hlc: record.hlc,
                body: record.body,
                reply_to: record.reply_to,
                created_at_ms: record.created_at_ms,
            },
        )
        .await;

        Ok(record.msg_id)
    }

    /// Lists paginated chat messages for `peer_id` in ascending HLC order (SPEC §8.2, §11.1).
    pub async fn list_messages(
        &self,
        peer_id: PeerId,
        before: Option<MsgId>,
        limit: u32,
    ) -> Result<Vec<MessageRecord>, CoreError> {
        self.inner.chat.list_messages(peer_id, before, limit).await
    }

    /// Marks incoming messages from `peer_id` up to `up_to_msg_id` as `Read` and sends
    /// `Ack::Read` over the Control stream if online (SPEC §8.1, §11.1).
    pub async fn mark_read(
        &self,
        peer_id: PeerId,
        up_to_msg_id: MsgId,
    ) -> Result<usize, CoreError> {
        let marked_ids = self.inner.chat.mark_read(peer_id, up_to_msg_id).await?;
        let count = marked_ids.len();
        if count > 0 {
            let handle = {
                let guard = self.inner.sessions.lock().await;
                guard.get(&peer_id).cloned()
            };
            if let Some(h) = handle {
                for msg_id in marked_ids {
                    let _ = h
                        .send_control(ControlMsg::Ack(Ack {
                            msg_id,
                            kind: AckKind::Read,
                        }))
                        .await;
                }
            }
            let _ = broadcast_sync_event_inner(
                &self.inner,
                shared::hlc::Hlc::new(now_unix_ms(), 0),
                SyncEventPayload::ReadReceipt {
                    peer_id,
                    up_to_msg_id,
                },
            )
            .await;
        }
        Ok(count)
    }

    /// Re-enqueues a `Failed` outgoing message into `outbox` and triggers delivery (SPEC §8.1).
    pub async fn retry_message(&self, peer_id: PeerId, msg_id: MsgId) -> Result<bool, CoreError> {
        let requeued = self
            .inner
            .chat
            .retry_failed_message(peer_id, msg_id, now_unix_ms())
            .await?;
        if requeued {
            let _ = self
                .inner
                .node_event_tx
                .send(NodeEvent::MessageStatusChanged {
                    peer_id,
                    msg_id,
                    status: MessageStatus::Pending,
                })
                .await;
            flush_peer_outbox_inner(&self.inner, peer_id).await;
        }
        Ok(requeued)
    }

    /// Sends a raw [`ChatMsg`] directly over the peer's active Control stream (low-level helper).
    pub async fn send_chat_raw(&self, peer_id: PeerId, msg: ChatMsg) -> Result<(), CoreError> {
        self.send_control(peer_id, ControlMsg::Chat(msg)).await
    }

    // -------------------------------------------------------------------------
    // File Transfers (SPEC §8.4–§8.6, §11.1)
    // -------------------------------------------------------------------------

    /// Hot-reloads the shared upload and download bandwidth limits in KiB/s (`0` = unlimited)
    /// without interrupting active transfers (SPEC §19.1).
    pub fn set_bandwidth_limits(&self, upload_kbps: u64, download_kbps: u64) {
        self.inner.upload_limiter.set_limit_kbps(upload_kbps);
        self.inner.download_limiter.set_limit_kbps(download_kbps);
    }

    /// Prepares a local file (streaming SHA-256 with `(path, size, mtime)` cache), persists
    /// the outgoing transfer in SQLite, and sends `FileOffer` to `peer_id`.
    pub async fn offer_file(
        &self,
        peer_id: PeerId,
        path: impl AsRef<Path>,
    ) -> Result<TransferId, CoreError> {
        self.offer_file_internal(peer_id, path.as_ref(), None, None)
            .await
    }

    /// Offers one or more regular files to multiple peers under a single `BatchId`, hashing each
    /// unique source file only once via `file_hash_cache` (SPEC §19.1).
    pub async fn offer_files_to_peers(
        &self,
        peer_ids: &[PeerId],
        paths: &[PathBuf],
    ) -> Result<(BatchId, Vec<TransferId>), CoreError> {
        if peer_ids.is_empty() || paths.is_empty() {
            return Err(CoreError::InvalidInput(
                "peer_ids and paths must not be empty".to_owned(),
            ));
        }
        for &peer_id in peer_ids {
            if self.inner.store.get_contact(peer_id).await?.is_none() {
                return Err(TrustError::ContactNotFound.into());
            }
        }
        let settings = self.inner.store.load_settings().await?;
        for path in paths {
            let meta = tokio::fs::symlink_metadata(path)
                .await
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => FileError::FileNotFound,
                    _ => FileError::Io(e),
                })?;
            if meta.file_type().is_symlink() {
                return Err(FileError::UnsafePath.into());
            }
            let fp = inspect_regular_file(path).await?;
            if fp.size > settings.max_file_size_bytes {
                return Err(FileError::FileTooLarge {
                    size: fp.size,
                    max: settings.max_file_size_bytes,
                }
                .into());
            }
        }

        let batch_id = new_batch_id();
        let mut transfer_ids = Vec::with_capacity(peer_ids.len() * paths.len());
        for path in paths {
            // Ensure file is hashed once into cache before fanning out to all recipients.
            let _ = self.compute_or_get_file_hash(path).await?;
            for &peer_id in peer_ids {
                let tid = self
                    .offer_file_internal(peer_id, path, Some(batch_id), None)
                    .await?;
                transfer_ids.push(tid);
            }
        }
        Ok((batch_id, transfer_ids))
    }

    /// Scans `folder_path` (skipping symlinks, enforcing depth/file limits), announces a
    /// `FolderOffer` manifest to each recipient peer, and offers every file with its sanitized
    /// POSIX `relative_path` under a shared `BatchId` (SPEC §19.1).
    pub async fn offer_folder(
        &self,
        peer_ids: &[PeerId],
        folder_path: impl AsRef<Path>,
    ) -> Result<(BatchId, Vec<TransferId>), CoreError> {
        if peer_ids.is_empty() {
            return Err(CoreError::InvalidInput(
                "peer_ids must not be empty".to_owned(),
            ));
        }
        for &peer_id in peer_ids {
            if self.inner.store.get_contact(peer_id).await?.is_none() {
                return Err(TrustError::ContactNotFound.into());
            }
        }

        let scanned = scan_folder(folder_path.as_ref()).await?;
        if scanned.files.is_empty() {
            return Err(CoreError::InvalidInput(
                "selected folder contains no regular files".to_owned(),
            ));
        }

        let settings = self.inner.store.load_settings().await?;
        for f in &scanned.files {
            if f.size > settings.max_file_size_bytes {
                return Err(FileError::FileTooLarge {
                    size: f.size,
                    max: settings.max_file_size_bytes,
                }
                .into());
            }
        }

        let batch_id = new_batch_id();
        let total_files = u32::try_from(scanned.files.len()).unwrap_or(u32::MAX);
        let folder_offer = FolderOffer {
            batch_id,
            root_name: scanned.root_name.clone(),
            total_files,
            total_bytes: scanned.total_bytes,
            manifest_sha256: scanned.manifest_sha256,
        };
        for &peer_id in peer_ids {
            self.send_control(peer_id, ControlMsg::FolderOffer(folder_offer.clone()))
                .await?;
        }

        let mut transfer_ids = Vec::with_capacity(peer_ids.len() * scanned.files.len());
        for f in &scanned.files {
            let _ = self.compute_or_get_file_hash(&f.abs_path).await?;
            for &peer_id in peer_ids {
                let tid = self
                    .offer_file_internal(
                        peer_id,
                        &f.abs_path,
                        Some(batch_id),
                        Some(f.relative_path.clone()),
                    )
                    .await?;
                transfer_ids.push(tid);
            }
        }

        Ok((batch_id, transfer_ids))
    }

    async fn compute_or_get_file_hash(
        &self,
        path: &Path,
    ) -> Result<(crate::files::hashing::FileFingerprint, [u8; 32]), CoreError> {
        let fp = inspect_regular_file(path).await?;
        let cached_sha = {
            let cache = self.inner.file_hash_cache.lock().await;
            cache.get(path, fp)
        };
        let sha256 = match cached_sha {
            Some(h) => h,
            None => {
                let (h, _) = hash_file_streaming(path, |_| {}).await?;
                let mut cache = self.inner.file_hash_cache.lock().await;
                cache.insert(path.to_path_buf(), fp, h);
                h
            }
        };
        Ok((fp, sha256))
    }

    async fn offer_file_internal(
        &self,
        peer_id: PeerId,
        path: &Path,
        batch_id: Option<BatchId>,
        relative_path: Option<String>,
    ) -> Result<TransferId, CoreError> {
        if self.inner.store.get_contact(peer_id).await?.is_none() {
            return Err(TrustError::ContactNotFound.into());
        }
        let path_buf = path.to_path_buf();
        let fp = inspect_regular_file(&path_buf).await?;
        let settings = self.inner.store.load_settings().await?;
        if fp.size > settings.max_file_size_bytes {
            return Err(FileError::FileTooLarge {
                size: fp.size,
                max: settings.max_file_size_bytes,
            }
            .into());
        }

        let file_name = path_buf
            .file_name()
            .and_then(|s| s.to_str())
            .map(sanitize_filename)
            .unwrap_or_else(|| crate::files::sanitize::FALLBACK_FILENAME.to_owned());

        let transfer_id = new_transfer_id();
        let now = now_unix_ms();

        // Persist `Preparing` state before hashing so UI sees preparation progress.
        let mut record = TransferRecord {
            transfer_id,
            peer_id,
            outgoing: true,
            file_name: file_name.clone(),
            size: fp.size,
            sha256: [0u8; 32],
            block_size: FILE_BLOCK_SIZE,
            state: TransferState::Preparing,
            local_path: Some(path_buf.to_string_lossy().into_owned()),
            src_mtime: fp.mtime_unix,
            blocks_done: 0,
            error: None,
            created_at_ms: now,
            updated_at_ms: now,
            batch_id,
            relative_path: relative_path.clone(),
        };
        self.inner.store.upsert_transfer(record.clone()).await?;
        emit_transfer_state(
            &self.inner,
            transfer_id,
            peer_id,
            TransferState::Preparing,
            None,
        )
        .await;

        let (_, sha256) = self.compute_or_get_file_hash(&path_buf).await?;

        record.sha256 = sha256;
        record.state = TransferState::Offered;
        record.updated_at_ms = now_unix_ms();
        self.inner.store.upsert_transfer(record).await?;

        let offer = FileOffer {
            transfer_id,
            file_name,
            size: fp.size,
            block_size: FILE_BLOCK_SIZE,
            sha256,
            mtime_unix: fp.mtime_unix,
        };
        let wire_msg = match batch_id {
            Some(bid) => ControlMsg::BatchFileOffer(BatchFileOffer {
                offer,
                batch_id: bid,
                relative_path,
            }),
            None => ControlMsg::FileOffer(offer),
        };
        self.send_control(peer_id, wire_msg).await?;
        emit_transfer_state(
            &self.inner,
            transfer_id,
            peer_id,
            TransferState::Offered,
            None,
        )
        .await;

        tracing::info!(
            peer = %short_peer_id(&peer_id),
            size = fp.size,
            "sent file transfer offer"
        );
        Ok(transfer_id)
    }

    /// Accepts or rejects an incoming `FileOffer` (SPEC §8.4, §11.1).
    pub async fn respond_offer(
        &self,
        transfer_id: TransferId,
        accept: bool,
        save_dir: Option<PathBuf>,
    ) -> Result<(), CoreError> {
        let Some(mut rec) = self.inner.store.get_transfer(transfer_id).await? else {
            return Err(FileError::TransferNotFound.into());
        };
        if rec.outgoing {
            return Err(CoreError::InvalidInput(
                "cannot respond to an outgoing transfer offer".to_owned(),
            ));
        }

        if !accept {
            rec.state = TransferState::Rejected;
            rec.updated_at_ms = now_unix_ms();
            self.inner.store.upsert_transfer(rec.clone()).await?;
            let _ = self
                .send_control(
                    rec.peer_id,
                    ControlMsg::FileDecision(FileDecision::Reject {
                        transfer_id,
                        reason: RejectReason::User,
                    }),
                )
                .await;
            emit_transfer_state(
                &self.inner,
                transfer_id,
                rec.peer_id,
                TransferState::Rejected,
                None,
            )
            .await;
            return Ok(());
        }

        let download_dir = match save_dir {
            Some(dir) => dir,
            None => {
                let settings = self.inner.store.load_settings().await?;
                if settings.download_dir.is_empty() {
                    std::env::temp_dir().join("rustp2p-downloads")
                } else {
                    PathBuf::from(settings.download_dir)
                }
            }
        };
        std::fs::create_dir_all(&download_dir).map_err(FileError::Io)?;

        rec.local_path = Some(download_dir.to_string_lossy().into_owned());
        rec.state = TransferState::Accepted;
        rec.updated_at_ms = now_unix_ms();
        self.inner.store.upsert_transfer(rec.clone()).await?;

        let have_blocks = self.inner.store.get_verified_blocks(transfer_id).await?;
        self.send_control(
            rec.peer_id,
            ControlMsg::FileDecision(FileDecision::Accept {
                transfer_id,
                have_blocks,
            }),
        )
        .await?;
        emit_transfer_state(
            &self.inner,
            transfer_id,
            rec.peer_id,
            TransferState::Accepted,
            None,
        )
        .await;
        Ok(())
    }

    /// Pauses an active transfer while preserving `.part` and verified blocks for resume (SPEC §8.5).
    pub async fn pause_transfer(&self, transfer_id: TransferId) -> Result<(), CoreError> {
        let Some(mut rec) = self.inner.store.get_transfer(transfer_id).await? else {
            return Err(FileError::TransferNotFound.into());
        };
        if let Some(tok) = self
            .inner
            .active_transfers
            .lock()
            .await
            .remove(&transfer_id)
        {
            tok.cancel();
        }
        rec.state = TransferState::Paused;
        rec.updated_at_ms = now_unix_ms();
        self.inner.store.upsert_transfer(rec.clone()).await?;
        emit_transfer_state(
            &self.inner,
            transfer_id,
            rec.peer_id,
            TransferState::Paused,
            None,
        )
        .await;
        Ok(())
    }

    /// Resumes a paused or interrupted transfer using the same `transfer_id` and verified
    /// `have_blocks` (SPEC §8.6).
    pub async fn resume_transfer(&self, transfer_id: TransferId) -> Result<(), CoreError> {
        let Some(mut rec) = self.inner.store.get_transfer(transfer_id).await? else {
            return Err(FileError::TransferNotFound.into());
        };
        rec.state = TransferState::Accepted;
        rec.error = None;
        rec.updated_at_ms = now_unix_ms();
        self.inner.store.upsert_transfer(rec.clone()).await?;

        if rec.outgoing {
            let offer = FileOffer {
                transfer_id,
                file_name: rec.file_name,
                size: rec.size,
                block_size: rec.block_size,
                sha256: rec.sha256,
                mtime_unix: rec.src_mtime,
            };
            let wire_msg = match rec.batch_id {
                Some(bid) => ControlMsg::BatchFileOffer(BatchFileOffer {
                    offer,
                    batch_id: bid,
                    relative_path: rec.relative_path,
                }),
                None => ControlMsg::FileOffer(offer),
            };
            self.send_control(rec.peer_id, wire_msg).await?;
        } else {
            let have_blocks = self.inner.store.get_verified_blocks(transfer_id).await?;
            self.send_control(
                rec.peer_id,
                ControlMsg::FileDecision(FileDecision::Accept {
                    transfer_id,
                    have_blocks,
                }),
            )
            .await?;
        }
        Ok(())
    }

    /// Cancels a transfer, notifies the peer, and cleans up `.part` + `transfer_blocks`.
    pub async fn cancel_transfer(&self, transfer_id: TransferId) -> Result<(), CoreError> {
        let Some(mut rec) = self.inner.store.get_transfer(transfer_id).await? else {
            return Err(FileError::TransferNotFound.into());
        };
        if let Some(tok) = self
            .inner
            .active_transfers
            .lock()
            .await
            .remove(&transfer_id)
        {
            tok.cancel();
        }
        if !rec.outgoing
            && let Some(dir) = &rec.local_path
            && let Ok(part) = part_file_path(Path::new(dir), &transfer_id)
        {
            let _ = tokio::fs::remove_file(part).await;
        }
        let _ = self.inner.store.clear_verified_blocks(transfer_id).await;
        rec.state = TransferState::Cancelled;
        rec.updated_at_ms = now_unix_ms();
        self.inner.store.upsert_transfer(rec.clone()).await?;
        let _ = self
            .send_control(
                rec.peer_id,
                ControlMsg::FileCancel {
                    transfer_id,
                    reason: CancelReason::User,
                },
            )
            .await;
        emit_transfer_state(
            &self.inner,
            transfer_id,
            rec.peer_id,
            TransferState::Cancelled,
            None,
        )
        .await;
        Ok(())
    }

    /// Lists all persisted file transfers.
    pub async fn list_transfers(&self) -> Result<Vec<TransferRecord>, CoreError> {
        Ok(self.inner.store.list_transfers().await?)
    }

    // -------------------------------------------------------------------------
    // Stage 11: Account/Device Identity, E2EE Group Chat & Multi-Device Sync
    // -------------------------------------------------------------------------

    /// Returns this user's root 32-byte `AccountId`.
    pub async fn account_id(&self) -> AccountId {
        self.inner.group_sync.account_id().await
    }

    /// Returns this device's signed [`DeviceCertificate`].
    pub async fn device_certificate(&self) -> DeviceCertificate {
        self.inner.group_sync.local_certificate().await
    }

    /// Verifies and registers a remote device's signed [`DeviceCertificate`].
    pub async fn register_device_certificate(
        &self,
        cert: DeviceCertificate,
    ) -> Result<(), CoreError> {
        self.inner.group_sync.register_remote_cert(cert).await
    }

    /// Attaches an optional untrusted store-and-forward mailbox for offline E2EE delivery.
    pub async fn attach_mailbox(&self, mailbox: Arc<dyn UntrustedMailbox>) {
        self.inner.group_sync.attach_mailbox(mailbox).await;
        self.inner.group_sync.publish_local_cert_to_mailbox().await;
    }

    /// Configures (or clears) an HTTP Untrusted Mailbox Server URL at runtime
    /// (e.g. `Some("http://127.0.0.1:8787")`).
    pub async fn configure_mailbox_url(&self, url: Option<&str>) -> Result<(), CoreError> {
        match url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let mb = HttpMailbox::new(raw).map_err(CoreError::InvalidInput)?;
                self.attach_mailbox(Arc::new(mb)).await;
                let _ = self.sync_from_mailbox().await;
                Ok(())
            }
            None => {
                self.inner.group_sync.detach_mailbox().await;
                Ok(())
            }
        }
    }

    /// Exports a [`DeviceLinkBundle`] to link a secondary device under the same `AccountId`.
    pub async fn create_device_link_bundle(&self) -> DeviceLinkBundle {
        self.inner.group_sync.create_device_link_bundle().await
    }

    /// Links this device to an existing account using `bundle` and returns its newly signed cert.
    pub async fn link_device_from_bundle(
        &self,
        bundle: DeviceLinkBundle,
    ) -> Result<DeviceCertificate, CoreError> {
        self.inner.group_sync.link_from_bundle(bundle).await
    }

    /// Pushes encrypted history + read-state sync events to a newly linked device (direct P2P
    /// if online, or untrusted mailbox if offline).
    pub async fn push_history_sync_to_device(
        &self,
        target_device_id: DeviceId,
    ) -> Result<usize, CoreError> {
        let envelopes = self
            .inner
            .group_sync
            .prepare_history_sync_for_device(target_device_id)
            .await?;
        let count = envelopes.len();
        for env in envelopes {
            deliver_e2ee_envelope_inner(&self.inner, env).await?;
        }
        Ok(count)
    }

    /// Revokes a linked device and broadcasts the signed revocation to connected peers.
    pub async fn revoke_device(
        &self,
        target_device_id: DeviceId,
    ) -> Result<DeviceRevocation, CoreError> {
        let rev = self
            .inner
            .group_sync
            .revoke_device(target_device_id)
            .await?;
        let handles: Vec<PeerSessionHandle> = {
            let guard = self.inner.sessions.lock().await;
            guard.values().cloned().collect()
        };
        for h in handles {
            let _ = h.send_control(ControlMsg::DeviceRevoke(rev.clone())).await;
        }
        Ok(rev)
    }

    /// Lists all devices linked to this account.
    pub async fn list_linked_devices(&self) -> Result<Vec<DeviceRecord>, CoreError> {
        self.inner.group_sync.list_linked_devices().await
    }

    /// Creates an E2EE group conversation and distributes encrypted invites + Sender Keys
    /// to all member devices (P2P if online, queued until DeviceCert/session ready, or
    /// untrusted mailbox fallback if attached).
    pub async fn create_group(
        &self,
        name: String,
        members: Vec<DeviceId>,
    ) -> Result<GroupRecord, CoreError> {
        let (group, payloads) = self
            .inner
            .group_sync
            .create_group_and_prepare_payloads(name, members)
            .await?;
        for (member_id, inner_msg) in payloads {
            deliver_inner_e2ee_inner(&self.inner, member_id, inner_msg).await?;
        }
        let _ = self
            .inner
            .node_event_tx
            .send(NodeEvent::GroupUpdated(group.clone()))
            .await;
        Ok(group)
    }

    /// Sends an offline-first E2EE group message (Sender Key + Double Ratchet delivery/queue).
    pub async fn send_group_message(
        &self,
        group_id: GroupId,
        body: String,
    ) -> Result<MsgId, CoreError> {
        self.send_group_message_with_reply(group_id, body, None)
            .await
    }

    /// Sends an offline-first E2EE group message with an optional `reply_to` reference.
    pub async fn send_group_message_with_reply(
        &self,
        group_id: GroupId,
        body: String,
        reply_to: Option<MsgId>,
    ) -> Result<MsgId, CoreError> {
        let hlc = shared::hlc::Hlc::new(now_unix_ms(), 0);
        let (rec, _group_env, payloads) = self
            .inner
            .group_sync
            .prepare_group_message_payloads(group_id, body, reply_to, hlc)
            .await?;
        for (member_id, inner_msg) in payloads {
            deliver_inner_e2ee_inner(&self.inner, member_id, inner_msg).await?;
        }
        let _ = self
            .inner
            .node_event_tx
            .send(NodeEvent::GroupMessageReceived(rec.clone()))
            .await;
        Ok(rec.msg_id)
    }

    /// Deletes a direct chat message locally (and removes any pending outbox entry).
    pub async fn delete_message(&self, peer_id: PeerId, msg_id: MsgId) -> Result<bool, CoreError> {
        Ok(self.inner.store.delete_message(peer_id, msg_id).await?)
    }

    /// Deletes a group chat message locally.
    pub async fn delete_group_message(
        &self,
        group_id: GroupId,
        msg_id: MsgId,
    ) -> Result<bool, CoreError> {
        Ok(self
            .inner
            .store
            .delete_group_message(group_id, msg_id)
            .await?)
    }

    /// Lists all persisted group conversations.
    pub async fn list_groups(&self) -> Result<Vec<GroupRecord>, CoreError> {
        Ok(self.inner.store.list_groups().await?)
    }

    /// Lists persisted messages for `group_id` in ascending HLC order.
    pub async fn list_group_messages(
        &self,
        group_id: GroupId,
        limit: u32,
    ) -> Result<Vec<GroupMessageRecord>, CoreError> {
        Ok(self
            .inner
            .store
            .list_group_messages(group_id, limit)
            .await?)
    }

    /// Pulls and decrypts all queued opaque E2EE envelopes for this device from the attached
    /// untrusted mailbox.
    pub async fn sync_from_mailbox(&self) -> Result<ProcessedE2eeOutcome, CoreError> {
        let outcome = self.inner.group_sync.sync_from_mailbox().await?;
        emit_e2ee_outcome(&self.inner, None, &outcome).await;
        Ok(outcome)
    }

    /// Gracefully shuts down all peer sessions (sending `Bye`) and closes the QUIC endpoint
    /// (SPEC §13).
    pub async fn shutdown(&self) {
        self.inner.shutdown.cancel();
        let handles: Vec<PeerSessionHandle> = {
            let mut guard = self.inner.sessions.lock().await;
            guard.drain().map(|(_, h)| h).collect()
        };
        for handle in handles {
            handle.shutdown(ByeReason::Shutdown).await;
        }
        self.inner.endpoint.close().await;
        tracing::info!(peer = %short_peer_id(&self.inner.peer_id), "p2p node shut down");
    }

    async fn ensure_session(
        &self,
        peer_id: PeerId,
        initial_addr: Option<EndpointAddr>,
    ) -> PeerSessionHandle {
        ensure_session_inner(&self.inner, peer_id, initial_addr).await
    }

    async fn build_local_hello(&self) -> Hello {
        build_local_hello_inner(&self.inner).await
    }
}

async fn ensure_session_inner(
    inner: &Arc<NodeInner>,
    peer_id: PeerId,
    initial_addr: Option<EndpointAddr>,
) -> PeerSessionHandle {
    let mut guard = inner.sessions.lock().await;
    if let Some(existing) = guard.get(&peer_id) {
        return existing.clone();
    }
    // When discovery (DNS/Pkarr or mDNS) is enabled, default to `EndpointAddr::new(id)`
    // so persisted contacts and incoming-paired peers always auto-dial across restarts
    // and reconnects without needing a cached socket address.
    let effective_addr = initial_addr.or_else(|| {
        if inner.endpoint.has_discovery() {
            peer_id_to_endpoint_id(&peer_id).ok().map(EndpointAddr::new)
        } else {
            None
        }
    });
    let handle = spawn_peer_session(
        inner.peer_id,
        peer_id,
        inner.endpoint.clone(),
        Arc::clone(&inner.display_name),
        effective_addr,
        inner.session_event_tx.clone(),
        inner.shutdown.child_token(),
    );
    guard.insert(peer_id, handle.clone());
    handle
}

async fn build_local_hello_inner(inner: &NodeInner) -> Hello {
    let name = inner.display_name.read().await.clone();
    Hello {
        version: PROTOCOL_VERSION,
        display_name: name,
        capabilities: CAP_FOLDER_TRANSFER | CAP_GROUP_CHAT | CAP_MULTI_DEVICE_SYNC | CAP_APP_E2EE,
    }
}

async fn run_session_event_loop(inner: Arc<NodeInner>, mut rx: mpsc::Receiver<SessionEvent>) {
    loop {
        tokio::select! {
            _ = inner.shutdown.cancelled() => return,
            ev_opt = rx.recv() => {
                let Some(ev) = ev_opt else { return; };
                match ev {
                    SessionEvent::StatusChanged { peer_id, status, state } => {
                        let _ = inner.node_event_tx.send(NodeEvent::PeerStatusChanged {
                            peer_id,
                            status,
                            state,
                        }).await;
                        if state == SessionState::Ready {
                            let inner_flush = Arc::clone(&inner);
                            tokio::spawn(async move {
                                flush_peer_outbox_inner(&inner_flush, peer_id).await;
                                // Exchange DeviceCertificate so pairwise Double Ratchet E2EE is ready.
                                let cert = inner_flush.group_sync.local_certificate().await;
                                let handle = {
                                    let guard = inner_flush.sessions.lock().await;
                                    guard.get(&peer_id).cloned()
                                };
                                if let Some(h) = handle {
                                    let _ = h.send_control(ControlMsg::DeviceCert(cert)).await;
                                }
                                flush_pending_e2ee_for_peer(&inner_flush, peer_id).await;
                                auto_resume_peer_transfers_inner(&inner_flush, peer_id).await;
                            });
                        }
                    }
                    SessionEvent::RemoteHello { peer_id, hello } => {
                        if let Ok(Some(mut contact)) = inner.store.get_contact(peer_id).await {
                            contact.display_name = sanitize_display_name(&hello.display_name);
                            contact.last_seen_ms = Some(now_unix_ms());
                            let _ = inner.store.upsert_contact(contact).await;
                        }
                    }
                    SessionEvent::ControlReceived { peer_id, msg } => {
                        match &msg {
                            ControlMsg::Chat(chat) => {
                                match inner
                                    .chat
                                    .handle_incoming_chat(peer_id, chat.clone(), now_unix_ms())
                                    .await
                                {
                                    Ok(outcome) => {
                                        let ack_msg = ControlMsg::Ack(outcome.ack);
                                        let handle = {
                                            let guard = inner.sessions.lock().await;
                                            guard.get(&peer_id).cloned()
                                        };
                                        if let Some(h) = handle {
                                            tokio::spawn(async move {
                                                let _ = h.send_control(ack_msg).await;
                                            });
                                        }
                                        if !outcome.is_duplicate {
                                            let _ = inner
                                                .node_event_tx
                                                .send(NodeEvent::MessageReceived(outcome.record))
                                                .await;
                                        }
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            peer = %short_peer_id(&peer_id),
                                            error = %err,
                                            "failed to process incoming chat message"
                                        );
                                    }
                                }
                            }
                            ControlMsg::Ack(ack) => {
                                match inner.chat.handle_incoming_ack(peer_id, *ack).await {
                                    Ok(Some(status)) => {
                                        let _ = inner
                                            .node_event_tx
                                            .send(NodeEvent::MessageStatusChanged {
                                                peer_id,
                                                msg_id: ack.msg_id,
                                                status,
                                            })
                                            .await;
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        tracing::warn!(
                                            peer = %short_peer_id(&peer_id),
                                            error = %err,
                                            "failed to process incoming Ack"
                                        );
                                    }
                                }
                            }
                            ControlMsg::FileOffer(offer) => {
                                let inner_clone = Arc::clone(&inner);
                                let offer_clone = offer.clone();
                                tokio::spawn(async move {
                                    handle_incoming_file_offer(
                                        inner_clone,
                                        peer_id,
                                        offer_clone,
                                        None,
                                        None,
                                    )
                                    .await;
                                });
                            }
                            ControlMsg::BatchFileOffer(batch_offer) => {
                                let inner_clone = Arc::clone(&inner);
                                let bo = batch_offer.clone();
                                tokio::spawn(async move {
                                    handle_incoming_file_offer(
                                        inner_clone,
                                        peer_id,
                                        bo.offer,
                                        Some(bo.batch_id),
                                        bo.relative_path,
                                    )
                                    .await;
                                });
                            }
                            ControlMsg::FileDecision(decision) => {
                                let inner_clone = Arc::clone(&inner);
                                let decision_clone = decision.clone();
                                tokio::spawn(async move {
                                    handle_incoming_file_decision(
                                        inner_clone,
                                        peer_id,
                                        decision_clone,
                                    )
                                    .await;
                                });
                            }
                            ControlMsg::FileCancel {
                                transfer_id,
                                reason,
                            } => {
                                let inner_clone = Arc::clone(&inner);
                                let tid = *transfer_id;
                                let cancel_reason = *reason;
                                tokio::spawn(async move {
                                    handle_incoming_file_cancel(
                                        inner_clone,
                                        peer_id,
                                        tid,
                                        cancel_reason,
                                    )
                                    .await;
                                });
                            }
                            ControlMsg::DeviceCert(cert) => {
                                if cert.device_id == peer_id {
                                    match inner.group_sync.register_remote_cert(cert.clone()).await {
                                        Ok(()) => {
                                            let inner_sync = Arc::clone(&inner);
                                            tokio::spawn(async move {
                                                flush_pending_e2ee_for_peer(&inner_sync, peer_id).await;
                                                if let Ok(sync_msgs) = inner_sync
                                                    .group_sync
                                                    .prepare_group_sync_for_peer(peer_id)
                                                    .await
                                                {
                                                    for m in sync_msgs {
                                                        let _ = deliver_inner_e2ee_inner(
                                                            &inner_sync,
                                                            peer_id,
                                                            m,
                                                        )
                                                        .await;
                                                    }
                                                }
                                            });
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                peer = %short_peer_id(&peer_id),
                                                error = %err,
                                                "failed to register incoming DeviceCert"
                                            );
                                        }
                                    }
                                }
                            }
                            ControlMsg::DeviceRevoke(rev) => {
                                let _ = inner.group_sync.apply_revocation(rev).await;
                            }
                            ControlMsg::E2ee(env) => {
                                match inner.group_sync.handle_e2ee_envelope(env).await {
                                    Ok(outcome) => {
                                        emit_e2ee_outcome(&inner, Some(peer_id), &outcome).await;
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            peer = %short_peer_id(&peer_id),
                                            error = %err,
                                            "failed to decrypt incoming E2eeEnvelope"
                                        );
                                    }
                                }
                            }
                            ControlMsg::GroupMsg(gm) => {
                                match inner.group_sync.handle_group_envelope(gm).await {
                                    Ok(Some(rec)) => {
                                        let _ = inner
                                            .node_event_tx
                                            .send(NodeEvent::GroupMessageReceived(rec))
                                            .await;
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        tracing::warn!(
                                            peer = %short_peer_id(&peer_id),
                                            error = %err,
                                            "failed to verify/decrypt incoming GroupEnvelope"
                                        );
                                    }
                                }
                            }
                            _ => {}
                        }
                        let _ = inner.node_event_tx.send(NodeEvent::ControlMessage {
                            peer_id,
                            msg,
                        }).await;
                    }
                    SessionEvent::IncomingFileStream { peer_id, send, recv } => {
                        let inner_clone = Arc::clone(&inner);
                        tokio::spawn(async move {
                            handle_incoming_file_stream(inner_clone, peer_id, send, recv).await;
                        });
                    }
                }
            }
        }
    }
}

async fn flush_peer_outbox_inner(inner: &Arc<NodeInner>, peer_id: PeerId) {
    let _guard = inner.outbox_flush_lock.lock().await;
    let handle = {
        let guard = inner.sessions.lock().await;
        guard.get(&peer_id).cloned()
    };
    let Some(handle) = handle else {
        return;
    };

    match flush_peer_outbox(
        &inner.store,
        peer_id,
        now_unix_ms(),
        inner.chat.outbox_config(),
        |msg| {
            let h = handle.clone();
            async move { h.send_control(msg).await }
        },
    )
    .await
    {
        Ok(updates) => {
            for upd in updates {
                let _ = inner
                    .node_event_tx
                    .send(NodeEvent::MessageStatusChanged {
                        peer_id: upd.peer_id,
                        msg_id: upd.msg_id,
                        status: upd.status,
                    })
                    .await;
            }
        }
        Err(err) => {
            tracing::warn!(
                peer = %short_peer_id(&peer_id),
                error = %err,
                "failed to flush peer outbox"
            );
        }
    }
}

async fn run_outbox_retry_loop(inner: Arc<NodeInner>) {
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = inner.shutdown.cancelled() => return,
            _ = interval.tick() => {
                if let Ok(peers) = inner.store.list_outbox_peers_due(now_unix_ms()).await {
                    for peer_id in peers {
                        flush_peer_outbox_inner(&inner, peer_id).await;
                    }
                }
            }
        }
    }
}

async fn run_mailbox_sync_loop(inner: Arc<NodeInner>) {
    let mut interval = tokio::time::interval(Duration::from_secs(3));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut tick_count: u64 = 0;

    loop {
        tokio::select! {
            _ = inner.shutdown.cancelled() => return,
            _ = interval.tick() => {
                if !inner.group_sync.has_mailbox().await {
                    continue;
                }
                if tick_count % 10 == 0 {
                    inner.group_sync.publish_local_cert_to_mailbox().await;
                }
                tick_count = tick_count.wrapping_add(1);

                // Retry any deferred E2EE payloads now that certs may be available on the mailbox.
                let pending_peers: Vec<DeviceId> = {
                    let guard = inner.pending_inner_e2ee.lock().await;
                    guard.keys().copied().collect()
                };
                for peer_id in pending_peers {
                    let msgs = {
                        let mut guard = inner.pending_inner_e2ee.lock().await;
                        guard.remove(&peer_id).unwrap_or_default()
                    };
                    for m in msgs {
                        let _ = deliver_inner_e2ee_inner(&inner, peer_id, m).await;
                    }
                }

                if let Ok(outcome) = inner.group_sync.sync_from_mailbox().await
                    && (!outcome.groups_updated.is_empty()
                        || !outcome.group_messages.is_empty()
                        || outcome.sync_events_applied > 0)
                {
                    emit_e2ee_outcome(&inner, None, &outcome).await;
                }
            }
        }
    }
}

/// Automatically resumes interrupted outgoing transfers for `peer_id` on reconnect when
/// `settings.auto_resume_transfers` is enabled (QoL pack).
async fn auto_resume_peer_transfers_inner(inner: &Arc<NodeInner>, peer_id: PeerId) {
    let settings = inner.store.load_settings().await.unwrap_or_default();
    if !settings.auto_resume_transfers {
        return;
    }
    let Ok(transfers) = inner.store.list_transfers().await else {
        return;
    };
    let handle = {
        let guard = inner.sessions.lock().await;
        guard.get(&peer_id).cloned()
    };
    let Some(h) = handle else {
        return;
    };

    for mut rec in transfers {
        if rec.peer_id != peer_id || !rec.outgoing {
            continue;
        }
        if !matches!(rec.state, TransferState::Paused | TransferState::Failed) {
            continue;
        }
        if inner
            .active_transfers
            .lock()
            .await
            .contains_key(&rec.transfer_id)
        {
            continue;
        }
        rec.state = TransferState::Accepted;
        rec.error = None;
        rec.updated_at_ms = now_unix_ms();
        let _ = inner.store.upsert_transfer(rec.clone()).await;

        let offer = FileOffer {
            transfer_id: rec.transfer_id,
            file_name: rec.file_name,
            size: rec.size,
            block_size: rec.block_size,
            sha256: rec.sha256,
            mtime_unix: rec.src_mtime,
        };
        let wire_msg = match rec.batch_id {
            Some(bid) => ControlMsg::BatchFileOffer(BatchFileOffer {
                offer,
                batch_id: bid,
                relative_path: rec.relative_path,
            }),
            None => ControlMsg::FileOffer(offer),
        };
        let _ = h.send_control(wire_msg).await;
    }
}

async fn emit_transfer_state(
    inner: &Arc<NodeInner>,
    transfer_id: TransferId,
    peer_id: PeerId,
    state: TransferState,
    error: Option<String>,
) {
    let _ = inner
        .node_event_tx
        .send(NodeEvent::TransferStateChanged {
            transfer_id,
            peer_id,
            state,
            error,
        })
        .await;
}

const MAX_PENDING_E2EE_PER_PEER: usize = 512;

/// Encrypts `inner_msg` for `recipient` if its `DeviceCertificate` is already registered and
/// delivers it (or queues it until `DeviceCert` / `SessionState::Ready` arrives).
async fn deliver_inner_e2ee_inner(
    inner: &Arc<NodeInner>,
    recipient: DeviceId,
    inner_msg: InnerE2eeMsg,
) -> Result<(), CoreError> {
    match inner
        .group_sync
        .encrypt_e2ee_for(recipient, &inner_msg)
        .await
    {
        Ok(env) => deliver_e2ee_envelope_inner(inner, env).await,
        Err(_) => {
            let mut guard = inner.pending_inner_e2ee.lock().await;
            let queue = guard.entry(recipient).or_default();
            if queue.len() < MAX_PENDING_E2EE_PER_PEER {
                queue.push(inner_msg);
            }
            Ok(())
        }
    }
}

/// Delivers a Double Ratchet [`E2eeEnvelope`] directly over P2P if `recipient_device_id`
/// has a live session, otherwise deposits it into the untrusted mailbox (if attached) or
/// queues it in memory for delivery as soon as the peer session becomes `Ready`.
async fn deliver_e2ee_envelope_inner(
    inner: &Arc<NodeInner>,
    env: E2eeEnvelope,
) -> Result<(), CoreError> {
    let recipient = env.recipient_device_id;
    let handle = {
        let guard = inner.sessions.lock().await;
        guard.get(&recipient).cloned()
    };
    if let Some(h) = handle
        && h.send_control(ControlMsg::E2ee(env.clone())).await.is_ok()
    {
        return Ok(());
    }
    let deposited = inner.group_sync.deposit_to_mailbox(&env).await?;
    if !deposited {
        let mut guard = inner.pending_envelopes.lock().await;
        let queue = guard.entry(recipient).or_default();
        if queue.len() < MAX_PENDING_E2EE_PER_PEER {
            queue.push(env);
        }
    }
    Ok(())
}

/// Flushes any queued encrypted envelopes and deferred plaintext E2EE payloads for `peer_id`
/// once its session is `Ready` and/or its `DeviceCertificate` has been registered.
async fn flush_pending_e2ee_for_peer(inner: &Arc<NodeInner>, peer_id: DeviceId) {
    let handle = {
        let guard = inner.sessions.lock().await;
        guard.get(&peer_id).cloned()
    };
    let Some(h) = handle else {
        return;
    };

    // 1. Flush already-encrypted Double Ratchet envelopes in exact FIFO order.
    let pending_envs = {
        let mut guard = inner.pending_envelopes.lock().await;
        guard.remove(&peer_id).unwrap_or_default()
    };
    if !pending_envs.is_empty() {
        let mut remaining = Vec::new();
        let mut failed = false;
        for env in pending_envs {
            if failed {
                remaining.push(env);
                continue;
            }
            if h.send_control(ControlMsg::E2ee(env.clone())).await.is_err() {
                failed = true;
                remaining.push(env);
            }
        }
        if !remaining.is_empty() {
            let mut guard = inner.pending_envelopes.lock().await;
            let entry = guard.entry(peer_id).or_default();
            remaining.append(entry);
            *entry = remaining;
            return;
        }
    }

    // 2. Encrypt and deliver any payloads that were deferred before DeviceCert arrived.
    let pending_inners = {
        let mut guard = inner.pending_inner_e2ee.lock().await;
        guard.remove(&peer_id).unwrap_or_default()
    };
    for msg in pending_inners {
        let _ = deliver_inner_e2ee_inner(inner, peer_id, msg).await;
    }
}

async fn broadcast_sync_event_inner(
    inner: &Arc<NodeInner>,
    hlc: shared::hlc::Hlc,
    payload: SyncEventPayload,
) -> Result<(), CoreError> {
    let envelopes = inner
        .group_sync
        .prepare_sync_envelopes(hlc, payload)
        .await?;
    for env in envelopes {
        deliver_e2ee_envelope_inner(inner, env).await?;
    }
    Ok(())
}

async fn emit_e2ee_outcome(
    inner: &Arc<NodeInner>,
    origin_peer_id: Option<PeerId>,
    outcome: &ProcessedE2eeOutcome,
) {
    for group in &outcome.groups_updated {
        let _ = inner
            .node_event_tx
            .send(NodeEvent::GroupUpdated(group.clone()))
            .await;
    }
    for msg in &outcome.group_messages {
        let _ = inner
            .node_event_tx
            .send(NodeEvent::GroupMessageReceived(msg.clone()))
            .await;
    }
    if outcome.sync_events_applied > 0 {
        let _ = inner
            .node_event_tx
            .send(NodeEvent::DeviceSyncApplied {
                count: outcome.sync_events_applied,
            })
            .await;
    }

    // Relay newly accepted SenderKeyDist and GroupMsg payloads to other group members that
    // we have a direct session with (enables star-topology groups where B and C are not
    // directly paired, while deduplication prevents loops in full-mesh groups).
    for sk_dist in &outcome.forward_sender_keys {
        if let InnerE2eeMsg::SenderKeyDist {
            group_id,
            sender_device_id: dist_sender,
            ..
        } = sk_dist
            && let Ok(Some(group)) = inner.store.get_group(*group_id).await
        {
            for &member_id in &group.members {
                if member_id == inner.peer_id
                    || member_id == *dist_sender
                    || origin_peer_id == Some(member_id)
                {
                    continue;
                }
                let has_session = inner.sessions.lock().await.contains_key(&member_id);
                if has_session {
                    let _ = deliver_inner_e2ee_inner(inner, member_id, sk_dist.clone()).await;
                }
            }
        }
    }

    for gm in &outcome.forward_group_envelopes {
        if let Ok(Some(group)) = inner.store.get_group(gm.group_id).await {
            for &member_id in &group.members {
                if member_id == inner.peer_id
                    || member_id == gm.sender_device_id
                    || origin_peer_id == Some(member_id)
                {
                    continue;
                }
                let has_session = inner.sessions.lock().await.contains_key(&member_id);
                if has_session {
                    let _ = deliver_inner_e2ee_inner(
                        inner,
                        member_id,
                        InnerE2eeMsg::GroupMsg(gm.clone()),
                    )
                    .await;
                }
            }
        }
    }
}

async fn handle_incoming_file_offer(
    inner: Arc<NodeInner>,
    peer_id: PeerId,
    offer: FileOffer,
    batch_id: Option<BatchId>,
    relative_path: Option<String>,
) {
    // Check if this is a resume re-offer for an existing accepted/paused transfer (SPEC §8.6).
    if let Ok(Some(existing)) = inner.store.get_transfer(offer.transfer_id).await
        && !existing.outgoing
        && existing.peer_id == peer_id
        && matches!(
            existing.state,
            TransferState::Accepted | TransferState::Paused | TransferState::Failed
        )
    {
        let have_blocks = inner
            .store
            .get_verified_blocks(offer.transfer_id)
            .await
            .unwrap_or_default();
        let handle = {
            let guard = inner.sessions.lock().await;
            guard.get(&peer_id).cloned()
        };
        if let Some(h) = handle {
            let _ = h
                .send_control(ControlMsg::FileDecision(FileDecision::Accept {
                    transfer_id: offer.transfer_id,
                    have_blocks,
                }))
                .await;
        }
        return;
    }

    // Validate optional relative_path for folder transfers before persisting (SPEC §19.1).
    let clean_relative_path = match relative_path {
        Some(raw_rel) => match sanitize_relative_path(&raw_rel) {
            Ok(segments) => Some(segments.join("/")),
            Err(_) => {
                tracing::warn!(
                    peer = %short_peer_id(&peer_id),
                    "rejecting incoming transfer with unsafe relative path"
                );
                let handle = {
                    let guard = inner.sessions.lock().await;
                    guard.get(&peer_id).cloned()
                };
                if let Some(h) = handle {
                    let _ = h
                        .send_control(ControlMsg::FileDecision(FileDecision::Reject {
                            transfer_id: offer.transfer_id,
                            reason: RejectReason::User,
                        }))
                        .await;
                }
                return;
            }
        },
        None => None,
    };

    let settings = inner.store.load_settings().await.unwrap_or_default();
    if offer.size > settings.max_file_size_bytes {
        let handle = {
            let guard = inner.sessions.lock().await;
            guard.get(&peer_id).cloned()
        };
        if let Some(h) = handle {
            let _ = h
                .send_control(ControlMsg::FileDecision(FileDecision::Reject {
                    transfer_id: offer.transfer_id,
                    reason: RejectReason::TooLarge,
                }))
                .await;
        }
        return;
    }

    let clean_name = sanitize_filename(&offer.file_name);
    let now = now_unix_ms();
    let mut rec = TransferRecord {
        transfer_id: offer.transfer_id,
        peer_id,
        outgoing: false,
        file_name: clean_name,
        size: offer.size,
        sha256: offer.sha256,
        block_size: offer.block_size,
        state: TransferState::Offered,
        local_path: None,
        src_mtime: offer.mtime_unix,
        blocks_done: 0,
        error: None,
        created_at_ms: now,
        updated_at_ms: now,
        batch_id,
        relative_path: clean_relative_path,
    };

    // Auto-accept policy (SPEC §8.4, DECISIONS.md §2):
    // Verified peer with `auto_accept_files` enabled and size within `auto_accept_max_bytes`
    // (`0` = unlimited).
    let auto_accept = match inner.store.get_contact(peer_id).await {
        Ok(Some(contact)) => {
            contact.trust == TrustLevel::Verified
                && contact.auto_accept_files
                && (settings.auto_accept_max_bytes == 0
                    || offer.size <= settings.auto_accept_max_bytes)
        }
        _ => false,
    };

    if auto_accept {
        let download_dir = if settings.download_dir.is_empty() {
            std::env::temp_dir().join("rustp2p-downloads")
        } else {
            PathBuf::from(&settings.download_dir)
        };
        if std::fs::create_dir_all(&download_dir).is_ok() {
            rec.local_path = Some(download_dir.to_string_lossy().into_owned());
            rec.state = TransferState::Accepted;
            if let Err(err) = inner.store.upsert_transfer(rec.clone()).await {
                tracing::error!(error = %err, "failed to persist auto-accepted FileOffer");
                return;
            }
            let handle = {
                let guard = inner.sessions.lock().await;
                guard.get(&peer_id).cloned()
            };
            if let Some(h) = handle {
                let _ = h
                    .send_control(ControlMsg::FileDecision(FileDecision::Accept {
                        transfer_id: offer.transfer_id,
                        have_blocks: Vec::new(),
                    }))
                    .await;
            }
            emit_transfer_state(
                &inner,
                offer.transfer_id,
                peer_id,
                TransferState::Accepted,
                None,
            )
            .await;
            return;
        }
    }

    if let Err(err) = inner.store.upsert_transfer(rec.clone()).await {
        tracing::error!(error = %err, "failed to persist incoming FileOffer");
        return;
    }
    let _ = inner
        .node_event_tx
        .send(NodeEvent::TransferOfferReceived(rec))
        .await;
}

async fn handle_incoming_file_decision(
    inner: Arc<NodeInner>,
    peer_id: PeerId,
    decision: FileDecision,
) {
    match decision {
        FileDecision::Reject {
            transfer_id,
            reason,
        } => {
            if let Ok(Some(mut rec)) = inner.store.get_transfer(transfer_id).await
                && rec.outgoing
                && rec.peer_id == peer_id
            {
                let reason_str = format!("{reason:?}");
                rec.state = TransferState::Rejected;
                rec.error = Some(reason_str.clone());
                rec.updated_at_ms = now_unix_ms();
                let _ = inner.store.upsert_transfer(rec).await;
                emit_transfer_state(
                    &inner,
                    transfer_id,
                    peer_id,
                    TransferState::Rejected,
                    Some(reason_str),
                )
                .await;
            }
        }
        FileDecision::Accept {
            transfer_id,
            have_blocks,
        } => {
            let Ok(Some(mut rec)) = inner.store.get_transfer(transfer_id).await else {
                return;
            };
            if !rec.outgoing || rec.peer_id != peer_id {
                return;
            }
            let Some(path_str) = rec.local_path.clone() else {
                return;
            };

            let _permit = match inner.transfer_semaphore.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };

            let handle = {
                let guard = inner.sessions.lock().await;
                guard.get(&peer_id).cloned()
            };
            let Some(handle) = handle else {
                return;
            };

            let cancel = inner.shutdown.child_token();
            {
                let mut guard = inner.active_transfers.lock().await;
                if let Some(old) = guard.insert(transfer_id, cancel.clone()) {
                    old.cancel();
                }
            }

            rec.state = TransferState::Transferring;
            rec.error = None;
            rec.updated_at_ms = now_unix_ms();
            let _ = inner.store.upsert_transfer(rec.clone()).await;
            emit_transfer_state(
                &inner,
                transfer_id,
                peer_id,
                TransferState::Transferring,
                None,
            )
            .await;

            let (mut send, mut recv) = match handle.open_file_stream().await {
                Ok(streams) => streams,
                Err(err) => {
                    let _ = inner.active_transfers.lock().await.remove(&transfer_id);
                    rec.state = TransferState::Paused;
                    rec.error = Some(err.to_string());
                    rec.updated_at_ms = now_unix_ms();
                    let _ = inner.store.upsert_transfer(rec).await;
                    emit_transfer_state(
                        &inner,
                        transfer_id,
                        peer_id,
                        TransferState::Paused,
                        Some(err.to_string()),
                    )
                    .await;
                    return;
                }
            };

            let spec = SenderTransferSpec {
                transfer_id,
                path: PathBuf::from(path_str),
                size: rec.size,
                block_size: rec.block_size,
                sha256: rec.sha256,
                src_mtime: rec.src_mtime,
            };

            let progress_tx = inner.node_event_tx.clone();
            let total_bytes = rec.size;
            let mut last_progress_emit = std::time::Instant::now()
                .checked_sub(Duration::from_millis(100))
                .unwrap_or_else(std::time::Instant::now);
            let res = stream_file_blocks_with_limiter(
                &spec,
                &have_blocks,
                &mut send,
                &mut recv,
                &cancel,
                Some(inner.upload_limiter.as_ref()),
                |bytes_done| {
                    if bytes_done >= total_bytes
                        || last_progress_emit.elapsed() >= Duration::from_millis(50)
                    {
                        last_progress_emit = std::time::Instant::now();
                        let _ = progress_tx.try_send(NodeEvent::TransferProgress {
                            transfer_id,
                            bytes_done,
                            total_bytes,
                        });
                    }
                },
            )
            .await;

            let _ = inner.active_transfers.lock().await.remove(&transfer_id);

            match res {
                Ok(_) => {
                    rec.state = TransferState::Completed;
                    rec.error = None;
                    rec.updated_at_ms = now_unix_ms();
                    let _ = inner.store.upsert_transfer(rec).await;
                    emit_transfer_state(
                        &inner,
                        transfer_id,
                        peer_id,
                        TransferState::Completed,
                        None,
                    )
                    .await;
                }
                Err(FileError::Cancelled) => {
                    // Preserve Paused if pause_transfer already set it; otherwise Cancelled.
                    if let Ok(Some(cur)) = inner.store.get_transfer(transfer_id).await
                        && cur.state == TransferState::Paused
                    {
                        return;
                    }
                    rec.state = TransferState::Cancelled;
                    rec.updated_at_ms = now_unix_ms();
                    let _ = inner.store.upsert_transfer(rec).await;
                    emit_transfer_state(
                        &inner,
                        transfer_id,
                        peer_id,
                        TransferState::Cancelled,
                        None,
                    )
                    .await;
                }
                Err(FileError::SourceModified) => {
                    let msg = FileError::SourceModified.to_string();
                    rec.state = TransferState::Failed;
                    rec.error = Some(msg.clone());
                    rec.updated_at_ms = now_unix_ms();
                    let _ = inner.store.upsert_transfer(rec).await;
                    let _ = handle
                        .send_control(ControlMsg::FileCancel {
                            transfer_id,
                            reason: CancelReason::SourceModified,
                        })
                        .await;
                    emit_transfer_state(
                        &inner,
                        transfer_id,
                        peer_id,
                        TransferState::Failed,
                        Some(msg),
                    )
                    .await;
                }
                Err(err) => {
                    let msg = err.to_string();
                    rec.state = TransferState::Failed;
                    rec.error = Some(msg.clone());
                    rec.updated_at_ms = now_unix_ms();
                    let _ = inner.store.upsert_transfer(rec).await;
                    emit_transfer_state(
                        &inner,
                        transfer_id,
                        peer_id,
                        TransferState::Failed,
                        Some(msg),
                    )
                    .await;
                }
            }
        }
    }
}

async fn handle_incoming_file_cancel(
    inner: Arc<NodeInner>,
    peer_id: PeerId,
    transfer_id: TransferId,
    reason: CancelReason,
) {
    if let Some(tok) = inner.active_transfers.lock().await.remove(&transfer_id) {
        tok.cancel();
    }
    if let Ok(Some(mut rec)) = inner.store.get_transfer(transfer_id).await
        && rec.peer_id == peer_id
    {
        if !rec.outgoing
            && let Some(dir) = &rec.local_path
            && let Ok(part) = part_file_path(Path::new(dir), &transfer_id)
        {
            let _ = tokio::fs::remove_file(part).await;
        }
        let _ = inner.store.clear_verified_blocks(transfer_id).await;
        rec.state = TransferState::Cancelled;
        rec.error = Some(format!("{reason:?}"));
        rec.updated_at_ms = now_unix_ms();
        let _ = inner.store.upsert_transfer(rec).await;
        emit_transfer_state(
            &inner,
            transfer_id,
            peer_id,
            TransferState::Cancelled,
            Some(format!("{reason:?}")),
        )
        .await;
    }
}

async fn handle_incoming_file_stream(
    inner: Arc<NodeInner>,
    peer_id: PeerId,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let header: FileStreamHeader = match read_file_frame(&mut recv).await {
        Ok(h) => h,
        Err(err) => {
            tracing::warn!(peer = %short_peer_id(&peer_id), error = %err, "failed reading FileStreamHeader");
            return;
        }
    };

    let transfer_id = header.transfer_id;
    let Ok(Some(mut rec)) = inner.store.get_transfer(transfer_id).await else {
        let _ = write_file_frame(
            &mut send,
            &FileResult {
                ok: false,
                reason: Some(FailReason::InvalidBlockIndex),
            },
        )
        .await;
        return;
    };

    if rec.outgoing
        || rec.peer_id != peer_id
        || !matches!(
            rec.state,
            TransferState::Accepted
                | TransferState::Paused
                | TransferState::Transferring
                | TransferState::Failed
        )
    {
        let _ = write_file_frame(
            &mut send,
            &FileResult {
                ok: false,
                reason: Some(FailReason::Cancelled),
            },
        )
        .await;
        return;
    }

    let Some(dir_str) = rec.local_path.clone() else {
        return;
    };

    let cancel = inner.shutdown.child_token();
    {
        let mut guard = inner.active_transfers.lock().await;
        if let Some(old) = guard.insert(transfer_id, cancel.clone()) {
            old.cancel();
        }
    }

    rec.state = TransferState::Transferring;
    rec.error = None;
    rec.updated_at_ms = now_unix_ms();
    let _ = inner.store.upsert_transfer(rec.clone()).await;
    emit_transfer_state(
        &inner,
        transfer_id,
        peer_id,
        TransferState::Transferring,
        None,
    )
    .await;

    let spec = ReceiverTransferSpec {
        transfer_id,
        file_name: rec.file_name.clone(),
        size: rec.size,
        block_size: rec.block_size,
        sha256: rec.sha256,
        download_dir: PathBuf::from(dir_str),
        relative_path: rec.relative_path.clone(),
    };

    let progress_tx = inner.node_event_tx.clone();
    let total_bytes = rec.size;
    let mut last_progress_emit = std::time::Instant::now()
        .checked_sub(Duration::from_millis(100))
        .unwrap_or_else(std::time::Instant::now);
    let mut on_progress = |bytes_done: u64| {
        if bytes_done >= total_bytes || last_progress_emit.elapsed() >= Duration::from_millis(50) {
            last_progress_emit = std::time::Instant::now();
            let _ = progress_tx.try_send(NodeEvent::TransferProgress {
                transfer_id,
                bytes_done,
                total_bytes,
            });
        }
    };

    let res = receive_file_blocks_after_header_with_limiter(
        &spec,
        &inner.store,
        &mut recv,
        &mut send,
        &cancel,
        Some(inner.download_limiter.as_ref()),
        &mut on_progress,
    )
    .await;

    let _ = inner.active_transfers.lock().await.remove(&transfer_id);

    match res {
        Ok(outcome) => {
            rec.state = TransferState::Completed;
            rec.local_path = Some(outcome.final_path.to_string_lossy().into_owned());
            rec.error = None;
            rec.updated_at_ms = now_unix_ms();
            let _ = inner.store.upsert_transfer(rec).await;
            emit_transfer_state(&inner, transfer_id, peer_id, TransferState::Completed, None).await;
        }
        Err(FileError::Cancelled) => {
            if let Ok(Some(cur)) = inner.store.get_transfer(transfer_id).await
                && cur.state == TransferState::Paused
            {
                return;
            }
            rec.state = TransferState::Cancelled;
            rec.updated_at_ms = now_unix_ms();
            let _ = inner.store.upsert_transfer(rec).await;
            emit_transfer_state(&inner, transfer_id, peer_id, TransferState::Cancelled, None).await;
        }
        Err(FileError::Net(err)) => {
            // Transient stream disconnect: preserve .part + verified blocks and move to Paused
            // so resume works seamlessly.
            let msg = err.to_string();
            rec.state = TransferState::Paused;
            rec.error = Some(msg.clone());
            rec.updated_at_ms = now_unix_ms();
            let _ = inner.store.upsert_transfer(rec).await;
            emit_transfer_state(
                &inner,
                transfer_id,
                peer_id,
                TransferState::Paused,
                Some(msg),
            )
            .await;
        }
        Err(err) => {
            let msg = err.to_string();
            rec.state = TransferState::Failed;
            rec.error = Some(msg.clone());
            rec.updated_at_ms = now_unix_ms();
            let _ = inner.store.upsert_transfer(rec).await;
            emit_transfer_state(
                &inner,
                transfer_id,
                peer_id,
                TransferState::Failed,
                Some(msg),
            )
            .await;
        }
    }
}

async fn run_accept_loop(inner: Arc<NodeInner>) {
    loop {
        let incoming = tokio::select! {
            _ = inner.shutdown.cancelled() => return,
            opt = inner.endpoint.inner().accept() => {
                match opt {
                    Some(inc) => inc,
                    None => return,
                }
            }
        };

        let inner_clone = Arc::clone(&inner);
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(err) => {
                    tracing::debug!(error = %err, "failed to accept incoming QUIC connection");
                    return;
                }
            };

            let remote_peer = endpoint_id_to_peer_id(conn.remote_id());
            let is_contact = match inner_clone.store.get_contact(remote_peer).await {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(err) => {
                    tracing::error!(error = %err, "failed to check contact table on accept");
                    close_connection(&conn, CloseCode::UnknownPeer);
                    return;
                }
            };

            if is_contact {
                let handle = ensure_session_inner(&inner_clone, remote_peer, None).await;
                if let Err(err) = handle.accept_incoming(conn).await {
                    tracing::debug!(peer = %short_peer_id(&remote_peer), error = %err, "failed to deliver incoming conn to session");
                }
                return;
            }

            // Unknown peer: reject immediately unless pairing mode is active (ADR-8, SPEC §9.2)
            // OR LAN Nearby is enabled and this peer was discovered on the local LAN.
            let now_ms = now_unix_ms();
            let pairing_active = inner_clone
                .store
                .has_active_pairing_ticket(now_ms)
                .await
                .unwrap_or(false);
            let lan_nearby_allowed = inner_clone.lan_nearby_enabled.load(Ordering::Relaxed)
                && inner_clone
                    .nearby_peers
                    .lock()
                    .await
                    .contains_key(&remote_peer);

            if !pairing_active && !lan_nearby_allowed {
                tracing::warn!(
                    peer = %short_peer_id(&remote_peer),
                    "rejected connection from unknown peer (no active pairing ticket)"
                );
                close_connection(&conn, CloseCode::UnknownPeer);
                return;
            }

            handle_incoming_pairing(inner_clone, conn, remote_peer).await;
        });
    }
}

async fn handle_incoming_pairing(
    inner: Arc<NodeInner>,
    conn: iroh::endpoint::Connection,
    remote_peer: PeerId,
) {
    let pairing_stream = match read_incoming_pairing_request(conn).await {
        Ok(ps) => ps,
        Err(err) => {
            tracing::warn!(
                peer = %short_peer_id(&remote_peer),
                error = %err,
                "invalid incoming pairing request"
            );
            return;
        }
    };

    let is_lan_nearby = pairing_stream.ticket_id == LAN_NEARBY_TICKET_ID;
    if is_lan_nearby {
        let nearby_enabled = inner.lan_nearby_enabled.load(Ordering::Relaxed);
        let is_local_lan = connection_peer_status(&pairing_stream.conn) == PeerStatus::Lan
            || inner.nearby_peers.lock().await.contains_key(&remote_peer);
        if !nearby_enabled || !is_local_lan {
            tracing::warn!(
                peer = %short_peer_id(&remote_peer),
                nearby_enabled,
                is_local_lan,
                "rejected ticketless LAN nearby pairing request"
            );
            pairing_stream.reject().await;
            return;
        }
    } else {
        let ticket_valid = inner
            .store
            .is_pairing_ticket_valid(pairing_stream.ticket_id, now_unix_ms())
            .await
            .unwrap_or(false);
        if !ticket_valid {
            tracing::warn!(
                peer = %short_peer_id(&remote_peer),
                "rejected pairing request with invalid, used, or expired ticket"
            );
            pairing_stream.reject().await;
            return;
        }
    }

    let request_id = to_hex(&new_msg_id());
    let remote_name = sanitize_display_name(&pairing_stream.remote_hello.display_name);
    let (decision_tx, decision_rx) = oneshot::channel();

    {
        let mut guard = inner.pending_pairings.lock().await;
        guard.insert(request_id.clone(), decision_tx);
    }

    let info = PairingRequestInfo {
        request_id: request_id.clone(),
        peer_id: to_hex(&remote_peer),
        short_id: short_peer_id(&remote_peer),
        display_name: remote_name.clone(),
    };
    if inner
        .node_event_tx
        .send(NodeEvent::PairingRequest(info))
        .await
        .is_err()
    {
        let mut guard = inner.pending_pairings.lock().await;
        guard.remove(&request_id);
        pairing_stream.reject().await;
        return;
    }

    let accepted = tokio::select! {
        _ = inner.shutdown.cancelled() => false,
        res = tokio::time::timeout(PAIRING_APPROVAL_TIMEOUT, decision_rx) => {
            matches!(res, Ok(Ok(true)))
        }
    };

    {
        let mut guard = inner.pending_pairings.lock().await;
        guard.remove(&request_id);
    }

    if !accepted {
        tracing::info!(peer = %short_peer_id(&remote_peer), "pairing request rejected or timed out");
        pairing_stream.reject().await;
        return;
    }

    // Atomically consume the one-time ticket (for non-LAN-nearby ticket pairing)
    if !is_lan_nearby {
        let consumed = inner
            .store
            .consume_pairing_ticket(pairing_stream.ticket_id, now_unix_ms())
            .await
            .unwrap_or(false);
        if !consumed {
            tracing::warn!(peer = %short_peer_id(&remote_peer), "pairing ticket already consumed or expired");
            pairing_stream.reject().await;
            return;
        }
    }

    let now_ms = now_unix_ms();
    let contact = ContactRecord {
        peer_id: remote_peer,
        display_name: remote_name.clone(),
        trust: TrustLevel::Unverified,
        auto_accept_files: false,
        created_at_ms: now_ms,
        last_seen_ms: Some(now_ms),
    };
    if let Err(err) = inner.store.upsert_contact(contact).await {
        tracing::error!(error = %err, "failed to persist newly paired contact");
        pairing_stream.reject().await;
        return;
    }

    let local_hello = build_local_hello_inner(&inner).await;
    match pairing_stream.accept(local_hello).await {
        Ok(ready) => {
            let handle = ensure_session_inner(&inner, remote_peer, None).await;
            let _ = handle.attach_ready(ready).await;
            let _ = inner
                .node_event_tx
                .send(NodeEvent::PeerPaired {
                    peer_id: remote_peer,
                    display_name: remote_name,
                })
                .await;
            emit_nearby_peers_inner(&inner).await;
            tracing::info!(peer = %short_peer_id(&remote_peer), "accepted pairing request");
        }
        Err(err) => {
            tracing::warn!(peer = %short_peer_id(&remote_peer), error = %err, "failed to finalize accepted pairing");
        }
    }
}

fn validate_display_name(name: &str) -> Result<(), CoreError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput(
            "display name cannot be empty".to_owned(),
        ));
    }
    if name.len() > MAX_DISPLAY_NAME_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "display name exceeds {MAX_DISPLAY_NAME_BYTES} bytes"
        )));
    }
    Ok(())
}

fn sanitize_display_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "Peer".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

async fn collect_nearby_peers_inner(inner: &NodeInner) -> Result<Vec<NearbyPeerInfo>, CoreError> {
    if !inner.lan_nearby_enabled.load(Ordering::Relaxed) {
        return Ok(Vec::new());
    }
    let known_contacts: HashSet<PeerId> = inner
        .store
        .list_contacts()
        .await?
        .into_iter()
        .map(|c| c.peer_id)
        .collect();
    let guard = inner.nearby_peers.lock().await;
    let mut out: Vec<NearbyPeerInfo> = guard
        .iter()
        .filter(|(pid, _)| **pid != inner.peer_id && !known_contacts.contains(*pid))
        .map(|(pid, (name, _))| NearbyPeerInfo {
            peer_id: to_hex(pid),
            short_id: short_peer_id(pid),
            display_name: name.clone(),
        })
        .collect();
    out.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.short_id.cmp(&b.short_id))
    });
    Ok(out)
}

async fn emit_nearby_peers_inner(inner: &NodeInner) {
    if let Ok(list) = collect_nearby_peers_inner(inner).await {
        let _ = inner
            .node_event_tx
            .send(NodeEvent::NearbyPeersChanged(list))
            .await;
    }
}

async fn process_mdns_discovery_event(inner: &NodeInner, ev: DiscoveryEvent) {
    match ev {
        DiscoveryEvent::Discovered { endpoint_info, .. } => {
            let peer_id = endpoint_id_to_peer_id(endpoint_info.endpoint_id);
            if peer_id == inner.peer_id {
                return;
            }
            let raw_user_data = endpoint_info
                .data
                .user_data()
                .map(|u| u.as_ref().to_owned());
            let Some(raw) = raw_user_data else {
                return;
            };
            let Some(name_part) = raw.strip_prefix("rp2p:") else {
                return;
            };
            let display_name = sanitize_display_name(name_part);
            let addr = EndpointAddr::from_parts(
                endpoint_info.endpoint_id,
                endpoint_info.data.addrs().cloned(),
            );
            inner
                .nearby_peers
                .lock()
                .await
                .insert(peer_id, (display_name, addr));
            emit_nearby_peers_inner(inner).await;
        }
        DiscoveryEvent::Expired { endpoint_id } => {
            let peer_id = endpoint_id_to_peer_id(endpoint_id);
            if inner.nearby_peers.lock().await.remove(&peer_id).is_some() {
                emit_nearby_peers_inner(inner).await;
            }
        }
        _ => {}
    }
}

async fn run_mdns_nearby_loop<S>(inner: Arc<NodeInner>, mut stream: S)
where
    S: tokio_stream::Stream<Item = DiscoveryEvent> + Unpin,
{
    loop {
        tokio::select! {
            _ = inner.shutdown.cancelled() => return,
            ev_opt = stream.next() => {
                let Some(ev) = ev_opt else { return; };
                process_mdns_discovery_event(&inner, ev).await;
            }
        }
    }
}
