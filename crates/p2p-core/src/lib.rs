#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Core P2P engine crate for RustP2P (SPEC §5).
//!
//! Exposes the headless [`Node`] API and [`NodeEvent`] stream independent of Tauri/UI.

pub mod chat;
pub mod error;
pub mod files;
pub mod identity;
pub mod net;
pub mod store;
pub mod testing;
pub mod trust;

pub use shared;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::EndpointAddr;
use iroh::endpoint::{RecvStream, SendStream};
use rand::Rng;
use shared::ids::{
    MsgId, PeerId, TicketId, TransferId, new_msg_id, new_transfer_id, short_peer_id, to_hex,
};
use shared::limits::{
    DEFAULT_MAX_CONCURRENT_TRANSFERS, FILE_BLOCK_SIZE, MAX_DISPLAY_NAME_BYTES, PROTOCOL_VERSION,
};
use shared::ui_types::{
    MessageStatus, PairingRequestInfo, PeerStatus, SafetyNumberInfo, TicketInfo, TicketOptions,
    TransferState, TrustLevel,
};
use shared::wire::{
    Ack, AckKind, ByeReason, CancelReason, ChatMsg, CloseCode, ControlMsg, FailReason,
    FileDecision, FileOffer, FileResult, FileStreamHeader, Hello, RejectReason,
};
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::chat::outbox::{OutboxConfig, flush_peer_outbox};
use crate::chat::service::ChatService;
use crate::error::{CoreError, FileError, NetError, TrustError};
use crate::files::hashing::{FileHashCache, hash_file_streaming, inspect_regular_file};
use crate::files::receiver::{ReceiverTransferSpec, receive_file_blocks_after_header};
use crate::files::sanitize::{part_file_path, sanitize_filename};
use crate::files::sender::{SenderTransferSpec, stream_file_blocks};
use crate::identity::LocalIdentity;
use crate::net::codec::{read_file_frame, write_file_frame};
use crate::net::endpoint::{EndpointConfig, P2pEndpoint, close_connection, endpoint_id_to_peer_id};
use crate::net::session::{
    PAIRING_APPROVAL_TIMEOUT, PeerSessionHandle, SessionEvent, SessionState,
    perform_outgoing_pairing, read_incoming_pairing_request, spawn_peer_session,
};
use crate::store::{ContactRecord, MessageRecord, Store, TransferRecord};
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
        }
    }
}

struct NodeInner {
    peer_id: PeerId,
    endpoint: P2pEndpoint,
    store: Store,
    chat: ChatService,
    outbox_flush_lock: Mutex<()>,
    file_hash_cache: Mutex<FileHashCache>,
    active_transfers: Mutex<HashMap<TransferId, CancellationToken>>,
    transfer_semaphore: Arc<Semaphore>,
    display_name: Arc<RwLock<String>>,
    sessions: Mutex<HashMap<PeerId, PeerSessionHandle>>,
    pending_pairings: Mutex<HashMap<String, oneshot::Sender<bool>>>,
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
        validate_display_name(&config.display_name)?;

        let endpoint = P2pEndpoint::bind(&identity, config.endpoint).await?;
        let peer_id = endpoint.peer_id();
        let display_name = Arc::new(RwLock::new(config.display_name));
        let chat = ChatService::new(store.clone(), OutboxConfig::default()).await?;

        let (node_event_tx, node_event_rx) = mpsc::channel(256);
        let (session_event_tx, session_event_rx) = mpsc::channel(256);
        let shutdown = CancellationToken::new();

        let inner = Arc::new(NodeInner {
            peer_id,
            endpoint,
            store,
            chat,
            outbox_flush_lock: Mutex::new(()),
            file_hash_cache: Mutex::new(FileHashCache::new()),
            active_transfers: Mutex::new(HashMap::new()),
            transfer_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_TRANSFERS)),
            display_name,
            sessions: Mutex::new(HashMap::new()),
            pending_pairings: Mutex::new(HashMap::new()),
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
        self.inner
            .store
            .set_setting("display_name".to_owned(), name)
            .await?;
        Ok(())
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

    /// Prepares a local file (streaming SHA-256 with `(path, size, mtime)` cache), persists
    /// the outgoing transfer in SQLite, and sends `FileOffer` to `peer_id`.
    pub async fn offer_file(
        &self,
        peer_id: PeerId,
        path: impl AsRef<Path>,
    ) -> Result<TransferId, CoreError> {
        if self.inner.store.get_contact(peer_id).await?.is_none() {
            return Err(TrustError::ContactNotFound.into());
        }
        let path_buf = path.as_ref().to_path_buf();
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

        let cached_sha = {
            let cache = self.inner.file_hash_cache.lock().await;
            cache.get(&path_buf, fp)
        };
        let sha256 = match cached_sha {
            Some(h) => h,
            None => {
                let (h, _) = hash_file_streaming(&path_buf, |_| {}).await?;
                let mut cache = self.inner.file_hash_cache.lock().await;
                cache.insert(path_buf.clone(), fp, h);
                h
            }
        };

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
        self.send_control(peer_id, ControlMsg::FileOffer(offer))
            .await?;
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
            self.send_control(rec.peer_id, ControlMsg::FileOffer(offer))
                .await?;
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
    let handle = spawn_peer_session(
        inner.peer_id,
        peer_id,
        inner.endpoint.clone(),
        Arc::clone(&inner.display_name),
        initial_addr,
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
        capabilities: 0,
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
                                    handle_incoming_file_offer(inner_clone, peer_id, offer_clone)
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

async fn handle_incoming_file_offer(inner: Arc<NodeInner>, peer_id: PeerId, offer: FileOffer) {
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
            let res = stream_file_blocks(
                &spec,
                &have_blocks,
                &mut send,
                &mut recv,
                &cancel,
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

    let res = receive_file_blocks_after_header(
        &spec,
        &inner.store,
        &mut recv,
        &mut send,
        &cancel,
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
            let now_ms = now_unix_ms();
            let pairing_active = inner_clone
                .store
                .has_active_pairing_ticket(now_ms)
                .await
                .unwrap_or(false);

            if !pairing_active {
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

    // Atomically consume the one-time ticket (prevents concurrent reuse)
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
