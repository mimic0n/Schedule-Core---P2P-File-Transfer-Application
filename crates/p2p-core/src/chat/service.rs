//! High-level Chat domain service: durable send, HLC management with drift clamping,
//! idempotent receive & deduplication, sequence gap detection, and Ack processing
//! (SPEC §8.1–§8.3, §11.1).

use shared::hlc::HlcClock;
use shared::ids::{MsgId, PeerId, new_msg_id, short_peer_id};
use shared::limits::MAX_CHAT_BODY_BYTES;
use shared::ui_types::MessageStatus;
use shared::wire::{Ack, AckKind, ChatMsg, WireError};
use tokio::sync::Mutex;

use crate::chat::outbox::OutboxConfig;
use crate::error::{CoreError, TrustError};
use crate::store::{MessageRecord, OutboxRecord, Store};

/// Result of processing an incoming [`ChatMsg`] from a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingChatOutcome {
    /// Persisted message record (with clamped HLC if drift exceeded `MAX_HLC_DRIFT_MS`).
    pub record: MessageRecord,
    /// `true` if `(peer_id, msg_id)` was already present in SQLite (SPEC §8.2).
    pub is_duplicate: bool,
    /// Delivery acknowledgement that MUST be sent back even on duplicate receipt.
    pub ack: Ack,
    /// `true` if the peer's HLC exceeded `now + MAX_HLC_DRIFT_MS` and was clamped.
    pub hlc_clamped: bool,
    /// `true` if a forward gap in `seq` was detected relative to previously received messages.
    pub seq_gap_detected: bool,
}

/// Coordinates persistent chat state, monotonic HLC timestamps, and outbox parameters.
pub struct ChatService {
    store: Store,
    clock: Mutex<HlcClock>,
    outbox_config: OutboxConfig,
}

impl std::fmt::Debug for ChatService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatService")
            .field("outbox_config", &self.outbox_config)
            .finish_non_exhaustive()
    }
}

impl ChatService {
    /// Creates a [`ChatService`] initialized from the highest persisted HLC in `store`
    /// so timestamps remain strictly monotonic across restarts.
    pub async fn new(store: Store, outbox_config: OutboxConfig) -> Result<Self, CoreError> {
        let initial_hlc = store.max_hlc().await?;
        Ok(Self {
            store,
            clock: Mutex::new(HlcClock::new(initial_hlc)),
            outbox_config,
        })
    }

    /// Returns the configured [`OutboxConfig`].
    #[must_use]
    pub const fn outbox_config(&self) -> OutboxConfig {
        self.outbox_config
    }

    /// Persists a new outgoing chat message (`Pending`) and enqueues it in `outbox`
    /// atomically in SQLite **before** any network send attempt (SPEC §8.3).
    pub async fn prepare_outgoing(
        &self,
        peer_id: PeerId,
        body: String,
        reply_to: Option<MsgId>,
        now_ms: u64,
    ) -> Result<MessageRecord, CoreError> {
        if body.is_empty() {
            return Err(CoreError::InvalidInput(
                "chat message body cannot be empty".to_owned(),
            ));
        }
        if body.len() > MAX_CHAT_BODY_BYTES {
            return Err(CoreError::Wire(WireError::ChatBodyTooLong(body.len())));
        }
        if self.store.get_contact(peer_id).await?.is_none() {
            return Err(TrustError::ContactNotFound.into());
        }

        let seq = self.store.next_outgoing_seq(peer_id).await?;
        let hlc = {
            let mut clk = self.clock.lock().await;
            clk.tick(now_ms)
        };
        let msg_id = new_msg_id();

        let record = MessageRecord {
            peer_id,
            msg_id,
            from_me: true,
            seq,
            hlc,
            body,
            reply_to,
            status: MessageStatus::Pending,
            created_at_ms: now_ms,
        };

        self.store
            .insert_outgoing_message_and_outbox(record.clone(), now_ms)
            .await?;

        Ok(record)
    }

    /// Processes an incoming [`ChatMsg`] idempotently (SPEC §8.2):
    /// - Validates length limits.
    /// - Clamps forward HLC drift beyond `MAX_HLC_DRIFT_MS` and logs a warning (never logs body).
    /// - Detects `seq` gaps and logs a warning.
    /// - Deduplicates by `UNIQUE(peer_id, msg_id)`; always returns `Ack::Delivered`.
    pub async fn handle_incoming_chat(
        &self,
        peer_id: PeerId,
        msg: ChatMsg,
        now_ms: u64,
    ) -> Result<IncomingChatOutcome, CoreError> {
        if msg.body.len() > MAX_CHAT_BODY_BYTES {
            return Err(CoreError::Wire(WireError::ChatBodyTooLong(msg.body.len())));
        }

        let ack = Ack {
            msg_id: msg.msg_id,
            kind: AckKind::Delivered,
        };

        // Check if already stored (duplicate delivery).
        if let Some(existing) = self.store.get_message(peer_id, msg.msg_id).await? {
            tracing::debug!(
                peer = %short_peer_id(&peer_id),
                seq = msg.seq,
                "duplicate incoming chat message ignored; re-sending Ack::Delivered"
            );
            return Ok(IncomingChatOutcome {
                record: existing,
                is_duplicate: true,
                ack,
                hlc_clamped: false,
                seq_gap_detected: false,
            });
        }

        // Detect sequence gaps relative to highest received seq from this peer.
        let prev_max_seq = self.store.max_incoming_seq(peer_id).await?;
        let seq_gap_detected = match prev_max_seq {
            Some(prev) if msg.seq > prev.saturating_add(1) => {
                tracing::warn!(
                    peer = %short_peer_id(&peer_id),
                    expected_seq = prev.saturating_add(1),
                    received_seq = msg.seq,
                    "detected sequence gap in incoming chat stream"
                );
                true
            }
            _ => false,
        };

        // Merge remote HLC with bounded forward drift clamping (ADR-6, SPEC §8.2).
        let hlc_res = {
            let mut clk = self.clock.lock().await;
            clk.receive(msg.hlc, now_ms)
        };
        if hlc_res.clamped {
            tracing::warn!(
                peer = %short_peer_id(&peer_id),
                seq = msg.seq,
                "clamped remote chat HLC timestamp exceeding MAX_HLC_DRIFT_MS"
            );
        }

        let record = MessageRecord {
            peer_id,
            msg_id: msg.msg_id,
            from_me: false,
            seq: msg.seq,
            hlc: hlc_res.effective_remote,
            body: msg.body,
            reply_to: msg.reply_to,
            status: MessageStatus::Delivered,
            created_at_ms: now_ms,
        };

        let inserted = self.store.insert_message(record.clone()).await?;
        Ok(IncomingChatOutcome {
            record,
            is_duplicate: !inserted,
            ack,
            hlc_clamped: hlc_res.clamped,
            seq_gap_detected,
        })
    }

    /// Processes an incoming [`Ack`] (`Delivered` or `Read`) for an outgoing message.
    ///
    /// Removes the message from `outbox` and monotonically advances its status without ever
    /// downgrading `Read` back to `Delivered`. Returns `Some(new_status)` if status changed.
    pub async fn handle_incoming_ack(
        &self,
        peer_id: PeerId,
        ack: Ack,
    ) -> Result<Option<MessageStatus>, CoreError> {
        let Some(existing) = self.store.get_message(peer_id, ack.msg_id).await? else {
            return Ok(None);
        };
        if !existing.from_me {
            return Ok(None);
        }

        let target = match ack.kind {
            AckKind::Delivered => MessageStatus::Delivered,
            AckKind::Read => MessageStatus::Read,
        };

        // Remove from outbox once delivered or read (SPEC §8.3).
        let _ = self.store.remove_outbox(ack.msg_id).await?;

        let should_update = !matches!(
            (existing.status, target),
            (MessageStatus::Read, _) | (MessageStatus::Delivered, MessageStatus::Delivered)
        );

        if should_update {
            self.store
                .update_message_status(peer_id, ack.msg_id, target)
                .await?;
            return Ok(Some(target));
        }

        Ok(None)
    }

    /// Re-enqueues a `Failed` outgoing message back into `outbox` as `Pending` so the user
    /// can retry delivery (SPEC §8.1).
    pub async fn retry_failed_message(
        &self,
        peer_id: PeerId,
        msg_id: MsgId,
        now_ms: u64,
    ) -> Result<bool, CoreError> {
        let Some(existing) = self.store.get_message(peer_id, msg_id).await? else {
            return Ok(false);
        };
        if !existing.from_me || existing.status != MessageStatus::Failed {
            return Ok(false);
        }

        self.store
            .update_message_status(peer_id, msg_id, MessageStatus::Pending)
            .await?;
        self.store
            .enqueue_outbox(OutboxRecord {
                msg_id,
                peer_id,
                attempts: 0,
                next_try_ms: now_ms,
            })
            .await?;
        Ok(true)
    }

    /// Marks incoming messages from `peer_id` up to `up_to_msg_id` as `Read` in SQLite
    /// and returns the list of newly read `MsgId`s to acknowledge with `Ack::Read`.
    pub async fn mark_read(
        &self,
        peer_id: PeerId,
        up_to_msg_id: MsgId,
    ) -> Result<Vec<MsgId>, CoreError> {
        Ok(self
            .store
            .mark_incoming_read_up_to(peer_id, up_to_msg_id)
            .await?)
    }

    /// Lists paginated messages for `peer_id` in ascending HLC order (SPEC §8.2, §11.1).
    pub async fn list_messages(
        &self,
        peer_id: PeerId,
        before: Option<MsgId>,
        limit: u32,
    ) -> Result<Vec<MessageRecord>, CoreError> {
        Ok(self
            .store
            .list_messages_paginated(peer_id, before, limit)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use shared::hlc::Hlc;
    use shared::limits::MAX_HLC_DRIFT_MS;
    use shared::ui_types::TrustLevel;
    use zeroize::Zeroizing;

    use super::*;
    use crate::store::ContactRecord;

    async fn setup_service() -> (Store, ChatService, PeerId) {
        let store = Store::open_in_memory(&Zeroizing::new([0x44; 32]))
            .await
            .expect("store");
        let peer = [0xBB; 32];
        store
            .upsert_contact(ContactRecord {
                peer_id: peer,
                display_name: "Peer".to_owned(),
                trust: TrustLevel::Unverified,
                auto_accept_files: false,
                created_at_ms: 1_000,
                last_seen_ms: None,
            })
            .await
            .expect("contact");
        let svc = ChatService::new(store.clone(), OutboxConfig::default())
            .await
            .expect("chat service");
        (store, svc, peer)
    }

    #[tokio::test]
    async fn incoming_clamps_future_hlc_detects_seq_gap_and_deduplicates() {
        let (store, svc, peer) = setup_service().await;
        let now_ms = 10_000_000;

        let msg1 = ChatMsg {
            msg_id: [1u8; 16],
            seq: 1,
            hlc: Hlc::new(now_ms + MAX_HLC_DRIFT_MS + 999_999, 42),
            body: "future timestamp attempt".to_owned(),
            reply_to: None,
        };
        let out1 = svc
            .handle_incoming_chat(peer, msg1.clone(), now_ms)
            .await
            .expect("handle 1");
        assert!(!out1.is_duplicate);
        assert!(out1.hlc_clamped);
        assert!(!out1.seq_gap_detected);
        assert_eq!(out1.record.hlc, Hlc::new(now_ms + MAX_HLC_DRIFT_MS, 0));
        assert_eq!(out1.ack.kind, AckKind::Delivered);

        // Duplicate delivery must still produce Ack::Delivered without inserting a second row.
        let dup = svc
            .handle_incoming_chat(peer, msg1, now_ms + 10)
            .await
            .expect("handle dup");
        assert!(dup.is_duplicate);
        assert_eq!(dup.ack.kind, AckKind::Delivered);
        assert_eq!(store.list_messages(peer, 10).await.expect("list").len(), 1);

        // Sequence jump 1 -> 3 flags seq_gap_detected.
        let msg3 = ChatMsg {
            msg_id: [3u8; 16],
            seq: 3,
            hlc: Hlc::new(now_ms + 50, 0),
            body: "after gap".to_owned(),
            reply_to: None,
        };
        let out3 = svc
            .handle_incoming_chat(peer, msg3, now_ms + 50)
            .await
            .expect("handle 3");
        assert!(!out3.is_duplicate);
        assert!(out3.seq_gap_detected);
    }

    #[tokio::test]
    async fn ack_transitions_are_monotonic_and_pagination_returns_hlc_order() {
        let (_store, svc, peer) = setup_service().await;

        let r1 = svc
            .prepare_outgoing(peer, "first".to_owned(), None, 1_000)
            .await
            .expect("send 1");
        let r2 = svc
            .prepare_outgoing(peer, "second".to_owned(), None, 1_000)
            .await
            .expect("send 2");
        let r3 = svc
            .prepare_outgoing(peer, "third".to_owned(), None, 1_001)
            .await
            .expect("send 3");
        assert_eq!((r1.seq, r2.seq, r3.seq), (1, 2, 3));
        assert!(r1.hlc < r2.hlc && r2.hlc < r3.hlc);

        // Ack::Read then stale Ack::Delivered must NOT downgrade Read -> Delivered.
        let s1 = svc
            .handle_incoming_ack(
                peer,
                Ack {
                    msg_id: r1.msg_id,
                    kind: AckKind::Read,
                },
            )
            .await
            .expect("ack read");
        assert_eq!(s1, Some(MessageStatus::Read));

        let s2 = svc
            .handle_incoming_ack(
                peer,
                Ack {
                    msg_id: r1.msg_id,
                    kind: AckKind::Delivered,
                },
            )
            .await
            .expect("stale ack delivered");
        assert_eq!(s2, None);

        // Pagination: latest 2 -> [r2, r3], then before r2 -> [r1].
        let page1 = svc.list_messages(peer, None, 2).await.expect("page1");
        assert_eq!(
            page1.iter().map(|m| m.msg_id).collect::<Vec<_>>(),
            vec![r2.msg_id, r3.msg_id]
        );
        let page2 = svc
            .list_messages(peer, Some(r2.msg_id), 2)
            .await
            .expect("page2");
        assert_eq!(
            page2.iter().map(|m| m.msg_id).collect::<Vec<_>>(),
            vec![r1.msg_id]
        );
    }
}
