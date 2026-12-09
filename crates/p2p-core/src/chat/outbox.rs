//! Offline-first chat outbox retry policy and ordered flushing (SPEC §8.1, §8.3).

use std::time::Duration;

use shared::ids::{MsgId, PeerId, short_peer_id};
use shared::ui_types::MessageStatus;
use shared::wire::{ChatMsg, ControlMsg};

use crate::error::{CoreError, NetError};
use crate::store::{OutboxRecord, Store};

/// Configuration for the per-peer chat outbox flusher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxConfig {
    /// Maximum number of due messages flushed per peer in a single pass
    /// (prevents head-of-line congestion when draining large offline queues).
    pub max_in_flight_per_peer: usize,
    /// Maximum delivery attempts before permanently marking a message `Failed`.
    pub max_attempts: u32,
    /// Initial retry backoff in milliseconds (doubles each attempt).
    pub base_retry_ms: u64,
    /// Upper bound on retry backoff in milliseconds.
    pub max_retry_ms: u64,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            max_in_flight_per_peer: 8,
            max_attempts: 20,
            base_retry_ms: 1_000,
            max_retry_ms: 60_000,
        }
    }
}

/// Computes exponential retry delay for outbox attempt `attempts` (`0`-indexed),
/// capped at `max_retry_ms`.
#[must_use]
pub fn outbox_retry_delay(attempts: u32, base_retry_ms: u64, max_retry_ms: u64) -> Duration {
    let shift = attempts.min(16);
    let multiplier = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    let delay_ms = base_retry_ms.saturating_mul(multiplier).min(max_retry_ms);
    Duration::from_millis(delay_ms)
}

/// Status transition produced while flushing a peer's outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusUpdate {
    pub peer_id: PeerId,
    pub msg_id: MsgId,
    pub status: MessageStatus,
}

/// Flushes due outbox messages for `peer_id` in strict `seq` order, bounded by
/// `config.max_in_flight_per_peer`.
///
/// `send_fn` transmits a single `ControlMsg` over the peer's active Control stream.
/// Messages remain in the `outbox` table until `Ack::Delivered` (or `Ack::Read`) arrives,
/// or until `attempts >= config.max_attempts` (at which point they transition to `Failed`).
pub async fn flush_peer_outbox<F, Fut>(
    store: &Store,
    peer_id: PeerId,
    now_ms: u64,
    config: OutboxConfig,
    mut send_fn: F,
) -> Result<Vec<StatusUpdate>, CoreError>
where
    F: FnMut(ControlMsg) -> Fut,
    Fut: std::future::Future<Output = Result<(), NetError>>,
{
    let due = store
        .list_due_outbox_messages(peer_id, now_ms, config.max_in_flight_per_peer)
        .await?;

    let mut updates = Vec::new();
    for (entry, msg) in due {
        // Already acknowledged by a racing Ack — clean up outbox entry.
        if matches!(msg.status, MessageStatus::Delivered | MessageStatus::Read) {
            let _ = store.remove_outbox(entry.msg_id).await?;
            continue;
        }

        // Permanent failure once retry budget is exhausted (SPEC §8.1).
        if entry.attempts >= config.max_attempts {
            store
                .update_message_status(peer_id, msg.msg_id, MessageStatus::Failed)
                .await?;
            store.remove_outbox(entry.msg_id).await?;
            tracing::warn!(
                peer = %short_peer_id(&peer_id),
                seq = msg.seq,
                attempts = entry.attempts,
                "chat message exceeded max retry attempts; marked Failed"
            );
            updates.push(StatusUpdate {
                peer_id,
                msg_id: msg.msg_id,
                status: MessageStatus::Failed,
            });
            continue;
        }

        let wire_msg = ControlMsg::Chat(ChatMsg {
            msg_id: msg.msg_id,
            seq: msg.seq,
            hlc: msg.hlc,
            body: msg.body,
            reply_to: msg.reply_to,
        });

        match send_fn(wire_msg).await {
            Ok(()) => {
                let next_attempts = entry.attempts.saturating_add(1);
                let delay =
                    outbox_retry_delay(entry.attempts, config.base_retry_ms, config.max_retry_ms);
                let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(config.max_retry_ms);
                let next_try_ms = now_ms.saturating_add(delay_ms);

                store
                    .enqueue_outbox(OutboxRecord {
                        msg_id: entry.msg_id,
                        peer_id,
                        attempts: next_attempts,
                        next_try_ms,
                    })
                    .await?;

                if msg.status == MessageStatus::Pending {
                    store
                        .update_message_status(peer_id, msg.msg_id, MessageStatus::Sent)
                        .await?;
                    updates.push(StatusUpdate {
                        peer_id,
                        msg_id: msg.msg_id,
                        status: MessageStatus::Sent,
                    });
                }
            }
            Err(NetError::PeerOffline | NetError::Shutdown) => {
                // Peer is not Ready right now; preserve seq order and wait for reconnect.
                break;
            }
            Err(err) => {
                tracing::debug!(
                    peer = %short_peer_id(&peer_id),
                    seq = msg.seq,
                    error = %err,
                    "outbox send attempt failed; will retry after backoff"
                );
                let next_attempts = entry.attempts.saturating_add(1);
                let delay =
                    outbox_retry_delay(entry.attempts, config.base_retry_ms, config.max_retry_ms);
                let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(config.max_retry_ms);
                store
                    .enqueue_outbox(OutboxRecord {
                        msg_id: entry.msg_id,
                        peer_id,
                        attempts: next_attempts,
                        next_try_ms: now_ms.saturating_add(delay_ms),
                    })
                    .await?;
                break;
            }
        }
    }

    Ok(updates)
}

#[cfg(test)]
mod tests {
    use shared::hlc::Hlc;
    use shared::ids::new_msg_id;
    use shared::ui_types::TrustLevel;
    use zeroize::Zeroizing;

    use super::*;
    use crate::store::{ContactRecord, MessageRecord};

    #[test]
    fn retry_delay_doubles_and_caps() {
        assert_eq!(outbox_retry_delay(0, 1_000, 60_000), Duration::from_secs(1));
        assert_eq!(outbox_retry_delay(1, 1_000, 60_000), Duration::from_secs(2));
        assert_eq!(outbox_retry_delay(2, 1_000, 60_000), Duration::from_secs(4));
        assert_eq!(
            outbox_retry_delay(6, 1_000, 60_000),
            Duration::from_secs(60)
        );
        assert_eq!(
            outbox_retry_delay(50, 1_000, 60_000),
            Duration::from_secs(60)
        );
    }

    #[tokio::test]
    async fn flush_respects_seq_order_and_marks_failed_after_max_attempts() {
        let store = Store::open_in_memory(&Zeroizing::new([0x33; 32]))
            .await
            .expect("store");
        let peer = [0xAA; 32];
        store
            .upsert_contact(ContactRecord {
                peer_id: peer,
                display_name: "Bob".to_owned(),
                trust: TrustLevel::Unverified,
                auto_accept_files: false,
                created_at_ms: 1_000,
                last_seen_ms: None,
            })
            .await
            .expect("contact");

        let m1 = new_msg_id();
        let m2 = new_msg_id();
        for (seq, id) in [(1, m1), (2, m2)] {
            store
                .insert_outgoing_message_and_outbox(
                    MessageRecord {
                        peer_id: peer,
                        msg_id: id,
                        from_me: true,
                        seq,
                        hlc: Hlc::new(1_000 + seq, 0),
                        body: format!("msg-{seq}"),
                        reply_to: None,
                        status: MessageStatus::Pending,
                        created_at_ms: 1_000 + seq,
                    },
                    1_000,
                )
                .await
                .expect("insert");
        }

        let cfg = OutboxConfig {
            max_in_flight_per_peer: 8,
            max_attempts: 2,
            base_retry_ms: 1_000,
            max_retry_ms: 10_000,
        };

        // First flush sends m1, m2 in seq order and transitions both Pending -> Sent.
        let mut sent_seqs = Vec::new();
        let updates = flush_peer_outbox(&store, peer, 1_000, cfg, |ctrl| {
            if let ControlMsg::Chat(c) = ctrl {
                sent_seqs.push(c.seq);
            }
            async { Ok(()) }
        })
        .await
        .expect("flush 1");
        assert_eq!(sent_seqs, vec![1, 2]);
        assert_eq!(updates.len(), 2);
        assert!(updates.iter().all(|u| u.status == MessageStatus::Sent));

        // Second attempt at t = 2_000 (after 1s backoff).
        let _ = flush_peer_outbox(&store, peer, 2_000, cfg, |_| async { Ok(()) })
            .await
            .expect("flush 2");

        // Third pass at t = 5_000: attempts == 2 == max_attempts -> marked Failed & removed from outbox.
        let updates3 = flush_peer_outbox(&store, peer, 5_000, cfg, |_| async { Ok(()) })
            .await
            .expect("flush 3");
        assert_eq!(updates3.len(), 2);
        assert!(updates3.iter().all(|u| u.status == MessageStatus::Failed));
        assert!(
            store
                .list_due_outbox(peer, i64::MAX as u64)
                .await
                .expect("due")
                .is_empty()
        );
    }
}
