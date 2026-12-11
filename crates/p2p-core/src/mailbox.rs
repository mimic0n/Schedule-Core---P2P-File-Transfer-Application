//! Untrusted Store-and-Forward Mailbox abstraction (SPEC §19.3).
//!
//! Stores strictly opaque, application-layer E2EE envelopes addressed by `recipient_device_id`.
//! The mailbox has zero access to decryption keys, plaintext messages, or group membership.

use std::collections::HashMap;
use std::sync::Mutex;

use shared::ids::{DeviceId, EnvelopeId};

/// Opaque encrypted record stored on an untrusted mailbox/relay node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxRecord {
    pub envelope_id: EnvelopeId,
    pub recipient_device_id: DeviceId,
    /// Postcard-encoded `E2eeEnvelope` (ciphertext only).
    pub payload: Vec<u8>,
    pub stored_at_ms: u64,
    pub ttl_ms: u64,
}

/// Trait representing an untrusted store-and-forward mailbox (in-memory, LAN relay, or remote).
pub trait UntrustedMailbox: Send + Sync + std::fmt::Debug {
    /// Deposits an opaque encrypted envelope for `record.recipient_device_id`.
    fn deposit(&self, record: MailboxRecord);

    /// Fetches all non-expired envelopes queued for `recipient_device_id`.
    fn fetch(&self, recipient_device_id: DeviceId, now_ms: u64) -> Vec<MailboxRecord>;

    /// Deletes a fetched envelope after the recipient has durably processed it.
    fn delete(&self, recipient_device_id: DeviceId, envelope_id: EnvelopeId);
}

/// Thread-safe in-memory untrusted mailbox used for offline-first tests and local demos.
#[derive(Debug, Default)]
pub struct InMemoryMailbox {
    queues: Mutex<HashMap<DeviceId, Vec<MailboxRecord>>>,
}

impl InMemoryMailbox {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inspects raw stored payloads for `recipient_device_id` (used in security tests to prove
    /// that plaintext and group metadata never appear in the mailbox).
    #[must_use]
    pub fn inspect_raw_payloads(&self, recipient_device_id: DeviceId) -> Vec<Vec<u8>> {
        let Ok(guard) = self.queues.lock() else {
            return Vec::new();
        };
        guard
            .get(&recipient_device_id)
            .map(|list| list.iter().map(|r| r.payload.clone()).collect())
            .unwrap_or_default()
    }
}

impl UntrustedMailbox for InMemoryMailbox {
    fn deposit(&self, record: MailboxRecord) {
        if let Ok(mut guard) = self.queues.lock() {
            let entry = guard.entry(record.recipient_device_id).or_default();
            if !entry.iter().any(|r| r.envelope_id == record.envelope_id) {
                entry.push(record);
            }
        }
    }

    fn fetch(&self, recipient_device_id: DeviceId, now_ms: u64) -> Vec<MailboxRecord> {
        let Ok(mut guard) = self.queues.lock() else {
            return Vec::new();
        };
        let Some(list) = guard.get_mut(&recipient_device_id) else {
            return Vec::new();
        };
        list.retain(|r| r.ttl_ms == 0 || now_ms.saturating_sub(r.stored_at_ms) <= r.ttl_ms);
        list.clone()
    }

    fn delete(&self, recipient_device_id: DeviceId, envelope_id: EnvelopeId) {
        if let Ok(mut guard) = self.queues.lock()
            && let Some(list) = guard.get_mut(&recipient_device_id)
        {
            list.retain(|r| r.envelope_id != envelope_id);
        }
    }
}
