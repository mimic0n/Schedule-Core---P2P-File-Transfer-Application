//! Stage 11 E2EE Group Chat, Device Linking/Revocation, Untrusted Mailbox, and
//! Multi-Device Sync orchestration (SPEC §19.3).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use shared::hlc::Hlc;
use shared::ids::{
    AccountId, DeviceId, GroupId, new_envelope_id, new_event_id, new_group_id, new_msg_id, to_hex,
};
use shared::limits::{MAX_CHAT_BODY_BYTES, MAX_GROUP_MEMBERS, MAX_GROUP_NAME_BYTES};
use shared::ui_types::{MessageStatus, TrustLevel};
use shared::wire::{
    DeviceCertificate, DeviceRevocation, E2eeEnvelope, GroupEnvelope, GroupInvite, InnerE2eeMsg,
    SyncEvent, SyncEventPayload,
};
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use crate::crypto::{
    AccountIdentity, CryptoError, DeviceX25519Key, DoubleRatchetSession, RatchetEncrypted,
    SenderKeyState, verify_device_cert, verify_revocation,
};
use crate::error::CoreError;
use crate::identity::SecretStore;
use crate::mailbox::{MailboxRecord, UntrustedMailbox};
use crate::store::{
    ContactRecord, DeviceRecord, GroupMessageRecord, GroupRecord, MessageRecord, Store,
};

const DEFAULT_CERT_TTL_MS: u64 = 365 * 24 * 60 * 60 * 1000;
const DEFAULT_MAILBOX_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Portable bundle created by an existing device to link a new device under the same `AccountId`
/// (SPEC §19.3). In production this is transmitted over a short-lived QR/ephemeral-key channel.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceLinkBundle {
    pub account_secret: [u8; 32],
    pub primary_cert: DeviceCertificate,
}

impl std::fmt::Debug for DeviceLinkBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceLinkBundle")
            .field("account_secret", &"[REDACTED]")
            .field("primary_account", &to_hex(&self.primary_cert.account_id))
            .finish()
    }
}

/// Result of processing an incoming E2EE envelope or mailbox payload.
#[derive(Debug, Default)]
pub struct ProcessedE2eeOutcome {
    pub group_messages: Vec<GroupMessageRecord>,
    pub groups_updated: Vec<GroupRecord>,
    pub sync_events_applied: usize,
}

/// Manages Account/Device certificates, Double Ratchet sessions, Sender Keys,
/// untrusted mailbox deposits/fetches, and idempotent multi-device sync events.
pub struct GroupSyncService {
    local_device_id: DeviceId,
    local_signing_seed: Zeroizing<[u8; 32]>,
    local_x25519: DeviceX25519Key,
    account: RwLock<AccountIdentity>,
    local_cert: RwLock<DeviceCertificate>,
    secret_persistence: Option<(Arc<dyn SecretStore>, String)>,
    store: Store,
    ratchets: Mutex<HashMap<DeviceId, DoubleRatchetSession>>,
    sender_keys: Mutex<HashMap<(GroupId, DeviceId), SenderKeyState>>,
    mailbox: RwLock<Option<Arc<dyn UntrustedMailbox>>>,
}

impl std::fmt::Debug for GroupSyncService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupSyncService")
            .field("local_device_id", &to_hex(&self.local_device_id[..4]))
            .finish_non_exhaustive()
    }
}

impl GroupSyncService {
    /// Initializes `GroupSyncService` for `local_device_id`, generating ephemeral account/X25519
    /// keys (convenience constructor for tests and in-memory nodes).
    pub async fn new(
        local_device_id: DeviceId,
        local_signing_seed: Zeroizing<[u8; 32]>,
        store: Store,
    ) -> Result<Self, CoreError> {
        let account = AccountIdentity::generate();
        let local_x25519 = DeviceX25519Key::generate();
        Self::new_with_keys(
            local_device_id,
            local_signing_seed,
            account,
            local_x25519,
            None,
            store,
        )
        .await
    }

    /// Initializes `GroupSyncService` using persistent `AccountIdentity` and `DeviceX25519Key`
    /// loaded from `SecretStore` (OS keyring / encrypted file fallback, SPEC §9.4, §19.3).
    pub async fn new_with_keys(
        local_device_id: DeviceId,
        local_signing_seed: Zeroizing<[u8; 32]>,
        account: AccountIdentity,
        local_x25519: DeviceX25519Key,
        secret_persistence: Option<(Arc<dyn SecretStore>, String)>,
        store: Store,
    ) -> Result<Self, CoreError> {
        let now = now_unix_ms();
        let cert = account.sign_device_cert(
            local_device_id,
            local_x25519.public_bytes(),
            now,
            now.saturating_add(DEFAULT_CERT_TTL_MS),
        );

        let service = Self {
            local_device_id,
            local_signing_seed,
            local_x25519,
            account: RwLock::new(account),
            local_cert: RwLock::new(cert.clone()),
            secret_persistence,
            store,
            ratchets: Mutex::new(HashMap::new()),
            sender_keys: Mutex::new(HashMap::new()),
            mailbox: RwLock::new(None),
        };
        service.persist_device_cert(&cert).await?;
        Ok(service)
    }

    pub async fn account_id(&self) -> AccountId {
        self.account.read().await.account_id()
    }

    pub async fn local_certificate(&self) -> DeviceCertificate {
        self.local_cert.read().await.clone()
    }

    pub async fn attach_mailbox(&self, mailbox: Arc<dyn UntrustedMailbox>) {
        *self.mailbox.write().await = Some(mailbox);
    }

    /// Exports a [`DeviceLinkBundle`] so a secondary device can join this `AccountId`.
    pub async fn create_device_link_bundle(&self) -> DeviceLinkBundle {
        let secret = *self.account.read().await.secret_bytes();
        let primary_cert = self.local_cert.read().await.clone();
        DeviceLinkBundle {
            account_secret: secret,
            primary_cert,
        }
    }

    /// Imports a [`DeviceLinkBundle`] on a secondary device: adopts the root `AccountIdentity`,
    /// signs its own [`DeviceCertificate`], registers the primary device's certificate, and
    /// returns the newly signed secondary certificate so the primary device can register it too.
    pub async fn link_from_bundle(
        &self,
        bundle: DeviceLinkBundle,
    ) -> Result<DeviceCertificate, CoreError> {
        let now = now_unix_ms();
        verify_device_cert(&bundle.primary_cert, now)?;

        let acct = AccountIdentity::from_secret_bytes(&bundle.account_secret);
        if acct.account_id() != bundle.primary_cert.account_id {
            return Err(CryptoError::InvalidSignature.into());
        }

        let new_cert = acct.sign_device_cert(
            self.local_device_id,
            self.local_x25519.public_bytes(),
            now,
            now.saturating_add(DEFAULT_CERT_TTL_MS),
        );

        // Persist the linked root account key to the OS keyring/SecretStore so it survives restarts.
        if let Some((ref secret_store, ref service_name)) = self.secret_persistence {
            let seed = acct.secret_bytes();
            secret_store.set_secret(service_name, "account_ed25519_key", seed.as_ref())?;
        }

        *self.account.write().await = acct;
        *self.local_cert.write().await = new_cert.clone();

        self.persist_device_cert(&new_cert).await?;
        self.register_remote_cert(bundle.primary_cert).await?;
        Ok(new_cert)
    }

    /// Verifies and stores a remote device's [`DeviceCertificate`].
    pub async fn register_remote_cert(&self, cert: DeviceCertificate) -> Result<(), CoreError> {
        verify_device_cert(&cert, now_unix_ms())?;
        self.persist_device_cert(&cert).await
    }

    /// Signs and persists a [`DeviceRevocation`] for `target_device_id` (same account).
    pub async fn revoke_device(
        &self,
        target_device_id: DeviceId,
    ) -> Result<DeviceRevocation, CoreError> {
        let rev = self
            .account
            .read()
            .await
            .sign_revocation(target_device_id, now_unix_ms());
        self.store.mark_device_revoked(target_device_id).await?;
        self.ratchets.lock().await.remove(&target_device_id);
        Ok(rev)
    }

    /// Verifies and applies an incoming [`DeviceRevocation`].
    pub async fn apply_revocation(&self, rev: &DeviceRevocation) -> Result<(), CoreError> {
        verify_revocation(rev)?;
        self.store
            .mark_device_revoked(rev.revoked_device_id)
            .await?;
        self.ratchets.lock().await.remove(&rev.revoked_device_id);
        Ok(())
    }

    /// Lists all devices linked to our current `AccountId`.
    pub async fn list_linked_devices(&self) -> Result<Vec<DeviceRecord>, CoreError> {
        let acct_id = self.account_id().await;
        Ok(self.store.list_devices_by_account(acct_id).await?)
    }

    /// Encrypts `inner` into an application-layer Double Ratchet [`E2eeEnvelope`] for
    /// `recipient_device_id` (requires `recipient_device_id`'s non-revoked certificate).
    pub async fn encrypt_e2ee_for(
        &self,
        recipient_device_id: DeviceId,
        inner: &InnerE2eeMsg,
    ) -> Result<E2eeEnvelope, CoreError> {
        let dev = self
            .store
            .get_device(recipient_device_id)
            .await?
            .ok_or_else(|| {
                CoreError::InvalidInput("recipient device certificate not registered".to_owned())
            })?;
        if dev.revoked {
            return Err(CoreError::InvalidInput(
                "cannot encrypt for a revoked device".to_owned(),
            ));
        }

        let plaintext =
            postcard::to_allocvec(inner).map_err(|e| CoreError::InvalidInput(e.to_string()))?;
        let aad = e2ee_envelope_aad(&self.local_device_id, &recipient_device_id);

        let encrypted = {
            let mut guard = self.ratchets.lock().await;
            let session = self
                .get_or_init_ratchet_locked(&mut guard, recipient_device_id, dev.x25519_pub)
                .await?;
            let enc = session.encrypt(&aad, &plaintext)?;
            self.persist_ratchet(recipient_device_id, session).await?;
            enc
        };

        Ok(E2eeEnvelope {
            envelope_id: new_envelope_id(),
            sender_device_id: self.local_device_id,
            recipient_device_id,
            dh_pub: encrypted.dh_pub,
            prev_chain_len: encrypted.prev_chain_len,
            msg_num: encrypted.msg_num,
            nonce: encrypted.nonce,
            ciphertext: encrypted.ciphertext,
        })
    }

    /// Deposits an [`E2eeEnvelope`] into the attached [`UntrustedMailbox`], if any.
    pub async fn deposit_to_mailbox(&self, envelope: &E2eeEnvelope) -> Result<bool, CoreError> {
        let mb_opt = self.mailbox.read().await.clone();
        let Some(mb) = mb_opt else {
            return Ok(false);
        };
        let payload =
            postcard::to_allocvec(envelope).map_err(|e| CoreError::InvalidInput(e.to_string()))?;
        mb.deposit(MailboxRecord {
            envelope_id: envelope.envelope_id,
            recipient_device_id: envelope.recipient_device_id,
            payload,
            stored_at_ms: now_unix_ms(),
            ttl_ms: DEFAULT_MAILBOX_TTL_MS,
        });
        Ok(true)
    }

    /// Decrypts and applies an incoming Double Ratchet [`E2eeEnvelope`].
    pub async fn handle_e2ee_envelope(
        &self,
        envelope: &E2eeEnvelope,
    ) -> Result<ProcessedE2eeOutcome, CoreError> {
        if envelope.recipient_device_id != self.local_device_id {
            return Err(CryptoError::EnvelopeMismatch.into());
        }
        let sender_dev = self
            .store
            .get_device(envelope.sender_device_id)
            .await?
            .ok_or_else(|| {
                CoreError::InvalidInput("sender device certificate not registered".to_owned())
            })?;
        if sender_dev.revoked {
            return Err(CoreError::InvalidInput(
                "ignoring envelope from revoked device".to_owned(),
            ));
        }

        let aad = e2ee_envelope_aad(&envelope.sender_device_id, &self.local_device_id);
        let ratchet_msg = RatchetEncrypted {
            dh_pub: envelope.dh_pub,
            prev_chain_len: envelope.prev_chain_len,
            msg_num: envelope.msg_num,
            nonce: envelope.nonce,
            ciphertext: envelope.ciphertext.clone(),
        };

        let plaintext = {
            let mut guard = self.ratchets.lock().await;
            let session = self
                .get_or_init_ratchet_locked(
                    &mut guard,
                    envelope.sender_device_id,
                    sender_dev.x25519_pub,
                )
                .await?;
            let pt = session.decrypt(&aad, &ratchet_msg)?;
            self.persist_ratchet(envelope.sender_device_id, session)
                .await?;
            pt
        };

        let inner: InnerE2eeMsg =
            postcard::from_bytes(&plaintext).map_err(|e| CoreError::InvalidInput(e.to_string()))?;
        self.apply_inner_e2ee_msg(envelope.sender_device_id, inner)
            .await
    }

    /// Fetches all queued opaque envelopes for this device from the attached [`UntrustedMailbox`],
    /// decrypts and applies them, and deletes processed envelopes from the mailbox.
    pub async fn sync_from_mailbox(&self) -> Result<ProcessedE2eeOutcome, CoreError> {
        let mb_opt = self.mailbox.read().await.clone();
        let Some(mb) = mb_opt else {
            return Ok(ProcessedE2eeOutcome::default());
        };
        let records = mb.fetch(self.local_device_id, now_unix_ms());
        let mut combined = ProcessedE2eeOutcome::default();
        for rec in records {
            let Ok(env) = postcard::from_bytes::<E2eeEnvelope>(&rec.payload) else {
                mb.delete(self.local_device_id, rec.envelope_id);
                continue;
            };
            match self.handle_e2ee_envelope(&env).await {
                Ok(out) => {
                    combined.group_messages.extend(out.group_messages);
                    combined.groups_updated.extend(out.groups_updated);
                    combined.sync_events_applied += out.sync_events_applied;
                    mb.delete(self.local_device_id, rec.envelope_id);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to decrypt/apply mailbox envelope");
                }
            }
        }
        Ok(combined)
    }

    // -------------------------------------------------------------------------
    // Group Chat (Sender Keys + Double Ratchet Distribution)
    // -------------------------------------------------------------------------

    /// Creates a new group locally, generates our Sender Key, and returns the persisted
    /// [`GroupRecord`] along with per-member Double Ratchet envelopes (`GroupInvite` + `SenderKeyDist`).
    pub async fn create_group_and_prepare_envelopes(
        &self,
        name: String,
        mut members: Vec<DeviceId>,
    ) -> Result<(GroupRecord, Vec<E2eeEnvelope>), CoreError> {
        let trimmed = name.trim().to_owned();
        if trimmed.is_empty() || trimmed.len() > MAX_GROUP_NAME_BYTES {
            return Err(CoreError::InvalidInput("invalid group name".to_owned()));
        }
        if !members.contains(&self.local_device_id) {
            members.push(self.local_device_id);
        }
        members.sort();
        members.dedup();
        if members.len() > MAX_GROUP_MEMBERS {
            return Err(CoreError::InvalidInput("too many group members".to_owned()));
        }

        let group_id = new_group_id();
        let now = now_unix_ms();
        let group = GroupRecord {
            group_id,
            name: trimmed.clone(),
            creator_device_id: self.local_device_id,
            members: members.clone(),
            created_at_ms: now,
        };
        self.store.upsert_group(group.clone()).await?;

        let sk_state = self.get_or_create_local_sender_key(group_id).await?;
        let invite = GroupInvite {
            group_id,
            name: trimmed,
            creator_device_id: self.local_device_id,
            member_device_ids: members.clone(),
            created_at_ms: now,
        };
        let sk_dist = InnerE2eeMsg::SenderKeyDist {
            group_id,
            sender_device_id: self.local_device_id,
            key_id: sk_state.key_id,
            chain_key: sk_state.chain_key,
            chain_index: sk_state.chain_index,
        };

        let mut envelopes = Vec::new();
        for &member_id in &members {
            if member_id == self.local_device_id {
                continue;
            }
            if let Ok(env_inv) = self
                .encrypt_e2ee_for(member_id, &InnerE2eeMsg::GroupInvite(invite.clone()))
                .await
            {
                envelopes.push(env_inv);
            }
            if let Ok(env_sk) = self.encrypt_e2ee_for(member_id, &sk_dist).await {
                envelopes.push(env_sk);
            }
        }

        Ok((group, envelopes))
    }

    /// Persists an outgoing group message locally, encrypts & signs a [`GroupEnvelope`] using
    /// our Sender Key, and wraps per-member Double Ratchet envelopes (plus `SenderKeyDist` if
    /// needed) so offline members can receive it via the untrusted mailbox.
    pub async fn prepare_group_message(
        &self,
        group_id: GroupId,
        body: String,
        hlc: Hlc,
    ) -> Result<(GroupMessageRecord, GroupEnvelope, Vec<E2eeEnvelope>), CoreError> {
        if body.is_empty() || body.len() > MAX_CHAT_BODY_BYTES {
            return Err(CoreError::InvalidInput(
                "invalid group message body".to_owned(),
            ));
        }
        let group = self
            .store
            .get_group(group_id)
            .await?
            .ok_or_else(|| CoreError::InvalidInput("group not found".to_owned()))?;

        let msg_id = new_msg_id();
        let now = now_unix_ms();
        let rec = GroupMessageRecord {
            group_id,
            msg_id,
            sender_device_id: self.local_device_id,
            from_me: true,
            hlc,
            body: body.clone(),
            created_at_ms: now,
        };
        self.store
            .insert_group_message_idempotent(rec.clone())
            .await?;

        // Snapshot sender key distribution BEFORE encrypting if chain_index == 0 so new recipients
        // receive the key at index 0 alongside the message.
        let mut guard = self.sender_keys.lock().await;
        let sk_state = self
            .get_or_create_local_sender_key_locked(&mut guard, group_id)
            .await?;
        let dist_before = if sk_state.chain_index == 0 {
            Some(InnerE2eeMsg::SenderKeyDist {
                group_id,
                sender_device_id: self.local_device_id,
                key_id: sk_state.key_id,
                chain_key: sk_state.chain_key,
                chain_index: sk_state.chain_index,
            })
        } else {
            None
        };

        let signing_key = SigningKey::from_bytes(&self.local_signing_seed);
        let group_env = sk_state.encrypt_and_sign(&signing_key, msg_id, hlc, body.as_bytes())?;
        self.persist_sender_key(sk_state).await?;
        drop(guard);

        let mut per_member_envelopes = Vec::new();
        for &member_id in &group.members {
            if member_id == self.local_device_id {
                continue;
            }
            if let Some(ref dist) = dist_before
                && let Ok(env_sk) = self.encrypt_e2ee_for(member_id, dist).await
            {
                per_member_envelopes.push(env_sk);
            }
            if let Ok(env_gm) = self
                .encrypt_e2ee_for(member_id, &InnerE2eeMsg::GroupMsg(group_env.clone()))
                .await
            {
                per_member_envelopes.push(env_gm);
            }
        }

        Ok((rec, group_env, per_member_envelopes))
    }

    /// Decrypts, verifies, and persists an incoming [`GroupEnvelope`].
    pub async fn handle_group_envelope(
        &self,
        env: &GroupEnvelope,
    ) -> Result<Option<GroupMessageRecord>, CoreError> {
        let mut guard = self.sender_keys.lock().await;
        let key = (env.group_id, env.sender_device_id);
        let sk_state = if let Some(s) = guard.get_mut(&key) {
            s
        } else {
            let db_key = sender_key_session_name(env.group_id, env.sender_device_id);
            let Some(blob) = self.store.get_crypto_session(db_key).await? else {
                return Err(CoreError::InvalidInput(
                    "missing sender key for group member".to_owned(),
                ));
            };
            let loaded: SenderKeyState =
                postcard::from_bytes(&blob).map_err(|e| CoreError::InvalidInput(e.to_string()))?;
            guard.entry(key).or_insert(loaded)
        };

        let plaintext = sk_state.verify_and_decrypt(env)?;
        self.persist_sender_key(sk_state).await?;
        drop(guard);

        let body = String::from_utf8(plaintext).map_err(|_| {
            CoreError::InvalidInput("group message body is not valid UTF-8".to_owned())
        })?;
        let rec = GroupMessageRecord {
            group_id: env.group_id,
            msg_id: env.msg_id,
            sender_device_id: env.sender_device_id,
            from_me: env.sender_device_id == self.local_device_id,
            hlc: env.hlc,
            body,
            created_at_ms: now_unix_ms(),
        };
        let inserted = self
            .store
            .insert_group_message_idempotent(rec.clone())
            .await?;
        Ok(if inserted { Some(rec) } else { None })
    }

    // -------------------------------------------------------------------------
    // Multi-Device Sync (Self-Group E2EE Events)
    // -------------------------------------------------------------------------

    /// Builds encrypted Double Ratchet [`E2eeEnvelope`]s carrying a [`SyncEvent`] for all
    /// other non-revoked devices linked to the same `AccountId`.
    pub async fn prepare_sync_envelopes(
        &self,
        hlc: Hlc,
        payload: SyncEventPayload,
    ) -> Result<Vec<E2eeEnvelope>, CoreError> {
        let event = SyncEvent {
            event_id: new_event_id(),
            origin_device_id: self.local_device_id,
            hlc,
            payload,
        };
        self.store
            .record_sync_event_idempotent(event.event_id, self.local_device_id, hlc, now_unix_ms())
            .await?;

        let devices = self.list_linked_devices().await?;
        let inner = InnerE2eeMsg::SyncEvent(event);
        let mut envelopes = Vec::new();
        for dev in devices {
            if dev.device_id == self.local_device_id || dev.revoked {
                continue;
            }
            if let Ok(env) = self.encrypt_e2ee_for(dev.device_id, &inner).await {
                envelopes.push(env);
            }
        }
        Ok(envelopes)
    }

    /// Exports existing contacts and messages as [`SyncEvent`] envelopes to bootstrap a newly
    /// linked secondary device (SPEC §19.3).
    pub async fn prepare_history_sync_for_device(
        &self,
        target_device_id: DeviceId,
    ) -> Result<Vec<E2eeEnvelope>, CoreError> {
        let mut envelopes = Vec::new();
        let contacts = self.store.list_contacts().await?;
        for c in contacts {
            let contact_ev = SyncEvent {
                event_id: new_event_id(),
                origin_device_id: self.local_device_id,
                hlc: Hlc::new(c.created_at_ms, 0),
                payload: SyncEventPayload::ContactUpsert {
                    peer_id: c.peer_id,
                    display_name: c.display_name,
                    verified: c.trust == TrustLevel::Verified,
                    auto_accept_files: c.auto_accept_files,
                },
            };
            envelopes.push(
                self.encrypt_e2ee_for(target_device_id, &InnerE2eeMsg::SyncEvent(contact_ev))
                    .await?,
            );

            let msgs = self
                .store
                .list_messages_paginated(c.peer_id, None, 200)
                .await?;
            for m in msgs {
                let msg_ev = SyncEvent {
                    event_id: new_event_id(),
                    origin_device_id: self.local_device_id,
                    hlc: m.hlc,
                    payload: SyncEventPayload::DirectMessage {
                        peer_id: m.peer_id,
                        msg_id: m.msg_id,
                        from_me: m.from_me,
                        seq: m.seq,
                        hlc: m.hlc,
                        body: m.body,
                        reply_to: m.reply_to,
                        created_at_ms: m.created_at_ms,
                    },
                };
                envelopes.push(
                    self.encrypt_e2ee_for(target_device_id, &InnerE2eeMsg::SyncEvent(msg_ev))
                        .await?,
                );
                if !m.from_me && m.status == MessageStatus::Read {
                    let read_ev = SyncEvent {
                        event_id: new_event_id(),
                        origin_device_id: self.local_device_id,
                        hlc: m.hlc,
                        payload: SyncEventPayload::ReadReceipt {
                            peer_id: m.peer_id,
                            up_to_msg_id: m.msg_id,
                        },
                    };
                    envelopes.push(
                        self.encrypt_e2ee_for(target_device_id, &InnerE2eeMsg::SyncEvent(read_ev))
                            .await?,
                    );
                }
            }
        }
        Ok(envelopes)
    }

    async fn apply_inner_e2ee_msg(
        &self,
        sender_device_id: DeviceId,
        inner: InnerE2eeMsg,
    ) -> Result<ProcessedE2eeOutcome, CoreError> {
        let mut outcome = ProcessedE2eeOutcome::default();
        match inner {
            InnerE2eeMsg::SenderKeyDist {
                group_id,
                sender_device_id: dist_sender,
                key_id,
                chain_key,
                chain_index,
            } => {
                if dist_sender != sender_device_id {
                    return Err(CryptoError::EnvelopeMismatch.into());
                }
                let state = SenderKeyState::from_distribution(
                    group_id,
                    dist_sender,
                    key_id,
                    chain_key,
                    chain_index,
                );
                self.persist_sender_key(&state).await?;
                self.sender_keys
                    .lock()
                    .await
                    .insert((group_id, dist_sender), state);
            }
            InnerE2eeMsg::GroupInvite(inv) => {
                let rec = GroupRecord {
                    group_id: inv.group_id,
                    name: inv.name,
                    creator_device_id: inv.creator_device_id,
                    members: inv.member_device_ids,
                    created_at_ms: inv.created_at_ms,
                };
                self.store.upsert_group(rec.clone()).await?;
                outcome.groups_updated.push(rec);
            }
            InnerE2eeMsg::GroupMsg(gm) => {
                if let Some(rec) = self.handle_group_envelope(&gm).await? {
                    outcome.group_messages.push(rec);
                }
            }
            InnerE2eeMsg::SyncEvent(ev) => {
                // Only accept SyncEvents from devices belonging to our own AccountId.
                let our_acct = self.account_id().await;
                let Some(sender_dev) = self.store.get_device(sender_device_id).await? else {
                    return Err(CryptoError::InvalidSignature.into());
                };
                if sender_dev.account_id != our_acct || sender_dev.revoked {
                    return Err(CryptoError::InvalidSignature.into());
                }
                if self.apply_sync_event(ev).await? {
                    outcome.sync_events_applied += 1;
                }
            }
            InnerE2eeMsg::DirectChat(_) => {}
        }
        Ok(outcome)
    }

    async fn apply_sync_event(&self, ev: SyncEvent) -> Result<bool, CoreError> {
        let is_new = self
            .store
            .record_sync_event_idempotent(ev.event_id, ev.origin_device_id, ev.hlc, now_unix_ms())
            .await?;
        if !is_new {
            return Ok(false);
        }

        match ev.payload {
            SyncEventPayload::ContactUpsert {
                peer_id,
                display_name,
                verified,
                auto_accept_files,
            } => {
                self.store
                    .upsert_contact(ContactRecord {
                        peer_id,
                        display_name,
                        trust: if verified {
                            TrustLevel::Verified
                        } else {
                            TrustLevel::Unverified
                        },
                        auto_accept_files,
                        created_at_ms: ev.hlc.wall_ms,
                        last_seen_ms: None,
                    })
                    .await?;
            }
            SyncEventPayload::ContactRemoved { peer_id } => {
                let _ = self.store.remove_contact(peer_id).await?;
            }
            SyncEventPayload::DirectMessage {
                peer_id,
                msg_id,
                from_me,
                seq,
                hlc,
                body,
                reply_to,
                created_at_ms,
            } => {
                // Ensure contact row exists so FK constraint on `messages` succeeds.
                if self.store.get_contact(peer_id).await?.is_none() {
                    self.store
                        .upsert_contact(ContactRecord {
                            peer_id,
                            display_name: to_hex(&peer_id[..4]),
                            trust: TrustLevel::Unverified,
                            auto_accept_files: false,
                            created_at_ms,
                            last_seen_ms: None,
                        })
                        .await?;
                }
                let _ = self
                    .store
                    .insert_message(MessageRecord {
                        peer_id,
                        msg_id,
                        from_me,
                        seq,
                        hlc,
                        body,
                        reply_to,
                        status: if from_me {
                            MessageStatus::Sent
                        } else {
                            MessageStatus::Delivered
                        },
                        created_at_ms,
                    })
                    .await?;
            }
            SyncEventPayload::ReadReceipt {
                peer_id,
                up_to_msg_id,
            } => {
                let _ = self
                    .store
                    .mark_incoming_read_up_to(peer_id, up_to_msg_id)
                    .await?;
            }
        }
        Ok(true)
    }

    // -------------------------------------------------------------------------
    // Internal Persistence Helpers
    // -------------------------------------------------------------------------

    async fn persist_device_cert(&self, cert: &DeviceCertificate) -> Result<(), CoreError> {
        let blob =
            postcard::to_allocvec(cert).map_err(|e| CoreError::InvalidInput(e.to_string()))?;
        self.store
            .upsert_device(DeviceRecord {
                device_id: cert.device_id,
                account_id: cert.account_id,
                x25519_pub: cert.device_x25519_pub,
                cert_blob: blob,
                revoked: false,
                issued_at_ms: cert.issued_at_ms,
                expires_at_ms: cert.expires_at_ms,
            })
            .await?;
        Ok(())
    }

    async fn get_or_init_ratchet_locked<'a>(
        &self,
        guard: &'a mut HashMap<DeviceId, DoubleRatchetSession>,
        remote_device_id: DeviceId,
        remote_x25519_pub: [u8; 32],
    ) -> Result<&'a mut DoubleRatchetSession, CoreError> {
        if let std::collections::hash_map::Entry::Vacant(e) = guard.entry(remote_device_id) {
            let db_key = ratchet_session_name(remote_device_id);
            let session = if let Some(blob) = self.store.get_crypto_session(db_key).await? {
                postcard::from_bytes(&blob).map_err(|e| CoreError::InvalidInput(e.to_string()))?
            } else {
                let shared = self.local_x25519.diffie_hellman(remote_x25519_pub);
                let is_initiator = self.local_device_id < remote_device_id;
                DoubleRatchetSession::init_pairwise(
                    *shared,
                    self.local_x25519.secret_bytes(),
                    remote_x25519_pub,
                    is_initiator,
                )
            };
            e.insert(session);
        }
        guard
            .get_mut(&remote_device_id)
            .ok_or_else(|| CoreError::InvalidInput("ratchet session missing".to_owned()))
    }

    async fn persist_ratchet(
        &self,
        remote_device_id: DeviceId,
        session: &DoubleRatchetSession,
    ) -> Result<(), CoreError> {
        let blob =
            postcard::to_allocvec(session).map_err(|e| CoreError::InvalidInput(e.to_string()))?;
        self.store
            .upsert_crypto_session(ratchet_session_name(remote_device_id), blob, now_unix_ms())
            .await?;
        Ok(())
    }

    async fn get_or_create_local_sender_key(
        &self,
        group_id: GroupId,
    ) -> Result<SenderKeyState, CoreError> {
        let mut guard = self.sender_keys.lock().await;
        let state = self
            .get_or_create_local_sender_key_locked(&mut guard, group_id)
            .await?;
        Ok(state.clone())
    }

    async fn get_or_create_local_sender_key_locked<'a>(
        &self,
        guard: &'a mut HashMap<(GroupId, DeviceId), SenderKeyState>,
        group_id: GroupId,
    ) -> Result<&'a mut SenderKeyState, CoreError> {
        let key = (group_id, self.local_device_id);
        if let std::collections::hash_map::Entry::Vacant(e) = guard.entry(key) {
            let db_key = sender_key_session_name(group_id, self.local_device_id);
            let state = if let Some(blob) = self.store.get_crypto_session(db_key).await? {
                postcard::from_bytes(&blob).map_err(|e| CoreError::InvalidInput(e.to_string()))?
            } else {
                let created = SenderKeyState::new_random(group_id, self.local_device_id, 1);
                self.persist_sender_key(&created).await?;
                created
            };
            e.insert(state);
        }
        guard
            .get_mut(&key)
            .ok_or_else(|| CoreError::InvalidInput("sender key missing".to_owned()))
    }

    async fn persist_sender_key(&self, state: &SenderKeyState) -> Result<(), CoreError> {
        let blob =
            postcard::to_allocvec(state).map_err(|e| CoreError::InvalidInput(e.to_string()))?;
        self.store
            .upsert_crypto_session(
                sender_key_session_name(state.group_id, state.sender_device_id),
                blob,
                now_unix_ms(),
            )
            .await?;
        Ok(())
    }
}

fn ratchet_session_name(remote_device_id: DeviceId) -> String {
    format!("dr:{}", to_hex(&remote_device_id))
}

fn sender_key_session_name(group_id: GroupId, sender_device_id: DeviceId) -> String {
    format!("sk:{}:{}", to_hex(&group_id), to_hex(&sender_device_id))
}

fn e2ee_envelope_aad(sender: &DeviceId, recipient: &DeviceId) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    out.extend_from_slice(b"rustp2p-e2ee-v1");
    out.extend_from_slice(sender);
    out.extend_from_slice(recipient);
    out
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
