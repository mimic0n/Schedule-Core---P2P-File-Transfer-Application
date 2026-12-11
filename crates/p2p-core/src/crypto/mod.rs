//! Application-layer E2EE primitives for Stage 11 (SPEC §19.3):
//! - Root `AccountIdentity` (Ed25519) separate from per-device `DeviceId` (`EndpointId`)
//! - Signed `DeviceCertificate` and `DeviceRevocation`
//! - Signal-spec `DoubleRatchetSession` (X25519 + HKDF-SHA256 + HMAC-SHA256 + XChaCha20-Poly1305)
//! - `SenderKeyState` for E2EE group chat with Ed25519 authentication and Forward Secrecy

use std::collections::HashMap;

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use shared::hlc::Hlc;
use shared::ids::{AccountId, DeviceId, GroupId, MsgId};
use shared::limits::MAX_SKIPPED_RATCHET_KEYS;
use shared::wire::{DeviceCertificate, DeviceRevocation, GroupEnvelope};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::error::IdentityError;
use crate::identity::SecretStore;

type HmacSha256 = Hmac<Sha256>;

const ACCOUNT_KEY_NAME: &str = "account_ed25519_key";
const DEVICE_X25519_KEY_NAME: &str = "device_x25519_key";
const ROOT_KDF_INFO: &[u8] = b"rustp2p-dr-root-v1";
const CHAIN_MSG_LABEL: &[u8] = &[0x01];
const CHAIN_NEXT_LABEL: &[u8] = &[0x02];

/// Cryptographic errors for application-layer E2EE and certificate verification.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid cryptographic signature")]
    InvalidSignature,
    #[error("invalid public key bytes")]
    InvalidPublicKey,
    #[error("device certificate expired")]
    CertificateExpired,
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD decryption or authentication failed")]
    DecryptFailed,
    #[error("ratchet skipped-key limit exceeded")]
    TooManySkippedKeys,
    #[error("sender key chain index {received} is behind current index {current}")]
    StaleChainIndex { received: u32, current: u32 },
    #[error("group or sender mismatch on envelope")]
    EnvelopeMismatch,
}

/// Root user account Ed25519 identity shared across linked devices (SPEC §19.3).
pub struct AccountIdentity {
    signing_key: SigningKey,
}

impl std::fmt::Debug for AccountIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountIdentity")
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl AccountIdentity {
    /// Generates a fresh random root account Ed25519 keypair.
    #[must_use]
    pub fn generate() -> Self {
        let mut raw = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(raw.as_mut());
        Self {
            signing_key: SigningKey::from_bytes(&raw),
        }
    }

    /// Reconstructs an [`AccountIdentity`] from a 32-byte Ed25519 seed (used during Device Linking).
    #[must_use]
    pub fn from_secret_bytes(seed: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(seed),
        }
    }

    /// Loads or creates the root account identity in `store` under `service`.
    pub fn load_or_create_with_service(
        store: &dyn SecretStore,
        service: &str,
    ) -> Result<Self, IdentityError> {
        if let Some(existing) = store.get_secret(service, ACCOUNT_KEY_NAME)? {
            let bytes: [u8; 32] =
                existing
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::InvalidKeyLength {
                        expected: 32,
                        actual: existing.len(),
                    })?;
            return Ok(Self::from_secret_bytes(&bytes));
        }
        let created = Self::generate();
        let seed = created.secret_bytes();
        store.set_secret(service, ACCOUNT_KEY_NAME, seed.as_ref())?;
        Ok(created)
    }

    /// Returns the 32-byte root `AccountId` (Ed25519 verifying key).
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the raw 32-byte Ed25519 secret seed wrapped in [`Zeroizing`].
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// Signs a [`DeviceCertificate`] binding `device_id` and `device_x25519_pub` to this account.
    #[must_use]
    pub fn sign_device_cert(
        &self,
        device_id: DeviceId,
        device_x25519_pub: [u8; 32],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> DeviceCertificate {
        let account_id = self.account_id();
        let payload = cert_signing_bytes(
            &account_id,
            &device_id,
            &device_x25519_pub,
            issued_at_ms,
            expires_at_ms,
        );
        let sig = self.signing_key.sign(&payload);
        DeviceCertificate {
            account_id,
            device_id,
            device_x25519_pub,
            issued_at_ms,
            expires_at_ms,
            signature: sig.to_bytes().to_vec(),
        }
    }

    /// Signs a [`DeviceRevocation`] invalidating `revoked_device_id`.
    #[must_use]
    pub fn sign_revocation(
        &self,
        revoked_device_id: DeviceId,
        revoked_at_ms: u64,
    ) -> DeviceRevocation {
        let account_id = self.account_id();
        let payload = revocation_signing_bytes(&account_id, &revoked_device_id, revoked_at_ms);
        let sig = self.signing_key.sign(&payload);
        DeviceRevocation {
            account_id,
            revoked_device_id,
            revoked_at_ms,
            signature: sig.to_bytes().to_vec(),
        }
    }
}

/// Per-device X25519 static keypair used to bootstrap pairwise Double Ratchet sessions.
pub struct DeviceX25519Key {
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for DeviceX25519Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceX25519Key")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl DeviceX25519Key {
    #[must_use]
    pub fn generate() -> Self {
        let mut raw = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(raw.as_mut());
        Self { secret: raw }
    }

    pub fn load_or_create_with_service(
        store: &dyn SecretStore,
        service: &str,
    ) -> Result<Self, IdentityError> {
        if let Some(existing) = store.get_secret(service, DEVICE_X25519_KEY_NAME)? {
            let bytes: [u8; 32] =
                existing
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::InvalidKeyLength {
                        expected: 32,
                        actual: existing.len(),
                    })?;
            return Ok(Self {
                secret: Zeroizing::new(bytes),
            });
        }
        let created = Self::generate();
        store.set_secret(service, DEVICE_X25519_KEY_NAME, created.secret.as_ref())?;
        Ok(created)
    }

    #[must_use]
    pub fn public_bytes(&self) -> [u8; 32] {
        let static_sec = X25519StaticSecret::from(*self.secret);
        X25519PublicKey::from(&static_sec).to_bytes()
    }

    #[must_use]
    pub fn secret_bytes(&self) -> [u8; 32] {
        *self.secret
    }

    /// Computes a pairwise X25519 shared secret with `their_public`.
    #[must_use]
    pub fn diffie_hellman(&self, their_public: [u8; 32]) -> Zeroizing<[u8; 32]> {
        let static_sec = X25519StaticSecret::from(*self.secret);
        let their_pk = X25519PublicKey::from(their_public);
        Zeroizing::new(*static_sec.diffie_hellman(&their_pk).as_bytes())
    }
}

fn cert_signing_bytes(
    account_id: &AccountId,
    device_id: &DeviceId,
    x25519_pub: &[u8; 32],
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"rustp2p-device-cert-v1");
    buf.extend_from_slice(account_id);
    buf.extend_from_slice(device_id);
    buf.extend_from_slice(x25519_pub);
    buf.extend_from_slice(&issued_at_ms.to_be_bytes());
    buf.extend_from_slice(&expires_at_ms.to_be_bytes());
    buf
}

fn revocation_signing_bytes(
    account_id: &AccountId,
    revoked_device_id: &DeviceId,
    revoked_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(b"rustp2p-device-revoke-v1");
    buf.extend_from_slice(account_id);
    buf.extend_from_slice(revoked_device_id);
    buf.extend_from_slice(&revoked_at_ms.to_be_bytes());
    buf
}

/// Verifies a [`DeviceCertificate`] signature and expiration timestamp (SPEC §19.3).
pub fn verify_device_cert(cert: &DeviceCertificate, now_ms: u64) -> Result<(), CryptoError> {
    if cert.expires_at_ms > 0 && now_ms > cert.expires_at_ms {
        return Err(CryptoError::CertificateExpired);
    }
    let vk =
        VerifyingKey::from_bytes(&cert.account_id).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig_bytes: [u8; 64] = cert
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let payload = cert_signing_bytes(
        &cert.account_id,
        &cert.device_id,
        &cert.device_x25519_pub,
        cert.issued_at_ms,
        cert.expires_at_ms,
    );
    vk.verify(&payload, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Verifies a [`DeviceRevocation`] signature against `account_id` (SPEC §19.3).
pub fn verify_revocation(rev: &DeviceRevocation) -> Result<(), CryptoError> {
    let vk =
        VerifyingKey::from_bytes(&rev.account_id).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig_bytes: [u8; 64] = rev
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let payload =
        revocation_signing_bytes(&rev.account_id, &rev.revoked_device_id, rev.revoked_at_ms);
    vk.verify(&payload, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

// -----------------------------------------------------------------------------
// Double Ratchet (Signal Specification: X25519 + HKDF-SHA256 + XChaCha20-Poly1305)
// -----------------------------------------------------------------------------

/// Output of [`DoubleRatchetSession::encrypt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetEncrypted {
    pub dh_pub: [u8; 32],
    pub prev_chain_len: u32,
    pub msg_num: u32,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Persistent Double Ratchet session state (stored encrypted inside SQLCipher `crypto_sessions`).
#[derive(Clone, Serialize, Deserialize)]
pub struct DoubleRatchetSession {
    root_key: [u8; 32],
    dh_send_secret: [u8; 32],
    dh_send_pub: [u8; 32],
    dh_recv_pub: Option<[u8; 32]>,
    send_chain_key: Option<[u8; 32]>,
    recv_chain_key: Option<[u8; 32]>,
    send_count: u32,
    recv_count: u32,
    prev_send_count: u32,
    skipped_keys: HashMap<([u8; 32], u32), [u8; 32]>,
}

impl std::fmt::Debug for DoubleRatchetSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoubleRatchetSession")
            .field("send_count", &self.send_count)
            .field("recv_count", &self.recv_count)
            .field("skipped_keys_len", &self.skipped_keys.len())
            .finish_non_exhaustive()
    }
}

impl DoubleRatchetSession {
    /// Initializes the initiator side of a Double Ratchet session from a shared secret
    /// and the responder's initial X25519 public key.
    #[must_use]
    pub fn init_initiator(shared_secret: [u8; 32], remote_dh_pub: [u8; 32]) -> Self {
        let (dh_send_secret, dh_send_pub) = generate_x25519_pair();
        let dh_out = x25519_dh(&dh_send_secret, &remote_dh_pub);
        let (root_key, send_chain_key) = kdf_rk(&shared_secret, &dh_out);

        Self {
            root_key,
            dh_send_secret,
            dh_send_pub,
            dh_recv_pub: Some(remote_dh_pub),
            send_chain_key: Some(send_chain_key),
            recv_chain_key: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped_keys: HashMap::new(),
        }
    }

    /// Initializes the responder side of a Double Ratchet session from a shared secret
    /// and the responder's initial X25519 secret key.
    #[must_use]
    pub fn init_responder(shared_secret: [u8; 32], local_dh_secret: [u8; 32]) -> Self {
        let static_sec = X25519StaticSecret::from(local_dh_secret);
        let dh_send_pub = X25519PublicKey::from(&static_sec).to_bytes();

        Self {
            root_key: shared_secret,
            dh_send_secret: local_dh_secret,
            dh_send_pub,
            dh_recv_pub: None,
            send_chain_key: None,
            recv_chain_key: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped_keys: HashMap::new(),
        }
    }

    /// Initializes a symmetric-ready pairwise Double Ratchet session where either peer
    /// may send first (including simultaneously while offline), while supporting full DH
    /// ratcheting on subsequent exchanges (SPEC §19.3).
    #[must_use]
    pub fn init_pairwise(
        shared_secret: [u8; 32],
        local_dh_secret: [u8; 32],
        remote_dh_pub: [u8; 32],
        is_initiator: bool,
    ) -> Self {
        let static_sec = X25519StaticSecret::from(local_dh_secret);
        let dh_send_pub = X25519PublicKey::from(&static_sec).to_bytes();
        let init_to_resp = hmac_sha256(&shared_secret, b"rustp2p-dr-init-to-resp-v1");
        let resp_to_init = hmac_sha256(&shared_secret, b"rustp2p-dr-resp-to-init-v1");
        let (send_ck, recv_ck) = if is_initiator {
            (init_to_resp, resp_to_init)
        } else {
            (resp_to_init, init_to_resp)
        };
        Self {
            root_key: shared_secret,
            dh_send_secret: local_dh_secret,
            dh_send_pub,
            dh_recv_pub: Some(remote_dh_pub),
            send_chain_key: Some(send_ck),
            recv_chain_key: Some(recv_ck),
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped_keys: HashMap::new(),
        }
    }

    /// Encrypts `plaintext` with XChaCha20-Poly1305 and advances the sending symmetric ratchet.
    pub fn encrypt(
        &mut self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<RatchetEncrypted, CryptoError> {
        let chain_key = match self.send_chain_key {
            Some(ck) => ck,
            None => {
                // Responder sending before receiving? Perform a DH ratchet if remote_pub is known.
                let remote_pub = self.dh_recv_pub.ok_or(CryptoError::EncryptFailed)?;
                let (new_sec, new_pub) = generate_x25519_pair();
                self.dh_send_secret = new_sec;
                self.dh_send_pub = new_pub;
                let dh_out = x25519_dh(&self.dh_send_secret, &remote_pub);
                let (rk, sck) = kdf_rk(&self.root_key, &dh_out);
                self.root_key = rk;
                self.send_chain_key = Some(sck);
                sck
            }
        };

        let (next_ck, msg_key) = kdf_ck(&chain_key);
        self.send_chain_key = Some(next_ck);
        let msg_num = self.send_count;
        self.send_count = self.send_count.saturating_add(1);

        let full_aad = build_ratchet_aad(aad, &self.dh_send_pub, self.prev_send_count, msg_num);
        let (nonce, ciphertext) = aead_encrypt(&msg_key, &full_aad, plaintext)?;

        Ok(RatchetEncrypted {
            dh_pub: self.dh_send_pub,
            prev_chain_len: self.prev_send_count,
            msg_num,
            nonce,
            ciphertext,
        })
    }

    /// Decrypts `msg`, performing a DH ratchet step if `msg.dh_pub` changed and handling
    /// out-of-order messages via the bounded skipped-keys cache.
    pub fn decrypt(&mut self, aad: &[u8], msg: &RatchetEncrypted) -> Result<Vec<u8>, CryptoError> {
        let full_aad = build_ratchet_aad(aad, &msg.dh_pub, msg.prev_chain_len, msg.msg_num);

        // 1. Check if this is an out-of-order message whose key was previously skipped.
        if let Some(mk) = self.skipped_keys.remove(&(msg.dh_pub, msg.msg_num)) {
            let mk_zero = Zeroizing::new(mk);
            return aead_decrypt(&mk_zero, &msg.nonce, &full_aad, &msg.ciphertext);
        }

        // 2. If remote DH public key changed, skip remaining keys in current recv chain & DH ratchet.
        if self.dh_recv_pub != Some(msg.dh_pub) {
            self.skip_message_keys(msg.prev_chain_len)?;
            self.dh_ratchet(msg.dh_pub);
        }

        // 3. Skip any gap in the current receiving chain.
        self.skip_message_keys(msg.msg_num)?;

        let rck = self.recv_chain_key.ok_or(CryptoError::DecryptFailed)?;
        let (next_rck, msg_key) = kdf_ck(&rck);
        self.recv_chain_key = Some(next_rck);
        self.recv_count = self.recv_count.saturating_add(1);

        aead_decrypt(&msg_key, &msg.nonce, &full_aad, &msg.ciphertext)
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), CryptoError> {
        let Some(mut rck) = self.recv_chain_key else {
            return Ok(());
        };
        let Some(dh_pub) = self.dh_recv_pub else {
            return Ok(());
        };
        if self.recv_count > until {
            return Ok(());
        }
        let to_skip = (until - self.recv_count) as usize;
        if self.skipped_keys.len().saturating_add(to_skip) > MAX_SKIPPED_RATCHET_KEYS {
            return Err(CryptoError::TooManySkippedKeys);
        }
        while self.recv_count < until {
            let (next_rck, mk) = kdf_ck(&rck);
            self.skipped_keys.insert((dh_pub, self.recv_count), *mk);
            rck = next_rck;
            self.recv_count = self.recv_count.saturating_add(1);
        }
        self.recv_chain_key = Some(rck);
        Ok(())
    }

    fn dh_ratchet(&mut self, remote_dh_pub: [u8; 32]) {
        self.prev_send_count = self.send_count;
        self.send_count = 0;
        self.recv_count = 0;
        self.dh_recv_pub = Some(remote_dh_pub);

        let dh_recv = x25519_dh(&self.dh_send_secret, &remote_dh_pub);
        let (rk1, rck) = kdf_rk(&self.root_key, &dh_recv);
        self.root_key = rk1;
        self.recv_chain_key = Some(rck);

        let (new_sec, new_pub) = generate_x25519_pair();
        self.dh_send_secret = new_sec;
        self.dh_send_pub = new_pub;

        let dh_send = x25519_dh(&self.dh_send_secret, &remote_dh_pub);
        let (rk2, sck) = kdf_rk(&self.root_key, &dh_send);
        self.root_key = rk2;
        self.send_chain_key = Some(sck);
    }
}

// -----------------------------------------------------------------------------
// Sender Keys for E2EE Group Chat (Symmetric Ratchet + Ed25519 Signature)
// -----------------------------------------------------------------------------

/// Symmetric Sender Key state for a `(group_id, sender_device_id)` pair (SPEC §19.3).
#[derive(Clone, Serialize, Deserialize)]
pub struct SenderKeyState {
    pub group_id: GroupId,
    pub sender_device_id: DeviceId,
    pub key_id: u32,
    pub chain_key: [u8; 32],
    pub chain_index: u32,
}

impl std::fmt::Debug for SenderKeyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderKeyState")
            .field("key_id", &self.key_id)
            .field("chain_index", &self.chain_index)
            .finish_non_exhaustive()
    }
}

impl SenderKeyState {
    /// Generates a fresh random Sender Key for `group_id` owned by `sender_device_id`.
    #[must_use]
    pub fn new_random(group_id: GroupId, sender_device_id: DeviceId, key_id: u32) -> Self {
        let mut ck = [0u8; 32];
        rand::rng().fill_bytes(&mut ck);
        Self {
            group_id,
            sender_device_id,
            key_id,
            chain_key: ck,
            chain_index: 0,
        }
    }

    /// Reconstructs a receiver-side Sender Key state from a received `SenderKeyDist`.
    #[must_use]
    pub fn from_distribution(
        group_id: GroupId,
        sender_device_id: DeviceId,
        key_id: u32,
        chain_key: [u8; 32],
        chain_index: u32,
    ) -> Self {
        Self {
            group_id,
            sender_device_id,
            key_id,
            chain_key,
            chain_index,
        }
    }

    /// Encrypts `plaintext` using the current chain step, advances the chain key (Forward Secrecy),
    /// and signs the envelope with `signing_key`.
    pub fn encrypt_and_sign(
        &mut self,
        signing_key: &SigningKey,
        msg_id: MsgId,
        hlc: Hlc,
        plaintext: &[u8],
    ) -> Result<GroupEnvelope, CryptoError> {
        let index = self.chain_index;
        let (next_ck, msg_key) = kdf_ck(&self.chain_key);
        self.chain_key = next_ck;
        self.chain_index = self.chain_index.saturating_add(1);

        let aad = group_aad(
            &self.group_id,
            &msg_id,
            &self.sender_device_id,
            self.key_id,
            index,
            hlc,
        );
        let (nonce, ciphertext) = aead_encrypt(&msg_key, &aad, plaintext)?;
        let sig_input = group_sig_input(&aad, &nonce, &ciphertext);
        let signature = signing_key.sign(&sig_input).to_bytes().to_vec();

        Ok(GroupEnvelope {
            group_id: self.group_id,
            msg_id,
            sender_device_id: self.sender_device_id,
            key_id: self.key_id,
            chain_index: index,
            hlc,
            nonce,
            ciphertext,
            signature,
        })
    }

    /// Verifies the Ed25519 signature, advances the symmetric chain to `envelope.chain_index`,
    /// and decrypts the group message payload.
    pub fn verify_and_decrypt(&mut self, env: &GroupEnvelope) -> Result<Vec<u8>, CryptoError> {
        if env.group_id != self.group_id
            || env.sender_device_id != self.sender_device_id
            || env.key_id != self.key_id
        {
            return Err(CryptoError::EnvelopeMismatch);
        }

        let aad = group_aad(
            &env.group_id,
            &env.msg_id,
            &env.sender_device_id,
            env.key_id,
            env.chain_index,
            env.hlc,
        );
        let sig_input = group_sig_input(&aad, &env.nonce, &env.ciphertext);
        let vk = VerifyingKey::from_bytes(&env.sender_device_id)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig_bytes: [u8; 64] = env
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        vk.verify(&sig_input, &Signature::from_bytes(&sig_bytes))
            .map_err(|_| CryptoError::InvalidSignature)?;

        if env.chain_index < self.chain_index {
            return Err(CryptoError::StaleChainIndex {
                received: env.chain_index,
                current: self.chain_index,
            });
        }
        let steps = (env.chain_index - self.chain_index) as usize;
        if steps > MAX_SKIPPED_RATCHET_KEYS {
            return Err(CryptoError::TooManySkippedKeys);
        }

        let mut ck = self.chain_key;
        let mut idx = self.chain_index;
        while idx < env.chain_index {
            let (next_ck, _) = kdf_ck(&ck);
            ck = next_ck;
            idx += 1;
        }
        let (next_ck, msg_key) = kdf_ck(&ck);
        let plaintext = aead_decrypt(&msg_key, &env.nonce, &aad, &env.ciphertext)?;

        // Commit advanced chain state only after decryption succeeds.
        self.chain_key = next_ck;
        self.chain_index = env.chain_index.saturating_add(1);
        Ok(plaintext)
    }
}

// -----------------------------------------------------------------------------
// Internal KDF / AEAD Helpers
// -----------------------------------------------------------------------------

fn generate_x25519_pair() -> ([u8; 32], [u8; 32]) {
    let mut sec = [0u8; 32];
    rand::rng().fill_bytes(&mut sec);
    let static_sec = X25519StaticSecret::from(sec);
    let pub_key = X25519PublicKey::from(&static_sec).to_bytes();
    (sec, pub_key)
}

fn x25519_dh(local_secret: &[u8; 32], remote_pub: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let sec = X25519StaticSecret::from(*local_secret);
    let pk = X25519PublicKey::from(*remote_pub);
    Zeroizing::new(*sec.diffie_hellman(&pk).as_bytes())
}

fn kdf_rk(root_key: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(root_key), dh_out);
    let mut okm = Zeroizing::new([0u8; 64]);
    let _ = hk.expand(ROOT_KDF_INFO, okm.as_mut());
    let mut next_rk = [0u8; 32];
    let mut chain_key = [0u8; 32];
    next_rk.copy_from_slice(&okm[..32]);
    chain_key.copy_from_slice(&okm[32..64]);
    (next_rk, chain_key)
}

fn kdf_ck(chain_key: &[u8; 32]) -> ([u8; 32], Zeroizing<[u8; 32]>) {
    let msg_key = Zeroizing::new(hmac_sha256(chain_key, CHAIN_MSG_LABEL));
    let next_ck = hmac_sha256(chain_key, CHAIN_NEXT_LABEL);
    (next_ck, msg_key)
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac = match HmacSha256::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC accepts any key length"),
    };
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn aead_encrypt(
    key: &Zeroizing<[u8; 32]>,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 24], Vec<u8>), CryptoError> {
    let cipher = XChaCha20Poly1305::new((&**key).into());
    let mut nonce = [0u8; 24];
    rand::rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    Ok((nonce, ciphertext))
}

fn aead_decrypt(
    key: &Zeroizing<[u8; 32]>,
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new((&**key).into());
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}

fn build_ratchet_aad(aad: &[u8], dh_pub: &[u8; 32], prev_len: u32, msg_num: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(aad.len() + 40);
    out.extend_from_slice(aad);
    out.extend_from_slice(dh_pub);
    out.extend_from_slice(&prev_len.to_be_bytes());
    out.extend_from_slice(&msg_num.to_be_bytes());
    out
}

fn group_aad(
    group_id: &GroupId,
    msg_id: &MsgId,
    sender: &DeviceId,
    key_id: u32,
    chain_index: u32,
    hlc: Hlc,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(b"rustp2p-group-v1");
    out.extend_from_slice(group_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(sender);
    out.extend_from_slice(&key_id.to_be_bytes());
    out.extend_from_slice(&chain_index.to_be_bytes());
    out.extend_from_slice(&hlc.wall_ms.to_be_bytes());
    out.extend_from_slice(&hlc.counter.to_be_bytes());
    out
}

fn group_sig_input(aad: &[u8], nonce: &[u8; 24], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(aad.len() + 24 + ciphertext.len());
    out.extend_from_slice(aad);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext);
    out
}

#[cfg(test)]
mod tests {
    use shared::ids::{new_group_id, new_msg_id};

    use super::*;

    #[test]
    fn device_cert_and_revocation_sign_verify_and_detect_tampering() {
        let acct = AccountIdentity::generate();
        let dev_id = [0x11; 32];
        let x_pub = [0x22; 32];

        let mut cert = acct.sign_device_cert(dev_id, x_pub, 1_000, 10_000);
        verify_device_cert(&cert, 5_000).expect("valid cert");
        assert!(matches!(
            verify_device_cert(&cert, 10_001),
            Err(CryptoError::CertificateExpired)
        ));

        cert.device_x25519_pub[0] ^= 0xFF;
        assert!(matches!(
            verify_device_cert(&cert, 5_000),
            Err(CryptoError::InvalidSignature)
        ));

        let mut rev = acct.sign_revocation(dev_id, 6_000);
        verify_revocation(&rev).expect("valid revocation");
        rev.revoked_device_id[0] ^= 1;
        assert!(matches!(
            verify_revocation(&rev),
            Err(CryptoError::InvalidSignature)
        ));
    }

    #[test]
    fn double_ratchet_bidirectional_and_out_of_order_messages() {
        let shared = [0xAB; 32];
        let bob_x = DeviceX25519Key::generate();

        let mut alice = DoubleRatchetSession::init_initiator(shared, bob_x.public_bytes());
        let mut bob = DoubleRatchetSession::init_responder(shared, bob_x.secret_bytes());

        // Alice sends 3 messages; Bob receives them out of order (m2, m0, m1).
        let m0 = alice.encrypt(b"aad", b"first").expect("enc 0");
        let m1 = alice.encrypt(b"aad", b"second").expect("enc 1");
        let m2 = alice.encrypt(b"aad", b"third").expect("enc 2");

        assert_eq!(bob.decrypt(b"aad", &m2).expect("dec 2"), b"third");
        assert_eq!(bob.decrypt(b"aad", &m0).expect("dec 0"), b"first");
        assert_eq!(bob.decrypt(b"aad", &m1).expect("dec 1"), b"second");

        // Bob replies (triggers DH ratchet on Alice).
        let r0 = bob.encrypt(b"aad", b"reply from bob").expect("bob enc");
        assert_eq!(
            alice.decrypt(b"aad", &r0).expect("alice dec"),
            b"reply from bob"
        );

        // Alice replies again (triggers DH ratchet on Bob) and tamper fails.
        let mut m3 = alice.encrypt(b"aad", b"after ratchet").expect("enc 3");
        m3.ciphertext[0] ^= 0x01;
        assert!(matches!(
            bob.decrypt(b"aad", &m3),
            Err(CryptoError::DecryptFailed)
        ));
    }

    #[test]
    fn sender_key_encrypts_signs_and_rejects_forgery() {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let sk = SigningKey::from_bytes(&seed);
        let sender_id = sk.verifying_key().to_bytes();
        let group_id = new_group_id();

        let mut sender_state = SenderKeyState::new_random(group_id, sender_id, 1);
        let mut recv_state = SenderKeyState::from_distribution(
            group_id,
            sender_id,
            sender_state.key_id,
            sender_state.chain_key,
            sender_state.chain_index,
        );

        let env1 = sender_state
            .encrypt_and_sign(&sk, new_msg_id(), Hlc::new(1000, 0), b"hello group 1")
            .expect("enc 1");
        let env2 = sender_state
            .encrypt_and_sign(&sk, new_msg_id(), Hlc::new(1001, 0), b"hello group 2")
            .expect("enc 2");

        assert_eq!(
            recv_state.verify_and_decrypt(&env1).expect("dec 1"),
            b"hello group 1"
        );
        assert_eq!(
            recv_state.verify_and_decrypt(&env2).expect("dec 2"),
            b"hello group 2"
        );

        let mut tampered = env2;
        tampered.ciphertext[0] ^= 0xFF;
        assert!(matches!(
            recv_state.verify_and_decrypt(&tampered),
            Err(CryptoError::InvalidSignature)
        ));
    }
}
