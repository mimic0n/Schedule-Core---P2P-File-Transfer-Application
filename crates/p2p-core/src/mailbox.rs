//! Untrusted Store-and-Forward Mailbox abstraction (SPEC §19.3).
//!
//! Stores strictly opaque, application-layer E2EE envelopes addressed by `recipient_device_id`.
//! The mailbox has zero access to decryption keys, plaintext messages, or group membership.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use data_encoding::BASE64;
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use shared::ids::{DeviceId, EnvelopeId, from_hex, to_hex};
use zeroize::Zeroizing;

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

/// Opaque encrypted short-invite record fetched from an untrusted mailbox (burn-after-read).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortInviteRecord {
    pub code: String,
    pub salt: [u8; 16],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub expires_at_ms: u64,
}

/// Trait representing an untrusted store-and-forward mailbox (in-memory, LAN relay, or remote).
pub trait UntrustedMailbox: Send + Sync + std::fmt::Debug {
    /// Deposits an opaque encrypted envelope for `record.recipient_device_id`.
    fn deposit(&self, record: MailboxRecord);

    /// Fetches all non-expired envelopes queued for `recipient_device_id`.
    fn fetch(&self, recipient_device_id: DeviceId, now_ms: u64) -> Vec<MailboxRecord>;

    /// Deletes a fetched envelope after the recipient has durably processed it.
    fn delete(&self, recipient_device_id: DeviceId, envelope_id: EnvelopeId);

    /// Optionally publishes a signed public `DeviceCertificate` blob so peers can encrypt
    /// offline group invites/messages before a direct QUIC session completes.
    fn publish_cert(&self, _device_id: DeviceId, _cert_blob: &[u8]) {}

    /// Optionally fetches a peer's signed public `DeviceCertificate` blob from the mailbox.
    fn fetch_cert(&self, _device_id: DeviceId) -> Option<Vec<u8>> {
        None
    }

    /// Publishes an encrypted short 6-digit pairing invite with `ttl_secs` (returns `expires_at_ms`).
    fn publish_short_invite(
        &self,
        _code: &str,
        _salt: &[u8; 16],
        _nonce: &[u8; 24],
        _ciphertext: &[u8],
        _ttl_secs: u64,
    ) -> Result<u64, String> {
        Err("short invites not supported by this mailbox".to_owned())
    }

    /// Claims (burn-after-read) an encrypted short 6-digit pairing invite.
    fn claim_short_invite(&self, _code: &str) -> Result<Option<ShortInviteRecord>, String> {
        Err("short invites not supported by this mailbox".to_owned())
    }
}

/// Thread-safe in-memory untrusted mailbox used for offline-first tests and local demos.
#[derive(Debug, Default)]
pub struct InMemoryMailbox {
    queues: Mutex<HashMap<DeviceId, Vec<MailboxRecord>>>,
    certs: Mutex<HashMap<DeviceId, Vec<u8>>>,
    short_invites: Mutex<HashMap<String, ShortInviteRecord>>,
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

    fn publish_cert(&self, device_id: DeviceId, cert_blob: &[u8]) {
        if let Ok(mut guard) = self.certs.lock() {
            guard.insert(device_id, cert_blob.to_vec());
        }
    }

    fn fetch_cert(&self, device_id: DeviceId) -> Option<Vec<u8>> {
        self.certs.lock().ok()?.get(&device_id).cloned()
    }

    fn publish_short_invite(
        &self,
        code: &str,
        salt: &[u8; 16],
        nonce: &[u8; 24],
        ciphertext: &[u8],
        ttl_secs: u64,
    ) -> Result<u64, String> {
        let now_ms = now_unix_ms();
        let expires_at_ms = now_ms.saturating_add(ttl_secs.clamp(60, 600).saturating_mul(1000));
        let mut guard = self
            .short_invites
            .lock()
            .map_err(|_| "mailbox mutex poisoned".to_owned())?;
        guard.retain(|_, rec| rec.expires_at_ms > now_ms);
        if guard.contains_key(code) {
            return Err("code already in use".to_owned());
        }
        guard.insert(
            code.to_owned(),
            ShortInviteRecord {
                code: code.to_owned(),
                salt: *salt,
                nonce: *nonce,
                ciphertext: ciphertext.to_vec(),
                expires_at_ms,
            },
        );
        Ok(expires_at_ms)
    }

    fn claim_short_invite(&self, code: &str) -> Result<Option<ShortInviteRecord>, String> {
        let now_ms = now_unix_ms();
        let mut guard = self
            .short_invites
            .lock()
            .map_err(|_| "mailbox mutex poisoned".to_owned())?;
        guard.retain(|_, rec| rec.expires_at_ms > now_ms);
        Ok(guard.remove(code))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MailboxRecordDto {
    envelope_id: String,
    recipient_device_id: String,
    payload_b64: String,
    stored_at_ms: u64,
    ttl_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceCertDto {
    device_id: String,
    cert_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CreateShortInviteDto {
    code: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CreateShortInviteRespDto {
    expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ShortInviteDto {
    code: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    expires_at_ms: u64,
}

/// HTTP/1.1 client adapter talking to `rustp2p-mailbox` (`crates/mailbox-server`).
#[derive(Debug, Clone)]
pub struct HttpMailbox {
    host_header: String,
    host_port: String,
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl HttpMailbox {
    /// Parses an HTTP base URL such as `http://127.0.0.1:8787` or `http://192.168.1.10:8787`.
    pub fn new(base_url: &str) -> Result<Self, String> {
        let trimmed = base_url.trim().trim_end_matches('/');
        let rest = trimmed
            .strip_prefix("http://")
            .ok_or_else(|| "mailbox URL must start with http://".to_owned())?;
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err("mailbox URL is missing host".to_owned());
        }
        let host_port = if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        Ok(Self {
            host_header: authority.to_owned(),
            host_port,
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(3),
        })
    }

    fn request(&self, method: &str, path: &str, body: Option<&[u8]>) -> Option<(u16, Vec<u8>)> {
        let addr = self.host_port.to_socket_addrs().ok()?.next()?;
        let mut stream = TcpStream::connect_timeout(&addr, self.connect_timeout).ok()?;
        let _ = stream.set_read_timeout(Some(self.io_timeout));
        let _ = stream.set_write_timeout(Some(self.io_timeout));

        let payload = body.unwrap_or(&[]);
        let header = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                self.host_header,
                payload.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                self.host_header
            )
        };

        stream.write_all(header.as_bytes()).ok()?;
        if !payload.is_empty() {
            stream.write_all(payload).ok()?;
        }
        stream.flush().ok()?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).ok()?;
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head_str = std::str::from_utf8(&raw[..sep]).ok()?;
        let status = head_str
            .lines()
            .next()?
            .split_whitespace()
            .nth(1)?
            .parse::<u16>()
            .ok()?;
        let resp_body = raw[sep + 4..].to_vec();
        Some((status, resp_body))
    }
}

impl UntrustedMailbox for HttpMailbox {
    fn deposit(&self, record: MailboxRecord) {
        let dto = MailboxRecordDto {
            envelope_id: to_hex(&record.envelope_id),
            recipient_device_id: to_hex(&record.recipient_device_id),
            payload_b64: BASE64.encode(&record.payload),
            stored_at_ms: record.stored_at_ms,
            ttl_ms: record.ttl_ms,
        };
        if let Ok(json) = serde_json::to_vec(&dto)
            && self
                .request("POST", "/v1/mailbox/deposit", Some(&json))
                .is_none()
        {
            tracing::debug!(host = %self.host_port, "failed to deposit envelope to HTTP mailbox");
        }
    }

    fn fetch(&self, recipient_device_id: DeviceId, _now_ms: u64) -> Vec<MailboxRecord> {
        let path = format!("/v1/mailbox/fetch/{}", to_hex(&recipient_device_id));
        let Some((200, body)) = self.request("GET", &path, None) else {
            return Vec::new();
        };
        let Ok(dtos) = serde_json::from_slice::<Vec<MailboxRecordDto>>(&body) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(dtos.len());
        for dto in dtos {
            let Ok(envelope_id) = from_hex::<16>(&dto.envelope_id) else {
                continue;
            };
            let Ok(rec_dev) = from_hex::<32>(&dto.recipient_device_id) else {
                continue;
            };
            let Ok(payload) = BASE64.decode(dto.payload_b64.as_bytes()) else {
                continue;
            };
            out.push(MailboxRecord {
                envelope_id,
                recipient_device_id: rec_dev,
                payload,
                stored_at_ms: dto.stored_at_ms,
                ttl_ms: dto.ttl_ms,
            });
        }
        out
    }

    fn delete(&self, recipient_device_id: DeviceId, envelope_id: EnvelopeId) {
        let path = format!(
            "/v1/mailbox/{}/{}",
            to_hex(&recipient_device_id),
            to_hex(&envelope_id)
        );
        let _ = self.request("DELETE", &path, None);
    }

    fn publish_cert(&self, device_id: DeviceId, cert_blob: &[u8]) {
        let dto = DeviceCertDto {
            device_id: to_hex(&device_id),
            cert_b64: BASE64.encode(cert_blob),
        };
        if let Ok(json) = serde_json::to_vec(&dto) {
            let _ = self.request("POST", "/v1/certs", Some(&json));
        }
    }

    fn fetch_cert(&self, device_id: DeviceId) -> Option<Vec<u8>> {
        let path = format!("/v1/certs/{}", to_hex(&device_id));
        let (200, body) = self.request("GET", &path, None)? else {
            return None;
        };
        let dto: DeviceCertDto = serde_json::from_slice(&body).ok()?;
        BASE64.decode(dto.cert_b64.as_bytes()).ok()
    }

    fn publish_short_invite(
        &self,
        code: &str,
        salt: &[u8; 16],
        nonce: &[u8; 24],
        ciphertext: &[u8],
        ttl_secs: u64,
    ) -> Result<u64, String> {
        let dto = CreateShortInviteDto {
            code: code.to_owned(),
            salt_b64: BASE64.encode(salt),
            nonce_b64: BASE64.encode(nonce),
            ciphertext_b64: BASE64.encode(ciphertext),
            ttl_secs,
        };
        let json = serde_json::to_vec(&dto).map_err(|e| format!("serialize invite: {e}"))?;
        let Some((status, body)) = self.request("POST", "/v1/invites", Some(&json)) else {
            return Err("failed to reach mailbox server".to_owned());
        };
        match status {
            200 | 201 => {
                let resp: CreateShortInviteRespDto =
                    serde_json::from_slice(&body).map_err(|e| format!("parse response: {e}"))?;
                Ok(resp.expires_at_ms)
            }
            409 => Err("code already in use".to_owned()),
            code_status => Err(format!(
                "mailbox server rejected invite (HTTP {code_status})"
            )),
        }
    }

    fn claim_short_invite(&self, code: &str) -> Result<Option<ShortInviteRecord>, String> {
        let path = format!("/v1/invites/{code}");
        let Some((status, body)) = self.request("GET", &path, None) else {
            return Err("failed to reach mailbox server".to_owned());
        };
        match status {
            200 => {
                let dto: ShortInviteDto =
                    serde_json::from_slice(&body).map_err(|e| format!("parse invite: {e}"))?;
                let salt_vec = BASE64
                    .decode(dto.salt_b64.as_bytes())
                    .map_err(|e| format!("decode salt: {e}"))?;
                let salt: [u8; 16] = salt_vec
                    .try_into()
                    .map_err(|_| "invalid salt length".to_owned())?;
                let nonce_vec = BASE64
                    .decode(dto.nonce_b64.as_bytes())
                    .map_err(|e| format!("decode nonce: {e}"))?;
                let nonce: [u8; 24] = nonce_vec
                    .try_into()
                    .map_err(|_| "invalid nonce length".to_owned())?;
                let ciphertext = BASE64
                    .decode(dto.ciphertext_b64.as_bytes())
                    .map_err(|e| format!("decode ciphertext: {e}"))?;
                Ok(Some(ShortInviteRecord {
                    code: dto.code,
                    salt,
                    nonce,
                    ciphertext,
                    expires_at_ms: dto.expires_at_ms,
                }))
            }
            404 => Ok(None),
            429 => Err("too many failed attempts; please wait a minute".to_owned()),
            other => Err(format!("mailbox server error (HTTP {other})")),
        }
    }
}

/// Normalizes a user-entered short invite code (e.g. `"482-915"` or `"482 915"`) into 6 ASCII digits.
#[must_use]
pub fn normalize_short_code(raw: &str) -> Option<String> {
    let digits: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(digits)
    } else {
        None
    }
}

/// Formats 6 ASCII digits as `XXX-XXX` for human readability.
#[must_use]
pub fn format_short_code(digits: &str) -> String {
    if digits.len() == 6 {
        format!("{}-{}", &digits[..3], &digits[3..])
    } else {
        digits.to_owned()
    }
}

/// Generates a CSPRNG 6-digit short invite code (`"000000"`..=`"999999"`).
#[must_use]
pub fn generate_short_code() -> String {
    let n: u32 = rand::rng().random_range(0..1_000_000);
    format!("{n:06}")
}

fn derive_short_invite_key(
    code_digits: &str,
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, String> {
    // Argon2id (32 MiB, 2 iterations, 1 lane): ~30ms interactive UX, high cost for offline brute-force.
    let params =
        Params::new(32 * 1024, 2, 1, Some(32)).map_err(|e| format!("argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(code_digits.as_bytes(), salt, &mut *key)
        .map_err(|e| format!("argon2 derive: {e}"))?;
    Ok(key)
}

/// Encrypted short-invite bundle produced by [`encrypt_ticket_with_short_code`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedShortInvite {
    pub salt: [u8; 16],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Encrypts a `PairingTicket` string using Argon2id + XChaCha20-Poly1305 bound to `code_digits`.
pub fn encrypt_ticket_with_short_code(
    code_digits: &str,
    ticket: &str,
) -> Result<EncryptedShortInvite, String> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rand::rng().fill_bytes(&mut salt);
    rand::rng().fill_bytes(&mut nonce);

    let key = derive_short_invite_key(code_digits, &salt)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let aad = format!("rustp2p-short-invite-v1:{code_digits}");
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: ticket.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "short invite encryption failed".to_owned())?;
    Ok(EncryptedShortInvite {
        salt,
        nonce,
        ciphertext,
    })
}

/// Decrypts an opaque short-invite ciphertext back into a `PairingTicket` string.
pub fn decrypt_ticket_with_short_code(
    code_digits: &str,
    salt: &[u8; 16],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<String, String> {
    let key = derive_short_invite_key(code_digits, salt)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let aad = format!("rustp2p-short-invite-v1:{code_digits}");
    let plaintext = cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "short invite decryption failed".to_owned())?;
    String::from_utf8(plaintext).map_err(|_| "decrypted invite is not valid UTF-8".to_owned())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
