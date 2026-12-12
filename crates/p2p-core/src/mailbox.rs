//! Untrusted Store-and-Forward Mailbox abstraction (SPEC §19.3).
//!
//! Stores strictly opaque, application-layer E2EE envelopes addressed by `recipient_device_id`.
//! The mailbox has zero access to decryption keys, plaintext messages, or group membership.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use shared::ids::{DeviceId, EnvelopeId, from_hex, to_hex};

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

    /// Optionally publishes a signed public `DeviceCertificate` blob so peers can encrypt
    /// offline group invites/messages before a direct QUIC session completes.
    fn publish_cert(&self, _device_id: DeviceId, _cert_blob: &[u8]) {}

    /// Optionally fetches a peer's signed public `DeviceCertificate` blob from the mailbox.
    fn fetch_cert(&self, _device_id: DeviceId) -> Option<Vec<u8>> {
        None
    }
}

/// Thread-safe in-memory untrusted mailbox used for offline-first tests and local demos.
#[derive(Debug, Default)]
pub struct InMemoryMailbox {
    queues: Mutex<HashMap<DeviceId, Vec<MailboxRecord>>>,
    certs: Mutex<HashMap<DeviceId, Vec<u8>>>,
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
}
