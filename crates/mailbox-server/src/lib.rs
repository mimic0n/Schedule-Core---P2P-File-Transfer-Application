#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Untrusted Store-and-Forward E2EE Mailbox HTTP Server for RustP2P (SPEC §19.3).
//!
//! Stores strictly opaque, application-layer Double Ratchet `E2eeEnvelope` blobs and
//! public signed `DeviceCertificate` blobs in SQLite. The server has zero access to
//! decryption keys, plaintext messages, or group metadata.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE64;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

/// JSON wire format for depositing/fetching an opaque E2EE mailbox record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MailboxRecordDto {
    pub envelope_id: String,
    pub recipient_device_id: String,
    pub payload_b64: String,
    pub stored_at_ms: u64,
    pub ttl_ms: u64,
}

/// JSON wire format for publishing/fetching a signed `DeviceCertificate` blob.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCertDto {
    pub device_id: String,
    pub cert_b64: String,
}

/// Persistent SQLite store for opaque encrypted envelopes and public device certificates.
pub struct MailboxStore {
    conn: Mutex<Connection>,
}

impl MailboxStore {
    /// Opens (or creates) the SQLite mailbox database at `path` with WAL mode enabled.
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| format!("create parent dir: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("open sqlite: {e}"))?;
        Self::init_conn(conn)
    }

    /// Opens an in-memory SQLite mailbox database (for tests).
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("open memory sqlite: {e}"))?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS envelopes (
                 recipient_hex TEXT NOT NULL,
                 envelope_hex  TEXT NOT NULL,
                 payload       BLOB NOT NULL,
                 stored_at_ms  INTEGER NOT NULL,
                 ttl_ms        INTEGER NOT NULL,
                 PRIMARY KEY (recipient_hex, envelope_hex)
             );
             CREATE INDEX IF NOT EXISTS idx_envelopes_recipient
                 ON envelopes (recipient_hex, stored_at_ms ASC);
             CREATE TABLE IF NOT EXISTS device_certs (
                 device_hex    TEXT PRIMARY KEY,
                 cert_blob     BLOB NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| format!("init schema: {e}"))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn deposit(&self, dto: &MailboxRecordDto) -> Result<(), String> {
        validate_hex(&dto.recipient_device_id, 64)?;
        validate_hex(&dto.envelope_id, 32)?;
        let payload = BASE64
            .decode(dto.payload_b64.as_bytes())
            .map_err(|e| format!("invalid base64 payload: {e}"))?;
        let stored_at = i64::try_from(dto.stored_at_ms).unwrap_or(i64::MAX);
        let ttl = i64::try_from(dto.ttl_ms).unwrap_or(i64::MAX);

        let guard = self
            .conn
            .lock()
            .map_err(|_| "store mutex poisoned".to_owned())?;
        guard
            .execute(
                "INSERT OR IGNORE INTO envelopes
                    (recipient_hex, envelope_hex, payload, stored_at_ms, ttl_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    dto.recipient_device_id.to_ascii_lowercase(),
                    dto.envelope_id.to_ascii_lowercase(),
                    payload,
                    stored_at,
                    ttl,
                ],
            )
            .map_err(|e| format!("insert envelope: {e}"))?;
        Ok(())
    }

    pub fn fetch(&self, recipient_hex: &str, now_ms: u64) -> Result<Vec<MailboxRecordDto>, String> {
        validate_hex(recipient_hex, 64)?;
        let recipient = recipient_hex.to_ascii_lowercase();
        let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);

        let guard = self
            .conn
            .lock()
            .map_err(|_| "store mutex poisoned".to_owned())?;
        let _ = guard.execute(
            "DELETE FROM envelopes
             WHERE recipient_hex = ?1 AND ttl_ms > 0 AND (?2 - stored_at_ms) > ttl_ms",
            params![&recipient, now_i64],
        );

        let mut stmt = guard
            .prepare(
                "SELECT envelope_hex, recipient_hex, payload, stored_at_ms, ttl_ms
                 FROM envelopes
                 WHERE recipient_hex = ?1
                 ORDER BY stored_at_ms ASC, rowid ASC",
            )
            .map_err(|e| format!("prepare fetch: {e}"))?;
        let rows = stmt
            .query_map(params![&recipient], |row| {
                let envelope_id: String = row.get(0)?;
                let recipient_device_id: String = row.get(1)?;
                let payload: Vec<u8> = row.get(2)?;
                let stored_at_ms: i64 = row.get(3)?;
                let ttl_ms: i64 = row.get(4)?;
                Ok(MailboxRecordDto {
                    envelope_id,
                    recipient_device_id,
                    payload_b64: BASE64.encode(&payload),
                    stored_at_ms: u64::try_from(stored_at_ms).unwrap_or(0),
                    ttl_ms: u64::try_from(ttl_ms).unwrap_or(0),
                })
            })
            .map_err(|e| format!("query fetch: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("read row: {e}"))?);
        }
        Ok(out)
    }

    pub fn delete(&self, recipient_hex: &str, envelope_hex: &str) -> Result<(), String> {
        validate_hex(recipient_hex, 64)?;
        validate_hex(envelope_hex, 32)?;
        let guard = self
            .conn
            .lock()
            .map_err(|_| "store mutex poisoned".to_owned())?;
        guard
            .execute(
                "DELETE FROM envelopes WHERE recipient_hex = ?1 AND envelope_hex = ?2",
                params![
                    recipient_hex.to_ascii_lowercase(),
                    envelope_hex.to_ascii_lowercase()
                ],
            )
            .map_err(|e| format!("delete envelope: {e}"))?;
        Ok(())
    }

    pub fn upsert_cert(&self, dto: &DeviceCertDto) -> Result<(), String> {
        validate_hex(&dto.device_id, 64)?;
        let blob = BASE64
            .decode(dto.cert_b64.as_bytes())
            .map_err(|e| format!("invalid base64 cert: {e}"))?;
        let now = i64::try_from(now_unix_ms()).unwrap_or(i64::MAX);
        let guard = self
            .conn
            .lock()
            .map_err(|_| "store mutex poisoned".to_owned())?;
        guard
            .execute(
                "INSERT INTO device_certs (device_hex, cert_blob, updated_at_ms)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(device_hex) DO UPDATE SET
                    cert_blob = excluded.cert_blob,
                    updated_at_ms = excluded.updated_at_ms",
                params![dto.device_id.to_ascii_lowercase(), blob, now],
            )
            .map_err(|e| format!("upsert cert: {e}"))?;
        Ok(())
    }

    pub fn get_cert(&self, device_hex: &str) -> Result<Option<DeviceCertDto>, String> {
        validate_hex(device_hex, 64)?;
        let key = device_hex.to_ascii_lowercase();
        let guard = self
            .conn
            .lock()
            .map_err(|_| "store mutex poisoned".to_owned())?;
        let blob: Option<Vec<u8>> = guard
            .query_row(
                "SELECT cert_blob FROM device_certs WHERE device_hex = ?1",
                params![&key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("query cert: {e}"))?;
        Ok(blob.map(|b| DeviceCertDto {
            device_id: key,
            cert_b64: BASE64.encode(&b),
        }))
    }
}

/// Handle to a running background [`MailboxServer`].
pub struct RunningMailboxServer {
    pub local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningMailboxServer {
    /// Returns the base HTTP URL (e.g. `http://127.0.0.1:8787`).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Signals the background server loop to stop.
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Binds and spawns the HTTP/1.1 Untrusted Mailbox Server on `bind_addr`.
pub async fn spawn_mailbox_server(
    bind_addr: SocketAddr,
    store: Arc<MailboxStore>,
) -> Result<RunningMailboxServer, String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("bind {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    tracing::info!("mailbox server shutting down");
                    return;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let store_clone = Arc::clone(&store);
                            tokio::spawn(async move {
                                if let Err(err) = handle_connection(stream, store_clone).await {
                                    tracing::debug!(error = %err, "mailbox connection error");
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "mailbox accept error");
                        }
                    }
                }
            }
        }
    });

    Ok(RunningMailboxServer {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
    })
}

async fn handle_connection(mut stream: TcpStream, store: Arc<MailboxStore>) -> Result<(), String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    // 1. Read HTTP request headers up to `\r\n\r\n`.
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            write_json_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                r#"{"error":"headers too large"}"#,
            )
            .await;
            return Ok(());
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read header: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let (method, path, content_length) = {
        let header_str = std::str::from_utf8(&buf[..header_end])
            .map_err(|_| "invalid UTF-8 HTTP header".to_owned())?;
        let mut lines = header_str.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let raw_path = parts.next().unwrap_or("");
        let path = raw_path.split('?').next().unwrap_or(raw_path).to_owned();

        let mut content_length: usize = 0;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
        (method, path, content_length)
    };
    if content_length > MAX_HTTP_BODY_BYTES {
        write_json_response(
            &mut stream,
            413,
            "Payload Too Large",
            r#"{"error":"body too large"}"#,
        )
        .await;
        return Ok(());
    }

    // 2. Read remaining request body bytes if any.
    let body_start = header_end + 4;
    while buf.len().saturating_sub(body_start) < content_length {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read body: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_end = (body_start + content_length).min(buf.len());
    let body = &buf[body_start..body_end];

    // 3. Route request.
    let (status, reason, resp_body) = route_request(&method, &path, body, &store);
    write_json_response(&mut stream, status, reason, &resp_body).await;
    Ok(())
}

fn route_request(
    method: &str,
    path: &str,
    body: &[u8],
    store: &MailboxStore,
) -> (u16, &'static str, String) {
    if method == "GET" && path == "/health" {
        return (200, "OK", r#"{"status":"ok"}"#.to_owned());
    }

    if method == "POST" && path == "/v1/mailbox/deposit" {
        return match serde_json::from_slice::<MailboxRecordDto>(body) {
            Ok(dto) => match store.deposit(&dto) {
                Ok(()) => (200, "OK", r#"{"ok":true}"#.to_owned()),
                Err(err) => (400, "Bad Request", json_error(&err)),
            },
            Err(err) => (400, "Bad Request", json_error(&err.to_string())),
        };
    }

    if method == "GET"
        && let Some(recipient_hex) = path.strip_prefix("/v1/mailbox/fetch/")
    {
        return match store.fetch(recipient_hex, now_unix_ms()) {
            Ok(records) => match serde_json::to_string(&records) {
                Ok(json) => (200, "OK", json),
                Err(err) => (500, "Internal Server Error", json_error(&err.to_string())),
            },
            Err(err) => (400, "Bad Request", json_error(&err)),
        };
    }

    if method == "DELETE"
        && let Some(rest) = path.strip_prefix("/v1/mailbox/")
        && let Some((recipient_hex, envelope_hex)) = rest.split_once('/')
    {
        return match store.delete(recipient_hex, envelope_hex) {
            Ok(()) => (200, "OK", r#"{"ok":true}"#.to_owned()),
            Err(err) => (400, "Bad Request", json_error(&err)),
        };
    }

    if method == "POST" && path == "/v1/certs" {
        return match serde_json::from_slice::<DeviceCertDto>(body) {
            Ok(dto) => match store.upsert_cert(&dto) {
                Ok(()) => (200, "OK", r#"{"ok":true}"#.to_owned()),
                Err(err) => (400, "Bad Request", json_error(&err)),
            },
            Err(err) => (400, "Bad Request", json_error(&err.to_string())),
        };
    }

    if method == "GET"
        && let Some(device_hex) = path.strip_prefix("/v1/certs/")
    {
        return match store.get_cert(device_hex) {
            Ok(Some(dto)) => match serde_json::to_string(&dto) {
                Ok(json) => (200, "OK", json),
                Err(err) => (500, "Internal Server Error", json_error(&err.to_string())),
            },
            Ok(None) => (404, "Not Found", r#"{"error":"cert not found"}"#.to_owned()),
            Err(err) => (400, "Bad Request", json_error(&err)),
        };
    }

    (404, "Not Found", r#"{"error":"not found"}"#.to_owned())
}

async fn write_json_response(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn validate_hex(raw: &str, expected_len: usize) -> Result<(), String> {
    if raw.len() != expected_len || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("expected {expected_len}-char hex identifier"));
    }
    Ok(())
}

fn json_error(msg: &str) -> String {
    serde_json::json!({ "error": msg }).to_string()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
