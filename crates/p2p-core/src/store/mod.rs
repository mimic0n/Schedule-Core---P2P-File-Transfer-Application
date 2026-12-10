//! SQLite / SQLCipher persistence layer (`Store`) accessed via `tokio::task::spawn_blocking`
//! (SPEC §3, §10).
//!
//! All SQL queries are encapsulated inside this module.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};
use rusqlite_migration::{M, Migrations};
use shared::hlc::Hlc;
use shared::ids::{MsgId, PeerId, TransferId, to_hex};
use shared::ui_types::{MessageStatus, Settings, TransferState, TrustLevel};
use shared::wire::merge_block_ranges;
use zeroize::Zeroizing;

use crate::error::StoreError;

const MIGRATION_0001_INIT: &str = include_str!("migrations/0001_init.sql");

/// Stored contact row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRecord {
    pub peer_id: PeerId,
    pub display_name: String,
    pub trust: TrustLevel,
    pub auto_accept_files: bool,
    pub created_at_ms: u64,
    pub last_seen_ms: Option<u64>,
}

/// Stored chat message row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRecord {
    pub peer_id: PeerId,
    pub msg_id: MsgId,
    pub from_me: bool,
    pub seq: u64,
    pub hlc: Hlc,
    pub body: String,
    pub reply_to: Option<MsgId>,
    pub status: MessageStatus,
    pub created_at_ms: u64,
}

/// Stored outbox retry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRecord {
    pub msg_id: MsgId,
    pub peer_id: PeerId,
    pub attempts: u32,
    pub next_try_ms: u64,
}

/// Stored file transfer row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRecord {
    pub transfer_id: TransferId,
    pub peer_id: PeerId,
    pub outgoing: bool,
    pub file_name: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub block_size: u32,
    pub state: TransferState,
    pub local_path: Option<String>,
    pub src_mtime: Option<u64>,
    pub blocks_done: u32,
    pub error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Thread-safe handle to the encrypted SQLite/SQLCipher database.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

impl Store {
    /// Opens (or creates) an encrypted SQLCipher database at `path` and runs all migrations.
    pub async fn open(
        path: impl AsRef<Path>,
        db_key: &Zeroizing<[u8; 32]>,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let key_copy = Zeroizing::new(**db_key);
        let conn = tokio::task::spawn_blocking(move || -> Result<Connection, StoreError> {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let mut conn = Connection::open(&path)?;
            configure_and_migrate(&mut conn, &key_copy, true)?;
            Ok(conn)
        })
        .await
        .map_err(|e| StoreError::TaskJoin(e.to_string()))??;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Opens an in-memory SQLCipher database and runs all migrations (for tests).
    pub async fn open_in_memory(db_key: &Zeroizing<[u8; 32]>) -> Result<Self, StoreError> {
        let key_copy = Zeroizing::new(**db_key);
        let conn = tokio::task::spawn_blocking(move || -> Result<Connection, StoreError> {
            let mut conn = Connection::open_in_memory()?;
            configure_and_migrate(&mut conn, &key_copy, false)?;
            Ok(conn)
        })
        .await
        .map_err(|e| StoreError::TaskJoin(e.to_string()))??;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn with_conn<F, T>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| StoreError::TaskJoin("store mutex poisoned".to_owned()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| StoreError::TaskJoin(e.to_string()))?
    }

    // -------------------------------------------------------------------------
    // Settings
    // -------------------------------------------------------------------------

    pub async fn get_setting(&self, key: String) -> Result<Option<String>, StoreError> {
        self.with_conn(move |conn| {
            let value = conn
                .query_row(
                    "SELECT value FROM settings WHERE key = ?1",
                    params![key],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(value)
        })
        .await
    }

    pub async fn set_setting(&self, key: String, value: String) -> Result<(), StoreError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn load_settings(&self) -> Result<Settings, StoreError> {
        match self.get_setting("app_settings".to_owned()).await? {
            Some(json) => {
                serde_json::from_str(&json).map_err(|e| StoreError::Serialization(e.to_string()))
            }
            None => Ok(Settings::default()),
        }
    }

    pub async fn save_settings(&self, settings: &Settings) -> Result<(), StoreError> {
        let json = serde_json::to_string(settings)
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        self.set_setting("app_settings".to_owned(), json).await
    }

    // -------------------------------------------------------------------------
    // Contacts
    // -------------------------------------------------------------------------

    pub async fn upsert_contact(&self, contact: ContactRecord) -> Result<(), StoreError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO contacts
                    (peer_id, display_name, trust, auto_accept_files, created_at_ms, last_seen_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(peer_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    trust = excluded.trust,
                    auto_accept_files = excluded.auto_accept_files,
                    last_seen_ms = excluded.last_seen_ms",
                params![
                    contact.peer_id.as_slice(),
                    contact.display_name,
                    trust_to_i64(contact.trust),
                    i64::from(contact.auto_accept_files),
                    u64_to_i64(contact.created_at_ms)?,
                    contact.last_seen_ms.map(u64_to_i64).transpose()?,
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn get_contact(&self, peer_id: PeerId) -> Result<Option<ContactRecord>, StoreError> {
        self.with_conn(move |conn| {
            let row = conn
                .query_row(
                    "SELECT peer_id, display_name, trust, auto_accept_files, created_at_ms, last_seen_ms
                     FROM contacts WHERE peer_id = ?1",
                    params![peer_id.as_slice()],
                    |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, Option<i64>>(5)?,
                        ))
                    },
                )
                .optional()?;
            row.map(parse_contact_row).transpose()
        })
        .await
    }

    pub async fn list_contacts(&self) -> Result<Vec<ContactRecord>, StoreError> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT peer_id, display_name, trust, auto_accept_files, created_at_ms, last_seen_ms
                 FROM contacts ORDER BY created_at_ms ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(parse_contact_row(item?)?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn set_contact_trust(
        &self,
        peer_id: PeerId,
        trust: TrustLevel,
    ) -> Result<bool, StoreError> {
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "UPDATE contacts SET trust = ?1 WHERE peer_id = ?2",
                params![trust_to_i64(trust), peer_id.as_slice()],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    pub async fn remove_contact(&self, peer_id: PeerId) -> Result<bool, StoreError> {
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "DELETE FROM contacts WHERE peer_id = ?1",
                params![peer_id.as_slice()],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Pairing Tickets
    // -------------------------------------------------------------------------

    pub async fn insert_pairing_ticket(
        &self,
        ticket_id: [u8; 16],
        expires_at_ms: u64,
    ) -> Result<(), StoreError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO pairing_tickets (ticket_id, expires_at_ms, used) VALUES (?1, ?2, 0)",
                params![ticket_id.as_slice(), u64_to_i64(expires_at_ms)?],
            )?;
            Ok(())
        })
        .await
    }

    /// Marks a pairing ticket as used if it exists, is unused, and has not expired.
    /// Returns `true` if successfully consumed.
    pub async fn consume_pairing_ticket(
        &self,
        ticket_id: [u8; 16],
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "UPDATE pairing_tickets
                 SET used = 1
                 WHERE ticket_id = ?1 AND used = 0 AND expires_at_ms >= ?2",
                params![ticket_id.as_slice(), u64_to_i64(now_ms)?],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    /// Returns `true` if `ticket_id` exists, is unused, and has not expired at `now_ms`.
    pub async fn is_pairing_ticket_valid(
        &self,
        ticket_id: [u8; 16],
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        self.with_conn(move |conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pairing_tickets
                 WHERE ticket_id = ?1 AND used = 0 AND expires_at_ms >= ?2",
                params![ticket_id.as_slice(), u64_to_i64(now_ms)?],
                |r| r.get(0),
            )?;
            Ok(count > 0)
        })
        .await
    }

    /// Returns `true` if there is at least one active (unused, unexpired) pairing ticket.
    pub async fn has_active_pairing_ticket(&self, now_ms: u64) -> Result<bool, StoreError> {
        self.with_conn(move |conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pairing_tickets WHERE used = 0 AND expires_at_ms >= ?1",
                params![u64_to_i64(now_ms)?],
                |r| r.get(0),
            )?;
            Ok(count > 0)
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Messages & Outbox
    // -------------------------------------------------------------------------

    /// Inserts a message idempotently (keyed by `UNIQUE(peer_id, msg_id)`).
    /// Returns `true` if inserted, `false` if it already existed.
    pub async fn insert_message(&self, msg: MessageRecord) -> Result<bool, StoreError> {
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "INSERT OR IGNORE INTO messages
                    (peer_id, msg_id, from_me, seq, hlc_wall_ms, hlc_counter, body, reply_to, status, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    msg.peer_id.as_slice(),
                    msg.msg_id.as_slice(),
                    i64::from(msg.from_me),
                    u64_to_i64(msg.seq)?,
                    u64_to_i64(msg.hlc.wall_ms)?,
                    i64::from(msg.hlc.counter),
                    msg.body,
                    msg.reply_to.as_ref().map(|id| id.as_slice()),
                    msg_status_to_i64(msg.status),
                    u64_to_i64(msg.created_at_ms)?,
                ],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    /// Lists messages for `peer_id` ordered deterministically by
    /// `(hlc_wall_ms, hlc_counter, from_me, msg_id)` (SPEC §8.2).
    pub async fn list_messages(
        &self,
        peer_id: PeerId,
        limit: u32,
    ) -> Result<Vec<MessageRecord>, StoreError> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT peer_id, msg_id, from_me, seq, hlc_wall_ms, hlc_counter, body, reply_to, status, created_at_ms
                 FROM messages
                 WHERE peer_id = ?1
                 ORDER BY hlc_wall_ms ASC, hlc_counter ASC, from_me ASC, msg_id ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![peer_id.as_slice(), i64::from(limit)], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<Vec<u8>>>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, i64>(9)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(parse_message_row(item?)?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn update_message_status(
        &self,
        peer_id: PeerId,
        msg_id: MsgId,
        status: MessageStatus,
    ) -> Result<bool, StoreError> {
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "UPDATE messages SET status = ?1 WHERE peer_id = ?2 AND msg_id = ?3",
                params![
                    msg_status_to_i64(status),
                    peer_id.as_slice(),
                    msg_id.as_slice()
                ],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    pub async fn enqueue_outbox(&self, entry: OutboxRecord) -> Result<(), StoreError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO outbox (msg_id, peer_id, attempts, next_try_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(msg_id) DO UPDATE SET
                    attempts = excluded.attempts,
                    next_try_ms = excluded.next_try_ms",
                params![
                    entry.msg_id.as_slice(),
                    entry.peer_id.as_slice(),
                    i64::from(entry.attempts),
                    u64_to_i64(entry.next_try_ms)?,
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn list_due_outbox(
        &self,
        peer_id: PeerId,
        now_ms: u64,
    ) -> Result<Vec<OutboxRecord>, StoreError> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT msg_id, peer_id, attempts, next_try_ms
                 FROM outbox
                 WHERE peer_id = ?1 AND next_try_ms <= ?2
                 ORDER BY next_try_ms ASC",
            )?;
            let rows = stmt.query_map(params![peer_id.as_slice(), u64_to_i64(now_ms)?], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (msg_raw, peer_raw, attempts, next_try_ms) = item?;
                out.push(OutboxRecord {
                    msg_id: slice_to_fixed::<16>(&msg_raw, "outbox.msg_id")?,
                    peer_id: slice_to_fixed::<32>(&peer_raw, "outbox.peer_id")?,
                    attempts: i64_to_u32(attempts, "outbox.attempts")?,
                    next_try_ms: i64_to_u64(next_try_ms, "outbox.next_try_ms")?,
                });
            }
            Ok(out)
        })
        .await
    }

    pub async fn remove_outbox(&self, msg_id: MsgId) -> Result<bool, StoreError> {
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "DELETE FROM outbox WHERE msg_id = ?1",
                params![msg_id.as_slice()],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    /// Retrieves a single message by `(peer_id, msg_id)`.
    pub async fn get_message(
        &self,
        peer_id: PeerId,
        msg_id: MsgId,
    ) -> Result<Option<MessageRecord>, StoreError> {
        self.with_conn(move |conn| {
            let row = conn
                .query_row(
                    "SELECT peer_id, msg_id, from_me, seq, hlc_wall_ms, hlc_counter, body, reply_to, status, created_at_ms
                     FROM messages
                     WHERE peer_id = ?1 AND msg_id = ?2",
                    params![peer_id.as_slice(), msg_id.as_slice()],
                    |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, Option<Vec<u8>>>(7)?,
                            r.get::<_, i64>(8)?,
                            r.get::<_, i64>(9)?,
                        ))
                    },
                )
                .optional()?;
            row.map(parse_message_row).transpose()
        })
        .await
    }

    /// Returns the next monotonic outgoing sequence number (`>= 1`) for `peer_id`.
    pub async fn next_outgoing_seq(&self, peer_id: PeerId) -> Result<u64, StoreError> {
        self.with_conn(move |conn| {
            let max_seq: i64 = conn.query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM messages WHERE peer_id = ?1 AND from_me = 1",
                params![peer_id.as_slice()],
                |r| r.get(0),
            )?;
            Ok(i64_to_u64(max_seq, "messages.seq")?.saturating_add(1))
        })
        .await
    }

    /// Returns the highest incoming sequence number persisted from `peer_id`, if any.
    pub async fn max_incoming_seq(&self, peer_id: PeerId) -> Result<Option<u64>, StoreError> {
        self.with_conn(move |conn| {
            let max_seq: Option<i64> = conn.query_row(
                "SELECT MAX(seq) FROM messages WHERE peer_id = ?1 AND from_me = 0",
                params![peer_id.as_slice()],
                |r| r.get(0),
            )?;
            max_seq.map(|v| i64_to_u64(v, "messages.seq")).transpose()
        })
        .await
    }

    /// Returns the maximum persisted [`Hlc`] across all messages so `HlcClock` stays
    /// monotonic across application restarts.
    pub async fn max_hlc(&self) -> Result<Hlc, StoreError> {
        self.with_conn(move |conn| {
            let row: Option<(i64, i64)> = conn
                .query_row(
                    "SELECT hlc_wall_ms, hlc_counter
                     FROM messages
                     ORDER BY hlc_wall_ms DESC, hlc_counter DESC
                     LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match row {
                Some((wall, counter)) => Ok(Hlc::new(
                    i64_to_u64(wall, "messages.hlc_wall_ms")?,
                    i64_to_u32(counter, "messages.hlc_counter")?,
                )),
                None => Ok(Hlc::default()),
            }
        })
        .await
    }

    /// Atomically persists an outgoing message (`Pending`) and its initial `outbox` entry
    /// in a single SQLite transaction (SPEC §8.3).
    pub async fn insert_outgoing_message_and_outbox(
        &self,
        msg: MessageRecord,
        next_try_ms: u64,
    ) -> Result<(), StoreError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO messages
                    (peer_id, msg_id, from_me, seq, hlc_wall_ms, hlc_counter, body, reply_to, status, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    msg.peer_id.as_slice(),
                    msg.msg_id.as_slice(),
                    i64::from(msg.from_me),
                    u64_to_i64(msg.seq)?,
                    u64_to_i64(msg.hlc.wall_ms)?,
                    i64::from(msg.hlc.counter),
                    msg.body,
                    msg.reply_to.as_ref().map(|id| id.as_slice()),
                    msg_status_to_i64(msg.status),
                    u64_to_i64(msg.created_at_ms)?,
                ],
            )?;
            tx.execute(
                "INSERT INTO outbox (msg_id, peer_id, attempts, next_try_ms)
                 VALUES (?1, ?2, 0, ?3)",
                params![
                    msg.msg_id.as_slice(),
                    msg.peer_id.as_slice(),
                    u64_to_i64(next_try_ms)?,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Lists due outbox entries joined with their `MessageRecord`, strictly ordered by
    /// `messages.seq ASC` and bounded by `limit` (SPEC §8.3).
    pub async fn list_due_outbox_messages(
        &self,
        peer_id: PeerId,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<(OutboxRecord, MessageRecord)>, StoreError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT o.msg_id, o.peer_id, o.attempts, o.next_try_ms,
                        m.peer_id, m.msg_id, m.from_me, m.seq, m.hlc_wall_ms, m.hlc_counter,
                        m.body, m.reply_to, m.status, m.created_at_ms
                 FROM outbox o
                 INNER JOIN messages m
                    ON m.peer_id = o.peer_id AND m.msg_id = o.msg_id
                 WHERE o.peer_id = ?1 AND o.next_try_ms <= ?2
                 ORDER BY m.seq ASC
                 LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![peer_id.as_slice(), u64_to_i64(now_ms)?, limit_i64],
                |r| {
                    Ok((
                        (
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                        ),
                        (
                            r.get::<_, Vec<u8>>(4)?,
                            r.get::<_, Vec<u8>>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                            r.get::<_, i64>(9)?,
                            r.get::<_, String>(10)?,
                            r.get::<_, Option<Vec<u8>>>(11)?,
                            r.get::<_, i64>(12)?,
                            r.get::<_, i64>(13)?,
                        ),
                    ))
                },
            )?;
            let mut out = Vec::new();
            for item in rows {
                let ((o_msg, o_peer, attempts, next_try_ms), msg_tuple) = item?;
                let outbox = OutboxRecord {
                    msg_id: slice_to_fixed::<16>(&o_msg, "outbox.msg_id")?,
                    peer_id: slice_to_fixed::<32>(&o_peer, "outbox.peer_id")?,
                    attempts: i64_to_u32(attempts, "outbox.attempts")?,
                    next_try_ms: i64_to_u64(next_try_ms, "outbox.next_try_ms")?,
                };
                let msg = parse_message_row(msg_tuple)?;
                out.push((outbox, msg));
            }
            Ok(out)
        })
        .await
    }

    /// Returns distinct peers that currently have at least one due outbox entry at `now_ms`.
    pub async fn list_outbox_peers_due(&self, now_ms: u64) -> Result<Vec<PeerId>, StoreError> {
        self.with_conn(move |conn| {
            let mut stmt =
                conn.prepare("SELECT DISTINCT peer_id FROM outbox WHERE next_try_ms <= ?1")?;
            let rows = stmt.query_map(params![u64_to_i64(now_ms)?], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for item in rows {
                let raw = item?;
                out.push(slice_to_fixed::<32>(&raw, "outbox.peer_id")?);
            }
            Ok(out)
        })
        .await
    }

    /// Lists up to `limit` messages for `peer_id` strictly before cursor `before` (if given),
    /// returned in ascending HLC display order `(hlc_wall_ms, hlc_counter, from_me, msg_id)`
    /// (SPEC §8.2, §11.1).
    pub async fn list_messages_paginated(
        &self,
        peer_id: PeerId,
        before: Option<MsgId>,
        limit: u32,
    ) -> Result<Vec<MessageRecord>, StoreError> {
        self.with_conn(move |conn| {
            let mut out = Vec::new();
            if let Some(cursor_id) = before {
                let cursor: Option<(i64, i64, i64)> = conn
                    .query_row(
                        "SELECT hlc_wall_ms, hlc_counter, from_me
                         FROM messages
                         WHERE peer_id = ?1 AND msg_id = ?2",
                        params![peer_id.as_slice(), cursor_id.as_slice()],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let Some((c_wall, c_cnt, c_me)) = cursor else {
                    return Ok(Vec::new());
                };
                let mut stmt = conn.prepare(
                    "SELECT peer_id, msg_id, from_me, seq, hlc_wall_ms, hlc_counter, body, reply_to, status, created_at_ms
                     FROM messages
                     WHERE peer_id = ?1
                       AND (hlc_wall_ms, hlc_counter, from_me, msg_id) < (?2, ?3, ?4, ?5)
                     ORDER BY hlc_wall_ms DESC, hlc_counter DESC, from_me DESC, msg_id DESC
                     LIMIT ?6",
                )?;
                let rows = stmt.query_map(
                    params![
                        peer_id.as_slice(),
                        c_wall,
                        c_cnt,
                        c_me,
                        cursor_id.as_slice(),
                        i64::from(limit)
                    ],
                    |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, Option<Vec<u8>>>(7)?,
                            r.get::<_, i64>(8)?,
                            r.get::<_, i64>(9)?,
                        ))
                    },
                )?;
                for item in rows {
                    out.push(parse_message_row(item?)?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT peer_id, msg_id, from_me, seq, hlc_wall_ms, hlc_counter, body, reply_to, status, created_at_ms
                     FROM messages
                     WHERE peer_id = ?1
                     ORDER BY hlc_wall_ms DESC, hlc_counter DESC, from_me DESC, msg_id DESC
                     LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![peer_id.as_slice(), i64::from(limit)], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<Vec<u8>>>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                })?;
                for item in rows {
                    out.push(parse_message_row(item?)?);
                }
            }
            out.reverse();
            Ok(out)
        })
        .await
    }

    /// Returns the number of unread incoming (`from_me = 0`, `status < Read`) messages
    /// grouped by `peer_id` for contact sidebar badges (SPEC §12.1).
    pub async fn count_unread_by_peer(&self) -> Result<HashMap<PeerId, u32>, StoreError> {
        self.with_conn(move |conn| {
            let read_val = msg_status_to_i64(MessageStatus::Read);
            let mut stmt = conn.prepare(
                "SELECT peer_id, COUNT(*)
                 FROM messages
                 WHERE from_me = 0 AND status < ?1
                 GROUP BY peer_id",
            )?;
            let rows = stmt.query_map(params![read_val], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
            })?;
            let mut out = HashMap::new();
            for item in rows {
                let (raw_peer, count) = item?;
                let peer_id = slice_to_fixed::<32>(&raw_peer, "messages.peer_id")?;
                let count_u32 = u32::try_from(count).unwrap_or(u32::MAX);
                out.insert(peer_id, count_u32);
            }
            Ok(out)
        })
        .await
    }

    /// Marks all unread incoming (`from_me = 0`) messages from `peer_id` up to and including
    /// `up_to_msg_id` (in HLC display order) as `Read`, returning the marked `MsgId`s so the
    /// caller can send `Ack::Read` (SPEC §8.1, §11.1).
    pub async fn mark_incoming_read_up_to(
        &self,
        peer_id: PeerId,
        up_to_msg_id: MsgId,
    ) -> Result<Vec<MsgId>, StoreError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let target: Option<(i64, i64, i64)> = tx
                .query_row(
                    "SELECT hlc_wall_ms, hlc_counter, from_me
                     FROM messages
                     WHERE peer_id = ?1 AND msg_id = ?2",
                    params![peer_id.as_slice(), up_to_msg_id.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((t_wall, t_cnt, t_me)) = target else {
                return Ok(Vec::new());
            };

            let read_val = msg_status_to_i64(MessageStatus::Read);
            let ids = {
                let mut stmt = tx.prepare(
                    "SELECT msg_id FROM messages
                     WHERE peer_id = ?1
                       AND from_me = 0
                       AND status < ?2
                       AND (hlc_wall_ms, hlc_counter, from_me, msg_id) <= (?3, ?4, ?5, ?6)
                     ORDER BY hlc_wall_ms ASC, hlc_counter ASC, msg_id ASC",
                )?;
                let rows = stmt.query_map(
                    params![
                        peer_id.as_slice(),
                        read_val,
                        t_wall,
                        t_cnt,
                        t_me,
                        up_to_msg_id.as_slice()
                    ],
                    |r| r.get::<_, Vec<u8>>(0),
                )?;
                let mut collected = Vec::new();
                for item in rows {
                    let raw = item?;
                    collected.push(slice_to_fixed::<16>(&raw, "messages.msg_id")?);
                }
                collected
            };

            if !ids.is_empty() {
                tx.execute(
                    "UPDATE messages
                     SET status = ?1
                     WHERE peer_id = ?2
                       AND from_me = 0
                       AND status < ?1
                       AND (hlc_wall_ms, hlc_counter, from_me, msg_id) <= (?3, ?4, ?5, ?6)",
                    params![
                        read_val,
                        peer_id.as_slice(),
                        t_wall,
                        t_cnt,
                        t_me,
                        up_to_msg_id.as_slice()
                    ],
                )?;
            }
            tx.commit()?;
            Ok(ids)
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Transfers & Transfer Blocks
    // -------------------------------------------------------------------------

    pub async fn upsert_transfer(&self, tr: TransferRecord) -> Result<(), StoreError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO transfers
                    (transfer_id, peer_id, outgoing, file_name, size, sha256, block_size,
                     state, local_path, src_mtime, blocks_done, error, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(transfer_id) DO UPDATE SET
                    state = excluded.state,
                    local_path = excluded.local_path,
                    src_mtime = excluded.src_mtime,
                    blocks_done = excluded.blocks_done,
                    error = excluded.error,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    tr.transfer_id.as_slice(),
                    tr.peer_id.as_slice(),
                    i64::from(tr.outgoing),
                    tr.file_name,
                    u64_to_i64(tr.size)?,
                    tr.sha256.as_slice(),
                    i64::from(tr.block_size),
                    transfer_state_to_i64(tr.state),
                    tr.local_path,
                    tr.src_mtime.map(u64_to_i64).transpose()?,
                    i64::from(tr.blocks_done),
                    tr.error,
                    u64_to_i64(tr.created_at_ms)?,
                    u64_to_i64(tr.updated_at_ms)?,
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn get_transfer(
        &self,
        transfer_id: TransferId,
    ) -> Result<Option<TransferRecord>, StoreError> {
        self.with_conn(move |conn| {
            let row = conn
                .query_row(
                    "SELECT transfer_id, peer_id, outgoing, file_name, size, sha256, block_size,
                            state, local_path, src_mtime, blocks_done, error, created_at_ms, updated_at_ms
                     FROM transfers WHERE transfer_id = ?1",
                    params![transfer_id.as_slice()],
                    |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, Vec<u8>>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, Option<String>>(8)?,
                            r.get::<_, Option<i64>>(9)?,
                            r.get::<_, i64>(10)?,
                            r.get::<_, Option<String>>(11)?,
                            r.get::<_, i64>(12)?,
                            r.get::<_, i64>(13)?,
                        ))
                    },
                )
                .optional()?;
            row.map(parse_transfer_row).transpose()
        })
        .await
    }

    /// Persists verified `[start, end)` block ranges for a receiver transfer,
    /// merging adjacent/overlapping intervals so `transfer_blocks` stays compact (SPEC §10).
    pub async fn record_verified_blocks(
        &self,
        transfer_id: TransferId,
        new_ranges: Vec<(u32, u32)>,
    ) -> Result<Vec<(u32, u32)>, StoreError> {
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let mut combined = {
                let mut stmt = tx.prepare(
                    "SELECT start_block, end_block FROM transfer_blocks
                     WHERE transfer_id = ?1 ORDER BY start_block ASC",
                )?;
                let rows = stmt.query_map(params![transfer_id.as_slice()], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })?;
                let mut existing = Vec::new();
                for item in rows {
                    let (s, e) = item?;
                    existing.push((
                        i64_to_u32(s, "transfer_blocks.start_block")?,
                        i64_to_u32(e, "transfer_blocks.end_block")?,
                    ));
                }
                existing
            };
            combined.extend(new_ranges);
            let merged = merge_block_ranges(&combined);

            tx.execute(
                "DELETE FROM transfer_blocks WHERE transfer_id = ?1",
                params![transfer_id.as_slice()],
            )?;
            {
                let mut insert = tx.prepare(
                    "INSERT INTO transfer_blocks (transfer_id, start_block, end_block)
                     VALUES (?1, ?2, ?3)",
                )?;
                for &(start, end) in &merged {
                    insert.execute(params![
                        transfer_id.as_slice(),
                        i64::from(start),
                        i64::from(end)
                    ])?;
                }
            }
            let total_done: u32 = merged.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
            tx.execute(
                "UPDATE transfers SET blocks_done = ?1 WHERE transfer_id = ?2",
                params![i64::from(total_done), transfer_id.as_slice()],
            )?;
            tx.commit()?;
            Ok(merged)
        })
        .await
    }

    pub async fn get_verified_blocks(
        &self,
        transfer_id: TransferId,
    ) -> Result<Vec<(u32, u32)>, StoreError> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT start_block, end_block FROM transfer_blocks
                 WHERE transfer_id = ?1 ORDER BY start_block ASC",
            )?;
            let rows = stmt.query_map(params![transfer_id.as_slice()], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (s, e) = item?;
                out.push((
                    i64_to_u32(s, "transfer_blocks.start_block")?,
                    i64_to_u32(e, "transfer_blocks.end_block")?,
                ));
            }
            Ok(out)
        })
        .await
    }

    pub async fn clear_verified_blocks(&self, transfer_id: TransferId) -> Result<(), StoreError> {
        self.with_conn(move |conn| {
            conn.execute(
                "DELETE FROM transfer_blocks WHERE transfer_id = ?1",
                params![transfer_id.as_slice()],
            )?;
            Ok(())
        })
        .await
    }

    /// Lists all transfers ordered by creation time descending.
    pub async fn list_transfers(&self) -> Result<Vec<TransferRecord>, StoreError> {
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT transfer_id, peer_id, outgoing, file_name, size, sha256, block_size,
                        state, local_path, src_mtime, blocks_done, error, created_at_ms, updated_at_ms
                 FROM transfers
                 ORDER BY created_at_ms DESC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, i64>(12)?,
                    r.get::<_, i64>(13)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(parse_transfer_row(item?)?);
            }
            Ok(out)
        })
        .await
    }
}

fn configure_and_migrate(
    conn: &mut Connection,
    db_key: &[u8; 32],
    enable_wal: bool,
) -> Result<(), StoreError> {
    // 1. Apply raw 256-bit SQLCipher key immediately before any other operation.
    let hex_key = Zeroizing::new(to_hex(db_key));
    let pragma_key = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex_key.as_str()));
    conn.execute_batch(pragma_key.as_str())?;

    // 2. Verify key validity by reading sqlite_master (fails fast on wrong key).
    conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(|_| StoreError::InvalidKeyOrCorrupt)?;

    // 3. Apply required SQLite pragmas (SPEC §10).
    if enable_wal {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             PRAGMA synchronous=NORMAL;",
        )?;
    } else {
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;
             PRAGMA synchronous=NORMAL;",
        )?;
    }

    // 4. Run versioned schema migrations.
    let migrations = Migrations::new(vec![M::up(MIGRATION_0001_INIT)]);
    migrations.to_latest(conn)?;
    Ok(())
}

fn u64_to_i64(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| StoreError::InvalidData(format!("integer overflow: {v}")))
}

fn i64_to_u64(v: i64, field: &str) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| StoreError::InvalidData(format!("negative {field}: {v}")))
}

fn i64_to_u32(v: i64, field: &str) -> Result<u32, StoreError> {
    u32::try_from(v).map_err(|_| StoreError::InvalidData(format!("out-of-range {field}: {v}")))
}

fn slice_to_fixed<const N: usize>(slice: &[u8], field: &str) -> Result<[u8; N], StoreError> {
    slice.try_into().map_err(|_| {
        StoreError::InvalidData(format!(
            "invalid {field} length: expected {N}, got {}",
            slice.len()
        ))
    })
}

const fn trust_to_i64(trust: TrustLevel) -> i64 {
    match trust {
        TrustLevel::Unverified => 0,
        TrustLevel::Verified => 1,
    }
}

fn i64_to_trust(v: i64) -> Result<TrustLevel, StoreError> {
    match v {
        0 => Ok(TrustLevel::Unverified),
        1 => Ok(TrustLevel::Verified),
        other => Err(StoreError::InvalidData(format!("unknown trust: {other}"))),
    }
}

const fn msg_status_to_i64(status: MessageStatus) -> i64 {
    match status {
        MessageStatus::Pending => 0,
        MessageStatus::Sent => 1,
        MessageStatus::Delivered => 2,
        MessageStatus::Read => 3,
        MessageStatus::Failed => 4,
    }
}

fn i64_to_msg_status(v: i64) -> Result<MessageStatus, StoreError> {
    match v {
        0 => Ok(MessageStatus::Pending),
        1 => Ok(MessageStatus::Sent),
        2 => Ok(MessageStatus::Delivered),
        3 => Ok(MessageStatus::Read),
        4 => Ok(MessageStatus::Failed),
        other => Err(StoreError::InvalidData(format!(
            "unknown message status: {other}"
        ))),
    }
}

const fn transfer_state_to_i64(state: TransferState) -> i64 {
    match state {
        TransferState::Preparing => 0,
        TransferState::Offered => 1,
        TransferState::Rejected => 2,
        TransferState::Accepted => 3,
        TransferState::Transferring => 4,
        TransferState::Paused => 5,
        TransferState::Verifying => 6,
        TransferState::Completed => 7,
        TransferState::Failed => 8,
        TransferState::Cancelled => 9,
    }
}

fn i64_to_transfer_state(v: i64) -> Result<TransferState, StoreError> {
    match v {
        0 => Ok(TransferState::Preparing),
        1 => Ok(TransferState::Offered),
        2 => Ok(TransferState::Rejected),
        3 => Ok(TransferState::Accepted),
        4 => Ok(TransferState::Transferring),
        5 => Ok(TransferState::Paused),
        6 => Ok(TransferState::Verifying),
        7 => Ok(TransferState::Completed),
        8 => Ok(TransferState::Failed),
        9 => Ok(TransferState::Cancelled),
        other => Err(StoreError::InvalidData(format!(
            "unknown transfer state: {other}"
        ))),
    }
}

type ContactTuple = (Vec<u8>, String, i64, i64, i64, Option<i64>);

fn parse_contact_row(row: ContactTuple) -> Result<ContactRecord, StoreError> {
    let (peer_raw, display_name, trust, auto_accept, created_at_ms, last_seen_ms) = row;
    Ok(ContactRecord {
        peer_id: slice_to_fixed::<32>(&peer_raw, "contacts.peer_id")?,
        display_name,
        trust: i64_to_trust(trust)?,
        auto_accept_files: auto_accept != 0,
        created_at_ms: i64_to_u64(created_at_ms, "contacts.created_at_ms")?,
        last_seen_ms: last_seen_ms
            .map(|v| i64_to_u64(v, "contacts.last_seen_ms"))
            .transpose()?,
    })
}

type MessageTuple = (
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
    i64,
    i64,
    String,
    Option<Vec<u8>>,
    i64,
    i64,
);

fn parse_message_row(row: MessageTuple) -> Result<MessageRecord, StoreError> {
    let (
        peer_raw,
        msg_raw,
        from_me,
        seq,
        hlc_wall_ms,
        hlc_counter,
        body,
        reply_to_raw,
        status,
        created_at_ms,
    ) = row;
    Ok(MessageRecord {
        peer_id: slice_to_fixed::<32>(&peer_raw, "messages.peer_id")?,
        msg_id: slice_to_fixed::<16>(&msg_raw, "messages.msg_id")?,
        from_me: from_me != 0,
        seq: i64_to_u64(seq, "messages.seq")?,
        hlc: Hlc::new(
            i64_to_u64(hlc_wall_ms, "messages.hlc_wall_ms")?,
            i64_to_u32(hlc_counter, "messages.hlc_counter")?,
        ),
        body,
        reply_to: reply_to_raw
            .as_deref()
            .map(|b| slice_to_fixed::<16>(b, "messages.reply_to"))
            .transpose()?,
        status: i64_to_msg_status(status)?,
        created_at_ms: i64_to_u64(created_at_ms, "messages.created_at_ms")?,
    })
}

type TransferTuple = (
    Vec<u8>,
    Vec<u8>,
    i64,
    String,
    i64,
    Vec<u8>,
    i64,
    i64,
    Option<String>,
    Option<i64>,
    i64,
    Option<String>,
    i64,
    i64,
);

fn parse_transfer_row(row: TransferTuple) -> Result<TransferRecord, StoreError> {
    let (
        tid_raw,
        peer_raw,
        outgoing,
        file_name,
        size,
        sha256_raw,
        block_size,
        state,
        local_path,
        src_mtime,
        blocks_done,
        error,
        created_at_ms,
        updated_at_ms,
    ) = row;
    Ok(TransferRecord {
        transfer_id: slice_to_fixed::<16>(&tid_raw, "transfers.transfer_id")?,
        peer_id: slice_to_fixed::<32>(&peer_raw, "transfers.peer_id")?,
        outgoing: outgoing != 0,
        file_name,
        size: i64_to_u64(size, "transfers.size")?,
        sha256: slice_to_fixed::<32>(&sha256_raw, "transfers.sha256")?,
        block_size: i64_to_u32(block_size, "transfers.block_size")?,
        state: i64_to_transfer_state(state)?,
        local_path,
        src_mtime: src_mtime
            .map(|v| i64_to_u64(v, "transfers.src_mtime"))
            .transpose()?,
        blocks_done: i64_to_u32(blocks_done, "transfers.blocks_done")?,
        error,
        created_at_ms: i64_to_u64(created_at_ms, "transfers.created_at_ms")?,
        updated_at_ms: i64_to_u64(updated_at_ms, "transfers.updated_at_ms")?,
    })
}

#[cfg(test)]
mod tests {
    use shared::limits::FILE_BLOCK_SIZE;
    use shared::ui_types::Language;

    use super::*;

    fn test_key(byte: u8) -> Zeroizing<[u8; 32]> {
        Zeroizing::new([byte; 32])
    }

    #[tokio::test]
    async fn migrate_empty_file_db_and_verify_sqlcipher_key_enforcement() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("rustp2p.db");
        let key = test_key(0x42);

        let store = Store::open(&db_path, &key)
            .await
            .expect("open encrypted db");
        store
            .set_setting("display_name".to_owned(), "Alice".to_owned())
            .await
            .expect("write setting");
        drop(store);

        // Re-opening with the correct key succeeds and preserves data.
        let store2 = Store::open(&db_path, &key).await.expect("reopen with key");
        assert_eq!(
            store2
                .get_setting("display_name".to_owned())
                .await
                .expect("read setting"),
            Some("Alice".to_owned())
        );
        drop(store2);

        // Re-opening with a wrong key fails fast.
        let wrong_key = test_key(0x99);
        let err = Store::open(&db_path, &wrong_key)
            .await
            .expect_err("wrong key must fail");
        assert!(matches!(err, StoreError::InvalidKeyOrCorrupt));
    }

    #[tokio::test]
    async fn settings_contacts_tickets_messages_outbox_and_transfers_round_trip() {
        let store = Store::open_in_memory(&test_key(0x11))
            .await
            .expect("open in-memory db");

        // Settings
        let settings = Settings {
            language: Language::En,
            download_dir: "/tmp/downloads".to_owned(),
            ..Settings::default()
        };
        store.save_settings(&settings).await.expect("save settings");
        assert_eq!(
            store.load_settings().await.expect("load settings"),
            settings
        );

        // Contacts
        let peer_a = [0xAA; 32];
        let contact = ContactRecord {
            peer_id: peer_a,
            display_name: "Bob".to_owned(),
            trust: TrustLevel::Unverified,
            auto_accept_files: false,
            created_at_ms: 1_000,
            last_seen_ms: Some(1_500),
        };
        store
            .upsert_contact(contact.clone())
            .await
            .expect("upsert contact");
        assert_eq!(
            store.get_contact(peer_a).await.expect("get contact"),
            Some(contact)
        );
        assert!(
            store
                .set_contact_trust(peer_a, TrustLevel::Verified)
                .await
                .expect("verify contact")
        );
        assert_eq!(
            store
                .get_contact(peer_a)
                .await
                .expect("get contact")
                .expect("exists")
                .trust,
            TrustLevel::Verified
        );

        // Pairing tickets
        let ticket_id = [0x77; 16];
        store
            .insert_pairing_ticket(ticket_id, 5_000)
            .await
            .expect("insert ticket");
        assert!(
            store
                .has_active_pairing_ticket(4_000)
                .await
                .expect("active ticket")
        );
        assert!(
            store
                .consume_pairing_ticket(ticket_id, 4_000)
                .await
                .expect("consume ticket")
        );
        // Single-use: second consume returns false.
        assert!(
            !store
                .consume_pairing_ticket(ticket_id, 4_000)
                .await
                .expect("second consume")
        );
        assert!(
            !store
                .has_active_pairing_ticket(4_000)
                .await
                .expect("no active tickets")
        );

        // Messages (idempotency + HLC order)
        let m1 = MessageRecord {
            peer_id: peer_a,
            msg_id: [1; 16],
            from_me: true,
            seq: 1,
            hlc: Hlc::new(2_000, 0),
            body: "Second".to_owned(),
            reply_to: None,
            status: MessageStatus::Pending,
            created_at_ms: 2_000,
        };
        let m2 = MessageRecord {
            peer_id: peer_a,
            msg_id: [2; 16],
            from_me: false,
            seq: 1,
            hlc: Hlc::new(1_500, 0),
            body: "First".to_owned(),
            reply_to: None,
            status: MessageStatus::Delivered,
            created_at_ms: 1_500,
        };
        assert!(store.insert_message(m1.clone()).await.expect("insert m1"));
        assert!(
            !store
                .insert_message(m1.clone())
                .await
                .expect("duplicate ignored")
        );
        assert!(store.insert_message(m2.clone()).await.expect("insert m2"));

        let listed = store
            .list_messages(peer_a, 10)
            .await
            .expect("list messages");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].body, "First");
        assert_eq!(listed[1].body, "Second");

        assert!(
            store
                .update_message_status(peer_a, m1.msg_id, MessageStatus::Delivered)
                .await
                .expect("update status")
        );

        // Outbox
        store
            .enqueue_outbox(OutboxRecord {
                msg_id: m1.msg_id,
                peer_id: peer_a,
                attempts: 0,
                next_try_ms: 2_000,
            })
            .await
            .expect("enqueue outbox");
        let due = store
            .list_due_outbox(peer_a, 2_500)
            .await
            .expect("list due outbox");
        assert_eq!(due.len(), 1);
        assert!(store.remove_outbox(m1.msg_id).await.expect("remove outbox"));
        assert!(
            store
                .list_due_outbox(peer_a, 2_500)
                .await
                .expect("empty outbox")
                .is_empty()
        );

        // Transfers & merged transfer_blocks
        let tid = [0xCC; 16];
        let transfer = TransferRecord {
            transfer_id: tid,
            peer_id: peer_a,
            outgoing: false,
            file_name: "video.mkv".to_owned(),
            size: 10 * u64::from(FILE_BLOCK_SIZE),
            sha256: [0x55; 32],
            block_size: FILE_BLOCK_SIZE,
            state: TransferState::Transferring,
            local_path: Some("/tmp/video.mkv.part".to_owned()),
            src_mtime: None,
            blocks_done: 0,
            error: None,
            created_at_ms: 3_000,
            updated_at_ms: 3_000,
        };
        store
            .upsert_transfer(transfer)
            .await
            .expect("upsert transfer");

        let merged = store
            .record_verified_blocks(tid, vec![(0, 2), (5, 7)])
            .await
            .expect("record blocks 1");
        assert_eq!(merged, vec![(0, 2), (5, 7)]);

        // Adding (2, 5) bridges (0, 2) and (5, 7) into a single range (0, 7).
        let merged2 = store
            .record_verified_blocks(tid, vec![(2, 5)])
            .await
            .expect("record blocks 2");
        assert_eq!(merged2, vec![(0, 7)]);
        assert_eq!(
            store.get_verified_blocks(tid).await.expect("get blocks"),
            vec![(0, 7)]
        );
        assert_eq!(
            store
                .get_transfer(tid)
                .await
                .expect("get transfer")
                .expect("exists")
                .blocks_done,
            7
        );

        store
            .clear_verified_blocks(tid)
            .await
            .expect("clear blocks");
        assert!(
            store
                .get_verified_blocks(tid)
                .await
                .expect("empty blocks")
                .is_empty()
        );

        // Deleting contact cascades to messages & transfers.
        assert!(store.remove_contact(peer_a).await.expect("remove contact"));
        assert!(
            store
                .list_messages(peer_a, 10)
                .await
                .expect("cascaded msgs")
                .is_empty()
        );
        assert!(
            store
                .get_transfer(tid)
                .await
                .expect("cascaded transfer")
                .is_none()
        );
    }
}
