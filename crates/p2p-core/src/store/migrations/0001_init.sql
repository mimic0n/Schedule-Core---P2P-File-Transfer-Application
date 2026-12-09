-- 0001_init.sql (SPEC §10)
CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE contacts (
  peer_id           BLOB PRIMARY KEY,          -- 32 byte EndpointId
  display_name      TEXT NOT NULL,
  trust             INTEGER NOT NULL DEFAULT 0, -- 0=Unverified, 1=Verified
  auto_accept_files INTEGER NOT NULL DEFAULT 0,
  created_at_ms     INTEGER NOT NULL,
  last_seen_ms      INTEGER
);

CREATE TABLE pairing_tickets (
  ticket_id     BLOB PRIMARY KEY,
  expires_at_ms INTEGER NOT NULL,
  used          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE messages (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  peer_id       BLOB NOT NULL REFERENCES contacts(peer_id) ON DELETE CASCADE,
  msg_id        BLOB NOT NULL,
  from_me       INTEGER NOT NULL,
  seq           INTEGER NOT NULL,
  hlc_wall_ms   INTEGER NOT NULL,
  hlc_counter   INTEGER NOT NULL,
  body          TEXT NOT NULL,
  reply_to      BLOB,
  status        INTEGER NOT NULL,              -- 0=Pending,1=Sent,2=Delivered,3=Read,4=Failed
  created_at_ms INTEGER NOT NULL,
  UNIQUE(peer_id, msg_id)
);
CREATE INDEX idx_messages_order ON messages(peer_id, hlc_wall_ms, hlc_counter);

CREATE TABLE outbox (
  msg_id      BLOB PRIMARY KEY,
  peer_id     BLOB NOT NULL,
  attempts    INTEGER NOT NULL DEFAULT 0,
  next_try_ms INTEGER NOT NULL
);

CREATE TABLE transfers (
  transfer_id   BLOB PRIMARY KEY,
  peer_id       BLOB NOT NULL REFERENCES contacts(peer_id) ON DELETE CASCADE,
  outgoing      INTEGER NOT NULL,
  file_name     TEXT NOT NULL,
  size          INTEGER NOT NULL,
  sha256        BLOB NOT NULL,
  block_size    INTEGER NOT NULL,
  state         INTEGER NOT NULL,
  local_path    TEXT,                          -- source (sender) or .part/dest (receiver)
  src_mtime     INTEGER,
  blocks_done   INTEGER NOT NULL DEFAULT 0,
  error         TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE transfer_blocks (                 -- receiver only; stored as merged [start, end) ranges
  transfer_id BLOB NOT NULL REFERENCES transfers(transfer_id) ON DELETE CASCADE,
  start_block INTEGER NOT NULL,
  end_block   INTEGER NOT NULL,                -- [start, end)
  PRIMARY KEY (transfer_id, start_block)
);
