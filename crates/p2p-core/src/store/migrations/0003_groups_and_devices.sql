-- 0003_groups_and_devices.sql (SPEC §19.3)
CREATE TABLE devices (
  device_id     BLOB PRIMARY KEY,
  account_id    BLOB NOT NULL,
  x25519_pub    BLOB NOT NULL,
  cert_blob     BLOB NOT NULL,
  revoked       INTEGER NOT NULL DEFAULT 0,
  issued_at_ms  INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_devices_account ON devices(account_id);

CREATE TABLE groups (
  group_id          BLOB PRIMARY KEY,
  name              TEXT NOT NULL,
  creator_device_id BLOB NOT NULL,
  created_at_ms     INTEGER NOT NULL
);

CREATE TABLE group_members (
  group_id    BLOB NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
  device_id   BLOB NOT NULL,
  added_at_ms INTEGER NOT NULL,
  PRIMARY KEY (group_id, device_id)
);

CREATE TABLE group_messages (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id         BLOB NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
  msg_id           BLOB NOT NULL,
  sender_device_id BLOB NOT NULL,
  from_me          INTEGER NOT NULL,
  hlc_wall_ms      INTEGER NOT NULL,
  hlc_counter      INTEGER NOT NULL,
  body             TEXT NOT NULL,
  created_at_ms    INTEGER NOT NULL,
  UNIQUE(group_id, msg_id)
);
CREATE INDEX idx_group_messages_order ON group_messages(group_id, hlc_wall_ms, hlc_counter);

CREATE TABLE crypto_sessions (
  session_key   TEXT PRIMARY KEY,
  state_blob    BLOB NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE sync_events (
  event_id         BLOB PRIMARY KEY,
  origin_device_id BLOB NOT NULL,
  hlc_wall_ms      INTEGER NOT NULL,
  hlc_counter      INTEGER NOT NULL,
  applied_at_ms    INTEGER NOT NULL
);
