-- 0002_transfer_groups.sql (SPEC §19.1)
ALTER TABLE transfers ADD COLUMN batch_id BLOB;
ALTER TABLE transfers ADD COLUMN relative_path TEXT;
CREATE INDEX idx_transfers_batch ON transfers(batch_id);
