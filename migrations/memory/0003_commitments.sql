-- DEV-02 revision 0003: AI commitments and operation idempotency.
ALTER TABLE reservations ADD COLUMN allocated_bytes INTEGER NOT NULL DEFAULT 0;

ALTER TABLE ai_blobs ADD COLUMN operation_key TEXT;
ALTER TABLE ai_blobs ADD COLUMN fingerprint TEXT;
CREATE UNIQUE INDEX ux_ai_blobs_operation_key ON ai_blobs(operation_key) WHERE operation_key IS NOT NULL;
