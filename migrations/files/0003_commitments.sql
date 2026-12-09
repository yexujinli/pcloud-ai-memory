-- DEV-02 revision 0003: commitments, leases ownership, debts accounting.
ALTER TABLE reservations ADD COLUMN allocated_bytes INTEGER NOT NULL DEFAULT 0;

ALTER TABLE storage_intents ADD COLUMN operation_key TEXT;
ALTER TABLE storage_intents ADD COLUMN fingerprint TEXT;
CREATE UNIQUE INDEX ux_storage_intents_operation_key ON storage_intents(operation_key) WHERE operation_key IS NOT NULL;

ALTER TABLE storage_debts ADD COLUMN reservation_id TEXT;
ALTER TABLE storage_debts ADD COLUMN path TEXT;

ALTER TABLE leases ADD COLUMN owner_instance TEXT;
ALTER TABLE leases ADD COLUMN owner_pid INTEGER;
CREATE INDEX idx_leases_owner ON leases(owner_instance, state);
