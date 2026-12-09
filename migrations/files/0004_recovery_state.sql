-- DEV-02 revision 0004: quarantine move intents and re-encryption state machine.
CREATE TABLE quarantine_moves (
    id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL,
    source_path TEXT NOT NULL,
    target_path TEXT NOT NULL,
    reservation_id TEXT,
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    state TEXT NOT NULL CHECK (state IN ('pending', 'moved', 'finalized', 'failed')),
    error_code TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE INDEX idx_quarantine_moves_state ON quarantine_moves(state);

CREATE TABLE storage_reencryptions (
    id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL,
    operation_key TEXT UNIQUE,
    old_enc_id BLOB NOT NULL CHECK (length(old_enc_id) = 16),
    new_enc_id BLOB NOT NULL UNIQUE CHECK (length(new_enc_id) = 16),
    old_key_id INTEGER NOT NULL,
    new_key_id INTEGER NOT NULL,
    old_path TEXT NOT NULL,
    new_path TEXT NOT NULL,
    temp_path TEXT NOT NULL,
    reservation_id TEXT,
    charge_bytes INTEGER NOT NULL CHECK (charge_bytes >= 0),
    state TEXT NOT NULL CHECK (state IN ('reserved', 'written', 'switched', 'cleaned', 'failed')),
    error_code TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE INDEX idx_reencryptions_state ON storage_reencryptions(state);
CREATE INDEX idx_reencryptions_object ON storage_reencryptions(object_id);
