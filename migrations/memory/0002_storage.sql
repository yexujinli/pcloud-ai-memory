-- DEV-02 memory.db storage tables (AI encrypted BLOB primitive only).

CREATE TABLE reservations (
    id TEXT PRIMARY KEY,
    operation_key TEXT NOT NULL UNIQUE,
    scope TEXT NOT NULL CHECK (scope IN ('files', 'ai')),
    owner_type TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    consumed_bytes INTEGER CHECK (consumed_bytes IS NULL OR consumed_bytes >= 0),
    state TEXT NOT NULL CHECK (state IN ('reserved', 'consumed', 'cancelled')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    expires_at_ms INTEGER
) STRICT;

CREATE INDEX idx_reservations_scope_state ON reservations(scope, state);

CREATE TABLE quota_releases (
    ref_key TEXT PRIMARY KEY,
    scope TEXT NOT NULL CHECK (scope IN ('files', 'ai')),
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0)
) STRICT;

CREATE TABLE encryption_attempts (
    enc_id BLOB PRIMARY KEY CHECK (length(enc_id) = 16),
    scope INTEGER NOT NULL CHECK (scope BETWEEN 1 AND 5),
    key_id INTEGER NOT NULL CHECK (key_id >= 0),
    object_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('started', 'completed', 'failed')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    completed_at_ms INTEGER
) STRICT;

CREATE TABLE ai_blobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('version', 'conflict', 'proposal')),
    scope INTEGER NOT NULL CHECK (scope IN (3, 4, 5)),
    binding_id BLOB NOT NULL CHECK (length(binding_id) = 16),
    enc_id BLOB NOT NULL UNIQUE CHECK (length(enc_id) = 16),
    key_id INTEGER NOT NULL CHECK (key_id >= 0),
    cipher_bytes INTEGER NOT NULL CHECK (cipher_bytes >= 0),
    charge_bytes INTEGER NOT NULL CHECK (charge_bytes >= 0),
    state TEXT NOT NULL CHECK (state IN ('published', 'tombstoned', 'reclaimed')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    tombstoned_at_ms INTEGER,
    reclaimed_at_ms INTEGER,
    cipher BLOB NOT NULL
) STRICT;

CREATE INDEX idx_ai_blobs_state ON ai_blobs(state);

CREATE TABLE storage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    request_id TEXT NOT NULL,
    event TEXT NOT NULL,
    object_id TEXT,
    reservation_id TEXT,
    state_from TEXT,
    state_to TEXT,
    bytes INTEGER,
    result TEXT NOT NULL,
    error_code TEXT
) STRICT;

INSERT INTO settings (key, value, updated_at_ms) VALUES
    ('schema.dev02', 'storage-v1', CAST(strftime('%s', 'now') AS INTEGER) * 1000);
