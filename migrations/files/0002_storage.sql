-- DEV-02 files.db storage tables. 0001 is never modified; this is forward only.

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

CREATE TABLE storage_objects (
    id TEXT PRIMARY KEY,
    scope TEXT NOT NULL CHECK (scope = 'files'),
    binding_id BLOB NOT NULL CHECK (length(binding_id) = 16),
    enc_id BLOB NOT NULL UNIQUE CHECK (length(enc_id) = 16),
    key_id INTEGER NOT NULL CHECK (key_id >= 0),
    plaintext_size INTEGER NOT NULL CHECK (plaintext_size >= 0),
    cipher_bytes INTEGER NOT NULL CHECK (cipher_bytes >= 0),
    charge_bytes INTEGER NOT NULL CHECK (charge_bytes >= 0),
    sha256 TEXT CHECK (sha256 IS NULL OR length(sha256) = 64),
    state TEXT NOT NULL CHECK (state IN ('reserved', 'writing', 'durable', 'published', 'tombstoned', 'reclaim_pending', 'reclaimed', 'failed', 'quarantine')),
    final_path TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    published_at_ms INTEGER,
    tombstoned_at_ms INTEGER,
    reclaimed_at_ms INTEGER
) STRICT;

CREATE INDEX idx_storage_objects_state ON storage_objects(scope, state);

CREATE TABLE storage_intents (
    id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL REFERENCES storage_objects(id),
    kind TEXT NOT NULL CHECK (kind IN ('write', 'publish', 'delete', 'reencrypt')),
    state TEXT NOT NULL CHECK (state IN ('reserved', 'writing', 'durable', 'published', 'failed', 'recovery_pending', 'cancelled')),
    reservation_id TEXT,
    temp_path TEXT,
    final_path TEXT,
    error_code TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE INDEX idx_storage_intents_state ON storage_intents(state);
CREATE INDEX idx_storage_intents_object ON storage_intents(object_id);

CREATE TABLE encryption_attempts (
    enc_id BLOB PRIMARY KEY CHECK (length(enc_id) = 16),
    scope INTEGER NOT NULL CHECK (scope BETWEEN 1 AND 5),
    key_id INTEGER NOT NULL CHECK (key_id >= 0),
    object_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('started', 'completed', 'failed')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    completed_at_ms INTEGER
) STRICT;

CREATE TABLE leases (
    id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL REFERENCES storage_objects(id),
    state TEXT NOT NULL CHECK (state IN ('active', 'released')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    released_at_ms INTEGER
) STRICT;

CREATE INDEX idx_leases_object_state ON leases(object_id, state);

CREATE TABLE storage_debts (
    id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('unlink_failed', 'fsync_failed', 'orphan')),
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    resolved_at_ms INTEGER
) STRICT;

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
