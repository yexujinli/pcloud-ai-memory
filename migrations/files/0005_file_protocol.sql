-- DEV-03 forward migration: uploads, chunks, jobs, files, idempotency, cleanup.
-- Does not modify 0001-0004. Existing DEV-02 rows are preserved.

ALTER TABLE reservations ADD COLUMN parent_id TEXT;

CREATE TABLE uploads (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    owner_epoch INTEGER NOT NULL CHECK (owner_epoch >= 0),
    name TEXT NOT NULL,
    name_key TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size >= 0 AND size <= 2000000000),
    sha256_declared TEXT CHECK (sha256_declared IS NULL OR length(sha256_declared) = 64),
    chunk_size INTEGER NOT NULL CHECK (chunk_size IN (262144, 524288, 1048576, 2097152, 4194304)),
    total_chunks INTEGER NOT NULL CHECK (total_chunks >= 0),
    collision_action TEXT CHECK (collision_action IS NULL OR collision_action IN ('keep_both', 'replace')),
    replace_file_id TEXT,
    replace_version INTEGER,
    state TEXT NOT NULL CHECK (state IN (
        'active','finalizing','prepared','committed','cancelling','cancelled',
        'expiring','expired','failed','recovery_pending')),
    peak_bytes INTEGER NOT NULL CHECK (peak_bytes >= 0),
    reservation_id TEXT NOT NULL,
    output_reservation_id TEXT,
    output_object_id TEXT,
    job_id TEXT,
    file_id TEXT,
    sha256_actual TEXT CHECK (sha256_actual IS NULL OR length(sha256_actual) = 64),
    error_code TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    last_effective_activity_at_ms INTEGER NOT NULL CHECK (last_effective_activity_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE INDEX idx_uploads_state_expires ON uploads(state, expires_at_ms);
CREATE INDEX idx_uploads_owner ON uploads(owner_id, created_at_ms);

CREATE TABLE chunks (
    upload_id TEXT NOT NULL REFERENCES uploads(id),
    idx INTEGER NOT NULL CHECK (idx >= 0),
    plaintext_len INTEGER NOT NULL CHECK (plaintext_len >= 0),
    cipher_bytes INTEGER NOT NULL CHECK (cipher_bytes >= 0),
    charge_bytes INTEGER NOT NULL CHECK (charge_bytes >= 0),
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    binding_id BLOB NOT NULL CHECK (length(binding_id) = 16),
    enc_id BLOB NOT NULL UNIQUE CHECK (length(enc_id) = 16),
    key_id INTEGER NOT NULL CHECK (key_id >= 0),
    path TEXT NOT NULL,
    reservation_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('writing','stored','deleting','deleted','failed')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0),
    PRIMARY KEY (upload_id, idx)
) STRICT;

CREATE INDEX idx_chunks_state ON chunks(state);

CREATE TABLE jobs (
    id TEXT PRIMARY KEY,
    upload_id TEXT NOT NULL REFERENCES uploads(id),
    owner_id TEXT NOT NULL,
    owner_epoch INTEGER NOT NULL CHECK (owner_epoch >= 0),
    state TEXT NOT NULL CHECK (state IN (
        'queued','running','prepared','committing','committed','failed','cancelled','expired')),
    progress_bytes INTEGER NOT NULL DEFAULT 0 CHECK (progress_bytes >= 0),
    total_bytes INTEGER NOT NULL CHECK (total_bytes >= 0),
    file_id TEXT,
    sha256 TEXT CHECK (sha256 IS NULL OR length(sha256) = 64),
    error_code TEXT,
    lease_instance TEXT,
    lease_pid INTEGER,
    lease_deadline_ms INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0),
    finished_at_ms INTEGER
) STRICT;

CREATE INDEX idx_jobs_state ON jobs(state, created_at_ms);
CREATE UNIQUE INDEX idx_jobs_upload ON jobs(upload_id);

CREATE TABLE files (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    name_key TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    size INTEGER NOT NULL CHECK (size >= 0),
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    is_special INTEGER NOT NULL DEFAULT 0 CHECK (is_special IN (0,1)),
    state TEXT NOT NULL CHECK (state IN ('visible','tombstoned','expired','deleted')),
    storage_object_id TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    committed_at_ms INTEGER NOT NULL CHECK (committed_at_ms >= 0),
    expire_at_ms INTEGER,
    tombstoned_at_ms INTEGER,
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE INDEX idx_files_owner_state ON files(owner_id, state, committed_at_ms);
CREATE INDEX idx_files_name ON files(owner_id, name_key, state);

CREATE TABLE file_idempotency (
    scope_key TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL,
    method TEXT NOT NULL,
    target TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('completed','failed','expired')),
    status INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms >= 0)
) STRICT;

CREATE INDEX idx_file_idempotency_created ON file_idempotency(created_at_ms);

CREATE TABLE file_cleanup (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('delete','expire','chunk','upload')),
    file_id TEXT,
    upload_id TEXT,
    object_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending','running','done','failed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    error_code TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE INDEX idx_file_cleanup_state ON file_cleanup(state, created_at_ms);
