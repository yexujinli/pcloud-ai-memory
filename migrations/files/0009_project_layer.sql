-- CLOUD-01 M1: minimal private project layer on the existing files.db.
-- Additive only: no rewrite of 0001-0008, no change to transit files or auth.

CREATE TABLE projects (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    owner_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active','archived')),
    quota_scope TEXT NOT NULL DEFAULT 'files' CHECK (quota_scope IN ('files')),
    retention_days INTEGER CHECK (retention_days IS NULL OR retention_days BETWEEN 1 AND 3650),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE TABLE project_clients (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    project_id TEXT NOT NULL REFERENCES projects(id),
    label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
    scopes TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1 CHECK (generation >= 1),
    state TEXT NOT NULL CHECK (state IN ('active','revoked')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    revoked_at_ms INTEGER
) STRICT;

CREATE TABLE project_client_tokens (
    token_sha256 TEXT PRIMARY KEY CHECK (length(token_sha256) = 64),
    client_id TEXT NOT NULL REFERENCES project_clients(id),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms >= created_at_ms),
    revoked_at_ms INTEGER
) STRICT;

CREATE TABLE project_files (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    project_id TEXT NOT NULL REFERENCES projects(id),
    path TEXT NOT NULL,
    path_key TEXT NOT NULL,
    media_type TEXT,
    state TEXT NOT NULL CHECK (state IN ('visible','deleted')),
    current_version INTEGER,
    current_version_id TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0),
    UNIQUE (project_id, path_key)
) STRICT;

CREATE TABLE project_versions (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    project_id TEXT NOT NULL,
    file_id TEXT NOT NULL REFERENCES project_files(id),
    version INTEGER NOT NULL CHECK (version >= 1),
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    size INTEGER NOT NULL CHECK (size >= 0),
    charge_bytes INTEGER NOT NULL CHECK (charge_bytes >= 0),
    base_version INTEGER,
    storage_path TEXT NOT NULL,
    binding_id BLOB NOT NULL CHECK (length(binding_id) = 16),
    enc_id BLOB NOT NULL CHECK (length(enc_id) = 16),
    key_id INTEGER NOT NULL CHECK (key_id >= 0),
    source_client_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('published')),
    published_at_ms INTEGER NOT NULL CHECK (published_at_ms >= 0),
    UNIQUE (file_id, version)
) STRICT;

CREATE TABLE project_events (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    project_id TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK (seq >= 1),
    type TEXT NOT NULL CHECK (type IN ('file.published','file.deleted')),
    file_id TEXT,
    version_id TEXT,
    path TEXT,
    version INTEGER,
    size INTEGER,
    sha256 TEXT,
    source_client_id TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    UNIQUE (project_id, seq)
) STRICT;

CREATE INDEX idx_project_events_project ON project_events(project_id, seq);

CREATE TABLE project_receipts (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    project_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('received','downloaded','context_prepared','processed','failed')),
    error_code TEXT,
    at_ms INTEGER NOT NULL CHECK (at_ms >= 0),
    UNIQUE (client_id, event_id, status)
) STRICT;

CREATE TABLE project_publish_intents (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    project_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_sha256 TEXT NOT NULL CHECK (length(request_sha256) = 64),
    path TEXT NOT NULL,
    path_key TEXT NOT NULL,
    file_id TEXT,
    version_id TEXT,
    version INTEGER,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    size INTEGER NOT NULL CHECK (size >= 0),
    charge_bytes INTEGER NOT NULL CHECK (charge_bytes >= 0),
    storage_path TEXT,
    state TEXT NOT NULL CHECK (state IN ('prepared','committed','aborted')),
    result_json TEXT,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE UNIQUE INDEX ux_project_intent ON project_publish_intents(client_id, idempotency_key);

INSERT INTO settings (key, value, updated_at_ms) VALUES
    ('schema.cloud01', 'project-layer-v1', CAST(strftime('%s', 'now') AS INTEGER) * 1000);
