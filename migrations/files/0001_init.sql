-- files.db initial schema (DEV-01). Business tables (uploads/jobs/files) are
-- intentionally deferred to the next stage; only settings + the local quota
-- ledger are created here.

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE TABLE quota (
    scope TEXT PRIMARY KEY,
    quota_bytes INTEGER NOT NULL CHECK (quota_bytes >= 0),
    used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    reserved_bytes INTEGER NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0),
    CHECK (scope = 'files'),
    CHECK (used_bytes + reserved_bytes <= quota_bytes)
) STRICT;

INSERT INTO quota (scope, quota_bytes, used_bytes, reserved_bytes, updated_at_ms)
VALUES ('files', 6000000000, 0, 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);

INSERT INTO settings (key, value, updated_at_ms) VALUES
    ('schema.name', 'files-db', CAST(strftime('%s', 'now') AS INTEGER) * 1000),
    ('schema.semantic_mode', 'B', CAST(strftime('%s', 'now') AS INTEGER) * 1000),
    ('product.version', '0.1.0', CAST(strftime('%s', 'now') AS INTEGER) * 1000);
