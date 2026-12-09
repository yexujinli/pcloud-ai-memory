-- DEV-04B: real credential, server-side sessions, login challenges and
-- Turnstile replay records. Authentication rows stay in files.db so session
-- revocation and file publication share the same serial executor.
CREATE TABLE auth_credentials (
    owner_id TEXT PRIMARY KEY CHECK (length(owner_id) BETWEEN 1 AND 64),
    password_hash TEXT NOT NULL CHECK (length(password_hash) BETWEEN 32 AND 2048),
    password_version INTEGER NOT NULL CHECK (password_version >= 1),
    initialized_at_ms INTEGER NOT NULL CHECK (initialized_at_ms >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

CREATE TABLE auth_sessions (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 64),
    owner_id TEXT NOT NULL CHECK (length(owner_id) BETWEEN 1 AND 64),
    token_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
    csrf_sha256 TEXT NOT NULL CHECK (length(csrf_sha256) = 64),
    epoch INTEGER NOT NULL UNIQUE CHECK (epoch >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms >= created_at_ms),
    revoked_at_ms INTEGER,
    password_version INTEGER NOT NULL CHECK (password_version >= 1),
    reauth_at_ms INTEGER,
    source_hash TEXT NOT NULL CHECK (length(source_hash) = 64)
) STRICT;

CREATE INDEX auth_sessions_owner ON auth_sessions(owner_id, expires_at_ms);
CREATE INDEX auth_sessions_epoch ON auth_sessions(epoch);

CREATE TABLE auth_challenges (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 64),
    nonce_sha256 TEXT NOT NULL CHECK (length(nonce_sha256) = 64),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms >= created_at_ms),
    used_at_ms INTEGER,
    source_hash TEXT NOT NULL CHECK (length(source_hash) = 64)
) STRICT;

CREATE INDEX auth_challenges_expiry ON auth_challenges(expires_at_ms);

CREATE TABLE turnstile_tokens (
    token_sha256 TEXT PRIMARY KEY CHECK (length(token_sha256) = 64),
    challenge_id TEXT NOT NULL,
    consumed_at_ms INTEGER NOT NULL CHECK (consumed_at_ms >= 0)
) STRICT;
