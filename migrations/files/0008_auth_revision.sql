-- DEV-04B revision: global credential/authorization generation, per-session
-- CSRF token ring, and per-session generation binding.
CREATE TABLE auth_state (
    owner_id TEXT PRIMARY KEY CHECK (length(owner_id) BETWEEN 1 AND 64),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
) STRICT;

INSERT INTO auth_state (owner_id, generation, updated_at_ms)
SELECT owner_id, 1, initialized_at_ms FROM auth_credentials;

ALTER TABLE auth_sessions ADD COLUMN generation INTEGER NOT NULL DEFAULT 1;

CREATE TABLE auth_csrf_tokens (
    session_id TEXT NOT NULL,
    token_sha256 TEXT NOT NULL CHECK (length(token_sha256) = 64),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    PRIMARY KEY (session_id, token_sha256)
) STRICT;

INSERT OR IGNORE INTO auth_csrf_tokens (session_id, token_sha256, created_at_ms)
SELECT id, csrf_sha256, created_at_ms FROM auth_sessions;
