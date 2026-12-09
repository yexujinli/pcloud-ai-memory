-- DEV-04A: authorization epochs for publish/revoke serialization.
CREATE TABLE authorization_epochs (
    owner_id TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    revoked_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    PRIMARY KEY (owner_id, epoch)
) STRICT;
