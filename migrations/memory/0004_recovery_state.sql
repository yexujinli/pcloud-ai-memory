-- DEV-02 revision 0004: keep schema version aligned across both databases.
UPDATE settings SET value = 'storage-v2', updated_at_ms = CAST(strftime('%s', 'now') AS INTEGER) * 1000
WHERE key = 'schema.dev02';
