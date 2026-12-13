-- Legacy inserts list their columns; NULL and defaults preserve their behavior.
ALTER TABLE api_tokens ADD COLUMN name TEXT;
ALTER TABLE api_tokens ADD COLUMN created_at TEXT;
ALTER TABLE api_tokens ADD COLUMN expires_at TEXT;
ALTER TABLE api_tokens ADD COLUMN revoked_at TEXT;
ALTER TABLE api_tokens ADD COLUMN last_used_at TEXT;
ALTER TABLE api_tokens ADD COLUMN scope_prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE secrets ADD COLUMN key_id TEXT NOT NULL DEFAULT 'k1';
