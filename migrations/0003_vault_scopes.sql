-- Apply during a maintenance window. Older Workers intentionally fail closed
-- once the old token and secret table names are removed.
CREATE TABLE vaults (
  id TEXT PRIMARY KEY NOT NULL CHECK (
    length(id) BETWEEN 1 AND 32 AND id GLOB '[a-z0-9]*'
    AND id NOT GLOB '*[^a-z0-9_-]*'
  )
);
INSERT INTO vaults (id) VALUES ('default');

CREATE TABLE vault_tokens (
  id         TEXT PRIMARY KEY NOT NULL,
  token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^a-f0-9]*'),
  can_write  INTEGER NOT NULL CHECK (can_write IN (0, 1)),
  vault_id   TEXT NOT NULL REFERENCES vaults(id)
);
INSERT INTO vault_tokens (id, token_hash, can_write, vault_id)
  SELECT id, token_hash, can_write, 'default' FROM api_tokens;

CREATE TABLE vault_secrets (
  vault_id    TEXT NOT NULL REFERENCES vaults(id),
  name        TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128 AND name NOT GLOB '*[^A-Za-z0-9_./-]*'),
  version     INTEGER NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
  ciphertext  BLOB,
  iv          BLOB,
  description TEXT,
  updated_at  TEXT NOT NULL,
  secret_type TEXT NOT NULL DEFAULT 'generic'
    CHECK (secret_type IN ('generic', 'api_key', 'access_token', 'app_password', 'database_credentials', 'encryption_key')),
  PRIMARY KEY (vault_id, name),
  CHECK (
    (ciphertext IS NULL AND iv IS NULL AND description IS NULL)
    OR (ciphertext IS NOT NULL AND iv IS NOT NULL AND length(iv) = 12 AND length(ciphertext) BETWEEN 16 AND 65552)
  )
);
INSERT INTO vault_secrets (vault_id, name, version, ciphertext, iv, description, updated_at, secret_type)
  SELECT 'default', name, version, ciphertext, iv, description, updated_at, secret_type FROM secrets;

-- Historical audit rows remain accessible to operators and belong to default.
ALTER TABLE audit_log ADD COLUMN vault_id TEXT NOT NULL DEFAULT 'default';
DROP TABLE secrets;
DROP TABLE api_tokens;
