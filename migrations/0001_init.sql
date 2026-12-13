CREATE TABLE api_tokens (
  id         TEXT PRIMARY KEY NOT NULL,
  token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^a-f0-9]*'),
  can_write  INTEGER NOT NULL CHECK (can_write IN (0, 1))
);

CREATE TABLE secrets (
  name        TEXT PRIMARY KEY NOT NULL CHECK (length(name) BETWEEN 1 AND 128 AND name NOT GLOB '*[^A-Za-z0-9_./-]*'),
  version     INTEGER NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
  ciphertext  BLOB,
  iv          BLOB,
  description TEXT,
  updated_at  TEXT NOT NULL,
  CHECK (
    (ciphertext IS NULL AND iv IS NULL AND description IS NULL)
    OR (ciphertext IS NOT NULL AND iv IS NOT NULL AND length(iv) = 12 AND length(ciphertext) BETWEEN 16 AND 65552)
  )
);

CREATE TABLE audit_log (
  id          INTEGER PRIMARY KEY,
  token_id    TEXT NOT NULL,
  action      TEXT NOT NULL CHECK (action IN ('list','read','create','update','delete')),
  secret_name TEXT,
  ip          TEXT,
  created_at  TEXT NOT NULL,
  CHECK ((action = 'list' AND secret_name IS NULL) OR (action != 'list' AND secret_name IS NOT NULL))
);
CREATE INDEX audit_log_by_time ON audit_log(created_at DESC, id DESC);
