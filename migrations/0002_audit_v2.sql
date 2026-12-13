CREATE TABLE audit_log_v2 (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_id TEXT,
  action TEXT NOT NULL CHECK (action IN (
    'list', 'read', 'create', 'update', 'delete', 'token.create', 'token.revoke', 'auth.denied'
  )),
  secret_name TEXT,
  ip TEXT,
  created_at TEXT NOT NULL,
  outcome TEXT NOT NULL DEFAULT 'success' CHECK (outcome IN ('success', 'denied', 'not_found', 'error')),
  secret_version INTEGER,
  request_id TEXT,
  CHECK (action != 'list' OR secret_name IS NULL),
  CHECK (action NOT IN ('read', 'create', 'update', 'delete') OR secret_name IS NOT NULL)
);

INSERT INTO audit_log_v2 (id, token_id, action, secret_name, ip, created_at)
  SELECT id, token_id, action, secret_name, ip, created_at FROM audit_log;
DROP TABLE audit_log;
ALTER TABLE audit_log_v2 RENAME TO audit_log;
CREATE INDEX audit_log_by_time ON audit_log(created_at DESC, id DESC);

-- These triggers prevent accidental edits/deletions, not a security boundary.
-- Operators with schema privileges can still change or remove them.
CREATE TRIGGER audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log update is not allowed');
END;

CREATE TRIGGER audit_log_retention
BEFORE DELETE ON audit_log
WHEN OLD.created_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-180 days')
BEGIN
  SELECT RAISE(ABORT, 'audit_log row is within retention');
END;
