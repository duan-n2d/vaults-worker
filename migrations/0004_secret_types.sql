-- Existing rows read as 'generic'. The ciphertext and version are unchanged.
ALTER TABLE secrets ADD COLUMN secret_type TEXT NOT NULL DEFAULT 'generic'
  CHECK (secret_type IN ('generic', 'api_key', 'access_token', 'app_password', 'database_credentials', 'encryption_key'));
