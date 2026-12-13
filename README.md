# Vaults

Vaults is a self-hosted secret store for Cloudflare Workers and D1. It encrypts secret values before storing them and exposes a small Bearer-authenticated REST API with one-vault-per-token access. Swagger UI runs on the same origin as the API.

[Architecture](ARCHITECTURE.md) · [OpenAPI specification](public/openapi.json) · [Apache-2.0 license](LICENSE)

This repository does not include a hosted vault. The bundled Swagger console is available locally or on an instance you deploy.

Vaults v0.1 is intended for small, trusted deployments. It is not a zero-knowledge password manager or a multi-tenant service. Read the [security boundaries and limitations](ARCHITECTURE.md#trust-boundaries-and-limitations) before storing real credentials.

## Run locally

Requires Node.js 22+, npm, and Bash with curl (WSL or Git Bash on Windows). The example below uses OpenSSL to generate a disposable local key.

```bash
npm ci
npm run typecheck
npm run migrate:local
(umask 077; printf 'MASTER_KEY=%s\n' "$(openssl rand -base64 32)" > .dev.vars)
npm run token -- --local --write
```

Run the **separate hash registration command** printed by the token script. The script does not insert a database row by itself. Keep the original token private. Without `--write`, the generated token is read-only. Then run `npm run dev` and open <http://127.0.0.1:8787/>.

Keep `--local` on local database commands. Do not commit `.dev.vars` or use the local key in production. `npm run test:local` creates its own temporary database and credentials. If Wrangler cannot enumerate network interfaces in your environment, use `KEY_VAULT_MINIFLARE=1 npm run test:local`.

## Deploy to Cloudflare

1. Run `npm ci` and `npx wrangler login`. Confirm the intended account with `npx wrangler whoami`. With multiple accounts, pin your target with `CLOUDFLARE_ACCOUNT_ID` (PowerShell: `$env:CLOUDFLARE_ACCOUNT_ID = '<your-account-id>'`). If the account does not appear in `whoami`, reauthenticate before running any write commands.
2. Run `npx wrangler d1 create vaults` (or choose a unique name). Update `database_name` and replace the placeholder `database_id` in `wrangler.toml` with the new values. The checked-in UUID is for isolated local development only. If you already operate your own Vaults database, reuse that database rather than creating a duplicate.
3. For an existing instance, follow the [upgrade checklist](#upgrade-an-existing-instance). Otherwise apply migrations with `npm run migrate:remote`, then deploy with `npm run deploy`. On a first deployment, secret operations cannot read or write encrypted values until the key is configured.
4. **First initialization only:** generate a 32-byte key encoded as standard Base64. For example, run the command below locally and store the output in a secure backup outside Git and D1. Run `npx wrangler secret put MASTER_KEY` and paste that key at the prompt. On an existing Worker, use `npx wrangler secret list` to check for the key name without reading its value. Do not replace an existing key or accept an unexpected prompt to create another Worker.
5. Create and register a token as described below. Verify `GET /health`, authenticated `GET /v1/secrets`, and create/read/delete a disposable secret before storing real data.

```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
```

### Create, register, or revoke an API token

Run `npm run token` for a read-only token or `npm run token -- --write` for a token that can create, update, and delete secrets. Both commands default to the `default` vault. Use `--vault <id>` to issue a token for one named vault. Execute the complete `npx wrangler d1 execute DB --remote --command ...` line printed by the script to register the **hash**, not the original token. Check that Wrangler reports the **remote** database and a successful execution.

If copying the generated command loses its arguments, save just the generated SQL (without the surrounding shell quotes) to a temporary `register.sql`, then run `npx wrangler d1 execute DB --remote --file register.sql`. Delete that file afterward; do not commit it. A token starting with `kv_` belongs only in the client or a password manager. Do not share terminal transcripts or screenshots containing a key, token, or secret value.

To revoke a token, run the following SQL against the correct database using that token's UUID. Replace the angle-bracket placeholder with the actual ID. Confirm one row is returned. If a token was exposed, revoke it before issuing a replacement.

```sql
DELETE FROM vault_tokens WHERE id = '<token-id>' RETURNING id;
```

### Create named vaults

Vault IDs are lowercase, 1–32 characters, begin with an ASCII letter or digit, and may contain digits, underscores, or hyphens after the first character. Operators manage vault registration via D1; there is no API for creating, renaming, or deleting vaults. Example with an isolated **local** database:

```bash
npx wrangler d1 execute DB --local --command "INSERT INTO vaults (id) VALUES ('dev'), ('prod') ON CONFLICT(id) DO NOTHING;"
npm run token -- --local --vault dev --write
```

Run the hash-registration command printed by the second line. A token cannot be registered for a vault that does not exist. Use a different token for `prod`; never reuse the local token or key for production. Operators may use equivalent `--remote` commands only after verifying the intended account and database. Vault IDs are used in authenticated encryption for named vaults; do not rename them directly in D1. For stronger isolation, deploy separate Workers and D1 databases with distinct master keys.

### Upgrade an existing instance

1. Confirm the Cloudflare account, Worker, and D1 ID. Record a D1 recovery point, keep the existing key backed up, and rehearse against a test copy before applying remote migrations. Review pending migrations and arrange a short maintenance window.
2. Apply `0002_secret_types.sql` and `0003_vault_scopes.sql` as needed using `npm run migrate:remote`, then deploy this Worker. The scope migration copies legacy tokens, secrets (including tombstones), and audit history into `default` without changing ciphertext, IVs, or versions. It removes the old secret and token tables. Old Worker builds intentionally stop serving authenticated data against the new schema.
3. With an existing token, verify `GET /v1/vault` reports `default`. Verify a known legacy secret, then use dummy data to test read/write/delete and cross-vault denial with distinct named-vault tokens. `/health` alone does not verify any of this.
4. If deployment fails after migration, prefer rolling forward. Do not roll back just the Worker or attempt to flatten scoped data into the old tables. A D1 restore is a separate recovery action and can undo data changes or token revocations since the restore point.

### Use Swagger

Open the Worker root URL. Select **Authorize**, enter the original Vaults token **without** the `Bearer` prefix, and use **Try it out → Execute**. Run `GET /v1/vault` to confirm the token's scope and permission, then use the scoped routes. Do not enter the master key. Swagger does not persist authorization across page reloads. Use synthetic values for UI tests; a successful single-secret read displays plaintext.

## API at a glance

| Method | Path | Result |
| --- | --- | --- |
| GET | `/health` | Liveness check; no token required |
| GET | `/v1/vault` | Show the token's own vault and write permission |
| GET | `/v1/vaults/{vault}/secrets` | List one named vault |
| GET, PUT, DELETE | `/v1/vaults/{vault}/secrets/{name}` | Read or change a secret in the named vault |
| GET | `/v1/secrets` | List metadata without secret values; optionally filter by `?type=api_key` |
| GET | `/v1/secrets/{name}` | Return metadata and the decrypted value |
| PUT | `/v1/secrets/{name}` | Create or update; requires a write-enabled token |
| DELETE | `/v1/secrets/{name}` | Remove the active secret; requires a write-enabled token |

All secret routes require `Authorization: Bearer <token>`. Legacy `/v1/secrets` routes are aliases for `default` only. A token for another vault receives `403` on those routes, even for a read. A successful PUT returns the name and version with status `201` for creation or `200` for an update. DELETE returns `204` for an active secret or `404` if none exists. Values are limited to 64 KiB after UTF-8 encoding; descriptions are limited to 1 KiB. Use `encodeURIComponent(name)` to encode a name with slashes as a single path segment. The two special names `.` and `..` must be sent as `%252E` and `%252E%252E` to avoid URL normalization.

### Secret types

Set the optional `type` field on PUT: `generic`, `api_key`, `access_token`,
`app_password`, `database_credentials`, or `encryption_key`. For example:
`{"value":"test-key","type":"api_key"}`. Reads and lists return `type` as metadata,
and `GET /v1/secrets?type=api_key` returns only matching secrets. The query is optional.

Existing records and newly created records without a type are `generic`.
Omitting `type` during an update preserves its current value. Unknown types
return `400`; a list filter must be supplied at most once. Classification
does not change encryption, token permissions, or the string value format.
Use `app_password` for service credentials, not as a personal password manager.
Do not store the Vaults master key inside Vaults.

For an existing deployment, follow the [upgrade checklist](#upgrade-an-existing-instance). No key rotation or re-encryption is needed.

### Smoke test with curl

Use a write-enabled token and a local or HTTPS origin. The sample creates, reads, and deletes a uniquely named secret with a dummy value. Run in Bash.

```bash
BASE=http://127.0.0.1:8787
read -rs -p 'Vault token: ' VAULT_TOKEN; printf '\n'
NAME=$(node -p 'encodeURIComponent("smoke/" + require("node:crypto").randomUUID())')
URL="$BASE/v1/secrets/$NAME"

curl -fsS "$BASE/health"
curl -fsS "$BASE/v1/secrets" -H "Authorization: Bearer $VAULT_TOKEN"
curl -fsS -X PUT "$URL" -H "Authorization: Bearer $VAULT_TOKEN" \
  -H 'Content-Type: application/json' -d '{"value":"example-only","description":"Smoke test"}'
curl -fsS "$URL" -H "Authorization: Bearer $VAULT_TOKEN"
curl -fsS -X DELETE "$URL" -H "Authorization: Bearer $VAULT_TOKEN"
unset VAULT_TOKEN
```

## License

The project is licensed under [Apache License 2.0](LICENSE). Vendored Swagger UI retains its [license](public/LICENSE), [notice](public/NOTICE), and [bundle notices](public/swagger-ui-bundle.js.LICENSE.txt).
