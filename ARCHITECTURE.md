# Vaults architecture

This document describes the current TypeScript implementation. The [README](README.md) covers installation and operator commands; the [OpenAPI document](public/openapi.json) describes the HTTP contract.

## Components and routing

```mermaid
flowchart LR
  Client["Browser / CLI"] -->|"HTTPS"| Edge["Cloudflare Workers entry point"]
  Edge -->|"/ and /openapi.json"| Docs["Same-origin Swagger static assets"]
  Edge -->|"/health and /v1/*"| Worker["Vaults Worker, TypeScript"]
  Worker -->|"Web Crypto: encrypt, decrypt, SHA-256"| Crypto["Workers Web Crypto"]
  Key["Worker secret: MASTER_KEY"] --> Worker
  Worker -->|"DB binding; bound SQL and transactional batches"| D1[("D1: secrets, api_tokens, audit_log")]
  Operator["Vault operator"] -->|"Wrangler: register token hash, run migrations"| D1
  Operator -->|"Wrangler: set key"| Key
```

- [`wrangler.toml`](wrangler.toml) selects the Worker and D1 binding, mounts `public/`, and sends `/health` and `/v1/*` to the Worker before static assets.
- [`src/index.ts`](src/index.ts) owns route dispatch, input limits, Bearer verification, authorization, D1 queries, auditing, and HTTP responses.
- [`src/crypto.ts`](src/crypto.ts) wraps Web Crypto. No external encryption service or library receives plaintext.
- [`migrations/0001_init.sql`](migrations/0001_init.sql) defines the legacy schema. [`0002_audit_v2.sql`](migrations/0002_audit_v2.sql) preserves historical audit IDs and extends the table. [`0003_tokens_and_keys.sql`](migrations/0003_tokens_and_keys.sql) adds nullable token metadata, an empty prefix by default, and the `k1` key marker. [`0004_secret_types.sql`](migrations/0004_secret_types.sql) adds classification without changing encrypted data. The migrations preserve ciphertext, IVs, versions, names, token hashes, and AAD. Wrangler maintains a separate migration ledger.
- [`public/`](public/) contains vendored Swagger UI, its initializer, the OpenAPI specification, and static security headers. Swagger and the API share an origin. Browser requests are restricted to that origin and known API/docs paths; there is no CDN script or external validation request.
- [`scripts/`](scripts/) contains token tooling and isolated D1/Worker smoke tests.

`/health` tests Worker liveness only. It does not prove that D1 is reachable, a token is registered, or ciphertext can be decrypted. The docs and health route do not require a token; every secret operation does.

## Data model

| Store | Contents | Security notes |
| --- | --- | --- |
| `secrets` | Name (primary key), version, ciphertext, IV, optional description, UTC update time, key ID marker, secret type | Only the value is encrypted. An active record has non-null ciphertext; a deleted record retains its name, version and deletion timestamp but no ciphertext, IV, or description. |
| `api_tokens` | UUID (primary key), unique SHA-256 hash, `can_write` | Generated tokens contain 256 bits of randomness. The raw token is not stored. Tokens carry optional label and timestamps, plus a staged scope prefix. An active token with an empty prefix can read all secrets. |
| `audit_log` | Monotonic event ID, nullable token ID, action, optional secret name, IP and UTC timestamp, outcome, optional secret version and request ID | No keys, token hashes, headers, or values. Audit rows outlive token revocation. Audit data is not encrypted or tamper-evident. |
| Worker secret binding | `MASTER_KEY`: 32 random bytes encoded as standard Base64 | Stored separately from D1 and Git. The raw key is not returned by the API. |

Names are 1–128 characters drawn from ASCII letters, numbers, underscore, period, slash, and hyphen. Secret values and descriptions are validated as UTF-8; their limits are 64 KiB and 1 KiB respectively. The Worker also caps the streamed JSON body, allowing for JSON escape expansion.

## Request and write flows

### Authenticate and read

1. Parse the Bearer header. Compute SHA-256 of the presented token and look up its hash with a bound SQL parameter. Missing, unknown, expired, or revoked tokens return `401`. A non-empty staged prefix returns `403` until prefix checks are implemented. Timestamps use fixed-width ISO-8601 UTC text (milliseconds) and expiry comparisons bind the current time.
2. Listing selects metadata for active secrets, never values. The optional `type` filter matches an allowed classification using bound SQL. The metadata query and audit insert execute together in a D1 batch. A single-secret read retrieves the active row and records the access if the row exists.
3. For a single-secret read, import the master key and decrypt the value. A wrong key or corrupted record results in a generic `500`. The read event may already be in the audit log, because it records retrieval of the stored record, not successful decryption.
4. API responses use `Cache-Control: no-store`. The single-secret response contains plaintext; keep it out of browser screenshots, shared output, and logs.

### Create or update

```mermaid
sequenceDiagram
  participant Client
  participant Worker
  participant D1
  Client->>Worker: PUT with Bearer token and JSON
  Worker->>D1: Look up token hash and write permission
  Worker->>D1: Read previous version, state and description
  Note over Worker: Validate UTF-8 input, choose next version, encrypt value
  Worker->>D1: One batch: conditional audit insert and conditional mutation
  D1-->>Worker: Affected-row counts
  Note over Worker,D1: Retry with fresh version and IV if another writer won
  Worker-->>Client: 201 on creation or 200 on update
```

A valid read-only token receives `403` for writes. Each successful PUT increments the version. A bounded compare-and-swap loop guards the prior version and active/deleted state. The matching audit and data statements are submitted together, and the Worker checks that their affected-row counts agree. If retries are exhausted it returns a generic server error code (`write_conflict_retry`). This is internal concurrency control; there is no client-visible compare-and-swap or ETag.

Each write uses AES-256-GCM with a random 12-byte IV and a 128-bit authentication tag. Additional authenticated data is the UTF-8 string `name + "|" + version`. Binding the ciphertext to its name and version detects moving it between records or versions. It does not prevent a privileged database actor from restoring a complete older row with its original version and ciphertext, editing metadata, or deleting data. Omitted descriptions preserve the previous value on active records; an empty string clears it.

### Delete and audit

DELETE needs a write-enabled token. A transactional batch audits the operation and clears ciphertext, IV, and description for an existing active record. It returns `204`, or `404` if no active record exists. Recreating the name uses its next version, so it does not reuse the prior version. There is no API-visible value history. A delete does not guarantee erasure from backups, exports, or D1 recovery history.

The Worker emits `list`, `read`, `create`, `update`, and `delete` with the default `success` outcome. Event version and request ID fields, other outcomes, and token/auth actions are reserved in the schema for follow-up work. Missing/invalid credentials, rejected requests, and lookups with no active record are not audited here. Successful list and existing-record read requests still **write** audit rows (and update the audit index). Consider read traffic when estimating D1 write quota and storage growth.

The audit table blocks UPDATE and deletion of rows within 180 days with SQLite triggers. This protects against accidental changes, not privileged schema changes; no scheduled pruning or export runs. The rule compares canonical UTC timestamps.

## Trust boundaries and limitations

- HTTPS protects values and Bearer tokens in transit. The authenticated client and the running Worker see plaintext. An operator with authority to deploy Worker code is inside the trust boundary; this is not zero knowledge.
- A D1-only copy does not contain the master key or raw tokens. It does contain plaintext names, descriptions and audit fields, including IP addresses where available. Do not put secrets in names or descriptions; restrict access to the database, logs, and backups.
- A leaked Bearer token remains usable until revoked or expired. A valid write-enabled token with an empty prefix can read, update, and delete anything. Prefix authorization, access delegation, and end-user authentication are not yet available. The `k1` key marker does not enable key rotation.
- Swagger serves local assets, keeps authorization in page memory, disables external validation and hides generated command snippets. It is still an authorized client and displays secret read responses; use dummy data in screenshots or demos.
- No built-in rate limiting, pagination, automated audit retention, key rotation, historical version restore, high-availability SLA, or UI beyond Swagger. This version does not include a complete incident response or disaster recovery system.

## Deployment, recovery, and validation

See the [release and isolation plan](RELEASE.md) for migration ordering, promotion gates and the future named-vault boundary.

A deployment uses a Cloudflare Worker with a dedicated D1 binding. This repository is not connected to a live environment. Follow the [README](README.md#deploy-to-cloudflare) to provision your own resources. If you configure CI/CD, typecheck first, review migrations separately and use a dedicated deployment credential. Keep each installation bound to its own verified account, Worker and database. Do not confuse the application Bearer token with Cloudflare credentials.

Back up the master key outside the database and Git. Restoring D1 without the matching key does not recover plaintext. Worker rollback and D1 recovery are separate operations. Rolling back to a Worker without the new checks bypasses expiration, soft revocation, and staged-prefix rejection. Reconcile token revocations and audit history after any database restore; an older snapshot can resurrect a revoked token. Practise recovery using synthetic data before relying on it. Never replace a key in place while ciphertext still needs to be decrypted under that key.

Run `npm run typecheck` and `npm run test:local` for isolated HTTP tests covering routing, permissions, input limits, concurrency, auditing, and GCM record binding. After a deployment, check that Swagger and the spec load, `/health` returns `200`, unauthenticated API access returns `401`, and a disposable secret survives the authorized write/read/delete flow.
