# Vaults release and isolation plan

## Compatible release

The release upgrades the v0.1 schema in place. Apply migrations in ledger order:

1. `0002_audit_v2.sql`: preserve audit IDs and add metadata and retention guards.
2. `0003_tokens_and_keys.sql`: add token lifecycle fields and a key identifier marker.
3. `0004_secret_types.sql`: add the classification field with the legacy default `generic`.

This release replaces the experimental vault-scoping branch; do not apply its table-replacement migration. Installations that manually applied an experimental migration such as `0002_secret_types.sql` must reconcile their schema and migration ledger against a test copy before upgrading. The standard upgrade starts from v0.1 or the tested audit/token schema. Never rerun an already applied migration under another filename.

Existing `/v1/secrets` paths, names, ciphertext, IV, version and key are preserved. The API adds an optional write field and an extra read/list metadata field. Strict JSON consumers that reject unknown properties should be verified before rollout. A staged prefix is not active; the new Worker rejects the token rather than grant full access.

### Promotion checklist

- Test the versioned source tree and record the exact commit to promote. In staging, use a separate Worker, D1 database, master key, token set and narrowly scoped deployment credential. Confirm a staging token cannot authenticate in production and vice versa using disposable credentials. Do not copy real production data or keys to staging.
- Rehearse with synthetic v0.1 ciphertext, tombstones, tokens and audit events. Compare ciphertext and versions before and after migration, exercise authenticated read/write/delete with a pre-upgrade token, and verify that revoked and expired tokens fail. `/health` alone is not a promotion check.
- Confirm the private repository, Cloudflare account, Worker and D1 binding before updating the production branch. Preserve its deployment configuration. Check whether merging the branch automatically runs migrations and deploys. Keep the current master key and record a D1 recovery point before production changes.
- Upgrade the schema before switching traffic. Do not rely on soft revocation or expiry while an older Worker can still serve traffic. Treat compatible schema and compatible authorization behavior as separate guarantees; prefer roll-forward to a build that enforces the same access policy. Recovery may resurrect revoked tokens, so reconcile them before reopening service.

## Future vault identifiers

Use an immutable vault ID for identity; a mutable display name is not an authorization boundary. Keep the legacy API on the default vault. Design token authorization, audit attribution, backups and routing together, and test equal record names across vaults.

The preferred trust boundary is a separate Worker, D1 database and key for production. Use the same source with explicit per-environment bindings. Only place mutually trusted teams on shared resources. If future named vaults allow identical names under a shared deployment, do not rely only on a composite SQL key for cryptographic separation. Prefer independent storage and key boundaries for vaults that need independent trust. Any design for co-resident vaults must resolve cryptographic identity without changing the existing ciphertext format or legacy AAD; that work is not part of this release.

Before splitting additional databases, measure rows read/written per request, audit size, database contention, and p95 latency by operation. A successful read/list currently writes audit data; replicas do not remove that primary write. Add cursor pagination before relying on large lists. Future audit export/retention, historical versions and key rotation require separate design and rollout. Workers and databases in the same account still share applicable account quotas.
