# Local tooling

Generate hash-only token registrations and run the local D1 smoke checks.

The smoke test initializes schema 0001 with synthetic legacy data, applies the
later migrations, and then checks the Worker over HTTP. It also runs a second local
installation with a different database, key and token set to rehearse environment
isolation. To also verify the
previous Worker binary with the migrated schema, set `KEY_VAULT_LEGACY_SRC`
to the old checkout's absolute `src/` path. The script copies that source into
the disposable test directory; it never starts the other checkout directly.
