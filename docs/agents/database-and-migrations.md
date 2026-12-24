# Database schema, migrations, and recovery

[Agent handbook](README.md) / [Architecture](architecture.md) / [Backup and recovery guide](../recovery.md)

Panoptes stores all operational, inventory, graph, audit, and spend-ledger state in **PostgreSQL 17**. Database integrity depends on an immutable forward-only migration ledger, strict role separation, hardened function search paths, and tested transactional recovery.

## Forward-only migration ledger (`public.schema_migrations`)

All SQL migrations live in `packages/db/migrations/` and are executed by `migrate()` in `packages/db/src/migrate.ts`:

1. **Append-only history:** NEVER edit, rename, reformat, or delete an existing committed migration file. Always add a new numbered forward `.sql` file after the current head.
2. **SHA-256 prefix verification:** Under `pg_advisory_xact_lock(hashtextextended('schema_migrations', 1))`, `migrate()` reads all `.sql` files in `"C"` collation order, computes each file's SHA-256 digest, and requires every already-applied row in `public.schema_migrations(name, sha256, applied_at)` to be an exact name-and-digest prefix of the release files. Any edited or reordered migration aborts immediately.
3. **Single-transaction upgrade:** All pending migrations execute inside one PostgreSQL transaction. A failure rolls back the entire upgrade cleanly without leaving partial schema drift.
4. **Zero caller SQL:** Only packaged migration files from `MIGRATIONS_DIR` are executed via `tx.unsafe(step.sql).simple()`. Never interpolate runtime variables or user data into migrations.
5. **Pure ASCII SQL:** Keep comments, identifiers, and check constraints strictly ASCII-only and free of proprietary or hardcoded org seed data (for example, `desktop_release_feeds` starts empty by default in OSS, `0071_investigation_diagnostics.sql` constrains `investigator_runs.failure_category` to a closed allowlist of sanitized diagnostic codes backed by `vocabulary.test.ts`, `0073_retired_resolution.sql` adds the distinct `'retired'` finding status/history transition with `capture_finding_history()` pinning `search_path = pg_catalog` plus the append-only `repo_retirement_runs` audit/idempotency ledger registered in `scripts/backup.mjs`, `0075_soc2_scoping_and_drills.sql` adds optional `service_id`, `evidence_owner_account_id`, `evidence_kind`, `reviewed_at`, `drill_outcome`, and `next_due_at` columns to `control_changes` plus the append-only `control_drills` table backed by `panoptes_app` `SELECT, INSERT` least-privilege grants and `scripts/backup.mjs`, `0078_formal_risk_exceptions.sql` extends `workflow_exceptions` with `compensating_controls`, `risk_owner_account_id`, revocation metadata, `renewed_from_id` lineage, `'revoked'` state, and a DB-enforced critical exception guard capping critical exceptions to human-initiated <= 30 days with required compensating controls while keeping `panoptes_app`/`panoptes_scanner` grants least-privilege, `0079_vex_statements.sql` adds `vex_statements` for strictly advisory inbound OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX statements with active deduplication, `panoptes_app` `SELECT, INSERT, UPDATE` grants without `DELETE`/`TRUNCATE`, zero `panoptes_scanner` privileges, and `scripts/backup.mjs` registration, `0080_ci_audit_policies.sql` adds `ci_gate_policies` and CI audit run metadata columns, and `0081_architecture_snapshots.sql` adds the append-only `architecture_snapshots` table with `(repo, branch, commit)` deduplication, `(repo, branch, captured_at desc, id desc)` changelog indexing, least-privilege `SELECT, INSERT` grants (no `UPDATE`/`DELETE`/`TRUNCATE`) for both `panoptes_app` and `panoptes_scanner`, and `scripts/backup.mjs` registration, and `0083_license_policies.sql` adds `license_policies` (one row per scope, unique on `lower(scope_target)`, with no default for the context or an action, so nothing is allowed that nobody chose), `license_ignore_rules` with a required expiry of at most 366 days, and `ci_gate_policies.fail_on_license_violation`, with `panoptes_app` `SELECT, INSERT, UPDATE` grants without `DELETE`/`TRUNCATE`, `panoptes_scanner` `SELECT` plus `UPDATE` on only the `hit_count`, `last_hit_at`, `last_evaluated_at` and `evaluated_on` columns, and `scripts/backup.mjs` registration).
6. **Startup retry and secret-safe diagnostics (`apps/api/src/migrate-runner.ts`, `error-tag.ts`):** `migrate-main.ts` supports optional `PANOPTES_MIGRATE_WAIT_SECONDS` (`0` to `300`, default `0`) to retry transient connection/startup errors (`ECONNREFUSED`, `EAI_AGAIN`, `ENOTFOUND`, `ETIMEDOUT`, `ECONNRESET`, SQLSTATE `57P03`) every 2 seconds while failing immediately on auth, privilege, TLS, or password errors, and logs only allowlisted static reasons, Node/TLS codes, and 5-character PostgreSQL SQLSTATEs (never DSNs, passwords, or SQL).

## Least-privilege database roles

Panoptes separates schema ownership from runtime service logins. `packages/db/src/runtime.ts` bootstraps runtime logins using **SCRAM-SHA-256** verifiers (`PBKDF2-HMAC-SHA256`, 4096 rounds, fresh 16-byte salt) so raw passwords never appear in SQL statements or PostgreSQL query logs.

Before enabling `LOGIN`, `initializeRole()` verifies in `pg_catalog.pg_roles` that the target role is NOT a superuser, has NO `CREATEDB`, `CREATEROLE`, `REPLICATION`, or `BYPASSRLS`, has NO role memberships, and is NOT the database owner.

| Role                                     | Service owner                                             | Allowed scope                                                                                                                   | Explicitly denied                                                                                                                                                                                                                                                                                                                                                 |
| ---------------------------------------- | --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Migration owner (`postgres` or DB owner) | `migrate` container / `pnpm backup` / `pnpm restore` only | DDL, migrations, grants, backup/restore                                                                                         | Never used by `apps/api`, `apps/worker`, or `apps/scanner` at runtime                                                                                                                                                                                                                                                                                             |
| `panoptes_app`                           | `apps/api` and admin CLI                                  | Application CRUD on operational tables and read/write capabilities                                                              | DDL, superuser ops, role creation, modifying `public.schema_migrations`                                                                                                                                                                                                                                                                                           |
| `panoptes_worker`                        | `apps/worker`                                             | Job queue leasing, provider checkpoints, alert delivery, retention, model ledger, server investigations                         | DDL, issuing interactive sign-in links, modifying `public.schema_migrations`                                                                                                                                                                                                                                                                                      |
| `panoptes_scanner`                       | `apps/scanner`                                            | Watched repos/domains, inventory receipts (`scanner` channel), findings, graph/chains, CIEM/DSPM, scan queue, monitor snapshots | **Zero privileges** (`SELECT`/`INSERT`/`UPDATE`/`DELETE` all revoked) on `accounts`, `account_passwords`, `account_passkeys`, `webauthn_challenges`, `oidc_settings`, `oidc_client_secrets`, `sessions`, `signin_links`, `api_tokens`, `model_provider_secrets`, `alert_sink_secrets`, `finding_remediation_briefs`, `repo_retirement_runs`, and `vex_statements` |

Whenever a new migration creates a table, sequence, view, or function:

- Explicitly grant ONLY the minimum privileges required to `panoptes_app`, `panoptes_worker`, and (only if needed by scanning) `panoptes_scanner`.
- Explicitly `REVOKE ALL ON ... FROM PUBLIC`.
- Add a role-privilege assertion in `packages/db/src/contract.test.ts` (and `scanner.test.ts` for sensitive tables) proving `panoptes_scanner` cannot read or write auth/secret tables.

## Hardening SQL functions (`search_path = pg_catalog`)

Every SQL function, trigger function, and especially any `SECURITY DEFINER` routine created in a migration MUST:

1. Pin `SET search_path = pg_catalog` (or `SET search_path = pg_catalog, public` only when strictly required, while schema-qualifying every table and operator reference such as `public.findings` and `pg_catalog.now()`).
2. Avoid dynamic `EXECUTE` with unquoted string concatenation; use `pg_catalog.format('%I', ...)` if identifiers are ever dynamic.
3. Explicitly revoke `EXECUTE` from `PUBLIC` and grant `EXECUTE` only to the exact runtime role(s) that invoke it.
4. Preserve deterministic trigger pausing semantics used by `scripts/restore.mjs` so backup restores do not duplicate notifications, audit rows, or history entries.

## Isolated PostgreSQL testing patterns

Never run database tests against a shared or production database. Default Compose deployments (`compose.yaml` and `docker-compose.yml`) keep PostgreSQL internal on `db:5432` with no published host port; for host-side database tests, layer `compose.db-loopback.yaml` with an isolated `COMPOSE_PROJECT_NAME` and dedicated loopback port (`docker compose -f compose.yaml -f compose.db-loopback.yaml up -d --wait db`), and tear down with `docker compose down -v`:

- **Template cloning (`packages/db/src/testing.ts`, `template.test.ts`):** Tests initialize a migrated template database once and clone disposable per-test databases from it (`CREATE DATABASE ... TEMPLATE ...`) so suites stay fast and completely isolated.
- **Connection cleanup assertions:** Always close test pools (`sql.end()`) cleanly; `template.test.ts` explicitly asserts zero stray clients remain connected to the template database.
- **Real role execution:** Test capability handlers using the actual `panoptes_app`, `panoptes_worker`, and `panoptes_scanner` roles -- never exclusively as `postgres`, which silently bypasses missing grants and RLS/permission errors!
- **Fresh install and upgrade verification:** Prove both fresh `0001..HEAD` replay from `template0` AND incremental upgrade from the previous release schema.
- **Statistics-cold queries:** When adding filtered search indexes (such as `findings.groups` / `findings.search`), test immediately after bulk insertion before `ANALYZE` runs to catch bad query plans early.

## Backup, restore, and recovery drills

Panoptes ships transactional logical archive tools in `scripts/backup.mjs` and `scripts/restore.mjs`:

- **Snapshot consistency (`pnpm backup`):** Exports data inside one `BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY` transaction, compresses via gzip to a `0600` file (directories `0700`), publishes atomically, and refuses to overwrite existing archives.
- **Deliberate exclusions:** Backups preserve `account_passwords` (scrypt hashes) and `account_passkeys` (SPKI public keys) so restored local desks retain sign-in credentials, and NEVER include `webauthn_challenges`, `oidc_settings`, `oidc_client_secrets`, `model_provider_secrets`, `alert_sink_secrets`, `model_settings` enablement/caps/hold releases, active browser `sessions`, `signin_links`, API token hashes, ephemeral plain-language search queries, or host `.env`/secret files.
- **Side-by-side atomic restore (`pnpm restore <archive> <new_db_name>`):** Rejects existing target database names and reserved prefixes (`postgres`, `template0`, `template1`, `pg_*`, `desk_stage_*`), builds from `template0`, verifies every migration name and SHA-256 digest, pauses duplicating application triggers during row import, re-enables triggers before commit, and renames atomically only on full success.
- **Automated recovery verification:** Run the full disposable recovery drill whenever modifying migrations, triggers, roles, or backup/restore scripts:

```sh
PANOPTES_TEST_RECOVERY=1 pnpm exec vitest run scripts/recovery.test.ts
```

## When to update this guide

Update `docs/agents/database-and-migrations.md` and [docs/recovery.md](../recovery.md) in the same PR whenever you add a database role, change migration ledger behavior, alter backup exclusions, add security-sensitive tables requiring `panoptes_scanner` denial tests, or modify trigger/restore behavior.
