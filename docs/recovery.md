# Backup and recovery

[Documentation](./README.md) / [Configuration](./configuration.md) / [Operations runbook](./operations-runbook.md)

Run these commands from the project root on a trusted host with Node.js 24, pnpm and Docker Compose. They use the running PostgreSQL 19 or 17 `db` service in the selected Compose project. Verify the intended project with `docker compose ps -a` before you start. The [backup helper](../scripts/backup.mjs) reads the database name inside the running `db` service. Editing host URLs alone does not change its target. Keep a copy of the matching application release. Recovery checks the names and SHA-256 digests of all its migrations.

## Save a snapshot

Run `pnpm backup` for a timestamped `backups/desk-*.desk.gz` file. To choose the destination, use a new filename on a private filesystem that supports hard links.

```sh
pnpm backup "$HOME/desk-archives/before-upgrade.desk.gz"
```

New directories use mode `0700` and the file uses `0600` on POSIX. The command publishes the final name only after the database export and compression finish. It refuses to overwrite an existing file. Check permissions on any existing parent directories.

For any external access gateway (Tailscale Serve, reverse proxy forward-auth, Gateway JWT, or Cloudflare Access -- see [Universal access gateways](access-gateways.md)), follow [shared recovery](shared-access.md#recover-the-desk) as well. Use the release that created the archive to restore it. Upgrade that new database with a forward migration. All sessions and personal pairings need to be established again.

**The archive contains sensitive application data.** This includes account email addresses, investigation notes, historical drafts, audit events, case evidence, forensic preservation records, asset holds, ordered containment plans, endpoint credential-file metadata cases and events, provider activity, saved Dependabot records, finding links and any personal data still within retention. Gzip only compresses the file. Keep encrypted copies on separate protected storage, restrict access, set a backup expiry policy and test a restore regularly. The live retention job cannot remove data from existing backups. Restore only archives you trust. The gzip checksum detects accidental damage and provides no proof of origin.

Each backup uses a single read-only [repeatable read transaction](https://www.postgresql.org/docs/17/transaction-iso.html). Concurrent writes can advance sequence counters beyond the saved rows. The archive holds data only, with one encoded row per line and a 128 MiB limit per line. It preserves `account_passwords` (scrypt hashes), `account_passkeys` (WebAuthn public keys), and operational behavioral/WAF/EDR/SIEM records (`behavioral_profiles`, `behavioral_campaigns`, `behavioral_insights`, `finding_mitigations`, `remediation_followups`, `edr_sensors`, `edr_detections`, `siem_rollups_hourly`, `siem_iocs`, `siem_correlation_rules`) so local accounts retain sign-in access and teams keep triage, rule, IOC, and rollup state after recovery. It deliberately excludes ephemeral `webauthn_challenges`, live database OIDC configuration and state keys (`oidc_settings`, `oidc_client_secrets`), local ChatGPT storage, investigator preferences, browser sessions, sign-in links, token hashes, ephemeral plain-language search requests, the worker's notes on inventory changes still to review (after a restore it reviews every claimed vulnerability again), encrypted UI model provider keys (`model_provider_secrets`), encrypted alert sink credentials (`alert_sink_secrets`), raw high-volume partitioned telemetry streams (`edr_events`, `siem_events`, and all dynamically created daily UTC partitions matched via `pg_catalog.pg_inherits`), the [model provider](models.md) switch, caps, profiles and hold releases, and configuration files. The model spend ledger, investigation runs, and durable [red-team workflow](redteam.md) records are included. Ephemeral `redteam_request_slots` are deliberately excluded. A restored installation starts with model use off, the default caps and no stored UI provider keys, every profile with an anomaly in the restored ledger is held until an administrator releases it, and neither the provider key file nor `model_provider_secrets` is ever part of an archive. Keep your private installation settings separately secured. The [Mac reader](provider-sync.md) program, target list, launch service and inbox are outside the data archive. Leave them disconnected during recovery. Restored feeds are disabled with their leases cleared. Check the saved alerts and findings, then reconnect the reader only on the intended installation after confirming its project bindings. Never include a ChatGPT volume or local Codex settings in a recovery bundle.

Activity jobs, including `redteam.agent` handoffs, are restored as queued work. Restore marks interrupted agent runs failed and does not resume their model calls. Provider key files and encrypted UI provider keys are not archived; configure the recovery worker's credentials before enabling model agents again. Durable pending red-team model settlements replay the exact billing metadata before fallback reservation reconciliation and remain retryable; settlement retries do not send another model request.

## Unshipped red-team preview databases

Current red-team migrations `0101` through `0107` follow nightly's installed `0100` prefix. An unshipped preview database that applied the earlier `0092` red-team migration names does not have that release history. Stop the upgrade and preserve its database backup and matching preview checkout before planning a separate migration or rebuilding a disposable preview. Do not rename applied migrations or edit `schema_migrations` to bypass prefix verification; the normal upgrade path does not convert that preview history.

## Restore beside the current database

On an existing installation, leave `db` running. On a new host, install the matching release and its dependencies, then run `pnpm run setup` followed by `docker compose up -d --wait db`. Keep optional feeds and webhooks unset during a drill. Allow enough disk space for the original database, the expanded archive, a fresh database and its indexes.

Choose a **new database name never used by this Compose project**, including in a previous restore. Use up to 63 lowercase ASCII letters, digits or underscores, starting with a letter. The names `postgres`, `template0` and `template1` and prefixes `pg_` and `desk_stage_` are reserved.

```sh
pnpm restore "$HOME/desk-archives/before-upgrade.desk.gz" desk_recovered_01
```

The [restore helper](../scripts/restore.mjs) rejects an existing destination. It creates an empty temporary database from `template0`, applies the installed migrations, then imports the archive in a transaction with foreign keys and data constraints enabled. While restoring rows, it pauses application triggers that would duplicate notices, history or workflow updates. It re-enables them before committing and only then renames the database. The running services continue to use their current database.

If a restore fails, confirm that the archive is intact, the release matches and the destination is unused. The command attempts to remove only the temporary database it created. An interruption may leave a `desk_stage_` database or a private `.desk-*.part` file. Ask the database operator to verify ownership and confirm no restore is active before any cleanup. Keep the original database and volumes intact.

### Verify saved alerts offline

Before attaching the recovered worker, stop the Mac reader and move its generated `compose.override.yaml` aside in a private folder. If its settings are part of a custom override, disable only that worker mount and the two local lists. An empty `.env` alone will not disable an override. Do the same for direct provider settings and chat delivery. With the data service running, replace the example with the newly restored database name. Use the Compose database owner over the local socket and switch to the restricted application role inside a read-only transaction. On a fresh host that role cannot log in directly until the first startup.

```sh
docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U postgres -d desk_recovered_01 <<'SQL'
begin read only;
set local role panoptes_app;
select count(*) as saved, count(*) filter (where a.state='open') as open,
       count(*) filter (where a.missing) as missing,
       count(f.id) as linked,
       count(*) filter (where a.state='open' and f.id is null) as missing_links
from dependabot_alerts a left join findings f on f.id=a.finding_id;
select count(*) as active from provider_feeds where configured or lease_id is not null;
commit;
SQL
```

Compare the totals with the source snapshot. Both missing links and active feeds should be zero. Matching counts alone do not establish backup integrity. An unconfigured worker retires scopes and can hide historical alert lists until the right scopes are attached again. Keep the override disabled until the intended host, database and targets have been verified.

## Switch over deliberately

1. Choose a maintenance window. Stop new writes, pause drafts and stop any investigator terminals. Run `docker compose stop api worker`. A restore represents the snapshot time. Changes made since then remain only in the old database.
2. In the private `.env` file, set `PANOPTES_DB_NAME=desk_recovered_01` and change the final database path in **both** `DATABASE_URL` and `PANOPTES_APP_DATABASE_URL` to `/desk_recovered_01`. Preserve the Compose project name, database volume, hosts, ports and passwords. Check for shell overrides. Review optional [provider settings](providers.md) before starting the worker. To keep feeds paused during verification, clear their settings and any shell overrides first.
3. Validate the selected configuration privately. Recreate the database service with its new default name. `pnpm start` runs the migration service, prepares the shared application login and starts the API and worker.

```sh
docker compose config --quiet
docker compose up -d --wait db
pnpm start
docker compose ps -a
```

4. On a shared desk behind an external access gateway ([shared desk](shared-access.md) and [universal access gateways](access-gateways.md)), verify both allowlists, the origin, sign-in and the administrator role through your configured gateway. Verify MFA only where the organization requires it. Have each person sign in with their own account. Skip the link command.

   On a local desk only, issue a fresh one-time link using the email of an existing active administrator. Replace the examples and choose a new private output file. Open the link locally and discard the file after use.

```sh
pnpm admin:create --email owner@example.test --name "Desk owner" --out "$HOME/recovery.signin"
```

5. [Check service health](./operations-runbook.md#check-the-installation) and compare a known case, its alert evidence and a report with the snapshot. Confirm access for team members. Replace any necessary integration tokens and, on local desks only, sign-in links. To return to the original database, pause writes and repeat the switch using its original three settings. The two databases do not synchronize. Changing the target leaves the original database and its plan volume in place.

## Reconnect integrations

- Open **My draft usage** in your account menu. On a shared desk, [reconnect your own computer](shared-access.md#connect-a-computer) over the private connection with your chosen AI provider (`--provider openrouter|anthropic|openai|gemini|ollama|codex`). A local installation can also use **ChatGPT Codex (optional)** or configure server-side **Model providers** (`/models`). Check the account and usage limits before choosing **Enable drafts**. Each local Compose project and database name has a separate plan volume. Older volumes stay with their original names, so reusing one can bring back an old connection. Revoke any unwanted authorizations separately.
- Previous investigator runs retain their history through revoked placeholder records. A running draft becomes an interrupted attempt and its claimed item returns to the queue. Pair the local runner again and review its draft limits before resuming work.
- Provider leases clear, and the worker uses the settings on the recovery host. Check feed freshness after restart. [Discord delivery](inbox.md) starts disabled for all topics. Old queued deliveries are skipped, and those already in flight have an unknown outcome. Neither group is retried. Restored runtime detections create no new notices, but unanswered ones count toward the next [reminder](inbox.md#reminders-for-unanswered-work).
- Alert and ticketing sinks come back disabled and without their credentials. In **Integrations**, use **Edit** on each one to enter its credential and enable it, then **Send test alert**.
- [Jira ticketing policies](inbox.md#keep-jira-tickets-in-step-with-the-inventory) come back disabled and in preview, and need a new preview and approval. When a policy goes live again, it reads the history of its tickets to see which ones it closed itself, and finds a ticket created after the snapshot by its label when it would create that one again. Check two things in Jira yourself: open tickets the sink's account created since the snapshot that `ticketing.links_list` doesn't show, and tickets a person moved since then, above all with the sink's own account. The worker can close or reopen those again.

## Run a disposable drill

With both pinned PostgreSQL images available locally (`docker compose pull db`, and the PostgreSQL 17 image named in [the upgrade tool](../scripts/db-upgrade.mjs)), run `PANOPTES_TEST_RECOVERY=1 pnpm exec vitest run scripts/recovery.test.ts`. On each version, the test uses two isolated Compose projects with synthetic records and temporary storage. It restores beside the original and on a fresh cluster, then checks the recovery configuration for separate ChatGPT volumes. It checks restricted role access, evidence readback, interrupted work, corrupt archive handling and refusal to overwrite files or databases.
