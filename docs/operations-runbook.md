# Operations runbook

[Documentation](./README.md) / [Install](./setup.md) / [Configuration](./configuration.md) / [Recovery](./recovery.md)

Use this guide to run the internal Panoptes desk. Run commands from the trusted checkout for the intended installation. Everyone on the desk shares its data. Limit host and Docker access to operators trusted with the entire installation.

Use [Team access](./access.md) for individual accounts. For a job or agent, issue the [narrowest token](./api.md#choose-the-narrowest-token) that covers its task. A person who needs a case draft can [connect their own account](./investigations.md). Keep host settings and sign-in links out of agent instructions.

For a [shared installation](shared-access.md) behind any supported [access gateway](access-gateways.md) or [OIDC SSO](oidc-sso.md), keep every active Compose file and environment file selected throughout maintenance. Run service checks on the host. Use the configured public HTTPS hostname to verify browser sign-in and a private forward to verify service grants. Local sign-in links apply only to local installations.

## Check the installation

Start with the zero-dependency operator diagnostic tool (`install.sh --doctor` or `node scripts/doctor.mjs`), which checks runtime reachability (Docker/Compose v2, Colima, Podman, or bare-metal Node 24 + `psql`), `.env` `0600` permissions and secret hygiene, `PANOPTES_PUBLIC_URL` HTTPS posture, access/trusted-proxy/OIDC completeness (including Authentik's `email_verified` Scope Mapping hint), local `/healthz` readiness and `clientsOnly` bridge alignment, Compose service state (a stopped, restarting or unhealthy `worker` fails), backup freshness (`>24h` / `>7d` warnings) and completeness (a cut-short, damaged or unrelated newest archive fails), and disk free space (`<10%` or `<2 GiB` warnings) without printing any secrets:

```sh
sh install.sh --doctor --dir "$HOME/.local/share/panoptes"
node scripts/doctor.mjs --dir "$HOME/.local/share/panoptes" --json
```

Before taking action, confirm the checkout, Compose project, database name and published ports. Shell overrides can select a different installation. If these disagree with your change record, stop and resolve the mismatch.

```sh
docker compose config --quiet
docker compose ps -a
docker compose port api 58080
```

A valid configuration passes the first command without printing settings. With the defaults, `docker compose port api 58080` shows `127.0.0.1:58080`, and PostgreSQL stays internal to the Compose network (`db:5432`) with no published host port. If you explicitly layered [compose.db-loopback.yaml](../compose.db-loopback.yaml), `docker compose port db 5432` shows `127.0.0.1:55432`. On a local desk with a custom host port, substitute it in the next check. On a shared desk, use the actual browser port in both the `docker compose port api` and health commands. Check the private client port separately if enabled.

```sh
curl --fail --silent --show-error http://127.0.0.1:58080/healthz
```

| Service   | Expected after `pnpm start` | What to check next                                                                                                                  |
| --------- | --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `db`      | Healthy                     | PostgreSQL accepts connections. Confirm the selected database by checking a known record after sign-in.                             |
| `migrate` | Exited with code 0          | A one-time task prepares the schema and application role. Zero new migrations is normal on a repeated launch.                       |
| `api`     | Healthy                     | `/healthz` returns `ok` set to `true` and an array of applied migration names. Open the site and sign in to verify the application. |
| `worker`  | Healthy                     | The scheduler has recently reached the database. Check **Jobs**, **Integrations** and **Inbox** separately for delayed work.        |

A new desk can have no jobs, no reports and disabled provider feeds across the 16 supported integrations. For an established desk, compare a known receipt, case and latest expected activity with your last successful check. An empty dashboard after an upgrade is a reason to verify the selected volumes before importing anything.

## Inspect a failure privately

Start with the first unhealthy service. Read a short interval on the operator's machine.

```sh
docker compose logs --since 15m --tail 60 migrate api worker
```

The [API request log](../apps/api/src/app.ts) records time, surface, status and duration. On a shared desk, the line for a refused gateway or OIDC assertion also has a `reason` with one fixed code ([shared desk codes](shared-access.md#find-why-access-was-refused) or [gateway refusal codes](access-gateways.md#troubleshooting-gateway-refusals)). The worker identifies failed cycles without printing upstream responses. Database and container diagnostics can contain sensitive details. Keep raw logs, full Compose output, environment files, browser traces, sign-in links and archives private.

A status of `499` in the API request log means a client disconnected and the desk canceled a REST operation before commit. [Usage sharing](usage.md) counts it as `cancelled`. Reloading a page can interrupt a read. Look for a successful retry. Before repeating a write, refresh the record and check the audit history. An interrupted connection by itself cannot tell you whether a write committed. A database, handler or audit failure still counts as a server error.

For a handoff, record the affected service, UTC time, release, expected outcome, observed status or error category and the last successful check. Share only reviewed excerpts with authorized recipients. Use the [private reporting procedure](../SECURITY.md) for sensitive issues.

## Resolve common symptoms

| Symptom                                 | Action and confirmation                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Setup leaves an existing file unchanged | This preserves the original credentials. Check ownership and mode locally. On POSIX the file must be a regular file with mode `0600`. For new setup, use a local filesystem with hard links.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| A port is occupied                      | Check the intended project first. Choose unused host ports for a second installation and follow [Apply a change](./configuration.md#apply-a-change). Confirm the API loopback mapping (and the PostgreSQL loopback mapping if `compose.db-loopback.yaml` is enabled).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Database is healthy but migration fails | Verify the matching owner settings, selected database and release. Review [migration failures](#if-the-upgrade-stops) before retrying. Keep the volume intact.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| API fails after migration               | Check that the runtime URL uses the application role. On local desks, confirm the API can write its private plan volume. On shared desks, verify the active gateway or OIDC settings ([universal access gateways](./access-gateways.md)) and distinct listener ports. Review the [runtime settings](./configuration.md#runtime-settings) before changing permissions.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Sign-in or a write fails                | Use the configured origin (`PANOPTES_PUBLIC_URL`). On remote browsers, serve over HTTPS matching `PANOPTES_PUBLIC_URL` (non-loopback plain HTTP causes browsers to drop the `Secure` session cookie even after sign-in succeeds, and mismatched `Host`/`Origin` headers return `403`); for temporary access without TLS, use SSH loopback forwarding (`http://127.0.0.1:<port>`). Behind a TLS reverse proxy, verify `Cookie` and `Set-Cookie` headers are forwarded unchanged for the exact `PANOPTES_PUBLIC_URL` host and path. On a gateway desk (Cloudflare Access, Trusted Proxy, Gateway JWT), one-time sign-in links are disabled (`403`) -- sign in through the gateway. On a local/OIDC desk, prefer hidden piped `--password-stdin` (`IFS= read -rs pw ... \| docker compose exec -T api node /opt/desk/api/bin/admin-create.js ... --password-stdin`, which finishes on the first newline or EOF; avoid raw typing into `exec -T` because `-T` disables TTY echo suppression). If using a one-time link, links expire after 15 minutes, work once, are invalidated when a newer link is issued, and `--out` refuses to overwrite existing files -- pass a fresh unique filename in a writable container path (`/tmp/first-<timestamp>.signin` preferred over `/var/lib/panoptes/plan/signin-<timestamp>.url`) and delete it immediately after opening the URL. Check token purpose for jobs. For a concurrent change, reload the record and compare revisions before deciding whether to retry. |
| A feed is stale or shows an error       | Check worker health, the scope label, last success, checkpoint and next attempt under **Integrations**. Follow [feed recovery](./providers.md#interpret-the-results). Refresh reads stored results.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| A delivery is unconfirmed               | Review the destination and [delivery receipt](./inbox.md) before sending anything again. A missing acknowledgement leaves the outcome uncertain.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Drafts are waiting                      | Open **My draft usage**. Check whether drafts are enabled, which provider or computer is connected and whether its limit was reached. For server-side drafts check **Settings -> Models & budget**. For local runner mode, verify that the paired terminal is running. Follow [Investigations](./investigations.md).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |

If the API logs **Local profile cleanup deferred**, a busy or unreadable account can delay cleanup while other accounts stay available. Leave private profile files in place. Cleanup retries about every 15 minutes. If the warning persists, check the volume mount, ownership and available space with the installation operator. The API still requires a private, accessible profile directory when local sign-in is enabled.

## Change usage sharing

1. Review [what leaves the desk](./usage.md) and confirm the approved destination. Keep the [five settings](./configuration.md#optional-usage-sharing) private. If the capture token changes, verify the replacement fingerprint independently. Changing the token or installation secret changes the aliases used for reporting.
2. To enable sharing, supply the approved host, token, fingerprint and installation secret before setting `PANOPTES_USAGE_ENABLED=true`. To turn it off, set `PANOPTES_USAGE_ENABLED=false` on **every** API and worker instance. Check for shell overrides. Apply the change on the current release when the database is healthy and work can pause briefly.

```sh
docker compose config --quiet
docker compose up -d --no-deps --force-recreate --wait api worker
```

3. [Check service health](#check-the-installation). If the switch is off or settings are invalid, the affected process reports that usage reporting is off at startup. Inspect only the [local diagnostics](#inspect-a-failure-privately). A healthy service can have reporting disabled.
4. Reload and open **Usage sharing** while signed in. A privacy signal can turn off browser sharing while the worker continues reporting. If the browser pauses after a settings change, choose **Retry**. The dialog cannot verify worker settings or delivery to PostHog.

Stopping a process discards any unfinished HTTP measurement group and cancels outstanding sends. There is no retry queue. For a difference between the request log and a dashboard, compare the eligible routes and [delivery limits](usage.md#delivery-limits-and-verification) first. Include the separate `cancelled` class. Follow the destination's retention procedure for data already received. Changing usage sharing leaves AI draft connections and draft limits unchanged.

## When jobs stop moving

Compare **Oldest due jobs** with the eligible time and attempt count. A future retry is expected to wait. A claimed job can keep running while its worker renews the claim. Another worker can recover expired claims on a later [scheduling pass](../apps/worker/src/schedule.ts). Eligible retries start after 30 seconds and back off. Tasks that have exhausted their attempts stay failed.

An activity job has 30 minutes to run after the worker claims it. A timeout stops lease renewal. If the task still has not stopped after 15 seconds, the worker exits. Compose restarts it unless an operator stopped it. For a standalone worker, confirm its supervisor restarted it. Check **Jobs** after the lease expires and the scheduler runs again. Repeated baseline refresh failures can indicate database contention. Baseline refreshes limit lock waits to 5 seconds and each SQL statement to 30 seconds. An interrupted refresh rolls back the pending changes.

A [saved hunt](./activity.md) has one attempt. Its completed results, matches and job status are saved together. After an interruption, check **Recent hunts** and **Jobs** before submitting a replacement.

The worker checks recurring services independently about once per minute. A working scheduler can coexist with a failed feed, delivery or cleanup cycle. Check the named cycle and its own last success. After correcting a worker-only setting, [recreate the worker](./configuration.md#apply-a-change) and confirm progress on the next eligible pass.

Keep workers on the same release and settings. The scheduler serializes its decisions and each [queue claim](../apps/worker/src/loop-queue.ts) belongs to one attempt. Avoid clearing leases, moving cursors or editing queue rows. Before repeating a write, look for the existing receipt or decision. A detection replay can open cases. Use a saved activity query for a read-only historical review.

## Upgrade an installation

A [release check](./releases.md) evaluates a candidate application commit against submitted CI reports. Upgrading the desk itself needs a separate operator decision. Use a reviewed release and confirm its [verification checks](../.github/workflows/verify.yml) for that revision.

1. Preserve the current revision, lockfile and private settings separately. Rehearse the upgrade on a separate installation with fresh ports and volumes. Restore a protected test archive using the matching old release before trying the new release. Keep usage sharing off and leave external delivery, feeds and drafting disconnected there.
2. Schedule a write pause. Stop incoming CI and activity jobs, pause drafts and stop investigator terminals. Let in-flight work settle. From the **old release**, leave the database running and take a final [backup](./recovery.md#save-a-snapshot).

```sh
docker compose stop api worker
pnpm backup
```

3. Confirm the archive was saved and protected. From the **new release**, keep the same project, database, ports and credentials for an in-place upgrade. If the database still runs PostgreSQL 17, [move its data](#move-compose-data-to-postgresql-19) before `pnpm start`. Compare the [settings reference](./configuration.md) with any changed defaults. Setup preserves existing files and will not add new keys.

```sh
pnpm install --frozen-lockfile
docker compose config --quiet
pnpm start
```

4. Repeat [the installation checks](#check-the-installation). Confirm a known case and report, worker progress and expected feed state. Check enabled rules after an update. A changed built-in rule can require fresh validation and activation. Resume inputs and optional delivery in stages.

### Upgrade a pinned installation

`PANOPTES_IMAGE_TAG` in `.env` decides which images Compose downloads. After `install.sh --channel vX.Y.Z` it names that one release. Another run of `install.sh` keeps it, even with a new `--channel`. Set it to the new release yourself, then run:

```sh
docker compose pull
docker compose up -d --wait
```

The value `latest` needs no change.

### Move Compose data to PostgreSQL 19

The Compose files in this release use PostgreSQL 19. An installation created with PostgreSQL 17 needs its data moved once, after the backup in step 2 and before you start the new release in step 3. Until then PostgreSQL 19 refuses to start on that volume, and the installer and [automatic updates](./auto-updates.md) stop before they restart anything. An installation that keeps its existing Compose file stays on PostgreSQL 17, which remains supported. The Helm chart, external databases and native installations are not affected.

Keep a copy of the old Compose file for a rollback. `install.sh` saves it as `docker-compose.postgres17.yml`. To stay on PostgreSQL 17 for now, copy that file back over `docker-compose.yml` before you start anything. With the new release's files in place, run the commands for your installation.

In a git checkout, `pnpm start` also builds the new release. A plain `docker compose up` would start the old image again.

```sh
pnpm install --frozen-lockfile
pnpm db:upgrade
pnpm start
```

In a folder that `install.sh` made, there is no `package.json`. Run the new `install.sh` again for the same folder first. It asks the setup questions again but keeps your `.env` and `compose.local.yaml`. It replaces the Compose files and the scripts, then stops with a message before it restarts Panoptes. On Linux it can also turn automatic updates on. Then:

```sh
node scripts/db-upgrade.mjs
docker compose pull
docker compose up -d --wait
```

Add `--check` to either upgrade command to look without changing anything. It ends with exit code 3 when the data still has to move, which `pnpm` prints as a failed command. The [upgrade tool](../scripts/db-upgrade.mjs) needs Node.js 24 or newer on the host and has been tested with Docker Compose only. It stops every service in the project, copies the roles and all databases on the volume, including restored ones, and compares every table before PostgreSQL 19 can use the copy. The volume needs as much free space as the database already uses, plus 1 GiB. If the command stops early, it removes the unfinished copy. PostgreSQL 17 is still in place and you can run the command again.

Edits to `postgresql.conf` or `pg_hba.conf` and settings made with `ALTER SYSTEM` are not copied. The tool lists any `ALTER SYSTEM` settings it finds.

The PostgreSQL 17 files stay on the volume, so it holds two copies of the data. To go back, run the command below, put the old Compose file back and start the previous release. Anything written after the move is only in the PostgreSQL 19 copy, which the tool sets aside on the volume.

```sh
pnpm db:upgrade --rollback
```

In a folder that `install.sh` made, use `node scripts/db-upgrade.mjs --rollback`. A backup there is `node scripts/backup.mjs`.

### If the upgrade stops

The [migration runner](../packages/db/src/migrate.ts) verifies that installed names and file digests match the beginning of the release history. It applies remaining SQL in one transaction. The [application login](../packages/db/src/runtime.ts) is initialized afterward. A failed startup can therefore leave an upgraded schema even if the API never starts.

Keep writes paused. Preserve the previous release, archive and existing volumes. Resolve the first failure before retrying the same reviewed release. Never edit applied migrations or their ledger to force a match. For rollback, restore the previous release's matching archive into a fresh database and follow [Switch over deliberately](./recovery.md#switch-over-deliberately). Record any writes made after the snapshot for reconciliation. Restored integrations and sign-in links need separate review.
